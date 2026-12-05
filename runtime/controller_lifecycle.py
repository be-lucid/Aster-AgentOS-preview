"""Durable controller snapshots and bounded restart after an owned process exits.

This host policy never issues qualification, approves delivery or replays a
business intent. A completed application can remain available for ledger reads
in RecoveryOnly while waiting for a registered current qualification provider.
"""
from contextlib import closing
from copy import deepcopy
import hashlib, json, os, queue, secrets, sqlite3, subprocess, sys, threading, time
from pathlib import Path
from kernel_client import canonical
from installation_manifest import require_execution_admission

def digest(data):
    return hashlib.sha256(data).hexdigest()

def wait_restart_backoff(stop_event, delay, image_cache, source_preparation=None):
    """Prepare held images and an eligible idle Source during the same delay."""
    if stop_event.is_set():
        return False
    errors = []
    worker = None
    if image_cache is not None or source_preparation is not None:

        def prepare():
            try:
                if image_cache is not None:
                    image_cache.prepare()
                if source_preparation is not None and (not stop_event.is_set()):
                    source_preparation()
            except BaseException as error:
                errors.append(error)
        worker = threading.Thread(target=prepare, name='image-original-preparation', daemon=True)
        worker.start()
    stopped = stop_event.wait(delay)
    if worker is not None:
        worker.join()
    if errors:
        raise errors[0]
    return not stopped and (not stop_event.is_set())

def consumed_parent_first_send_grant(entries, profile, mapping, authority, purchase, original_binding, generation):
    """Resolve the B-issued, D-consumed historical grant; never authorize it."""
    from purchase_first_send import sha
    intent = entries.get('first-send-consumption-intent')
    if not isinstance(intent, dict) or set(intent) != {'authorization', 'mapping'} or intent['mapping'] != mapping:
        raise ValueError('PARENT_FIRST_SEND_INTENT')
    auth = intent['authorization']
    grant = auth['grant']
    scope = auth['scope']
    unsigned = dict(auth)
    authorization_digest = unsigned.pop('authorizationDigest')
    reference = lambda name: dict(tenantId='t', authorityDomain='d', objectId=name)
    expected = dict(tenant='t', domain='d', attempt_id='p-execute', subject_id='p-action', purpose='EXECUTE', mapped_request_digest=sha(mapping))
    expected_scope = dict(tenant='t', domain='d', workId='p', actionId='p-action', rootAttemptId='p-execute', oldAttemptId='p-execute', sourceAccount='synthetic-account', businessKey=mapping['businessKey'], oldMappingDigest=sha(mapping), originalBindingId=original_binding, senderFence=str(grant['sender_fence']))
    ticket = profile['firstSendContinuation']['ticketId']
    if auth.get('kind') != 'UNCONSUMED_FIRST_SEND' or set(grant) != set(expected) | {'sender_fence', 'not_after'} or any((grant.get(k) != v for k, v in expected.items())) or any((scope.get(k) != v for k, v in expected_scope.items())) or isinstance(grant['sender_fence'], bool) or (not str(grant['sender_fence']).isdecimal()) or (int(grant['sender_fence']) <= 0) or (int(scope['writerGeneration']) > int(generation)) or (auth['authorizationRef'] != sha(grant)) or (authorization_digest != sha(unsigned)) or (auth['takeoverRef'] != reference(ticket)) or (auth['originalBindingRef'] != reference(original_binding)) or (auth['executionBindingRef'] != reference(scope['targetRunId'] + ':0')) or (scope['targetRunId'] + ':0' == original_binding):
        raise ValueError('PARENT_FIRST_SEND_SCOPE')
    with closing(sqlite3.connect(Path(authority).resolve().as_uri() + '?mode=ro', uri=True)) as db:
        issued = db.execute("SELECT action_id,ticket_id,sender_fence,not_after,body FROM first_send_authorizations WHERE tenant_id='t' AND domain_id='d' AND attempt_id='p-execute' AND authorization_ref=?", (auth['authorizationRef'],)).fetchone()
        head = db.execute("SELECT revision,authorization_ref FROM first_send_authorization_heads WHERE tenant_id='t' AND domain_id='d' AND attempt_id='p-execute' ORDER BY revision DESC LIMIT 1").fetchone()
    if issued is None or issued[:4] != ('p-action', ticket, int(grant['sender_fence']), grant['not_after']) or json.loads(issued[4]) != auth or (head is None) or ((str(head[0]), head[1]) != (auth['headRevision'], auth['authorizationRef'])):
        raise ValueError('PARENT_FIRST_SEND_B_AUTHORIZATION')
    with closing(sqlite3.connect((purchase / 'd.db').resolve().as_uri() + '?mode=ro', uri=True)) as db:
        consumed = db.execute("SELECT authorization_digest,body FROM first_send_consumption WHERE tenant='t' AND domain='d' AND attempt_id='p-execute' AND authorization_ref=?", (auth['authorizationRef'],)).fetchone()
    if consumed is None or consumed[0] != authorization_digest or json.loads(consumed[1]) != auth:
        raise ValueError('PARENT_FIRST_SEND_D_AUTHORIZATION')
    return grant

def verify_signed_parent_source_cut(saved, receipt):
    """Verify a signed installation's incurred original, without any RPC."""
    profile = saved.get('application', {}).get('purchaseProfile', {})
    if 'billingInstallation' not in profile:
        return
    from types import SimpleNamespace
    from purchase_installation_pin import read_pinned_purchase_installation
    from purchase_billing_scope import validate_installation_profile, validate_purchase_spec, verify_query_original
    from purchase_first_send import sha, source_original, source_request
    case = Path(saved['hostConfig']['managerRoot']).resolve()
    purchase = case / 'controller/purchase'
    authority = Path(saved['hostConfig']['database']).resolve()
    if not authority.is_relative_to(case):
        raise ValueError('PARENT_SOURCE_AUTHORITY_SCOPE')
    if read_pinned_purchase_installation(case, saved.get('purchaseInstallationPin'), required=True, signed_required=True) != profile:
        raise ValueError('PARENT_SOURCE_INSTALLATION_CHANGED')
    billing = validate_installation_profile(profile['billingInstallation'])
    cut = receipt['sourceCut']
    request = cut['request']
    if cut.get('stdoutReplyWritten') is not False or cut.get('sourcePid') != saved['runtimeActors']['PURCHASE_SOURCE']['pid'] or cut.get('sourceParentPid') != receipt['parentOwner']['pid']:
        raise ValueError('PARENT_SOURCE_PHYSICAL_IDENTITY')
    method = request.get('method')
    fault = profile.get('devSourceFaults', {})
    if method not in ('execute', 'query') or fault.get('commitReply' if method == 'execute' else 'queryReply') != 'parent-death':
        raise ValueError('PARENT_SOURCE_ORIGINAL_FAULT_PLAN')
    marker = purchase / ('source-commit-without-reply.json' if method == 'execute' else 'query-commit-without-reply.json')
    if json.loads(marker.read_bytes()) != cut:
        raise ValueError('PARENT_SOURCE_ORIGINAL_MARKER')

    def readonly(path):
        return sqlite3.connect(Path(path).resolve().as_uri() + '?mode=ro', uri=True)
    with closing(readonly(purchase / 'service.db')) as db:
        entries = {name: json.loads(body) for name, body in db.execute("SELECT name,body FROM controller_intent WHERE name IN ('mapping','original-query','query-send-intent','first-send-consumption-intent')")}
    mapping = entries['mapping']
    if mapping.get('businessKey') != billing['businessKey']:
        raise ValueError('PARENT_SOURCE_ORIGINAL_MAPPING')
    with closing(readonly(authority)) as db:
        original = db.execute("SELECT mapped_digest,mapped_body,send_grant,binding_id FROM attempts WHERE tenant_id='t' AND domain_id='d' AND action_id='p-action' AND attempt_id='p-execute' AND purpose='EXECUTE'").fetchone()
        action = db.execute("SELECT body FROM actions WHERE tenant_id='t' AND domain_id='d' AND action_id='p-action'").fetchone()
    if original is None or original[0] != sha(mapping) or json.loads(original[1]) != mapping or (action is None):
        raise ValueError('PARENT_SOURCE_ORIGINAL_MAPPING')
    validate_purchase_spec(billing, json.loads(action[0]))
    source_original(SimpleNamespace(root=purchase), mapping, cut['committed'])
    if method == 'execute':
        attempt = 'p-execute'
        if profile.get('firstSendContinuation') or entries.get('first-send-consumption-intent') is not None:
            grant = consumed_parent_first_send_grant(entries, profile, mapping, authority, purchase, original[3], saved['writerGeneration'])
        else:
            grant = json.loads(original[2])
        if request != dict(method='execute', senderFence=str(grant['sender_fence']), purchase=source_request(mapping)):
            raise ValueError('PARENT_SOURCE_EXEC_FRAME')
    else:
        query = entries['original-query']
        expected = dict(businessKey=billing['businessKey'], requestId='p-' + billing['businessKey'], queryOccurrence=query['task'])
        if entries['query-send-intent'] != dict(query=query, mapping=expected) or request != dict(method='query', requestId=expected['requestId'], occurrence=query['task']):
            raise ValueError('PARENT_SOURCE_QUERY_FRAME')
        verify_query_original(billing, query, authority)
        attempt = query['attempt']
        with closing(readonly(authority)) as db:
            grant = json.loads(db.execute("SELECT send_grant FROM attempts WHERE tenant_id='t' AND domain_id='d' AND attempt_id=?", (attempt,)).fetchone()[0])
        with closing(readonly(purchase / 'source.db')) as db:
            actual = db.execute('SELECT receipt FROM s2_queries WHERE occurrence=? AND request=?', (query['task'], expected['requestId'])).fetchone()
        if actual is None or json.loads(actual[0]) != cut['committed']:
            raise ValueError('PARENT_SOURCE_QUERY_RECEIPT')
    with closing(readonly(purchase / 'd.db')) as db:
        consumed = db.execute("SELECT state,fingerprint FROM send_journal WHERE tenant='t' AND domain='d' AND attempt_id=?", (attempt,)).fetchone()
    if consumed != ('SEND_STARTED', sha(grant)):
        raise ValueError('PARENT_SOURCE_D_CONSUMPTION')

def retain_live_actor(manager, role, started, *, nonce, live, terminal):
    """Add a live identity; retain an existing pin unchanged after its exit.

    Same-generation registration is append-only. A terminal descriptor remains
    evidence for its already pinned handle, while a new cold controller must
    never OpenProcess on that historical PID as a newly live actor.
    """
    current = manager.controller_actors.get(role)
    if current is not None:
        if started is None or str(started.get('pid')) != str(current['pid']) or started.get('creationTime') != current.get('creationTime') or (current.get('instanceNonce') != role + '-' + nonce):
            raise RuntimeError('ACTOR_IDENTITY_CHANGED')
        return
    if not live or terminal or started is None:
        return
    if int(started['pid']) <= 0 or not str(started['creationTime']).isdecimal() or int(started['creationTime']) <= 0:
        raise RuntimeError('ACTOR_PROCESS_IDENTITY')
    actor = dict(pid=int(started['pid']), creationTime=started['creationTime'], instanceNonce=role + '-' + nonce)
    manager.controller_actors[role] = actor

def enroll_first_send_checkpoint(manager, spec, descriptor, *, nonce, live):
    role = 'PURCHASE_SDK_' + hashlib.sha256(descriptor['binding'].encode()).hexdigest()[:16]
    terminal = any((descriptor.get(k) is not None for k in ('completed', 'failedExit', 'exit')))
    retain_live_actor(manager, role, descriptor.get('started'), nonce=nonce, live=live, terminal=terminal)
    values = spec['qualification'].setdefault('firstSendSupervisors', [])
    values[:] = [v for v in values if v['root'] != descriptor['root']] + [descriptor]

def enroll_native_checkpoint(manager, spec, descriptor, *, nonce, live):
    """Pin only the declared AS supervisor and its actual live OS identity."""
    from purchase_native_continuation_service import config_directory
    config = spec['purchaseProfile']['nativeContinuation']
    declared = []
    for entry in [config, *config.get('successors', [])]:
        root = (manager.root / 'controller/purchase' / config_directory(entry, 'runtimeDirectory', 'disposition-runtime')).resolve()
        declared.append(dict(root=str(root / 'supervisor'), database=str(root / 'supervisor/supervisor.db'), image=str(Path(entry['image']).resolve()), binding=entry['targetRunId'] + ':0'))
    if len({v['root'] for v in declared}) != len(declared) or len({v['binding'] for v in declared}) != len(declared):
        raise RuntimeError('NATIVE_CHECKPOINT_SCOPE')
    selected = [v for v in declared if Path(descriptor['root']).resolve() == Path(v['root']).parent and Path(descriptor['database']).resolve() == Path(v['database']) and (Path(descriptor['image']).resolve() == Path(v['image'])) and (descriptor.get('target', {}).get('binding') == v['binding'])]
    if len(selected) != 1 or not Path(selected[0]['database']).is_file():
        raise RuntimeError('NATIVE_CHECKPOINT_SCOPE')
    item = dict(root=str(Path(descriptor['database']).parent), database=descriptor['database'], image=descriptor['image'], binding=descriptor['target']['binding'], started=descriptor.get('started'), exit=descriptor.get('exit'), terminalObserved=descriptor.get('terminalObserved', False))
    started = item['started']
    terminal = descriptor.get('terminalObserved', False) or any((descriptor.get(k) is not None for k in ('completed', 'failedExit', 'exit')))
    role = 'PURCHASE_NATIVE_' + hashlib.sha256(item['binding'].encode()).hexdigest()[:16]
    retain_live_actor(manager, role, started, nonce=nonce, live=live, terminal=terminal)
    spec['qualification']['nativeSupervisorDeclarations'] = declared
    values = spec['qualification'].setdefault('nativeSupervisors', [])
    values[:] = [v for v in values if v['root'] != item['root']] + [item]

def publish_status(path, status):
    """Leave the last complete snapshot visible during a Windows reader conflict."""
    body = canonical(status)
    try:
        with path.open('rb') as current:
            if current.read(len(body) + 1) == body:
                return True
    except OSError:
        pass
    temporary = path.with_suffix('.tmp')
    with temporary.open('wb') as out:
        out.write(body)
        out.flush()
        os.fsync(out.fileno())
    try:
        os.replace(temporary, path)
    except PermissionError:
        return False
    return True

def reopen_completed_authority(manager, application):
    """Reattach after an independently owned completed handoff closed its B.

    This only opens a cold reader/controller transport. Current qualification
    and Serving remain separate, and no application operation is submitted.
    """
    if application.get('state') != 'COMPLETED':
        raise RuntimeError('CONTROLLER_APPLICATION_RECOVERY_REQUIRED')
    kernel = manager.kernel
    if kernel.process.poll() is None:
        raise RuntimeError('CONTROLLER_OLD_WRITER_STILL_LIVE')
    old = dict(pid=kernel.process.pid, exitCode=kernel.process.wait(timeout=5), waitCompleted=True)
    kernel._close_transport()
    kernel._open_transport(kernel.command_line)
    domain = kernel.rpc('operator', 'domain')
    if domain['mode'] != 'RECOVERY_ONLY':
        raise RuntimeError('CONTROLLER_COLD_WRITER_REQUIRED')
    return dict(oldWriter=old, currentWriterPid=kernel.process.pid, domain=domain)

class CheckpointStore:

    def __init__(self, root, *, create=True):
        self.root = Path(root)
        if create:
            self.root.mkdir(parents=True, exist_ok=True)
        self.database = self.root / 'checkpoints.db'
        if not create:
            if not self.database.is_file():
                raise RuntimeError('CHECKPOINT_MISSING')
            return
        with closing(sqlite3.connect(self.database)) as db, db:
            db.executescript("CREATE TABLE IF NOT EXISTS checkpoints(\n                sequence INTEGER PRIMARY KEY,path TEXT UNIQUE NOT NULL,sha256 TEXT NOT NULL);\n                CREATE TRIGGER IF NOT EXISTS checkpoint_immutable BEFORE UPDATE ON checkpoints\n                BEGIN SELECT RAISE(ABORT,'immutable checkpoint'); END;\n                CREATE TRIGGER IF NOT EXISTS checkpoint_no_delete BEFORE DELETE ON checkpoints\n                BEGIN SELECT RAISE(ABORT,'immutable checkpoint'); END;")

    def publish(self, value):
        with closing(sqlite3.connect(self.database)) as db, db:
            db.execute('PRAGMA synchronous=FULL')
            db.execute('BEGIN IMMEDIATE')
            value = deepcopy(value)
            value.pop('sequence', None)
            value.pop('publishedNanoseconds', None)
            latest = db.execute('SELECT sequence,path,sha256 FROM checkpoints ORDER BY sequence DESC LIMIT 1').fetchone()
            if latest is not None:
                path = self.root / latest[1]
                if path.resolve().parent != self.root.resolve():
                    raise RuntimeError('CHECKPOINT_PATH')
                data = path.read_bytes()
                if digest(data) != latest[2]:
                    raise RuntimeError('CHECKPOINT_DIGEST')

                def same(a, b):
                    if type(a) is not type(b):
                        return False
                    if type(a) is dict:
                        return all((type(k) is str for k in a)) and a.keys() == b.keys() and all((same(a[k], b[k]) for k in a))
                    if type(a) is list:
                        return len(a) == len(b) and all((same(x, y) for x, y in zip(a, b)))
                    if type(a) in (str, int, bool) or a is None:
                        return a == b
                    return False
                cached = getattr(self, '_logical_head_parse_cache', None)
                if cached is not None and cached[0] == latest and same(value, cached[2]):
                    return path
                logical = canonical(value)
                if cached is not None and cached[0] == latest:
                    previous_logical = cached[1]
                else:
                    previous = json.loads(data)
                    if previous.pop('sequence') != latest[0]:
                        raise RuntimeError('CHECKPOINT_SEQUENCE')
                    previous.pop('publishedNanoseconds')
                    previous_logical = canonical(previous)
                    self._logical_head_parse_cache = (latest, previous_logical, previous)
                if previous_logical == logical:
                    return path
            if latest is None:
                logical = canonical(value)
            sequence = 1 if latest is None else latest[0] + 1
            body = canonical(dict(value, sequence=sequence, publishedNanoseconds=str(time.time_ns())))
            sha = digest(body)
            path = self.root / (str(sequence) + '-' + sha + '.json')
            with path.open('xb') as out:
                out.write(body)
                out.flush()
                os.fsync(out.fileno())
            db.execute('INSERT INTO checkpoints VALUES(?,?,?)', (sequence, path.name, sha))
        self._logical_head_parse_cache = ((sequence, path.name, sha), logical, value)
        return path

    def latest(self):
        return self.snapshot()[0]

    def snapshot(self):
        """Consistent evidence view; load(path) still rejects a stale authority head."""
        with closing(sqlite3.connect(self.database.resolve().as_uri() + '?mode=ro', uri=True)) as db:
            db.execute('BEGIN')
            row = db.execute('SELECT sequence,path,sha256 FROM checkpoints ORDER BY sequence DESC LIMIT 1').fetchone()
            if row is None:
                raise RuntimeError('CHECKPOINT_MISSING')
            path = self.root / row[1]
            if path.resolve().parent != self.root.resolve():
                raise RuntimeError('CHECKPOINT_PATH')
            data = path.read_bytes()
            if digest(data) != row[2]:
                raise RuntimeError('CHECKPOINT_DIGEST')
            value = json.loads(data)
            if value['sequence'] != row[0]:
                raise RuntimeError('CHECKPOINT_SEQUENCE')
        return (path, value)

    def load(self, path):
        path = Path(path).resolve()
        if path.parent != self.root.resolve():
            raise RuntimeError('CHECKPOINT_PATH')
        with closing(sqlite3.connect(self.database.resolve().as_uri() + '?mode=ro', uri=True)) as db:
            row = db.execute('SELECT sequence,path,sha256 FROM checkpoints ORDER BY sequence DESC LIMIT 1').fetchone()
        if row is None or path.name != row[1]:
            raise RuntimeError('CHECKPOINT_STALE')
        data = path.read_bytes()
        if digest(data) != row[2]:
            raise RuntimeError('CHECKPOINT_DIGEST')
        value = json.loads(data)
        if value['sequence'] != row[0]:
            raise RuntimeError('CHECKPOINT_SEQUENCE')
        return value

def application_poll_delay(spec, started, now):
    profile = spec.get('purchaseProfile', {})
    declared = profile.get('queryFirstSend') == dict(version='query-unconsumed-first-send/2')
    first = profile.get('firstSendContinuation')
    declared = declared or (isinstance(first, dict) and all(isinstance(first.get(k), str) and bool(first[k]) for k in ('ticketId', 'targetRunId')))
    return 0.005 if declared and 0 <= now - started < 2 else 0.05

class ApplicationPollPacer:
    """Advisory logical progress changes scheduling only, never authority inputs."""
    def __init__(self, started):
        self.progress_at = started
        self.observed_at = started
        self.body = None
    def delay(self, spec, status, now):
        if now < self.observed_at:
            return 0.05
        self.observed_at = now
        body = canonical(status)
        if body != self.body:
            self.body = body
            self.progress_at = now
        return application_poll_delay(spec, self.progress_at, now)


class ControllerLifecycle:

    def __init__(self, manager, saved, application, interval=0.5):
        if interval < 0.1:
            raise ValueError('checkpoint interval')
        self.manager = manager
        self.saved = deepcopy(saved)
        self.application = deepcopy(application)
        self.store = CheckpointStore(manager.root / 'controller/checkpoints')
        self.interval = interval
        self.stop_event = threading.Event()
        self.error = None
        self.thread = None
        self.lock = threading.RLock()
        self.writer_nonce = secrets.token_hex(32)
        self.controller_nonce = secrets.token_hex(32)
        manager.kernel.controller_lifecycle = self

    def change_scope(self, value):
        from controller_recovery import credential_scope_digest
        kernel = self.manager.kernel
        with self.lock, kernel.transport_lock:
            old = json.loads(kernel.config.read_bytes())
            if old == value and 'pendingCredentialScopeDigest' not in self.saved:
                return None
            before = {k: v for k, v in old.items() if k not in ('sender_fence', 'qualification_proofs', 'reference_qualifications')}
            after = {k: v for k, v in value.items() if k not in ('sender_fence', 'qualification_proofs', 'reference_qualifications')}
            if before != after or int(value.get('sender_fence', 1)) < int(old.get('sender_fence', 1)):
                raise RuntimeError('CONTROLLER_SCOPE_UPDATE_REJECTED')
            from purchase_authority import reference_slots_compatible, first_send_phase_context
            disposition_context = None
            continuation = self.application.get('purchaseProfile', {}).get('nativeContinuation')
            if continuation is not None:
                from kernel_client import ref
                disposition_context = dict(tenant_id='t', authority_domain='d', issuer_ref=ref(continuation['issuer']), successor_roots={c['oldBinding']: ref(c['rootBinding']) for c in continuation.get('successors', [])})
            declaration = self.application.get('purchaseProfile', {}).get('firstSendContinuation')
            first_send = None
            if declaration and declaration.get('profile'):
                first_send = first_send_phase_context(kernel.database, declaration)
            if not reference_slots_compatible(old.get('reference_qualifications', []), value.get('reference_qualifications', []), disposition_context=disposition_context, first_send_context=first_send):
                raise RuntimeError('CONTROLLER_SCOPE_UPDATE_REJECTED')
            if any((value.get('qualification_proofs', {}).get(k) != v for k, v in old.get('qualification_proofs', {}).items())):
                raise RuntimeError('CONTROLLER_SCOPE_UPDATE_REJECTED')
            self.saved['pendingCredentialScopeDigest'] = credential_scope_digest(value)
            self.refresh()
            temporary = kernel.config.with_name('controller-scope-' + secrets.token_hex(8) + '.tmp')
            with temporary.open('xb') as out:
                out.write(canonical(value))
                out.flush()
                os.fsync(out.fileno())
            os.replace(temporary, kernel.config)
            self.saved.pop('pendingCredentialScopeDigest', None)
            self.refresh()

    def advance(self, application):
        with self.lock:
            self.application = deepcopy(application)
            return self.refresh()

    def refresh(self):
        from controller_recovery import credential_scope_digest
        manager = self.manager
        with self.lock, manager.kernel.transport_lock:
            before = manager.kernel.config.read_bytes()
            domain = manager.kernel.rpc('operator', 'domain')
            if manager.kernel.config.read_bytes() != before:
                raise RuntimeError('CHECKPOINT_SCOPE_RACE')
            value = dict(self.saved, version='host-controller-recovery/2', credentialScopeDigest=credential_scope_digest(json.loads(before)), controllerPid=os.getpid(), writerPid=manager.kernel.process.pid, writerGeneration=domain['writerGeneration'], application=self.application, runtimeActors={**getattr(manager, 'controller_actors', {}), 'WRITER': {'pid': manager.kernel.process.pid, 'instanceNonce': self.writer_nonce}}, domainMode=domain['mode'])
            value['controllerNonce'] = self.controller_nonce
            if self.application.get('qualification', {}).get('profile') == 'RP_STANDING':
                value['runtimeActors']['SUPERVISOR'] = dict(pid=os.getpid(), instanceNonce=self.controller_nonce)
            value.pop('sequence', None)
            value.pop('publishedNanoseconds', None)
            self.path = self.store.publish(value)
        return self.path

    def start(self):
        self.refresh()

        def run():
            try:
                while not self.stop_event.wait(self.interval):
                    self.refresh()
            except BaseException as error:
                self.error = error
                self.stop_event.set()
        self.thread = threading.Thread(target=run, name='controller-checkpoint', daemon=True)
        self.thread.start()
        return self.path

    def close(self):
        self.stop_event.set()
        if self.thread is not None:
            self.thread.join(timeout=10)
        if self.thread is not None and self.thread.is_alive():
            raise RuntimeError('CHECKPOINT_STOP_TIMEOUT')
        if self.error is not None:
            raise self.error
from controller_restart_policy import RestartBudget

class WriterExit:
    """Pin the owned writer before a crash so PID reuse cannot prove an exit."""

    def __init__(self, pid):
        import ctypes as C
        from ctypes import wintypes as W
        self.api = C.WinDLL('kernel32', use_last_error=True)
        self.api.OpenProcess.argtypes = [W.DWORD, W.BOOL, W.DWORD]
        self.api.OpenProcess.restype = W.HANDLE
        self.api.WaitForSingleObject.argtypes = [W.HANDLE, W.DWORD]
        self.api.WaitForSingleObject.restype = W.DWORD
        self.api.CloseHandle.argtypes = [W.HANDLE]
        self.pid = pid
        self.handle = self.api.OpenProcess(1048576 | 4096, False, pid)
        if not self.handle:
            raise RuntimeError('CONTROLLER_WRITER_PIN_FAILED')
        self.api.GetProcessTimes.argtypes = [W.HANDLE, C.POINTER(W.FILETIME), C.POINTER(W.FILETIME), C.POINTER(W.FILETIME), C.POINTER(W.FILETIME)]
        self.api.GetProcessTimes.restype = W.BOOL
        created, exited, kernel, user = (W.FILETIME(), W.FILETIME(), W.FILETIME(), W.FILETIME())
        if not self.api.GetProcessTimes(self.handle, C.byref(created), C.byref(exited), C.byref(kernel), C.byref(user)):
            self.close()
            raise RuntimeError('CONTROLLER_PROCESS_CREATION_REQUIRED')
        self.creation_time = str(created.dwHighDateTime << 32 | created.dwLowDateTime)

    def wait(self):
        if self.api.WaitForSingleObject(self.handle, 5000) != 0:
            raise RuntimeError('CONTROLLER_WRITER_EXIT_UNPROVEN')
        return dict(pid=self.pid, creationTime=self.creation_time, waitCompleted=True)

    def close(self):
        if self.handle:
            self.api.CloseHandle(self.handle)
            self.handle = None

class ControllerSupervisor:
    """Restart a frozen controller entrypoint, never an arbitrary shell command."""

    def __init__(self, checkpoint_root, state_root, *, delays=(0.2, 1, 5), first_send_key=None):
        self.store = CheckpointStore(checkpoint_root, create=False)
        _, scope = self.store.snapshot()
        self.admit_checkpoint(scope)
        self.root = Path(state_root)
        self.root.mkdir(parents=True, exist_ok=True)
        policy_root = self.store.root.resolve().parent
        policy_path = policy_root / 'restart-policy.db'
        if not policy_path.exists():
            if scope.get('recoveryPolicyAnchor') is not None:
                raise RuntimeError('RESTART_POLICY_MISSING')
            if any(policy_root.glob('*/restart-budget.db')):
                raise RuntimeError('RESTART_POLICY_MIGRATION_REQUIRED')
        self.budget = RestartBudget(policy_path, delays, scope=dict(checkpointRoot=str(self.store.root.resolve()), candidateManifestSha256=scope['candidateManifestSha256']), anchor=scope.get('recoveryPolicyAnchor'))
        self.stop_event = threading.Event()
        self.condition = threading.Condition()
        self.ready = None
        self.error = None
        self.process = None
        self.events = []
        self.thread = None
        self.exit_receipt = None
        self.control_lock = threading.Lock()
        self.pipe_owner = None
        self.pipe_owner_nonce = secrets.token_hex(32)
        self.first_send_key = Path(first_send_key).resolve() if first_send_key is not None else None
        self.first_send_authority = None
        self.authorized_purchase = None
        self.image_cache = None
        self.escalation = None

    @staticmethod
    def admit_checkpoint(saved):
        """Read-only admission must precede policy, state directory and process writes."""
        try:manifest,pin=saved['candidateManifest'],saved['candidateManifestSha256']
        except KeyError as error:raise RuntimeError('CONTROLLER_MANIFEST_REQUIRED') from error
        require_execution_admission(manifest,pin)

    def publish_policy_anchor(self):
        _, saved = self.store.snapshot()
        self.admit_checkpoint(saved)
        saved['recoveryPolicyAnchor'] = self.budget.snapshot()
        self.store.publish(saved)

    def adopt_parent_exit(self):
        if self.exit_receipt is None:
            return
        original_exit_bytes = Path(self.exit_receipt).read_bytes()
        receipt = json.loads(original_exit_bytes)
        if 'parentOwner' not in receipt:
            return
        _, saved = self.store.snapshot()
        original = Path(receipt['checkpoint'])
        data = json.loads(original.read_bytes())
        if digest(original.read_bytes()) != receipt['checkpointSha256'] or data['runtimeActors'] != saved['runtimeActors'] or str(receipt['writerGeneration']) != str(saved['writerGeneration']) or (receipt['controllerPid'] != saved['controllerPid']) or (receipt['parentOwner'].get('originalPopenWaitCompleted') is not True) or (receipt['parentOwner']['pid'] != receipt['sourceCut']['sourceParentPid']) or (not receipt['controllerExit'].get('waitCompleted')) or (not receipt['controllerWaitCompleted']) or (receipt['controllerExit'].get('pid') != saved['controllerPid']) or ('SUPERVISOR' in saved['runtimeActors'] and (saved['runtimeActors']['SUPERVISOR']['pid'] != saved['controllerPid'] or ('creationTime' in saved['runtimeActors']['SUPERVISOR'] and receipt['controllerExit'].get('creationTime') != saved['runtimeActors']['SUPERVISOR']['creationTime']))) or (set(receipt['actors']) != set(saved['runtimeActors'])) or any((not a.get('waitCompleted') or a.get('pid') != saved['runtimeActors'][role]['pid'] or a.get('instanceNonce') != saved['runtimeActors'][role].get('instanceNonce') or ('creationTime' in saved['runtimeActors'][role] and a.get('creationTime') != saved['runtimeActors'][role]['creationTime']) for role, a in receipt['actors'].items())):
            raise RuntimeError('RESTART_PARENT_ORIGINAL_EXIT_REQUIRED')
        try:
            verify_signed_parent_source_cut(saved, receipt)
        except (ValueError, KeyError, TypeError, IndexError, OSError, sqlite3.Error, RuntimeError) as error:
            raise RuntimeError('RESTART_PARENT_ORIGINAL_EXIT_REQUIRED') from error
        registered_exit = self.root / ('exits-' + str(saved['writerGeneration']) + '.json')
        if registered_exit.exists():
            if registered_exit.read_bytes() != original_exit_bytes:
                raise RuntimeError('RESTART_PARENT_ORIGINAL_EXIT_CONFLICT')
        else:
            with registered_exit.open('xb') as out:
                out.write(original_exit_bytes)
                out.flush()
                os.fsync(out.fileno())
        event = dict(writerGeneration=str(saved['writerGeneration']), controllerPid=saved['controllerPid'], creationTime=receipt['controllerExit']['creationTime'])
        try:
            self.budget.failure(receipt['controllerExit']['exitCode'], event)
        finally:
            self.publish_policy_anchor()
        self.event(dict(event='PARENT_EXIT_CHARGED', originalExit=event, policy=self.budget.snapshot()))

    def request_scope(self, request, child):
        path = Path(request['checkpoint'])
        saved = self.store.load(path)
        if digest(path.read_bytes()) != request['checkpointSha256'] or saved['controllerPid'] != child.pid or str(saved['writerGeneration']) != str(request['writerGeneration']):
            raise RuntimeError('PURCHASE_OWNER_SCOPE')
        return saved

    def purchase_request(self, request, child):
        saved = self.request_scope(request, child)
        root = Path(saved['hostConfig']['managerRoot']).resolve()
        if self.store.root.resolve() != root / 'controller/checkpoints':
            raise RuntimeError('PURCHASE_OWNER_SCOPE')
        if saved['application'].get('qualification', {}).get('profile') != 'RP_STANDING':
            raise RuntimeError('PURCHASE_OWNER_PROFILE')
        if request['operation'] == 'open-purchase':
            from purchase_broker import PurchasePipeOwner
            _, candidate, _ = require_execution_admission(saved['candidateManifest'], saved['candidateManifestSha256'])
            install = Path(candidate['root']).resolve()
            if not root.is_relative_to(install / 'evidence'):
                raise RuntimeError('PURCHASE_OWNER_INSTALLATION')
            with closing(sqlite3.connect((root / 'authority/b.db').as_uri() + '?mode=ro', uri=True)) as db:
                row = db.execute("SELECT action_id,mapped_digest,send_grant,mapped_body FROM attempts WHERE attempt_id='p-execute' AND tenant_id='t' AND domain_id='d'").fetchone()
            if row is None:
                raise RuntimeError('PURCHASE_OWNER_ORIGINAL_REQUIRED')
            config = json.loads(Path(saved['hostConfig']['credentials']).read_bytes())
            fence = str(config['sender_fence'])
            origin = dict(action=row[0], attempt='p-execute', mappingDigest=row[1], grantDigest=digest(row[2] if isinstance(row[2], bytes) else row[2].encode()), installation=saved['candidateConfigDigest'])
            python = install / candidate['images']['openjiuwen/python'] / 'python/python.exe'
            purchase = root / 'controller/purchase'
            lost_owner = self.pipe_owner is None and (purchase / 'pipe-owner.db').is_file()
            frozen_consumed = self.pipe_owner is not None and (not self.pipe_owner.pipes) and ('p-execute' in self.pipe_owner.frozen) and (not self.pipe_owner.unforwarded('p-execute'))
            if lost_owner or frozen_consumed:
                with closing(sqlite3.connect((purchase / 'd.db').as_uri() + '?mode=ro', uri=True)) as db:
                    consumed = db.execute("SELECT state FROM send_journal WHERE tenant='t' AND domain='d' AND attempt_id='p-execute'").fetchone()
                with closing(sqlite3.connect((purchase / 'service.db').as_uri() + '?mode=ro', uri=True)) as db:
                    intent = db.execute("SELECT body FROM controller_intent WHERE name='send-intent'").fetchone()
                if consumed != ('SEND_STARTED',) or intent is None or json.loads(intent[0]) != dict(attempt='p-execute', mapping=json.loads(row[3])):
                    raise RuntimeError('ORIGINAL_DISPOSITION_CONSUMED_ORIGINAL_REQUIRED')
                from purchase_disposition_gate import OriginalDispositionGate
                journal = purchase / 'disposition-owners' / ('generation-' + str(request['writerGeneration']))
                self.pipe_owner = PurchasePipeOwner(purchase, self.pipe_owner_nonce, journal_directory=journal)
                self.disposition_gate = OriginalDispositionGate(purchase, root / 'authority/b.db', saved['hostConfig']['credentials'], json.loads(row[3])['businessKey'])
                self.first_send_authority = None
                if self.authorized_purchase is not None:
                    self.authorized_purchase.close()
                self.authorized_purchase = None
                self.event(dict(event='ORIGINAL_DISPOSITION_NEW_OWNER', writerGeneration=request['writerGeneration'], oldContinuityClaimed=False, journal=str(self.pipe_owner.path)))
            if self.pipe_owner is None:
                self.pipe_owner = PurchasePipeOwner(purchase, self.pipe_owner_nonce)
            from purchase_source_installation import purchase_source_args
            source_args = purchase_source_args(Path(saved['candidateManifest']), candidate, saved['candidateManifestSha256'], root, saved['application']['purchaseProfile'])
            args = ([install / 'target/debug/egress-process-fixture.exe', purchase / 'd.db', fence, 'OWNED_OLD_PROCESS_EXITED_OR_FRESH'], source_args)
            if self.first_send_authority is not None and origin['attempt'] in self.pipe_owner.frozen:
                return self.pipe_owner.open_pending_pair(request['writerGeneration'], fence, *args, lambda: child.poll() is None, origin, lambda role, owner: self.purchase_created(role, owner, child))

            def bind_owner(owner):
                if getattr(self, 'disposition_gate', None) is not None:
                    return
                entries = [e for e in config.get('first_send_owners', []) if e.get('attemptId') == 'p-execute']
                if not entries:
                    return
                if len(entries) != 1 or self.first_send_key is None:
                    raise RuntimeError('FIRST_SEND_PARENT_KEY_REQUIRED')
                if self.first_send_key.is_relative_to(root) or self.first_send_key.is_relative_to(install):
                    raise RuntimeError('FIRST_SEND_PRIVATE_KEY_SCOPE')
                from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
                from purchase_owner_authority import PurchaseOwnerAuthority
                if self.first_send_authority is None:
                    key = Ed25519PrivateKey.from_private_bytes(self.first_send_key.read_bytes())
                    self.first_send_authority = PurchaseOwnerAuthority(owner, key, entries[0]['ownerPublicKey'])
                    self.first_send_authority.checkpoint(request['checkpointSha256'])
            return self.pipe_owner.open_pair(request['writerGeneration'], fence, *args, lambda: child.poll() is None, origin, lambda role, owner: self.purchase_created(role, owner, child), bind_owner)
        if request['operation'] in ('first-send-evidence', 'first-send-sign'):
            if self.first_send_authority is None:
                raise RuntimeError('FIRST_SEND_PARENT_AUTHORITY_REQUIRED')
            if request['operation'] == 'first-send-evidence':
                return dict(registration=self.first_send_authority.registration, frozen=self.first_send_authority.freeze())
            from datetime import datetime, timezone
            now = datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%S.000Z')
            return self.first_send_authority.sign(request['scope'], now, request['scope']['businessNotAfter'])
        if request['operation'] == 'open-authorized-purchase':
            if self.first_send_authority is None or self.pipe_owner is None or (not self.pipe_owner.pair_ready):
                raise RuntimeError('FIRST_SEND_PENDING_ACTORS_REQUIRED')
            authorization = request['authorization']
            if self.authorized_purchase is not None:
                if self.authorized_purchase.authorization != authorization:
                    raise RuntimeError('FIRST_SEND_PARENT_AUTHORIZATION_CHANGED')
            else:
                from purchase_authorized_channel import AuthorizedPurchaseChannel, FrozenHostVerifier
                _, candidate, _ = require_execution_admission(saved['candidateManifest'], saved['candidateManifestSha256'])
                with closing(sqlite3.connect((root / 'authority/b.db').as_uri() + '?mode=ro', uri=True)) as db:
                    raw = db.execute("SELECT mapped_body FROM attempts WHERE tenant_id='t' AND domain_id='d' AND attempt_id='p-execute'").fetchone()
                if raw is None:
                    raise RuntimeError('PURCHASE_OWNER_ORIGINAL_REQUIRED')
                verifier = FrozenHostVerifier(candidate, root / 'authority/b.db', saved['hostConfig']['credentials'], retain_image=True)
                try:
                    self.authorized_purchase = AuthorizedPurchaseChannel(self.pipe_owner, authorization, json.loads(raw[0]), verifier)
                except BaseException:
                    verifier.close()
                    raise
            return dict(self.pipe_owner.describe(), authorizationRef=authorization['authorizationRef'])
        if request['operation'] == 'authorized-purchase-pipe':
            if self.authorized_purchase is None:
                raise RuntimeError('FIRST_SEND_PARENT_CHANNEL_REQUIRED')
            return self.authorized_purchase.transfer(request['role'], request['method'], request.get('frame'))
        if request['operation'] in ('recover-authorized-purchase', 'resume-first-consumption'):
            if self.authorized_purchase is None or self.pipe_owner is None or str(self.pipe_owner.generation) != str(request['writerGeneration']):
                raise RuntimeError('FIRST_SEND_ORIGINAL_CHANNEL_OWNER_REQUIRED')
            if request['operation'] == 'resume-first-consumption':
                return self.authorized_purchase.resume_first_consumption(request['authorization'])
            return self.authorized_purchase.recover_committed_result(request['authorization'])
        if request['operation'] == 'purchase-pipe':
            if self.pipe_owner is None:
                raise RuntimeError('PURCHASE_OWNER_MISSING')
            if getattr(self, 'disposition_gate', None) is not None:
                return self.disposition_gate.transfer(self.pipe_owner.transfer, request['role'], request['method'], request.get('frame'))
            return self.pipe_owner.transfer(request['role'], request['method'], request.get('frame'))
        raise RuntimeError('PURCHASE_OWNER_OPERATION')

    def purchase_created(self, role, owner, child):
        self.event(dict(event='PURCHASE_CREATED', writerGeneration=owner.generation, role=role, actor=owner.actors[role], ledgerId=owner.ledger_id))

    def event(self, body):
        body = dict(body, atNanoseconds=str(time.time_ns()))
        self.events.append(body)
        with (self.root / 'lifecycle.ndjson').open('ab') as out:
            out.write(canonical(body) + b'\n')
            out.flush()
            os.fsync(out.fileno())

    def start(self):
        self.thread = threading.Thread(target=self._run, name='controller-supervisor', daemon=True)
        self.thread.start()
        return self

    def borrow_images(self, child, request, checkpoint):
        path = Path(request['checkpoint']).resolve()
        if path != Path(checkpoint).resolve() or digest(path.read_bytes()) != request['checkpointSha256']:
            raise RuntimeError('IMAGE_CONTINUITY_CHECKPOINT_SCOPE')
        saved = json.loads(path.read_bytes())
        manifest, candidate, _ = require_execution_admission(saved['candidateManifest'], saved['candidateManifestSha256'])
        if self.image_cache is None:
            from image_lease_continuity import LiveImageLeaseCache
            self.image_cache = LiveImageLeaseCache(candidate)
        elif self.image_cache.candidate != candidate:
            raise RuntimeError('IMAGE_CONTINUITY_INSTALLATION_CHANGED')
        return self.image_cache.borrow(child)

    def prepare_restart_source(self):
        """Prepare only an already-owned signed original QUERY's idle Source."""
        owner = self.pipe_owner
        gate = getattr(self, 'disposition_gate', None)
        if self.stop_event.is_set() or owner is None or owner.pipes or (self.image_cache is None) or (self.first_send_authority is not None) or (self.authorized_purchase is not None):
            return None
        if gate is None and owner.owner_nonce != getattr(self, 'pipe_owner_nonce', None):
            return None
        _, saved = self.store.snapshot()
        spec = saved['application']
        profile = spec.get('purchaseProfile', {})
        if spec.get('qualification', {}).get('profile') != 'RP_STANDING' or spec.get('purchaseCheckpoint', {}).get('stage') not in ('query-send-intent', 'query-first-send-authorized') or profile.get('queryFirstSend') != {'version': 'query-unconsumed-first-send/2'} or ('billingInstallation' not in profile) or ('billingSource' not in profile):
            return None
        origin = deepcopy(getattr(owner, 'current_origin', {}))
        if origin.get('attempt') != 'p-execute' or origin['attempt'] in owner.frozen:
            return None
        manifest, candidate, _ = require_execution_admission(saved['candidateManifest'], saved['candidateManifestSha256'])
        install = Path(candidate['root']).resolve()
        root = Path(saved['hostConfig']['managerRoot']).resolve()
        if candidate != self.image_cache.candidate or not root.is_relative_to(install / 'evidence') or owner.root.resolve() != root / 'controller/purchase' or (str(owner.generation) != str(saved['writerGeneration'])) or (origin.get('installation') != saved['candidateConfigDigest']) or (saved['candidateConfigDigest'] != candidate['configDigest']):
            raise RuntimeError('SOURCE_PREPARATION_ORIGINAL_SCOPE')
        from purchase_disposition_gate import OriginalDispositionGate
        from purchase_first_send import sha
        authority = root / 'authority/b.db'
        configuration = Path(saved['hostConfig']['credentials']).resolve()
        if gate is None:
            declarations = json.loads(configuration.read_bytes()).get('first_send_owners', [])
            if not isinstance(declarations, list) or any((not isinstance(e, dict) for e in declarations)) or any((e.get('attemptId') == 'p-execute' for e in declarations)):
                raise RuntimeError('SOURCE_PREPARATION_OWNER_SCOPE')
        elif type(gate) is not OriginalDispositionGate or gate.root.resolve() != owner.root.resolve() or gate.authority.resolve() != authority or (gate.configuration.resolve() != configuration):
            raise RuntimeError('SOURCE_PREPARATION_GATE_SCOPE')
        with closing(sqlite3.connect(authority.as_uri() + '?mode=ro', uri=True)) as db:
            row = db.execute("SELECT action_id,mapped_digest,send_grant,mapped_body FROM attempts WHERE tenant_id='t' AND domain_id='d' AND attempt_id='p-execute' AND purpose='EXECUTE'").fetchone()
        if row is None:
            raise RuntimeError('SOURCE_PREPARATION_GATE_SCOPE')
        mapping = json.loads(row[3])
        if row[0] != origin['action'] or row[1] != origin['mappingDigest'] or sha(mapping) != row[1] or (digest(row[2] if isinstance(row[2], bytes) else row[2].encode()) != origin['grantDigest']) or (gate is not None and (gate.business != mapping['businessKey'] or gate.request != 'p-' + mapping['businessKey'] or gate.parameters_digest != sha(mapping['parameters']))):
            raise RuntimeError('SOURCE_PREPARATION_GATE_SCOPE')
        from purchase_source_installation import purchase_source_args
        arguments = purchase_source_args(Path(saved['candidateManifest']), candidate, saved['candidateManifestSha256'], root, profile)
        image = (install / candidate['images']['openjiuwen/python']).resolve()
        lease = self.image_cache.originals.get(str(image))
        if lease is None or lease.image.resolve() != image:
            raise RuntimeError('SOURCE_PREPARATION_IMAGE_SCOPE')
        lease.identity()
        if self.stop_event.is_set():
            return None
        result = owner.prepare_source(str(int(saved['writerGeneration']) + 1), arguments, origin)
        self.event(dict(event='QUERY_SOURCE_PREPARED', ownership='CONTINUOUS_PARENT' if gate is None else 'ORIGINAL_DISPOSITION_GATE', **result))
        return result

    def close_purchase_images(self):
        if self.authorized_purchase is not None:
            self.authorized_purchase.close()
            self.authorized_purchase = None
        'Retain image leases if any original child cleanup remains unresolved.'
        if self.pipe_owner is not None:
            if self.pipe_owner.pipes:
                self.pipe_owner.close_and_wait()
            if getattr(self.pipe_owner, '_close_failure', None) is not None:
                raise RuntimeError('PIPE_OWNER_CLOSE_FAILED: ' + self.pipe_owner._close_failure)
            if any((b.get('state') == 'CREATING' for b in self.pipe_owner.births.values())):
                raise RuntimeError('PIPE_OWNER_BIRTH_UNRESOLVED')
        if self.image_cache is not None:
            self.image_cache.close()
            self.image_cache = None

    def _run(self):
        try:
            self.admit_checkpoint(self.store.snapshot()[1])
            self.adopt_parent_exit()
            if self.budget.snapshot()['stopped']:
                raise RuntimeError('RESTART_BUDGET_EXHAUSTED')
            self.publish_policy_anchor()
            launch = 0
            while not self.stop_event.is_set():
                checkpoint, saved = self.store.snapshot()
                self.admit_checkpoint(saved)
                launch += 1
                registry = None
                with (self.root / ('child-' + str(time.time_ns()) + '-' + str(launch) + '.stderr')).open('xb') as error:
                    args = [sys.executable, '-B', '-X', 'utf8', str(Path(__file__).resolve()), str(checkpoint), '--child']
                    if self.exit_receipt is not None:
                        args += ['--exit-receipt', str(self.exit_receipt)]
                    child = subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=error, creationflags=subprocess.CREATE_NO_WINDOW, env=dict(os.environ, V40_IMAGE_LEASE_PARENT='1'))
                    self.process = child
                    messages = queue.Queue()

                    def read_messages(stream=child.stdout, target=messages):
                        while True:
                            line = stream.readline(1024 * 1024 + 1)
                            target.put(line)
                            if not line:
                                return
                    threading.Thread(target=read_messages, daemon=True).start()
                    try:
                        from controller_actors import PinnedActors
                        ready = None
                        startup_until = time.monotonic() + 120
                        while True:
                            if self.pipe_owner and self.pipe_owner.dead_roles() and (child.poll() is None):
                                self.event(dict(event='PURCHASE_ACTOR_EXIT', roles=self.pipe_owner.dead_roles()))
                                child.kill()
                            try:
                                line = messages.get(timeout=0.1)
                            except queue.Empty:
                                if ready is None and time.monotonic() > startup_until:
                                    raise RuntimeError('CONTROLLER_START_TIMEOUT')
                                continue
                            if not line:
                                break
                            if len(line) > 1024 * 1024 or not line.endswith(b'\n'):
                                raise RuntimeError('CONTROLLER_ACTOR_FRAME')
                            request = json.loads(line)
                            if request.get('operation') == 'borrow-image-leases':
                                result = self.borrow_images(child, request, checkpoint)
                                self.send_control(child, dict(operation='image-lease-response', requestId=request['requestId'], result=result))
                                self.event(dict(event='IMAGE_LEASE_CONTINUITY', controllerPid=child.pid, files=sum((len(v['handles']) for v in result['images'].values())), originalsHeldByLiveParent=True))
                                continue
                            if request.get('state') in ('RECOVERY_ONLY_IDLE', 'RECOVERING'):
                                ready = request
                                if ready['controllerPid'] != child.pid:
                                    raise RuntimeError('CONTROLLER_READY_INVALID')
                                if registry is None:
                                    registry = PinnedActors(ready['runtimeActors'], ready['writerGeneration'], self.store, WriterExit)
                                if registry.actors != ready['runtimeActors']:
                                    raise RuntimeError('CONTROLLER_READY_ACTORS_CHANGED')
                                with self.condition:
                                    self.ready = ready
                                    self.condition.notify_all()
                                self.event(dict(event='READY', **ready))
                                continue
                            if registry is None:
                                scope = self.request_scope(request, child)
                                registry = PinnedActors(scope['runtimeActors'], scope['writerGeneration'], self.store, WriterExit)
                            if request.get('operation') in ('open-purchase', 'purchase-pipe', 'first-send-evidence', 'first-send-sign', 'open-authorized-purchase', 'authorized-purchase-pipe', 'recover-authorized-purchase', 'resume-first-consumption'):
                                if child.poll() is not None:
                                    self.event(dict(event='PURCHASE_REQUEST_DROPPED_AFTER_EXIT', requestId=request['requestId'], operation=request['operation']))
                                    continue
                                try:
                                    result = self.purchase_request(request, child)
                                    reply = dict(operation='purchase-response', requestId=request['requestId'], result=result)
                                except Exception as failure:
                                    self.event(dict(event='PURCHASE_REQUEST_REJECTED', controllerPid=child.pid, operation=request['operation'], requestId=request['requestId'], reason=type(failure).__name__ + ': ' + str(failure)))
                                    if child.poll() is not None:
                                        continue
                                    if request['operation'] == 'open-purchase' and self.pipe_owner and self.pipe_owner.pipes:
                                        self.event(dict(event='PURCHASE_BIRTH_FAILED', reason=str(failure)))
                                        child.kill()
                                        continue
                                    reply = dict(operation='purchase-response', requestId=request['requestId'], error=type(failure).__name__ + ': ' + str(failure))
                                finally:
                                    if self.pipe_owner and self.pipe_owner.pipes:
                                        registry.adopt_created(self.pipe_owner.actors, self.pipe_owner.pins())
                                if child.poll() is None:
                                    self.send_control(child, reply)
                                continue
                            ack = registry.register(request)
                            self.event(dict(event='ACTORS_PINNED', writerGeneration=registry.generation, checkpoint=request['checkpoint'], checkpointSha256=request['checkpointSha256'], actors=registry.actors))
                            self.acknowledge_actors(child, ack, request)
                            if ready is not None:
                                with self.condition:
                                    self.ready['runtimeActors'] = deepcopy(registry.actors)
                        code = child.wait(timeout=10)
                        from purchase_owner_journal import NativeIdentityProvider
                        creation = NativeIdentityProvider().process_identity(child)['creationTime']
                        restart_event = dict(writerGeneration=registry.generation if registry else '', controllerPid=child.pid, creationTime=creation)
                        if registry is None:
                            raise RuntimeError('CONTROLLER_START_REJECTED')
                        if self.pipe_owner and self.pipe_owner.pipes:
                            registry.adopt_created(self.pipe_owner.actors, self.pipe_owner.pins())
                            self.pipe_owner.close_and_wait()
                            if self.first_send_authority is not None and self.pipe_owner.unforwarded(self.pipe_owner.current_origin['attempt']):
                                _, last_saved = self.store.snapshot()
                                current_root = last_saved['hostConfig']['managerRoot']
                                with closing(sqlite3.connect((Path(current_root) / 'authority/b.db').as_uri() + '?mode=ro', uri=True)) as ledger:
                                    row = ledger.execute("SELECT a.body FROM first_send_authorizations a JOIN first_send_authorization_heads h USING(tenant_id,domain_id,attempt_id,authorization_ref) WHERE a.tenant_id='t' AND a.domain_id='d' AND a.attempt_id='p-execute' ORDER BY h.revision DESC LIMIT 1").fetchone()
                                self.first_send_authority.refresh_after_exit(json.loads(row[0]) if row else None)
                            if self.authorized_purchase is not None:
                                self.authorized_purchase.close()
                            self.authorized_purchase = None
                            _, current = self.store.snapshot()
                            actors = deepcopy(registry.actors)
                            if current['runtimeActors'] != actors:
                                current['runtimeActors'] = actors
                                current['parentBirthReconciliation'] = dict(ledgerId=self.pipe_owner.ledger_id, path=str(self.pipe_owner.path))
                                self.store.publish(current)
                                self.event(dict(event='BIRTH_RECONCILED', writerGeneration=registry.generation, actors=actors, ledgerId=self.pipe_owner.ledger_id))
                        receipts = registry.exit_receipts()
                        self.exit_receipt = self.root / ('exits-' + registry.generation + '.json')
                        with self.exit_receipt.open('xb') as out:
                            out.write(canonical(dict(writerGeneration=registry.generation, controllerPid=child.pid, controllerWaitCompleted=True, actors=receipts)))
                            out.flush()
                            os.fsync(out.fileno())
                        self.event(dict(event='EXIT', controllerPid=child.pid, exitCode=code, writer=receipts['WRITER'], actors=receipts))
                    finally:
                        try:
                            if child.poll() is None:
                                child.kill()
                                child.wait(timeout=10)
                            if self.pipe_owner and self.pipe_owner.pipes:
                                self.pipe_owner.close_and_wait()
                        finally:
                            try:
                                if registry is not None:
                                    registry.close()
                            finally:
                                try:
                                    try:
                                        child.stdin.close()
                                    except (BrokenPipeError, OSError):
                                        pass
                                finally:
                                    child.stdout.close()
                if self.stop_event.is_set():
                    break
                try:
                    delay = self.budget.failure(code, restart_event)
                finally:
                    self.publish_policy_anchor()
                if delay is None:
                    break
                self.event(dict(event='RESTART_SCHEDULED', delaySeconds=str(delay)))
                if not wait_restart_backoff(self.stop_event, delay, self.image_cache, self.prepare_restart_source):
                    break
        except BaseException as error:
            if str(error) == 'RESTART_BUDGET_EXHAUSTED':
                try:
                    from controller_escalation import record_owned_escalation
                    escalation = record_owned_escalation(self.store.latest(), self.budget)
                    path = self.root / 'escalation.json'
                    body = canonical(escalation)
                    if path.exists():
                        if path.read_bytes() != body:
                            raise RuntimeError('RESTART_ESCALATION_ORIGINAL_CHANGED')
                    else:
                        with path.open('xb') as out:
                            out.write(body)
                            out.flush()
                            os.fsync(out.fileno())
                    self.event(dict(event='OWNED_ESCALATION', ownerAtEnqueue=escalation['ownerAtEnqueue'], path=str(path), sha256=digest(body), policy=self.budget.snapshot()))
                    self.escalation = escalation
                except BaseException as failure:
                    self.event(dict(event='ESCALATION_BLOCKED', reason=str(failure)))
            self.error = error
            self.event(dict(event='BLOCKED', reason=str(error)))
        finally:
            try:
                self.close_purchase_images()
            except BaseException as failure:
                if self.error is None:
                    self.error = failure
                self.event(dict(event='CLEANUP_BLOCKED', reason=str(failure)))
            finally:
                with self.condition:
                    self.condition.notify_all()

    def wait_ready(self, after_generation=0, seconds=150):
        end = time.monotonic() + seconds
        with self.condition:
            while self.ready is None or int(self.ready['writerGeneration']) <= int(after_generation):
                if self.error is not None:
                    raise self.error
                remaining = end - time.monotonic()
                if remaining <= 0:
                    raise RuntimeError('CONTROLLER_READY_TIMEOUT')
                self.condition.wait(min(remaining, 0.5))
            return deepcopy(self.ready)

    def close(self):
        self.stop_event.set()
        child = self.process
        if child is not None and child.poll() is None:
            try:
                with self.control_lock:
                    child.stdin.write(b'STOP\n')
                    child.stdin.flush()
            except (BrokenPipeError, OSError):
                pass
        if self.thread is not None:
            self.thread.join(timeout=20)
        if self.thread is not None and self.thread.is_alive():
            raise RuntimeError('CONTROLLER_SUPERVISOR_STOP_TIMEOUT')
        if self.thread is None:
            self.close_purchase_images()
        if self.error is not None:
            raise self.error

    def authorize_delivery(self):
        with self.control_lock:
            self.process.stdin.write(canonical(dict(operation='authorize-delivery')) + b'\n')
            self.process.stdin.flush()

    def acknowledge_actors(self, child, ack, request):
        return self.send_control(child, ack)

    def send_control(self, child, frame):
        try:
            with self.control_lock:
                child.stdin.write(canonical(frame) + b'\n')
                child.stdin.flush()
            return True
        except (BrokenPipeError, OSError) as failure:
            self.event(dict(event='CONTROL_CHANNEL_LOST', controllerPid=child.pid, requestId=frame.get('requestId'), reason=str(failure)))
            if child.poll() is None:
                child.kill()
            return False

def idle_controller(checkpoint, exit_receipt=None):
    from controller_recovery import restore_controller, close_controller
    saved = CheckpointStore(Path(checkpoint).parent, create=False).load(checkpoint)
    if saved['application'].get('state') == 'IN_FLIGHT':
        return inflight_controller(checkpoint, exit_receipt)
    if saved['application'].get('state') != 'COMPLETED':
        raise RuntimeError('CONTROLLER_APPLICATION_RECOVERY_REQUIRED')
    manager, candidate, config, saved = restore_controller(checkpoint)
    lifecycle = None
    try:
        lifecycle = ControllerLifecycle(manager, saved, saved['application'])
        lifecycle.start()
        domain = manager.kernel.rpc('operator', 'domain')
        print(canonical(dict(state='RECOVERY_ONLY_IDLE', controllerPid=os.getpid(), writerPid=manager.kernel.process.pid, writerGeneration=domain['writerGeneration'], checkpoint=str(lifecycle.path), runtimeActors=lifecycle.store.snapshot()[1]['runtimeActors'])).decode(), flush=True)
        messages = queue.Queue()
        threading.Thread(target=lambda: messages.put(sys.stdin.buffer.readline()), daemon=True).start()
        while True:
            if lifecycle.error is not None:
                raise lifecycle.error
            try:
                message = messages.get(timeout=0.1)
            except queue.Empty:
                continue
            if message != b'STOP\n':
                raise RuntimeError('CONTROLLER_CONTROL_CLOSED')
            break
    finally:
        try:
            if lifecycle is not None:
                lifecycle.close()
        finally:
            close_controller(manager)

def inflight_controller(checkpoint, exit_receipt):
    from controller_recovery import restore_controller, close_controller
    from controller_application import InflightApplication
    from controller_qualification import CurrentComponents, update_config
    manager, candidate, config, saved = restore_controller(checkpoint)
    lifecycle = components = application = actor_channel = None
    stop = threading.Event()
    worker = None
    business_controls = queue.Queue()
    control_errors = queue.Queue()
    try:
        profile = saved['application'].get('qualification')
        if profile and saved['application']['kind'] != 'R' and (profile.get('profile') != 'RP_ORIGINAL'):
            raise RuntimeError('CONTROLLER_COMPONENT_PROFILE_UNSUPPORTED')
        lifecycle = ControllerLifecycle(manager, saved, saved['application'])
        lifecycle.start()
        from controller_actors import ActorChannel, open_purchase_pair
        actor_channel = ActorChannel(lifecycle)
        manager.register_runtime_actors = actor_channel.register
        manager.open_purchase_channels = lambda: open_purchase_pair(manager, actor_channel)
        from controller_actors import open_authorized_purchase_pair
        manager.open_authorized_purchase_channels = lambda authorization: open_authorized_purchase_pair(actor_channel, authorization)
        manager.first_send_parent = lambda operation, **fields: actor_channel.rpc(operation, **fields)

        def read_control():
            try:
                while True:
                    control = sys.stdin.buffer.readline(1024 * 1024 + 1)
                    if control == b'STOP\n':
                        return
                    if not control:
                        raise RuntimeError('CONTROLLER_CONTROL_CLOSED')
                    if len(control) > 1024 * 1024 or not control.endswith(b'\n'):
                        raise RuntimeError('CONTROLLER_CONTROL_FRAME')
                    message = json.loads(control)
                    if message.get('operation') == 'actors-registered':
                        actor_channel.accept(message)
                    elif message.get('operation') == 'purchase-response':
                        actor_channel.accept_rpc(message)
                    elif message == {'operation': 'authorize-delivery'}:
                        business_controls.put(message)
                    else:
                        raise RuntimeError('CONTROLLER_CONTROL_SCOPE')
            except BaseException as failure:
                control_errors.put(failure)
            finally:
                stop.set()
                actor_channel.cancel()
        threading.Thread(target=read_control, name='controller-private-control', daemon=True).start()
        if profile:
            components = CurrentComponents(manager, candidate, profile)
        if profile and profile.get('profile') == 'RP_STANDING':
            actor_channel.register()
        else:
            lifecycle.refresh()
        receipt = exit_receipt or saved['application'].get('initialExits')
        application = InflightApplication(manager, candidate, saved, lifecycle, components, receipt)

        def purchase_checkpoint(stage, actors=None):
            with lifecycle.lock:
                if actors is not None:
                    manager.controller_actors.update(actors)
                    application.spec['qualification'] = dict(application.spec['qualification'], profile='RP_STANDING', supervisor=dict(root=str(manager.supervisor.root), image=str(manager.supervisor.image)))
                purchase = application.purchase_service
                if purchase is not None and purchase.workflow is not None and (purchase.workflow.supervisor is not None):
                    application.spec['qualification']['purchaseSupervisor'] = purchase.workflow.descriptor()
                    descriptor = application.spec['qualification']['purchaseSupervisor']
                    started = descriptor.get('started')
                    run = descriptor.get('run')
                    descriptor.update(completed=purchase.journal.get('sdk-exited'), failedExit=purchase.journal.get('sdk-failed-exit'), exit=purchase.journal.get('sdk-failure-cleanup'))
                    process = None if not run else purchase.workflow.supervisor.processes.get(run['prepare'])
                    role = 'PURCHASE_SDK_' + hashlib.sha256(descriptor['binding'].encode()).hexdigest()[:16]
                    retain_live_actor(manager, role, started, nonce=lifecycle.controller_nonce, live=process is not None and process.poll() is None, terminal=any((descriptor.get(k) is not None for k in ('completed', 'failedExit', 'exit'))))
                if purchase is not None and getattr(purchase, 'native', None) is not None:
                    application.spec['purchaseNativeRuntime'] = purchase.native.descriptor()
                    runtime = purchase.native.runtime
                    if runtime.supervisor is not None:
                        target = runtime.journal.get('target')
                        live = bool(target and target['prepare'] in runtime.supervisor.processes)
                        enroll_native_checkpoint(manager, application.spec, application.spec['purchaseNativeRuntime'], nonce=lifecycle.controller_nonce, live=live)
                target = getattr(purchase, 'first_target', None)
                if target is not None and target.workflow is not None and (target.workflow.supervisor is not None):
                    workflow = target.workflow
                    descriptor = dict(root=str(workflow.supervisor.root), image=purchase.profile['image'], binding=target.config['targetRunId'] + ':0', run=target.journal.get('sdk-run'), started=target.journal.get('sdk-started'), completed=target.journal.get('sdk-exited'), failedExit=target.journal.get('sdk-failed-exit'), exit=target.journal.get('sdk-failure-cleanup'))
                    process = None if not descriptor['run'] else workflow.supervisor.processes.get(descriptor['run']['prepare'])
                    enroll_first_send_checkpoint(manager, application.spec, descriptor, nonce=lifecycle.controller_nonce, live=process is not None and process.poll() is None)
                application.spec['purchaseCheckpoint'] = dict(stage=stage)
                lifecycle.application = dict(application.spec, state='IN_FLIGHT', phase='R_PURCHASE')
                return actor_channel.register()
        manager.purchase_checkpoint = purchase_checkpoint

        def run():
            polling_started = time.monotonic()
            pacer = ApplicationPollPacer(polling_started)
            while not stop.is_set():
                try:
                    try:
                        business_controls.get_nowait()
                    except queue.Empty:
                        pass
                    else:
                        application.authorize_delivery()
                    application.tick()
                except Exception as error:
                    application.status = dict(state='WAIT_RECOVERY', reason=type(error).__name__ + ': ' + str(error))
                path = manager.root / 'controller/application-status.json'
                publish_status(path, dict(application.status, writerGeneration=domain['writerGeneration']))
                stop.wait(pacer.delay(application.spec, application.status, time.monotonic()))
        domain = manager.kernel.rpc('operator', 'domain')
        print(canonical(dict(state='RECOVERING', controllerPid=os.getpid(), writerPid=manager.kernel.process.pid, writerGeneration=domain['writerGeneration'], checkpoint=str(lifecycle.path), runtimeActors=lifecycle.store.snapshot()[1]['runtimeActors'])).decode(), flush=True)
        worker = threading.Thread(target=run, name='controller-application', daemon=True)
        worker.start()
        while not stop.wait(0.1):
            if lifecycle.error is not None:
                raise lifecycle.error
        if not control_errors.empty():
            raise control_errors.get()
    finally:
        stop.set()
        if actor_channel is not None:
            actor_channel.cancel()
        if worker is not None:
            worker.join(timeout=50)
        try:
            if application is not None:
                application.close()
            if lifecycle is not None:
                lifecycle.close()
        finally:
            if components is not None:
                components.close()
            close_controller(manager)
if __name__ == '__main__':
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'clients/python'))
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('checkpoint', type=Path)
    parser.add_argument('--child', action='store_true')
    parser.add_argument('--supervise', type=Path, metavar='STATE_ROOT', help='Run the long-lived supervisor; STOP on private stdin closes it')
    parser.add_argument('--exit-receipt', type=Path)
    args = parser.parse_args()
    if args.child and args.supervise:
        parser.error('Choose one lifecycle role')
    if args.supervise:
        supervisor = ControllerSupervisor(args.checkpoint, args.supervise).start()
        try:
            supervisor.wait_ready()
            messages = queue.Queue()
            threading.Thread(target=lambda: messages.put(sys.stdin.buffer.readline()), daemon=True).start()
            while True:
                if supervisor.error is not None:
                    raise supervisor.error
                if not supervisor.thread.is_alive():
                    break
                try:
                    message = messages.get(timeout=0.1)
                except queue.Empty:
                    continue
                if message != b'STOP\n':
                    raise RuntimeError('CONTROLLER_SUPERVISOR_CONTROL_CLOSED')
                break
        finally:
            supervisor.close()
    elif args.child:
        idle_controller(args.checkpoint.resolve(), args.exit_receipt)
    else:
        parser.error('Choose --supervise STATE_ROOT or owned --child mode')
