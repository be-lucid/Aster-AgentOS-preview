"""A parent-owned fixed purchase pipe pair, with durable birth/forward history."""
from contextlib import closing
from pathlib import Path
from threading import RLock
import hashlib,json,secrets,sqlite3,time
from kernel_client import canonical
from purchase_owner_journal import OwnerJournal,NativeIdentityProvider

def digest(value):return hashlib.sha256(canonical(value)).hexdigest()

class CreationPin:
    """Keep Popen's original process object/creation HANDLE, never reopen its PID."""
    def __init__(self,child):self.child=child
    def wait(self):
        self.child.wait(timeout=5);return dict(pid=self.child.pid,waitCompleted=True)
    def close(self):self.child=None

class PurchasePipeOwner:
    def __init__(self,root,owner_nonce,pipe_factory=None,identity_provider=None,*,journal_directory=None):
        self.root=Path(root);self.root.mkdir(parents=True,exist_ok=True)
        journal=Path(journal_directory) if journal_directory is not None else self.root
        journal.mkdir(parents=True,exist_ok=True);self.path=journal/'pipe-owner.db'
        self.owner_nonce=owner_nonce;self.pipes={};self.actors={};self.generation=None;self.last_state=None;self.pair_ready=False
        self.identity=identity_provider or NativeIdentityProvider();self.lock=RLock();self.journal=None
        self.births={};self.retained={};self.frozen=set();self.database_ids={}
        self._source_arguments=None;self._source_prepared=None;self._last_pair_exits=None;self._adopting_source=False;self._close_failure=None
        if pipe_factory is None:
            from purchase_service import OwnedPipe
            pipe_factory=OwnedPipe
        self.factory=pipe_factory
        with closing(sqlite3.connect(self.path)) as db,db:
            db.execute('PRAGMA synchronous=FULL')
            db.executescript('CREATE TABLE IF NOT EXISTS owner(id INTEGER PRIMARY KEY,nonce TEXT,ledger_id TEXT);'
                'CREATE TABLE IF NOT EXISTS origins(attempt TEXT PRIMARY KEY,body TEXT);'
                'CREATE TABLE IF NOT EXISTS births(generation TEXT,role TEXT,state TEXT,body TEXT,PRIMARY KEY(generation,role,state));'
                'CREATE TABLE IF NOT EXISTS events(sequence INTEGER PRIMARY KEY,body TEXT);'
                'CREATE TABLE IF NOT EXISTS send_journal(tenant TEXT,domain TEXT,attempt_id TEXT,fingerprint TEXT,state TEXT,PRIMARY KEY(tenant,domain,attempt_id));')
            db.execute('BEGIN IMMEDIATE')
            previous=db.execute('SELECT nonce FROM owner WHERE id=1').fetchone()
            if previous is not None:
                if previous[0]!=owner_nonce:raise RuntimeError('PIPE_OWNER_CHANGED')
                raise RuntimeError('PIPE_OWNER_CONTINUITY_LOST')
            db.execute('INSERT INTO owner VALUES(1,?,?)',(owner_nonce,secrets.token_hex(32)))
            self.ledger_id=db.execute('SELECT ledger_id FROM owner').fetchone()[0]
            self.last_state=self.state(db)
    def state(self,db):
        return digest({name:[list(row) for row in db.execute('SELECT * FROM '+name+' ORDER BY rowid')] for name in ('owner','origins','births','events','send_journal')})
    def check(self,db):
        if self.state(db)!=self.last_state:raise RuntimeError('PIPE_OWNER_HISTORY_CHANGED')
    def record(self,event,change=None,kind='CHECKPOINT',body=None):
        with self.lock:
            with closing(sqlite3.connect(self.path)) as db,db:
                db.execute('PRAGMA synchronous=FULL');db.execute('BEGIN IMMEDIATE');self.check(db)
                if change:change(db)
                db.execute('INSERT INTO events(body) VALUES(?)',(canonical(dict(event,atNanoseconds=str(time.time_ns()))).decode(),))
                entry=self.journal.append_in_transaction(db,kind,body if body is not None else event) if self.journal else None
                state=self.state(db)
            self.last_state=state
            if entry:self.journal.accept_committed(entry)
            return entry
    def open_pair(self,generation,fence,d_args,s_args,alive,origin,created=None,on_origin=None):
        with self.lock:return self._open_pair(generation,fence,d_args,s_args,alive,origin,created,on_origin,False)
    def open_pending_pair(self,generation,fence,d_args,s_args,alive,origin,created=None):
        with self.lock:
            if origin['attempt'] not in self.frozen:raise RuntimeError('FIRST_SEND_FROZEN_OWNER_REQUIRED')
            return self._open_pair(generation,fence,d_args,s_args,alive,origin,created,None,True)
    def _anchor_origin(self,generation,origin):
        def anchor(db):
            body=canonical(origin).decode();db.execute('INSERT OR IGNORE INTO origins VALUES(?,?)',(origin['attempt'],body))
            if db.execute('SELECT body FROM origins WHERE attempt=?',(origin['attempt'],)).fetchone()[0]!=body:raise RuntimeError('PIPE_OWNER_ORIGINAL_CHANGED')
        self.record(dict(event='ORIGIN',generation=generation,origin=origin),anchor)
    def _plan_births(self,generation,origin):
        for role in ('PURCHASE_D','PURCHASE_SOURCE'):
            birth=dict(actionId=origin['action'],attemptId=origin['attempt'],role=role,birthId=secrets.token_hex(32),grantSha256=origin.get('grantDigest',''))
            entry=self.record(dict(event='BIRTH_INTENT',generation=generation,role=role),kind='BIRTH_INTENT',body=birth)
            self.births[role]=dict(scope=birth,intent=entry['sha256'],state='PLANNED')
    def _spawn_role(self,generation,role,args):
        body=dict(generation=generation,role=role,state='INTENT')
        self.record(body,lambda db,b=body:db.execute('INSERT INTO births VALUES(?,?,?,?)',(generation,role,'INTENT',canonical(b).decode())))
        birth=self.births[role];birth['state']='CREATING'
        pipe=self.factory(args,self.root/(role.lower()+'.stderr'));self.pipes[role]=pipe
        birth.update(child=pipe.child,state='SPAWNED');self.retained[birth['scope']['birthId']]=birth
        native=self.identity.process_identity(pipe.child);birth['process']=native
        nonce=secrets.token_hex(32);self.actors[role]=dict(pid=pipe.child.pid,instanceNonce=nonce)
        body=dict(generation=generation,role=role,state='SPAWNED',actor=self.actors[role])
        self.record(body,lambda db,b=body:db.execute('INSERT INTO births VALUES(?,?,?,?)',(generation,role,'SPAWNED',canonical(b).decode())))
        return pipe,native,nonce
    def prepare_source(self,generation,s_args,origin):
        """Own one idle Source during QUERY backoff; no frame or authority."""
        with self.lock:
            generation=str(generation);arguments=tuple(map(str,s_args))
            if (self._close_failure is not None or self.pipes or self._source_prepared is not None or self.journal is None
                    or not self._last_pair_exits or set(self._last_pair_exits)!={'PURCHASE_D','PURCHASE_SOURCE'}
                    or self._source_arguments!=arguments or self.current_origin!=origin
                    or not generation.isascii() or not generation.isdecimal()
                    or generation!=str(int(self.generation)+1) or int(generation)>9223372036854775807):
                raise RuntimeError('PIPE_OWNER_SOURCE_PREPARATION_SCOPE')
            self.frozen.update(e['body']['attemptId'] for e in self.journal.export_unsigned()['entries'] if e['kind']=='FROZEN')
            if origin['attempt'] in self.frozen:raise RuntimeError('PIPE_OWNER_FROZEN')
            for role in ('PURCHASE_D','PURCHASE_SOURCE'):
                birth=self.births.get(role,{})
                receipt=self._last_pair_exits[role]
                if (birth.get('state')!='EXITED' or not birth.get('identity') or not birth.get('child')
                        or birth['child'].poll() is None or not receipt.get('waitCompleted')
                        or receipt.get('pid')!=birth['child'].pid
                        or self.identity.process_identity(birth['child'])!=birth.get('process')):
                    raise RuntimeError('PIPE_OWNER_PREVIOUS_EXIT_REQUIRED')
            source=self.root/'source.db'
            if not source.is_file() or self.identity.database_identity(source)!=self.database_ids.get('PURCHASE_SOURCE'):
                raise RuntimeError('PIPE_OWNER_DATABASE_IDENTITY_CHANGED')
            self.generation=generation;self.actors={};self.births={};self.pair_ready=False;self._last_pair_exits=None
            self._source_prepared=dict(generation=generation,origin=digest(origin),arguments=digest(list(arguments)))
            self._anchor_origin(generation,origin);self._plan_births(generation,origin)
            pipe,native,_=self._spawn_role(generation,'PURCHASE_SOURCE',s_args)
            self.record(dict(event='SOURCE_PREPARED',generation=generation,process=native,sourceArgsSha256=digest(list(arguments)),businessFramesSent=0))
            return dict(state='SOURCE_PREPARED',generation=generation,process=native)
    def _open_pair(self,generation,fence,d_args,s_args,alive,origin,created,on_origin,pending):
        generation=str(generation);fence=str(fence)
        if self._close_failure is not None:raise RuntimeError('PIPE_OWNER_CLOSE_FAILED: '+self._close_failure)
        if origin['attempt'] in self.frozen and not pending:raise RuntimeError('PIPE_OWNER_FROZEN')
        prepared=self._source_prepared
        if prepared is not None:
            birth=self.births.get('PURCHASE_SOURCE',{});pipe=self.pipes.get('PURCHASE_SOURCE')
            if (pending or prepared!=dict(generation=generation,origin=digest(origin),arguments=digest(list(map(str,s_args))))
                    or generation!=self.generation or self.current_origin!=origin or set(self.pipes)!={'PURCHASE_SOURCE'}
                    or birth.get('state')!='SPAWNED' or pipe is None or pipe.child is not birth.get('child')
                    or self.retained.get(birth.get('scope',{}).get('birthId')) is not birth
                    or pipe.child.poll() is not None or self.identity.process_identity(pipe.child)!=birth.get('process')):
                raise RuntimeError('PIPE_OWNER_SOURCE_PREPARATION_SCOPE')
        elif self.pipes:
            if generation!=self.generation:raise RuntimeError('PIPE_OWNER_STILL_LIVE')
            if not self.pair_ready or set(self.pipes)!={'PURCHASE_D','PURCHASE_SOURCE'} or set(self.actors)!=set(self.pipes):raise RuntimeError('PIPE_OWNER_INCOMPLETE_BIRTH')
            return self.describe()
        if prepared is None:
            self.generation=generation;self.actors={};self.current_origin=json.loads(canonical(origin));self.births={}
        self.fence=fence;self.pair_ready=False;self._last_pair_exits=None
        if self.journal is None:
            authority=self.identity.authority(self.root)
            owner_origin=dict(version='purchase-parent-owner/1',ledgerId=self.ledger_id,ownerId=digest(self.owner_nonce),ownerProcess=self.identity.process_identity(),**authority)
            self.journal=OwnerJournal(self.path,owner_origin)
        # A new Python wrapper cannot silently reopen a persistently frozen scope.
        self.frozen.update(entry['body']['attemptId'] for entry in self.journal.export_unsigned()['entries'] if entry['kind']=='FROZEN')
        if origin['attempt'] in self.frozen and not pending:raise RuntimeError('PIPE_OWNER_FROZEN')
        if prepared is None:self._anchor_origin(generation,origin)
        if on_origin:on_origin(self)
        if prepared is None:self._plan_births(generation,origin)
        self._adopting_source=prepared is not None
        try:
            for role,args in [('PURCHASE_D',d_args),('PURCHASE_SOURCE',s_args)]:
                if not alive():raise RuntimeError('CONTROLLER_EXIT_DURING_BIRTH')
                source_genesis=(role=='PURCHASE_SOURCE' and generation=='1' and fence=='1' and not pending
                    and not (self.root/'source.db').exists() and 'PURCHASE_SOURCE' not in self.database_ids
                    and not any(v['scope']['role']=='PURCHASE_SOURCE' for v in self.retained.values()))
                if role=='PURCHASE_SOURCE' and prepared is not None:
                    pipe=self.pipes[role];birth=self.births[role];native=self.identity.process_identity(pipe.child)
                    if pipe.child.poll() is not None or native!=birth['process']:raise RuntimeError('PIPE_OWNER_PROCESS_IDENTITY_CHANGED')
                    nonce=self.actors[role]['instanceNonce']
                else:
                    pipe,native,nonce=self._spawn_role(generation,role,args);birth=self.births[role]
                if role=='PURCHASE_D':
                    self.d_ready=pipe.receive();nonce=self.d_ready['instanceNonce']
                elif source_genesis:
                    # The retained parent just created this process and its new
                    # database. The Source's existing genesis fence is already
                    # 1; this is initialization, not a recovered-fence advance.
                    initialized=self.transfer('SOURCE','call',dict(method='counts'))
                    path=self.root/'source.db'
                    if initialized!=dict(requests=0,orders=0,queries=0) or path.resolve().parent!=self.root.resolve():raise RuntimeError('PIPE_OWNER_INITIAL_SOURCE_REQUIRED')
                    initial_file=self.identity.database_identity(path)
                    with closing(sqlite3.connect(path.resolve().as_uri()+'?mode=ro',uri=True)) as db:
                        if db.execute('SELECT fence,closed FROM gate WHERE id=1').fetchone()!=(1,0):raise RuntimeError('PIPE_OWNER_INITIAL_SOURCE_REQUIRED')
                    if (not alive() or pipe.child.poll() is not None or self.identity.process_identity(pipe.child)!=native
                            or self.identity.database_identity(path)!=initial_file):raise RuntimeError('PIPE_OWNER_INITIAL_SOURCE_IDENTITY_CHANGED')
                    # CHECKPOINT is unsigned lifecycle evidence. The empty
                    # counts only synchronize initialization, never grant B
                    # first-send permission or prove an old request absent.
                    self.record(dict(event='INITIAL_SOURCE_ADMISSION',generation=generation,fence=fence,
                        processIdentity=native,databaseFileIdentity=initial_file))
                elif self.transfer('SOURCE','call',dict(method='advanceSenderFence',senderFence=fence))!={'senderFence':fence}:raise RuntimeError('PIPE_OWNER_SOURCE_FENCE')
                path=self.root/('d.db' if role=='PURCHASE_D' else 'source.db');file_id=self.identity.database_identity(path)
                if source_genesis and file_id!=initial_file:raise RuntimeError('PIPE_OWNER_DATABASE_IDENTITY_CHANGED')
                if role in self.database_ids and self.database_ids[role]!=file_id:raise RuntimeError('PIPE_OWNER_DATABASE_IDENTITY_CHANGED')
                self.database_ids[role]=file_id
                identity=dict(native,instanceNonce=nonce,databaseFileIdentity=file_id)
                actor=dict(pid=pipe.child.pid,instanceNonce=nonce);self.actors[role]=actor
                body=dict(generation=generation,role=role,state='CREATED',actor=actor)
                self.record(body,lambda db,b=body:db.execute('INSERT INTO births VALUES(?,?,?,?)',(generation,role,'CREATED',canonical(b).decode())),kind='CREATED',body=dict(birth['scope'],identity=identity))
                birth.update(identity=identity,database=path,state='CREATED')
                if created:created(role,self)
            if not alive():raise RuntimeError('CONTROLLER_EXIT_DURING_BIRTH')
        except BaseException:
            self.mark_not_created();raise
        finally:self._adopting_source=False
        self.pair_ready=True
        self._source_prepared=None
        self._source_arguments=tuple(map(str,s_args))
        return self.describe()
    def mark_not_created(self):
        for role,birth in self.births.items():
            if birth['state']!='PLANNED':continue
            body=dict(generation=self.generation,role=role,state='NOT_CREATED')
            self.record(body,lambda db,b=body,r=role:db.execute('INSERT INTO births VALUES(?,?,?,?)',(self.generation,r,'NOT_CREATED',canonical(b).decode())),kind='NOT_CREATED',body=dict(birth['scope'],neverCreated=True,creationIntentSha256=birth['intent']))
            birth['state']='NOT_CREATED'
    def describe(self):
        if self._source_prepared is not None:raise RuntimeError('PIPE_OWNER_PAIR_NOT_ADOPTED')
        return dict(actors=self.actors,dReady=self.d_ready,fence=self.fence,ledgerId=self.ledger_id,generation=self.generation)
    def pins(self):return {role:CreationPin(pipe.child) for role,pipe in self.pipes.items()}
    def transfer(self,role,operation,frame=None):
        with self.lock:return self._transfer(role,operation,frame)
    def authorized_io(self,channel,role,operation,frame=None):
        with self.lock:
            if getattr(self,'authorized_channel',None) is not channel:raise RuntimeError('FIRST_SEND_PARENT_CHANNEL_REQUIRED')
            return self._transfer(role,operation,frame,channel)
    def _transfer(self,role,operation,frame,authorization=None):
        role={'D':'PURCHASE_D','SOURCE':'PURCHASE_SOURCE'}.get(role)
        if self._source_prepared is not None and not (self._adopting_source and role=='PURCHASE_SOURCE'
                and self.births.get('PURCHASE_D',{}).get('state')=='CREATED' and operation=='call'
                and frame==dict(method='advanceSenderFence',senderFence=self.fence)):
            raise RuntimeError('PIPE_OWNER_PAIR_NOT_ADOPTED')
        origin=getattr(self,'current_origin',{})
        typed=authorization is not None and getattr(self,'authorized_channel',None) is authorization
        if origin.get('attempt') in self.frozen and not typed and operation!='receive' and (role!='PURCHASE_SOURCE' or (frame or {}).get('method') not in ('counts','advanceSenderFence')):raise RuntimeError('PIPE_OWNER_FROZEN')
        if role not in self.pipes or operation not in ('send','receive','call'):raise RuntimeError('PIPE_OWNER_RPC_SCOPE')
        pipe=self.pipes[role];grant=(frame or {}).get('grant',{});attempt=grant.get('attempt_id',grant.get('attemptId',origin.get('attempt')))
        method=(frame or {}).get('method','dispatch' if role=='PURCHASE_D' else 'UNKNOWN')
        possible=operation!='receive' and (role=='PURCHASE_D' or method not in ('counts','advanceSenderFence'))
        precheck=(role=='PURCHASE_D' and operation=='send' and isinstance(frame,dict) and set(frame)=={'grant','mapping'}
            and digest(frame['grant'])==origin.get('grantDigest') and digest(frame['mapping'])==origin.get('mappingDigest')
            and frame['grant'].get('attempt_id')==origin.get('attempt') and frame['grant'].get('subject_id')==origin.get('action')
            and frame['grant'].get('purpose')=='EXECUTE' and self.births['PURCHASE_D']['state']=='CREATED')
        if precheck:possible=False
        def forward(db):
            if possible and attempt is not None:
                db.execute('INSERT OR IGNORE INTO send_journal VALUES(?,?,?,?,?)',('t','d',attempt,digest(frame),'POSSIBLY_FORWARDED'))
        event=dict(event='PIPE_FORWARD' if operation!='receive' else 'PIPE_RECEIVE',generation=self.generation,role=role,operation=operation,frame=frame)
        body=dict(actionId=origin.get('action',''),attemptId=attempt,channel=role,method=method,frameSha256=digest(frame))
        if precheck:body.update(role=role,birthId=self.births[role]['scope']['birthId'],method='precheck',frame=frame)
        if typed:body['authorizationRef']=authorization.authorization['authorizationRef']
        self.record(event,forward,kind='D_PRECHECK' if precheck else 'PIPE_FORWARD' if operation!='receive' else 'CHECKPOINT',body=body)
        if operation=='send':pipe.send(frame);result=None
        elif operation=='receive':result=pipe.receive()
        else:result=pipe.call(frame)
        self.record(dict(event='PIPE_RESPONSE',generation=self.generation,role=role,operation=operation,response=result))
        return result
    def unforwarded(self,attempt):
        with self.lock,closing(sqlite3.connect(self.path)) as db:
            self.check(db)
            if self.journal:self.journal.read(db)
            return bool(db.execute('SELECT count(*) FROM origins WHERE attempt=?',(attempt,)).fetchone()[0] and not db.execute('SELECT count(*) FROM send_journal WHERE attempt_id=?',(attempt,)).fetchone()[0])
    def dead_roles(self):return [role for role,pipe in self.pipes.items() if pipe.child.poll() is not None]
    def close_and_wait(self):
        with self.lock:return self._close_and_wait()
    def _close_and_wait(self):
        receipts={};errors=[];unclosed={};self.pair_ready=False
        for role,pipe in reversed(list(self.pipes.items())):
            try:pipe.close()
            except BaseException as failure:
                errors.append(failure)
                try:
                    if pipe.child.poll() is None:pipe.child.kill()
                    pipe.child.wait(timeout=5)
                except BaseException as wait_failure:errors.append(wait_failure);unclosed[role]=pipe;continue
            try:
                pipe.child.wait(timeout=5);birth=self.births[role]
                if self.identity.process_identity(pipe.child)!=birth['process']:raise RuntimeError('PIPE_OWNER_PROCESS_IDENTITY_CHANGED')
                receipts[role]=dict(pid=pipe.child.pid,instanceNonce=self.actors[role]['instanceNonce'],waitCompleted=True)
                identity=birth.get('identity')
                self.record(dict(event='EXIT',generation=self.generation,role=role,receipt=receipts[role]),kind='EXITED' if identity else 'CHECKPOINT',body=dict(birth['scope'],identity=identity,waitCompleted=True))
                birth['state']='EXITED' if identity else 'UNRESOLVED_EXIT'
            except BaseException as failure:errors.append(failure)
        self.pipes=unclosed
        if errors:
            self._close_failure='; '.join(str(error) for error in errors)
            raise RuntimeError('PIPE_OWNER_CLOSE_FAILED: '+self._close_failure)
        self._source_prepared=None
        self._last_pair_exits=receipts if set(receipts)=={'PURCHASE_D','PURCHASE_SOURCE'} and all(b.get('state')=='EXITED' for b in self.births.values()) else None
        return receipts
    def export_unsigned(self):
        with self.lock,closing(sqlite3.connect(self.path)) as db:
            self.check(db)
            if self.journal is None:raise RuntimeError('PIPE_OWNER_HISTORY_REQUIRED')
            return self.journal.read(db)
    def freeze(self,attempt,grant_digest,checkpoint_digest):
        """Freeze the original opportunity and return evidence, never a send permission."""
        with self.lock:
            origin=getattr(self,'current_origin',{})
            if (attempt!=origin.get('attempt') or len(grant_digest)!=64 or len(checkpoint_digest)!=64
                or grant_digest!=origin.get('grantDigest') and (len(self.births)!=2 or any(v.get('boundGrant')!=grant_digest for v in self.births.values()))):raise RuntimeError('PIPE_OWNER_ORIGINAL_REQUIRED')
            if not self.unforwarded(attempt):raise RuntimeError('PIPE_OWNER_POSSIBLY_FORWARDED')
            journal=self.export_unsigned()
            for entry in journal['entries']:
                body=entry['body']
                if entry['kind']=='PIPE_FORWARD' and body.get('actionId')==origin['action'] and (body.get('channel')!='PURCHASE_SOURCE' or body.get('method') not in ('counts','advanceSenderFence')):raise RuntimeError('PIPE_OWNER_POSSIBLY_FORWARDED')
            actors={};not_created=[]
            for role,birth in self.births.items():
                if birth['state']=='NOT_CREATED':not_created.append(role);continue
                if birth['state']!='EXITED' or birth['child'].poll() is None:raise RuntimeError('PIPE_OWNER_EXIT_REQUIRED')
                if self.identity.process_identity(birth['child'])!=birth['process'] or self.identity.database_identity(birth['database'])!=birth['identity']['databaseFileIdentity']:raise RuntimeError('PIPE_OWNER_IDENTITY_CHANGED')
                actors[role]=birth['identity']
            if len(actors)+len(not_created)!=2:raise RuntimeError('PIPE_OWNER_HISTORY_REQUIRED')
            self.record(dict(event='FROZEN',attempt=attempt),kind='FROZEN',body=dict(actionId=origin['action'],attemptId=attempt,grantSha256=grant_digest,checkpointDigest=checkpoint_digest))
            self.frozen.add(attempt)
            return dict(journal=self.export_unsigned(),actors=actors,notCreated=sorted(not_created),birthIds={role:birth['scope']['birthId'] for role,birth in self.births.items()})
    def birth_records(self):
        with closing(sqlite3.connect(self.path)) as db:
            self.check(db)
            return [json.loads(v[0]) for v in db.execute("SELECT body FROM births b WHERE state='CREATED' OR NOT EXISTS(SELECT 1 FROM births c WHERE c.generation=b.generation AND c.role=b.role AND c.state='CREATED') ORDER BY rowid")]
