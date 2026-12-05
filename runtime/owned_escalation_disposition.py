"""Explicit original disposition and one separately signed cold continuation.

Neither entry opens SDK, Serving, EXECUTE, or QUERY. Existing native packets are
replayed byte for byte, preserving their original deadlines and versions.
"""
from contextlib import closing
from datetime import datetime, timezone, timedelta
from pathlib import Path
import hashlib
import json
import secrets
import sqlite3
import time

from kernel_client import canonical, ref, wire
from controller_recovery import restore_controller, close_controller
from controller_application import PurchaseOriginal
from hosted_risk_recovery import OriginalRpcJournal
from purchase_authority import write_new
from purchase_installation_pin import read_pinned_purchase_installation
from owned_escalation_claim import OwnedEscalationClaims
from owned_disposition_resume import (OwnedDispositionResumes, original_claim, resume_paths,
    original_cached_receipts, verify_original_native_commands, close_permit, closed_settlement, delivery_result)

CUTS = ('source-created', 'observe-committed', 'bill-PURCHASE-committed', 'bill-QUERY-committed', 'result-ready-before-delivery', 'actors-closed-before-delivery', 'delivery-ready-before-delivery')


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def _context(escalation_path):
    path = Path(escalation_path).resolve()
    escalation = json.loads(path.read_bytes())
    checkpoint = Path(escalation['checkpoint']).resolve()
    if sha(checkpoint) != escalation['checkpointSha256']:
        raise RuntimeError('MANUAL_ORIGINAL_CHECKPOINT_REQUIRED')
    saved = json.loads(checkpoint.read_bytes())
    if escalation['candidateManifestSha256'] != saved['candidateManifestSha256']:
        raise RuntimeError('MANUAL_ORIGINAL_CANDIDATE_REQUIRED')
    from installation_manifest import pinned_manifest
    pinned_manifest(saved['candidateManifest'],saved['candidateManifestSha256'])
    root = Path(saved['hostConfig']['managerRoot']).resolve()
    if path != root/'controller/bootstrap-supervisor/escalation.json':
        raise RuntimeError('MANUAL_ORIGINAL_OUTBOX_REQUIRED')
    profile = read_pinned_purchase_installation(root, saved['purchaseInstallationPin'], required=True)
    until = datetime.fromisoformat(escalation['originalDispositionNotAfter'].replace('Z','+00:00'))
    if datetime.now(timezone.utc) >= until:
        raise RuntimeError('MANUAL_ORIGINAL_WINDOW_EXPIRED')
    return path, escalation, checkpoint, saved, root, profile, until


def _automatic_stop(root, checkpoint, saved, escalation):
    from controller_restart_policy import RestartBudget
    budget = object.__new__(RestartBudget)
    budget.path = root/'controller/restart-policy.db'
    with closing(sqlite3.connect(budget.path.as_uri()+'?mode=ro', uri=True)) as db:
        budget.delays = tuple(json.loads(db.execute('SELECT body FROM policy WHERE id=1').fetchone()[0]))
        budget.scope = json.loads(db.execute('SELECT body FROM restart_scope WHERE id=1').fetchone()[0])
    head = budget.snapshot()
    if (budget.delays != (.2,1,5)
            or set(budget.scope) != {'checkpointRoot','candidateManifestSha256'}
            or Path(budget.scope['checkpointRoot']).resolve() != checkpoint.parent
            or budget.scope['candidateManifestSha256'] != saved['candidateManifestSha256']
            or head != escalation['restartPolicy'] or head != saved['recoveryPolicyAnchor']
            or head['allowedRestarts'] != 3 or head['deniedRequests'] != 1 or not head['stopped']):
        raise RuntimeError('MANUAL_ORIGINAL_AUTOMATIC_POLICY_REQUIRED')


def dispose_original(escalation_path, statement, signature, *, cut=None):
    if cut is not None and cut not in CUTS:
        raise ValueError('MANUAL_CUT_UNKNOWN')
    if cut=='actors-closed-before-delivery':raise ValueError('MANUAL_CLOSED_CUT_REQUIRES_RESUME_THREE')
    if cut=='delivery-ready-before-delivery':raise ValueError('MANUAL_DELIVERY_CUT_REQUIRES_RESUME_FOUR')
    path, escalation, checkpoint, saved, root, profile, until = _context(escalation_path)
    manual = root/'controller/owned-disposition'
    manual.mkdir(exist_ok=True)
    claims = OwnedEscalationClaims(manual/'claims.db', path, saved['hostConfig']['database'], profile['ownedEscalationClaim'])
    claim = claims.claim(statement, signature)
    _automatic_stop(root, checkpoint, saved, escalation)
    exits = json.loads((path.parent/('exits-'+str(saved['writerGeneration'])+'.json')).read_bytes())
    if (str(exits['writerGeneration']) != str(saved['writerGeneration'])
            or exits['controllerPid'] != saved['controllerPid'] or not exits['controllerWaitCompleted']
            or set(exits['actors']) != set(saved['runtimeActors'])
            or any(not v.get('waitCompleted') or any(v.get(k) != saved['runtimeActors'][r].get(k)
                   for k in ('pid','instanceNonce'))
                   or (saved['runtimeActors'][r].get('creationTime') is not None
                       and v.get('creationTime') != saved['runtimeActors'][r]['creationTime'])
                   for r,v in exits['actors'].items())):
        raise RuntimeError('MANUAL_ORIGINAL_ACTOR_EXITS_REQUIRED')
    write_new(manual/'start.json', dict(version='manual-original-start/1',
        claimSha256=hashlib.sha256(canonical(claim)).hexdigest(), checkpointSha256=sha(checkpoint),
        automaticRestarts=0, manualStarts=1))
    return _run(checkpoint, saved, root, profile, until, claim, cut=cut)


def resume_original(escalation_path, statement, signature, *, cut=None):
    if cut is not None and cut not in CUTS:
        raise ValueError('MANUAL_CUT_UNKNOWN')
    if cut=='actors-closed-before-delivery' and statement.get('sequence')!=3:
        raise ValueError('MANUAL_CLOSED_CUT_REQUIRES_RESUME_THREE')
    if cut=='delivery-ready-before-delivery' and statement.get('sequence') not in (4,5,6,7,8):
        raise ValueError('MANUAL_DELIVERY_CUT_REQUIRES_RESUME_FOUR_FIVE_OR_SIX')
    if statement.get('sequence',1)>=4 and cut is not None and cut!='delivery-ready-before-delivery':
        raise ValueError('CLOSED_ORIGINAL_DELIVERY_ONLY')
    path, escalation, checkpoint, saved, root, profile, until = _context(escalation_path)
    manual = root/'controller/owned-disposition'
    if (cut=='delivery-ready-before-delivery' and statement.get('sequence')==5
            and profile['ownedEscalationClaim'].get('resumeChain') not in (
                {'version':'owned-original-resume/6','maxExplicitResumes':6},
                {'version':'owned-original-resume/7','maxExplicitResumes':7},
                {'version':'owned-original-resume/8','maxExplicitResumes':8},
                {'version':'owned-original-resume/9','maxExplicitResumes':9})):
        raise ValueError('FIFTH_DELIVERY_CUT_REQUIRES_PINNED_SIXTH_CHAIN')
    if (cut=='delivery-ready-before-delivery' and statement.get('sequence')==6
            and profile['ownedEscalationClaim'].get('resumeChain') not in (
                {'version':'owned-original-resume/7','maxExplicitResumes':7},
                {'version':'owned-original-resume/8','maxExplicitResumes':8},
                {'version':'owned-original-resume/9','maxExplicitResumes':9})):
        raise ValueError('SIXTH_DELIVERY_CUT_REQUIRES_PINNED_SEVENTH_CHAIN')
    if (cut=='delivery-ready-before-delivery' and statement.get('sequence')==7
            and profile['ownedEscalationClaim'].get('resumeChain') not in ({'version':'owned-original-resume/8','maxExplicitResumes':8},{'version':'owned-original-resume/9','maxExplicitResumes':9})):
        raise ValueError('SEVENTH_DELIVERY_CUT_REQUIRES_PINNED_EIGHTH_CHAIN')
    if (cut=='delivery-ready-before-delivery' and statement.get('sequence')==8
            and profile['ownedEscalationClaim'].get('resumeChain')!={'version':'owned-original-resume/9','maxExplicitResumes':9}):
        raise ValueError('EIGHTH_DELIVERY_CUT_REQUIRES_PINNED_NINTH_CHAIN')
    authorization = OwnedDispositionResumes(manual/'resumes.db', root, profile['ownedEscalationClaim']).accept(statement, signature)
    sequence=authorization['explicitResumes']
    paths=resume_paths(manual,sequence)
    paths['root'].mkdir(parents=True,exist_ok=True)
    # An idempotent receipt read is never a second launch opportunity.
    start=dict(version='manual-original-resume-start/'+str(sequence),
        resumeReceiptSha256=hashlib.sha256(canonical(authorization)).hexdigest(),
        explicitResumes=sequence, automaticRestarts=0, manualStarts=1)
    if sequence>1:start['sequence']=sequence
    write_new(paths['start'],start)
    if sequence>=4:return _deliver_closed_original(manual,authorization,until,cut=cut)
    _, claim = original_claim(root, profile['ownedEscalationClaim'])
    return _run(checkpoint, saved, root, profile, until, claim, cut=cut, resume=authorization)


def _deliver_closed_original(manual, authorization, until, *, cut=None):
    """No B transport or Source/SDK process is opened by a delivery entry."""
    from purchase_owner_journal import NativeIdentityProvider
    sequence=authorization['explicitResumes'];paths=resume_paths(manual,sequence)
    closed,settlement,anchor=closed_settlement(manual,authorization)
    if datetime.now(timezone.utc)>=until:raise RuntimeError('MANUAL_ORIGINAL_WINDOW_EXPIRED')
    identity=dict(NativeIdentityProvider().process_identity(),instanceNonce=secrets.token_hex(16))
    session=dict(version='manual-original-delivery-session/1',deliveryMode='ORIGINAL_CLOSED_RESULT_ONLY',
        resumeSequence=sequence,resumeReceiptSha256=hashlib.sha256(canonical(authorization)).hexdigest(),resumeStartSha256=sha(paths['start']),
        originalActorLifecycle='CREATED_THEN_EXITED',originalSessionSha256=anchor['statement']['previousSessionSha256'],
        originalActualExitsSha256=anchor['statement']['previousActualExitsSha256'],settlementWriterGeneration=closed['writerGeneration'],
        credentialScopeDigest=settlement['credentialScopeDigest'],credentialNotAfter=settlement['credentialNotAfter'],actors=dict(manualController=identity),
        newWriterProcesses=0,newSourceProcesses=0)
    write_new(paths['delivery'],session)
    result=delivery_result(closed,authorization,sha(paths['delivery']))
    if datetime.now(timezone.utc)>=until:raise RuntimeError('MANUAL_ORIGINAL_WINDOW_EXPIRED')
    if cut=='delivery-ready-before-delivery':
        if original_cached_receipts(manual/'commands.db')!=result['receipts']:raise RuntimeError('ORIGINAL_RECEIPTS_NOT_ALL_CACHED')
        verify_original_native_commands(manual/'commands.db',manual.parent.parent/'authority/b.db')
        _pause_delivery(manual,paths,result)
    write_new(manual/'result.json',result)
    return result


def _pause_delivery(manual, paths, result):
    write_new(paths['delivery_prepared'],result)
    ready=dict(version='manual-original-delivery-cut/1',cut='delivery-ready-before-delivery',sessionSha256=sha(paths['delivery']),
        preparedResultSha256=sha(paths['delivery_prepared']),deliveryMode='ORIGINAL_CLOSED_RESULT_ONLY',
        originalActorLifecycle='CREATED_THEN_EXITED',settlementActualExitsSha256=result['actualExitsSha256'],
        manualStillLive=True,resultWritten=False,newWriterProcesses=0,newSourceProcesses=0)
    write_new(paths['cut'],ready)
    while True:time.sleep(.1)


def _preclose(manual, session_path, result, until, sequence):
    paths=resume_paths(manual,sequence);session=json.loads(session_path.read_bytes())
    value=dict(version='manual-original-preclose/1',cut='actors-closed-before-delivery',sessionSha256=sha(session_path),
        closeNonce=secrets.token_hex(32),preparedPayloadSha256=hashlib.sha256(canonical(result)).hexdigest(),
        allOriginalReceiptsCached=True,resultWritten=False,actorLifecycle='CREATED_LIVE')
    write_new(paths['preclose'],value)
    while True:
        if datetime.now(timezone.utc)>=until:raise RuntimeError('MANUAL_ORIGINAL_WINDOW_EXPIRED')
        try:permit=json.loads(paths['permit'].read_bytes())
        except (FileNotFoundError,json.JSONDecodeError):
            time.sleep(.05);continue
        if permit!=close_permit(value,session):raise RuntimeError('ORIGINAL_PREPIN_CLOSE_PERMIT_REQUIRED')
        break


def _pause_closed(manual, session_path, result, sequence):
    paths=resume_paths(manual,sequence)
    write_new(paths['closed'],result)
    value=dict(version='manual-original-closed-cut/1',cut='actors-closed-before-delivery',sessionSha256=sha(session_path),
        precloseSha256=sha(paths['preclose']),closePermitSha256=sha(paths['permit']),actualExitsSha256=sha(paths['actual']),
        preparedResultSha256=sha(paths['closed']),allOriginalReceiptsCached=True,resultWritten=False,
        actorLifecycle='CREATED_THEN_EXITED',manualStillLive=True,childrenExitedNormally=True)
    write_new(paths['cut'],value)
    while True:time.sleep(.1)


def _pause(manual, session_path, cut, *, resumed=False, sequence=1, native_receipt=None, prepared_result=None):
    # The outer collector pins all creation identities while this process is
    # alive, then kills and waits its original Popen. Never self-exit first.
    marker = resume_paths(manual,sequence)['cut'] if resumed else manual/'manual-cut-ready.json'
    value = dict(version='manual-original-cut/1', cut=cut, sessionSha256=sha(session_path),
        nativeReceiptSha256=None if native_receipt is None else hashlib.sha256(canonical(native_receipt)).hexdigest(),
        nativeReceiptCached=False if native_receipt is not None else None)
    if prepared_result is not None:
        prepared=resume_paths(manual,sequence)['prepared'] if resumed else manual/'manual-prepared-result.json'
        write_new(prepared,prepared_result)
        value.update(preparedResultSha256=sha(prepared),allOriginalReceiptsCached=True,resultWritten=False)
    write_new(marker, value)
    while True:
        time.sleep(.1)


def _session(manual, saved, profile, kernel, source, claim, domain, resumed, sequence=1):
    from purchase_owner_journal import NativeIdentityProvider
    identity = NativeIdentityProvider()
    actors = dict(manualController=identity.process_identity(), WRITER=identity.process_identity(kernel.process),
        SOURCE=identity.process_identity(source.child))
    for actor in actors.values():
        actor['instanceNonce'] = secrets.token_hex(16)
    # The schema records only the Source physically launched by this entry.
    config_path = manual.parent.parent/'authority/credentials.json'
    scope = saved.get('credentialScopeDigest')
    until = profile.get('credentialExpiry')
    if config_path.exists():
        from controller_recovery import credential_scope_digest
        config = json.loads(config_path.read_bytes())
        scope = credential_scope_digest(config)
        until = min(c['not_after'] for c in config['credentials'])
    session = dict(version='manual-original-session/1', claimSha256=hashlib.sha256(canonical(claim)).hexdigest(),
        startSha256=sha(manual/'start.json'), checkpointSha256=json.loads((manual/'start.json').read_bytes())['checkpointSha256'],
        candidateManifestSha256=saved['candidateManifestSha256'], writerGeneration=str(domain['writerGeneration']),
        credentialScopeDigest=scope, credentialNotAfter=until, actors=actors,
        sourceCreationState='CREATED', sourceLaunches=[actors['SOURCE']])
    if resumed and sequence>1:
        paths=resume_paths(manual,sequence)
        session.update(resumeSequence=sequence,resumeStartSha256=sha(paths['start']),
            resumeReceiptSha256=json.loads(paths['start'].read_bytes())['resumeReceiptSha256'])
    path = resume_paths(manual,sequence)['session'] if resumed else manual/'manual-session.json'
    write_new(path, session)
    return path


def _run(checkpoint, saved, root, profile, until, claim, *, cut=None, resume=None):
    manual = root/'controller/owned-disposition'
    policy, policy_before = root/'controller/restart-policy.db', sha(root/'controller/restart-policy.db')
    manager = source = None
    source_exit = result = None
    resumed = resume is not None
    sequence=resume['explicitResumes'] if resumed else 0
    try:
        manager,candidate,config,restored = restore_controller(checkpoint)
        kernel = manager.kernel
        domain = kernel.rpc('operator','domain')
        if domain['mode'] != 'RECOVERY_ONLY':
            raise RuntimeError('MANUAL_RECOVERY_ONLY_REQUIRED')
        if resumed and int(domain['writerGeneration']) <= int(resume['statement']['writerGeneration']):
            raise RuntimeError('MANUAL_RESUME_FRESH_WRITER_REQUIRED')
        with closing(sqlite3.connect((root/'controller/purchase/service.db').as_uri()+'?mode=ro',uri=True)) as db:
            entries = {n:json.loads(v) for n,v in db.execute('SELECT name,body FROM controller_intent')}
        mapping,query = entries['mapping'],entries['original-query']
        original = dict(action='p-action',attempt=query['attempt'],account='synthetic-account',
            d=str(root/'controller/purchase/d.db'),source=str(root/'controller/purchase/source.db'),
            bills=[dict(dimension='PURCHASE',original='p-'+mapping['businessKey']),dict(dimension='QUERY',original=query['task'])])
        reader = PurchaseOriginal(root,original,authority=kernel.database)
        observation = reader.readback()
        if observation is None:
            raise RuntimeError('MANUAL_ORIGINAL_QUERY_RESULT_REQUIRED')
        from purchase_source_installation import purchase_source_args
        from purchase_service import OwnedPipe
        source_log=resume_paths(manual,sequence)['root']/'source.stderr' if sequence>1 else manual/('resume-source.stderr' if resumed else 'source.stderr')
        source = OwnedPipe(purchase_source_args(Path(saved['candidateManifest']),candidate,
            saved['candidateManifestSha256'],root,profile),source_log)
        session = _session(manual, saved, profile, kernel, source, claim, domain, resumed, sequence=sequence)
        receipts=[]
        def delegate(role, method, args=None, witnesses=None):
            receipt = kernel.rpc(role,method,args,witnesses)
            request = (args or {}).get('command',{}).get('requestId','')
            if (cut is not None and cut.endswith('-committed') and method=='submit'
                    and request=='manual-original-'+cut[:-len('-committed')]
                    and receipt.get('status')=='COMMITTED'):
                _pause(manual,session,cut,resumed=resumed,sequence=sequence,native_receipt=receipt)
            return receipt
        rpc = OriginalRpcJournal(manual/'commands.db',delegate)
        if cut=='source-created':
            _pause(manual,session,cut,resumed=resumed,sequence=sequence)
        def submit(name,kind,payload,witnesses):
            if datetime.now(timezone.utc)>=until:
                raise RuntimeError('MANUAL_ORIGINAL_WINDOW_EXPIRED')
            key='command:logical:purchase-owner:manual-original-'+name
            if rpc.known(key):
                with closing(sqlite3.connect((manual/'commands.db').as_uri()+'?mode=ro',uri=True)) as journal:
                    packet=json.loads(journal.execute('SELECT packet FROM native_rpc WHERE identity=?',(key,)).fetchone()[0])
                if (len(packet)!=4 or packet[:2]!=['logical:purchase-owner','submit']
                        or packet[2].get('command',{}).get('requestId')!='manual-original-'+name
                        or packet[2]['command'].get('payloadType')!=kind
                        or packet[2]['command'].get('payload')!=payload or packet[3]!=witnesses):
                    raise RuntimeError('MANUAL_ORIGINAL_PACKET_SCOPE_REQUIRED')
                receipt=rpc.replay(key)
            else:
                end=min(datetime.now(timezone.utc)+timedelta(seconds=10),until)
                current=kernel.rpc('logical:purchase-owner','domain')
                command=wire('manual-original-'+name,kind,payload,
                    dict(domain=dict(ref=ref('d'),revision=current['revision'])),
                    end.strftime('%Y-%m-%dT%H:%M:%S.%f')[:-3]+'Z')
                receipt=rpc.rpc('logical:purchase-owner','submit',dict(command=command),witnesses)
            receipts.append(receipt)
            if receipt['status']!='COMMITTED':
                raise RuntimeError('MANUAL_ORIGINAL_DISPOSITION_REJECTED:'+str(receipt))
            return receipt['result']
        observed=submit('observe','ObserveEffect',dict(actionRef=ref('p-action'),attemptRef=ref(query['attempt']),
            sourceObservationRef=ref(observation['observationId'])),{'source':{observation['observationId']:observation}})
        if observed.get('effectKnowledge')!='CONFIRMED':
            raise RuntimeError('MANUAL_ORIGINAL_EFFECT_NOT_CONFIRMED')
        bills=[]
        signed_billing=None
        if 'billingInstallation' in profile:
            from owned_signed_billing import OwnedSignedBilling
            signed_billing=OwnedSignedBilling(root,profile,saved['purchaseInstallationPin'],kernel.database,source,submit,not_after=until)
        for item in original['bills']:
            if signed_billing is not None:
                value=signed_billing.settle(item['dimension'],item['original'])
                bills.append(value['bill'])
                continue
            bill=reader.bill(item['dimension'],item['original'])
            if bill is None:
                source.call(dict(method='bill',dimension=item['dimension'],original=item['original']))
                bill=reader.bill(item['dimension'],item['original'])
            if bill is None:
                raise RuntimeError('MANUAL_FINAL_ORIGINAL_BILL_REQUIRED')
            dimension,record=item['dimension'],bill['recordId']
            reservation='p-action:PURCHASE:TEST_CNY_FEN' if dimension=='PURCHASE' else query['task']
            usage=dict(meterAuthority=ref('s2-source-meter'),accountRef=ref('synthetic-account'),
                resourceDimension=dimension,unit='TEST_CNY_FEN' if dimension=='PURCHASE' else 'TEST_QUERY_UNITS',
                billableInvocationRef=ref(reservation),streamId=item['original'],recordId=record,
                revision=bill['revision'],mode='CUMULATIVE',amount=bill['amount'],finalFlag=bill['final'],evidenceRef=ref(record))
            submit('bill-'+dimension,'RecordUsage',usage,{'meters':{record:usage}})
            bills.append(bill)
        with closing(sqlite3.connect(Path(kernel.database).resolve().as_uri()+'?mode=ro',uri=True)) as db:
            allocations=db.execute("SELECT dimension,approved,charged,outstanding FROM allocations WHERE work_id='p' ORDER BY dimension").fetchall()
        if allocations != [('PURCHASE',24,21,0),('QUERY',4,2,0)]:
            raise RuntimeError('MANUAL_ORIGINAL_FEES_UNSETTLED')
        result=dict(version='manual-original-disposition/1',state='ORIGINAL_EFFECT_AND_FEES_SETTLED',
            claim=claim,writerGeneration=domain['writerGeneration'],mode=domain['mode'],sourceReadback=reader.provenance,
            bills=bills,receipts=receipts,allocations=[list(v) for v in allocations],automaticRestarts=0,
            manualStarts=1,explicitResumes=sequence,newExecuteOrQuery=0,p5='NOT_ATTEMPTED')
        if resumed:
            result['resumeAuthorization']=resume
        if cut in ('result-ready-before-delivery','actors-closed-before-delivery'):
            if datetime.now(timezone.utc)>=until:raise RuntimeError('MANUAL_ORIGINAL_WINDOW_EXPIRED')
            if source.child.poll() is not None or kernel.process.poll() is not None:
                raise RuntimeError('MANUAL_RESULT_CUT_ACTORS_NOT_LIVE')
            if original_cached_receipts(manual/'commands.db')!=receipts:
                raise RuntimeError('ORIGINAL_RECEIPTS_NOT_ALL_CACHED')
            verify_original_native_commands(manual/'commands.db',kernel.database)
            if cut=='result-ready-before-delivery':
                _pause(manual,session,cut,resumed=resumed,sequence=sequence,prepared_result=result)
            else:
                _preclose(manual,session,result,until,sequence)
    finally:
        from purchase_owner_journal import NativeIdentityProvider
        source_close_error=None
        if source is not None:
            try:
                source.close()
            except BaseException as error:
                source_close_error=error
            source_exit=dict(NativeIdentityProvider().process_identity(source.child),
                originalPopenWaitCompleted=source.child.poll() is not None,exitCode=source.child.returncode)
        if manager is not None:
            close_controller(manager)
            process=manager.kernel.process
            writer_exit=dict(NativeIdentityProvider().process_identity(process),
                originalPopenWaitCompleted=process.poll() is not None,exitCode=process.returncode)
            exits_path=resume_paths(manual,sequence)['actual'] if resumed else manual/'actual-exits.json'
            write_new(exits_path,dict(writer=writer_exit,source=source_exit))
            if (not writer_exit['originalPopenWaitCompleted'] or writer_exit['exitCode']!=0
                    or (source_exit is not None and (not source_exit['originalPopenWaitCompleted'] or source_exit['exitCode']!=0))):
                raise RuntimeError('MANUAL_ORIGINAL_ACTOR_CLOSE_REQUIRED')
        if sha(policy)!=policy_before:
            raise RuntimeError('MANUAL_CHANGED_AUTOMATIC_RESTART_BUDGET')
        if source_close_error is not None:
            raise source_close_error
    result['actualExitsSha256']=sha(exits_path)
    if cut=='actors-closed-before-delivery':
        if datetime.now(timezone.utc)>=until:raise RuntimeError('MANUAL_ORIGINAL_WINDOW_EXPIRED')
        _pause_closed(manual,session,result,sequence)
    write_new(manual/'result.json',result)
    return result
