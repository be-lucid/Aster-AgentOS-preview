"""Normal P durable readback. Disk state never recreates a lost IO grant."""
from contextlib import closing
from datetime import datetime,timezone
from pathlib import Path
import json,sqlite3


def resume_unstarted(service):
    s=service;j=s.journal
    if any(j.get(key) is not None for key in ('sdk-start-intent','sdk-started','mapping','send-intent')):return False
    # A closed native prepare owner is not a live start opportunity. The
    # original R/P qualified continuation remains a separate declaration.
    if j.get('sdk-prepared') is not None or j.get('normal-prepare-intent') is not None:return False
    if datetime.fromisoformat(s.deadline.replace('Z','+00:00'))<=datetime.now(timezone.utc):
        s.status=dict(state='P_WAIT_ORIGINAL_DEADLINE',deadline=s.deadline,newSendAllowed=False);return False
    bound=j.get('bound')
    if bound is not None:
        with closing(sqlite3.connect(Path(s.manager.kernel.database).resolve().as_uri()+'?mode=ro',uri=True)) as db:
            row=db.execute("SELECT work_id,admission,desired_mode,prepare_dispatch FROM run_bindings WHERE tenant_id='t' AND domain_id='d' AND binding_id='p-run:0'").fetchone()
        if row is None or row[0]!='p' or row[1]=='RETIRED' or row[2]=='STOP' or row[3]!=bound['prepareDispatchId']:return False
    # The normal owner may now perform the original first prepare. This
    # readback itself cannot claim/start or send EXEC.
    s.recovery_held=False
    return True


def failed_original_ready(s):
    """Original effect and bills can survive an actually FAILED SDK.

    This permits an independent P5 decision; it never grants another SDK,
    EXEC or QUERY, and never changes the failed run into FINISHED.
    """
    from purchase_service import h
    from purchase_first_send_delivery import final_usage,original_query
    try:
        j=s.journal;failed=j.get('sdk-failed-exit');started=j.get('sdk-started');effect=j.get('effect');bill=j.get('settled');mapping=j.get('mapping')
        if not all((failed,started,effect,bill,mapping)) or j.get('sdk-exited') is not None:return False
        receipt=failed['receipt'];head=failed['head'];identity=dict(pid=str(started['pid']),creationTime=started['creationTime'])
        if (int(started['pid'])<=0 or str(receipt['pid'])!=identity['pid'] or receipt['creationTime']!=identity['creationTime']
                or receipt.get('state') not in ('EXITED','FAILED') or receipt.get('jobZeroActive') is not True
                or receipt.get('cleanupComplete') is not True or receipt.get('activeProcesses')!=0
                or any(head.get(k)!=v for k,v in dict(observation='EXITED',result='FAILED',slotState='RELEASED').items())):return False
        if any(j.get(key) is None for key in ('sdk-loaded','sdk-candidate','sdk-barrier')):return False
        if s.workflow.confirmed_effect() is None:return False
        now=datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%S.%f')[:-3]+'Z'
        if now>=s.deadline:return False
        observed=effect['observation'];raw=observed['rawResponse'];query_effect=observed['purpose']=='QUERY'
        if (raw.get('knowledge')!='CONFIRMED' or raw.get('businessKey')!=mapping['businessKey']
                or raw.get('parametersDigest')!=h(mapping['parameters']) or effect['requestId']!='p-'+mapping['businessKey']):return False
        with closing(sqlite3.connect(Path(s.manager.kernel.database).resolve().as_uri()+'?mode=ro',uri=True)) as db:
            db.execute('BEGIN')
            work=db.execute("SELECT w.owner,w.commitment,c.body FROM work_items w JOIN work_contracts c ON c.tenant_id=w.tenant_id AND c.domain_id=w.domain_id AND c.work_id=w.work_id AND c.revision=w.contract_revision WHERE w.tenant_id='t' AND w.domain_id='d' AND w.work_id='p'").fetchone()
            if work is None or work[:2]!=('purchase-owner','ACCEPTED') or json.loads(work[2])['deadline']!=s.deadline:return False
            run=db.execute("SELECT h.result,h.slot_state,h.body FROM runtime_run_heads h WHERE tenant_id='t' AND domain_id='d' AND binding_id='p-run:0'").fetchone()
            if run is None or run[:2]!=('FAILED','RELEASED') or json.loads(run[2])['processIdentity']!=identity:return False
            attempt=db.execute("SELECT send_grant FROM attempts WHERE tenant_id='t' AND domain_id='d' AND attempt_id='p-execute'").fetchone()
            original_grant=json.loads(attempt[0])
            adopted=db.execute("SELECT body FROM source_observations WHERE tenant_id='t' AND domain_id='d' AND observation_id=?",(observed['observationId'],)).fetchone()
            if adopted is None or json.loads(adopted[0])!=observed:return False
            if db.execute("SELECT dimension,approved,charged,outstanding FROM allocations WHERE tenant_id='t' AND domain_id='d' AND work_id='p' ORDER BY dimension").fetchall()!=[('PURCHASE',24,21,0),('QUERY',4,2 if query_effect else 0,0)]:return False
            if not final_usage(db,'PURCHASE',effect['requestId'],bill):return False
            query=original_query(s,db,effect,mapping) if query_effect else None
            if query_effect and query is None:return False
        with closing(sqlite3.connect((s.root/'d.db').resolve().as_uri()+'?mode=ro',uri=True)) as db:
            sent=db.execute("SELECT state,fingerprint FROM send_journal WHERE tenant='t' AND domain='d' AND attempt_id='p-execute'").fetchone()
            if sent!=('SEND_STARTED',h(original_grant)):return False
            spool=db.execute("SELECT body FROM observation_spool WHERE tenant='t' AND domain='d' AND attempt_id=? AND observation_id=?",(observed['attemptId'],observed['observationId'])).fetchone()
            if spool is None or json.loads(spool[0])!=observed:return False
        with closing(sqlite3.connect((s.root/'source.db').resolve().as_uri()+'?mode=ro',uri=True)) as db:
            actual=db.execute('SELECT receipt FROM requests WHERE request_id=?',(effect['requestId'],)).fetchone()
            order=db.execute('SELECT amount FROM orders WHERE request_id=?',(effect['requestId'],)).fetchone()
            original_bill=db.execute("SELECT body FROM s2_bills WHERE dimension='PURCHASE' AND original=?",(effect['requestId'],)).fetchone()
            history=db.execute("SELECT body FROM s2_bill_history WHERE dimension='PURCHASE' AND original=? AND revision=?",(effect['requestId'],bill['revision'])).fetchone()
        if (actual is None or order!=('21',) or original_bill is None or history is None
                or json.loads(original_bill[0])!=bill or json.loads(history[0])!=bill
                or any(raw.get(k)!=v for k,v in json.loads(actual[0]).items())
                or bill.get('dimension')!='PURCHASE' or bill.get('original')!=effect['requestId'] or bill.get('final') is not True or bill.get('amount')!='21'):return False
        return True
    except (KeyError,TypeError,ValueError,AttributeError,OSError,sqlite3.Error,RuntimeError):return False


def resume_consumed(s):
    from purchase_service import original_scope,h,P,ROOT
    from controller_application import PurchaseOriginal
    from services_purchase_io import OriginalPurchasePipe,PendingPurchaseFrame
    from kernel_client import ref
    j=s.journal;failed=j.get('sdk-failed-exit')
    if failed is None or j.get('send-intent') is None:return False
    original=dict(action='p-action',attempt='p-execute',account='synthetic-account',d=str(s.root/'d.db'),source=str(s.root/'source.db'),bills=[])
    reader=PurchaseOriginal(original_scope(s.manager),original,authority=s.manager.kernel.database)
    query=j.get('original-query')
    worker=getattr(s,'normal_query_worker',None)
    if worker is not None and worker.is_alive():return False
    if query is not None:
        from purchase_query import PurchaseOriginalQuery
        if not PurchaseOriginalQuery(s).observe(query):return False
        observation=j.get('effect')['observation']
    else:observation=reader.observation()
    # No synchronous query and no new EXEC here. Missing evidence retains the
    # original 24 exposure for the declared recovery owner.
    if observation is None or observation.get('rawResponse',{}).get('knowledge')!='CONFIRMED':
        if s.phase=='SOURCE' and worker is None:start_original_query(s)
        return False
    if query is None and not s.recover_effect():return False
    if s.workflow.confirmed_effect() is None:return False
    effect=j.get('effect');bill=reader.bill('PURCHASE',effect['requestId'])
    if bill is None:
        exited=j.get('normal-source-exit')
        if exited is None or exited.get('waitCompleted') is not True:return False
        if s.source is None:
            image=Path(s.profile['image'])
            s.source=OriginalPurchasePipe([image/'python/python.exe','-I','-B',ROOT/'tools/v40_s2_source.py',s.root/'source.db','purchase',ROOT/'contracts/v40-reference/scenarios.json'],s.root/'source-recovery.stderr',max_frames=16)
        # Source's deterministic original bill row is checked before every
        # write. If a prior response was lost, that row ends the operation.
        s.source.send_original('recover-original-bill',dict(method='bill',dimension='PURCHASE',original=effect['requestId']))
        try:bill=s.source.read_original('recover-original-bill')
        except PendingPurchaseFrame:return False
        if reader.bill('PURCHASE',effect['requestId'])!=bill:raise RuntimeError('P_RECOVERY_BILL_READBACK_REQUIRED')
    if bill.get('amount')!='21' or bill.get('final') is not True:raise RuntimeError('P_RECOVERY_FINAL_ORIGINAL_BILL_REQUIRED')
    record=bill['recordId'];usage=dict(meterAuthority=ref('s2-source-meter'),accountRef=ref('synthetic-account'),resourceDimension='PURCHASE',unit='TEST_CNY_FEN',billableInvocationRef=ref('p-action:PURCHASE:TEST_CNY_FEN'),streamId=effect['requestId'],recordId=record,revision=bill['revision'],mode='CUMULATIVE',amount=bill['amount'],finalFlag=True,evidenceRef=ref(record))
    s.command(P,'bill-'+h(usage),'RecordUsage',usage,witnesses={'meters':{record:usage}});j.put('settled',bill)
    if not failed_original_ready(s):return False
    j.put('normal-recovery-disposition',dict(kind='ORIGINAL_EFFECT_AFTER_FAILED_SDK',binding='p-run:0',sdkResult='FAILED',
        originalDeadline=s.deadline,requestId=effect['requestId'],billRecordId=bill['recordId'],newSdkStarted=False,newExecuteSent=False))
    s.recovery_held=False
    if s.phase!='DELIVERY':s.move('SDK_EFFECT')
    return True


def start_original_query(s):
    """Own one existing R/P paid recovery operation outside the Services loop."""
    from threading import Thread
    from purchase_query import PurchaseOriginalQuery
    from purchase_service import ROOT
    from services_purchase_io import OriginalPurchasePipe
    j=s.journal
    if j.get('original-query') is not None or j.get('normal-query-worker-intent') is not None:return
    if any(not (j.get('normal-'+name+'-exit') or {}).get('waitCompleted') for name in ('d','source')):return
    with closing(sqlite3.connect((s.root/'d.db').resolve().as_uri()+'?mode=ro',uri=True)) as db:
        if db.execute("SELECT state FROM send_journal WHERE tenant='t' AND domain='d' AND attempt_id='p-execute'").fetchone()!=('SEND_STARTED',):return
    # Persist the launch before creating the worker; a lost launch grants no
    # second operation. Existing query intent takes the readback path above.
    j.put('normal-query-worker-intent',dict(action='p-action',attempt='p-execute',originalDeadline=s.deadline))
    def run():
        try:
            fence=json.loads(Path(s.manager.kernel.config).read_bytes())['sender_fence'];image=Path(s.profile['image'])
            if s.d is None:
                s.d=OriginalPurchasePipe([ROOT/'target/debug/egress-process-fixture.exe',s.root/'d.db',fence,'OWNED_OLD_PROCESS_EXITED_OR_FRESH'],s.root/'d-recovery.stderr',max_frames=16)
                j.put('normal-query-d-ready',s.d.receive())
            if s.source is None:s.source=OriginalPurchasePipe([image/'python/python.exe','-I','-B',ROOT/'tools/v40_s2_source.py',s.root/'source.db','purchase',ROOT/'contracts/v40-reference/scenarios.json'],s.root/'source-recovery.stderr',max_frames=16)
            result=PurchaseOriginalQuery(s).tick()
            j.put('normal-query-worker-result',dict(confirmed=result,originalQuery=j.get('original-query')))
        except Exception as error:
            j.put('normal-query-worker-error',dict(type=type(error).__name__,detail=str(error)))
    s.normal_query_worker=Thread(target=run,name='normal-p-original-query',daemon=True)
    s.normal_query_worker.start()


def qualified_channels(manager):
    """Attach the current independent C's actors; never mint another D lease."""
    from kernel_client import canonical
    from hashlib import sha256
    channels=getattr(manager.kernel,'services_purchase_channels',None)
    if channels is None:return None
    root=Path(manager.root).resolve()/'controller/purchase';kernel=manager.kernel
    if Path(channels['root']).resolve()!=root:raise RuntimeError('P_CURRENT_CHANNEL_SCOPE')
    if any(channels[name].child.poll() is not None for name in ('d','source')):raise RuntimeError('P_CURRENT_CHANNEL_ACTOR_EXITED')
    domain=kernel.rpc('operator','domain');config=json.loads(Path(kernel.config).read_bytes())
    if (domain['mode']!='SERVING' or domain['writerGeneration']!=channels['generation']
            or int(config['sender_fence'])!=int(channels['fence'])):raise RuntimeError('P_CURRENT_CHANNEL_GENERATION')
    declaration=config['qualification_proofs'][channels['proofRef']]
    for name,file in (('PURCHASE_D','d.db'),('PURCHASE_SOURCE','source.db')):
        entry=declaration['components'][name]
        if entry['kind']!=('D' if name=='PURCHASE_D' else 'SOURCE') or Path(entry['database']).resolve()!=root/file:raise RuntimeError('P_CURRENT_CHANNEL_ORIGINAL_DATABASE')
    raw=Path(declaration['manifest_path']).read_bytes()
    if sha256(raw).hexdigest()!=declaration['manifest_sha256']:raise RuntimeError('P_CURRENT_CHANNEL_PROOF_CHANGED')
    statement=json.loads(raw)['statement'];now=datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%S.%f')[:-3]+'Z'
    with closing(sqlite3.connect(Path(kernel.database).resolve().as_uri()+'?mode=ro',uri=True)) as db:
        rows=db.execute("SELECT statement FROM requalification_proofs WHERE tenant_id='t' AND domain_id='d' AND writer_generation=? AND consumed=1 AND not_after>?",(int(channels['generation']),now)).fetchall()
    if not any(canonical(json.loads(row[0]))==canonical(statement) for row in rows):raise RuntimeError('P_CURRENT_CHANNEL_CONSUMED_C_REQUIRED')
    return channels
