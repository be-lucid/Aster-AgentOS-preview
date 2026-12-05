"""Adopt only the original begun round; never recreate its send opportunity."""
from contextlib import closing
from pathlib import Path
import json,sqlite3,time

def can_resume(original,round_id,adopted,now):
    round_=original['rounds'].get(round_id)
    return (adopted.get('state')=='ORIGINAL_CONFIRMED' and original.get('stop') is None
            and original.get('question') is None and original.get('active')==round_id
            and round_ is not None and not round_['settled']
            and now<min(round_['until'],original['execute_until']))

def resume(controller):
    manager=controller.manager
    if manager.kernel.rpc('operator','domain')['mode']!='SERVING':raise RuntimeError('ROUND_SERVING_REQUIRED')
    endpoint=controller.round_endpoint;original=state(controller);round_id=controller.current['round']
    adopted=controller.intent.get('round-recovery')['adopted']
    if not can_resume(original,round_id,adopted,time.time()):raise RuntimeError('ROUND_ORIGINAL_WINDOW_REQUIRED')
    head=manager.kernel.rpc('coordinator','risk-service-head',dict(work=manager.work_id))
    generation=manager.kernel.rpc('operator','domain')['writerGeneration'];suffix=round_id+'-g'+generation
    epoch=head['leaseEpoch'] if head['ownLease'] else controller.risk('coordinator','resume-take-'+suffix,dict(operation='Take'))['epoch']
    controller.risk('coordinator','resume-inspect-'+suffix,dict(operation='Inspect',epoch=epoch))
    reader=adopted.get('lane')=='Inventory'
    if reader:
        # A Reader confirmation never stands in for a Model result. Re-read
        # the exact adopted original after qualification/lease restoration.
        if endpoint.reconcile()!=adopted:raise RuntimeError('ROUND_READER_ORIGINAL_CHANGED')
        original=state(controller)
        if not can_resume(original,round_id,adopted,time.time()):raise RuntimeError('ROUND_ORIGINAL_WINDOW_REQUIRED')
    else:
        endpoint.retire_host_worker()
        endpoint.continue_after_host_loss(controller.config['target']['controllerRecovery']['modelSelection'])
    from hosted_risk_process import HostedRiskProcess
    from hosted_risk_host import Trace
    session=Path(controller.current['session'])
    service=HostedRiskProcess(manager,endpoint,session/'inventory.db',session,Trace(session/'services-trace.ndjson'))
    service.start();controller.service=service
    record=dict(round=round_id,writerGeneration=generation,epoch=epoch,
        originalUntil=original['rounds'][round_id]['until'],oldLeaseUntil=original['lease_until'],
        successor=endpoint.model_run,original=adopted['originalRef'],servicePid=service.process.pid)
    if reader:record['recoveryLane']='Inventory'
    controller.intent.put('round-resumed',record)

def state(controller):
    with closing(sqlite3.connect(Path(controller.manager.kernel.database).resolve().as_uri()+'?mode=ro',uri=True)) as db:
        row=db.execute('SELECT body FROM risk_s1_work WHERE work_id=?',(controller.manager.work_id,)).fetchone()
    if row is None:raise RuntimeError('ROUND_ORIGINAL_REQUIRED')
    return json.loads(row[0])

def has_round(controller):
    round_id=controller.intent.get('round')
    return round_id is not None and round_id in state(controller)['rounds']

def accepted_original(controller,original):
    question=original.get('question') or {}
    if question.get('decision')!='Accept':return None
    key='command:acceptor:controller-accept-delivery'
    if not controller.commands.known(key):raise RuntimeError('ROUND_ACCEPTANCE_ORIGINAL_REQUIRED')
    receipt=controller.commands.replay(key);accepted=receipt.get('result') or {}
    if (receipt.get('status')!='COMMITTED' or accepted.get('decision')!='Accept'
            or accepted.get('acceptanceRef',{}).get('objectId')!=question['id']
            or accepted.get('reportDigest')!=question['digest'] or accepted.get('reportDigest')!=original['report_digest']
            or accepted.get('outcome',{}).get('report')!=original['report']
            or accepted.get('outcome',{}).get('reportDigest')!=original['report_digest']):
        raise RuntimeError('ROUND_ACCEPTANCE_ORIGINAL_MISMATCH')
    return accepted

def reconcile(controller):
    import capabilities
    from supervisor import Supervisor
    from hosted_risk_recovery import DurableHostedRiskEndpoints
    from controller_reader_round import ReaderRoundRecovery,reader_round_candidate
    from hosted_risk_services import FixedRiskModelSource
    from reference_risk_executor import ReferenceRiskEndpoints
    from risk_services import RiskServices
    from kernel_client import ref
    manager=controller.manager;current=controller.intent.get('current')
    if current is None or not has_round(controller):raise RuntimeError('ROUND_ORIGINAL_REQUIRED')
    controller.current=current;session=Path(current['session']);target=dict(current['target'])
    before=state(controller);round_id=current['round']
    if round_id not in before['rounds']:raise RuntimeError('ROUND_IDENTITY_CONFLICT')
    previous=capabilities.verify_image
    capabilities.verify_image=lambda path:manager.image_leases[str(Path(path).resolve())].identity()['imageDigest']
    try:
        supervisor=getattr(controller,'round_supervisor',None)
        if supervisor is None:
            supervisor=Supervisor(session/'supervisor',controller.config['target']['image'],recovery_rpc=manager.kernel.rpc)
            controller.round_supervisor=supervisor
    finally:capabilities.verify_image=previous
    manager.supervisor=supervisor;target['supervisor']=supervisor
    for key in ('engine','profile','qualification'):setattr(manager,key,target[key])
    manager.engine_build=target['build']
    with closing(sqlite3.connect(manager.kernel.database)) as db:
        bindings=db.execute('SELECT binding_id,prepare_dispatch FROM run_bindings WHERE work_id=?',(manager.work_id,)).fetchall()
    prepares={r[0] for r in supervisor.db.execute('SELECT dispatch_id FROM dispatches')}
    receipts=[]
    for binding,prepare in bindings:
        if prepare not in prepares:continue
        receipt=supervisor.wait_cleanup(prepare);head=manager.kernel.rpc('supervisor','binding',dict(binding=binding))
        if head['admission']!='RETIRED':
            if not receipt.get('pid'):raise RuntimeError('ROUND_UNSTARTED_RECOVERY_REQUIRED')
            if head['desiredMode']!='STOP':manager.command('operator','round-stop-'+binding,'SetRunMode',dict(bindingRef=ref(binding),mode='STOP',reason='Original round controller exited'),{'binding':(binding,int(head['revision']))})
            manager.observation(dict(binding=binding,prepare=prepare,dispatch=head['startDispatchId']),receipt,'EXITED','STOPPED')
        if manager.kernel.rpc('supervisor','run',dict(binding=binding))['slotState']!='RELEASED':raise RuntimeError('ROUND_SLOT_UNPROVEN')
        receipts.append(dict(binding=binding,receipt=receipt))
    source=ReferenceRiskEndpoints(controller.config['predecessor']['image'],session/'inventory.db',session/'model-source.db')
    kind=ReaderRoundRecovery if reader_round_candidate(before,round_id,session/'native-journal.db') else DurableHostedRiskEndpoints
    endpoint=kind(manager,current['reader'],current['event'],target,
        controller.config['target']['controllerRecovery']['modelSelection'],source,FixedRiskModelSource(session/'model-source.db'),session/'native-journal.db',lambda value:None)
    endpoint.reader_exit_receipts=receipts
    controller.round_endpoint=endpoint
    adopted=endpoint.reconcile()
    scanner=RiskServices(lambda method,args=None:manager.kernel.rpc('coordinator',method,args),ref(manager.work_id),ref('d'),manager.deadline)
    head=manager.kernel.rpc('coordinator','risk-service-head',dict(work=manager.work_id))
    if head['needsScan']:scanner.tick()
    after=state(controller)
    if after['execute_until']!=before['execute_until'] or after['rounds'][round_id]['until']!=before['rounds'][round_id]['until']:
        raise RuntimeError('ROUND_DEADLINE_CHANGED')
    result=dict(round=round_id,adopted=adopted,cleanup=receipts,until=after['rounds'][round_id]['until'],stop=after['stop'])
    accepted=accepted_original(controller,after)
    if accepted is not None:result['acceptedOriginal']=accepted
    controller.intent.put('round-recovery',result)
    if accepted is not None:return 'R5_PENDING',result
    if getattr(controller,'resume_begun',False) and can_resume(after,round_id,adopted,time.time()):return 'R_RESUME_REQUIRED',result
    review=manager.kernel.rpc('reviewer','risk-review-head',dict(work=manager.work_id))
    if (review.get('verification') or {}).get('verdict')=='Pass':return 'R5_PENDING',result
    return ('R_STOPPED' if after['stop'] else 'R_RECONCILING'),result
