"""Retire the actual original native prepare; never manufacture an SDK exit."""
from contextlib import closing
from pathlib import Path
import hashlib,json,sqlite3


def connect(path):return closing(sqlite3.connect(Path(path).resolve().as_uri()+'?mode=ro',uri=True))


def require(value):
    if not value:raise RuntimeError('FIRST_SEND_ORIGINAL_PREPARATION_EXIT_REQUIRED')


def verify_receipt(receipt):
    require(all(receipt.get(k)==v for k,v in dict(state='STOPPED_BEFORE_START',pid=0,creationTime='0',activeProcesses=0,jobZeroActive=True,cleanupComplete=True).items()))
    require(all(receipt.get('probe',{}).get(k)==v for k,v in dict(authorityError=5,isAppContainer=1,credentialInherited=False).items()))


def stop_original(workflow):
    from kernel_client import ref
    from purchase_service import P
    s=workflow.service;j=s.journal
    if getattr(s.manager,'services_purchase_broker',None) is None:return
    if j.get('sdk-prepared') is None:
        if j.get('normal-prepare-intent') is None:return
        from services_purchase_partial import adopt_partial
        adopt_partial(workflow)
    if j.get('normal-prepared-exit') is not None:return
    if any(j.get(k) is not None for k in ('sdk-start-intent','sdk-started','sdk-run')):return
    require(s.phase in ('PREPARE','ACTIVATE','RESERVE','CERTIFY','QUALIFY_CONSUME','CANDIDATE'))
    sup=workflow.supervisor;run=workflow.run;require(sup is not None and run['prepare'] in sup.processes)
    dispatch=run['prepare'];require(sup.db.execute('SELECT count(*) FROM starts').fetchone()==(0,))
    with connect(s.manager.kernel.database) as db:
        require(db.execute("SELECT count(*) FROM runtime_launches WHERE binding_id='p-run:0'").fetchone()==(0,))
        if s.phase in ('PREPARE','ACTIVATE','RESERVE'):
            from services_purchase_unreserved import capture_origin
            capture_origin(s,db)
        else:require(db.execute("SELECT action_id FROM actions WHERE work_id='p'").fetchall()==[('p-action',)])
    sup.stop(dispatch,'services-original-prepare-stop');receipt=sup.wait_cleanup(dispatch);verify_receipt(receipt)
    sup.release_completed(dispatch)
    with connect(sup.root/'backend-exits.db') as db:backend=json.loads(db.execute('SELECT body FROM backend_exits WHERE dispatch=?',(dispatch,)).fetchone()[0])
    require(backend['receipt']==receipt and backend['pid']>0 and backend['waitCompleted'] is True)
    current=s.manager.kernel.rpc('logical:'+P,'run',dict(binding='p-run:0'))
    observation='services-original-prepare-exit'
    payload=dict(bindingRef=ref('p-run:0'),observationId=observation,observation='NOT_STARTED',sourceRevision=str(int(current['sourceRevision'])+1),exitEvidenceRef=ref(observation))
    witness=dict(payload=payload,prepareDispatchId=dispatch,jobZeroActive=True,cleanupComplete=True,inflightStartCleared=True,neverStarted=True,
        originalPrepareExit=receipt,originalPrepareBackend=backend)
    s.command(P,'prepared-exit','ObserveRun',payload,witnesses={'runs':{observation:witness}})
    head=s.manager.kernel.rpc('logical:'+P,'run',dict(binding='p-run:0'))
    require(all(head.get(k)==v for k,v in dict(observation='NOT_STARTED',result='NONE',slotState='RELEASED').items()))
    j.put('normal-prepared-exit',dict(binding='p-run:0',prepare=dispatch,receipt=receipt,backend=backend,head=head))
    s.checkpoint('original-prepare-stopped')


def verify_original(s):
    j=s.journal;broker=getattr(s.manager,'services_purchase_broker',None);saved=j.get('normal-prepared-exit')
    require(broker is not None and broker.kernel is s.manager.kernel and Path(broker.root).resolve()==Path(s.root).resolve())
    require(saved is not None and j.get('sdk-prepared') is not None and j.get('sdk-inputs') is not None)
    require(not any(j.get(k) is not None for k in ('sdk-start-intent','sdk-started','sdk-run','sdk-failed-exit','sdk-exited')))
    expected=Path(broker.candidate['root'])/'.tools/native-worker-backend/supervisor-backend.exe'
    require(Path(saved['backend']['executable']).resolve()==expected.resolve())
    verify_original_ledgers(s.manager.kernel.database,s.root/'sdk-workflow/supervisor/supervisor.db',saved)
    return saved


def verify_original_ledgers(database,supervisor_ledger,saved,*,binding='p-run:0'):
    verify_receipt(saved['receipt']);dispatch=saved['prepare'];backend=saved['backend']
    require(saved['binding']==binding and backend['dispatch']==dispatch and backend['pid']>0 and backend['waitCompleted'] is True and backend['receipt']==saved['receipt'])
    with connect(supervisor_ledger) as db:
        require(db.execute('SELECT count(*) FROM starts').fetchone()==(0,))
        rows=db.execute('SELECT dispatch_id,profile,receipt FROM dispatches').fetchall()
        require(len(rows)==1 and rows[0][0]==dispatch and json.loads(rows[0][2])==saved['receipt'])
        require(hashlib.sha256(rows[0][1].encode()).hexdigest()==backend['instanceNonce'])
    with connect(Path(supervisor_ledger).parent/'backend-exits.db') as db:
        require(json.loads(db.execute('SELECT body FROM backend_exits WHERE dispatch=?',(dispatch,)).fetchone()[0])==backend)
    with connect(database) as db:
        row=db.execute("SELECT h.observation,h.result,h.slot_state,h.body,b.admission,b.desired_mode,b.prepare_dispatch FROM runtime_run_heads h JOIN run_bindings b USING(tenant_id,domain_id,binding_id) WHERE b.tenant_id='t' AND b.domain_id='d' AND b.work_id='p' AND b.binding_id=?",(binding,)).fetchone()
        require(row is not None and row[:3]==('NOT_STARTED','NONE','RELEASED') and row[4:]==('RETIRED','STOP',dispatch))
        witness=json.loads(row[3]);require(witness['originalPrepareExit']==saved['receipt'] and witness['originalPrepareBackend']==backend and witness['neverStarted'] is True)
        require(db.execute("SELECT count(*) FROM runtime_launches WHERE tenant_id='t' AND domain_id='d' AND binding_id=?",(binding,)).fetchone()==(0,))
    return True
