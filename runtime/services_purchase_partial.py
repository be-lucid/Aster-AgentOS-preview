"""Finish observation of one owned original prepare; never dispatch a replacement."""
from contextlib import closing
from datetime import datetime,timezone
from pathlib import Path
from threading import get_ident
import hashlib,json,sqlite3,time

def require(value):
    if not value:raise RuntimeError('PARTIAL_PREPARE_ORIGINAL_REQUIRED')

def hashed(value):return hashlib.sha256(json.dumps(value,sort_keys=True,separators=(',',':'),ensure_ascii=False).encode()).hexdigest()
def fingerprint(value):return hashlib.sha256(json.dumps(value,sort_keys=True,separators=(',',':')).encode()).hexdigest()

def begin_original(w,run,prepared):
    s=w.service;j=s.journal;sup=w.manager.supervisor;w.run=run
    if getattr(s.manager,'services_purchase_broker',None) is None:return sup.begin_prepare(run['prepare'],prepared,s.manager.kernel.database)
    require(not any(j.get(k) is not None for k in ('sdk-start-intent','sdk-started','sdk-run')))
    intent=j.get('normal-prepare-intent')
    if intent is None:
        started=time.monotonic_ns()
        intent=j.put('normal-prepare-intent',dict(run=run,prepared=prepared,fingerprint=fingerprint(prepared),originalDeadline=s.deadline,
            phaseStartedMonotonicNs=str(started),phaseNotAfterMonotonicNs=str(started+60_000_000_000)))
    require(intent['run']==run and intent['prepared']==prepared and intent['fingerprint']==fingerprint(prepared) and intent['originalDeadline']==s.deadline)
    require(time.monotonic_ns()<int(intent['phaseNotAfterMonotonicNs']) and datetime.now(timezone.utc)<datetime.fromisoformat(s.deadline.replace('Z','+00:00')))
    receipt=sup.begin_prepare(run['prepare'],prepared,s.manager.kernel.database)
    if j.get('normal-prepare-issued') is None:j.put('normal-prepare-issued',dict(dispatch=run['prepare'],receipt=receipt,backendPid=sup.processes[run['prepare']].pid))
    return receipt

def check_partial(w):
    s=w.service;j=s.journal;intent=j.get('normal-prepare-intent');sup=w.supervisor
    require(s.phase=='PREPARE' and intent is not None and sup is not None and sup is w.manager.supervisor and sup.owner==get_ident())
    require(not any(j.get(k) is not None for k in ('sdk-start-intent','sdk-started','sdk-run','sdk-prepared')))
    run=intent['run'];dispatch=run['prepare'];prepared=intent['prepared']
    require(run['binding']=='p-run:0' and dispatch==j.get('bound')['prepareDispatchId'] and run['manifest']==j.get('sdk-context')
        and prepared['binding']==run['binding'] and prepared['manifest']==run['manifest'] and intent['originalDeadline']==s.deadline
        and j.get('sdk-inputs')['deadline']==s.deadline and intent['fingerprint']==fingerprint(prepared))
    process=sup.processes.get(dispatch);row=sup.row(dispatch)
    require(process is not None and process.pid>0 and row[0]==intent['fingerprint'] and process.args[1]==row[4]
        and row[1] in ('PREPARE_INTENT','PREPARING','PREPARED') and sup.db.execute('SELECT count(*) FROM starts').fetchone()==(0,))
    with closing(sqlite3.connect(Path(s.manager.kernel.database).resolve().as_uri()+'?mode=ro',uri=True)) as db:
        require(db.execute("SELECT count(*) FROM runtime_launches WHERE binding_id='p-run:0'").fetchone()==(0,))
    return intent,sup,process,row

def adopt_partial(w):
    s=w.service;j=s.journal
    if j.get('sdk-prepared') is not None:return False
    intent,sup,process,row=check_partial(w);run=intent['run'];dispatch=run['prepare']
    absolute=datetime.fromisoformat(s.deadline.replace('Z','+00:00'))
    require(time.monotonic_ns()<int(intent['phaseNotAfterMonotonicNs']) and datetime.now(timezone.utc)<absolute)
    with closing(sqlite3.connect(Path(s.manager.kernel.database).resolve().as_uri()+'?mode=ro',uri=True)) as db:
        count=db.execute("SELECT count(*) FROM reference_prepare_projections WHERE binding_id='p-run:0'").fetchone()[0]
    require(count in (0,1))
    projection=None
    if count==1:
        from services_purchase_projected import read_projection
        projection=read_projection(s.manager.kernel.database,intent)
    if j.get('normal-partial-prepare-origin') is None:
        j.put('normal-partial-prepare-origin',dict(servicePhase='PREPARE',preparedAdoptedBefore=False,projectionCountBefore=count,
            observedBefore=j.get('normal-prepare-observed'),intentSha256=hashed(intent),backendPid=process.pid,
            backendNonce=hashlib.sha256(row[4].encode()).hexdigest(),dispatch=dispatch,startsBefore=0,**({'projectionBefore':projection} if projection is not None else {})))
    if projection is not None:
        origin=j.get('normal-partial-prepare-origin')
        # Journal.put is immutable: include the original row on the first write.
        require(origin['projectionBefore']==projection)
    while True:
        require(time.monotonic_ns()<int(intent['phaseNotAfterMonotonicNs']) and datetime.now(timezone.utc)<absolute)
        receipt=sup.poll_prepare(dispatch)
        require(receipt['state'] in ('PREPARE_INTENT','PREPARING','PREPARED'))
        if receipt['state']=='PREPARED':break
        time.sleep(.01)
    require(time.monotonic_ns()<int(intent['phaseNotAfterMonotonicNs']) and datetime.now(timezone.utc)<absolute)
    require(receipt.get('pid')==0 and receipt.get('creationTime')=='0' and receipt.get('probe',{}).get('authorityError')==5
        and receipt['probe'].get('isAppContainer')==1 and receipt['probe'].get('credentialInherited') is False)
    observed_at=time.monotonic_ns()
    from purchase_start_reconciliation import record_prepare_projection
    if projection is None:record_prepare_projection(w.manager,intent['prepared'],dispatch,'p-env')
    else:
        from services_purchase_projected import read_projection
        require(read_projection(s.manager.kernel.database,intent)==projection)
    j.put('sdk-prepared',receipt);w.run=run
    j.put('normal-partial-prepare-completed',dict(dispatch=dispatch,receipt=receipt,observedAtMonotonicNs=str(observed_at),
        phaseNotAfterMonotonicNs=intent['phaseNotAfterMonotonicNs'],originalDeadline=s.deadline,newPrepareDispatched=False,originalSdkStarted=False,**(dict(projectionReused=True,projectionRpcRepeated=False,projectionAfterSha256=projection['rawSha256']) if projection is not None else {})))
    return True

def witness(s):
    j=s.journal
    if j.get('normal-partial-prepare-origin') is None:return None
    return dict(intent=j.get('normal-prepare-intent'),issued=j.get('normal-prepare-issued'),origin=j.get('normal-partial-prepare-origin'),completed=j.get('normal-partial-prepare-completed'))

def verify(database,root,value):
    intent=value['intent'];origin=value['origin'];done=value['completed'];issued=value['issued']
    require(origin['servicePhase']=='PREPARE' and origin['preparedAdoptedBefore'] is False and origin['projectionCountBefore'] in (0,1)
        and origin['startsBefore']==0 and origin['intentSha256']==hashed(intent) and issued['backendPid']==origin['backendPid']>0
        and intent['fingerprint']==fingerprint(intent['prepared']) and done['dispatch']==origin['dispatch']==issued['dispatch']==intent['run']['prepare']
        and done['phaseNotAfterMonotonicNs']==intent['phaseNotAfterMonotonicNs'] and done['originalDeadline']==intent['originalDeadline']
        and int(intent['phaseStartedMonotonicNs'])<=int(done['observedAtMonotonicNs'])<int(intent['phaseNotAfterMonotonicNs'])
        and int(intent['phaseNotAfterMonotonicNs'])-int(intent['phaseStartedMonotonicNs'])<=60_000_000_000
        and done['newPrepareDispatched'] is False and done['originalSdkStarted'] is False and done['receipt']['state']=='PREPARED')
    if origin['projectionCountBefore']==1:
        from services_purchase_projected import verify_projection
        verify_projection(database,value)
    root=Path(root)
    with closing(sqlite3.connect((root/'service.db').resolve().as_uri()+'?mode=ro',uri=True)) as db:
        def read(name):return json.loads(db.execute('SELECT body FROM controller_intent WHERE name=?',(name,)).fetchone()[0])
        require(all(read(k)==value[v] for k,v in [('normal-prepare-intent','intent'),('normal-prepare-issued','issued'),('normal-partial-prepare-origin','origin'),('normal-partial-prepare-completed','completed')]))
        require(read('sdk-prepared')==done['receipt'] and read('deadline')==intent['originalDeadline'])
        exit=read('normal-prepared-exit');require(exit['backend']['pid']==origin['backendPid'] and exit['backend']['instanceNonce']==origin['backendNonce'])
    with closing(sqlite3.connect(Path(database).resolve().as_uri()+'?mode=ro',uri=True)) as db:
        raw=db.execute("SELECT body FROM reference_prepare_projections WHERE binding_id='p-run:0'").fetchone()[0];projection=json.loads(raw)
        require(projection['request']['dispatch']==origin['dispatch'] and projection['request']['manifest']==intent['run']['manifest']['manifestRef']['objectId'])
    return True
