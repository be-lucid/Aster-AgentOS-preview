"""Reader bootstrap evidence is separate from the original 30-second R round."""
from contextlib import closing
from pathlib import Path
import json,sqlite3
from kernel_client import canonical,ref,wire

def can_begin(stages):return all(k in stages for k in ('source','h08','h09','apply','start','event'))

class BootstrapJournal:
    def __init__(self,path,identity):
        self.path=Path(path)
        with closing(sqlite3.connect(path)) as db,db:
            db.executescript('CREATE TABLE IF NOT EXISTS identity(id INTEGER PRIMARY KEY,body BLOB NOT NULL);'
                'CREATE TABLE IF NOT EXISTS cycles(id INTEGER PRIMARY KEY,generation INTEGER UNIQUE NOT NULL,body BLOB NOT NULL);'
                'CREATE TABLE IF NOT EXISTS stages(cycle INTEGER,stage TEXT,body BLOB NOT NULL,PRIMARY KEY(cycle,stage));')
            db.execute('INSERT OR IGNORE INTO identity VALUES(1,?)',(canonical(identity),))
            if json.loads(db.execute('SELECT body FROM identity').fetchone()[0])!=identity:raise RuntimeError('BOOTSTRAP_IDENTITY_CONFLICT')
    def begin(self,generation,old):
        with closing(sqlite3.connect(self.path)) as db,db:
            db.execute('PRAGMA synchronous=FULL')
            db.execute('INSERT OR IGNORE INTO cycles(generation,body) VALUES(?,?)',(int(generation),canonical(dict(old=old))))
            row=db.execute('SELECT id,body FROM cycles WHERE generation=?',(int(generation),)).fetchone()
            if json.loads(row[1])!={'old':old}:raise RuntimeError('BOOTSTRAP_IDENTITY_CONFLICT')
        return row[0]
    def latest(self):
        with closing(sqlite3.connect(self.path)) as db:
            row=db.execute('SELECT id,generation,body FROM cycles ORDER BY id DESC LIMIT 1').fetchone()
        return None if row is None else dict(cycle=row[0],generation=row[1],**json.loads(row[2]))
    def get(self,cycle,stage):return self.all(cycle).get(stage)
    def all(self,cycle):
        with closing(sqlite3.connect(self.path)) as db:return {k:json.loads(v) for k,v in db.execute('SELECT stage,body FROM stages WHERE cycle=?',(cycle,))}
    def put(self,cycle,stage,value):
        with closing(sqlite3.connect(self.path)) as db,db:
            db.execute('PRAGMA synchronous=FULL');db.execute('INSERT OR IGNORE INTO stages VALUES(?,?,?)',(cycle,stage,canonical(value)))
            if json.loads(db.execute('SELECT body FROM stages WHERE cycle=? AND stage=?',(cycle,stage)).fetchone()[0])!=value:
                raise RuntimeError('BOOTSTRAP_EVIDENCE_CONFLICT')
        return value

def recover(controller):
    """Retire an actually dead bootstrap target, never replay its OS start."""
    import capabilities
    from supervisor import Supervisor
    manager=controller.manager
    boot=BootstrapJournal(controller.root/'bootstrap.db',dict(work=manager.work_id,round=controller.intent.round_id(0)))
    cycle=boot.latest()
    if cycle is None:return
    stages=boot.all(cycle['cycle'])
    if 'begin' in stages:raise RuntimeError('BOOTSTRAP_BUSINESS_ALREADY_BEGUN')
    plan=stages['plan'];old=cycle['old']
    controller.commands.recover()
    targets=[]
    with closing(sqlite3.connect(manager.kernel.database)) as db:
        targets=db.execute('SELECT new_binding_id FROM continuation_targets WHERE old_binding_id=? AND link_id=?',(old,plan['name'])).fetchall()
    if not targets:
        controller.intent.put('bootstrap-predecessor',old);return
    binding=targets[0][0]
    with closing(sqlite3.connect(manager.kernel.database)) as db:
        if db.execute('SELECT count(*) FROM runtime_native_operations WHERE binding_id=?',(binding,)).fetchone()[0]:
            raise RuntimeError('BOOTSTRAP_NATIVE_ORIGINAL_PENDING')
    previous=capabilities.verify_image
    capabilities.verify_image=lambda path:manager.image_leases[str(Path(path).resolve())].identity()['imageDigest']
    try:supervisor=Supervisor(Path(plan['session'])/'supervisor',plan['image'],recovery_rpc=manager.kernel.rpc)
    finally:capabilities.verify_image=previous
    manager.supervisor=supervisor
    target=controller.config['target']
    for name in ('engine','profile','qualification'):setattr(manager,name,target[name])
    manager.engine_build=target['build']
    current=manager.kernel.rpc('supervisor','binding',dict(binding=binding))
    run=dict(binding=binding,prepare=current['prepareDispatchId'])
    if current['startDispatchId'] is not None:run['dispatch']=current['startDispatchId']
    try:
        try:supervisor.row(run['prepare']);prepared=True
        except KeyError:prepared=False
        if not prepared:
            context=stages['manifest']['context']
            supervisor.prepare(run['prepare'],dict(binding=binding,manifest=context,adapter=str(supervisor.adapter)),manager.kernel.database)
            supervisor.stop(run['prepare'],'recover-bootstrap-never-started')
        receipt=supervisor.wait_cleanup(run['prepare'])
        if current['admission']!='RETIRED':
            if current['desiredMode']!='STOP':
                manager.command('operator','bootstrap-stop-'+binding,'SetRunMode',dict(bindingRef=ref(binding),mode='STOP',reason='Bootstrap owner exited'),
                    {'binding':(binding,int(current['revision']))})
            name='bootstrap-exit-'+binding;key='command:supervisor:'+name
            if controller.commands.known(key):controller.commands.replay(key)
            elif receipt['pid']==0:
                head=manager.kernel.rpc('supervisor','run',dict(binding=binding))
                payload=dict(bindingRef=ref(binding),observationId=name,sourceRevision=str(int(head['sourceRevision'])+1),observation='NOT_STARTED',exitEvidenceRef=ref(name+'-proof'))
                witness=dict(payload=payload,prepareDispatchId=run['prepare'],jobZeroActive=True,cleanupComplete=True,inflightStartCleared=True,neverStarted=True,originalPrepareExit=receipt)
                if 'dispatch' in run:witness['startDispatchId']=run['dispatch']
                result=manager.kernel.rpc('supervisor','submit',dict(command=wire(name,'ObserveRun',payload,manager.versions(),manager.deadline)),{'runs':{name:witness}})
                if result['status']!='COMMITTED':raise RuntimeError(str(result))
            else:manager.observation(run,receipt,'EXITED','STOPPED')
        head=manager.kernel.rpc('supervisor','binding',dict(binding=binding))
        if head['admission']!='RETIRED' or manager.kernel.rpc('supervisor','run',dict(binding=binding))['slotState']!='RELEASED':
            raise RuntimeError('BOOTSTRAP_RETIREMENT_UNPROVEN')
        controller.intent.put('bootstrap-predecessor',binding)
        controller.intent.put('bootstrap-recovery',dict(cycle=cycle,run=run,receipt=receipt,binding=head))
    finally:supervisor.close()
