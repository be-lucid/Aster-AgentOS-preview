"""Requalify the original ledger, then run a fresh lawful R round in normal Services."""
from contextlib import closing
from hashlib import sha256
import json,sqlite3
from pathlib import Path
from time import monotonic,sleep
from kernel_client import canonical,extension_wire,ref,wire
from hosted_risk_recovery import OriginalRpcJournal,DurableHostedRiskEndpoints

def can_begin_recovered_round(head):
    return head['activeRound'] is None and head['pendingStep'] is None

class ControllerIntent:
    def __init__(self,path,identity):
        self.path=Path(path);self.path.parent.mkdir(parents=True,exist_ok=True)
        with closing(sqlite3.connect(self.path)) as db,db:
            db.execute('CREATE TABLE IF NOT EXISTS controller_intent(name TEXT PRIMARY KEY,body BLOB NOT NULL)')
            db.execute('INSERT OR IGNORE INTO controller_intent VALUES(?,?)',('identity',canonical(identity)))
            if json.loads(db.execute("SELECT body FROM controller_intent WHERE name='identity'").fetchone()[0])!=identity:
                raise RuntimeError('CONTROLLER_PLAN_CONFLICT')
    def get(self,name):
        with closing(sqlite3.connect(self.path)) as db:
            row=db.execute('SELECT body FROM controller_intent WHERE name=?',(name,)).fetchone()
        return None if row is None else json.loads(row[0])
    def put(self,name,value):
        with closing(sqlite3.connect(self.path)) as db,db:
            db.execute('PRAGMA synchronous=FULL')
            db.execute('INSERT INTO controller_intent VALUES(?,?) ON CONFLICT(name) DO UPDATE SET body=excluded.body',
                       (name,canonical(value)))
        return value
    def round_id(self,generation):
        value=self.get('round')
        if value is None:value=self.put('round','controller-recovery-'+str(generation))
        return value

class ServingController:
    """Requires an external qualification provider; none means RecoveryOnly wait."""
    def __init__(self,manager,candidate,config,saved,exits,qualifier=None):
        self.manager,self.candidate,self.config,self.saved,self.exits=manager,candidate,config,saved,exits
        self.qualifier=qualifier;self.root=manager.root/'controller'
        self.intent=ControllerIntent(self.root/'resume.db',dict(work=manager.work_id,installation=candidate['configDigest']))
        self.trace=[];self.service=None;self.original_host=None
    def risk(self,role,intent,payload):
        name='controller-'+intent;key='command:'+role+':'+name
        if self.commands.known(key):return self.commands.replay(key)['result']
        head=self.manager.kernel.rpc('coordinator','risk-service-head',{'work':self.manager.work_id})
        domain=self.manager.kernel.rpc(role,'domain')
        versions=dict(domain=dict(ref=ref('d'),revision=domain['revision']),
                      risk=dict(ref=ref(self.manager.work_id),revision=head['riskRevision']))
        command=extension_wire(name,'RiskReview','risk-s1-1',ref(self.manager.work_id),payload,versions,self.manager.deadline)
        result=self.manager.kernel.rpc(role,'submit',{'command':command})
        if result['status']!='COMMITTED':raise RuntimeError('CONTROLLER_RISK_REJECTED:'+str(result))
        return result['result']
    def recover_original(self):
        from hosted_risk_host import HostedRiskHost
        host=object.__new__(HostedRiskHost);host.manager=self.manager;host.root=Path(self.config['serviceRoot']);host.config=self.config
        self.original_host=host
        ready=host.start(recover=True);host.begin(original_only=True)
        end=monotonic()+45
        while monotonic()<end:
            head=self.manager.kernel.rpc('coordinator','risk-service-head',{'work':self.manager.work_id})
            terminated=next((line for line in (host.root/'host-services-trace.ndjson').read_bytes().splitlines()
                             if json.loads(line).get('receipt',{}).get('result',{}).get('stop')=='ORIGINAL_UNRESOLVED'),None)
            if can_begin_recovered_round(head) or terminated is not None:break
            if host.process.poll() is not None:raise RuntimeError('CONTROLLER_ORIGINAL_OWNER_EXITED')
            sleep(.1)
        else:raise RuntimeError('CONTROLLER_ORIGINAL_SETTLEMENT_TIMEOUT')
        closed=host.close();self.original_host=None
        self.intent.put('original',dict(ready=ready,closed=closed,head=head))
        return can_begin_recovered_round(head)
    def start(self):
        if self.intent.get('business') is not None:return self.intent.get('business')
        if not self.recover_original():return self.intent.put('blocked',dict(state='WAIT_ORIGINAL'))
        if self.qualifier is None:return self.intent.put('blocked',dict(state='WAIT_QUALIFICATION'))
        proof=self.qualifier(self.manager,self.candidate,self.saved,self.exits)
        self.intent.put('qualification',proof)
        self.raw_rpc=self.manager.kernel.rpc
        self.commands=OriginalRpcJournal(self.root/'commands.db',self.raw_rpc)
        self.manager.kernel.rpc=self.commands.rpc;self.commands.recover()
        name='controller-serving-'+self.manager.kernel.rpc('operator','domain')['writerGeneration']
        key='command:operator:'+name
        if self.commands.known(key):receipt=self.commands.replay(key)
        else:
            domain=self.manager.kernel.rpc('operator','domain')
            command=wire(name,'SetDomainMode',dict(mode='SERVING',scopeRefs=[],reason='Current registered controller recovery proof',
                evidenceRefs=[ref(proof['adopted']['proofRef']['objectId'])]),
                dict(domain=dict(ref=ref('d'),revision=domain['revision'])),self.manager.deadline)
            receipt=self.manager.kernel.rpc('operator','submit',{'command':command})
        if receipt['status']!='COMMITTED':raise RuntimeError('CONTROLLER_SERVING_REJECTED:'+str(receipt))
        self.intent.put('serving',receipt)
        return self.start_fresh_round()
    def start_fresh_round(self):
        import capabilities
        from supervisor import Supervisor
        from capabilities import describe
        from hosted_risk_host import Trace
        from hosted_risk_process import HostedRiskProcess
        from hosted_risk_services import FixedRiskModelSource
        from reference_risk_executor import ReferenceRiskEndpoints
        from controller_bootstrap import BootstrapJournal,can_begin
        manager=self.manager;config=self.config;plan=config['target']['controllerRecovery']
        generation=manager.kernel.rpc('operator','domain')['writerGeneration'];round_id=self.intent.round_id(generation)
        boot=BootstrapJournal(self.root/'bootstrap.db',dict(work=manager.work_id,round=round_id))
        old=self.intent.get('bootstrap-predecessor') or self.intent.get('original')['closed']['endpoint']['modelRun']['binding']
        cycle=boot.begin(generation,old)
        session=self.root/'rounds'/round_id/('generation-'+generation);session.mkdir(parents=True,exist_ok=True)
        name='controller-reader-'+round_id+'-g'+generation
        boot.put(cycle,'plan',dict(name=name,session=str(session),image=config['target']['image'],round=round_id))
        previous=capabilities.verify_image
        capabilities.verify_image=lambda image:manager.image_leases[str(Path(image).resolve())].identity()['imageDigest']
        try:supervisor=Supervisor(session/'supervisor',config['target']['image'],recovery_rpc=manager.kernel.rpc)
        finally:capabilities.verify_image=previous
        target=dict(config['target']);target.pop('root');target.pop('image');target['supervisor']=supervisor
        for attribute in ('engine','profile','qualification'):setattr(manager,attribute,target[attribute])
        manager.engine_build=target['build'];manager.supervisor=supervisor;manager.capabilities=describe(supervisor)
        for identifier,descriptor in manager.artifacts.db.execute('SELECT id,descriptor FROM content WHERE work=? AND purpose=?',
                                                                (manager.work_id,manager.purpose)):
            manager.descriptors[identifier]=json.loads(descriptor)
        source=ReferenceRiskEndpoints(config['predecessor']['image'],session/'inventory.db',session/'model-source.db')
        observation=source._call('tests/risk_fixture.py','inventory',source.inventory_db,dict(version='3'))
        if json.loads(manager.artifacts.read('inventory-b.json'))!=observation:raise RuntimeError('CONTROLLER_FRESH_SOURCE_MISMATCH')
        boot.put(cycle,'source',self.risk('source','fresh-source-'+round_id,dict(operation='Inventory',**observation)))
        prepared=boot.get(cycle,'manifest')
        if prepared is None:prepared=boot.put(cycle,'manifest',manager.continuation_manifest(old,name))
        pkey='command:operator:'+name+'-prepare'
        prepared=dict(prepared,result=self.commands.replay(pkey)['result'] if self.commands.known(pkey) else
                      manager.prepare_continuation(old,name,selection=plan['readSelection'],prepared=prepared)['result'])
        boot.put(cycle,'h08',prepared['result'])
        ckey='command:operator:'+name+'-run-commit'
        bound=self.commands.replay(ckey)['result'] if self.commands.known(ckey) else manager.commit_continuation(prepared,name+'-run')
        boot.put(cycle,'h09',bound)
        run=manager.apply(dict(bound,bindingRef=bound['newBindingRef']),prepared['context'],reference_phases=True)
        boot.put(cycle,'apply',run)
        run.update(adapterProofRef=plan['readSelection']['proofRef'],adapterProofDigest=plan['readSelection']['proofDigest'],
                   hostedMapping=plan['readSelection']['mapping'])
        step=dict(round=round_id,ordinal='0',dispatch='risk-dispatch:'+manager.work_id+':'+round_id+':0',documentId='inventory-b.json')
        manager.start(run,dict(adapterTestStep=[dict(callId='controller-inventory',operation='Propose',request=dict(riskStep=step),expectedRejection=None)]))
        boot.put(cycle,'start',run)
        while (event:=supervisor.read_event(run['prepare'])) is not None:
            if event['event']=='adapter-request':break
        else:raise RuntimeError('CONTROLLER_READER_REQUEST_REQUIRED')
        boot.put(cycle,'event',event)
        if not can_begin(boot.all(cycle)):raise RuntimeError('BOOTSTRAP_RECEIPTS_REQUIRED')
        self.current=dict(session=str(session),round=round_id,reader=run,event=event,target={k:v for k,v in target.items() if k!='supervisor'})
        self.intent.put('current',self.current)
        head=manager.kernel.rpc('coordinator','risk-service-head',{'work':manager.work_id})
        epoch=self.risk('coordinator','take-'+round_id,dict(operation='Take'))['epoch'] if not head['ownLease'] else head['leaseEpoch']
        self.risk('coordinator','inspect-'+round_id,dict(operation='Inspect',epoch=epoch))
        boot.put(cycle,'begin',self.risk('coordinator','begin-'+round_id,dict(operation='Begin',epoch=epoch,round=round_id)))
        endpoint=DurableHostedRiskEndpoints(manager,run,event,target,plan['modelSelection'],source,
            FixedRiskModelSource(session/'model-source.db'),session/'native-journal.db',lambda value:None)
        self.service=HostedRiskProcess(manager,endpoint,source.inventory_db,session,Trace(session/'services-trace.ndjson'))
        self.service.start()
        return dict(state='RUNNING',**self.current)
    def wait_verified(self,seconds=40):
        end=monotonic()+seconds
        while monotonic()<end:
            head=self.manager.kernel.rpc('reviewer','risk-review-head',{'work':self.manager.work_id})
            if (head.get('verification') or {}).get('verdict')=='Pass':return head
            if self.service.process.poll() is not None:raise RuntimeError('CONTROLLER_SERVICES_EXITED')
            sleep(.1)
        raise RuntimeError('CONTROLLER_R5_TIMEOUT')
    def accept(self):
        if self.intent.get('business') is not None:return self.intent.get('business')
        self.current=self.intent.get('current')
        question=self.risk('operator','open-delivery',dict(operation='OpenDelivery'))['question']
        self.risk('acceptor','claim-delivery',dict(operation='Claim',question=question))
        accepted=self.risk('acceptor','accept-delivery',dict(operation='Decide',question=question,decision='Accept'))
        if self.service is not None:self.service.close();self.service=None
        return self.intent.put('business',dict(state='R5_ACCEPTED',accepted=accepted,current=self.current))
    def publish_handoff(self,consumer='p'):
        from controller_handoff import AcceptedHandoff
        business=self.intent.get('business')
        if business is None:raise RuntimeError('HANDOFF_ACCEPTED_ORIGINAL_REQUIRED')
        return AcceptedHandoff(self.root/'rp-handoff.db',self.manager.kernel.database).publish(self.manager.work_id,consumer,business['accepted'])
    def close(self):
        if self.original_host is not None:self.original_host.kill()
        if self.service is not None:self.service.close();self.service=None
        close=getattr(self.manager.supervisor,'close',None)
        if close is not None:close()
