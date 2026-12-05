"""Original READ recovery after the initial Supervisor owner/controller exits."""
from contextlib import closing
from hashlib import sha256
import json,os,sqlite3
from pathlib import Path
from hosted_risk_recovery import DurableHostedRiskEndpoints
from kernel_client import canonical,extension_wire,ref

def initial_inventory_reply(run,event,admission,observed):
    result=observed.get('result',{})
    if (observed.get('state')!='DONE' or observed.get('sendAllowed') is not False
            or observed.get('operationRef')!=admission['operationRef']
            or observed.get('fingerprint')!=admission['fingerprint']
            or observed.get('bindingRef')!=ref(run['binding']) or observed.get('startDispatchId')!=run['dispatch']
            or result.get('documentId')!=event['request']['documentId'] or not isinstance(result.get('content'),str)
            or sha256(result['content'].encode()).hexdigest()!=result.get('sha256')):
        raise RuntimeError('INITIAL_READ_ORIGINAL_MISMATCH')
    return dict(call=event['call'],status='COMMITTED',result=result,originalRef=admission['logicalOccurrenceRef'])

class InitialReadRecovery(DurableHostedRiskEndpoints):
    def inventory_step(self):
        with closing(sqlite3.connect(self.journal)) as db:
            recorded=db.execute("SELECT step FROM operations WHERE lane='Inventory'").fetchall()
        if len(recorded)!=1:raise RuntimeError('INITIAL_READ_ORIGINAL_STEP_REQUIRED')
        return json.loads(recorded[0][0])

    def reconcile(self):
        step=self.inventory_step();admission=self.commands.load('admit:'+step['dispatch'])
        if admission is None:
            # The first native admission reply was lost. No original identity
            # is available locally; do not replay admission or mint a send grant.
            return dict(state='ORIGINAL_PENDING')
        with self.original_commands():
            observed=self.manager.kernel.rpc('broker','native-original-result',dict(binding=self.original['binding'],
                dispatch=self.original['dispatch'],operation=admission['operationRef']['objectId'],fingerprint=admission['fingerprint']),
                {'artifacts':self.manager.witnesses()})
            reply=initial_inventory_reply(self.original,self.event,admission,observed)
            self._save(step,reply)
            fact=json.loads(reply['result']['content'])
            # This independent, read-only source check is keyed by the original
            # dispatch; it is not another native READ or a replacement Worker.
            if self.source.inventory(step,fact,original=False)!=fact:
                raise RuntimeError('INITIAL_READ_SOURCE_CONFLICT')
            head=self.manager.kernel.rpc('coordinator','risk-service-head',{'work':self.manager.work_id})
            if head['pendingStep']==step:
                domain=self.manager.kernel.rpc('source','domain')
                versions=dict(domain=dict(ref=ref('d'),revision=domain['revision']),
                              risk=dict(ref=ref(self.manager.work_id),revision=head['riskRevision']))
                payload=dict(operation='Complete',evidence=sha256(canonical(fact)).hexdigest(),
                             **{key:step[key] for key in ('round','ordinal','dispatch')})
                key='original-inventory-complete-'+sha256(canonical([step,versions])).hexdigest()
                command=extension_wire(key,'RiskReview','risk-s1-1',ref(self.manager.work_id),payload,versions,self.manager.deadline)
                receipt=self.manager.kernel.rpc('source','submit',{'command':command})
                if receipt['status']!='COMMITTED':raise RuntimeError('INITIAL_READ_COMPLETION_REJECTED:'+str(receipt))
        self._checkpoint(initialReadOriginal=observed)
        return dict(state='ORIGINAL_CONFIRMED',dispatch=step['dispatch'],originalRef=reply['originalRef'],step=step,result=fact)

    def close(self):
        if self.original['prepare'] not in self.cleaned:raise RuntimeError('INITIAL_READ_OWNER_EXIT_UNPROVEN')

class InitialReadController:
    """RecoveryOnly lifecycle using new OS owners and normal decision Services."""
    def __init__(self,manager,config):
        import capabilities
        from supervisor import Supervisor
        from hosted_risk_host import Trace
        from hosted_risk_process import HostedRiskProcess
        from hosted_risk_services import FixedRiskModelSource
        from reference_risk_executor import ReferenceRiskEndpoints
        self.manager=manager;self.config=config;self.root=Path(config['serviceRoot'])
        previous=capabilities.verify_image
        def leased(image):
            identity=manager.image_leases[str(Path(image).resolve())].identity()
            if identity['holderPid']!=os.getpid():raise RuntimeError('INITIAL_READ_IMAGE_OWNER')
            return identity['imageDigest']
        capabilities.verify_image=leased
        try:
            manager.supervisor=Supervisor(config['predecessor']['root'],config['predecessor']['image'],recovery_rpc=manager.kernel.rpc)
            target=config['target'].copy()
            target['supervisor']=Supervisor(target.pop('root'),target.pop('image'),recovery_rpc=manager.kernel.rpc)
        finally:capabilities.verify_image=previous
        self.predecessor=manager.supervisor;self.target=target['supervisor']
        source=ReferenceRiskEndpoints(config['predecessor']['image'],Path(config['inventory']),self.root/'model-source.db')
        endpoint=InitialReadRecovery(manager,config['original'],config['event'],target,config['selection'],source,
                                    FixedRiskModelSource(self.root/'model-source.db'),self.root/'native-journal.db',lambda event:None)
        self.endpoint=endpoint
        trace=Trace(self.root/'host-services-trace.ndjson')
        self.service=HostedRiskProcess(manager,endpoint,config['inventory'],self.root,trace)
        self.service.pids=[json.loads(line)['pid'] for line in (self.root/'host-processes.ndjson').read_bytes().splitlines()]

    def start(self,*,recover=True):
        run=self.config['original'];manager=self.manager
        receipt=self.predecessor.wait_cleanup(run['prepare'])
        if receipt['pid']<=0 or not receipt['cleanupComplete'] or not receipt['jobZeroActive'] or receipt['activeProcesses']!=0:
            raise RuntimeError('INITIAL_READ_OWNER_EXIT_UNPROVEN')
        binding=manager.kernel.rpc('supervisor','binding',{'binding':run['binding']})
        if binding['admission']!='RETIRED':
            manager.command('operator','initial-reader-stop-'+run['binding'],'SetRunMode',
                dict(bindingRef=ref(run['binding']),mode='STOP',reason='Initial reader owner exited'),
                {'binding':(run['binding'],int(binding['revision']))})
            manager.observation(run,receipt,'EXITED','STOPPED')
        self.endpoint.cleaned.add(run['prepare']);self.endpoint._checkpoint(initialReadLoss=dict(run=run,receipt=receipt))
        return dict(state='READY',hostPid=os.getpid(),handlesAtOpen=len(self.predecessor.processes),
                    channelsAtOpen=len(self.predecessor.adapter_channels),retired=dict(run=run,receipt=receipt))

    def begin(self,*,original_only=True):
        self.endpoint.reconcile();self.service.start();self.process=self.service.process
        with (self.root/'host-processes.ndjson').open('ab') as out:
            out.write(canonical(dict(pid=self.process.pid,hostPid=os.getpid()))+b'\n')
        return dict(state='STARTED',hostPid=os.getpid(),servicePid=self.process.pid)

    def close(self):
        self.service.close();self.predecessor.close();self.target.close()
        return dict(state='CLOSED',endpoint=self.endpoint.state,pids=self.service.pids)

    def kill(self):
        self.service.stop_process();self.predecessor.close();self.target.close()
