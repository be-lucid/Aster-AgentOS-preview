"""Ticket-bound WORK_CONTINUATION to an actual submit-capable SDK session.

The existing B routes own H08/H09, retirement, qualification and authorization.
This Service never creates a replacement Action/EXECUTE or extends its ceiling.
"""
from contextlib import closing
from copy import deepcopy
from datetime import datetime,timedelta,timezone
from pathlib import Path
import hashlib,json,sqlite3
from kernel_client import canonical,ref,extension_wire,wire
from controller_serving import ControllerIntent
from purchase_first_send import sha
from purchase_workflow_service import PurchaseWorkflowSession,PurchaseKernel,scoped_manager
from purchase_authority import write_new

OWNER='logical:purchase-owner'
PURPOSE='synthetic-purchase-s2'
def manifest_from_basis(config,basis,artifacts,until):
    keys=('workRevision','contractRevision','planRevision','oldBindingRevision','unresolvedRefs','unresolvedDigest','waitRefs','sourceObservationWatermarks','ownerRef')
    m={k:deepcopy(basis[k]) for k in keys}
    m.update(continuationRef=ref(config['continuationId']),workRef=ref('p'),oldBindingRef=ref(config.get('oldBinding','p-run:0')),targetDeploymentRef=config['profile']['deploymentRef'],targetProfileRef=config['profile']['profileRef'],targetScope=config['qualificationRecord']['scopeRef'],requiredCapabilities=[],confirmedArtifactRefs=[],dependencyRefs=[ref(config['ticketId'])],reason='WORK_CONTINUATION',validUntil=until,resourceSnapshotRef=deepcopy(artifacts['resources']),occurrenceMapRef=deepcopy(artifacts['occurrences']),targetContextManifestRef=deepcopy(artifacts['context']))
    return m

class JournalView:
    def __init__(self,own,original):self.own=own;self.original=original
    def get(self,key):return self.original.get(key) if key in ('approved','mapping','effect','adoption') else self.own.get(key)
    def put(self,key,value):return self.own.put(key,value)

class ServiceView:
    def __init__(self,target,until):
        self.original=target.service;self.root=target.root;self.deadline=until
        self.profile=deepcopy(self.original.profile);self.profile['sdkWorkflow']=dict(inputRefs=target.config['inputRefs'])
        fault=self.original.profile.get('sdkWorkflow',{}).get('testFault')
        if fault is not None:self.profile['sdkWorkflow']['testFault']=fault
        self.journal=JournalView(target.journal,self.original.journal)
    def __getattr__(self,name):return getattr(self.original,name)
    @property
    def status(self):return self.original.status
    @status.setter
    def status(self,value):self.original.status=value

class TargetWorkflow(PurchaseWorkflowSession):
    def __init__(self,target,until):
        self.target=target;super().__init__(ServiceView(target,until))
    def reconcile_denied_resume(self, run, inputs):
        from purchase_start_reconciliation import denied_resume_identity
        from supervisor import body_digest
        if self.manager is None:
            # Reopen the protected original journal after controller loss. Never
            # create a replacement preparation, launch, or process handle.
            if not (self.root / 'supervisor' / 'supervisor.db').is_file():
                return False
            self.runtime(inputs, self.service.journal.get('sdk-artifacts'))
        supervisor = self.supervisor
        if supervisor is None:
            return False
        with supervisor.lock:
            row = supervisor.db.execute(
                'SELECT s.prepare_dispatch,s.fingerprint,c.checkpoint FROM starts s '
                'JOIN purchase_start_checkpoints c ON c.dispatch_id=s.start_dispatch '
                'WHERE s.start_dispatch=?', (run['dispatch'],)).fetchone()
            if row is None or row[:2] != (run['prepare'], body_digest(inputs['boot'])):
                return False
            from supervisor import open_receipt, parse_strict
            private = Path(supervisor.row(run['prepare'])[2])
            try:
                with open_receipt(private / 'os-receipt.json') as stream:
                    body = stream.read(16385)
            except (PermissionError, FileNotFoundError):
                return False
            if len(body) > 16384:
                raise ValueError('OS_RECEIPT_LIMIT')
            receipt = parse_strict(body)
            if not denied_resume_identity(run, json.loads(row[2]), receipt):
                return False
            if supervisor.release_completed(run['prepare']) != receipt:
                raise RuntimeError('FIRST_SEND_ORIGINAL_START_CONFLICT')
        # A suspended child has an OS identity but produced no SDK result.
        # Use the ordinary original EXITED observation, without recording RUNNING.
        head = self.manager.observation(run, receipt, 'EXITED')
        if head.get('observation') != 'EXITED' or head.get('slotState') != 'RELEASED':
            return False
        self.latch('sdk-denied-resume-exit', dict(run=run, receipt=receipt, head=head))
        return True
    def runtime(self,inputs,descriptors):
        if self.manager is not None:return self.manager
        from supervisor import Supervisor
        from capabilities import registered_image,describe
        s=self.service;image=Path(s.profile['image']).resolve();self.image_manifest=registered_image('openjiuwen/python')
        if image!=Path(self.image_manifest['image']).resolve() or str(image) not in s.manager.image_leases:raise RuntimeError('FIRST_SEND_SDK_IMAGE_REQUIRED')
        self.supervisor=Supervisor(self.root/'supervisor',image,recovery_rpc=PurchaseKernel(s).rpc,image_lease=s.manager.image_leases[str(image)])
        self.capabilities=describe(self.supervisor)
        self.manager=scoped_manager(s,self.supervisor,self.capabilities,inputs['deadline'],descriptors,journal_prefix='first-send-sdk',engine_profile=self.target.config['profile'],native_session='purchase-workflow')
        self.manager.qualification=self.target.config['qualificationRecord'];self.manager.engine='openjiuwen/python'
        return self.manager
    def start(self):
        j=self.service.journal
        if j.get('sdk-denied-resume-exit'):
            return self.wait('P_FIRST_SEND_SDK_RESUME_DENIED',
                             reason=j.get('sdk-denied-resume-exit')['receipt']['launchGuard']['denialCode'])
        if j.get('sdk-started'):
            if self.supervisor is None or j.get('sdk-run')['prepare'] not in self.supervisor.processes:return self.wait('P_WAIT_FIRST_SEND_ORIGINAL_SDK_OWNER')
            return True
        if j.get('sdk-start-intent'):
            # A lost reply can be observed from the same live owner. A cold
            # wrapper cannot recreate its process handles or issue a new start.
            run=j.get('sdk-run');inputs=j.get('sdk-inputs')
            if self.reconcile_denied_resume(run, inputs):
                return self.wait('P_FIRST_SEND_SDK_RESUME_DENIED',
                                 reason=j.get('sdk-denied-resume-exit')['receipt']['launchGuard']['denialCode'])
            if self.supervisor is None or self.manager is None or run['prepare'] not in self.supervisor.processes:return self.wait('P_WAIT_FIRST_SEND_ORIGINAL_SDK_OWNER')
            from supervisor import body_digest
            started=self.supervisor.db.execute('SELECT prepare_dispatch,fingerprint FROM starts WHERE start_dispatch=?',(run['dispatch'],)).fetchone()
            if started is None:return self.wait('P_WAIT_FIRST_SEND_ORIGINAL_SDK_START')
            if started!=(run['prepare'],body_digest(inputs['boot'])):raise RuntimeError('FIRST_SEND_ORIGINAL_START_CONFLICT')
            created=self.supervisor.observe(run['prepare'])
            # This recovery path did not observe start() finish its resume wait.
            # A known suspended identity alone cannot be adopted as RUNNING.
            if created.get('state')!='RUNNING' or not created.get('pid') or not created.get('creationTime'):return self.wait('P_WAIT_FIRST_SEND_ORIGINAL_SDK_START')
            self.latch('sdk-started',created);self.manager.observation(run,created,'RUNNING');self.service.checkpoint('first-send-sdk-started');return True
        if not self.target.apply():return False
        run=j.get('sdk-run');inputs=j.get('sdk-inputs');manager=self.manager
        from purchase_start_reconciliation import checkpoint_purchase_start,record_denied_start
        checkpoint_purchase_start(manager.supervisor,run)
        self.latch('sdk-start-intent',dict(binding=run['binding'],dispatch=run['dispatch'],bootSha256=sha(inputs['boot'])));self.service.checkpoint('first-send-sdk-start-intent')
        witnesses={'environment':manager.environment,'artifacts':manager.witnesses()}
        claim=manager.kernel.rpc('supervisor','claim',dict(binding=run['binding'],dispatch=run['dispatch'],manifest=run['manifest']['manifestRef']['objectId'],configuration=dict(boot=inputs['boot'],qualificationKey=self.capabilities['qualificationKey'])),witnesses)
        if claim.get('newStartAllowed') is not True:return self.wait('P_WAIT_FIRST_SEND_ORIGINAL_SDK_START')
        def recheck():
            checkpoint_purchase_start(manager.supervisor,run)
            try:return manager.kernel.rpc('supervisor','recheck',dict(binding=run['binding'],dispatch=run['dispatch']),witnesses) is True
            except RuntimeError as error:
                if str(error)!='HOST:COMBINATION_UNSUPPORTED':raise
                record_denied_start(manager.supervisor,run);return False
        from start_guard import bind as bind_start_guard
        bind_start_guard(recheck,manager.kernel,run,witnesses,inputs['boot'])
        created=manager.supervisor.start(run['prepare'],inputs['boot'],recheck,start_dispatch=run['dispatch'])
        if created.get('state')!='CREATED_SUSPENDED' or not created.get('pid'):return self.wait('P_WAIT_FIRST_SEND_ORIGINAL_SDK_START')
        self.latch('sdk-started',created);manager.observation(run,created,'RUNNING');self.service.checkpoint('first-send-sdk-started');return True

class PurchaseFirstSendTarget:
    def __init__(self,service,*,scope=None):
        from purchase_first_send_recovery import current_ticket
        self.service=service;self.config=deepcopy(service.profile['firstSendContinuation'])
        scope=scope or current_ticket(service.manager.kernel.database,self.config['ticketId'])['scope']
        suffix='' if scope['targetRunId']==self.config['targetRunId'] else '-g'+scope['writerGeneration']
        if suffix:
            slot=next((v for v in self.config.get('successorSlots',[]) if v['binding']==scope['targetRunId']+':0'),None)
            if slot is None:raise RuntimeError('FIRST_SEND_INSTALLER_SUCCESSOR_SLOT_REQUIRED')
            self.config['proofSlot']=slot
        self.config.update(continuationId=scope['continuationId'],targetRunId=scope['targetRunId'],oldBinding=scope['oldBindingId'])
        self.root=service.root/('first-send-target'+suffix);self.root.mkdir(exist_ok=True)
        self.journal=ControllerIntent(self.root/'intent.db',dict(version='purchase-first-send-target/1',config=self.config));self.workflow=None;self.old_supervisor=None
    def retire_lost_sdk(self):
        run=self.journal.get('sdk-run');started=self.journal.get('sdk-started')
        if run is None or started is None:return self.wait('P_WAIT_FIRST_SEND_ORIGINAL_SDK_START')
        state=self.service.manager.first_send_recovery_state
        saved=state['saved'];receipt=json.loads(Path(state['exitReceipt']).read_bytes())
        role='PURCHASE_SDK_'+hashlib.sha256(run['binding'].encode()).hexdigest()[:16]
        original=saved['runtimeActors'].get(role);actual=receipt['actors'].get(role)
        if (original is None or actual is None or int(started['pid'])!=original['pid'] or actual['pid']!=original['pid']
            or actual.get('creationTime')!=started['creationTime'] or original.get('creationTime')!=started['creationTime']
            or actual.get('waitCompleted') is not True or actual.get('instanceNonce')!=original['instanceNonce']):raise RuntimeError('FIRST_SEND_SDK_ORIGINAL_CREATION_EXIT_REQUIRED')
        if self.workflow is None:self.workflow=TargetWorkflow(self,self.journal.get('sdk-inputs')['deadline'])
        if not self.workflow.recover_failure('FIRST_SEND_CONTROLLER_EXIT'):return False
        head=self.rpc('run',dict(binding=run['binding']));binding=self.rpc('binding',dict(binding=run['binding']))
        if head['slotState']!='RELEASED' or binding['admission']!='RETIRED' or binding['desiredMode']!='STOP':return self.wait('P_WAIT_FIRST_SEND_ORIGINAL_SDK_EXIT')
        return True
    def rpc(self,method,args=None,witnesses=None):return self.service.manager.kernel.rpc(OWNER,method,args,witnesses)
    def wait(self,state,**details):self.service.status=dict(state=state,**details);return False
    def submit(self,stage,build):
        packet=self.journal.get('packet-'+stage)
        if packet is None:packet=self.journal.put('packet-'+stage,build())
        key='command:'+OWNER+':'+packet['command']['requestId'];commands=self.service.commands
        receipt=commands.replay(key) if commands.known(key) else commands.rpc(OWNER,'submit',dict(command=packet['command']),packet['witnesses'])
        if receipt['status']!='COMMITTED':raise RuntimeError('FIRST_SEND_TARGET_COMMAND_REJECTED:'+str(receipt))
        return self.journal.put('result-'+stage,receipt['result'])
    def ticket(self):
        from purchase_first_send_recovery import current_ticket
        return current_ticket(self.service.manager.kernel.database,self.config['ticketId'])
    def publish(self,name,value):
        artifact=self.service.manager.artifacts.publish(name,canonical(value),'p',PURPOSE,'application/json');witness=self.service.manager.artifacts.witness(name)
        self.rpc('artifact',dict(work='p',purpose=PURPOSE,artifact=artifact),{'artifacts':{name:witness}})
        return artifact,witness
    def context(self,until):
        saved=self.journal.get('target-context')
        if saved:return saved
        self.rpc('principal',dict(name='purchase-owner',kind='HUMAN'))
        inputs=self.workflow.inputs();descriptors=[]
        for material in inputs['boot']['contextMaterials']:
            name=material['artifactRef']['objectId'];artifact=self.service.manager.artifacts.publish(name,material['text'].encode(),'p',PURPOSE,'application/json')
            self.rpc('artifact',dict(work='p',purpose=PURPOSE,artifact=artifact),{'artifacts':{name:self.service.manager.artifacts.witness(name)}});descriptors.append(artifact)
        self.journal.put('sdk-artifacts',descriptors)
        context=self.rpc('context',dict(work='p',artifacts=descriptors,purpose=PURPOSE,expiry=until),{'artifacts':{v['ref']['objectId']:self.service.manager.artifacts.witness(v['ref']['objectId']) for v in descriptors}})
        return self.journal.put('target-context',context)
    def versions(self,basis):
        pairs=dict(work=('p',basis['workRevision']),contract=('contract:p:'+basis['contractRevision'],basis['contractRevision']),plan=('plan:p',basis['planRevision']),oldBinding=(self.config['oldBinding'],basis['oldBindingRevision']))
        return dict(domain=dict(ref=ref('d'),revision=self.rpc('domain')['revision']),**{k:dict(ref=ref(v[0]),revision=str(v[1])) for k,v in pairs.items()})
    def prepare(self,until):
        def build():
            context=self.context(until);basis=self.rpc('continuation-basis',dict(work='p',binding=self.config['oldBinding']));artifacts={};witnesses={v['ref']['objectId']:self.service.manager.artifacts.witness(v['ref']['objectId']) for v in self.journal.get('sdk-artifacts')}
            for suffix,value in [('resources',basis['resourceSnapshot']),('occurrences',basis['occurrenceMap']),('context',context['value'])]:
                artifact,witness=self.publish(self.config['continuationId']+'-'+suffix,value);artifacts[suffix]=artifact;witnesses[artifact['ref']['objectId']]=witness
            pins=self.rpc('reference-continuation-prepare-basis',dict(work='p',binding=self.config['oldBinding']));manifest=manifest_from_basis(self.config,basis,artifacts,until)
            versions=self.versions(basis);versions['continuationHead']=dict(ref=ref(self.config['oldBinding']),revision='0');versions.update(control=pins['control'],context=pins['context'])
            return dict(command=extension_wire('purchase-first-target-h08'+('-'+self.config['targetRunId'] if self.config['oldBinding']!='p-run:0' else ''),'PrepareContinuation','v40-reference-1',ref('p'),dict(manifest=manifest,basis=pins['basis']),versions,until),witnesses=dict(artifacts=witnesses))
        return self.submit('h08',build)
    def retire_never_started(self,until):
        if self.journal.get('result-retire'):return
        if self.config['oldBinding']=='p-run:0' and self.service.profile.get('sdkWorkflow') is not None and self.service.journal.get('normal-prepared-exit') is not None:
            from services_purchase_prepared import verify_original
            saved=verify_original(self.service)
            self.journal.put('result-retire',dict(kind='ORIGINAL_PREPARATION_NEVER_STARTED',originalPreparationExit=saved));return
        if self.config['oldBinding']!='p-run:0':
            old=self.rpc('binding',dict(binding=self.config['oldBinding']));head=self.rpc('run',dict(binding=self.config['oldBinding']))
            if old['admission']!='RETIRED' or old['desiredMode']!='STOP' or head['slotState']!='RELEASED':raise RuntimeError('FIRST_SEND_ORIGINAL_SDK_EXIT_REQUIRED')
            self.journal.put('result-retire',dict(binding=old,run=head));return
        # This route is only for the original installation's legacy P with no
        # SDK launch. A native predecessor must recover its real original exit.
        if self.service.profile.get('sdkWorkflow') is not None:
            s=self.service;started=s.journal.get('sdk-started');run=s.journal.get('sdk-run')
            if not started or not run or run['binding']!='p-run:0' or s.workflow is None:raise RuntimeError('FIRST_SEND_ORIGINAL_SDK_EXIT_REQUIRED')
            state=getattr(s.manager,'first_send_recovery_state',None)
            if state is not None:
                role='PURCHASE_SDK_'+hashlib.sha256(b'p-run:0').hexdigest()[:16];expected=state['saved']['runtimeActors'].get(role);exits=json.loads(Path(state['exitReceipt']).read_bytes());actual=exits.get('actors',{}).get(role)
                if (not expected or not actual or str(exits['writerGeneration'])!=str(state['saved']['writerGeneration'])
                        or int(started['pid'])!=expected['pid'] or started['creationTime']!=expected.get('creationTime')
                        or any(actual.get(k)!=expected.get(k) for k in ('pid','creationTime','instanceNonce')) or actual.get('waitCompleted') is not True):raise RuntimeError('FIRST_SEND_ORIGINAL_SDK_EXIT_REQUIRED')
            else:
                broker=getattr(s.manager,'services_purchase_broker',None)
                if (broker is None or broker.kernel is not s.manager.kernel or Path(broker.root).resolve()!=Path(s.root).resolve()
                        or s.journal.get('sdk-failed-exit') is None):raise RuntimeError('FIRST_SEND_ORIGINAL_SDK_EXIT_REQUIRED')
            if s.journal.get('sdk-failed-exit') is None:
                if not s.workflow.recover_failure('FIRST_SEND_ORIGINAL_CONTROLLER_EXIT'):raise RuntimeError('FIRST_SEND_ORIGINAL_SDK_EXIT_REQUIRED')
            failed=s.journal.get('sdk-failed-exit');receipt=None if failed is None else failed['receipt']
            if (receipt is None or int(receipt['pid'])!=int(started['pid']) or receipt['creationTime']!=started['creationTime']
                    or receipt.get('jobZeroActive') is not True or receipt.get('cleanupComplete') is not True or receipt.get('activeProcesses')!=0):raise RuntimeError('FIRST_SEND_ORIGINAL_SDK_EXIT_REQUIRED')
            with closing(sqlite3.connect(Path(s.manager.kernel.database).resolve().as_uri()+'?mode=ro',uri=True)) as db:
                row=db.execute("SELECT b.admission,b.desired_mode,h.observation,h.result,h.slot_state,h.body FROM run_bindings b JOIN runtime_run_heads h USING(tenant_id,domain_id,binding_id) WHERE b.tenant_id='t' AND b.domain_id='d' AND b.binding_id='p-run:0' AND b.work_id='p'").fetchone()
            if row is None or row[:5]!=('RETIRED','STOP','EXITED','FAILED','RELEASED') or json.loads(row[5])['processIdentity']!=dict(pid=str(started['pid']),creationTime=started['creationTime']):raise RuntimeError('FIRST_SEND_ORIGINAL_SDK_EXIT_REQUIRED')
            self.journal.put('result-retire',dict(kind='ACTUAL_ORIGINAL_SDK_FAILED_EXIT',binding='p-run:0',identity=started));return
        with closing(sqlite3.connect(Path(self.service.manager.kernel.database).resolve().as_uri()+'?mode=ro',uri=True)) as db:
            if db.execute("SELECT count(*) FROM runtime_launches WHERE tenant_id='t' AND domain_id='d' AND binding_id='p-run:0'").fetchone()[0]:raise RuntimeError('FIRST_SEND_ORIGINAL_SDK_EXIT_REQUIRED')
        binding=self.rpc('binding',dict(binding='p-run:0'));head=self.rpc('run',dict(binding='p-run:0'))
        image=Path(self.service.profile['image']).resolve()
        # Cold manager.supervisor is only predecessor metadata. Own one real
        # new Supervisor (and fresh namespace check) for both dispatches.
        inputs=self.journal.get('sdk-inputs')
        self.old_supervisor=self.workflow.runtime(inputs,self.journal.get('sdk-artifacts')).supervisor
        if Path(self.old_supervisor.image).resolve()!=image or str(image) not in self.service.manager.image_leases:raise RuntimeError('FIRST_SEND_ORIGINAL_SUPERVISOR_SCOPE')
        dispatch=binding['prepareDispatchId'];self.old_supervisor.prepare(dispatch,dict(binding='p-run:0',manifest=self.journal.get('target-context'),adapter=str(self.old_supervisor.adapter)),self.service.manager.kernel.database)
        self.old_supervisor.stop(dispatch,'first-send-never-started');receipt=self.old_supervisor.wait_cleanup(dispatch)
        if receipt['pid']!=0 or receipt['state']!='STOPPED_BEFORE_START' or not receipt['jobZeroActive'] or not receipt['cleanupComplete'] or receipt['activeProcesses']!=0:raise RuntimeError('FIRST_SEND_NEVER_STARTED_UNPROVEN')
        def build():
            name='purchase-first-target-old-not-started';payload=dict(bindingRef=ref('p-run:0'),observationId=name,sourceRevision=str(int(head['sourceRevision'])+1),observation='NOT_STARTED',exitEvidenceRef=ref(name+'-proof'))
            witness=dict(payload=payload,prepareDispatchId=dispatch,jobZeroActive=True,cleanupComplete=True,inflightStartCleared=True,neverStarted=True,originalPrepareExit=receipt)
            return dict(command=wire(name,'ObserveRun',payload,dict(domain=dict(ref=ref('d'),revision=self.rpc('domain')['revision'])),until),witnesses=dict(runs={name:witness}))
        self.submit('retire',build)
    def commit(self,until):
        def build():
            from hetero_managed import typed
            manifest=self.journal.get('packet-h08')['command']['payload']['manifest'];basis=self.rpc('continuation-basis',dict(work='p',binding=self.config['oldBinding']));pins=self.rpc('reference-continuation-commit-basis',dict(continuation=self.config['continuationId']))
            versions=self.versions(basis);versions['continuation']=dict(ref=ref(self.config['continuationId']),revision='0');versions.update({k:pins[k] for k in ['control','context','qualification']})
            payload=dict(continuationRef=ref(self.config['continuationId']),manifestDigest=typed('CONTINUATION_MANIFEST',manifest),targetRunId=self.config['targetRunId'],**{k:pins[k] for k in ['basisDigest','ledgerWatermark','recoveryWitnessRefs']})
            return dict(command=extension_wire('purchase-first-target-h09'+('-'+self.config['targetRunId'] if self.config['oldBinding']!='p-run:0' else ''),'CommitContinuation','v40-reference-1',ref('p'),payload,versions,until),witnesses=self.journal.get('packet-h08')['witnesses'])
        return self.submit('h09',build)
    def combination(self,phase):
        s=self.service;key='combination-'+phase
        if self.journal.get(key):return True
        request=self.journal.get(key+'-request');binding=self.config['targetRunId']+':0'
        if request is None:
            basis=self.rpc('reference-qualification-basis',dict(binding=binding,operation='PURCHASE_EXECUTE'))
            statement=dict(kind='COMBINATION_QUALIFIED',qualificationRef='first-send-target-dev-only',basis=basis,validFrom=datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%S.000Z'),validUntil=self.workflow.service.deadline,guarantees=[dict(name=n,state='SUPPORTED',evidenceRefs=['local-fixed-source-and-owned-runtime'],phases=['PREPARE','ACTIVATE','CONSUME']) for n in ['contextFence','managedCut','originalResult','sourceCondition']])
            request=self.journal.put(key+'-request',dict(version='agentos-authority-inbox/1',purpose='COMBINATION',deadline=self.workflow.service.deadline,installation=s.manager.image_lease_config,runId=s.profile['runId'],producerReport=s.message['reportDigest'],statement=statement))
        response=s.certification.poll('first-send-'+key+('-'+binding.replace(':','-') if self.config['oldBinding']!='p-run:0' else ''),request)
        if response is None:return self.wait('P_WAIT_FIRST_SEND_COMBINATION',phase=phase)
        if response['decision']!='APPROVE':raise RuntimeError('FIRST_SEND_COMBINATION_REJECTED')
        path=self.root/('combination-proof-'+phase+'.json');value=dict(statement=request['statement'],signature=response['qualificationSignature'])
        if not path.exists():write_new(path,value)
        elif json.loads(path.read_bytes())!=value:raise RuntimeError('FIRST_SEND_COMBINATION_ORIGINAL_CONFLICT')
        config=json.loads(s.manager.kernel.config.read_bytes());slot=next(v for v in config['reference_qualifications'] if v['binding']==binding and v['operation']=='PURCHASE_EXECUTE')
        slot.update(manifest_path=str(path),manifest_sha256=hashlib.sha256(path.read_bytes()).hexdigest())
        from controller_qualification import update_config
        update_config(s.manager.kernel,config)
        self.journal.put(key,True);return True
    def apply(self):
        j=self.journal;bound=j.get('result-h09');inputs=j.get('sdk-inputs');manager=self.workflow.runtime(inputs,j.get('sdk-artifacts'));binding=bound['newBindingRef']['objectId']
        prepare=bound['prepareDispatchId'];environment='first-send-env-'+binding
        manager.environment={environment:dict(bindingId=binding,prepareDispatchId=prepare,environmentId='appcontainer-'+binding,profile='DEV_SYNTHETIC',notAfter=inputs['deadline'])}
        if not self.combination('prepare'):return False
        if not j.get('prepared'):
            from purchase_start_reconciliation import record_prepare_projection
            self.rpc('reference-release-purchase-prepare',dict(binding=binding,dispatch=prepare))
            prepared=dict(binding=binding,manifest=j.get('target-context'),adapter=str(manager.supervisor.adapter));receipt=manager.supervisor.prepare(prepare,prepared,self.service.manager.kernel.database)
            if receipt['probe']['authorityError']!=5:raise RuntimeError('FIRST_SEND_AUTHORITY_NOT_PRIVATE')
            record_prepare_projection(manager,prepared,prepare,environment);j.put('prepared',True)
        from purchase_start_reconciliation import submit_reference_phase
        q=self.config['qualificationRecord'];attestation=dict(profileRef=self.config['profile']['profileRef'],receiptRef=ref(environment),coverageClass='HOSTED_OS',qualificationKey=q['key'],environmentDigest=q['environmentDigest'],policyDigest=q['policyDigest'])
        for kind,phase,witnesses in [('ConfirmEnvironment','confirmed',dict(environment=manager.environment,**{'engine-attestations':{'environment:'+binding:attestation}})),('ActivateBinding','activated',dict(environment=manager.environment))]:
            if j.get(phase):continue
            if kind=='ActivateBinding' and not self.combination('activate'):return False
            request={'ConfirmEnvironment':'confirm-','ActivateBinding':'activate-'}[kind]+binding;key='command:'+OWNER+':'+request
            if self.service.commands.known(key):
                receipt=self.service.commands.replay(key)
                if receipt['status']!='COMMITTED':raise RuntimeError('FIRST_SEND_TARGET_PHASE_REJECTED')
                result=receipt['result']
            else:result=submit_reference_phase(manager,binding,kind,witnesses)
            j.put(phase,result)
        if not self.combination('consume'):return False
        j.put('sdk-run',dict(binding=binding,prepare=prepare,dispatch=j.get('activated')['startDispatchId'],manifest=j.get('target-context')));return True
    def retire_expired_prepare(self):
        """Only retire this live owner's original preparation with no Start issued."""
        until=self.ticket()['scope']['businessNotAfter']
        now=datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%S.%f')[:-3]+'Z'
        if until>now:raise RuntimeError('FIRST_SEND_ORIGINAL_HORIZON_NOT_EXHAUSTED')
        j=self.journal
        if any(j.get(k) is not None for k in ('sdk-start-intent','sdk-started')):
            raise RuntimeError('FIRST_SEND_PREPARED_START_UNKNOWN')
        bound=j.get('result-h09');workflow=self.workflow
        if bound is None:
            if workflow is not None and getattr(workflow,'supervisor',None) is not None and workflow.supervisor.processes:
                return self.wait('P_WAIT_FIRST_SEND_ORIGINAL_PREPARE_EXIT')
            return True
        binding=self.config['targetRunId']+':0';dispatch=bound['prepareDispatchId']
        saved=j.get('expired-prepared-exit')
        if saved is not None:
            from services_purchase_prepared import verify_original_ledgers
            image=Path(self.service.profile['image']).resolve();expected=image.parents[2]/'.tools/native-worker-backend/supervisor-backend.exe'
            if (bound['newBindingRef']!=ref(binding) or saved['binding']!=binding or saved['prepare']!=dispatch
                    or Path(saved['backend']['executable']).resolve()!=expected):raise RuntimeError('FIRST_SEND_ORIGINAL_PREPARE_SCOPE')
            verify_original_ledgers(self.service.manager.kernel.database,self.root/'sdk-workflow/supervisor/supervisor.db',saved,binding=binding)
            return True
        original_backend=None
        backend_path=self.root/'sdk-workflow/supervisor/backend-exits.db'
        if backend_path.is_file():
            with closing(sqlite3.connect(backend_path.resolve().as_uri()+'?mode=ro',uri=True)) as db:
                row=db.execute('SELECT body FROM backend_exits WHERE dispatch=?',(dispatch,)).fetchone()
            if row is not None:original_backend=json.loads(row[0])
        if workflow is None and (j.get('expired-prepare-os') is not None or original_backend is not None):
            inputs=j.get('sdk-inputs');descriptors=j.get('sdk-artifacts')
            if inputs is None or descriptors is None or not (self.root/'sdk-workflow/supervisor/supervisor.db').is_file():
                return self.wait('P_WAIT_FIRST_SEND_ORIGINAL_PREPARE_EXIT')
            # Reopen only the original supervisor journal. runtime() acquires
            # no backend; the durable original OS proof below still owns exit.
            self.workflow=workflow=TargetWorkflow(self,inputs['deadline'])
            workflow.runtime(inputs,descriptors)
        sup=None if workflow is None else workflow.supervisor
        if sup is None or workflow.manager is None:
            return self.wait('P_WAIT_FIRST_SEND_ORIGINAL_PREPARE_EXIT')
        if bound['newBindingRef']!=ref(binding) or Path(sup.root).resolve()!=(self.root/'sdk-workflow/supervisor').resolve() or workflow.manager.supervisor is not sup:
            raise RuntimeError('FIRST_SEND_ORIGINAL_PREPARE_SCOPE')
        current=self.rpc('binding',dict(binding=binding))
        if current.get('prepareDispatchId')!=dispatch:raise RuntimeError('FIRST_SEND_ORIGINAL_PREPARE_SCOPE')
        from services_purchase_prepared import verify_receipt
        from supervisor import body_digest
        with sup.lock:
            expected=dict(binding=binding,manifest=j.get('target-context'),adapter=str(sup.adapter))
            if sup.row(dispatch)[0]!=body_digest(expected) or sup.db.execute('SELECT count(*) FROM starts WHERE prepare_dispatch=?',(dispatch,)).fetchone()!=(0,):
                raise RuntimeError('FIRST_SEND_PREPARED_START_UNKNOWN')
            with closing(sqlite3.connect(Path(self.service.manager.kernel.database).resolve().as_uri()+'?mode=ro',uri=True)) as db:
                if db.execute("SELECT count(*) FROM runtime_launches WHERE tenant_id='t' AND domain_id='d' AND binding_id=?",(binding,)).fetchone()!=(0,):
                    raise RuntimeError('FIRST_SEND_PREPARED_START_UNKNOWN')
            proof=j.get('expired-prepare-os')
            if proof is None and original_backend is not None:
                proof=dict(binding=binding,prepare=dispatch,receipt=original_backend.get('receipt'),backend=original_backend,ownerBackendPid=original_backend.get('pid'))
            if proof is None:
                if dispatch not in sup.processes:return self.wait('P_WAIT_FIRST_SEND_ORIGINAL_PREPARE_EXIT')
                process=sup.processes[dispatch];profile=sup.row(dispatch)[4]
                sup.stop(dispatch,'first-send-expired-prepare-'+binding)
                receipt=sup.wait_cleanup(dispatch);verify_receipt(receipt)
                sup.release_completed(dispatch)
                # Base Supervisor does not persist backend exits; use the same
                # existing recorder against the exact Popen we just waited.
                from cooperative_supervisor import CooperativeSupervisor
                CooperativeSupervisor.record_backend_exit(sup,dispatch,process,profile,receipt)
                with closing(sqlite3.connect((sup.root/'backend-exits.db').resolve().as_uri()+'?mode=ro',uri=True)) as db:
                    row=db.execute('SELECT body FROM backend_exits WHERE dispatch=?',(dispatch,)).fetchone()
                if row is None:raise RuntimeError('FIRST_SEND_ORIGINAL_PREPARE_BACKEND_REQUIRED')
                proof=dict(binding=binding,prepare=dispatch,receipt=receipt,backend=json.loads(row[0]),ownerBackendPid=process.pid)
            receipt=proof['receipt'];backend=proof['backend'];verify_receipt(receipt)
            with closing(sqlite3.connect((sup.root/'backend-exits.db').resolve().as_uri()+'?mode=ro',uri=True)) as db:
                stored=db.execute('SELECT body FROM backend_exits WHERE dispatch=?',(dispatch,)).fetchone()
            if stored is None or json.loads(stored[0])!=backend:raise RuntimeError('FIRST_SEND_ORIGINAL_PREPARE_BACKEND_REQUIRED')
            row=sup.db.execute('SELECT profile,receipt FROM dispatches WHERE dispatch_id=?',(dispatch,)).fetchone()
            image=Path(self.service.profile['image']).resolve();executable=image.parents[2]/'.tools/native-worker-backend/supervisor-backend.exe'
            if (proof['binding']!=binding or proof['prepare']!=dispatch or row is None or json.loads(row[1])!=receipt
                or backend.get('dispatch')!=dispatch or type(backend.get('pid')) is not int or backend['pid']<=0
                or backend['pid']!=proof['ownerBackendPid'] or backend.get('waitCompleted') is not True or backend.get('receipt')!=receipt
                or backend.get('instanceNonce')!=hashlib.sha256(row[0].encode()).hexdigest()
                or Path(backend.get('executable','')).resolve()!=executable):
                raise RuntimeError('FIRST_SEND_ORIGINAL_PREPARE_BACKEND_REQUIRED')
            if j.get('expired-prepare-os') is None:j.put('expired-prepare-os',proof)
        if j.get('expired-prepared-exit') is None:
            def build():
                head=self.rpc('run',dict(binding=binding));name='first-send-expired-prepare-'+binding
                payload=dict(bindingRef=ref(binding),observationId=name,observation='NOT_STARTED',sourceRevision=str(int(head['sourceRevision'])+1),exitEvidenceRef=ref(name+'-proof'))
                witness=dict(payload=payload,prepareDispatchId=dispatch,jobZeroActive=True,cleanupComplete=True,inflightStartCleared=True,neverStarted=True,originalPrepareExit=receipt,originalPrepareBackend=backend)
                observation_until=(datetime.now(timezone.utc)+timedelta(seconds=10)).strftime('%Y-%m-%dT%H:%M:%S.000Z')
                return dict(command=wire(name,'ObserveRun',payload,dict(domain=dict(ref=ref('d'),revision=self.rpc('domain')['revision'])),observation_until),witnesses=dict(runs={name:witness}))
            self.submit('expired-prepare-exit',build)
        head=self.rpc('run',dict(binding=binding));current=self.rpc('binding',dict(binding=binding))
        if any(head.get(k)!=v for k,v in dict(observation='NOT_STARTED',result='NONE',slotState='RELEASED').items()) or current.get('admission')!='RETIRED' or current.get('desiredMode')!='STOP':
            return self.wait('P_WAIT_FIRST_SEND_ORIGINAL_PREPARE_EXIT')
        if j.get('expired-prepared-exit') is None:
            j.put('expired-prepared-exit',dict(proof,head=head));self.service.checkpoint('first-send-expired-prepare-retired')
        return True
    def ready(self):
        if self.service.journal.get('first-send-ticket') is None:return self.wait('P_WAIT_FIRST_SEND_TICKET')
        until=self.ticket()['scope']['businessNotAfter']
        if until<=datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%S.000Z'):
            if self.workflow is None and self.journal.get('sdk-start-intent'):
                self.workflow = TargetWorkflow(self, self.journal.get('sdk-inputs')['deadline'])
            # sdk-run records the intended B run, not a Start dispatch. Only
            # original Supervisor.starts and B runtime_launches can prove one.
            unstarted = all(self.journal.get(k) is None for k in ('sdk-start-intent','sdk-started'))
            if unstarted:
                if not self.retire_expired_prepare():return False
            elif self.workflow is not None:
                if not self.journal.get('sdk-started') and self.journal.get('sdk-start-intent'):
                    if (not self.journal.get('sdk-denied-resume-exit')
                            and not self.workflow.reconcile_denied_resume(self.journal.get('sdk-run'), self.journal.get('sdk-inputs'))):
                        return self.wait('P_WAIT_FIRST_SEND_ORIGINAL_SDK_START')
                elif not self.workflow.recover_failure('FIRST_SEND_ORIGINAL_HORIZON_EXHAUSTED'):return False
            from purchase_first_send_escalation import record_first_send_horizon
            escalation=record_first_send_horizon(self.service)
            self.service.journal.put('first-send-owned-escalation',escalation)
            return self.wait('P_FIRST_SEND_OWNED_ESCALATION',escalation=escalation,firstError=self.journal.get('first-error') or self.service.journal.get('first-send-parent-error'))
        if self.workflow is None:self.workflow=TargetWorkflow(self,until)
        if not self.journal.get('result-h08'):self.prepare(until)
        self.retire_never_started(until)
        if not self.journal.get('result-h09'):self.commit(until)
        return self.workflow.await_candidate()
    def close(self):
        if self.workflow is not None:self.workflow.close()
        # old_supervisor belongs to workflow; its close owns both dispatches.
