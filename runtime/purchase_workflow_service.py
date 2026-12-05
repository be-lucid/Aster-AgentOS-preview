"""First real P Workflow session: candidate gate and original-effect barrier.

NOT_INTEGRATED / SDK_NOT_RUN. Worker dispatch, content-addressed assets and the
initial P contract's two exact input refs must be installed before using this.
prepare() precedes normal Confirm/Activate; await_candidate() follows Reserve,
source qualification and consume proof, but precedes Admit's short SendGrant.
The existing PurchaseService alone performs Admit, D/Source and accounting.
finish_effect() releases a confirmed original and records actual OS cleanup.
No old fenced Binding is revived and no lost start opportunity is replayed.
"""
from contextlib import closing
from datetime import datetime,timedelta,timezone
from pathlib import Path
import hashlib,json,os,sqlite3
from kernel_client import canonical,ref,wire
from purchase_native_recovery import instant
from purchase_workflow import sha,candidate_from_boot,material_hashes,barrier_request,validate_effect,declared_fault
from purchase_authority import write_new

OWNER='logical:purchase-owner'
PURPOSE='synthetic-purchase-s2'

class PurchaseKernel:
    """Fixed original owner, including StopJournal's bounded original lookup."""
    def __init__(self,service):self.service=service;self.database=service.manager.kernel.database
    def start_guard_request(self,role,args,witnesses):
        if role not in ('operator','supervisor','artifact'):raise RuntimeError('SDK_ROLE_SCOPE')
        return self.service.manager.kernel.start_guard_request(OWNER,args,witnesses)
    def rpc(self,role,method,args=None,witnesses=None,**options):
        if role not in ('operator','supervisor','artifact'):raise RuntimeError('SDK_ROLE_SCOPE')
        return self.service.commands.rpc(OWNER,method,args,witnesses,**options)
    def stop_rpc(self,role,method,args,witnesses):return self.rpc(role,method,args,witnesses,timeout=2)
    def stop_result(self,role,command):
        from kernel_client import Kernel
        receipt=Kernel.stop_result(self.service.manager.kernel,OWNER,command)
        if receipt is None:raise RuntimeError('SDK_ORIGINAL_EXIT_RECEIPT_UNKNOWN')
        if receipt.get('status')=='COMMITTED':
            # Cache only B's fingerprint-verified original response, never a
            # replacement command or a newly invented observation identity.
            key='command:'+OWNER+':'+command['requestId']
            with closing(sqlite3.connect(self.service.commands.path)) as db,db:
                db.execute('PRAGMA synchronous=FULL')
                row=db.execute('SELECT packet,receipt FROM native_rpc WHERE identity=?',(key,)).fetchone()
                if row is not None:
                    packet=json.loads(row[0])
                    if packet[:2]!=[OWNER,'submit'] or packet[2].get('command')!=command or (row[1] is not None and json.loads(row[1])!=receipt):raise RuntimeError('SDK_ORIGINAL_EXIT_CACHE_CONFLICT')
                    db.execute('UPDATE native_rpc SET receipt=? WHERE identity=? AND receipt IS NULL',(canonical(receipt),key))
        return receipt
    def submit(self,role,name,kind,payload,versions,until,witnesses=None):
        result=self.rpc(role,'submit',dict(command=wire('purchase-sdk-'+name,kind,payload,versions,until)),witnesses)
        if result['status']!='COMMITTED':raise RuntimeError('SDK_COMMAND_REJECTED')
        return result['result']

def scoped_manager(service,supervisor,capabilities,deadline,descriptors,*,journal_prefix='sdk',engine_profile=None,native_session='purchase-original-disposition'):
    from managed import Managed
    class SessionManager(Managed):
        def __init__(self):
            self.kernel=PurchaseKernel(service);self.supervisor=supervisor;self.capabilities=capabilities;self.deadline=deadline
            self.environment={};self.work_id='p';self.purpose=PURPOSE
            self.engine_build=sha(dict(image=supervisor.image.name,adapter=supervisor.adapter.name))
            if engine_profile is not None:
                self.profile=engine_profile;self.engine_build=engine_profile['hostBuild']['hex']
        def witnesses(self,names=None):return {value['ref']['objectId']:service.manager.artifacts.witness(value['ref']['objectId']) for value in descriptors}
        def command(self,role,name,kind,payload,entries=None,witnesses=None):
            if kind=='ObserveRun':
                # Original observations are allowed after the business window;
                # this deadline grants no new EXECUTE/QUERY opportunity.
                until=(datetime.now(timezone.utc)+timedelta(seconds=10)).strftime('%Y-%m-%dT%H:%M:%S.000Z')
                key=journal_prefix+('-exit-packet' if payload['observation']=='EXITED' else '-running-packet')
                packet=service.journal.get(key)
                if packet is None:
                    if engine_profile is not None:
                        from hetero_managed import typed
                        for witness in witnesses['runs'].values():
                            witness.update(engineNamespace=engine_profile['engineNamespace'],profileDigest=typed('ENGINE_PROFILE',engine_profile),deploymentRef=engine_profile['deploymentRef'],coverageClass='HOSTED_OS',runtimeInstance=payload['bindingRef']['objectId'],nativeSession=native_session,nativeInvocation=witness['nativeRef']['objectId'],sourceGeneration='1')
                    command=wire('purchase-'+journal_prefix+'-'+name,kind,payload,self.versions(**(entries or {})),until)
                    packet=service.journal.put(key,dict(command=command,witnesses=witnesses))
                if payload['observation']=='EXITED':
                    original=packet['witnesses']['runs'][packet['command']['payload']['observationId']]
                    receipt=supervisor.submit_stop_observation(self.kernel.rpc,original['startDispatchId'],role,packet['command'],packet['witnesses'])
                else:receipt=self.kernel.rpc(role,'submit',dict(command=packet['command']),packet['witnesses'])
                if receipt['status']!='COMMITTED':raise RuntimeError('SDK_OBSERVATION_REJECTED')
                return receipt['result']
            return super().command(role,'purchase-'+journal_prefix+'-'+name,kind,payload,entries,witnesses)
    return SessionManager()

class PurchaseWorkflowSession:
    def __init__(self,service,*,supervisor=None,capabilities=None,image_manifest=None,event_reader_factory=None):
        self.service=service;self.root=service.root/'sdk-workflow';self.root.mkdir(exist_ok=True)
        self.supervisor=supervisor;self.capabilities=capabilities;self.image_manifest=image_manifest
        self.owns_supervisor=supervisor is None;self.manager=None;self.events=None;self.event_reader_factory=event_reader_factory
    def wait(self,state,**fields):self.service.status=dict(state=state,**fields);return False
    def failed_wait(self):
        journal=self.service.journal;failed=journal.get('sdk-failed-exit');intent=journal.get('sdk-failure-intent')
        if failed is None:return self.wait('P_WAIT_SDK_ORIGINAL_EXIT')
        run=intent['run']
        return self.wait('P_WAIT_SDK_FAILED',runOriginal={key:run[key] for key in ('binding','prepare','dispatch')},exitResult='FAILED',slotState=failed['head']['slotState'],nativeReceipt=failed['receipt'],reason=intent['reason'],originalError=intent.get('error'))
    def latch(self,key,value):
        old=self.service.journal.get(key)
        if old is not None and old!=value:raise RuntimeError('SDK_ORIGINAL_IDENTITY_CONFLICT:'+key)
        return old if old is not None else self.service.journal.put(key,value)
    def inputs(self):
        s=self.service;config=s.profile.get('sdkWorkflow')
        if config is None:raise RuntimeError('SDK_INSTALLATION_REQUIRED')
        refs=config['inputRefs']
        if set(refs)!={'r5Ref','specRef'} or refs['r5Ref']==refs['specRef'] or any(value!=ref(value['objectId']) for value in refs.values()):raise RuntimeError('SDK_INPUT_SCOPE')
        producer=s.profile.get('producer','risk');message=s.box.read(producer,'p');s.box.adopted(producer,'p')
        if message!=s.message:raise RuntimeError('SDK_R5_ORIGINAL_CHANGED')
        spec=s.spec()
        with closing(sqlite3.connect(Path(s.manager.kernel.database).resolve().as_uri()+'?mode=ro',uri=True)) as db:
            db.execute('BEGIN');row=db.execute("SELECT body FROM purchase_s2_work WHERE tenant='t' AND domain='d' AND work='p'").fetchone()
            contract=db.execute("SELECT c.body,w.owner FROM work_items w JOIN work_contracts c ON c.tenant_id=w.tenant_id AND c.domain_id=w.domain_id AND c.work_id=w.work_id AND c.revision=w.contract_revision WHERE w.tenant_id='t' AND w.domain_id='d' AND w.work_id='p'").fetchone()
        state={} if row is None else json.loads(row[0]);approval=state.get('approval')
        if (s.journal.get('approved') is None or not isinstance(approval,list) or len(approval)!=3 or approval[1]!=sha(spec) or state.get('cut') is not None or state.get('report')!=message['reportDigest'] or state.get('projection')!=message['projection']):raise RuntimeError('SDK_APPROVAL_ORIGINAL_REQUIRED')
        if contract is None or contract[1]!='purchase-owner':raise RuntimeError('SDK_INPUT_SCOPE')
        contract=json.loads(contract[0]);scope=contract['dataScope']
        if contract['purpose']!=PURPOSE or PURPOSE not in scope['purposes'] or any(value not in scope['allowedRefs'] for value in refs.values()):raise RuntimeError('SDK_INPUT_SCOPE')
        until=min(s.deadline,approval[2],contract['deadline'])
        for value in (s.deadline,approval[2],contract['deadline']):instant(value)
        if instant(until)<=datetime.now(timezone.utc):raise RuntimeError('SDK_BUSINESS_WINDOW_EXPIRED')
        approved=dict(spec=spec,specSha256=sha(spec),approvalRef=ref(approval[0]),approvalSpecSha256=approval[1],approvalNotAfter=approval[2])
        materials=[dict(artifactRef=refs['r5Ref'],text=canonical(message).decode()),dict(artifactRef=refs['specRef'],text=canonical(approved).decode())]
        boot=dict(application='purchase-workflow',sessionId='purchase-workflow-'+sha(dict(report=message['reportDigest'],spec=sha(spec)))[:24],contextMaterials=materials,purchaseInputs=dict(refs,inputsSha256=sha(material_hashes(materials))))
        if config.get('testFault') is not None:
            boot['purchaseTestFault']=config['testFault'];declared_fault(boot)
        candidate_from_boot(boot)
        return self.latch('sdk-inputs',dict(boot=boot,deadline=until))
    def runtime(self,inputs,descriptors):
        if self.manager is not None:return self.manager
        s=self.service;image=Path(s.profile['image']).resolve()
        if str(image) not in s.manager.image_leases:raise RuntimeError('SDK_IMAGE_LEASE_REQUIRED')
        if self.image_manifest is None:
            from capabilities import registered_image
            self.image_manifest=registered_image('openjiuwen/python')
            if Path(self.image_manifest['image']).resolve()!=image:raise RuntimeError('SDK_IMAGE_SCOPE')
        if self.supervisor is None:
            from supervisor import Supervisor
            self.supervisor=Supervisor(self.root/'supervisor',image,recovery_rpc=PurchaseKernel(s).rpc,image_lease=s.manager.image_leases[str(image)])
        if self.capabilities is None:
            from capabilities import describe
            self.capabilities=describe(self.supervisor)
        if Path(self.supervisor.root).resolve()!=(self.root/'supervisor').resolve():raise RuntimeError('SDK_SUPERVISOR_SCOPE')
        self.manager=scoped_manager(s,self.supervisor,self.capabilities,inputs['deadline'],descriptors)
        self.manager.environment={'p-env':dict(bindingId='p-run:0',prepareDispatchId=s.journal.get('bound')['prepareDispatchId'],environmentId='synthetic-env',profile='DEV_SYNTHETIC',notAfter=inputs['deadline'])}
        return self.manager
    def prepare(self):
        s=self.service
        try:inputs=self.inputs()
        except (RuntimeError,KeyError,ValueError) as error:return self.wait('P_WAIT_SDK_APPROVED_INPUTS',reason=str(error))
        bound=s.journal.get('bound')
        if bound is None or bound['bindingRef']!=ref('p-run:0'):return self.wait('P_WAIT_SDK_BINDING')
        descriptors=s.journal.get('sdk-artifacts')
        if descriptors is None:
            s.manager.kernel.rpc(OWNER,'principal',dict(name='purchase-owner',kind='HUMAN'))
            values=[]
            for material in inputs['boot']['contextMaterials']:
                name=material['artifactRef']['objectId'];descriptor=s.manager.artifacts.publish(name,material['text'].encode(),'p',PURPOSE,media='application/json')
                witness=s.manager.artifacts.witness(name)
                s.manager.kernel.rpc(OWNER,'artifact',dict(work='p',purpose=PURPOSE,artifact=descriptor),{'artifacts':{name:witness}});values.append(descriptor)
            descriptors=self.latch('sdk-artifacts',values)
        manager=self.runtime(inputs,descriptors)
        context=s.journal.get('sdk-context')
        if context is None:
            context=manager.kernel.rpc('supervisor','context',dict(work='p',artifacts=descriptors,purpose=PURPOSE,expiry=inputs['deadline']),{'artifacts':manager.witnesses()})
            if context['value']['workRef']!=ref('p') or [entry['artifactRef'] for entry in context['value']['entries']]!=descriptors:raise RuntimeError('SDK_CONTEXT_SCOPE')
            context=self.latch('sdk-context',context)
        run=dict(binding='p-run:0',prepare=bound['prepareDispatchId'],manifest=context)
        if s.journal.get('sdk-prepared') is None:
            manager.kernel.rpc('supervisor','reference-release-purchase-prepare',dict(binding=run['binding'],dispatch=run['prepare']))
            prepared=dict(binding=run['binding'],manifest=context,adapter=str(manager.supervisor.adapter))
            receipt=self.prepare_receipt(run,prepared)
            if receipt is None:return self.wait('P_WAIT_SDK_PREPARE')
            if receipt.get('state')!='PREPARED' or receipt.get('probe',{}).get('authorityError')!=5:raise RuntimeError('SDK_PREPARE_UNPROVEN')
            from purchase_start_reconciliation import record_prepare_projection
            record_prepare_projection(manager,prepared,run['prepare'],'p-env');self.latch('sdk-prepared',receipt);s.checkpoint('sdk-prepared')
        self.run=run;s.status=dict(state='P_SDK_PREPARED');return True
    def prepare_receipt(self,run,prepared):
        return self.manager.supervisor.prepare(run['prepare'],prepared,self.manager.kernel.database)
    def start(self):
        s=self.service;journal=s.journal
        if journal.get('sdk-exited') is not None:s.status=dict(state='P_SDK_EXITED');return True
        if journal.get('sdk-failure-intent') is not None:
            if self.recover_failure():
                if journal.get('sdk-exited') is not None:s.status=dict(state='P_SDK_EXITED');return True
                self.failed_wait()
            return False
        if journal.get('sdk-started') is not None:
            if self.supervisor is None or journal.get('sdk-run')['prepare'] not in self.supervisor.processes:return self.wait('P_WAIT_SDK_ORIGINAL_START')
            with closing(sqlite3.connect(Path(s.manager.kernel.database).resolve().as_uri()+'?mode=ro',uri=True)) as db:
                current=db.execute("SELECT admission,desired_mode FROM run_bindings WHERE tenant_id='t' AND domain_id='d' AND binding_id='p-run:0' AND work_id='p'").fetchone()
            if current!=('ACTIVE','RUN'):return self.wait('P_WAIT_SDK_ORIGINAL_BINDING')
            return True
        if journal.get('sdk-start-intent') is not None:return self.wait('P_WAIT_SDK_ORIGINAL_START')
        if not all(journal.get(key) for key in ('activated','reserved','certified','qualified-consume')):return self.wait('P_WAIT_SDK_HOST_GATES')
        if not self.prepare():return False
        inputs=journal.get('sdk-inputs')
        with closing(sqlite3.connect(Path(s.manager.kernel.database).resolve().as_uri()+'?mode=ro',uri=True)) as db:
            row=db.execute("SELECT admission,desired_mode,activation_dispatch,prepare_dispatch,environment_ref,body FROM run_bindings WHERE tenant_id='t' AND domain_id='d' AND binding_id='p-run:0' AND work_id='p'").fetchone()
        if row is None or row[:2]!=('ACTIVE','RUN') or not row[2] or row[3]!=self.run['prepare']:return self.wait('P_WAIT_SDK_ORIGINAL_BINDING')
        body=json.loads(row[5])
        if row[4]!='synthetic-env' or body.get('environmentNotAfter')!=inputs['deadline']:return self.wait('P_WAIT_SDK_ENVIRONMENT')
        run=self.latch('sdk-run',dict(self.run,dispatch=row[2]));manager=self.manager
        from purchase_start_reconciliation import checkpoint_purchase_start,record_denied_start
        checkpoint_purchase_start(manager.supervisor,run)
        self.latch('sdk-start-intent',dict(binding=run['binding'],dispatch=run['dispatch'],bootSha256=sha(inputs['boot'])))
        s.checkpoint('sdk-start-intent')
        witnesses={'environment':manager.environment,'artifacts':manager.witnesses()}
        claimed=manager.kernel.rpc('supervisor','claim',dict(binding=run['binding'],dispatch=run['dispatch'],manifest=run['manifest']['manifestRef']['objectId'],configuration=dict(boot=inputs['boot'],qualificationKey=self.capabilities['qualificationKey'])),witnesses)
        if claimed.get('newStartAllowed') is not True:return self.wait('P_WAIT_SDK_ORIGINAL_START')
        def recheck():
            checkpoint_purchase_start(manager.supervisor,run)
            try:return manager.kernel.rpc('supervisor','recheck',dict(binding=run['binding'],dispatch=run['dispatch']),witnesses) is True
            except RuntimeError as error:
                if str(error)!='HOST:COMBINATION_UNSUPPORTED':raise
                record_denied_start(manager.supervisor,run);return False
        from start_guard import bind as bind_start_guard
        bind_start_guard(recheck,manager.kernel,run,witnesses,inputs['boot'])
        created=manager.supervisor.start(run['prepare'],inputs['boot'],recheck,start_dispatch=run['dispatch'])
        if created.get('state')!='CREATED_SUSPENDED' or not created.get('pid'):return self.wait('P_WAIT_SDK_ORIGINAL_START')
        self.latch('sdk-started',created);manager.observation(run,created,'RUNNING');s.checkpoint('sdk-started')
        s.status=dict(state='P_SDK_RUNNING');return True
    def fail(self,reason,event=None):
        s=self.service;run=s.journal.get('sdk-run');receipt=None;receipt_error=None
        try:receipt=self.supervisor.observe(run['prepare'])
        except Exception as error:receipt_error=dict(type=type(error).__name__,message=str(error))
        body=dict(version='purchase-sdk-error/1',reason=reason,workerFrame=event,run=run,osReceipt=receipt,receiptReadError=receipt_error,inputsSha256=s.journal.get('sdk-inputs')['boot']['purchaseInputs']['inputsSha256'])
        raw=canonical(body);digest=hashlib.sha256(raw).hexdigest();folder=self.root/'errors';folder.mkdir(exist_ok=True);path=folder/(digest+'.json')
        if not path.exists():write_new(path,body)
        elif path.read_bytes()!=raw:raise RuntimeError('SDK_ERROR_ORIGINAL_CONFLICT')
        saved=dict(path=str(path),sha256=digest,reason=reason)
        self.latch('sdk-error-'+digest,saved);s.journal.put('sdk-last-error',saved)
        try:self.recover_failure(reason)
        finally:raise RuntimeError(reason)
    def stop_original(self,dispatch):
        run=self.service.journal.get('sdk-run')
        if run is None or dispatch!=run['prepare']:raise RuntimeError('SDK_ORIGINAL_DISPATCH_REQUIRED')
        observed=self.supervisor.observe(dispatch)
        if observed.get('state') not in ('EXITED','FAILED','STOPPED_BEFORE_START') or observed.get('jobZeroActive') is not True or observed.get('cleanupComplete') is not True or observed.get('activeProcesses')!=0:self.supervisor.stop(dispatch,'sdk-original-cleanup-'+dispatch)
        receipt=self.supervisor.wait_cleanup(dispatch)
        process=self.supervisor.processes.get(dispatch)
        if process is not None:process.wait(timeout=5)
        return receipt
    def event_stream(self):
        if self.events is None:
            from purchase_worker_events import PurchaseWorkerEvents
            journal=self.service.journal;run=journal.get('sdk-run')
            self.events=(self.event_reader_factory or PurchaseWorkerEvents)(self.supervisor,run['prepare'],journal.get('sdk-inputs')['deadline'],self.stop_original)
        return self.events
    def read_event(self):
        from purchase_worker_events import PurchaseWorkerEventError
        events=self.event_stream();deadline=self.service.journal.get('sdk-inputs')['deadline']
        try:return events.read(deadline)
        except PurchaseWorkerEventError as error:
            frame=dict(event='sdk-reader-error',code=error.code,owner=error.owner,dispatch=error.dispatch,originalDeadline=error.original_deadline,detail=error.detail,pendingFrames=list(events.pending_frames))
            self.fail(error.code,frame)
    def close_events(self):
        if self.events is not None:
            receipt=self.events.close()
            started=self.service.journal.get('sdk-started')
            if (receipt is None or self.events.reader_alive or started is None or receipt.get('state') not in ('EXITED','FAILED') or receipt.get('jobZeroActive') is not True or receipt.get('cleanupComplete') is not True or receipt.get('activeProcesses')!=0 or str(receipt.get('pid'))!=str(started['pid']) or receipt.get('creationTime')!=started['creationTime']):raise RuntimeError('SDK_EVENT_READER_CLEANUP_UNPROVEN')
            return receipt
    def recover_failure(self,reason=None):
        """Project one actual failed exit; never settle/release the P exposure."""
        s=self.service;journal=s.journal
        if journal.get('sdk-exited') is not None:return True
        if journal.get('sdk-failed-exit') is not None:return True
        started=journal.get('sdk-started');run=journal.get('sdk-run')
        if started is None or run is None:return self.wait('P_WAIT_SDK_ORIGINAL_START')
        if journal.get('sdk-failure-intent') is None:
            self.latch('sdk-failure-intent',dict(reason=reason or 'SDK_SESSION_CLOSED',run=run,identity={key:started[key] for key in ('pid','creationTime')},error=journal.get('sdk-last-error')))
        try:
            if self.manager is None:self.runtime(journal.get('sdk-inputs'),journal.get('sdk-artifacts'))
            # Native identity includes the engine build observed for this exact
            # original process, even when recovery creates a fresh wrapper.
            running=journal.get('sdk-running-packet')
            if running is not None:
                witness=running['witnesses']['runs'][running['command']['payload']['observationId']]
                self.manager.engine_build=witness['engineBuild']['hex']
            receipt=journal.get('sdk-failure-cleanup')
            if receipt is None:
                receipt=self.stop_original(run['prepare'])
                self.close_events()
                if (receipt.get('state') not in ('EXITED','FAILED') or receipt.get('jobZeroActive') is not True or receipt.get('cleanupComplete') is not True or receipt.get('activeProcesses')!=0 or str(receipt.get('pid'))!=str(started['pid']) or int(started['pid'])<=0 or receipt.get('creationTime')!=started['creationTime']):raise RuntimeError('SDK_FAILED_EXIT_UNPROVEN')
                self.latch('sdk-failure-cleanup',receipt);s.checkpoint('sdk-failure-cleanup')
            else:self.close_events()
            packet=journal.get('sdk-exit-packet');result='FAILED' if packet is None else packet['command']['payload'].get('result')
            if result not in ('FAILED','FINISHED'):raise RuntimeError('SDK_ORIGINAL_EXIT_PACKET_REQUIRED')
            head=self.manager.observation(run,receipt,'EXITED',result)
            if head['slotState']!='RELEASED':return self.wait('P_WAIT_SDK_ORIGINAL_EXIT')
            key='sdk-exited' if result=='FINISHED' else 'sdk-failed-exit'
            self.latch(key,dict(receipt=receipt,head=head));self.supervisor.release_completed(run['prepare']);s.checkpoint('sdk-failed-exit' if result=='FAILED' else 'sdk-exited')
            return True
        except (RuntimeError,TimeoutError,OSError) as error:
            journal.put('sdk-failure-recovery-error',dict(type=type(error).__name__,reason=str(error)))
            return self.wait('P_WAIT_SDK_ORIGINAL_EXIT',reason=str(error))
    def sdk_loaded(self,event):
        if not isinstance(event,dict) or event.get('event')!='native-loaded' or event.get('application')!='purchase-workflow' or event.get('engineNamespace')!='openjiuwen/python':return False
        sources=event.get('sources',{});files={row['path']:row['sha256'] for row in self.image_manifest['files']};image=Path(self.service.profile['image']).resolve()
        if set(sources)!={'Workflow','WorkflowComponent','Start','End'}:return False
        for value in sources.values():
            path=Path(value['path']).resolve()
            if not path.is_relative_to(image) or files.get(path.relative_to(image).as_posix())!=value['sha256'] or hashlib.sha256(path.read_bytes()).hexdigest()!=value['sha256']:return False
        return True
    def await_candidate(self):
        if self.service.journal.get('sdk-exited') is not None:self.service.status=dict(state='P_SDK_EXITED');return True
        if not self.start():return False
        s=self.service;journal=s.journal;run=journal.get('sdk-run');inputs=journal.get('sdk-inputs');sup=self.supervisor
        if journal.get('sdk-booted') is None:
            event=self.read_event()
            if not isinstance(event,dict) or event.get('event')!='booted' or str(event.get('pid'))!=str(journal.get('sdk-started')['pid']) or event.get('credentialInherited') is not False:self.fail('SDK_BOOT_UNPROVEN',event)
            self.latch('sdk-booted',event)
        if journal.get('sdk-materials') is None:
            event=self.read_event()
            if event!=dict(event='context-loaded',materials=material_hashes(inputs['boot']['contextMaterials'])):self.fail('SDK_CONTEXT_BYTES_CHANGED',event)
            self.latch('sdk-materials',event)
        if journal.get('sdk-loaded') is None:
            event=self.read_event()
            if not self.sdk_loaded(event):self.fail('SDK_WORKFLOW_IDENTITY_UNPROVEN',event)
            self.latch('sdk-loaded',event)
        if journal.get('sdk-candidate') is None:
            event=self.read_event();expected=candidate_from_boot(inputs['boot'])
            if event!=dict(event='purchase-candidate',workflowState='COMPLETED',candidate=expected,candidateSha256=sha(expected)):self.fail('SDK_CANDIDATE_CHANGED',event)
            self.latch('sdk-candidate',expected);s.checkpoint('sdk-candidate')
        if journal.get('sdk-barrier') is None:
            event=self.read_event()
            if not isinstance(event,dict) or set(event)!={'event','kind','call','request'} or event['event']!='request' or event['kind']!='PURCHASE_EFFECT_BARRIER' or not isinstance(event['call'],str) or not event['call'] or event['request']!=barrier_request(journal.get('sdk-candidate')):self.fail('SDK_EFFECT_BARRIER_SCOPE',event)
            self.latch('sdk-barrier',event);s.checkpoint('sdk-effect-barrier')
        s.status=dict(state='P_SDK_CANDIDATE_READY');return True
    def confirmed_effect(self):
        s=self.service;journal=s.journal;candidate=journal.get('sdk-candidate');effect=journal.get('effect')
        if effect is None:return None
        mapping=journal.get('mapping')
        if mapping is None or mapping.get('parameters')!=candidate['parameters'] or mapping.get('businessKey')!=candidate['businessKey'] or effect.get('requestId')!='p-'+candidate['businessKey']:self.fail('SDK_ORIGINAL_EFFECT_IDENTITY')
        with closing(sqlite3.connect(Path(s.manager.kernel.database).resolve().as_uri()+'?mode=ro',uri=True)) as db:
            db.execute('BEGIN');attempt=db.execute("SELECT action_id,purpose,binding_id,mapped_digest,mapped_body FROM attempts WHERE tenant_id='t' AND domain_id='d' AND attempt_id='p-execute'").fetchone()
            action=db.execute("SELECT effect_knowledge FROM actions WHERE tenant_id='t' AND domain_id='d' AND action_id='p-action'").fetchone()
        if attempt is None or attempt[:4]!=('p-action','EXECUTE','p-run:0',sha(mapping)) or json.loads(attempt[4])!=mapping:self.fail('SDK_ORIGINAL_EFFECT_IDENTITY')
        if action!=('CONFIRMED',):return None
        result=dict(barrier_request(candidate),actionRef=ref('p-action'),attemptRef=ref('p-execute'),requestId=effect['requestId'],observationId=effect['observation']['observationId'],effectKnowledge='CONFIRMED')
        return validate_effect(candidate,result)
    def reply_original(self,run,reply,*,fresh):
        if not fresh:return False
        self.supervisor.respond(run['prepare'],reply)
        return True

    def finish_effect(self):
        s=self.service;journal=s.journal
        if journal.get('sdk-exited') is not None:s.status=dict(state='P_SDK_EXITED');return True
        if journal.get('sdk-failure-intent') is not None:
            if self.recover_failure():
                if journal.get('sdk-exited') is not None:s.status=dict(state='P_SDK_EXITED');return True
                self.failed_wait()
            return False
        if journal.get('sdk-barrier') is None:return self.wait('P_WAIT_SDK_CANDIDATE')
        run=journal.get('sdk-run')
        if self.manager is None or run['prepare'] not in self.supervisor.processes:return self.wait('P_WAIT_SDK_ORIGINAL_START')
        if journal.get('sdk-replied') is None:
            reply=journal.get('sdk-reply-intent');fresh=reply is None
            if fresh:
                result=self.confirmed_effect()
                if result is None:return self.wait('P_WAIT_SDK_ORIGINAL_EFFECT')
                reply=self.latch('sdk-reply-intent',dict(call=journal.get('sdk-barrier')['call'],result=result));s.checkpoint('sdk-effect-reply-intent')
            if not self.reply_original(run,reply,fresh=fresh):return self.wait('P_WAIT_SDK_ORIGINAL_REPLY')
            self.latch('sdk-replied',True)
        if journal.get('sdk-terminal') is None:
            event=self.read_event();expected=dict(event='finished',result=journal.get('sdk-reply-intent')['result'],nativeSession='purchase-workflow',authority='ORIGINAL_OBSERVED',application='purchase-workflow')
            if event!=expected:self.fail('SDK_TERMINAL_CHANGED',event)
            self.latch('sdk-terminal',event)
        receipt=self.cleanup_receipt(run['prepare'])
        if receipt is None:return self.wait('P_WAIT_SDK_CLEANUP')
        started=journal.get('sdk-started')
        if receipt.get('state')!='EXITED' or receipt.get('exitCode')!=0 or not receipt.get('jobZeroActive') or not receipt.get('cleanupComplete') or receipt.get('activeProcesses')!=0 or str(receipt.get('pid'))!=str(started['pid']) or receipt.get('creationTime')!=started['creationTime']:self.fail('SDK_EXIT_UNPROVEN')
        self.close_events()
        head=self.manager.observation(run,receipt,'EXITED','FINISHED')
        if head['slotState']!='RELEASED':return self.wait('P_WAIT_SDK_ORIGINAL_EXIT')
        self.latch('sdk-exited',dict(receipt=receipt,head=head));self.supervisor.release_completed(run['prepare']);s.checkpoint('sdk-exited')
        s.status=dict(state='P_SDK_EXITED');return True
    def cleanup_receipt(self,dispatch):return self.supervisor.wait_cleanup(dispatch)
    def descriptor(self):
        return dict(root=str(self.root/'supervisor'),image=self.service.profile['image'],binding='p-run:0',run=self.service.journal.get('sdk-run'),started=self.service.journal.get('sdk-started'))
    def close(self):
        if self.owns_supervisor and self.supervisor is not None:
            try:
                if self.service.journal.get('sdk-started') is not None and self.service.journal.get('sdk-exited') is None:self.recover_failure('SDK_SESSION_CLOSED')
            finally:self.supervisor.close();self.supervisor=None;self.manager=None
