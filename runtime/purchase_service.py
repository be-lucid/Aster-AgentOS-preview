"""Fixed single-domain purchase service driven by a durable accepted R5 mailbox."""
from contextlib import closing
from datetime import datetime,timedelta,timezone
from pathlib import Path
from queue import Queue,Empty,Full
from threading import Thread,Event
import hashlib,json,os,secrets,sqlite3,subprocess
from kernel_client import canonical,ref,wire,extension_wire,recovery_query_send_policy
from controller_serving import ControllerIntent
from controller_handoff import AcceptedHandoff
from hosted_risk_recovery import OriginalRpcJournal
from purchase_authority import AuthorityInbox,write_new
ROOT=Path(__file__).resolve().parents[1]
P='purchase-owner';PV='purchase-verifier';PA='purchase-approver';CERT='quote-certifier';D='purchase-egress'
def h(value):return hashlib.sha256(canonical(value)).hexdigest()
def at(seconds):return (datetime.now(timezone.utc)+timedelta(seconds=seconds)).strftime('%Y-%m-%dT%H:%M:%S.000Z')

def original_scope(manager):
    """The same Kernel may own sibling authority/managed directories."""
    root=Path(manager.root).resolve();authority=Path(manager.kernel.database).resolve()
    if authority.is_relative_to(root):return root
    kernel_root=Path(manager.kernel.root).resolve()
    if not authority.is_relative_to(kernel_root) or not root.is_relative_to(kernel_root.parent):
        raise RuntimeError('PURCHASE_ORIGINAL_APPLICATION_SCOPE')
    return kernel_root.parent

class OwnedPipe:
    def __init__(self,args,log,*,max_frames=0):
        if type(max_frames) is not int or not 0<=max_frames<=64:raise ValueError('PURCHASE_PIPE_CAPACITY')
        self.log=log.open('ab');self.queue=Queue(maxsize=max_frames);self.closing=Event()
        env={k:v for k,v in os.environ.items() if k.upper() in ('SYSTEMROOT','WINDIR')}
        self.child=subprocess.Popen(list(map(str,args)),stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=self.log,env=env,creationflags=subprocess.CREATE_NO_WINDOW)
        def read():
            while True:
                line=self.child.stdout.readline(1024*1024+1)
                if max_frames:
                    while not self.closing.is_set():
                        try:self.queue.put(line,timeout=.1);break
                        except Full:pass
                    if self.closing.is_set():return
                else:self.queue.put(line)
                if not line:return
        self.thread=Thread(target=read,daemon=True);self.thread.start()
    def send(self,frame):self.child.stdin.write(canonical(frame)+b'\n');self.child.stdin.flush()
    def receive(self):
        try:line=self.queue.get(timeout=10)
        except Empty:raise RuntimeError('PURCHASE_SOURCE_ORIGINAL_UNKNOWN')
        if not line or len(line)>1024*1024 or not line.endswith(b'\n'):raise RuntimeError('PURCHASE_CHANNEL_CLOSED')
        return json.loads(line)
    def call(self,frame):self.send(frame);return self.receive()
    def close(self):
        self.closing.set()
        try:self.child.stdin.close()
        except (BrokenPipeError,OSError):pass
        try:self.child.wait(timeout=5)
        except subprocess.TimeoutExpired:self.child.kill();self.child.wait(timeout=5)
        self.thread.join(timeout=5);self.child.stdout.close();self.log.close()

class PurchaseService:
    def __init__(self,manager,profile):
        self.manager=manager;self.profile=profile;self.root=manager.root/'controller/purchase';self.root.mkdir(exist_ok=True)
        from capabilities import registered_image
        image=Path(profile['image']).resolve()
        if image!=Path(registered_image('openjiuwen/python')['image']).resolve() or str(image) not in manager.image_leases:raise RuntimeError('PURCHASE_IMAGE_SCOPE')
        self.producer=profile.get('producer','risk')
        self.box=AcceptedHandoff(manager.root/'controller/rp-handoff.db',manager.kernel.database);message=self.box.read(self.producer,'p')
        self.message=message;self.journal=ControllerIntent(self.root/'service.db',dict(profile=profile,report=message['reportDigest']))
        self.deadline=self.journal.get('deadline') or self.journal.put('deadline',at(120))
        self.commands=OriginalRpcJournal(self.root/'commands.db',manager.kernel.rpc)
        self.approval=AuthorityInbox(self.root/'approval',profile['approvalIssuer'])
        self.certification=AuthorityInbox(self.root/'certification',profile['qualificationIssuer'])
        self.d=self.source=None;self.owned_channels=True;self.status=dict(state='P_INITIALIZING');self.workflow=None
        self.accounting=None;self.native=None;self.first_target=None
        if 'billingInstallation' in profile:
            from purchase_accounting_service import PurchaseAccountingService
            self.accounting=PurchaseAccountingService(self)
        if profile.get('sdkWorkflow'):
            from purchase_workflow_service import PurchaseWorkflowSession
            self.workflow=PurchaseWorkflowSession(self)
        if profile.get('nativeContinuation'):
            if self.workflow is None:raise RuntimeError('P_DISPOSITION_ORIGINAL_SDK_REQUIRED')
            from purchase_native_service import PurchaseNativeService
            self.native=PurchaseNativeService(self)
        self.attach_channels(manager)
    def attach_channels(self,manager):
        channels=getattr(manager,'purchase_channels',None)
        if channels is None:return
        if self.journal.get('send-intent') is None:
            self.first_send_required=True;self.pending_channels=channels
            self.status=dict(state='P_WAIT_FIRST_SEND_AUTHORIZATION');return
        self.d=channels['d'];self.source=channels['source'];self.owned_channels=False
        generation=manager.kernel.rpc('operator','domain')['writerGeneration']
        self.journal.put('channel-restored-generation-'+str(generation),dict(dPid=self.d.child.pid,sourcePid=self.source.child.pid,currentFence=str(channels['fence'])))
    def checkpoint(self,stage,actors=None):
        callback=getattr(self.manager,'purchase_checkpoint',None)
        if callback is None:raise RuntimeError('PURCHASE_PARENT_PIN_REQUIRED')
        receipt=callback(stage,actors)
        self.journal.put('checkpoint-'+stage+'-generation-'+str(receipt['writerGeneration']),receipt)
    def recover_effect(self):
        from controller_application import PurchaseOriginal
        original=dict(action='p-action',attempt='p-execute',account='synthetic-account',d=str(self.root/'d.db'),source=str(self.root/'source.db'),bills=[])
        observation=PurchaseOriginal(original_scope(self.manager),original,authority=self.manager.kernel.database).observation()
        mapping=self.journal.get('mapping');request_id='p-'+mapping['businessKey']
        if observation is None or observation.get('rawResponse',{}).get('knowledge',observation.get('knowledge'))!='CONFIRMED':
            if observation is None or observation.get('rawResponse',{}).get('knowledge',observation.get('knowledge')) in ('POSSIBLE','UNKNOWN'):
                from purchase_query import PurchaseOriginalQuery
                return PurchaseOriginalQuery(self).tick()
            self.status=dict(state='P_WAIT_ORIGINAL_EFFECT');return False
        raw=observation.get('rawResponse',{})
        if (observation.get('subjectId')!='p-action' or observation.get('attemptId')!='p-execute' or observation.get('purpose')!='EXECUTE'
                or observation.get('mappedRequestDigest')!=h(mapping) or raw.get('requestId',request_id)!=request_id
                or raw.get('businessKey')!=mapping['businessKey'] or raw.get('parametersDigest')!=h(mapping['parameters'])):raise RuntimeError('PURCHASE_ORIGINAL_SCOPE')
        if 'requestId' not in raw:
            with closing(sqlite3.connect((self.root/'source.db').resolve().as_uri()+'?mode=ro',uri=True)) as db:
                receipt=db.execute('SELECT receipt FROM requests WHERE request_id=?',(request_id,)).fetchone()
                order=db.execute('SELECT amount FROM orders WHERE request_id=?',(request_id,)).fetchone()
            original=None if receipt is None else json.loads(receipt[0])
            if original is None or order is None or any(original.get(k)!=raw.get(k) for k in ('state','orderId','amount','quoteRevision')) or order[0]!=raw.get('amount'):raise RuntimeError('PURCHASE_SOURCE_ORIGINAL_REQUIRED')
            self.journal.put('effect-source-original',dict(requestId=request_id,receiptSha256=h(original),source=str(self.root/'source.db')))
        self.command(P,'observe','ObserveEffect',dict(actionRef=ref('p-action'),attemptRef=ref('p-execute'),sourceObservationRef=ref(observation['observationId'])),witnesses={'source':{observation['observationId']:observation}})
        self.journal.put('effect',dict(observation=observation,requestId=request_id));return True
    def revision(self):
        with closing(sqlite3.connect(Path(self.manager.kernel.database).resolve().as_uri()+'?mode=ro',uri=True)) as db:
            return str(db.execute("SELECT revision FROM work_items WHERE tenant_id='t' AND domain_id='d' AND work_id='p'").fetchone()[0])
    def prepare(self,role,name,kind,payload,entries=None,extension=None):
        domain=self.manager.kernel.rpc('logical:'+role,'domain');versions=dict(domain=dict(ref=ref('d'),revision=domain['revision']))
        versions.update({slot:dict(ref=ref(obj),revision=str(rev)) for slot,(obj,rev) in (entries or {}).items()})
        deadline=at(10) if kind in ('ObserveEffect','ObserveOriginalQueryEffect','RecordUsage','BindRecovery','RebindPreparedRecovery','QueryOriginal') or (kind=='AdmitAttempt' and payload.get('purpose')=='QUERY') else self.deadline
        if kind=='AdmitAttempt' and payload.get('purpose')=='QUERY' and extension is None:
            horizon=recovery_query_send_policy(ROOT,True).get('recovery_query_send_horizon_seconds',10)
            deadline=min(at(horizon),self.deadline)
        if extension:
            if extension=='purchase-s2-1':versions['work']=dict(ref=ref('p'),revision=self.revision())
            return extension_wire('purchase-service-'+name,kind,extension,ref('p' if extension=='purchase-s2-1' else 'd'),payload,versions,deadline)
        return wire('purchase-service-'+name,kind,payload,versions,deadline)
    def command(self,role,name,kind,payload,entries=None,witnesses=None,extension=None,prepared=None):
        role='logical:'+role;key='command:'+role+':purchase-service-'+name
        if self.commands.known(key):receipt=self.commands.replay(key)
        else:
            command=prepared or self.prepare(role[len('logical:'):],name,kind,payload,entries,extension)
            receipt=self.commands.rpc(role,'submit',dict(command=command),witnesses)
        if receipt['status']!='COMMITTED':raise RuntimeError('PURCHASE_COMMAND_REJECTED:'+str(receipt))
        return receipt['result']
    def purchase(self,role,name,operation,**fields):
        return self.command(role,name,'PurchaseS2',dict(operation=operation,**fields),extension='purchase-s2-1')
    def setup(self):
        roots=[];limits=[];purpose='synthetic-purchase-s2'
        for scope,dimension,unit,amount in [('purchase-scope','PURCHASE','TEST_CNY_FEN','24'),('query-scope','QUERY','TEST_QUERY_UNITS','4')]:
            resource=dict(dimension=dimension,unit=unit,amount=amount);grant=dict(grantId='p-'+scope,resourceScopeRef=ref(scope),beneficiaryRef=ref(P),resources=[resource],purpose=purpose,expiresAt=self.profile['credentialExpiry'])
            self.command(P,'grant-'+scope,'GrantRootResources',dict(grant,approvalRef=ref('approval')),{'resourceScope':(scope,0)},{'approvals':{'approval':h(grant)}});roots.append(ref(grant['grantId']));limits.append(resource)
        scope=lambda names:dict(allowedRefs=list(map(ref,names)),purposes=[purpose] if names else [])
        input_refs=list(self.profile.get('sdkWorkflow',{}).get('inputRefs',{}).values())+list(self.profile.get('firstSendContinuation',{}).get('inputRefs',{}).values())
        contract=dict(mode='DISCOVERY',purpose=purpose,goal=purpose,nonGoals=[],ownerRef=ref(P),deadline=self.deadline,
            dataScope=scope(['synthetic-account']+[v['objectId'] for v in input_refs]),toolScope=scope(['synthetic.purchase.submit.1']),modelScope=scope([]),
            delegationScope=dict(allowedPrincipals=[ref(P)],maxDepth='1',maxChildren='0'),resourceLimits=limits,stopConditions=[],criteria=[],
            closeRules=dict(requireAcceptedDelivery=True,allowUnresolvedWithOwner=True),recoveryPolicy=dict(ownerRef=ref(P),queryContractRef=ref('synthetic.purchase.query.1'),maxAutomaticQueries='2',queryReserve=[]),
            amendmentRules=dict(decisionRole='approver',requireImpactReview=True),adaptiveBounds=dict(maxCandidates='4',maxNoProgressRounds='2',maxChildDepth='1',maxChildren='0'))
        self.command(P,'work','AcceptWork',dict(workId='p',contract=contract,rootAllocationRefs=roots,inputRefs=[]))
        self.command(P,'plan','AcceptPlanPatch',dict(workRef=ref('p'),basePlanRevision='0',steps=[dict(stepId='purchase-step',operationContractRef=ref('synthetic.purchase.submit.1'),purpose='purchase')],dependencies=[],basisRefs=[]),{'work':('p',0),'contract':('contract:p:0',0),'plan':('plan:p',0)})
        adoption=self.purchase(P,'adopt','Adopt',handoff='r5-p1',producerRef=ref(self.producer),reportDigest=self.message['reportDigest'],scope='inventory-shortfall')
        if adoption['projection']!=self.message['projection']:raise RuntimeError('PURCHASE_R5_PROJECTION')
        self.box.adopted(self.producer,'p');self.purchase(PV,'verify','VerifyAdoption',dependencyDigest=adoption['dependencyDigest'])
        self.journal.put('adoption',adoption)
    def spec(self):
        projection=self.message['projection'];report=self.message['accepted']['outcome']['report']
        if projection['shortfall']!='7' or report['supplier']!='SUP-01' or report['sku']!='SKU-01':raise RuntimeError('PURCHASE_PROFILE_SCOPE')
        parameters=dict(organizationId='case-'+self.root.name,requisitionId='REQ-01',approvedBatchId='LOT-01',supplierId='SUP-01',
            lineItems=[dict(itemId='SKU-01',quantity=projection['shortfall'],unitPriceMinor='3')],totalMinor='21',currency='TEST_CNY_FEN',expectedRequisitionRevision='1')
        identity={k:parameters[k] for k in ('organizationId','requisitionId','approvedBatchId')};identity['obligationType']='PURCHASE_SUBMIT'
        from agentos_contracts import digest
        return dict(originWorkRef=ref('p'),planStepRef=ref('purchase-step'),occurrenceRef=ref('purchase-occurrence'),operationContractRef=ref('synthetic.purchase.submit.1'),parameters=parameters,
            parametersDigest=digest('ACTION_PARAMETERS',canonical(dict(kind='ACTION_PARAMETERS',schemaVersion='1',value=parameters))),effectDomain='synthetic-purchase',sourceAccountRef=ref('synthetic-account'),
            businessConflictRef=dict(identity,effectScope='synthetic-account:PURCHASE_SUBMIT'),maxExposure=[dict(dimension='PURCHASE',unit='TEST_CNY_FEN',amount='24')],contextManifestRef=ref('context'))
    def authority(self,box,name,role,purpose,payload,witnesses=None):
        key='command:logical:'+role+':purchase-service-'+name
        if self.commands.known(key):return self.command(role,name,'PurchaseS2',payload,prepared={},witnesses=witnesses)
        request=self.journal.get(name+'-request')
        if request is None:
            command=self.prepare(role,name,'PurchaseS2',payload,extension='purchase-s2-1')
            request=self.journal.put(name+'-request',dict(version='agentos-authority-inbox/1',purpose=purpose,deadline=self.deadline,
                installation=self.manager.image_lease_config,runId=self.profile['runId'],producerReport=self.message['reportDigest'],
                spec=self.spec() if purpose=='BUYER_APPROVAL' else None,command=command))
        response=box.poll(name,request)
        self.status=dict(state='P_WAIT_'+purpose,request=str(box.root/name/'request.json'),rejected=list(box.rejected))
        if response is None or response['decision']!='APPROVE':return None
        return self.command(role,name,'PurchaseS2',payload,prepared=request['command'],witnesses=witnesses)
    def bind(self):
        binding='p-run:0'
        refs=list(self.profile.get('sdkWorkflow',{}).get('inputRefs',{}).values())+list(self.profile.get('firstSendContinuation',{}).get('inputRefs',{}).values())
        bound=self.command(P,'bind','BindRun',dict(workRef=ref('p'),runId='p-run',deploymentRef=ref('synthetic-deployment'),scope=dict(allowedRefs=refs,purposes=['synthetic-purchase-s2'] if refs else []),capabilityRequirements=[],executionIntent=dict(kind='START')),
            {'work':('p',1),'contract':('contract:p:0',0)},{'engine-attestations':{'legacy-deployment:synthetic-deployment':dict(engineNamespace='openjiuwen/python',available=True)}})
        self.journal.put('bound',bound)
    def activate(self):
        binding='p-run:0';bound=self.journal.get('bound')
        environment={'environment':self.workflow.manager.environment if self.workflow is not None else {'p-env':dict(bindingId=binding,prepareDispatchId=bound['prepareDispatchId'],environmentId='synthetic-env',profile='DEV_SYNTHETIC',notAfter=self.deadline)}}
        if not self.journal.get('prepare-released'):
            self.manager.kernel.rpc('logical:'+P,'reference-release-purchase-prepare',dict(binding=binding,dispatch=bound['prepareDispatchId']))
            self.journal.put('prepare-released',True)
        confirmed=self.command(P,'confirm','ConfirmEnvironment',dict(bindingRef=ref(binding),appliedReceiptRef=ref('p-env')),{'binding':(binding,0)},environment)
        if not self.journal.get('qualified-activate') and self.qualify('activate') is None:return False
        self.command(P,'activate','ActivateBinding',dict(bindingRef=ref(binding),confirmationRef=confirmed['confirmationRef']),{'binding':(binding,1)},environment)
        self.journal.put('activated',True);return True
    def reserve(self):
        binding='p-run:0';spec=self.spec();spec['approvalRefs']=[ref('p-approval')]
        self.command(P,'reserve','ReserveAction',dict(actionId='p-action',bindingRef=ref(binding),spec=spec),{'work':('p',1),'contract':('contract:p:0',0),'plan':('plan:p',1),'binding':(binding,2)})
        self.journal.put('reserved',True)
    def qualify(self,phase):
        name='combination-'+phase;request=self.journal.get(name+'-request')
        if request is None:
            basis=self.manager.kernel.rpc('logical:'+P,'reference-qualification-basis',dict(binding='p-run:0',operation='PURCHASE_EXECUTE'))
            statement=dict(kind='COMBINATION_QUALIFIED',qualificationRef='standing-purchase-dev-only',basis=basis,validFrom=at(-1),validUntil=self.deadline,
                guarantees=[dict(name=name,state='SUPPORTED',evidenceRefs=['local-fixed-source'],phases=['PREPARE','ACTIVATE','CONSUME']) for name in ('contextFence','managedCut','originalResult','sourceCondition')])
            request=self.journal.put(name+'-request',dict(version='agentos-authority-inbox/1',purpose='COMBINATION',deadline=self.deadline,installation=self.manager.image_lease_config,runId=self.profile['runId'],producerReport=self.message['reportDigest'],statement=statement))
        response=self.certification.poll(name,request)
        self.status=dict(state='P_WAIT_COMBINATION',phase=phase,request=str(self.certification.root/name/'request.json'))
        if response is None or response['decision']!='APPROVE':return None
        envelope=dict(statement=request['statement'],signature=response['qualificationSignature']);path=self.root/('combination-proof-'+phase+'.json')
        if path.exists():
            if json.loads(path.read_bytes())!=envelope:raise RuntimeError('PURCHASE_QUALIFICATION_CONFLICT')
        else:write_new(path,envelope)
        config=json.loads(self.manager.kernel.config.read_bytes());slots=[v for v in config.get('reference_qualifications',[]) if v['binding']=='p-run:0' and v['operation']=='PURCHASE_EXECUTE']
        if len(slots)!=1:raise RuntimeError('PURCHASE_QUALIFICATION_SLOT')
        slots[0]['manifest_path']=str(path)
        slots[0]['manifest_sha256']=hashlib.sha256(path.read_bytes()).hexdigest()
        from controller_qualification import update_config
        update_config(self.manager.kernel,config)
        return self.journal.put('qualified-'+phase,request['statement']['basis'])
    def admit(self):
        spec=self.spec();identity={k:spec['parameters'][k] for k in ('organizationId','requisitionId','approvedBatchId')};identity['obligationType']='PURCHASE_SUBMIT';business=h(identity)
        fence=int(json.loads(self.manager.kernel.config.read_bytes()).get('sender_fence',1));dependency=self.journal.get('adoption')['dependencyDigest']
        mapping=dict(parameters=spec['parameters'],businessKey=business,providerIdempotencyKey='purchase/1:'+business,sourceFence=str(fence),quoteRef='Q-01',executionGuard=dict(work='p',epoch='0',dependencyDigest=dependency))
        action=self.manager.kernel.rpc('logical:'+P,'action',dict(action='p-action'));basis=self.journal.get('qualified-consume')
        payload=dict(actionRef=ref('p-action'),attemptId='p-execute',purpose='EXECUTE',mappedRequestRef=ref('mapping'),bindingRef=ref('p-run:0'),previousAttemptRefs=[],retryProofRefs=[],
            contextEpoch=basis['contextEpoch'],executionEpoch='0',dependencySetDigest=dict(kind='DEPENDENCY_SET',schemaVersion='1',algorithm='SHA-256',hex=dependency))
        self.command(P,'admit','AdmitAttempt',payload,{'action':('p-action',action['revision']),'binding':('p-run:0',2)},{'mappings':{'mapping':mapping}},extension='v40-reference-1')
        return self.journal.put('mapping',mapping)
    def send(self):
        # A persisted consumed-or-unknown opportunity is never replayed.
        if self.journal.get('send-intent') is not None:
            if self.journal.get('original-unknown') is not None and getattr(self,'native',None) is not None:
                self.native.initial();return False
            return self.recover_effect()
        if self.d is not None or self.source is not None:
            self.close();self.d=self.source=None
        mapping=self.journal.get('mapping');fence=mapping['sourceFence']
        life=self.manager.kernel.controller_lifecycle
        self.checkpoint('birth-intent',dict(SUPERVISOR=dict(pid=os.getpid(),instanceNonce=life.controller_nonce)))
        channels=self.manager.open_purchase_channels();self.d=channels['d'];self.source=channels['source'];self.owned_channels=False
        self.checkpoint('actors',channels['actors'])
        self.journal.put('send-intent',dict(attempt='p-execute',mapping=mapping))
        self.checkpoint('send-intent')
        grant=self.manager.kernel.rpc('logical:'+D,'send-grant',dict(attempt='p-execute'));self.d.send(dict(grant=grant,mapping=mapping));check=self.d.receive()
        if check.get('event')!='recheck':raise RuntimeError('PURCHASE_D_RECHECK')
        self.d.send(dict(ok=self.manager.kernel.rpc('logical:'+D,'recheck-send',dict(grant=check['grant']))));transport=self.d.receive()
        if transport.get('event')!='transport' or transport['mapping']!=mapping:raise RuntimeError('PURCHASE_D_TRANSPORT')
        params=mapping['parameters'];request_id='p-'+mapping['businessKey']
        actual=self.source.call(dict(method='execute',senderFence=fence,purchase=dict(requestId=request_id,requisition=params['requisitionId'],approvalLot=params['approvedBatchId'],operation='CREATE_ORDER',quoteRef='Q-01',quoteRevision='1',supplier='SUP-01',sku='SKU-01',quantity='7',unitPrice='3',currency='TEST')))
        if (actual.get('state')=='UNKNOWN' and self.profile.get('nativeContinuation',{}).get('allowOriginalUnknown') is True
                and actual.get('requestId')==request_id):
            self.d.send(dict(ok=dict(actual,knowledge='UNKNOWN',businessKey=mapping['businessKey'],parametersDigest=h(params))))
            observed=self.d.receive()['result']
            self.journal.put('original-unknown',dict(observation=observed,requestId=request_id));self.checkpoint('original-unknown')
            self.native.initial();return False
        if actual.get('state')!='COMMITTED' or actual.get('amount')!=params['totalMinor']:raise RuntimeError('PURCHASE_ORIGINAL_NOT_CONFIRMED')
        self.checkpoint('source')
        self.d.send(dict(ok=dict(actual,knowledge='CONFIRMED',businessKey=mapping['businessKey'],parametersDigest=h(params))));observed=self.d.receive()['result']
        self.checkpoint('spool')
        self.command(P,'observe','ObserveEffect',dict(actionRef=ref('p-action'),attemptRef=ref('p-execute'),sourceObservationRef=ref(observed['observationId'])),witnesses={'source':{observed['observationId']:observed}})
        self.journal.put('effect',dict(observation=observed,requestId=request_id))
        return True
    def settle(self):
        effect=self.journal.get('effect')
        query=self.journal.get('original-query')
        accounting=getattr(self,'accounting',None)
        if query is not None:
            from purchase_query import PurchaseOriginalQuery
            if not PurchaseOriginalQuery(self).charge(query):
                if accounting is None:self.status=dict(state='P_WAIT_ORIGINAL_BILL',dimension='QUERY')
                return False
        if accounting is not None:
            result=accounting.purchase()
            if not accounting.current(result):
                self.status=dict(state='P_WAIT_ORIGINAL_BILL',dimension='PURCHASE',billing=result);return False
            self.checkpoint('purchase-bill')
            self.journal.put('settled',result);return True
        if self.source is None:
            self.status=dict(state='P_WAIT_ORIGINAL_BILL');return False
        bill=self.source.call(dict(method='bill',dimension='PURCHASE',original=effect['requestId']));record=bill['recordId']
        self.checkpoint('purchase-bill-source')
        usage=dict(meterAuthority=ref('s2-source-meter'),accountRef=ref('synthetic-account'),resourceDimension='PURCHASE',unit='TEST_CNY_FEN',billableInvocationRef=ref('p-action:PURCHASE:TEST_CNY_FEN'),
            streamId=effect['requestId'],recordId=record,revision=bill['revision'],mode='CUMULATIVE',amount=bill['amount'],finalFlag=bill['final'],evidenceRef=ref(record))
        self.command(P,'bill-'+h(usage),'RecordUsage',usage,witnesses={'meters':{record:usage}})
        self.checkpoint('purchase-bill')
        if bill['final'] is not True:self.status=dict(state='P_WAIT_ORIGINAL_BILL',dimension='PURCHASE');return False
        self.journal.put('settled',bill);return True
    def tick(self):
        if not self.reconcile_consumed_sdk():return self.status
        consumed=bool(self.profile.get('firstSendContinuation') and self.journal.get('first-send-consumption-intent'))
        if getattr(self,'first_send_required',False):
            self.recover_first_send();return self.status
        if consumed and getattr(self,'first_target',None) is None:
            self.status=dict(state='P_WAIT_FIRST_SEND_CONSUMED_SDK_EVIDENCE');return self.status
        native=getattr(self,'native',None)
        if native is not None and native.recovery_pending():
            cold_original=native.reconcile_cold_original()
            if not cold_original:native.recovery()
            if native.runtime.journal.get('completed') is not None or cold_original:
                if self.journal.get('effect') is None:self.status=dict(state='P_WAIT_DISPOSITION_ORIGINAL_EFFECT');return self.status
                if self.journal.get('settled') is None and not self.settle():return self.status
                return self.finish_delivery()
            return self.status
        if not self.journal.get('adoption'):self.setup()
        target_config=self.profile.get('firstSendContinuation',{})
        if target_config.get('profile') and not self.journal.get('first-send-catalog'):
            request=self.journal.get('first-send-catalog-request')
            if request is None:request=self.journal.put('first-send-catalog-request',dict(version='agentos-authority-inbox/1',purpose='FIRST_SEND_CATALOG',deadline=self.deadline,installation=self.manager.image_lease_config,runId=self.profile['runId'],producerReport=self.message['reportDigest'],profile=target_config['profile'],qualification=target_config['qualificationRecord'],profileSha256=h(json.loads((self.manager.root/'purchase-installation.json').read_bytes()))))
            response=self.certification.poll('first-send-catalog',request)
            if response is None:self.status=dict(state='P_WAIT_FIRST_SEND_CATALOG');return self.status
            if response['decision']!='APPROVE':raise RuntimeError('FIRST_SEND_CATALOG_REJECTED')
            from v40_2_first_send_target_profile import register_target
            self.journal.put('first-send-catalog',register_target(self.manager.kernel,self.profile,self.commands))
        if not self.journal.get('approved'):
            approved=self.authority(self.approval,'approval',PA,'BUYER_APPROVAL',dict(operation='Approve',approval='p-approval',specDigest=h(self.spec())))
            if approved is None:return self.status
            self.journal.put('approved',approved)
        if not self.journal.get('bound'):self.bind()
        if not self.journal.get('qualified-prepare') and self.qualify('prepare') is None:return self.status
        if not consumed and self.workflow is not None and not self.journal.get('sdk-started'):
            if not self.workflow.prepare():return self.status
            life=self.manager.kernel.controller_lifecycle
            self.checkpoint('sdk-supervisor',dict(SUPERVISOR=dict(pid=os.getpid(),instanceNonce=life.controller_nonce)))
        if not self.journal.get('activated') and not self.activate():return self.status
        if not self.journal.get('reserved'):self.reserve()
        if not self.journal.get('certified'):
            proof='s2-conditional-quote-fixture-v1'
            certified=self.authority(self.certification,'source',CERT,'SOURCE_CERTIFICATION',dict(operation='QualifySource',proof=proof),{'approvals':{proof:h({'quote':'Q-01'})}})
            if certified is None:return self.status
            self.journal.put('certified',certified)
        if not self.journal.get('qualified-consume') and self.qualify('consume') is None:return self.status
        target=getattr(self,'first_target',None)
        active_workflow=target.workflow if target is not None else self.workflow
        active_journal=target.journal if target is not None else self.journal
        failed_consumed=bool(consumed and target is not None and active_journal.get('sdk-failed-exit'))
        if self.failed_first_send_original_ready():
            return self.finish_failed_first_send_original()
        if not failed_consumed and active_workflow is not None and not active_journal.get('sdk-exited') and not active_workflow.await_candidate():return self.status
        if not self.journal.get('mapping'):self.admit()
        if not self.journal.get('effect'):
            if not self.send():return self.status
            self.checkpoint('effect')
        if not self.journal.get('settled') and not self.settle():return self.status
        if native is not None:
            native.initial();return self.status
        if failed_consumed:
            if self.failed_first_send_original_ready():return self.finish_failed_first_send_original()
            self.status=dict(state='P_WAIT_FIRST_SEND_ORIGINAL_DELIVERY');return self.status
        # A confirmed Source bill remains payable when its SDK consumer fails.
        # Native completion gates delivery, separately from original accounting.
        if active_workflow is not None and not active_workflow.finish_effect():return self.status
        return self.finish_delivery()
    def reconcile_consumed_sdk(self):
        if (not self.profile.get('firstSendContinuation') or self.journal.get('first-send-consumption-intent') is None
            or not hasattr(self.manager,'first_send_recovery_state') or getattr(self,'_first_send_live_channels',None) is not None):return True
        completed=self.journal.get('first-send-consumed-sdk-reconciled')
        if completed is not None and getattr(self,'first_target',None) is not None:return True
        from purchase_first_send_recovery import current_ticket
        from purchase_first_send_target import PurchaseFirstSendTarget
        scope=current_ticket(self.manager.kernel.database,self.profile['firstSendContinuation']['ticketId'])['scope']
        authorization=self.journal.get('first-send-consumption-intent').get('authorization')
        if authorization is not None and any(scope.get(k)!=authorization['scope'].get(k) for k in ('targetRunId','writerGeneration')):
            raise RuntimeError('FIRST_SEND_CONSUMED_SDK_SCOPE_CHANGED')
        binding=scope['targetRunId']+':0'
        if completed is not None and completed.get('binding')!=binding:raise RuntimeError('FIRST_SEND_CONSUMED_SDK_SCOPE_CHANGED')
        old=getattr(self,'first_target',None) or PurchaseFirstSendTarget(self,scope=scope)
        # A disk marker does not restore the in-memory target after another
        # cold open. Keep the historical target attached, with no new start or
        # wait on its retired predecessor. ready() rechecks B/D/Source originals.
        self.first_target=old
        if completed is not None and (old.journal.get('sdk-failed-exit') is not None or old.journal.get('sdk-exited') is not None):return True
        try:
            if not old.retire_lost_sdk():return False
            self.journal.put('first-send-consumed-sdk-reconciled',dict(binding=binding,exitProjected=True,originalExecuteRetained=True))
            return True
        finally:old.close()
    def failed_first_send_original_ready(self):
        from purchase_first_send_delivery import ready
        return ready(self)
    def finish_failed_first_send_original(self):
        if self.journal.get('first-send-failed-sdk-original-disposition') is None:
            self.journal.put('first-send-failed-sdk-original-disposition',dict(binding=self.first_target.journal.get('sdk-run')['binding'],sdkResult='FAILED',originalWorkDeadline=self.deadline,newSdkOrQueryPermission=False))
        return self.finish_delivery()
    def finish_delivery(self):
        if not self.journal.get('settled'):self.status=dict(state='P_WAIT_ORIGINAL_BILL');return self.status
        if not self.journal.get('delivery-authorized'):self.status=dict(state='P_SETTLED');return self.status
        question=self.purchase(P,'open','OpenDelivery',actionRef=ref('p-action'))['question']
        self.checkpoint('p5-open')
        self.purchase('purchase-acceptor','claim','Claim',question=question)
        self.checkpoint('p5-claim')
        accepted=self.purchase('purchase-acceptor','accept','Decide',question=question,decision='Accept')
        self.checkpoint('p5-decide')
        self.status=dict(state='P_COMPLETED',accepted=accepted);return self.status
    def recover_expired_first_send(self):
        """Route an elapsed original ticket through existing cleanup, never reauthorize."""
        if self.journal.get('first-send-ticket') is None:
            return False
        from purchase_first_send_recovery import current_ticket
        original = current_ticket(self.manager.kernel.database, self.profile['firstSendContinuation']['ticketId'])
        until = datetime.fromisoformat(original['scope']['businessNotAfter'].replace('Z', '+00:00'))
        if datetime.now(timezone.utc) < until:
            return False
        from purchase_first_send_target import PurchaseFirstSendTarget
        if self.first_target is None:
            self.first_target = PurchaseFirstSendTarget(self)
        self.first_target.ready()
        return True
    def recover_first_send(self):
        from purchase_first_send import record_d_expiry
        refused = self.journal.get('first-send-d-refusal')
        if refused is not None:
            original = self.journal.get('first-send-consumption-intent')
            if not original or not record_d_expiry(self, original['authorization'], refused['response']):
                raise RuntimeError('PURCHASE_FIRST_SEND_ORIGINAL_CONFLICT')
            return
        if self.journal.get('first-send-consumption-intent') is not None:
            key='command:logical:purchase-owner:purchase-service-first-send-observe'
            if self.commands.known(key):
                receipt=self.commands.replay(key)
                if receipt['status']!='COMMITTED':raise RuntimeError('FIRST_SEND_ORIGINAL_EFFECT_COMMAND_REJECTED')
            live=getattr(self,'_first_send_live_channels',None)
            if live is not None:
                authorization,channels=live
                response=self.manager.first_send_parent('recover-authorized-purchase',authorization=authorization)
                if response.get('state')=='WAIT_ORIGINAL_RESULT':
                    response=self.manager.first_send_parent('resume-first-consumption',authorization=authorization)
                if response.get('state') == 'ORIGINAL_D_REFUSED':
                    if (response.get('authorizationRef') != authorization['authorizationRef']
                            or response.get('authorizationDigest') != authorization['authorizationDigest']
                            or not record_d_expiry(self, authorization, response.get('response'))):
                        raise RuntimeError('PURCHASE_FIRST_SEND_ORIGINAL_CONFLICT')
                    return
                from purchase_first_send import adopt_first_send_reply
                if adopt_first_send_reply(self,authorization,channels,response):
                    self.d=channels['d'];self.source=channels['source'];self.owned_channels=False
                    self.first_send_required=False;self.status=dict(state='P_FIRST_SEND_EFFECT_RECOVERED');return
            if self.recover_effect():self.first_send_required=False;self.status=dict(state='P_FIRST_SEND_EFFECT_RECOVERED')
            elif live is None:
                from purchase_first_send import original_d_refusal
                refusal = original_d_refusal(self, self.journal.get('first-send-consumption-intent'))
                if refusal:
                    self.status = dict(self.status, reason=refusal['reason'], originalDRefusal=refusal)
            return
        if self.profile.get('firstSendContinuation'):
            from purchase_first_send_recovery import PurchaseFirstSendRecovery
            try:ticket=PurchaseFirstSendRecovery(self).prepare()
            except RuntimeError as error:
                if self.recover_expired_first_send():return
                self.status=dict(state='P_WAIT_FIRST_SEND_OWNER_PROOF',reason=str(error));return
            if self.profile['firstSendContinuation'].get('profile'):
                from purchase_first_send_target import PurchaseFirstSendTarget
                key='command:logical:purchase-owner:purchase-first-send-authorize'
                if self.journal.get('first-send-authorize-recovered') is None and self.commands.known(key):
                    original=PurchaseFirstSendRecovery(self).authorize(None)
                    self.journal.put('first-send-authorize-recovered',original)
                if self.first_target is None:self.first_target=PurchaseFirstSendTarget(self)
                try:
                    if not self.first_target.ready():return
                    recovery=PurchaseFirstSendRecovery(self);recovery.authorize(self.first_target.config['targetRunId']+':0')
                except Exception as error:
                    if self.first_target.journal.get('first-error') is None:self.first_target.journal.put('first-error',dict(type=type(error).__name__,reason=str(error)))
                    self.status=dict(state='P_WAIT_FIRST_SEND_TARGET_SDK',reason=str(error));return
        try:authorization=self.manager.kernel.rpc('logical:'+D,'first-send-grant',dict(attempt='p-execute'))
        except RuntimeError as error:
            self.status=dict(state='P_WAIT_FIRST_SEND_TARGET_SDK' if self.profile.get('firstSendContinuation') and self.journal.get('first-send-ticket') is not None else 'P_WAIT_FIRST_SEND_AUTHORIZATION',reason=str(error));return
        callback=getattr(self.manager,'open_authorized_purchase_channels',None)
        if callback is None:
            self.status=dict(state='P_WAIT_FIRST_SEND_PARENT_CHANNELS',authorizationRef=authorization['authorizationRef']);return
        try:channels=callback(authorization)
        except Exception as error:
            if self.journal.get('first-send-parent-error') is None:self.journal.put('first-send-parent-error',dict(stage='open-authorized-purchase',type=type(error).__name__,reason=str(error)))
            self.status=dict(state='P_WAIT_FIRST_SEND_PARENT_CHANNELS',originalError=self.journal.get('first-send-parent-error'));return
        from purchase_first_send import consume_first_send
        self._first_send_live_channels=(authorization,channels)
        if consume_first_send(self,authorization,channels):
            self.d=channels['d'];self.source=channels['source'];self.owned_channels=False
            self.first_send_required=False;self.status=dict(state='P_FIRST_SEND_EFFECT_CONFIRMED')
    def authorize_delivery(self):
        if not self.journal.get('settled'):raise RuntimeError('PURCHASE_DELIVERY_NOT_READY')
        self.journal.put('delivery-authorized',True)
    def close(self):
        if getattr(self,'first_target',None) is not None:self.first_target.close()
        if getattr(self,'native',None) is not None:self.native.close()
        if self.workflow is not None:self.workflow.close()
        if self.owned_channels:
            for child in (self.d,self.source):
                if child is not None:child.close()
