"""Fixed Service admission through B and an independent native D HTTP sender."""
import hashlib,json,secrets,subprocess,time,os
from pathlib import Path
from fixed_service import FixedService
from hetero_managed import HeteroManaged,typed,artifact
from kernel_client import ref
from agentos_contracts import canonical
ROOT=Path(__file__).resolve().parents[1]

def claim_fresh_service_root(root):
    """Reserve a new state root atomically; existing state requires recovery."""
    path=Path(root).absolute();evidence=ROOT/'evidence'
    if '..' in path.parts or path==evidence or not path.is_relative_to(evidence):raise ValueError('SOURCE_ROOT_SCOPE')
    from installation_security import assert_private_ancestry
    assert_private_ancestry(path.parent)
    try:path.mkdir()
    except FileExistsError:raise RuntimeError('FIXED_SOURCE_EXISTING_STATE_RECOVERY_REQUIRED') from None
    return path


def service_bootstrap_inputs(installation):
    """Validate fixed bootstrap dependencies while startup still has no writable state."""
    from installation_security import assert_private_ancestry
    from installation_manifest import _pairs
    from image_lease import VerifiedImageLease
    def data(name,*,json_body=False):
        path=ROOT/name
        if not path.is_file():raise RuntimeError('FIXED_SOURCE_BOOTSTRAP_CHANGED:'+name)
        assert_private_ancestry(path)
        with path.open('rb') as stream:raw=stream.read(32*1024*1024+1)
        if len(raw)>32*1024*1024 or hashlib.sha256(raw).hexdigest()!=installation['files'].get(name):raise RuntimeError('FIXED_SOURCE_BOOTSTRAP_CHANGED:'+name)
        if not json_body:return raw
        try:return json.loads(raw,object_pairs_hook=_pairs)
        except (ValueError,TypeError) as error:raise RuntimeError('FIXED_SOURCE_BOOTSTRAP_JSON:'+name) from error
    image_name=installation.get('images',{}).get('agentscope/python')
    if not isinstance(image_name,str):raise RuntimeError('FIXED_SOURCE_IMAGE_MAPPING_REQUIRED')
    relative=Path(image_name)
    if relative.is_absolute() or '..' in relative.parts or not (ROOT/relative).resolve().is_relative_to(ROOT/'.tools/agentscope-images'):raise RuntimeError('FIXED_SOURCE_IMAGE_MAPPING_REQUIRED')
    image=ROOT/relative
    descriptor=data('config/engine-profiles/agentscope-image.json',json_body=True)
    rows=descriptor.get('files')
    configured_image=descriptor.get('image')
    if (not isinstance(rows,list) or not isinstance(configured_image,str)
            or not Path(configured_image).is_absolute() or os.path.normcase(configured_image)!=os.path.normcase(str(image))
            or descriptor.get('digest')!=image.name
            or hashlib.sha256(json.dumps(rows,sort_keys=True,separators=(',',':')).encode()).hexdigest()!=image.name):raise RuntimeError('FIXED_SOURCE_IMAGE_MAPPING_REQUIRED')
    expected={row['path']:row['sha256'] for row in rows}
    prefix=relative.as_posix().rstrip('/')+'/'
    registered={name[len(prefix):]:pin for name,pin in installation['files'].items() if name.startswith(prefix)}
    if len(expected)!=len(rows) or expected!=registered or 'python/python.exe' not in expected:raise RuntimeError('FIXED_SOURCE_IMAGE_MAPPING_REQUIRED')
    probe=data('evidence/phase2/e0/sdk-image-probe.json',json_body=True)
    faults=data('evidence/phase2/e3/supervisor-faults.json',json_body=True)
    if (probe.get('status')!='ACTUAL_SDK_PROBE_PASS' or faults.get('status')!='SUPERVISOR_OWNED_FAULTS_PASSED'
            or any(not isinstance(probe.get(k),str) or not probe[k] for k in ['commit','release'])):raise RuntimeError('MEASURED_ENGINE_EVIDENCE_REQUIRED')
    data('config/engine-profiles/agentscope-dependencies.json',json_body=True)
    data('contracts/hetero/commands.schema.json',json_body=True)
    adapter=data('config/adapter-manifests.json',json_body=True)
    try:
        spec=adapter['engines']['agentscope/python'];files=spec['files']
        adapter_pin=hashlib.sha256(json.dumps(files,sort_keys=True,separators=(',',':')).encode()).hexdigest()
        if (adapter['version']!='agentos-adapter-installation/1' or not files or spec['digest']!=adapter_pin
                or spec['relativePath']!='adapter/'+adapter_pin
                or any(Path(n).name!=n or not n.endswith('.py') or expected.get(spec['relativePath']+'/'+n)!=pin for n,pin in files.items())):raise ValueError('adapter')
    except (KeyError,TypeError,ValueError) as error:raise RuntimeError('ADAPTER_REGISTRATION_REQUIRED') from error
    if 'config/recovery-query-send-policy.json' in installation['files']:
        data('config/recovery-query-send-policy.json',json_body=True)
        from kernel_client import recovery_query_send_policy
        recovery_query_send_policy(ROOT,True)
    required={'.tools/agentscope-source/agentscope.whl','.tools/native-worker-backend/supervisor-backend.exe',
              'target/debug/private-storage-probe.exe','target/debug/image-verifier.dll','clients/python/agentos_contracts.py'}
    required.update(name for name in installation['files'] if name.startswith('runtime/'))
    required.add('contracts/operation-contracts.json' if 'contracts/operation-contracts.json' in installation['files'] else 'contracts/runtime-support.sql')
    for name in sorted(required):data(name)
    lease=VerifiedImageLease(image,expected)
    lease.close()

def service_installation_admission(acceptance=None):
    """Resolve one explicit installation identity before creating any runtime state."""
    from installation_security import assert_private_ancestry
    from installation_manifest import registry_root,MAX_MANIFEST,_pairs,read_manifest,require_manifest_pin
    if acceptance is None:
        manifest=ROOT/'installation-manifest.json'
        if not manifest.is_file():raise RuntimeError('FIXED_SOURCE_PUBLISHED_INSTALLATION_REQUIRED')
        expected=None
    else:
        manifest,expected=Path(acceptance[0]),acceptance[1]
        require_manifest_pin(expected)
    assert_private_ancestry(manifest)
    with manifest.open('rb') as stream:manifest_raw=stream.read(MAX_MANIFEST+1)
    if len(manifest_raw)>MAX_MANIFEST:raise RuntimeError('FIXED_SOURCE_MANIFEST_LIMIT')
    pin=hashlib.sha256(manifest_raw).hexdigest()
    if expected is not None and pin!=expected:raise RuntimeError('MANIFEST_CHANGED')
    installation=json.loads(manifest_raw,object_pairs_hook=_pairs)
    if Path(installation['root']).resolve()!=ROOT.resolve():raise RuntimeError('FIXED_SOURCE_INSTALLATION_ROOT_CHANGED')
    status=installation.get('status','')
    if acceptance is None:
        if not status.startswith('FROZEN_') or 'NOT_RELEASED' in status:raise RuntimeError('FIXED_SOURCE_PUBLISHED_INSTALLATION_REQUIRED')
        registered=registry_root()/(pin+'.json')
        if not registered.is_file():raise RuntimeError('FIXED_SOURCE_PUBLISHED_INSTALLATION_REQUIRED')
        assert_private_ancestry(registered)
        if read_manifest(registered,pin)!=installation:raise RuntimeError('MANIFEST_CHANGED')
    elif not status.endswith('_STAGED_NOT_RELEASED'):
        raise RuntimeError('FIXED_SOURCE_ACCEPTANCE_STAGE_REQUIRED')
    proof_path=ROOT/'config/fixed-service-transport-probe.json'
    assert_private_ancestry(proof_path)
    with proof_path.open('rb') as stream:raw=stream.read(262145)
    if len(raw)>262144:raise RuntimeError('FIXED_SOURCE_PROOF_LIMIT')
    if hashlib.sha256(raw).hexdigest()!=installation['files'].get('config/fixed-service-transport-probe.json'):raise RuntimeError('FIXED_SOURCE_PROOF_PIN_REQUIRED')
    proof=json.loads(raw,object_pairs_hook=_pairs)
    if proof.get('status')!='PASS_NATIVE_SOURCE_D_QUERY_TRANSPORT' or proof.get('candidateRoot')!=str(ROOT):raise RuntimeError('FIXED_SOURCE_CONTRACT_REQUIRED')
    names=['target/debug/service-source.exe','target/debug/service-egress.exe','runtime/fixed_service.py']
    for name in names+['target/debug/kernel-host.exe']:
        path=ROOT/name;assert_private_ancestry(path)
        with path.open('rb') as stream:actual=hashlib.file_digest(stream,'sha256').hexdigest()
        if installation['files'].get(name)!=actual or name in names and proof['programs'].get(name)!=actual:raise RuntimeError('FIXED_SOURCE_PROGRAM_CHANGED')
    service_bootstrap_inputs(installation)
    return dict(manifest=str(manifest),manifestSha256=pin,programs=proof['programs'])

class ServiceD:
    def __init__(self,root,kernel,source,token):
        self.root=Path(root);self.root.mkdir(parents=True,exist_ok=True);self.kernel=kernel
        from installation_security import assert_private_ancestry
        assert_private_ancestry(self.root)
        from installation_security import assert_secret_path,atomic_write_secret
        config=self.root/'source-credentials.json'
        expected=canonical({'origin':source.origin,'credentialId':'fixed-source-credential','token':token,'sourcePublicKey':source.source_public_key})
        try:atomic_write_secret(config,expected,create_only=True)
        except FileExistsError:pass
        assert_secret_path(config)
        with config.open('rb') as existing:actual=existing.read(262145)
        if actual!=expected:raise RuntimeError('SERVICE_D_CREDENTIAL_IDENTITY_CHANGED')
        stderr_path=self.root/'d-stderr.txt'
        if not os.path.lexists(stderr_path):
            try:atomic_write_secret(stderr_path,b'',create_only=True)
            except FileExistsError:pass
        assert_secret_path(stderr_path)
        with stderr_path.open('ab') as errors:
            self.process=subprocess.Popen([str(ROOT/'target/debug/service-egress.exe'),str(self.root/'d.db'),str(config)],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=errors,creationflags=subprocess.CREATE_NO_WINDOW)
        try:
            self.ready=json.loads(self.process.stdout.readline(1024))
            if self.ready!={'ready':self.process.pid}:raise RuntimeError('D_STARTUP_IDENTITY_REQUIRED')
            self.rechecks=0
        except BaseException:
            self.process.stdin.close()
            self.process.stdout.close()
            if self.process.poll() is None:self.process.kill()
            self.process.wait(15)
            raise
    def dispatch(self,grant,mapping,fault=None):
        self.process.stdin.write(canonical({'grant':grant,'mapping':mapping,'fault':fault})+b'\n');self.process.stdin.flush()
        while True:
            reply=json.loads(self.process.stdout.readline(262145))
            if reply.get('event')=='recheck':
                try:ok=self.kernel.rpc('egress','recheck-send',{'grant':reply['grant']})
                except RuntimeError:ok=False
                self.rechecks+=1;self.process.stdin.write(canonical({'ok':ok})+b'\n');self.process.stdin.flush();continue
            if 'error' in reply:raise RuntimeError('D:'+reply['error'])
            return reply['result']
    def close(self):
        self.process.stdin.close();self.process.wait(15);self.process.stdout.close()

class ServiceManaged(HeteroManaged):
    @classmethod
    def for_acceptance(cls,root,*,manifest,manifest_sha256,**kwargs):
        """Explicit local acceptance only; ordinary construction never selects a stage."""
        return cls(root,_acceptance=(manifest,manifest_sha256),**kwargs)
    @classmethod
    def for_guarded_acceptance(cls,root,*,manifest,manifest_sha256,**kwargs):
        """Start only in a dedicated manager process, before any service child."""
        return cls(root,_acceptance=(manifest,manifest_sha256),_generation_guarded=True,**kwargs)
    @classmethod
    def for_guarded_generation(cls,root,**kwargs):
        """Start a published installation in a dedicated guarded process."""
        return cls(root,_generation_guarded=True,**kwargs)
    @classmethod
    def replay_original_admission(cls,root,call_id,attempt):
        """Replay a saved B admission only; never obtain a grant or send."""
        return cls._replay_original_admission(root,call_id,attempt,None)
    @classmethod
    def replay_original_admission_for_acceptance(cls,root,call_id,attempt,*,manifest,manifest_sha256):
        return cls._replay_original_admission(root,call_id,attempt,(manifest,manifest_sha256))
    @classmethod
    def replay_guarded_original_admission(cls,root,call_id,attempt):
        return cls._fence_and_replay(root,call_id,attempt,None)
    @classmethod
    def replay_guarded_original_admission_for_acceptance(cls,root,call_id,attempt,*,manifest,manifest_sha256):
        return cls._fence_and_replay(root,call_id,attempt,(manifest,manifest_sha256))
    @classmethod
    def _fence_and_replay(cls,root,call_id,attempt,acceptance):
        from service_generation_guard import fence
        admission=service_installation_admission(acceptance)
        fence(root,admission['manifestSha256'])
        return cls._replay_original_admission(root,call_id,attempt,acceptance)
    @staticmethod
    def _open_admission_recovery_kernel(root,tokens):
        from kernel_client import Kernel
        kernel=object.__new__(Kernel);kernel.root=root/'authority';kernel.database=kernel.root/'b.db';kernel.config=kernel.root/'credentials.json';kernel.tokens=tokens;kernel.observations=None
        kernel.initialize_service_owners();kernel.command_line=[str(ROOT/'target/debug/kernel-host.exe'),str(kernel.database),str(kernel.config)]
        kernel._open_transport(kernel.command_line);return kernel
    @classmethod
    def _replay_original_admission(cls,root,call_id,attempt,acceptance):
        from installation_security import assert_private_ancestry,assert_secret_path
        from installation_manifest import _pairs
        admission=service_installation_admission(acceptance)
        state=Path(root).absolute();evidence=ROOT/'evidence'
        if '..' in state.parts or state==evidence or not state.is_relative_to(evidence):raise ValueError('SOURCE_ROOT_SCOPE')
        if any(not isinstance(value,str) or not value or len(value)>256 for value in (call_id,attempt)):raise ValueError('SERVICE_ADMISSION_IDENTITY_REQUIRED')
        assert_private_ancestry(state)
        key=hashlib.sha256(canonical({'call':call_id,'attempt':attempt})).hexdigest();path=state/'admission-intents'/(key+'.json')
        assert_secret_path(path)
        with path.open('rb') as stream:raw=stream.read(1024*1024+1)
        if len(raw)>1024*1024:raise RuntimeError('SERVICE_ADMISSION_CHECKPOINT_LIMIT')
        packet=json.loads(raw,object_pairs_hook=_pairs)
        if not isinstance(packet,dict):raise RuntimeError('SERVICE_ADMISSION_INTENT_INVALID')
        fields=packet.get('fields');run=packet.get('run');mapping=packet.get('mapping');tokens=packet.get('tokens')
        expected={'deadline','engine','work_revision','call_prefix','action_id','call_id','call_revision','source_token','endpoint','spec','run_binding','qualification','descriptors','input'}
        if (set(packet)!={'version','manifestSha256','root','origin','publicKey','fields','tokens','run','mapping','attempt'} or packet.get('version')!='fixed-service-admission-intent/1'
                or packet.get('manifestSha256')!=admission['manifestSha256'] or packet.get('root')!=str(state) or packet.get('attempt')!=attempt
                or not isinstance(fields,dict) or set(fields)!=expected or fields.get('call_id')!=call_id
                or any(not isinstance(fields.get(k),str) or not fields[k] for k in ('action_id','deadline')) or not isinstance(fields.get('call_prefix'),str)
                or not isinstance(run,dict) or not isinstance(run.get('binding'),str) or not run['binding'] or not isinstance(mapping,dict) or not isinstance(tokens,dict)):
            raise RuntimeError('SERVICE_ADMISSION_INTENT_INVALID')
        name=fields['call_prefix']+attempt;wire_key=hashlib.sha256(canonical({'role':'operator','name':name})).hexdigest();wire=state/'recovery-intents'/(wire_key+'.json')
        if not wire.is_file():raise RuntimeError('SERVICE_ADMISSION_WIRE_REQUIRED')
        assert_secret_path(wire)
        for filename in ('b.db','credentials.json'):
            path=state/'authority'/filename
            if not path.is_file():raise RuntimeError('SERVICE_ADMISSION_AUTHORITY_REQUIRED')
            assert_secret_path(path)
        payload={'actionRef':ref(fields['action_id']),'attemptId':attempt,'purpose':'EXECUTE','mappedRequestRef':ref('mapped-'+attempt),'bindingRef':ref(run['binding']),'previousAttemptRefs':[],'retryProofRefs':[]}
        entries={'action':(fields['action_id'],0),'binding':(run['binding'],0)};witnesses={'mappings':{'mapped-'+attempt:mapping}}
        kernel=cls._open_admission_recovery_kernel(state,tokens)
        try:
            manager=object.__new__(cls);manager.root=state;manager.deadline=fields['deadline'];manager.kernel=kernel
            return manager.recovery_extension(name,'AdmitAttempt',payload,entries,witnesses,'operator',require_existing=True)
        finally:kernel.close()
    def __init__(self,root,call_capacity=1,include_native=False,*,_acceptance=None,_generation_guarded=False):
        if type(call_capacity) is not int or not 1<=call_capacity<=4:raise ValueError('CAPACITY_BOUND')
        self._service_admission=service_installation_admission(_acceptance)
        root=claim_fresh_service_root(root)
        if _generation_guarded:
            from service_generation_guard import begin
            self.generation_guard=begin(root,self._service_admission['manifestSha256'])
        self.call_capacity=call_capacity;self.include_native=include_native;self.work_revision=1;self.call_prefix='';self.action_id='original-service-action';self.call_id='original-call'
        self.source_token=secrets.token_hex(32);self.source=FixedService(Path(root)/'independent-source',self.source_token)
        self.d=None;self.call_revision=0
        try:
            super().__init__(root);self.d=ServiceD(Path(root)/'egress',self.kernel,self.source,self.source_token)
            self.register_endpoint()
        except BaseException:
            if self.d:self.d.close()
            if hasattr(self,'supervisor'):self.supervisor.close()
            if hasattr(self,'kernel'):self.kernel.close()
            if hasattr(self,'artifacts'):self.artifacts.close()
            self.source.close();raise
    def configure_permissions(self,p):
        p['operator']+='service.attest service.endpoint.write service.call.bind service.endpoint.retire run.environment.confirm.service plan.edit action.propose attempt.admit recovery.query effect.observe usage.observe service.observe service.capacity.observe'.split()
        p['egress']='attempt.admit egress.dispatch effect.observe usage.observe service.observe service.capacity.observe recovery.query'.split();return p
    def extension(self,name,kind,payload,entries,witnesses=None,*,role="operator"):
        name=self.call_prefix+name
        if getattr(self,'_durable_recovery',False):
            return self.recovery_extension(name,kind,payload,entries,witnesses,role)
        return super().extension(name,kind,payload,entries,witnesses,role=role)
    def recovery_extension(self,name,kind,payload,entries,witnesses,role,*,require_existing=False):
        """Persist the exact recovery request before B; replay through B again."""
        from installation_security import assert_private_ancestry,assert_private_path,assert_secret_path,atomic_write_secret
        directory=self.root/'recovery-intents';assert_private_ancestry(self.root);directory.mkdir(exist_ok=True)
        assert_private_ancestry(directory);assert_private_path(directory,secret=True,include_inherited_children=True)
        refs={key:ref(value[0]) for key,value in entries.items()}
        scope={'role':role,'name':name,'kind':kind,'payload':payload,'witnesses':witnesses,'refs':refs,'deadline':self.deadline}
        key=hashlib.sha256(canonical({'role':role,'name':name})).hexdigest();path=directory/(key+'.json')
        if require_existing and not path.exists():raise RuntimeError('SERVICE_ADMISSION_WIRE_REQUIRED')
        if not require_existing and not path.exists():
            command=self.extension_command(name,kind,payload,entries)
            try:atomic_write_secret(path,canonical({'version':'service-recovery-intent/1','scope':scope,'command':command}),create_only=True)
            except FileExistsError:pass
        assert_secret_path(path)
        with path.open('rb') as stream:raw=stream.read(1024*1024+1)
        if len(raw)>1024*1024:raise RuntimeError('SERVICE_RECOVERY_INTENT_LIMIT')
        from installation_manifest import _pairs
        packet=json.loads(raw,object_pairs_hook=_pairs);command=packet.get('command',{})
        if not isinstance(command,dict):raise RuntimeError('SERVICE_RECOVERY_INTENT_CONFLICT')
        versions=command.get('expectedVersions',{});target=command.get('targetRef')
        if (packet.get('version')!='service-recovery-intent/1' or packet.get('scope')!=scope
                or command.get('requestId')!=name or command.get('payloadType')!=kind or command.get('payload')!=payload
                or command.get('extensionId')!='hetero-1' or command.get('protocolVersion')!='agentos/1'
                or command.get('schemaVersion')!='1' or command.get('deadline')!=scope['deadline'] or target!=ref('d') or not isinstance(versions,dict)
                or set(versions)!=(set(refs)|{'domain'}) or not isinstance(versions['domain'],dict)
                or versions['domain'].get('ref')!=ref('d')
                or any(not isinstance(versions.get(key),dict) or versions[key].get('ref')!=value for key,value in refs.items())):
            raise RuntimeError('SERVICE_RECOVERY_INTENT_CONFLICT')
        body={key:command[key] for key in ('protocolVersion','extensionId','schemaVersion','payloadType','targetRef','expectedVersions','payload')}
        body.update(kind='COMMAND_PAYLOAD',tenantId=target['tenantId'],authorityDomain=target['authorityDomain'])
        expected={'kind':'COMMAND_PAYLOAD','schemaVersion':'1','algorithm':'SHA-256','hex':hashlib.sha256(canonical(body)).hexdigest()}
        if command.get('payloadDigest')!=expected:raise RuntimeError('SERVICE_RECOVERY_INTENT_CONFLICT')
        self.last_extension_wire=command
        result=self.kernel.rpc(role,'submit',{'command':command},witnesses)
        if result['status']!='COMMITTED':raise RuntimeError('HETERO:'+json.dumps(result))
        return result['result']
    def configure_profile(self,p):
        admission=getattr(self,'_service_admission',None)
        if admission is None:admission=service_installation_admission()
        p.update(profileRef=ref('fixed-service-profile'),deploymentRef=ref('fixed-service-deployment'),engineNamespace='agentscope/service-fixed',executionMode='CONNECTED_SERVICE',operationContractRefs=[ref('service.invoke.1')],applicationReleaseRef=ref('fixed-service-dev-release'))
        for cap in p['capabilityVector'].values():
            cap['scopeRef']=ref('fixed-service-dev')
            if cap['state']=='SUPPORTED_WITH_EVIDENCE' and ref('fixed-service-source-proof') not in cap['evidenceRefs']:cap['evidenceRefs'].append(ref('fixed-service-source-proof'))
            cap['limitationCodes']=['LOCAL_CONNECTOR_ONLY','SYNTHETIC_PRICE_NO_PROVIDER']
        p['adapterBuild']=typed('APPLICATION_RELEASE',{'source':admission['programs']['target/debug/service-source.exe'],'d':admission['programs']['target/debug/service-egress.exe'],'facade':admission['programs']['runtime/fixed_service.py']})
        p['limitations']=['LOCAL_CONNECTOR_ONLY; fixed report and original query; source price TEST_CREDIT maximum6/final4; no remote-internal enforcement or production TLS qualification']
        p['operationContractRefs'].append(ref('service.cancel.1'))
        return p
    def register_endpoint(self):
        e={'endpointRef':ref('fixed-service'),'revision':'1','serviceIdentityRef':ref('fixed-sdk-source'),'providerAccountRef':ref('phase2-scripted'),'origin':self.source.origin,'tlsPolicyRef':ref('explicit-loopback-synthetic-only'),'remoteTenantBindingRef':ref('fixed-source-tenant'),'allowedAgentRef':ref('fixed-source-report'),'credentialAudience':'fixed-source-v1','credentialReference':ref('fixed-source-credential'),'connectorProfileRef':self.profile['profileRef'],'apiMappingArtifact':artifact('fixed-source-api',ROOT/'runtime/fixed_service.py'),'operationContractRefs':[ref('service.invoke.1')],'privacyPolicyRef':ref('synthetic-literal-input-only'),'retentionPolicyRef':ref('source-no-delete'),'priceContractRef':ref('test-credit-max6-final4'),'recoveryAdapterRef':ref('fixed-source-original-query'),'callbackPolicyRef':ref('hmac-source-original-only'),'availabilityDeadline':self.deadline,'state':'REGISTERED'}
        e['operationContractRefs'].append(ref('service.cancel.1'));self.endpoint=e
        proof={'endpoint':e,'sourceIdentityEvidenceRef':ref('fixed-source-source-proof'),'contract':'FIXED_SDK_REPORT_V1_TEST_CREDIT_6_4','originalCorrelationQuery':True,'retention':'NO_DELETE_IN_FIXED_SOURCE_CONTRACT'}
        self.extension('endpoint','RegisterServiceEndpoint',{'endpoint':e,'sourceIdentityEvidenceRef':proof['sourceIdentityEvidenceRef']},{'endpointHead':('fixed-service',0)},{'service-attestations':{'service-endpoint:fixed-service':proof}})
    def setup(self,missing=None):
        self.kernel.rpc('operator','principal',{'name':'owner','kind':'HUMAN'})
        refs=[]
        grants=[('service-scope','SERVICE','TEST_CREDIT',str(max(20,6*self.call_capacity))),('service-slots','SERVICE_CONCURRENCY','TEST_SLOTS',str(self.call_capacity)),('query-scope','QUERY','TEST_QUERY_UNITS',str(8*self.call_capacity))]
        if self.include_native:grants.append(('scope','MODEL','TEST_UNITS','50'))
        for scope,dim,unit,amount in grants:
            gid='grant-'+dim;payload={'grantId':gid,'resourceScopeRef':ref(scope),'beneficiaryRef':ref('owner'),'resources':[{'dimension':dim,'unit':unit,'amount':amount}],'purpose':'managed-read','approvalRef':ref('approval-'+dim),'expiresAt':self.deadline}
            approved=dict(payload);approved.pop('approvalRef');self.command('operator','root-'+dim,'GrantRootResources',payload,{'resourceScope':(scope,0)},{'approvals':{'approval-'+dim:hashlib.sha256(canonical(approved)).hexdigest()}});refs.append(ref(gid))
        scope=lambda items:{'allowedRefs':[ref(x) for x in items],'purposes':['managed-read']}
        contract={'mode':'DISCOVERY','purpose':'managed-read','goal':'fixed synthetic service report','nonGoals':['external writes','production data'],'ownerRef':ref('owner'),'dataScope':scope(['fixed-input','phase2-scripted']),'toolScope':scope(['service.invoke.1']),'modelScope':scope([]),'delegationScope':{'allowedPrincipals':[ref('owner')],'maxDepth':'1','maxChildren':'0'},'resourceLimits':[{'dimension':'SERVICE','unit':'TEST_CREDIT','amount':'20'},{'dimension':'SERVICE_CONCURRENCY','unit':'TEST_SLOTS','amount':'1'},{'dimension':'QUERY','unit':'TEST_QUERY_UNITS','amount':'8'}],'deadline':self.deadline,'stopConditions':[],'criteria':[],'closeRules':{'requireAcceptedDelivery':False,'allowUnresolvedWithOwner':True},'recoveryPolicy':{'ownerRef':ref('owner'),'queryContractRef':ref('service.query.1'),'maxAutomaticQueries':'8','queryReserve':[{'dimension':'QUERY','unit':'TEST_QUERY_UNITS','amount':'8'}]},'amendmentRules':{'decisionRole':'approver','requireImpactReview':True},'adaptiveBounds':{'maxCandidates':'1','maxNoProgressRounds':'1','maxChildDepth':'1','maxChildren':'0'}}
        contract['resourceLimits'][0]['amount']=str(max(20,6*self.call_capacity));contract['resourceLimits'][1]['amount']=str(self.call_capacity);contract['resourceLimits'][2]['amount']=str(8*self.call_capacity)
        contract['toolScope']['allowedRefs'].append(ref('service.cancel.1'))
        if self.include_native:
            from managed import DOCUMENTS
            contract['resourceLimits'].append({'dimension':'MODEL','unit':'TEST_UNITS','amount':'50'});contract['dataScope']['allowedRefs'] += [ref(n) for n in DOCUMENTS];contract['toolScope']['allowedRefs'] += [ref(n) for n in ['native.read.1','native.search.1','native.model.1','native.report.1']];contract['modelScope']=scope(['deepseek-flash'])
        self.command('operator','accept','AcceptWork',{'workId':'work','contract':contract,'rootAllocationRefs':refs,'inputRefs':[]})
        self.input=self.publish('fixed-input',canonical({'task':'fixed-report-v1'}))
        if self.include_native:
            from managed import DOCUMENTS
            for name in DOCUMENTS:self.publish(name,(ROOT/'fixtures/native-baseline'/name).read_bytes())
        self.command('operator','plan','AcceptPlanPatch',{'workRef':ref('work'),'basePlanRevision':'0','steps':[{'stepId':'fixed-service-step','operationContractRef':ref('service.invoke.1'),'purpose':'managed-read'},{'stepId':'fixed-cancel-step','operationContractRef':ref('service.cancel.1'),'purpose':'managed-read'}],'dependencies':[],'basisRefs':[]},{'work':('work',0),'contract':('contract:work:0',0),'plan':('plan:work',0)})
    def bind(self,run,old=None):
        return self.command('operator','bind-'+run,'BindRun',{'workRef':ref('work'),'runId':run,'deploymentRef':self.profile['deploymentRef'],'scope':{'allowedRefs':[ref('fixed-input')],'purposes':['managed-read']},'capabilityRequirements':[],'executionIntent':{'kind':'START'}},{'work':('work',self.work_revision),'contract':('contract:work:0',0)})
    def apply(self,bound,manifest=None):
        b=bound['bindingRef']['objectId'];rid='connector-'+b;q=self.qualification;digest=self.profile['adapterBuild']
        receipt={'receiptRef':ref(rid),'bindingRef':ref(b),'prepareDispatchId':bound['prepareDispatchId'],'connectorPrincipalRef':ref('owner'),'connectorBuild':digest,'endpointRef':self.endpoint['endpointRef'],'endpointRevision':'1','qualificationKey':q['key'],'policyDigest':q['policyDigest'],'appliedConfigurationDigest':digest,'authenticatedServiceRef':self.endpoint['serviceIdentityRef'],'coveredPaths':['INVOKE_ONCE','QUERY_ORIGINAL'],'unsupportedPaths':['REMOTE_INTERNAL_TOOLS','PRODUCTION_TLS'],'probeEvidenceRefs':[ref('fixed-service-source-proof')],'coverageClass':'LOCAL_CONNECTOR_ONLY','appliedAt':q['assessedAt'],'notAfter':self.deadline}
        confirmed=self.extension('service-confirm-'+b,'ConfirmServiceBinding',{'bindingRef':ref(b),'connectorAppliedReceiptRef':ref(rid),'endpointRef':self.endpoint['endpointRef'],'endpointRevision':'1'},{'binding':(b,0),'endpoint':('fixed-service',1),'qualificationHead':('fixed-service-dev',1)},{'service-attestations':{'service-connector:'+rid:receipt}})
        activated=self.command('supervisor','service-activate-'+b,'ActivateBinding',{'bindingRef':ref(b),'confirmationRef':confirmed['confirmationRef']},{'binding':(b,1)})
        return {'binding':b,'dispatch':activated['startDispatchId'],'prepare':bound['prepareDispatchId']}
    def reserve(self,run,correlation='original-service-call',action_id='original-service-action',call_id='original-call'):
        self.action_id=action_id;self.call_id=call_id;self.run_binding=run['binding'];self.call_revision=0;self.call_prefix='' if call_id=='original-call' else call_id+'-'
        params={'endpointRef':self.endpoint['endpointRef'],'endpointRevision':'1','sourceGeneration':'1','sourceSessionRef':correlation,'clientCorrelationId':correlation,'inputManifestRef':self.input,'inputDigest':typed('ACTION_PARAMETERS',{'task':'fixed-report-v1'}),'maximumCharge':'6'}
        spec={'originWorkRef':ref('work'),'planStepRef':ref('fixed-service-step'),'occurrenceRef':ref('fixed-service-occurrence:'+self.call_id),'operationContractRef':ref('service.invoke.1'),'parameters':params,'parametersDigest':typed('ACTION_PARAMETERS',params),'effectDomain':'phase2-fixed-service','sourceAccountRef':ref('phase2-scripted'),'businessConflictRef':{'effectScope':'phase2-scripted:service.invoke.1','endpointRef':self.endpoint['endpointRef'],'clientCorrelationId':correlation},'approvalRefs':[ref('service-approval')],'maxExposure':[{'dimension':'SERVICE','unit':'TEST_CREDIT','amount':'6'}],'contextManifestRef':ref('fixed-input')}
        approved=dict(spec);approved.pop('approvalRefs');self.spec=spec
        self.extension('reserve-service','ReserveAction',{'actionId':self.action_id,'bindingRef':ref(run['binding']),'spec':spec},{'work':('work',self.work_revision),'contract':('contract:work:0',0),'plan':('plan:work',1),'binding':(run['binding'],2)},{'approvals':{'service-approval':hashlib.sha256(canonical(approved)).hexdigest()},'artifacts':self.witnesses()})
        p={'callId':self.call_id,'bindingRef':ref(run['binding']),'startDispatchId':run['dispatch'],'invokeActionRef':ref(self.action_id),**{k:params[k] for k in ['endpointRef','endpointRevision','sourceSessionRef','sourceGeneration','clientCorrelationId','inputManifestRef','inputDigest']}}
        self.extension('link-service','LinkServiceInvocation',p,{'binding':(run['binding'],2),'action':(self.action_id,0),'endpoint':('fixed-service',1)},{'artifacts':self.witnesses()})
        self.work_revision+=1
        return self.mapping(True)
    def mapping(self,execute):
        p=self.spec['parameters'];key='service-effect:'+hashlib.sha256(canonical({'account':self.spec['sourceAccountRef'],'generation':p['sourceGeneration'],'correlation':p['clientCorrelationId'],'operation':self.spec['operationContractRef']})).hexdigest()
        m={'endpointRef':p['endpointRef'],'endpointRevision':'1','origin':self.endpoint['origin'],'credentialReference':self.endpoint['credentialReference'],'account':'phase2-scripted','generation':'1','correlation':p['clientCorrelationId'],'businessKey':key,'parametersDigest':hashlib.sha256(canonical(p)).hexdigest(),'operation':'service.invoke.1' if execute else 'service.query.1'}
        if execute:m.update(input={'task':'fixed-report-v1'},maximum='6',inputDigest=p['inputDigest'])
        return m
    def _admission_context(self,run,mapping):
        fields=('deadline','engine','work_revision','call_prefix','action_id','call_id','call_revision',
                'source_token','endpoint','spec','run_binding','qualification','descriptors','input')
        return {'manifestSha256':self._service_admission['manifestSha256'],'root':str(self.root),
                'origin':self.source.origin,'publicKey':self.source.source_public_key,
                'fields':{name:getattr(self,name) for name in fields},'tokens':self.kernel.tokens,
                'run':run,'mapping':mapping}

    def _persist_admission_record(self,directory_name,attempt,packet):
        from installation_security import assert_private_ancestry,assert_private_path,assert_secret_path,atomic_write_secret
        directory=self.root/directory_name
        assert_private_ancestry(self.root);directory.mkdir(exist_ok=True)
        assert_private_ancestry(directory);assert_private_path(directory,secret=True,include_inherited_children=True)
        raw=canonical(packet)
        if len(raw)>1024*1024:raise RuntimeError('SERVICE_ADMISSION_CHECKPOINT_LIMIT')
        key=hashlib.sha256(canonical({'call':self.call_id,'attempt':attempt})).hexdigest()
        path=directory/(key+'.json')
        try:atomic_write_secret(path,raw,create_only=True)
        except FileExistsError:pass
        assert_secret_path(path)
        with path.open('rb') as stream:existing=stream.read(1024*1024+1)
        if existing!=raw:raise RuntimeError('SERVICE_ADMISSION_CHECKPOINT_CONFLICT')

    def persist_admission_intent(self,run,mapping,name):
        packet={'version':'fixed-service-admission-intent/1',**self._admission_context(run,mapping),'attempt':name}
        self._persist_admission_record('admission-intents',name,packet)

    def persist_admission_checkpoint(self,run,mapping,grant):
        """Keep the original execute grant before it can leave the manager."""
        packet={'version':'fixed-service-admission-checkpoint/1',**self._admission_context(run,mapping),'grant':grant}
        self._persist_admission_record('admission-checkpoints',grant['attempt_id'],packet)

    def admit(self,run,mapping,name='execute-service',purpose='EXECUTE',action_revision=0,binding_revision=2):
        payload={'actionRef':ref(self.action_id),'attemptId':name,'purpose':purpose,'mappedRequestRef':ref('mapped-'+name),'bindingRef':ref(run['binding']),'previousAttemptRefs':[],'retryProofRefs':[]}
        entries={'action':(self.action_id,action_revision),'binding':(run['binding'],binding_revision)};witnesses={'mappings':{'mapped-'+name:mapping}}
        if purpose=='EXECUTE':
            self.persist_admission_intent(run,mapping,name)
            self.recovery_extension(self.call_prefix+name,'AdmitAttempt',payload,entries,witnesses,'operator')
        else:self.extension(name,'AdmitAttempt',payload,entries,witnesses)
        grant=self.kernel.rpc('egress','send-grant',{'attempt':name})
        if purpose=='EXECUTE':self.persist_admission_checkpoint(run,mapping,grant)
        return grant
    def observe(self,grant,observation):
        return self.recovery_extension(self.call_prefix+'observe-'+grant['attempt_id'],'ObserveEffect',{'actionRef':ref(self.action_id),'attemptRef':ref(grant['attempt_id']),'sourceObservationRef':ref(observation['observationId'])},{},{'source':{observation['observationId']:observation}},'operator')
    def cancel(self,run):
        import copy
        s=copy.deepcopy(self.spec);s.update(planStepRef=ref('fixed-cancel-step'),occurrenceRef=ref('fixed-cancel-occurrence'),operationContractRef=ref('service.cancel.1'),approvalRefs=[ref('cancel-approval')],maxExposure=[{'dimension':'SERVICE','unit':'TEST_CREDIT','amount':'0'}])
        s['parameters']['maximumCharge']='0';s['parametersDigest']=typed('ACTION_PARAMETERS',s['parameters']);s['businessConflictRef']['effectScope']='phase2-scripted:service.cancel.1'
        approved=dict(s);approved.pop('approvalRefs')
        self.extension('reserve-cancel','ReserveAction',{'actionId':'original-cancel-action','bindingRef':ref(run['binding']),'spec':s},{'work':('work',getattr(self,'work_revision',2)),'contract':('contract:work:0',0),'plan':('plan:work',1),'binding':(run['binding'],2)},{'approvals':{'cancel-approval':hashlib.sha256(canonical(approved)).hexdigest()},'artifacts':self.witnesses()})
        m=self.mapping(False);m.update(operation='service.cancel.1',parametersDigest=hashlib.sha256(canonical(s['parameters'])).hexdigest(),businessKey='service-effect:'+hashlib.sha256(canonical({'account':s['sourceAccountRef'],'generation':'1','correlation':s['parameters']['clientCorrelationId'],'operation':s['operationContractRef']})).hexdigest())
        self.extension('admit-cancel','AdmitAttempt',{'actionRef':ref('original-cancel-action'),'attemptId':'cancel-once','purpose':'EXECUTE','mappedRequestRef':ref('mapped-cancel'),'bindingRef':ref(run['binding']),'previousAttemptRefs':[],'retryProofRefs':[]},{'action':('original-cancel-action',0),'binding':(run['binding'],2)},{'mappings':{'mapped-cancel':m}})
        grant=self.kernel.rpc('egress','send-grant',{'attempt':'cancel-once'});o=self.d.dispatch(grant,m)
        self.extension('observe-cancel','ObserveEffect',{'actionRef':ref('original-cancel-action'),'attemptRef':ref('cancel-once'),'sourceObservationRef':ref(o['observationId'])},{},{'source':{o['observationId']:o}})
        return o
    def recover(self,run,drop_first_query=False):
        self._durable_recovery=True
        env='fixed-query-connector'
        receipt={env:{'bindingId':run['binding'],'prepareDispatchId':run['prepare'],'environmentId':'fixed-query-local-connector','profile':'DEV_SYNTHETIC','notAfter':self.deadline}}
        recovery=self.extension('recovery','BindRecovery',{'actionRef':ref(self.action_id),'obligationRef':ref('owner:work'),'queryContractRef':ref('service.query.1'),'queryParameters':{'sourceAccountRef':self.spec['sourceAccountRef'],'businessConflictRef':self.spec['businessConflictRef']},'resourceAllocationRef':ref('work:QUERY:TEST_QUERY_UNITS'),'environmentQualificationRef':ref(env)},{'action':(self.action_id,2),'obligation':('owner:work',0),'allocation':('work:QUERY:TEST_QUERY_UNITS',int(self.kernel.rpc('operator','allocation',{'allocation':'work:QUERY:TEST_QUERY_UNITS'})['revision']))},{'environment':receipt})
        mapping=self.mapping(False);queries=[];bills=[]
        for index in range(8):
            if index:time.sleep(min(2**(index-1),30)+.2)
            query_id=recovery['queryRequestId'] if index==0 else self.call_prefix+'original-query-'+str(index)
            original=self.extension('query-original-'+str(index),'QueryOriginal',{'recoveryBindingRef':recovery['recoveryBindingRef'],'queryRequestId':query_id},{'recoveryBinding':(recovery['recoveryBindingRef']['objectId'],max(0,index-1))})
            grant=self.admit({'binding':recovery['recoveryBindingRef']['objectId']},mapping,self.call_prefix+'query-service-'+str(index),'QUERY',2+index,index)
            observation=self.d.dispatch(grant,mapping,'drop_source_reply' if drop_first_query and index==0 else None);self.observe(grant,observation);queries.append(observation)
            source=observation.get('rawResponse',{}).get('service')
            if source is None:
                if observation.get('localQueryTransportSettled') is not True:raise RuntimeError('ORIGINAL_QUERY_TRANSPORT_UNKNOWN_OWNER_RETAINED')
                qe=self.call_prefix+'lost-query-final-'+str(index)
                usage={'meterAuthority':ref('local-query-count-meter'),'accountRef':ref('local-query'),'resourceDimension':'QUERY','unit':'TEST_QUERY_UNITS','billableInvocationRef':original['queryTaskRef'],'streamId':self.call_prefix+'original-query-'+str(index),'recordId':'local-query-once','revision':'1','mode':'CUMULATIVE','amount':'1','finalFlag':True,'evidenceRef':ref(qe)}
                self.extension('query-lost-final-'+str(index),'RecordUsage',usage,{}, {'meters':{qe:usage}})
                continue
            # A signed absence answers the original query, but supplies no invoice.
            # Previously incurred charges and the original exposure remain in B.
            usage = None
            if (source.get('knowledge') != 'NOT_FOUND' and source.get('costKnown', True) is True
                    and source.get('charged') is not None and type(source.get('costFinal')) is bool):
                revision = source.get('usageRevision','2')
                usage={'meterAuthority':ref('fixed-service-meter'),'accountRef':ref('phase2-scripted'),'resourceDimension':'SERVICE','unit':'TEST_CREDIT','billableInvocationRef':ref(self.action_id+':SERVICE:TEST_CREDIT'),'streamId':self.call_prefix+'original-service-bill','recordId':'source-bill-'+revision,'revision':revision,'mode':'CUMULATIVE','amount':source['charged'],'finalFlag':source['costFinal'],'evidenceRef':ref('fixed-source-bill-'+revision)}
                # An observation of the same ledger history keeps its original meter identities.
                history=source.get('usageHistory') or [{'revision':revision,'charged':usage['amount'],'finalFlag':usage['finalFlag']}]
                for entry in history:
                    item=dict(usage,recordId='source-bill-'+entry['revision'],revision=entry['revision'],amount=entry['charged'],finalFlag=entry['finalFlag'],evidenceRef=ref(self.call_prefix+'fixed-source-bill-'+entry['revision']))
                    self.extension('service-bill-'+str(index)+'-'+entry['revision'],'RecordUsage',item,{}, {'meters':{item['evidenceRef']['objectId']:item}});bills.append(item)
            qe='local-query-final-'+str(index)
            query_usage={'meterAuthority':ref('local-query-count-meter'),'accountRef':ref('local-query'),'resourceDimension':'QUERY','unit':'TEST_QUERY_UNITS','billableInvocationRef':original['queryTaskRef'],'streamId':self.call_prefix+'original-query-'+str(index),'recordId':'local-query-once','revision':'1','mode':'CUMULATIVE','amount':'1','finalFlag':True,'evidenceRef':ref(qe)}
            self.extension('query-final-bill-'+str(index),'RecordUsage',query_usage,{}, {'meters':{qe:query_usage}})
            if usage is not None and source.get('terminal') is True and usage['finalFlag']:break
        else:raise RuntimeError('SOURCE_NOT_FINAL_QUERY_LIMIT_OWNER_RETAINED')
        for index,old in enumerate([bills[-1],bills[0]]):self.extension('replay-old-usage-'+str(index),'RecordUsage',old,{}, {'meters':{old['evidenceRef']['objectId']:old}})
        return {'source':source,'observation':observation,'recovery':recovery,'queryTask':original,'usage':usage,'queries':queries,'bills':bills}
    def record_terminal_and_capacity(self,recovered):
        source=recovered['source'];body=self.publish(self.call_prefix+'service-final-body',canonical(source));obsid=self.call_prefix+'service-final-observation'
        observation={'observationRef':ref(obsid),'callRef':ref(self.call_id),'endpointRef':self.endpoint['endpointRef'],'endpointRevision':'1','sourceGeneration':'1','sourceEventId':self.call_prefix+'fixed-final-event','sourceRevision':'1','kind':'FINALITY','bodyArtifactRef':body,'bodyDigest':typed('SERVICE_OBSERVATION',source),'observedAt':self.qualification['assessedAt'],'verifiedSourceRef':ref('verified-service-final'),'requestCorrelation':self.spec['parameters']['clientCorrelationId'],'assurance':'CONTRACT_VERIFIED'}
        proof={'observation':observation,'callRef':observation['callRef'],'authenticated':True,'providerAccountRef':self.endpoint['providerAccountRef'],'terminal':True,'body':source}
        observation['sourceRevision']=source.get('eventHead','1')
        adopted=self.extension('record-service-final','RecordServiceObservation',{'observation':observation},{'call':(self.call_id,self.call_revision),'sourceHead':(self.call_id,self.call_revision)},{'source':{'verified-service-final':proof},'artifacts':self.witnesses([self.call_prefix+'service-final-body'])});self.call_revision=int(adopted['callRevision'])
        b=self.run_binding;wid=self.call_prefix+'fixed-service-capacity';capacity={'witnessRef':ref(wid),'callRef':ref(self.call_id),'resourceReservationRef':ref('service-capacity:'+b),'sourceGeneration':'1','status':'TERMINATED_AND_RELEASED','noFurtherExecution':True,'inflightDispatchCleared':True,'sourceEvidenceRefs':[ref(obsid)],'verifiedAt':self.qualification['assessedAt'],'verificationContractRef':ref('fixed-source-terminal-after-sdk-exit')}
        result=self.extension('release-service-capacity','RecordServiceCapacity',{'witness':capacity},{'call':(self.call_id,self.call_revision),'reservation':('service-capacity:'+b,0)},{'source':{wid:{'capacityWitness':capacity,'authenticated':True}}})
        return {'observation':observation,'capacity':result}
    def record_stream_event(self,event):
        """Forward a verified, durable C spool fact using its original B intent."""
        cursor=event['cursor'];source=event['body']['source'];kind=event['body']['kind']
        if (source.get('account'),source.get('generation'),source.get('clientCorrelation'))!=('phase2-scripted','1',self.spec['parameters']['clientCorrelationId']):raise ValueError('SOURCE_IDENTITY_DENIED')
        name=self.call_prefix+'stream-'+cursor;body=self.publish(name+'-body',canonical(source));directory=self.root/'stream-intents';directory.mkdir(exist_ok=True);path=directory/(name+'.json')
        if path.exists():command=json.loads(path.read_text())
        else:
            o={'observationRef':ref(name),'callRef':ref(self.call_id),'endpointRef':self.endpoint['endpointRef'],'endpointRevision':'1','sourceGeneration':'1','sourceEventId':self.call_prefix+'source-event-'+cursor,'sourceRevision':cursor,'previousCursor':str(int(cursor)-1),'cursor':cursor,'kind':kind,'bodyArtifactRef':body,'bodyDigest':typed('SERVICE_OBSERVATION',source),'observedAt':self.qualification['assessedAt'],'verifiedSourceRef':ref(name+'-proof'),'requestCorrelation':self.spec['parameters']['clientCorrelationId'],'assurance':'CONTRACT_VERIFIED'}
            command=self.extension_command(name,'RecordServiceObservation',{'observation':o},{'call':(self.call_id,self.call_revision),'sourceHead':(self.call_id,self.call_revision)})
            import os
            with path.open('xb') as handle:handle.write(canonical(command));handle.flush();os.fsync(handle.fileno())
        o=command['payload']['observation'];proof={'observation':o,'callRef':o['callRef'],'authenticated':True,'providerAccountRef':self.endpoint['providerAccountRef'],'terminal':source['terminal'],'body':source}
        result=self.kernel.rpc('operator','submit',{'command':command},{'source':{o['verifiedSourceRef']['objectId']:proof},'artifacts':self.witnesses([name+'-body'])})
        if result['status']!='COMMITTED':raise RuntimeError(json.dumps(result))
        self.call_revision=max(self.call_revision,int(result['result']['callRevision']));return result
    def close(self):
        if self.d:self.d.close()
        super().close();self.source.close()
