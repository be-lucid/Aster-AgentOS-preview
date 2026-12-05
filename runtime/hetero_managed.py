"""Explicit DEV_BOUNDED profile/qualification path for the fixed native template."""
import datetime as dt
import hashlib
import json
from pathlib import Path
from artifacts import Artifacts
from managed import Managed,PERMISSIONS,DOCUMENTS,instant
from kernel_client import Kernel,ref,wire
from supervisor import Supervisor
from capabilities import registered_image,describe
from agentos_contracts import canonical
ROOT=Path(__file__).resolve().parents[1]

def typed(kind,value):return {'kind':kind,'schemaVersion':'1','algorithm':'SHA-256','hex':hashlib.sha256(canonical({'kind':kind,'schemaVersion':'1','value':value})).hexdigest()}
def artifact(name,path):
    data=Path(path).read_bytes();raw=b'agentos/1:ARTIFACT_CONTENT:1\0'+len(data).to_bytes(8,'big')+data
    return {'ref':ref(name),'digest':{'kind':'ARTIFACT_CONTENT','schemaVersion':'1','algorithm':'SHA-256','hex':hashlib.sha256(raw).hexdigest()},'sizeBytes':str(len(data)),'mediaType':'application/octet-stream','storageVersion':'1'}

class HeteroManaged(Managed):
    catalog_role = 'operator'
    qualification_role = 'operator'
    def __init__(self,root,engine='agentscope/python',*,risk_service=None,risk_review=None,work_authorizations=None,
                 context_control=False,observations=None,standing_sources=(),standing_mandates=(),standing_services=()):
        self.root=Path(root);self.root.mkdir(parents=True,exist_ok=True);self.deadline=instant(dt.datetime.now(dt.timezone.utc)+dt.timedelta(hours=12));self.engine=engine
        permissions={k:v.split() for k,v in PERMISSIONS.items()}
        permissions['operator']+='catalog.engine.write engine.attest qualification.record qualification.attest qualification.withdraw engine.dev.bind engine.read workbench.read work.read.all artifact.read.all input.read.all'.split()
        permissions['supervisor']+=['engine.attest']
        permissions=self.configure_permissions(permissions)
        if context_control and 'context.revoke' not in permissions['operator']:
            permissions['operator'].append('context.revoke')
        self.kernel=Kernel(self.root/'authority',permissions,initialize=True,hetero=True,
                           development_profile=getattr(self,'development_profile',None),principals=getattr(self,'principals',None),
                           risk_service=risk_service,risk_review=risk_review,work_authorizations=work_authorizations,
                           observations=observations,standing_sources=standing_sources,
                           standing_mandates=standing_mandates,standing_services=standing_services)
        self.artifacts=Artifacts(self.root/'artifacts','t','d',threaded=getattr(self,'threaded',False));self.supervisor=Supervisor(self.root/'supervisor',registered_image(engine)['image'], recovery_rpc=self.kernel.rpc);self.capabilities=describe(self.supervisor)
        self.engine_build=hashlib.sha256(canonical({'image':self.supervisor.image.name,'adapter':self.supervisor.adapter.name})).hexdigest();self.descriptors={};self.environment={};self.events=[];self.operations=[]
        self.register_engine()
    def extension_command(self,name,kind,payload,entries):
        command=wire(name,kind,payload,self.versions(**entries),self.deadline);command['extensionId']='hetero-1'
        p={k:command[k] for k in ['protocolVersion','extensionId','schemaVersion','payloadType','targetRef','expectedVersions','payload']};p.update(kind='COMMAND_PAYLOAD',tenantId='t',authorityDomain='d')
        command['payloadDigest']={'kind':'COMMAND_PAYLOAD','schemaVersion':'1','algorithm':'SHA-256','hex':hashlib.sha256(canonical(p)).hexdigest()}
        return command
    def capability_catalog(self):
        from capability_catalog import CapabilityCatalog
        return CapabilityCatalog(self)
    def extension(self,name,kind,payload,entries,witnesses=None,*,role='operator'):
        command=self.extension_command(name,kind,payload,entries)
        self.last_extension_wire=command
        value=self.kernel.rpc(role,'submit',{'command':command},witnesses)
        if value['status']!='COMMITTED':raise RuntimeError('HETERO:'+json.dumps(value))
        return value['result']
    def register_engine(self):
        if self.engine!='agentscope/python' and type(self).configure_profile is HeteroManaged.configure_profile:raise ValueError('ENGINE_PROFILE_NOT_YET_MEASURED')
        e0=json.loads((ROOT/'evidence/phase2/e0/sdk-image-probe.json').read_text(encoding='utf-8'))
        faults=json.loads((ROOT/'evidence/phase2/e3/supervisor-faults.json').read_text(encoding='utf-8'))
        if e0['status']!='ACTUAL_SDK_PROBE_PASS' or faults['status']!='SUPERVISOR_OWNED_FAULTS_PASSED':raise RuntimeError('MEASURED_ENGINE_EVIDENCE_REQUIRED')
        scope=ref('fixed-native-dev');evidence=[ref('phase2-sdk-image-probe'),ref('phase2-owned-faults'),ref('kernel-native-quota-regression')]
        caps={k:{'state':'UNSUPPORTED' if k in ['nativeResume','federation'] else 'SUPPORTED_WITH_EVIDENCE','scopeRef':scope,'evidenceRefs':[] if k in ['nativeResume','federation'] else evidence,'limitationCodes':['FIXED_TEMPLATE_DEV_ONLY']} for k in 'identity startDedup observe cancelGranularity nativeResume occurrenceMapping egressCoverage quotaMetering evidenceProvenance federation recoveryQuery'.split()}
        digest=typed('APPLICATION_RELEASE',{'image':self.supervisor.image.name,'adapter':self.supervisor.adapter.name,'host':hashlib.sha256((ROOT/'target/debug/kernel-host.exe').read_bytes()).hexdigest()})
        deps=artifact('sdk-dependencies',ROOT/'config/engine-profiles/agentscope-dependencies.json')
        self.profile={'profileRef':ref('agentscope-profile'),'engineNamespace':self.engine,'language':'python','sdkIdentity':{'repositoryUrl':'https://github.com/agentscope-ai/agentscope','commit':e0['commit'],'releaseLabel':e0['release'],'packageArtifactRef':artifact('agentscope-wheel',ROOT/'.tools/agentscope-source/agentscope.whl'),'interpreterArtifactRef':artifact('agentscope-python',self.supervisor.image/'python/python.exe'),'dependencyManifestRef':deps},'hostBuild':digest,'adapterBuild':digest,'applicationReleaseRef':ref('agentscope-fixed-dev-release'),'deploymentRef':ref('agentscope-fixed-dev-deployment'),'protocolDigests':[typed('APPLICATION_RELEASE',{'heteroSchema':hashlib.sha256((ROOT/'contracts/hetero/commands.schema.json').read_bytes()).hexdigest()})],'executionMode':'HOSTED_ENGINE','capabilityVector':caps,'supportedCheckpointFormats':[],'operationContractRefs':[ref(x) for x in ['native.read.1','native.search.1','native.model.1','native.report.1']],'policyDigest':digest,'environmentContractRef':ref('owned-appcontainer-fixed-read'),'dependencyManifestRef':deps,'limitations':['DEV_BOUNDED: fixed tools, scripted Host model, local test units; no native resume, federation or arbitrary SDK egress qualification']}
        self.profile=self.configure_profile(self.profile)
        scope=self.profile['capabilityVector']['identity']['scopeRef']
        for capability in self.profile['capabilityVector'].values():
            for reference in capability['evidenceRefs']:
                if reference not in evidence:evidence.append(reference)
        p=self.profile;prefix=p['profileRef']['objectId']
        directory=self.capability_catalog()
        directory.register(prefix+'-register',p,0,{'profile':p,'deploymentRevision':'0','releaseRef':p['applicationReleaseRef'],'available':True},
                           role=self.catalog_role)
        operator=getattr(self,'principals',{}).get(self.qualification_role,'owner')
        q={'qualificationRef':ref('agentscope-dev-qualification'),'profileRef':p['profileRef'],'deploymentRevision':'0','scopeRef':scope,'operationContractRefs':p['operationContractRefs'],'providerProfileRef':ref('host-scripted-no-provider'),'environmentDigest':digest,'policyDigest':digest,'identityPolicyRevision':'1','testedCapabilities':[k for k,v in caps.items() if v['state']=='SUPPORTED_WITH_EVIDENCE'],'caseResultRefs':evidence,'assessorRef':ref(operator),'assessedAt':instant(dt.datetime.now(dt.timezone.utc)),'validUntil':self.deadline,'status':'DEV_BOUNDED'}
        q['qualificationRef']=ref(prefix+'-qualification');q['key']=typed('QUALIFICATION',dict(profileDigest=typed('ENGINE_PROFILE',p),**{k:q[k] for k in ['deploymentRevision','scopeRef','operationContractRefs','providerProfileRef','environmentDigest','policyDigest','identityPolicyRevision','testedCapabilities']}));self.qualification=q
        directory.qualify(prefix+'-qualify',p,q,0,{'qualification':q,'assessorRef':q['assessorRef'],'available':True,'capabilityEvidenceRefs':evidence},
                          role=self.qualification_role)
    def configure_permissions(self,permissions):return permissions
    def configure_profile(self,profile):return profile
    def bind(self,run,old=None):
        if old:raise RuntimeError('H08_H09_REQUIRED')
        return self.command('operator','bind-'+run,'BindRun',{'workRef':ref('work'),'runId':run,'deploymentRef':self.profile['deploymentRef'],'scope':{'allowedRefs':[ref(n) for n in DOCUMENTS],'purposes':['managed-read']},'capabilityRequirements':[],'executionIntent':{'kind':'START'}},{'work':('work',0),'contract':('contract:work:0',0)})
    def apply(self,bound,manifest=None,*,reference_phases=False):
        binding=bound['bindingRef']['objectId'];prepare=bound['prepareDispatchId'];manifest=manifest or self.context()
        if getattr(self,'hosted_capabilities',False):
            self.kernel.rpc('supervisor','hosted-prepare',{'binding':binding,'dispatch':prepare})
        prepared_input={'binding':binding,'manifest':manifest,'adapter':str(self.supervisor.adapter)}
        os=self.supervisor.prepare(prepare,prepared_input,self.kernel.database)
        if os.get('state') != 'PREPARED':
            raise RuntimeError('PREPARE_ORIGINAL_NOT_READY:'+json.dumps(os))
        if os['probe']['authorityError']!=5:raise RuntimeError('AUTHORITY_NOT_PRIVATE')
        rid='environment-'+binding;self.environment={rid:{'bindingId':binding,'prepareDispatchId':prepare,'environmentId':'appcontainer-'+binding,'profile':'DEV_SYNTHETIC','notAfter':self.deadline}}
        q=self.qualification;attestation={'profileRef':self.profile['profileRef'],'receiptRef':ref(rid),'coverageClass':'HOSTED_OS','qualificationKey':q['key'],'environmentDigest':q['environmentDigest'],'policyDigest':q['policyDigest']}
        witnesses={'environment':self.environment,'engine-attestations':{'environment:'+binding:attestation}}
        if reference_phases:
            from purchase_start_reconciliation import record_prepare_projection, submit_reference_phase
            record_prepare_projection(self,prepared_input,prepare,rid)
            submit_reference_phase(self,binding,'ConfirmEnvironment',witnesses)
            activated=submit_reference_phase(self,binding,'ActivateBinding',{'environment':self.environment})
        else:
            confirmed=self.command('supervisor','confirm-'+binding,'ConfirmEnvironment',{'bindingRef':ref(binding),'appliedReceiptRef':ref(rid)},{'binding':(binding,0)},witnesses)
            activated=self.command('supervisor','activate-'+binding,'ActivateBinding',{'bindingRef':ref(binding),'confirmationRef':confirmed['confirmationRef']},{'binding':(binding,1)},{'environment':self.environment})
        return {'binding':binding,'prepare':prepare,'dispatch':activated['startDispatchId'],'manifest':manifest}
    def command(self,role,name,kind,payload,entries=None,witnesses=None):
        if kind=='ObserveRun':
            for w in witnesses['runs'].values():w.update(engineNamespace=self.engine,profileDigest=typed('ENGINE_PROFILE',self.profile),deploymentRef=self.profile['deploymentRef'],coverageClass='HOSTED_OS',runtimeInstance=payload['bindingRef']['objectId'],nativeSession='managed-agentscope',nativeInvocation=w['nativeRef']['objectId'],sourceGeneration='1')
        return super().command(role,name,kind,payload,entries,witnesses)
