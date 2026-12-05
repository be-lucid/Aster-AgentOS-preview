"""Fixed-template DEV handoff; one B and original resource allocation throughout."""
import hashlib,json
from pathlib import Path
from hetero_managed import HeteroManaged,typed,artifact,ROOT
from capabilities import registered_image,describe
from supervisor import Supervisor
from kernel_client import ref
from agentos_contracts import canonical

class ContinuationManaged(HeteroManaged):
    def configure_permissions(self,p):
        p['operator']+=['run.continue.prepare','run.continue.commit'];return p
    def configure_profile(self,p):
        if self.engine=='openjiuwen/python':
            p.update(profileRef=ref('openjiuwen-package-profile'),engineNamespace=self.engine,deploymentRef=ref('openjiuwen-package-deployment'),applicationReleaseRef=ref('openjiuwen-fixed-package-release'))
            p['sdkIdentity']={'repositoryUrl':'https://github.com/openJiuwen/agent-core','commit':None,'sourceKind':'PACKAGE_SNAPSHOT','releaseLabel':'openjiuwen-0.1.19-package-snapshot','packageArtifactRef':artifact('openjiuwen-image-manifest',ROOT/'config/native-image.json'),'interpreterArtifactRef':artifact('openjiuwen-python',self.supervisor.image/'python/python.exe'),'dependencyManifestRef':artifact('openjiuwen-dependencies',ROOT/'config/native-image.json')}
            p['dependencyManifestRef']=p['sdkIdentity']['dependencyManifestRef']
            scope=ref('openjiuwen-package-dev')
            for cap in p['capabilityVector'].values():cap['scopeRef']=scope
            p['limitations'].append('Package byte identity only; upstream source commit is not known and is not fabricated.')
        return p
    def switch(self,engine):
        if not hasattr(self,'engine_records'):self.engine_records={}
        self.engine_records[self.engine]=(self.profile,self.qualification)
        self.supervisor.close();self.engine=engine
        self.supervisor=Supervisor(self.root/('supervisor-'+engine.split('/')[0]),registered_image(engine)['image'], recovery_rpc=self.kernel.rpc);self.capabilities=describe(self.supervisor)
        self.engine_build=hashlib.sha256(canonical({'image':self.supervisor.image.name,'adapter':self.supervisor.adapter.name})).hexdigest()
        if engine in self.engine_records:self.profile,self.qualification=self.engine_records[engine]
        else:self.register_engine()
    def continuation_manifest(self,old,name):
        basis=self.kernel.rpc('operator','continuation-basis',{'work':self.work_id,'binding':old})
        context=self.context();a=self.publish(name+'-resources',canonical(basis['resourceSnapshot']));o=self.publish(name+'-occurrences',canonical(basis['occurrenceMap']));x=self.publish(name+'-context',canonical(context['value']))
        m={k:basis[k] for k in ['workRevision','contractRevision','planRevision','oldBindingRevision','unresolvedRefs','unresolvedDigest','waitRefs','sourceObservationWatermarks','ownerRef']}
        m.update(continuationRef=ref(name),workRef=ref(self.work_id),oldBindingRef=ref(old),targetDeploymentRef=self.profile['deploymentRef'],targetProfileRef=self.profile['profileRef'],requiredCapabilities=[],targetScope=self.profile['capabilityVector']['identity']['scopeRef'],targetContextManifestRef=x,confirmedArtifactRefs=[self.descriptors[n] for n in self.documents],dependencyRefs=[],occurrenceMapRef=o,resourceSnapshotRef=a,reason='NEW_RUN_FIXED_TEMPLATE',validUntil=self.deadline)
        return {'manifest':m,'basis':basis,'context':context}
    def prepare_continuation(self,old,name):
        prepared=self.continuation_manifest(old,name);m=prepared['manifest'];basis=prepared['basis']
        entries=self.continuation_versions(basis,old);entries['continuationHead']=(old,0)
        result=self.extension(name+'-prepare','PrepareContinuation',{'manifest':m},entries,{'artifacts':self.witnesses()})
        return dict(prepared,result=result)
    def continuation_versions(self,b,old):
        work=self.work_id
        contract=b.get('contractRef',ref('contract:'+work+':'+b['contractRevision']))
        plan=b.get('planRef',ref('plan:'+work))
        return {'work':(work,int(b['workRevision'])),'contract':(contract['objectId'],int(b['contractRevision'])),
                'plan':(plan['objectId'],int(b['planRevision'])),'oldBinding':(old,int(b['oldBindingRevision']))}
    def commit_continuation(self,prepared,run,name=None):
        m=prepared['manifest'];old=m['oldBindingRef']['objectId'];basis=self.kernel.rpc('operator','continuation-basis',{'work':'work','binding':old});entries=self.continuation_versions(basis,old);entries['continuation']=(m['continuationRef']['objectId'],0)
        return self.extension(name or run+'-commit','CommitContinuation',{'continuationRef':m['continuationRef'],'manifestDigest':typed('CONTINUATION_MANIFEST',m),'targetRunId':run,'recoveryWitnessRefs':[ref('old-cleanup-complete')]},entries,{'artifacts':self.witnesses()})
