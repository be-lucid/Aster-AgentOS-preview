"""One B, three original analysis Tasks, real SDK workers and original metering."""
import copy,hashlib,json
from pathlib import Path
from hetero_managed import HeteroManaged,typed
from managed import Managed,ROOT
from kernel_client import ref
from agentos_contracts import canonical
DOCS=['inventory-current.json','inventory-legacy.json','supplier-b.json','supplier-c.json','delivery-rules.json']
APPLICATIONS=['delivery-react','delivery-goal','delivery-team']
class DeliveryManaged(HeteroManaged):
 development_profile='DELIVERY_DEMO'
 threaded=True
 def __init__(self,root):self.application='delivery-react';super().__init__(root)
 def configure_permissions(self,p):
  from service_managed import ServiceManaged
  p=ServiceManaged.configure_permissions(self,p)
  p['operator']+='run.continue.prepare run.continue.commit source.attest artifact.attest parent.delegate resource.return plan.edit action.propose attempt.admit recovery.query effect.observe usage.observe human.open work.close evidence.append'.split()
  read='workbench.read work.read.all artifact.read.all input.read.all'
  p['requester']=(read+' human.open work.close').split()
  p['approver']=(read+' human.claim human.decide role.approver').split()
  p['reviewer']=(read+' criteria.evaluate evidence.append').split()
  p['acceptor']=(read+' human.claim human.decide role.acceptor delivery.accept').split()
  p['egress']='egress.dispatch attempt.admit effect.observe usage.observe recovery.query'.split()
  return p
 def configure_profile(self,p):
  p.update(profileRef=ref(self.application+'-profile'),deploymentRef=ref(self.application+'-deployment'),applicationReleaseRef=ref(self.application+'-release-'+self.supervisor.adapter.name[:16]))
  return p
 def contract(self,documents,amount,children='0'):
  scope=lambda names:{'allowedRefs':[ref(n) for n in names],'purposes':['managed-read']}
  return {'mode':'DISCOVERY','purpose':'managed-read','goal':'SO-2407: truthful delivery-readiness candidate and explicit remaining evidence gaps','nonGoals':['procurement permission','enterprise acceptance','actual arrival'],'ownerRef':ref('owner'),'dataScope':scope(documents),'toolScope':scope(['native.read.1','native.search.1','native.model.1','native.report.1']),'modelScope':scope(['deepseek-flash']),'delegationScope':{'allowedPrincipals':[ref('owner')],'maxDepth':'1','maxChildren':children},'resourceLimits':[{'dimension':'MODEL','unit':'TEST_UNITS','amount':amount}],'deadline':self.deadline,'stopConditions':[],'criteria':[],'closeRules':{'requireAcceptedDelivery':False,'allowUnresolvedWithOwner':True},'recoveryPolicy':{'ownerRef':ref('owner'),'queryContractRef':ref('query-contract'),'maxAutomaticQueries':'0','queryReserve':[]},'amendmentRules':{'decisionRole':'approver','requireImpactReview':True},'adaptiveBounds':{'maxCandidates':'3','maxNoProgressRounds':'2','maxChildDepth':'1','maxChildren':children}}
 def setup(self):
  for principal in ['owner','approver','reviewer','acceptor']:self.kernel.rpc('operator','principal',{'name':principal,'kind':'HUMAN'})
  p={'grantId':'delivery-grant','resourceScopeRef':ref('scope'),'beneficiaryRef':ref('owner'),'resources':[{'dimension':'MODEL','unit':'TEST_UNITS','amount':'50'}],'purpose':'managed-read','approvalRef':ref('delivery-approval'),'expiresAt':self.deadline}
  self.command('operator','delivery-grant','GrantRootResources',p,{'resourceScope':('scope',0)},{'approvals':{'delivery-approval':hashlib.sha256(canonical({k:v for k,v in p.items() if k!='approvalRef'})).hexdigest()}})
  all_docs=[app+'.'+name for app in APPLICATIONS for name in DOCS]
  all_docs+=['root-candidate.json','inspection-report.json','synthetic-account','fixed-input','fixed-query-contract','phase2-scripted','delivery-evidence.json']
  extra=[]
  for dimension,unit,scope,amount in [('PURCHASE','TEST_CNY_FEN','purchase-scope','5000000'),('QUERY','TEST_QUERY_UNITS','query-scope','10'),('SERVICE','TEST_CREDIT','service-scope','20'),('SERVICE_CONCURRENCY','TEST_SLOTS','service-slots','1')]:
   p={'grantId':'delivery-'+dimension,'resourceScopeRef':ref(scope),'beneficiaryRef':ref('owner'),'resources':[{'dimension':dimension,'unit':unit,'amount':amount}],'purpose':'managed-read','approvalRef':ref('delivery-'+dimension),'expiresAt':self.deadline}
   self.command('operator','delivery-'+dimension,'GrantRootResources',p,{'resourceScope':(scope,0)},{'approvals':{'delivery-'+dimension:hashlib.sha256(canonical({k:v for k,v in p.items() if k!='approvalRef'})).hexdigest()}});extra.append(ref('delivery-'+dimension))
  contract=self.contract(all_docs,'50','3');contract['toolScope']['allowedRefs'].extend([ref('synthetic.purchase.submit.1'),ref('service.invoke.1'),ref('service.cancel.1')]);contract['resourceLimits']+=[{'dimension':'PURCHASE','unit':'TEST_CNY_FEN','amount':'5000000'},{'dimension':'QUERY','unit':'TEST_QUERY_UNITS','amount':'10'},{'dimension':'SERVICE','unit':'TEST_CREDIT','amount':'20'},{'dimension':'SERVICE_CONCURRENCY','unit':'TEST_SLOTS','amount':'1'}];contract['recoveryPolicy'].update(queryContractRef=ref('synthetic.purchase.query.1'),maxAutomaticQueries='8')
  self.command('operator','delivery-accept','AcceptWork',{'workId':'work','contract':contract,'rootAllocationRefs':[ref('delivery-grant'),*extra],'inputRefs':[]})
  for i,app in enumerate(APPLICATIONS):
   docs=[app+'.'+n for n in DOCS];child='task-'+app;contract=self.contract(docs,'10')
   p={'parentRef':ref('work'),'childId':child,'kind':'TASK','contract':contract,'resources':contract['resourceLimits'],'narrowGrantRef':ref('grant-'+app)}
   self.command('operator','allocate-'+app,'AllocateChild',p,{'parent':('work',i),'contract':('contract:work:0',0)},{'approvals':{'grant-'+app:hashlib.sha256(canonical({k:v for k,v in p.items() if k!='narrowGrantRef'})).hexdigest()}})
 def view(self,application):
  if application not in APPLICATIONS:raise ValueError('APPLICATION_NOT_REGISTERED')
  if application!=self.application:self.application=application;self.register_engine()
  view=object.__new__(DeliveryManaged);view.__dict__=dict(self.__dict__);view.work_id='task-'+application;view.documents=[application+'.'+n for n in DOCS];view.descriptors={};view.environment={};view.events=[];view.operations=[]
  for logical,name in zip(DOCS,view.documents):view.publish(name,(ROOT/'fixtures/delivery-demo'/logical).read_bytes())
  return view
 def bind(self,run,old=None):
  if old:raise ValueError('EXPLICIT_CONTINUATION_REQUIRED')
  return self.command('operator','bind-'+run,'BindRun',{'workRef':ref(self.work_id),'runId':run,'deploymentRef':self.profile['deploymentRef'],'scope':{'allowedRefs':[ref(n) for n in self.documents],'purposes':['managed-read']},'capabilityRequirements':[],'executionIntent':{'kind':'START'}},{'work':(self.work_id,0),'contract':('contract:'+self.work_id+':0',0)})
 def command(self,role,name,kind,payload,entries=None,witnesses=None):
  if kind=='ObserveRun':
   for w in witnesses['runs'].values():w.update(engineNamespace=self.engine,profileDigest=typed('ENGINE_PROFILE',self.profile),deploymentRef=self.profile['deploymentRef'],coverageClass='HOSTED_OS',runtimeInstance=payload['bindingRef']['objectId'],nativeSession=self.application,nativeInvocation=w['nativeRef']['objectId'],sourceGeneration='1')
   return Managed.command(self,role,name,kind,payload,entries,witnesses)
  return super().command(role,name,kind,payload,entries,witnesses)
 def broker(self,run,event,model,missing=None):
  mapped=copy.deepcopy(event)
  if event['kind']=='READ':
   name=event['request'].get('documentId')
   if name not in DOCS:raise ValueError('READ_SCOPE')
   mapped['request']['documentId']=self.application+'.'+name
  result=super().broker(run,mapped,model,missing)
  if event['kind']=='READ':result=dict(result,documentId=event['request']['documentId'])
  return result
