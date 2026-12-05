"""Pinned openJiuwen Workflow: read approved candidate/report, propose exact order.

The workflow never holds procurement credentials or submits a business effect.
"""
import hashlib,inspect,json
from pathlib import Path
class MissingInput(BaseException):pass
async def run(boot,rpc,send):
 from openjiuwen.core.workflow import Workflow,WorkflowCard,WorkflowComponent,Start,End
 from openjiuwen.core.session.workflow import create_workflow_session
 waiting=False
 class Draft(WorkflowComponent):
  async def invoke(self,inputs,session,context):
   nonlocal waiting
   sources=[];documents={}
   for name in ['root-candidate.json','inspection-report.json']:
    value=rpc('READ',{'documentId':name})
    if value.get('state')=='MISSING':waiting=True;raise MissingInput()
    documents[name]=json.loads(value['content']);sources.append({'documentId':name,'sha256':value['sha256']})
   candidate=documents['root-candidate.json'];report=documents['inspection-report.json']
   if candidate['selectedSupplier']!='B' or report['supplier']!='B' or report['model']!='control-module-v1' or report['status']!='VALID':raise ValueError('CURRENT_SAME_MODEL_REPORT_REQUIRED')
   parameters={'organizationId':'dev-org','requisitionId':'PR-2407','approvedBatchId':'batch-1','supplierId':'supplier-B','lineItems':[{'itemId':'control-module-v1','quantity':'80','unitPriceMinor':'60000'}],'totalMinor':'4800000','currency':'TEST_CNY_FEN','expectedRequisitionRevision':'1'}
   send({'event':'application-workflow-step','node':'draft','operation':'PROPOSE_ONLY','sourceRefs':sources})
   return {'proposal':{'decision':'PROPOSE_ONLY','parameters':parameters,'sourceRefs':sources,'enterpriseAcceptance':False}}
 send({'event':'native-loaded','application':'delivery-workflow','engineNamespace':'openjiuwen/python','sources':{c.__name__:{'path':inspect.getfile(c),'sha256':hashlib.sha256(Path(inspect.getfile(c)).read_bytes()).hexdigest()} for c in [Workflow,WorkflowComponent,Start,End]}})
 workflow=Workflow(card=WorkflowCard(id='delivery-workflow',name='保交付执行流程',version='1'))
 workflow.set_start_comp('start',Start());workflow.add_workflow_comp('draft',Draft());workflow.set_end_comp('end',End(),inputs_schema={'proposal':'${draft.proposal}'});workflow.add_connection('start','draft');workflow.add_connection('draft','end')
 try:result=await workflow.invoke({'order':'SO-2407'},create_workflow_session(session_id=boot.get('sessionId','delivery-workflow')))
 except BaseException:
  if not waiting:raise
  send({'event':'interrupted','nativeSession':'delivery-workflow','resumeAcrossProcess':'UNSUPPORTED','checkpointFormat':'agentos.continue.v1'});return
 if waiting:raise RuntimeError('MISSING_INPUT_NOT_LATCHED')
 if result.state.value!='COMPLETED' and str(result.state).lower() not in {'completed','workflowexecutionstate.completed'}:
  # The fixed package labels successful workflow completion "COMPLETED".
  if 'proposal' not in result.result:raise RuntimeError('WORKFLOW_NOT_COMPLETE')
 proposal=result.result.get('proposal',result.result.get('output',{}).get('proposal'))
 if not proposal:raise ValueError('WORKFLOW_PROPOSAL_REQUIRED')
 send({'event':'finished','result':json.dumps(proposal,ensure_ascii=False),'nativeSession':'delivery-workflow','authority':'CANDIDATE_ONLY','application':'delivery-workflow'})
 if boot.get('proposalBarrier'):rpc('READ',{'documentId':'inspection-report.json'})
