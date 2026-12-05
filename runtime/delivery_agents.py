"""Three pinned SDK application shapes. Every model/read crosses the Host broker.

Candidate output only. No business credentials, approval or acceptance enters
this native worker. All member contexts contain purpose-limited assignments.
"""
import asyncio,hashlib,inspect,json
from pathlib import Path
async def run(boot,rpc,send):
 from agentscope.agent import Agent,ReActConfig,ModelConfig
 from agentscope.pipeline import GoalPipeline,TeamPipeline,TeamMember
 from agentscope.model import ChatModelBase,ChatResponse
 from agentscope.formatter import OpenAIChatFormatter
 from agentscope.message import UserMsg,TextBlock,ToolCallBlock,Msg
 from agentscope.tool import Toolkit,FunctionTool
 from agentscope.permission import PermissionDecision,PermissionBehavior
 application=boot['application']
 if application not in {'delivery-react','delivery-goal','delivery-team'}:raise ValueError('APPLICATION_NOT_REGISTERED')
 calls={'model':0,'tool':0}
 def serial(messages):
  out=[]
  for m in messages:
   raw=m.model_dump(mode='json') if hasattr(m,'model_dump') else m.to_dict()
   for block in raw.get('content',[]):
    if block.get('type')=='tool_result':
     value=block['output'];value=''.join(b.get('text','') for b in value) if isinstance(value,list) else value
     out.append({'role':'tool','tool_call_id':block['id'],'content':value})
   text=''.join(b.get('text','') for b in raw.get('content',[]) if b.get('type')=='text')
   if text:out.append({'role':raw.get('role','user'),'content':text})
  return out
 class Proxy(ChatModelBase):
  def __init__(self,participant):
   super().__init__(credential=None,model='host-proxy',parameters=self.Parameters(),stream=False,max_retries=0);self.formatter=OpenAIChatFormatter();self.participant=participant
  async def _call_api(self,model_name,messages,tools=None,**kwargs):
   calls['model']+=1
   if calls['model']>24:raise RuntimeError('APPLICATION_MODEL_LIMIT')
   inputs=[{'role':'system','content':'DEMO_APPLICATION='+application+';PARTICIPANT='+self.participant}]+serial(messages)
   ordinal=calls['model']
   answer=await asyncio.to_thread(rpc,'MODEL',{'messages':inputs,'tools':tools or []})
   if len(answer.get('tool_calls',[]))>(3 if self.participant=='leader' else 2):raise RuntimeError('TOOL_FANOUT_LIMIT')
   blocks=[ToolCallBlock(id=t['id'],name=t['function']['name'],input=t['function']['arguments']) for t in answer.get('tool_calls',[])]
   if answer.get('content'):blocks.append(TextBlock(text=answer['content']))
   send({'event':'application-model','application':application,'participant':self.participant,'ordinal':ordinal,'toolNames':[t['function']['name'] for t in answer.get('tool_calls',[])],'privateReasoningIncluded':False})
   return ChatResponse(content=blocks,is_last=True)
 allow=PermissionDecision(behavior=PermissionBehavior.ALLOW,message='Read approved purpose-bound inputs through Host')
 def read_document(documentId:str):
  """Read a purpose-approved source document by its fixed ID."""
  calls['tool']+=1
  if calls['tool']>12:raise RuntimeError('APPLICATION_TOOL_LIMIT')
  return rpc('READ',{'documentId':documentId})
 toolkit=lambda:Toolkit(tools=[FunctionTool(read_document,name='delivery_read_document',is_read_only=True,permission=allow)])
 def agent(name,prompt,tools=False):return Agent(name=name,system_prompt=prompt,model=Proxy(name),toolkit=toolkit() if tools else Toolkit(),react_config=ReActConfig(max_iters=8),model_config=ModelConfig(max_retries=0))
 send({'event':'native-loaded','application':application,'engineNamespace':'agentscope/python','sources':{c.__name__:{'path':inspect.getfile(c),'sha256':hashlib.sha256(Path(inspect.getfile(c)).read_bytes()).hexdigest()} for c in [Agent,GoalPipeline,TeamPipeline,TeamMember]},'model':'SCRIPTED_SYNTHETIC_HOST_ONLY','enterpriseAcceptance':False})
 if application=='delivery-react':
  a=agent('investigator','Investigate the shortage with approved versioned inputs. A candidate report gives no procurement permission.',True)
  reply=await a.reply(UserMsg(name='host',content=boot['task']));result=''.join(b.text for b in reply.content if isinstance(b,TextBlock))
 else:
  if application=='delivery-goal':
   pipeline=GoalPipeline(agent('executor','Prepare a valid qualification packet and explicitly retain gaps.',True),agent('verifier','Reject expired reports. Pass only a truthful packet, not procurement readiness.'),max_iters=2,max_retries=1)
  else:
   members=[TeamMember(agent=agent(name,prompt),description=prompt) for name,prompt in [('procurement','Compare supplier B 48000 and C 44800; no quality or production private fields.'),('quality','Reject expired C report; B requires current same-model report.'),('production','Evaluate B 26-hour promise against 48-hour delivery readiness window.')]]
   pipeline=TeamPipeline(agent('leader','Assign once to each of three experts with purpose-limited facts; integrate disagreement without approving an order.'),members)
  messages=[]
  async for event in pipeline.reply_stream(UserMsg(name='host',content=boot['task'])):
   if isinstance(event,Msg):
    text=''.join(b.text for b in event.content if isinstance(b,TextBlock));structured=getattr(event,'structured_output',None)
    messages.append({'name':event.name,'text':text,'structured':structured})
   else:
    name=getattr(event,'agent_name',None) or getattr(event,'agent_id',None)
    send({'event':'application-native-event','application':application,'eventType':type(event).__name__,'participant':name})
  if application=='delivery-goal':
   last=pipeline.verifier.state.context[-1]
   messages.append({'name':'verifier','text':''.join(b.text for b in last.content if isinstance(b,TextBlock)),'structured':pipeline.verifier.state.reply_context.structured_output})
  if application=='delivery-team':
   last=pipeline.leader.state.context[-1]
   messages.append({'name':'leader','text':''.join(b.text for b in last.content if isinstance(b,TextBlock)),'structured':None})
  result=json.dumps({'application':application,'messages':messages,'nativeAttempts':pipeline._iters+1 if application=='delivery-goal' else None,'enterpriseAcceptance':False},ensure_ascii=False)
 send({'event':'finished','result':result,'nativeSession':application,'authority':'CANDIDATE_ONLY','application':application,'nativeModelCalls':calls['model'],'nativeToolCalls':calls['tool']})
