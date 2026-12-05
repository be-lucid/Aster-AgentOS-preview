"""Real AgentScope Agent.reply -> Toolkit -> private OriginalDisposition path.

API is async run(boot,adapter_call,send). Worker bootstrap integration and the
actual SDK passed the 5d173d07 ADR008 reference cold case. Normal standing
Service continuation and protected Hosted qualification remain unverified.
The bootstrap must pass only {'originalDisposition':'p-execute'} from its fixed
original-disposition launch; OS self-pipe fields remain bootstrap-owned. There
are no credentials, general broker RPC, Source requests, new QUERY/EXECUTE calls
or authority issuance here. B/Host still validate current C and original scope.

Agent.reply uses the pinned SDK's standard local ChatModelBase protocol for two
deterministic control turns. There is zero external MODEL/Provider RPC, network
request or new MODEL fee; this does not mean SDK model methods are never called.
Only the private adapter's original JSON is returned. Model text is never used
to infer effect knowledge, orders, query outcomes or any business identity.
"""
from copy import deepcopy
import hashlib
import inspect
from pathlib import Path

ATTEMPT='p-execute'
TOOL='purchase_original_disposition'
def original_ref(name):return dict(tenantId='t',authorityDomain='d',objectId=name)

def checked_original(value):
    if (not isinstance(value,dict) or value.get('attemptRef')!=original_ref(ATTEMPT)
            or value.get('actionRef')!=original_ref('p-action')
            or not isinstance(value.get('effectKnowledge'),str) or not value['effectKnowledge']
            or not isinstance(value.get('originalQueries'),list) or len(value['originalQueries'])>128
            or any(not isinstance(item,dict) for item in value['originalQueries'])):
        raise RuntimeError('AS_ORIGINAL_RESULT_SCOPE')
    return deepcopy(value)

async def run(boot,adapter_call,send):
    if (not isinstance(boot,dict) or boot!={'originalDisposition':ATTEMPT}):raise ValueError('AS_ORIGINAL_BOOT_SCOPE')
    if not callable(adapter_call):raise ValueError('AS_ORIGINAL_PRIVATE_ADAPTER_REQUIRED')
    # Lazy imports keep component/source-contract testing independent of SDK
    # import graphs. In the actual staged worker these are the real SDK classes.
    from agentscope.agent import Agent,ReActConfig,ModelConfig
    from agentscope.model import ChatModelBase,ChatResponse
    from agentscope.formatter import OpenAIChatFormatter
    from agentscope.message import UserMsg,TextBlock,ToolCallBlock
    from agentscope.tool import Toolkit,FunctionTool
    from agentscope.permission import PermissionDecision,PermissionBehavior

    state=dict(toolCalls=0,modelTurns=0,original=None,error=None)
    def original_disposition():
        """Read exactly the original admitted purchase attempt through Host."""
        if state['toolCalls']!=0:
            state['error']=RuntimeError('AS_ORIGINAL_EXTRA_TOOL_CALL')
            raise state['error']
        state['toolCalls']+=1
        try:
            value=adapter_call('original-disposition','OriginalDisposition',dict(attemptId=ATTEMPT))
            state['original']=checked_original(value)
            return deepcopy(state['original'])
        except BaseException as error:
            # SDK tool errors may become error text instead of escaping reply.
            # Keep a failure latch across that boundary; never emit finished.
            state['error']=error
            raise

    class LocalOriginalControl(ChatModelBase):
        def __init__(self):
            super().__init__(credential=None,model='local-original-disposition-control',parameters=self.Parameters(),stream=False,max_retries=0)
            self.formatter=OpenAIChatFormatter()
        async def _call_api(self,model_name,messages,tools=None,**kwargs):
            state['modelTurns']+=1
            if state['error'] is not None:raise state['error']
            if state['modelTurns']==1:
                if state['toolCalls']!=0:raise RuntimeError('AS_ORIGINAL_TOOL_ORDER')
                return ChatResponse(content=[ToolCallBlock(id='original-disposition-tool',name=TOOL,input='{}')],is_last=True)
            if state['modelTurns']==2 and state['toolCalls']==1 and state['original'] is not None:
                return ChatResponse(content=[TextBlock(text='Original disposition observed through the private Host.')],is_last=True)
            raise RuntimeError('AS_ORIGINAL_EXTRA_MODEL_TURN')

    allow=PermissionDecision(behavior=PermissionBehavior.ALLOW,message='Semantic read only; current B/C/Host scope remains authoritative')
    toolkit=Toolkit(tools=[FunctionTool(original_disposition,name=TOOL,is_read_only=True,is_concurrency_safe=False,permission=allow)])
    agent=Agent(name='purchase-original-disposition',system_prompt='Read the fixed original purchase disposition once. Do not create or infer any business action.',model=LocalOriginalControl(),toolkit=toolkit,react_config=ReActConfig(max_iters=2,stop_on_reject=True),model_config=ModelConfig(max_retries=0))
    sources={}
    for cls in (Agent,Toolkit,ChatModelBase):
        path=Path(inspect.getfile(cls));sources[cls.__name__]=dict(path=str(path),sha256=hashlib.sha256(path.read_bytes()).hexdigest())
    send(dict(event='native-loaded',engineNamespace='agentscope/python',sources=sources))
    await agent.reply(UserMsg(name='host',content='Observe only the original purchase disposition for '+ATTEMPT+'.'))
    if state['error'] is not None:raise state['error']
    if state['toolCalls']!=1 or state['modelTurns']!=2 or state['original'] is None:raise RuntimeError('AS_ORIGINAL_REPLY_INCOMPLETE')
    send(dict(event='finished',result=deepcopy(state['original']),nativeSession='original-disposition',authority='ORIGINAL_OBSERVED'))
