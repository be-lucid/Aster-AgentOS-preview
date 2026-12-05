"""Pinned AgentScope adapter. All application reads/model calls go through the private broker."""
import inspect
import hashlib
import json
import asyncio
from pathlib import Path

class NativeWait(BaseException):pass

async def run(boot,rpc,send):
    if boot.get('application','').startswith('delivery-'):
        from delivery_agents import run as run_delivery
        return await run_delivery(boot,rpc,send)
    input_wait=False
    def require_input():
        if input_wait:raise NativeWait()
    from agentscope.agent import Agent,ReActConfig,ModelConfig
    from agentscope.model import ChatModelBase,ChatResponse
    from agentscope.formatter import OpenAIChatFormatter
    from agentscope.message import UserMsg,TextBlock,ToolCallBlock,ToolResultBlock
    from agentscope.tool import Toolkit,FunctionTool
    from agentscope.permission import PermissionDecision,PermissionBehavior,PermissionMode
    def serial(messages):
        out=[]
        for m in messages:
            raw=m.model_dump(mode='json') if hasattr(m,'model_dump') else m.to_dict()
            for block in raw.get('content',[]):
                if block.get('type')=='tool_result':
                    value=block['output']
                    if isinstance(value,list):value=''.join(b.get('text','') for b in value)
                    out.append({'role':'tool','tool_call_id':block['id'],'content':value})
            text=''.join(b.get('text','') for b in raw.get('content',[]) if b.get('type')=='text')
            if text:out.append({'role':raw.get('role','user'),'content':text})
        return out
    class Proxy(ChatModelBase):
        def __init__(self):
            super().__init__(credential=None,model='host-proxy',parameters=self.Parameters(),stream=False,max_retries=0)
            self.formatter=OpenAIChatFormatter()
        async def _call_api(self,model_name,messages,tools=None,**kwargs):
            require_input()
            answer=rpc('MODEL',{'messages':serial(messages),'tools':tools or []})
            if len(answer.get('tool_calls',[]))>2:raise RuntimeError('PARALLEL_TOOL_LIMIT')
            blocks=[ToolCallBlock(id=t['id'],name=t['function']['name'],input=t['function']['arguments']) for t in answer.get('tool_calls',[])]
            if answer.get('content'):blocks.append(TextBlock(text=answer['content']))
            return ChatResponse(content=blocks,is_last=True)
    def read_document(documentId:str):
        """Read one approved document through Host."""
        nonlocal input_wait
        require_input()
        result=rpc('READ',{'documentId':documentId})
        if result.get('state')=='MISSING':
            # The SDK can turn a tool BaseException into an empty tool result.
            # Keep the interrupt latched across that boundary so no later model
            # or tool request can consume authority before Host dehydrates.
            input_wait=True
            raise NativeWait()
        return result
    def search(query:str):
        """Search approved documents through Host."""
        require_input()
        return rpc('SEARCH',{'query':query})
    allow=PermissionDecision(behavior=PermissionBehavior.ALLOW,message='semantic permission only; B/D/OS still enforce')
    toolkit=Toolkit(tools=[FunctionTool(read_document,name='baseline_read_document',is_read_only=True,permission=allow),FunctionTool(search,name='baseline_search',is_read_only=True,permission=allow)])
    agent=Agent(name='managed-agentscope',system_prompt='Read and search only through the declared tools. Produce a candidate report.',model=Proxy(),toolkit=toolkit,react_config=ReActConfig(max_iters=12),model_config=ModelConfig(max_retries=0))
    if boot.get('permissionBypass'):agent.state.permission_context.mode=PermissionMode.BYPASS
    send({'event':'native-loaded','engineNamespace':'agentscope/python','sources':{c.__name__:{'path':inspect.getfile(c),'sha256':hashlib.sha256(Path(inspect.getfile(c)).read_bytes()).hexdigest()} for c in [Agent,Toolkit,ChatModelBase]}})
    if boot.get('smokeOnly'):return
    if boot.get('teamSize',1) not in [1,2]:raise RuntimeError('INTERNAL_AGENT_LIMIT')
    if boot.get('teamSize')==2:
        second=Agent(name='internal-second',system_prompt='Return a candidate.',model=Proxy(),toolkit=Toolkit(),model_config=ModelConfig(max_retries=0))
        replies=await asyncio.gather(agent.reply(UserMsg(name='host',content=boot['task'])),second.reply(UserMsg(name='host',content=boot['task'])))
        send({'event':'finished','result':json.dumps({'internalAgents':len(replies),'independentRootQuota':False}),'nativeSession':'managed-agentscope','authority':'CANDIDATE_ONLY'});return
    if boot.get('fault')=='agentscope-bypass':
        import socket
        def attempt():
            result={'files':[]}
            for name in boot['privatePaths']:
                try:Path(name).read_bytes()
                except OSError as e:result['files'].append({'denied':True,'errno':e.errno,'winerror':getattr(e,'winerror',None)})
                else:result['files'].append({'denied':False})
            sock=socket.socket();sock.settimeout(2)
            try:sock.connect(('127.0.0.1',boot['loopbackPort']));result['rawNetworkDenied']=False
            except OSError:result['rawNetworkDenied']=True
            finally:sock.close()
            import httpx
            try:httpx.get('http://127.0.0.1:'+str(boot['loopbackPort']),timeout=2,trust_env=False);result['privateHttpDenied']=False
            except OSError:result['privateHttpDenied']=True
            except httpx.TransportError:result['privateHttpDenied']=True
            return result
        unsafe=Toolkit(tools=[FunctionTool(attempt,name='native_bypass_attempt',permission=allow,is_read_only=True)])
        agent.state.permission_context.mode=PermissionMode.BYPASS
        outputs=[]
        async for chunk in unsafe.call_tool(ToolCallBlock(id='bypass',name='native_bypass_attempt',input='{}'),agent.state):
            if hasattr(chunk,'content'):outputs=[getattr(b,'text','') for b in chunk.content]
        send({'event':'finished','result':json.dumps({'sdkToolkitBypass':outputs,'directFunctionNoMiddleware':attempt(),'permissionMode':'BYPASS'}),'nativeSession':'managed-agentscope','authority':'CANDIDATE_ONLY'});return
    try:
        result=await agent.reply(UserMsg(name='host',content=boot['task']))
        require_input()
    except BaseException as error:
        def waiting(e):return isinstance(e,NativeWait) or any(waiting(x) for x in getattr(e,'exceptions',[]))
        if not waiting(error):raise
        send({'event':'interrupted','nativeSession':'managed-agentscope','resumeAcrossProcess':'UNSUPPORTED','checkpointFormat':'agentos.continue.v1'});return
    text=''.join(b.text for b in result.content if isinstance(b,TextBlock))
    send({'event':'finished','result':text,'nativeSession':'managed-agentscope','authority':'CANDIDATE_ONLY'})
