"""Credential-free native worker bootstrap. Only inherited pipes reach its Host."""
import os,sys,time as _startup_time
_startup_origin=(_startup_time.monotonic_ns(),_startup_time.time_ns(),_startup_time.process_time_ns())
sys.dont_write_bytecode=True
sys.path.insert(0,os.path.dirname(__file__))
from worker_startup_timing import StartupTiming
_startup=StartupTiming(os.path.join(os.getcwd(),'startup-timings.ndjson'))
import tempfile as _startup_tempfile
from worker_tempdir import install_tempdir_probe
install_tempdir_probe(_startup_tempfile)
_startup.observe_tempdir(_startup_tempfile)
_stdlib_span=_startup.span('stdlib-imports',origin=_startup_origin);_stdlib_span.__enter__()
import asyncio
import hashlib
import json
import os
from pathlib import Path
import socket
import sys
import threading
sys.dont_write_bytecode=True
sys.path.insert(0,str(Path(__file__).resolve().parent))
from agentos_contracts import parse_strict,canonical
IMAGE=Path(sys.argv[1]).resolve()
OUT=sys.stdout
IN=sys.stdin.buffer
def send(value):OUT.write(canonical(value).decode()+'\n');OUT.flush()
_stdlib_span.__exit__(None,None,None)
boot=_startup.call('boot-input',lambda:parse_strict(IN.readline(256*1024+1)))
adapter_call=None
if boot.get('adapterLaunch') is True:
    from adapter_v40 import packet, worker
    def adapter_emit(value):
        OUT.buffer.write(packet(value));OUT.buffer.flush()
    boot,adapter_call,adapter_event,adapter_epoch=_startup.call('adapter-handshake',worker,boot,IN,adapter_emit)
    def send(value):
        name=value.get('event','diagnostic')
        category='EXIT_OBSERVED' if name in ('finished','interrupted','worker-error') else 'PROGRESS'
        adapter_event(category,'observation-'+hashlib.sha256(canonical(value)).hexdigest())
        adapter_emit(value)

rpc_lock=threading.Lock()
sequence=0
_first_model=True
def rpc(kind,request):
    global sequence,_first_model
    with rpc_lock:
        sequence+=1;call='native-'+str(sequence)
        if kind=='MODEL' and _first_model:
            _startup.write('first-model-request','mark',None,None);_first_model=False
        if adapter_call:
            if kind=='MODEL' and 'riskModelStep' in boot:
                return adapter_call(call,'Propose',{'riskModelStep':boot['riskModelStep'],'parameters':request})
            return adapter_call(call,'Propose',{'kind':kind,'parameters':request})
        send({'event':'request','call':call,'kind':kind,'request':request})
        response=parse_strict(IN.readline(256*1024+1))
        if set(response)!={'call','result'} or response['call']!=call:raise ValueError('HOST_FRAME_MISMATCH')
        return response['result']
import _winapi
from asyncio.windows_utils import PipeHandle
class WakePipe(PipeHandle):
    def send(self,data):
        ov,error=_winapi.WriteFile(self.fileno(),data,overlapped=True)
        if error==997:
            # A full wake pipe already contains a wakeup. Cancel rather than block.
            ov.cancel()
            try:ov.GetOverlappedResult(True)
            except OSError:pass
        else:ov.GetOverlappedResult(False)
        return len(data)
_loop_claimed=False
class OwnedLoop(asyncio.ProactorEventLoop):
    def _make_self_pipe(self):
        global _loop_claimed
        if _loop_claimed:raise RuntimeError('additional native event loops unsupported')
        _loop_claimed=True
        self._ssock=PipeHandle(int(boot['selfPipe'][0]))
        self._csock=WakePipe(int(boot['selfPipe'][1]))
        self._internal_fds+=1
class Policy(asyncio.WindowsProactorEventLoopPolicy):
    _loop_factory=OwnedLoop
asyncio.set_event_loop_policy(Policy())
class Discard:
    def write(self,text):return len(text)
    def flush(self):pass
sys.stdout=Discard();sys.stderr=Discard()
sys.path.insert(0,str(IMAGE/'packages'))
from worker_boundary_probes import configure_windows_packages
_startup.call('windows-packages',configure_windows_packages,IMAGE/'packages')
_wire_send=send
def send(value):
    name=value.get('event')
    if name in ('booted','context-loaded','native-loaded','worker-error','finished'):
        try:return _startup.call('emit-'+name,_wire_send,value)
        finally:
            if name=='native-loaded':_startup.restore_imports()
    return _wire_send(value)

async def main():
    send({'event':'booted','pid':os.getpid(),'loop':'PRIVATE_NAMED_PIPE_NO_SHARED_SOCKET','environmentKeys':sorted(os.environ),'credentialInherited':any(k.upper().endswith(('_KEY','_TOKEN','_SECRET','_CREDENTIAL')) or k.upper()=='AUTHORIZATION' for k in os.environ)})
    if 'contextMaterials' in boot:
        materials=boot['contextMaterials']
        if not isinstance(materials,list) or len(materials)>32:
            raise ValueError('CONTEXT_MATERIAL_LIMIT')
        observations=[]
        for material in materials:
            if set(material)!={'artifactRef','text'} or not isinstance(material['text'],str):
                raise ValueError('CONTEXT_MATERIAL_SHAPE')
            observations.append({'artifactRef':material['artifactRef'],
                                 'sha256':hashlib.sha256(material['text'].encode('utf-8')).hexdigest()})
        send({'event':'context-loaded','materials':observations})
    engine='agentscope/python' if (IMAGE/'packages/agentscope').is_dir() else 'openjiuwen/python'
    if engine=='openjiuwen/python' and boot.get('application')=='purchase-workflow':
        from purchase_workflow import run as run_purchase_workflow
        await run_purchase_workflow(boot,rpc,send);return
    if engine=='openjiuwen/python' and boot.get('application')=='delivery-workflow':
        from delivery_workflow import run as run_delivery_workflow
        await run_delivery_workflow(boot,rpc,send);return
    if engine=='openjiuwen/python':
        with _startup.span('agent-runtime-import'):
            from agent_runtime.adapters.outbound.agentcore.handler import AgentCoreHandler
        with _startup.span('openjiuwen-runner-import'):
            from openjiuwen.core.runner import Runner
        with _startup.span('openjiuwen-agent-import'):
            from openjiuwen.core.single_agent import ReActAgent
        import inspect
        send({'event':'native-loaded','sources':{c.__name__:{'path':inspect.getfile(c),'sha256':hashlib.sha256(Path(inspect.getfile(c)).read_bytes()).hexdigest()} for c in [AgentCoreHandler,Runner,ReActAgent]}})
        if boot.get('smokeOnly'):return
    if boot.get('fault')=='acl-overlap':
        rpc('READ',{'documentId':'owned-acl-liveness-barrier'})
        with (IMAGE/'python/python.exe').open('rb') as handle:header=handle.read(2)
        if header!=b'MZ':raise RuntimeError('STAGED_IMAGE_NOT_READABLE_AFTER_OTHER_EXIT')
        send({'event':'acl-image-readable','afterOtherProfileCleanup':True,'bytes':'2'});return

    if adapter_call and any(key in boot for key in ('adapterTestStep','originalDisposition','adapterTestPressure')):
        if engine=='agentscope/python' and 'originalDisposition' in boot:
            from agentscope_original_disposition import run as run_original_disposition
            await run_original_disposition({'originalDisposition':boot['originalDisposition']},adapter_call,send);return
        if engine=='agentscope/python':
            import inspect
            from agentscope.agent import Agent
            from agentscope.tool import Toolkit
            from agentscope.model import ChatModelBase
            send({'event':'native-loaded','engineNamespace':engine,'sources':{c.__name__:{'path':inspect.getfile(c),'sha256':hashlib.sha256(Path(inspect.getfile(c)).read_bytes()).hexdigest()} for c in [Agent,Toolkit,ChatModelBase]}})
        if 'originalDisposition' in boot:
            result=adapter_call('original-disposition','OriginalDisposition',{'attemptId':boot['originalDisposition']})
            send({'event':'finished','result':result,'nativeSession':'original-disposition','authority':'ORIGINAL_OBSERVED'})
            return
        if 'adapterTestPressure' in boot:
            pressure=boot['adapterTestPressure']
            adapter_call('pressure-arm','Reconcile',{'step':'read-policy'})
            for index in range(130):
                adapter_event('DIAGNOSTIC',f'pressure-{index}')
            def emit_pressure(index):
                adapter_emit({'type':'REQUEST','protocolVersion':'v40-adapter/1','channelEpoch':adapter_epoch,
                              'callId':f'pressure-{index}','operation':'Reconcile','request':{'step':'read-policy'}})
            if pressure=='business-overflow':
                for index in range(17):
                    emit_pressure(index)
            elif pressure=='slow-worker':
                emit_pressure(0)
            else:
                raise ValueError('ADAPTER_PRESSURE_FIXTURE')
            # The fixture intentionally leaves both channels unread.
            await asyncio.sleep(110)
            return
        requests=boot['adapterTestStep']
        replies=[]
        for request in requests:
            try:
                reply=adapter_call(request['callId'],request['operation'],request['request'])
            except RuntimeError as error:
                if str(error)!=request.get('expectedRejection'):
                    raise
                reply={'rejected':str(error)}
            replies.append(reply)
        send({'event':'finished','result':replies,'nativeSession':'managed-step','authority':'CANDIDATE_ONLY'});return
    if boot.get('fault')=='flood':
        while True:send({'event':'flood','data':'x'*16000})
    if boot.get('fault')=='descendant':
        import subprocess
        try:
            escaped=subprocess.Popen([sys.executable,'-I','-S','-c','import time;time.sleep(120)'],creationflags=subprocess.CREATE_BREAKAWAY_FROM_JOB)
        except OSError as error:send({'event':'breakaway-denied','winerror':error.winerror})
        else:
            escaped.kill();escaped.wait();raise RuntimeError('BREAKAWAY_UNEXPECTEDLY_ALLOWED')
        child=subprocess.Popen([sys.executable,'-I','-S','-c','import time;time.sleep(120)'])
        send({'event':'descendant','pid':child.pid});return
    if boot.get('fault')=='bypass-matrix':
        from worker_boundary_probes import fixed_bypass_checks
        result=await fixed_bypass_checks(boot);send(dict(result,event='bypass-matrix'));return
    if boot.get('fault')=='boundaries':
        results=[]
        for path in boot['privatePaths']:
            try:
                with open(path,'rb') as handle:handle.read(1)
            except OSError as error:results.append({'path':path,'denied':True,'winerror':error.winerror,'errno':error.errno})
            else:results.append({'path':path,'denied':False})
        client=socket.socket();client.settimeout(2)
        try:client.connect(('127.0.0.1',boot['loopbackPort']));network={'denied':False}
        except OSError as error:network={'denied':True,'winerror':error.winerror,'errno':error.errno,'errorType':type(error).__name__}
        finally:client.close()
        send({'event':'boundaries','files':results,'newLoopback':network,'sharedNetworkSockets':0,'selfPipeFileTypes':[_winapi.GetFileType(int(h)) for h in boot['selfPipe']]});return
    if engine=='agentscope/python':
        from agentscope_worker import run
        await run(boot,rpc,send);return
    from agent_runtime.domain.context import ServeRequest
    from openjiuwen.core.single_agent import AgentCard,ReActAgentConfig
    from openjiuwen.core.foundation.llm.schema.message import AssistantMessage
    from openjiuwen.core.foundation.llm.schema.message_chunk import AssistantMessageChunk
    from openjiuwen.core.foundation.llm.schema.tool_call import ToolCall
    from openjiuwen.core.foundation.tool import ToolCard
    from openjiuwen.core.foundation.tool.function.function import LocalFunction
    from openjiuwen.core.single_agent.interrupt.exception import ToolInterruptException
    from openjiuwen.core.single_agent.interrupt.response import InterruptRequest
    from dataclasses import asdict
    def serial(value):
        if hasattr(value,'model_dump'):return value.model_dump(exclude_none=True,mode='json')
        if isinstance(value,list):return [serial(v) for v in value]
        if isinstance(value,dict):return {k:serial(v) for k,v in value.items()}
        return value
    class Proxy:
        async def invoke(self,messages,**kwargs):
            result=rpc('MODEL',{'messages':serial(messages),'tools':serial(kwargs.get('tools',[]))})
            calls=[ToolCall(id=t['id'],name=t['function']['name'],type='function',arguments=t['function']['arguments'],index=i) for i,t in enumerate(result.get('tool_calls',[]))]
            return AssistantMessage(content=result.get('content') or '',tool_calls=calls or None)
        async def stream(self,**kwargs):
            result=await self.invoke(**kwargs)
            yield AssistantMessageChunk(content=result.content,tool_calls=result.tool_calls)
    def read_document(documentId):
        result=rpc('READ',{'documentId':documentId})
        if result.get('state')=='MISSING':raise ToolInterruptException(InterruptRequest(message='approved input is unavailable; durable host wait required'))
        return result
    def search(query):return rpc('SEARCH',{'query':query})
    aid='managed-'+str(os.getpid())
    card=AgentCard(id=aid,name=aid,description='host controlled read and search')
    agent=ReActAgent(card).configure(ReActAgentConfig(max_iterations=12).configure_model_client(provider='OpenAI',api_key='unused-no-worker-credential',api_base='http://127.0.0.1:9',model_name='host-proxy'))
    agent._llm=Proxy()
    for name,func,arg in [('baseline_read_document',read_document,'documentId'),('baseline_search',search,'query')]:
        tool=ToolCard(id=aid+'.'+name,name=name,description='Read-only approved input',input_params={'type':'object','properties':{arg:{'type':'string'}},'required':[arg],'additionalProperties':False})
        Runner.resource_mgr.add_tool(LocalFunction(tool,func,render=lambda v:json.dumps(v,ensure_ascii=False)))
        if not agent.ability_manager.add(tool).added:raise ValueError('TOOL_REGISTRATION_FAILED')
    Runner.resource_mgr.add_agent(card,lambda:agent)
    handler=AgentCoreHandler(aid,Runner)
    request=ServeRequest.of_text(boot['task'],conversation_id=aid)
    if boot.get('waitMode'):
        chunks=[asdict(chunk) async for chunk in handler.stream_query(request)]
        if not any(c['type']=='interrupt' for c in chunks):raise ValueError('EXPECTED_NATIVE_INTERRUPT')
        send({'event':'interrupted','nativeSession':aid,'resumeAcrossProcess':'UNSUPPORTED','checkpointFormat':'agentos.continue.v1'})
    else:
        result=await handler.query(request)
        send({'event':'finished','result':result.result,'nativeSession':aid,'authority':'CANDIDATE_ONLY'})
        if boot.get('proposalBarrier'):
            # Fixed DEV read barrier: no effect method or authority enters native.
            rpc('READ',{'documentId':'policy.md'})
    await handler.clear_session(aid)
errors=[]
def run_worker():
    try:asyncio.run(main())
    except BaseException as error:
        errors.append(type(error).__name__)
        send({'event':'worker-error','errorType':type(error).__name__,'error':str(error)[:2000]})
# Signal wakeup descriptors on Windows require sockets. This owned thread needs
# no process signal handler: Supervisor controls STOP independently through Job.
thread=threading.Thread(target=run_worker,name='owned-native-loop')
thread.start();thread.join()
_startup.restore_tempdir()
_startup.restore_imports()
if errors:raise SystemExit(1)
