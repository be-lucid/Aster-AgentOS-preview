"""Fixed zero-provider executor, launched by the independent synthetic Service only."""
import argparse
import asyncio
import json
import inspect,hashlib
from pathlib import Path
from agentscope.agent import Agent,ModelConfig
from agentscope.model import ChatModelBase,ChatResponse
from agentscope.message import TextBlock,UserMsg
from agentscope.formatter import OpenAIChatFormatter
from agentscope.tool import Toolkit
PROFILE='fixed-report-v1'
class Fixed(ChatModelBase):
    calls=0
    def __init__(self):
        super().__init__(credential=None,model='synthetic-fixed',parameters=self.Parameters(),stream=False,max_retries=0)
        self.formatter=OpenAIChatFormatter()
    async def _call_api(self,*args,**kwargs):
        self.calls+=1
        if self.calls!=1:raise RuntimeError('SOURCE_COST_CAP')
        report='Fixed AgentScope report: synthetic data only; no purchase or external action.'
        if PROFILE=='delivery-inspection-v1':report=json.dumps({'reportId':'INSPECT-PR2407-1','supplier':'B','model':'control-module-v1','status':'VALID','validFrom':'2026-11-01','validUntil':'2026-12-01','scope':'SYNTHETIC_FIXTURE_NOT_PHYSICAL_TEST','version':'inspection-source-1'})
        return ChatResponse(content=[TextBlock(text=report)],is_last=True)
async def main():
    model=Fixed();agent=Agent(name='fixed-source-report',system_prompt='Return the fixed report.',model=model,toolkit=Toolkit(),model_config=ModelConfig(max_retries=0))
    reply=await asyncio.wait_for(agent.reply(UserMsg(name='source',content='fixed-report-v1')),20)
    assert model.calls==1
    loaded={c.__name__:{'path':inspect.getfile(c),'sha256':hashlib.sha256(Path(inspect.getfile(c)).read_bytes()).hexdigest()} for c in [Agent,Toolkit,ChatModelBase]}
    print(json.dumps({'report':''.join(b.text for b in reply.content if isinstance(b,TextBlock)),'sdkCalls':'1','providerRequests':'0','loadedSources':loaded}))
if __name__=='__main__':
    parser=argparse.ArgumentParser();parser.add_argument('--profile',choices=['fixed-report-v1','delivery-inspection-v1'],default='fixed-report-v1');PROFILE=parser.parse_args().profile;asyncio.run(main())
