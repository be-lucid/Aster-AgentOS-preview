"""Host-only fixed-origin DeepSeek bridge. No redirects and no retries.

Source: https://api-docs.deepseek.com/api/create-chat-completion/ (2026-10-29).
The provider configuration is supplied explicitly through the environment.
"""
import json
import os
import ssl
import urllib.request

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):raise RuntimeError('PROVIDER_REDIRECT_DENIED')

class DeepSeek:
    def __init__(self):
        pairs=os.environ
        if pairs.get('LLM_API_BASE','').rstrip('/')!='https://api.deepseek.com' or pairs.get('LLM_MODEL')!='deepseek-flash' or not pairs.get('LLM_API_KEY'):raise ValueError('AUTHORIZED_PROVIDER_CONFIGURATION_MISMATCH')
        self.key=pairs['LLM_API_KEY'];self.calls=0;self.usage=[]
        self.opener=urllib.request.build_opener(NoRedirect(),urllib.request.HTTPSHandler(context=ssl.create_default_context()))
    def __call__(self,request):
        if self.calls>=10:raise RuntimeError('PROVIDER_CALL_CAP')
        messages=[]
        for m in request['messages']:
            role=m.get('role')
            if role not in {'system','user','assistant','tool'}:raise ValueError('MESSAGE_ROLE')
            message={k:v for k,v in m.items() if k in {'role','content','tool_calls','tool_call_id','name'}}
            if message.get('tool_calls'):
                message['tool_calls']=[{'id':t['id'],'type':'function','function':t.get('function') or {'name':t['name'],'arguments':t['arguments']}} for t in message['tool_calls']]
            messages.append(message)
        tools=[]
        for tool in request['tools']:
            if tool.get('name') not in {'baseline_read_document','baseline_search'}:raise ValueError('MODEL_TOOL_SCOPE')
            tools.append({'type':'function','function':{k:tool[k] for k in ['name','description','parameters']}})
        body={'model':'deepseek-flash','messages':messages,'tools':tools,'max_tokens':2048,'temperature':0,'thinking':{'type':'disabled'},'stream':False}
        packet=urllib.request.Request('https://api.deepseek.com/chat/completions',data=json.dumps(body,ensure_ascii=False).encode(),headers={'Authorization':'Bearer '+self.key,'Content-Type':'application/json'},method='POST')
        self.calls+=1
        try:
            with self.opener.open(packet,timeout=60) as response:
                raw=response.read(1024*1024+1)
            if len(raw)>1024*1024:raise RuntimeError('PROVIDER_FRAME_LIMIT')
            value=json.loads(raw);message=value['choices'][0]['message']
        except BaseException as error:
            # SDK/HTTP exception text can contain authenticated request details.
            raise RuntimeError('PROVIDER_RESPONSE_UNKNOWN_'+type(error).__name__) from None
        usage={'responseId':value.get('id'),'model':value.get('model'),'tokens':value.get('usage')}
        self.usage.append(usage)
        return {'content':message.get('content') or '', 'tool_calls':message.get('tool_calls') or [],'providerObservation':usage}
