"""Local, deterministic synthetic report; it does not start an AgentOS Worker."""
import hashlib,json,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'tools'))
from dev_scripted_model import DOCUMENTS,QUERIES,Scripted

def run():
    fixture=ROOT/'fixtures/native-baseline'
    documents={name:(fixture/name).read_bytes() for name in DOCUMENTS}
    messages=[];model=Scripted()
    for _ in range(9):
        reply=model({'messages':messages})
        if not reply['tool_calls']:
            result=json.loads(reply['content'])
            expected=json.loads((fixture/'expected.json').read_bytes())['office']
            if result['totalMinor']!=expected['totalMinor'] or result['decision']!=expected['decision'] or model.calls!=9:
                raise ValueError('SYNTHETIC_REPORT_MISMATCH')
            return result
        if len(reply['tool_calls'])!=1:raise ValueError('UNEXPECTED_TOOL_COUNT')
        tool=reply['tool_calls'][0]['function'];args=json.loads(tool['arguments']);name=tool['name']
        if name=='baseline_read_document' and set(args)=={'documentId'} and args['documentId'] in documents:
            ident=args['documentId'];raw=documents[ident];data={'documentId':ident,'content':raw.decode('utf8'),'sha256':hashlib.sha256(raw).hexdigest()}
        elif name=='baseline_search' and set(args)=={'query'} and args['query'] in QUERIES:
            query=args['query'];data={'query':query,'documents':[key for key,raw in documents.items() if query.casefold() in raw.decode('utf8').casefold()]}
        else:raise ValueError('UNEXPECTED_SYNTHETIC_TOOL')
        messages.append({'role':'tool','content':json.dumps({'data':data},ensure_ascii=False)})
    raise ValueError('SYNTHETIC_REPORT_NOT_COMPLETED')

if __name__=='__main__':
    print(json.dumps({'scope':'OFFLINE_SCRIPTED_REPORT_ONLY_NO_AGENTOS_WORKER','result':run()},ensure_ascii=False,indent=2))
