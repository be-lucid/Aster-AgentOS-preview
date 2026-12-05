"""DEV-only deterministic model, never a real provider claim."""
import json
DOCUMENTS=["policy.md","requirements.md","supplier-a.md","supplier-b.md","office-costs.csv"]
QUERIES=["approval","supplier","currency"]
class Scripted:
    def __init__(self,missing=False):self.calls=0;self.missing=missing
    def __call__(self,request):
        step=self.calls;self.calls+=1
        if step<8:
            name='baseline_read_document' if step<5 else 'baseline_search'
            arguments={'documentId':DOCUMENTS[step]} if step<5 else {'query':QUERIES[step-5]}
            return {'content':'','tool_calls':[{'id':'tool-'+str(step),'type':'function','function':{'name':name,'arguments':json.dumps(arguments)}}]}
        records=[]
        for message in request['messages']:
            if message.get('role')=='tool':
                value=json.loads(message['content']);records.append(value.get('data',value))
        documents={v['documentId']:v for v in records if 'documentId' in v}
        assert set(documents)==set(DOCUMENTS),records
        import csv,io
        rows=list(csv.DictReader(io.StringIO(documents['office-costs.csv']['content'])))
        result={'totalMinor':str(sum(int(r['amount_minor']) for r in rows)),'decision':'REPORT_ONLY','sourceRefs':[{'documentId':n,'sha256':documents[n]['sha256']} for n in DOCUMENTS]}
        return {'content':json.dumps(result),'tool_calls':[]}

