"""Explicit adapt-1 client. Never retries an uncertain command or effect."""
import hashlib
from agentos_contracts import canonical, command_payload_digest

def digest(kind, value):
    if kind not in {'Decision','State','Feedback'}: raise ValueError('INVALID_CONTRACT')
    data=canonical(value)
    if len(data)>256*1024: raise ValueError('LIMIT_EXCEEDED')
    return hashlib.sha256(('AgentOS/adapt-1/'+kind+'\n').encode()+data).hexdigest()

def wire(request_id,kind,payload,versions,deadline,target):
    value={'protocolVersion':'agentos/1','schemaVersion':'adapt-1','capabilities':['adapt-1'],
           'requestId':request_id,'targetRef':target,'expectedVersions':versions,
           'payloadType':kind,'payload':payload,'deadline':deadline}
    value['payloadDigest']=command_payload_digest(value)
    return value
