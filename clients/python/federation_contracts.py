"""Explicit federation-1 client. Transport loss never retries a new command."""
import hashlib,json
from pathlib import Path
from agentos_contracts import canonical,parse_strict,digest
ROOT=Path(__file__).resolve().parents[2]

def wire(request_id,kind,payload,versions,deadline,target):
 c={'protocolVersion':'agentos/1','extensionId':'federation-1','schemaVersion':'1','requestId':request_id,'targetRef':target,'payloadType':kind,'payload':payload,'expectedVersions':versions,'deadline':deadline}
 c['payloadDigest']=payload_digest(c);return c

def payload_digest(c):
 body={k:c[k] for k in ['protocolVersion','extensionId','schemaVersion','payloadType','targetRef','expectedVersions','payload']}
 body.update(kind='COMMAND_PAYLOAD',tenantId=c['targetRef']['tenantId'],authorityDomain=c['targetRef']['authorityDomain'])
 return digest('COMMAND_PAYLOAD',canonical(body))

def fingerprint(c):
 if payload_digest(c)!=c['payloadDigest']:raise ValueError('INVALID_CONTRACT')
 body={k:c[k] for k in ['protocolVersion','extensionId','schemaVersion','payloadDigest','deadline']};body['kind']='COMMAND_FINGERPRINT'
 if 'correlationRef' in c:body['correlationRef']=c['correlationRef']
 return digest('COMMAND_FINGERPRINT',canonical(body))

def validate(c):
 import jsonschema
 from datetime import datetime
 checker=jsonschema.FormatChecker()
 @checker.checks('date-time',raises=ValueError)
 def instant(value):
  if isinstance(value,str):datetime.strptime(value,'%Y-%m-%dT%H:%M:%S.%fZ')
  return True
 jsonschema.Draft202012Validator(json.loads((ROOT/'contracts/federation/commands.schema.json').read_text(encoding='utf-8')),format_checker=checker).validate(c)
 return fingerprint(c)

def message_payload_digest(s):
 return hashlib.sha256(canonical({'kind':'FEDERATION_PAYLOAD','schemaVersion':'1','messageKind':s['kind'],'tenantId':s['tenant'],'senderDomain':s['senderDomain'],'receiverDomain':s['receiverDomain'],'value':s['payload']})).hexdigest()
def statement_digest(s):return hashlib.sha256(canonical({'kind':'FEDERATION_STATEMENT','schemaVersion':'1','value':s})).hexdigest()
