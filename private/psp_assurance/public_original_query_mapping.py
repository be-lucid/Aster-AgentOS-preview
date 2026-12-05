"""Explicit QUERY extension. Its unassured admissions are separate from T1/T2."""
import copy,hashlib,json
from conformance.wire import canonicalize
from native_time import exact_native_instant
from public_current_reader import integer,identifier

VERSION='NATIVE_ORIGINAL_QUERY/1'
def context(c):return dict(tenantId=c.tenant_id,authorityDomain=c.authority_domain,logicalClientId=c.logical_client_id,subjectRef=c.subject_ref)
def request_ids(installation,public,caller):
 key=[installation,caller.tenant_id,caller.authority_domain,caller.logical_client_id,public['requestId']]
 base='psp-query1-'+hashlib.sha256(canonicalize(key)).hexdigest()
 return base+'-bind',base+'-admit'
def fingerprint(public,caller):return hashlib.sha256(canonicalize(dict(command=public,caller=context(caller)))).hexdigest()
def finish(command):
 body=dict(kind='COMMAND_PAYLOAD',protocolVersion=command['protocolVersion'],schemaVersion=command['schemaVersion'],payloadType=command['payloadType'],tenantId=command['targetRef']['tenantId'],authorityDomain=command['targetRef']['authorityDomain'],targetRef=command['targetRef'],expectedVersions=command['expectedVersions'],payload=command['payload'])
 command['payloadDigest']=dict(kind='COMMAND_PAYLOAD',schemaVersion='1',algorithm='SHA-256',hex=hashlib.sha256(canonicalize(body)).hexdigest())
 return command

class NativeOriginalQueryMapping:
 def __init__(self,*,installation_ref,work_id,action_id,spec,environment_ref,business_key):
  if not all(identifier(v) for v in (installation_ref,work_id,action_id,business_key)) or not isinstance(spec,dict) or not isinstance(environment_ref,dict):raise ValueError('INVALID_QUERY_MAPPING')
  self.installation_ref=installation_ref;self.work_id=work_id;self.action_id=action_id
  self.spec=json.loads(canonicalize(spec));self.environment_ref=json.loads(canonicalize(environment_ref));self.business_key=business_key
 def ref(self,c,name):return dict(tenantId=c.tenant_id,authorityDomain=c.authority_domain,objectId=name)
 def _check_public(self,p,c):
  if (p['profileVersion']!='0.2.1' or p['extensionVersion']!=VERSION or (p['workId'],p['actionId'])!=(self.work_id,self.action_id)
      or not integer(p['expectedWork']) or int(p['expectedWork'])>=2**63-1
      or self.spec.get('originWorkRef')!=self.ref(c,self.work_id)
      or self.environment_ref!=self.ref(c,self.environment_ref.get('objectId'))):raise ValueError('QUERY_MAPPING_SCOPE')
  for name in ('requestId','workId','actionId'):
   if not identifier(p[name],bounded=True):raise ValueError('QUERY_MAPPING_SCOPE')
 def _envelope(self,p,c,stage,kind,payload,versions):
  return finish(dict(protocolVersion='agentos/1',schemaVersion='1',requestId=request_ids(self.installation_ref,p,c)[stage],targetRef=self.ref(c,c.authority_domain),payloadType=kind,payload=payload,expectedVersions=versions,deadline=exact_native_instant(p['expiresAt']),correlationRef=self.ref(c,'psp021q1:'+str(stage)+':'+fingerprint(p,c))))
 def bind(self,p,c,b):
  self._check_public(p,c)
  if (b.get('version')!='NATIVE_ORIGINAL_QUERY_BASIS/1' or b.get('installationId')!=self.installation_ref or b.get('nativeCaller')!=context(c)
      or b.get('workRef')!=self.ref(c,self.work_id) or b.get('actionRef')!=self.ref(c,self.action_id)
      or b.get('spec')!=self.spec or b.get('admissionMode')!='PSP_READSET' or not b.get('originalAssurance')):raise ValueError('QUERY_MAPPING_BASIS')
  versions={}
  for key,reference in [('domain',self.ref(c,c.authority_domain)),('work',b['workRef']),('action',b['actionRef']),('obligation',b['obligationRef']),('allocation',b['allocationRef'])]:
   revision=p['expectedWork'] if key=='work' else b[key+'Revision']
   if not integer(revision) or reference!=self.ref(c,reference.get('objectId')):raise ValueError('QUERY_MAPPING_BASIS')
   versions[key]=dict(ref=reference,revision=revision)
  if b['allocationRef']!=self.ref(c,self.work_id+':QUERY:TEST_QUERY_UNITS') or b['obligationRef']!=self.ref(c,'owner:'+self.work_id) or b['queryContractRef']!=self.ref(c,'synthetic.purchase.query.1'):raise ValueError('QUERY_MAPPING_UNSUPPORTED')
  payload=dict(actionRef=b['actionRef'],obligationRef=b['obligationRef'],queryContractRef=b['queryContractRef'],queryParameters={key:self.spec[key] for key in ('sourceAccountRef','businessConflictRef')},resourceAllocationRef=b['allocationRef'],environmentQualificationRef=self.environment_ref)
  return self._envelope(p,c,0,'BindRecovery',payload,versions)
 def validate_bind(self,p,c,record):
  self._check_public(p,c);native=record['command'];versions=native['expectedVersions']
  if record.get('installationId')!=self.installation_ref:raise ValueError('QUERY_ORIGINAL_INSTALLATION')
  # Original versions remain immutable; rebuild only from this original, never
  # from a fresh Work/basis after a lost reply or journal loss.
  basis=dict(version='NATIVE_ORIGINAL_QUERY_BASIS/1',installationId=self.installation_ref,nativeCaller=context(c),workRef=self.ref(c,self.work_id),actionRef=self.ref(c,self.action_id),obligationRef=native['payload']['obligationRef'],allocationRef=native['payload']['resourceAllocationRef'],queryContractRef=native['payload']['queryContractRef'],spec=self.spec,admissionMode='PSP_READSET',originalAssurance=True)
  for key in ('domain','work','action','obligation','allocation'):basis[key+'Revision']=versions[key]['revision']
  if self.bind(p,c,basis)!=native:raise ValueError('QUERY_ORIGINAL_PACKET_MISMATCH')
 def attempt(self,p,c,first):
  self.validate_bind(p,c,first);result=first['result'];original=first['command']
  if result['status']!='COMMITTED':raise ValueError('QUERY_BIND_NOT_COMMITTED')
  values=result['result'];task=values['queryTaskId'];binding=values['recoveryBindingRef']
  if not identifier(task) or not identifier(values['queryRequestId']) or binding!=self.ref(c,binding.get('objectId')):raise ValueError('QUERY_BIND_RESULT')
  version=result['resultingVersions']['version.work:'+self.work_id]['revision']
  if not integer(version) or int(version)!=int(p['expectedWork'])+1:raise ValueError('QUERY_BIND_VERSION_ADVANCE')
  versions={key:copy.deepcopy(original['expectedVersions'][key]) for key in ('domain','action','work')};versions['work']['revision']=version;versions['binding']=dict(ref=binding,revision='0')
  payload=dict(actionRef=self.ref(c,self.action_id),attemptId=request_ids(self.installation_ref,p,c)[1]+'-attempt',purpose='QUERY',mappedRequestRef=self.ref(c,'public-original-query'),bindingRef=binding,previousAttemptRefs=[],retryProofRefs=[])
  return self._envelope(p,c,1,'AdmitAttempt',payload,versions)
 def witnesses(self,native):
  if native['payloadType']!='AdmitAttempt' or native['payload'].get('purpose')!='QUERY':raise ValueError('QUERY_MAPPING_OPERATION')
  return dict(mappings={'public-original-query':dict(businessKey=self.business_key)})
