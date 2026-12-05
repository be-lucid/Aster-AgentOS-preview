"""Private dedicated meter courier. Journal exact packets and never resend UNKNOWN."""
import copy,hashlib,json,re,sqlite3
from pathlib import Path
from contextlib import closing
from datetime import timedelta
from conformance.wire import canonicalize
from native_host_auth import NativeHostAuth
from native_time import exact_native_instant
from public_current_reader import integer,identifier
from public_original_query_mapping import context,finish

class NativeMeterUsage:
 def __init__(self,*,auth,bearer,scope,installation_ref,journal,recovery_only=False):
  fields={'tenant','domain','work','owner','account','dimension','unit','reservation','original','meter','recordId'}
  if not isinstance(auth,NativeHostAuth) or auth.receipt_method!='psp-original' or set(scope)!=fields or not all(identifier(v) for v in scope.values()) or type(recovery_only) is not bool or not identifier(installation_ref):raise ValueError('INVALID_NATIVE_METER_CONFIGURATION')
  self.auth=auth;self.bearer=bearer;self.scope=json.loads(canonicalize(scope));self.installation_ref=installation_ref;self.path=Path(journal);self.recovery_only=recovery_only
  self.caller=auth.authenticate(bearer);c=self.caller
  if (c.tenant_id,c.authority_domain)!=(scope['tenant'],scope['domain']) or c.subject_ref==scope['owner'] or c.methods!=frozenset(['domain','psp-original','psp-meter-basis','psp-meter-submit']):raise ValueError('DEDICATED_METER_CREDENTIAL_REQUIRED')
  record=auth._record(auth._document(),hashlib.sha256(bearer.encode()).hexdigest())
  grants=record.get('work_authorizations',[])
  if (set(record.get('permissions',[]))!={'usage.observe'} or set(record.get('witnesses',[]))!={'meters'} or len(grants)!=1
      or grants[0].get('principal')!=c.subject_ref or grants[0].get('owner')!=scope['owner'] or grants[0].get('work_id')!=scope['work'] or set(grants[0].get('permissions',[]))!={'usage.observe'}):raise ValueError('DEDICATED_METER_CREDENTIAL_REQUIRED')
  identity=canonicalize(dict(scope=scope,installationId=installation_ref,nativeCaller=context(c)))
  if self.path.exists():
   with closing(sqlite3.connect(self.path.resolve().as_uri()+'?mode=ro',uri=True)) as db:
    if db.execute("SELECT count(*) FROM sqlite_master WHERE type='table'").fetchone()[0] and db.execute('PRAGMA application_id').fetchone()[0]!=0x50534d31:raise ValueError('FOREIGN_METER_JOURNAL')
  with closing(self.connect()) as db:
   db.execute('BEGIN IMMEDIATE');db.execute('CREATE TABLE IF NOT EXISTS identity(id INTEGER PRIMARY KEY CHECK(id=1),body BLOB NOT NULL)');db.execute("CREATE TABLE IF NOT EXISTS packets(name TEXT PRIMARY KEY,command BLOB NOT NULL,state TEXT NOT NULL CHECK(state IN ('READY','SENDING')))");db.execute('INSERT OR IGNORE INTO identity VALUES(1,?)',(identity,))
   if db.execute('SELECT body FROM identity WHERE id=1').fetchone()[0]!=identity:raise ValueError('METER_JOURNAL_IDENTITY_CONFLICT')
   db.execute('PRAGMA application_id='+str(0x50534d31));db.commit()
 def connect(self):return sqlite3.connect(self.path,timeout=1,isolation_level=None)
 def ref(self,name):return dict(tenantId=self.scope['tenant'],authorityDomain=self.scope['domain'],objectId=name)
 def _usage(self,p):
  fields={'meterAuthority','accountRef','resourceDimension','unit','billableInvocationRef','streamId','recordId','revision','mode','amount','finalFlag','evidenceRef'}
  if not isinstance(p,dict) or set(p) not in (fields,fields|{'correctionOf'}):raise ValueError('INVALID_METER_USAGE')
  s=self.scope
  expected=dict(meterAuthority=self.ref(s['meter']),accountRef=self.ref(s['account']),resourceDimension=s['dimension'],unit=s['unit'],billableInvocationRef=self.ref(s['reservation']),streamId=s['original'],recordId=s['recordId'],mode='CUMULATIVE',evidenceRef=self.ref(s['recordId']))
  if any(p[k]!=v for k,v in expected.items()) or not integer(p['revision'],positive=True) or not integer(p['amount']) or type(p['finalFlag']) is not bool:raise ValueError('METER_USAGE_SCOPE')
  if 'correctionOf' in p and (not isinstance(p['correctionOf'],dict) or not identifier(p['correctionOf'].get('objectId')) or p['correctionOf']!=self.ref(p['correctionOf']['objectId'])):raise ValueError('METER_CORRECTION_SCOPE')
 def _check_command(self,native,name,usage):
  if (not isinstance(native,dict) or set(native)!={'protocolVersion','schemaVersion','requestId','targetRef','payloadType','payload','expectedVersions','deadline','payloadDigest','correlationRef'}
      or native['protocolVersion']!='agentos/1' or native['schemaVersion']!='1' or native['requestId']!=name or native['targetRef']!=self.ref(self.scope['domain']) or native['payloadType']!='RecordUsage' or native['payload']!=usage
      or set(native['expectedVersions'])!={'domain'} or native['expectedVersions']['domain'].get('ref')!=self.ref(self.scope['domain']) or not integer(native['expectedVersions']['domain'].get('revision'))):raise ValueError('METER_ORIGINAL_PACKET_MISMATCH')
  digest=hashlib.sha256(canonicalize(dict(installationId=self.installation_ref,scope=self.scope,usage=usage))).hexdigest()
  if native['correlationRef']!=self.ref('psp-meter1:'+digest) or finish(copy.deepcopy(native))!=native:raise ValueError('METER_ORIGINAL_PACKET_MISMATCH')
  exact_native_instant(native['deadline'])
 def _original(self,name,usage,native=None):
  record=self.auth.read_original(self.bearer,name)
  if record is None:return None
  self._check_command(record['command'],name,usage);marker=record.get('nativeBoundAdmission')
  if (record.get('installationId')!=self.installation_ref or record.get('assurance') is not None or native is not None and record['command']!=native
      or not isinstance(marker,dict) or set(marker)!={'version','configurationDigest','nativeCaller'} or marker['version']!='NATIVE_BOUND_METER/1' or marker['nativeCaller']!=context(self.caller)
      or not isinstance(marker['configurationDigest'],str) or re.fullmatch('[0-9a-f]{64}',marker['configurationDigest']) is None):raise ValueError('METER_BOUND_ORIGINAL_REQUIRED')
  result=record['result']
  if result.get('requestId')!=name:raise ValueError('METER_ORIGINAL_REQUEST_MISMATCH')
  if result.get('status')!='COMMITTED':raise RuntimeError('METER_NATIVE_REJECTED:'+str(result.get('error',{}).get('code','UNKNOWN')))
  return record
 def submit(self,name,usage):
  if not identifier(name,bounded=True):raise ValueError('INVALID_METER_REQUEST_ID')
  usage=json.loads(canonicalize(usage));self._usage(usage);caller=self.auth.authenticate(self.bearer)
  if caller!=self.caller:raise ValueError('METER_CALLER_CHANGED')
  with closing(self.connect()) as db:row=db.execute('SELECT command,state FROM packets WHERE name=?',(name,)).fetchone()
  native=json.loads(row[0]) if row else None
  if native is not None:self._check_command(native,name,usage)
  original=self._original(name,usage,native)
  if original is not None:return copy.deepcopy(original['result']['result'])
  if self.recovery_only:raise RuntimeError('METER_ORIGINAL_UNKNOWN_RECOVERY_ONLY')
  if native is None:
   basis=self.auth.kernel.rpc(caller.role,'psp-meter-basis',dict(reservation=self.scope['reservation']))
   expected=dict(version='NATIVE_METER_BASIS/1',installationId=self.installation_ref,nativeCaller=context(caller),workRef=self.ref(self.scope['work']),ownerRef=self.ref(self.scope['owner']),sourceAccountRef=self.ref(self.scope['account']),reservationRef=self.ref(self.scope['reservation']),resourceDimension=self.scope['dimension'],unit=self.scope['unit'])
   if any(basis.get(k)!=v for k,v in expected.items()) or not integer(basis.get('domainRevision')):raise ValueError('METER_NATIVE_BASIS_MISMATCH')
   now=self.auth.clock()
   if now.tzinfo is None or now.utcoffset() is None:raise ValueError('UNTRUSTED_TIME_OBSERVATION')
   digest=hashlib.sha256(canonicalize(dict(installationId=self.installation_ref,scope=self.scope,usage=usage))).hexdigest()
   native=finish(dict(protocolVersion='agentos/1',schemaVersion='1',requestId=name,targetRef=self.ref(self.scope['domain']),payloadType='RecordUsage',payload=usage,expectedVersions=dict(domain=dict(ref=self.ref(self.scope['domain']),revision=basis['domainRevision'])),deadline=(now+timedelta(minutes=5)).strftime('%Y-%m-%dT%H:%M:%S.000Z'),correlationRef=self.ref('psp-meter1:'+digest)))
   with closing(self.connect()) as db:
    db.execute('BEGIN IMMEDIATE')
    if db.execute('SELECT count(*) FROM packets').fetchone()[0]>=10000:raise ValueError('METER_JOURNAL_CAPACITY')
    db.execute("INSERT OR IGNORE INTO packets VALUES(?,?,'READY')",(name,canonicalize(native)));stored=db.execute('SELECT command FROM packets WHERE name=?',(name,)).fetchone()[0];db.commit()
   native=json.loads(stored);self._check_command(native,name,usage)
  with closing(self.connect()) as db:
   db.execute('BEGIN IMMEDIATE');claimed=db.execute("UPDATE packets SET state='SENDING' WHERE name=? AND state='READY'",(name,)).rowcount;db.commit()
  if not claimed:raise RuntimeError('METER_ORIGINAL_UNKNOWN_NO_RESEND')
  try:self.auth.kernel.rpc(caller.role,'psp-meter-submit',dict(command=native,expectedCaller=context(caller)),witnesses=dict(meters={usage['evidenceRef']['objectId']:usage}))
  except (ConnectionError,TimeoutError,OSError) as error:raise RuntimeError('METER_ORIGINAL_UNKNOWN_NO_RESEND') from error
  original=self._original(name,usage,native)
  if original is None:raise RuntimeError('METER_ORIGINAL_UNKNOWN_NO_RESEND')
  return copy.deepcopy(original['result']['result'])
