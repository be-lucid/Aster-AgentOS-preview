"""Durable QUERY admissions. No Source dispatch, EXECUTE resend or hold release."""
import copy,json,sqlite3,re
from contextlib import closing
from datetime import datetime,timezone
from pathlib import Path
from conformance.wire import canonicalize
from native_host_auth import NativeHostAuth
from native_time import exact_native_instant
from public_current_reader import object_pairs,identifier,integer
from public_original_query_mapping import NativeOriginalQueryMapping,VERSION,request_ids,fingerprint,context

class _QueryJournal:
 APP_ID=0x50535131
 def __init__(self,path):
  self.path=Path(path)
  if self.path.exists():
   with closing(sqlite3.connect(self.path.resolve().as_uri()+'?mode=ro',uri=True)) as db:
    if db.execute("SELECT count(*) FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'").fetchone()[0] and db.execute('PRAGMA application_id').fetchone()[0]!=self.APP_ID:raise ValueError('FOREIGN_QUERY_JOURNAL')
  with closing(self.connect()) as db:
   db.execute('BEGIN IMMEDIATE');db.execute("CREATE TABLE IF NOT EXISTS query_journal(key TEXT PRIMARY KEY,subject TEXT NOT NULL,fingerprint TEXT NOT NULL,first BLOB NOT NULL,first_state TEXT NOT NULL CHECK(first_state IN ('READY','SENDING')),second BLOB,second_state TEXT NOT NULL CHECK(second_state IN ('READY','SENDING')))");db.execute('PRAGMA application_id='+str(self.APP_ID));db.commit()
 def connect(self):
  db=sqlite3.connect(self.path,timeout=1,isolation_level=None);db.row_factory=sqlite3.Row;return db
 def peek(self,key):
  with closing(self.connect()) as db:
   row=db.execute('SELECT * FROM query_journal WHERE key=?',(key,)).fetchone();return dict(row) if row else None
 def ensure(self,key,subject,digest,first):
  raw=canonicalize(first)
  with closing(self.connect()) as db:
   db.execute('BEGIN IMMEDIATE');row=db.execute('SELECT * FROM query_journal WHERE key=?',(key,)).fetchone()
   if row:
    if (row['subject'],row['fingerprint'],row['first'])!=(subject,digest,raw):raise ValueError('QUERY_IDEMPOTENCY_CONFLICT')
   else:
    if db.execute('SELECT count(*) FROM query_journal').fetchone()[0]>=10000:raise ValueError('QUERY_JOURNAL_CAPACITY')
    db.execute("INSERT INTO query_journal VALUES(?,?,?,?,'READY',NULL,'READY')",(key,subject,digest,raw))
   db.commit()
 def second(self,key,native):
  raw=canonicalize(native)
  with closing(self.connect()) as db:
   db.execute('BEGIN IMMEDIATE');row=db.execute('SELECT second FROM query_journal WHERE key=?',(key,)).fetchone()
   if row is None or row['second'] is not None and row['second']!=raw:raise ValueError('QUERY_ORIGINAL_SECOND_CONFLICT')
   db.execute('UPDATE query_journal SET second=? WHERE key=?',(raw,key));db.commit()
 def claim(self,key,stage):
  column='first_state' if stage==0 else 'second_state'
  with closing(self.connect()) as db:
   db.execute('BEGIN IMMEDIATE');changed=db.execute('UPDATE query_journal SET '+column+"='SENDING' WHERE key=? AND "+column+"='READY'",(key,)).rowcount;db.commit();return changed==1

class NativePublicOriginalQuery:
 def __init__(self,*,auth,mapping,journal,environment_witness,enabled=False,allowed_roles=('owner',),recovery_only=False):
  if (not isinstance(auth,NativeHostAuth) or auth.receipt_method!='psp-original' or not isinstance(mapping,NativeOriginalQueryMapping)
      or type(enabled) is not bool or type(recovery_only) is not bool or not callable(environment_witness) or not allowed_roles):raise ValueError('INVALID_PUBLIC_QUERY_CONFIGURATION')
  self.auth=auth;self.mapping=mapping;self.enabled=enabled;self.environment_witness=environment_witness;self.allowed_roles=frozenset(allowed_roles);self.recovery_only=recovery_only;self.journal=_QueryJournal(journal)
 def capabilities(self):return dict(profileVersion='0.2.1',extensionVersion=VERSION,originalQuerySupported=self.enabled,scope='QUERY_ADMISSION_ONLY',sourceDispatchEnabled=False,qualification='NOT_ISSUED',certification='NOT_CERTIFIED',proof='NOT_PROVEN')
 def _window(self,p):
  now=self.auth.clock()
  if now.tzinfo is None or now.utcoffset() is None:raise ValueError('UNTRUSTED_TIME_OBSERVATION')
  return datetime.fromisoformat(p['issuedAt'].replace('Z','+00:00'))<=now<datetime.fromisoformat(p['expiresAt'].replace('Z','+00:00'))
 def _original(self,bearer,native,caller):
  record=self.auth.read_original(bearer,native['requestId'])
  if record is not None:
   marker=record.get('nativeBoundAdmission')
   if (not isinstance(marker,dict) or set(marker)!={'version','configurationDigest','nativeCaller'}
       or marker['version']!='NATIVE_BOUND_QUERY/1' or marker['nativeCaller']!=context(caller)
       or not isinstance(marker['configurationDigest'],str) or re.fullmatch('[0-9a-f]{64}',marker['configurationDigest']) is None):raise ValueError('QUERY_BOUND_ORIGINAL_REQUIRED')
   if (record.get('installationId')!=self.mapping.installation_ref or record.get('command')!=native
       or record.get('result',{}).get('requestId')!=native['requestId'] or record['result'].get('status') not in ('COMMITTED','REJECTED')
       or record.get('assurance') is not None or not integer(record.get('commitSeq'),positive=True)):raise ValueError('QUERY_NATIVE_ORIGINAL_MISMATCH')
   exact_native_instant(record['admittedAt'])
  return record
 def _commit(self,bearer,caller,p,key,native,stage):
  original=self._original(bearer,native,caller)
  if original is not None:return original
  if self.recovery_only:return None
  if not self._window(p):return None
  pending=self.journal.peek(key)
  if pending is None or pending['first_state' if stage==0 else 'second_state']!='READY':return None
  witnesses=self.environment_witness(caller,copy.deepcopy(native)) if stage==0 else self.mapping.witnesses(native)
  if not isinstance(witnesses,dict):raise ValueError('QUERY_SERVER_WITNESS_REQUIRED')
  witnesses=json.loads(canonicalize(witnesses))
  if not self._window(p):return None
  if self.journal.claim(key,stage):
   # SENDING is durable before crossing the transport. A crash or missing B
   # original cannot establish that the packet was never sent. Never resend.
   try:self.auth.kernel.rpc(caller.role,'psp-query-submit',dict(command=native,expectedCaller=context(caller)),witnesses=witnesses)
   except (ConnectionError,TimeoutError,OSError):return None
   return self._original(bearer,native,caller)
  return None
 def _view(self,p,state,first=None,second=None):
  value=dict(ok=True,profileVersion='0.2.1',extensionVersion=VERSION,scope='QUERY_ADMISSION_ONLY',state=state,requestId=p['requestId'],assurance=None,sourceDispatchPerformed=False,fundsDisposition='NO_RELEASE_PERFORMED_BY_GATEWAY',currentFundsState='NOT_READ',formalRowsAccepted=0,qualification='NOT_ISSUED',certification='NOT_CERTIFIED',proof='NOT_PROVEN')
  if first:
   value['bindCommitRef']='B:'+first['commitSeq'];value['bindDisposition']=first['result']['status'];value['bindObservedAt']=first['admittedAt']
   if first['result']['status']=='COMMITTED':value.update(queryTaskId=first['result']['result']['queryTaskId'],queryRequestId=first['result']['result']['queryRequestId'],recoveryBindingRef=first['result']['result']['recoveryBindingRef'])
   else:value.update(reasonCode=first['result']['error']['code'])
  if second:
   value.update(admissionCommitRef='B:'+second['commitSeq'],admissionDisposition=second['result']['status'],admissionObservedAt=second['admittedAt'])
   if second['result']['status']=='REJECTED':value['reasonCode']=second['result']['error']['code']
   else:value['attemptRef']=second['result']['result']['attemptRef']
  return value
 def apply_wire(self,bearer,raw):
  if not self.enabled:return dict(ok=False,error='PUBLIC_ORIGINAL_QUERY_DISABLED')
  try:
   if not isinstance(raw,bytes) or not 0<len(raw)<=8192:raise ValueError('INVALID_PUBLIC_ORIGINAL_QUERY')
   p=json.loads(raw.decode('utf-8'),object_pairs_hook=object_pairs,parse_constant=lambda v:(_ for _ in ()).throw(ValueError('NON_JSON_NUMBER')))
   if not isinstance(p,dict) or set(p)!={'profileVersion','extensionVersion','requestId','workId','actionId','expectedWork','issuedAt','expiresAt'}:raise ValueError('INVALID_PUBLIC_ORIGINAL_QUERY')
   for field in ('issuedAt','expiresAt'):exact_native_instant(p[field])
   if datetime.fromisoformat(p['issuedAt'].replace('Z','+00:00'))>=datetime.fromisoformat(p['expiresAt'].replace('Z','+00:00')):raise ValueError('INVALID_QUERY_WINDOW')
   caller=self.auth.authenticate(bearer)
   if caller.role not in self.allowed_roles or not {'psp-query-submit','psp-original','psp-query-basis'}<=caller.methods:raise ValueError('QUERY_NOT_AUTHORIZED')
   self.mapping._check_public(p,caller)
   key=json.dumps([self.mapping.installation_ref,caller.tenant_id,caller.authority_domain,caller.logical_client_id,p['requestId']],separators=(',',':'));digest=fingerprint(p,caller);row=self.journal.peek(key)
   if row and (row['subject'],row['fingerprint'])!=(caller.subject_ref,digest):raise ValueError('QUERY_IDEMPOTENCY_CONFLICT')
   if row:first_native=json.loads(row['first'])
   else:
    original=self.auth.read_original(bearer,request_ids(self.mapping.installation_ref,p,caller)[0])
    if original:
     self.mapping.validate_bind(p,caller,original);first_native=original['command']
    else:
     if self.recovery_only:return self._view(p,'UNKNOWN_BIND')
     if not self._window(p):raise ValueError('QUERY_WINDOW_EXPIRED')
     basis=self.auth.kernel.rpc(caller.role,'psp-query-basis',dict(action=p['actionId']));first_native=self.mapping.bind(p,caller,basis)
    self.journal.ensure(key,caller.subject_ref,digest,first_native)
   self.mapping.validate_bind(p,caller,dict(installationId=self.mapping.installation_ref,command=first_native))
   first=self._commit(bearer,caller,p,key,first_native,0)
   if first is None:return self._view(p,'UNKNOWN_BIND')
   self.mapping.validate_bind(p,caller,first)
   if first['result']['status']=='REJECTED':return self._view(p,'BIND_REJECTED',first)
   second_native=self.mapping.attempt(p,caller,first);self.journal.second(key,second_native)
   second=self._commit(bearer,caller,p,key,second_native,1)
   if second is None:
    row=self.journal.peek(key);state='BOUND_ADMISSION_NOT_SENT_EXPIRED' if row['second_state']=='READY' and not self._window(p) else 'UNKNOWN_ADMISSION'
    return self._view(p,state,first)
   return self._view(p,'ADMITTED' if second['result']['status']=='COMMITTED' else 'ADMISSION_REJECTED',first,second)
  except (ValueError,KeyError,TypeError,UnicodeError,OverflowError,RecursionError) as error:return dict(ok=False,error=str(error) if isinstance(error,ValueError) else 'INVALID_PUBLIC_ORIGINAL_QUERY')
  except RuntimeError as error:return dict(ok=False,error='NOT_VISIBLE' if str(error) in ('HOST:DENIED','HOST:NOT_VISIBLE') else 'QUERY_UNAVAILABLE')
  except sqlite3.Error:return dict(ok=False,error='QUERY_UNAVAILABLE')
