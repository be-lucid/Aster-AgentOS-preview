"""Development-only actual PSP wire route; native B owns command outcomes."""
import hashlib,json,sqlite3,re
from datetime import datetime
from contextlib import closing
from pathlib import Path
from conformance.wire import canonicalize,parse_command,in_command_window
from native_host_auth import NativeHostAuth
from native_decision_client import NativeDecisionClient
from public_native_mapping import public_digests,native_request_id,decode_metadata

_APP_ID=0x50535047


class _Journal:
    def __init__(self,path):
        self.path=Path(path)
        if self.path.exists():
            with closing(sqlite3.connect(self.path.resolve().as_uri()+'?mode=ro',uri=True)) as db:
                names=list(db.execute("SELECT name FROM sqlite_schema WHERE type='table' AND name NOT LIKE 'sqlite_%'"))
                if names and db.execute('PRAGMA application_id').fetchone()[0]!=_APP_ID:raise ValueError('FOREIGN_PUBLIC_JOURNAL_DATABASE')
        with closing(self.connect()) as db:
            db.execute('BEGIN IMMEDIATE')
            db.execute('CREATE TABLE IF NOT EXISTS public_journal(installation TEXT,tenant TEXT,domain TEXT,client TEXT,request TEXT,trial INTEGER,subject TEXT,fingerprint TEXT,public BLOB,native BLOB,state TEXT CHECK(state IN (\'PENDING\',\'COMMITTED\',\'REJECTED\')),reply BLOB,PRIMARY KEY(installation,tenant,domain,client,request,trial))')
            db.execute('PRAGMA application_id='+str(_APP_ID));db.commit()
    def connect(self):
        db=sqlite3.connect(self.path,timeout=1,isolation_level=None);db.row_factory=sqlite3.Row;return db
    @staticmethod
    def latest(db,key):
        row=db.execute('SELECT * FROM public_journal WHERE installation=? AND tenant=? AND domain=? AND client=? AND request=? ORDER BY trial DESC LIMIT 1',key).fetchone()
        return dict(row) if row else None
    def peek(self,key):
        with closing(self.connect()) as db:return self.latest(db,key)
    def prepare(self,key,caller,command,native,trial):
        with closing(self.connect()) as db:
            db.execute('BEGIN IMMEDIATE');old=self.latest(db,key)
            if old and old['state']!='REJECTED':db.commit();return old
            expected=old['trial']+1 if old else 0
            if trial!=expected:raise ValueError('PUBLIC_JOURNAL_CONCURRENT_CHANGE')
            if db.execute('SELECT count(*) FROM public_journal').fetchone()[0]>=10000:raise ValueError('PUBLIC_JOURNAL_CAPACITY_REQUIRED')
            db.execute('INSERT INTO public_journal VALUES(?,?,?,?,?,?,?,?,?,?,\'PENDING\',NULL)',
                (*key,trial,caller.subject_ref,public_digests(command)[0],canonicalize(command),native))
            row=self.latest(db,key);db.commit();return row
    def finish(self,key,row,state,reply):
        with closing(self.connect()) as db:
            db.execute('BEGIN IMMEDIATE')
            current=db.execute('SELECT state,reply FROM public_journal WHERE installation=? AND tenant=? AND domain=? AND client=? AND request=? AND trial=?',(*key,row['trial'])).fetchone()
            raw=canonicalize(reply)
            if current is None or current['state']=='COMMITTED' and (state!='COMMITTED' or current['reply']!=raw):raise ValueError('PUBLIC_NATIVE_JOURNAL_CONFLICT')
            db.execute('UPDATE public_journal SET state=?,reply=? WHERE installation=? AND tenant=? AND domain=? AND client=? AND request=? AND trial=?',
                (state,raw,*key,row['trial']));db.commit()
    def restore(self,key,caller,trial,fingerprint,public,native,state,reply):
        with closing(self.connect()) as db:
            db.execute('BEGIN IMMEDIATE')
            old=db.execute('SELECT fingerprint,native,state FROM public_journal WHERE installation=? AND tenant=? AND domain=? AND client=? AND request=? AND trial=?',(*key,trial)).fetchone()
            if old and (old['fingerprint']!=fingerprint or old['native']!=native or old['state']=='COMMITTED' and state!='COMMITTED'):raise ValueError('PUBLIC_NATIVE_JOURNAL_CONFLICT')
            if old:
                db.execute('UPDATE public_journal SET state=?,reply=?,public=coalesce(public,?) WHERE installation=? AND tenant=? AND domain=? AND client=? AND request=? AND trial=?',
                    (state,canonicalize(reply),public,*key,trial))
            else:
                if db.execute('SELECT count(*) FROM public_journal').fetchone()[0]>=10000:raise ValueError('PUBLIC_JOURNAL_CAPACITY_REQUIRED')
                db.execute('INSERT INTO public_journal VALUES(?,?,?,?,?,?,?,?,?,?,?,?)',(*key,trial,caller.subject_ref,fingerprint,public,native,state,canonicalize(reply)))
            db.commit()


class NativePublicGateway:
    @classmethod
    def from_pinned_manifests(cls,source_path,source_pin,target_path,target_pin,**options):
        """Rollback/startup entry: reject unsupported profiles before journal creation."""
        from public_rollback_profile import construct_public_gateway
        return construct_public_gateway(source_path,source_pin,target_path,target_pin,
            enabled=options.get('development_enabled',False),factory=lambda target:cls(**options))

    def __init__(self,*,auth,mapping,journal,installation_ref,client_factory,action_basis,authority_refs,
                 development_enabled=False,source_conditions_supported=False,allowed_roles=('owner',),allowed_subjects=('owner',),expired_original_close_enabled=False):
        self.auth=auth;self.mapping=mapping;self.journal=journal;self.installation_ref=installation_ref;self.client_factory=client_factory
        self.expired_original_close_enabled=expired_original_close_enabled
        self.action_basis=action_basis;self.authority_refs=frozenset(authority_refs);self.development_enabled=development_enabled;self.source_conditions_supported=source_conditions_supported
        if not isinstance(auth,NativeHostAuth) or (auth.submit_method,auth.receipt_method)!=('psp-submit','psp-original') or not all(callable(f) for f in (client_factory,action_basis)):
            raise ValueError('PRIVATE_PSP_GATEWAY_CONFIGURATION_REQUIRED')
        if type(development_enabled) is not bool or type(source_conditions_supported) is not bool or type(expired_original_close_enabled) is not bool or not installation_ref:raise ValueError('PRIVATE_PSP_GATEWAY_CONFIGURATION_REQUIRED')
        self._journal=_Journal(journal);self._sessions={}
        self.allowed_roles=frozenset(allowed_roles);self.allowed_subjects=frozenset(allowed_subjects)

    def capabilities(self):
        return dict(ok=True,profileVersion='0.2.1',operations=['AdmitAction','AdmitAttempt'],stages={'AdmitAction':'T1_RESERVE_ONLY','AdmitAttempt':'T2_ADMISSION_ONLY'},
            writesEnabled=self.development_enabled,sourceConditionAtCommit=self.source_conditions_supported,scope='LOCAL_DEVELOPMENT_INSTALLATION_ONLY',
            qualification='NOT_ISSUED',certification='NOT_CERTIFIED',proof='NOT_PROVEN')

    def negotiate(self,bearer,operations,profile_version='0.2.1'):
        caller=self.auth.authenticate(bearer)
        if profile_version!='0.2.1':return dict(ok=False,error='UNSUPPORTED_PROFILE')
        if not isinstance(operations,(list,tuple,set,frozenset)) or not all(isinstance(operation,str) for operation in operations) or not set(operations)<=set(self.capabilities()['operations']):return dict(ok=False,error='UNSUPPORTED_OPERATION')
        self._sessions[self._session_key(bearer,caller)]=frozenset(operations)
        return dict(ok=True,profileVersion='0.2.1',operations=sorted(operations))

    @staticmethod
    def _session_key(bearer,caller):return (hashlib.sha256(bearer.encode()).hexdigest(),caller.tenant_id,caller.authority_domain,caller.logical_client_id,caller.subject_ref)
    def _key(self,caller,request):return (self.installation_ref,caller.tenant_id,caller.authority_domain,caller.logical_client_id,request)

    def _expired_disposition(self,record):
        assurance=record.get('assurance')
        if assurance:
            if assurance['coverageScope']['installationRef']!=self.installation_ref:raise ValueError('NATIVE_INSTALLATION_MISMATCH')
            return False
        marker=record.get('expiredOriginalClose') or {};result=record.get('result',{});native=record.get('command',{})
        operation,_,_=decode_metadata(native.get('correlationRef'))
        digest=marker.get('configurationDigest')
        if (record.get('installationId')!=self.installation_ref or marker.get('version')!='PSP_EXPIRED_REJECTION/1'
                or not isinstance(digest,str) or re.fullmatch('[0-9a-f]{64}',digest) is None
                or result.get('status')!='REJECTED' or result.get('error',{}).get('code')!='DEADLINE_EXCEEDED'
                or result.get('error',{}).get('durableAdmission') is not True
                or not (operation=='A' and native.get('payloadType')=='ReserveAction' and native.get('payload',{}).get('admissionMode')=='PSP_READSET'
                    or operation=='T' and native.get('payloadType')=='AdmitAttempt' and native.get('payload',{}).get('purpose')=='EXECUTE')):
            raise ValueError('NATIVE_UNASSURED_DISPOSITION_INVALID')
        try:
            admitted=datetime.fromisoformat(record['admittedAt'].replace('Z','+00:00'));deadline=datetime.fromisoformat(native['deadline'].replace('Z','+00:00'))
            if admitted.utcoffset() is None or deadline.utcoffset() is None:raise ValueError('NATIVE_UNASSURED_DISPOSITION_INVALID')
        except (KeyError,TypeError,AttributeError,ValueError) as error:raise ValueError('NATIVE_UNASSURED_DISPOSITION_INVALID') from error
        if admitted<deadline:
            raise ValueError('NATIVE_UNASSURED_DISPOSITION_INVALID')
        return True

    def _native_expired(self,row):
        native=json.loads(row['native'])
        return self.auth.clock()>=datetime.fromisoformat(native['deadline'].replace('Z','+00:00'))

    def _restore(self,bearer,caller,key,command=None):
        identity=dict(tenantId=key[1],authorityDomain=key[2],logicalClientId=key[3],requestId=key[4])
        # Trials are contiguous: a new number is allocated only after a durable
        # native rejection. UNKNOWN keeps the original number and packet.
        for trial in range(10000):
            record=self.auth.read_original(bearer,native_request_id(identity,trial))
            if record is None:return self._journal.peek(key)
            if record['command']['requestId']!=native_request_id(identity,trial) or (record['command']['targetRef']['tenantId'],record['command']['targetRef']['authorityDomain'])!=(caller.tenant_id,caller.authority_domain):raise ValueError('NATIVE_MAPPING_IDENTITY_CONFLICT')
            expired=self._expired_disposition(record)
            receipt=None if expired else self.mapping.receipt(record,key[-1],caller)
            if record['result']['status']=='COMMITTED':state='COMMITTED';reply=dict(ok=True,result=record['result']['result'],receipt=receipt)
            elif record['result']['status']=='REJECTED':state='REJECTED';reply=dict(ok=False,error=record['result']['error']['code'])
            else:return self._journal.peek(key)
            _,fingerprint,_=decode_metadata(record['command']['correlationRef'])
            raw=canonicalize(command) if command is not None and public_digests(command)[0]==fingerprint else None
            self._journal.restore(key,caller,trial,fingerprint,raw,canonicalize(record['command']),state,reply)
            if state=='COMMITTED':return self._journal.peek(key)
        raise ValueError('PUBLIC_JOURNAL_RECOVERY_LIMIT')

    def _record(self,bearer,caller,key,row):
        record=self.auth.read_original(bearer,json.loads(row['native'])['requestId'])
        if record is None:return None
        if canonicalize(record['command'])!=row['native']:raise ValueError('NATIVE_MAPPING_IDENTITY_CONFLICT')
        self._expired_disposition(record)
        if record['result']['status']=='REJECTED':
            reply=dict(ok=False,error=record['result']['error']['code']);self._journal.finish(key,row,'REJECTED',reply);return reply
        if record['result']['status']!='COMMITTED':return None
        receipt=self.mapping.receipt(record,key[-1],caller)
        reply=dict(ok=True,result=record['result']['result'],receipt=receipt);self._journal.finish(key,row,'COMMITTED',reply);return reply

    def read_original(self,bearer,request_id):
        try:
            if not isinstance(request_id,str) or not 0<len(request_id)<=256*1024:return dict(ok=False,error='RECEIPT_NOT_VISIBLE')
            caller=self.auth.authenticate(bearer);key=self._key(caller,request_id);row=self._journal.peek(key)
            if row is None:row=self._restore(bearer,caller,key)
            if row is None or row['subject']!=caller.subject_ref or row['state']=='REJECTED':return dict(ok=False,error='RECEIPT_NOT_VISIBLE')
            reply=self._record(bearer,caller,key,row)
            return reply if reply and reply.get('ok') else dict(ok=False,error='RECEIPT_NOT_VISIBLE')
        except ValueError:return dict(ok=False,error='RECEIPT_NOT_VISIBLE')
        except RuntimeError as error:
            if str(error) in ('HOST:NOT_VISIBLE','HOST:DENIED'):return dict(ok=False,error='RECEIPT_NOT_VISIBLE')
            raise

    def apply_wire(self,bearer,data):
        try:return self._apply(bearer,data)
        except ValueError as error:return dict(ok=False,error=str(error))

    def _apply(self,bearer,data):
        command=parse_command(data);caller=self.auth.authenticate(bearer)
        if (command['tenantId'],command['authorityDomain'],command['logicalClientId'],command['subjectRef'])!=(caller.tenant_id,caller.authority_domain,caller.logical_client_id,caller.subject_ref):
            raise ValueError('AUTHENTICATED_IDENTITY_MISMATCH')
        if caller.role not in self.allowed_roles or caller.subject_ref not in self.allowed_subjects:raise ValueError('ROLE_DENIED')
        if not {'psp-submit','psp-original'}<=caller.methods:raise ValueError('AUTHORITY_DENIED')
        operation=command['operation']
        if operation not in ('AdmitAction','AdmitAttempt'):raise ValueError('UNSUPPORTED_OPERATION')
        if operation not in self._sessions.get(self._session_key(bearer,caller),frozenset(['AdmitAction'])):raise ValueError('OPERATION_NOT_NEGOTIATED')
        if not set(command['authorityRefs'])<=self.authority_refs:raise ValueError('AUTHORITY_DENIED')
        key=self._key(caller,command['requestId']);row=self._journal.peek(key)
        if row is None:row=self._restore(bearer,caller,key,command)
        if row and row['state']=='REJECTED' and row['subject']==caller.subject_ref and row['fingerprint']==public_digests(command)[0] and row['reply'] and json.loads(row['reply']).get('error')=='DEADLINE_EXCEEDED':
            reply=self._record(bearer,caller,key,row)
            if reply:return reply
        if row and row['state']!='REJECTED':
            if row['subject']!=caller.subject_ref:raise ValueError('RECEIPT_NOT_VISIBLE')
            if row['fingerprint']!=public_digests(command)[0]:raise ValueError('IDEMPOTENCY_CONFLICT')
            reply=self._record(bearer,caller,key,row)
            if reply:
                if row['public'] is None and reply.get('ok'):
                    self._journal.restore(key,caller,row['trial'],row['fingerprint'],canonicalize(command),row['native'],'COMMITTED',reply)
                return reply
            if row['state']=='COMMITTED':raise ValueError('NATIVE_ORIGINAL_RECEIPT_MISSING')
        if not self.development_enabled:raise ValueError('PUBLIC_WRITES_DISABLED')
        if row and row['state']=='PENDING' and self._native_expired(row):
            if self.auth.clock()<datetime.fromisoformat(command['issuedAt'].replace('Z','+00:00')):return dict(ok=False,error='UNKNOWN')
            if not self.expired_original_close_enabled:return dict(ok=False,error='UNKNOWN')
            self.auth.close_expired_original(bearer,row['native'])
            return self._record(bearer,caller,key,row) or dict(ok=False,error='UNKNOWN')
        if not in_command_window(command,self.auth.clock()):
            return dict(ok=False,error='UNKNOWN' if row and row['state']=='PENDING' else 'EXPIRED')
        if operation=='AdmitAttempt' and not self.source_conditions_supported:raise ValueError('SOURCE_CONDITION_UNSUPPORTED')
        if row and row['state']=='PENDING':native=row['native']
        else:
            trial=row['trial']+1 if row else 0
            native=self.mapping.action(command,trial=trial) if operation=='AdmitAction' else self.mapping.attempt(command,self.action_basis(caller,command['payload']['actionId']),trial=trial)
            row=self._journal.prepare(key,caller,command,native,trial)
            if row['subject']!=caller.subject_ref or row['fingerprint']!=public_digests(command)[0]:raise ValueError('IDEMPOTENCY_CONFLICT')
            native=row['native']
            reply=self._record(bearer,caller,key,row)
            if reply:return reply
        client,collection=self.client_factory(native)
        if not isinstance(client,NativeDecisionClient):raise ValueError('PRIVATE_PSP_NATIVE_CLIENT_REQUIRED')
        client.submit(bearer,native,collection) # A transport failure leaves this exact trial PENDING.
        reply=self._record(bearer,caller,key,row)
        return reply or dict(ok=False,error='UNKNOWN')
