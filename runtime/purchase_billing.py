"""Normal-service billing lineage. Only RecordUsage is submitted; no Source effect.

The pinned Source issuer signs bill bodies and exact predecessor digests. B owns
usage identities: an opaque usageRef is accepted only with matching original B
meter state, charge, observation and committed fact, never from caller assertion.
"""
from contextlib import closing,contextmanager
import hashlib,json,sqlite3
from pathlib import Path
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


def canonical(value):return json.dumps(value,sort_keys=True,ensure_ascii=False,separators=(',',':'),allow_nan=False).encode()
def bill_digest(body):return hashlib.sha256(canonical(body)).hexdigest()
def source_message(statement):return b'agentos-source-bill/1\0'+canonical(statement)
def quantity(value):
    if not isinstance(value,str) or not value.isascii() or not value.isdecimal() or (len(value)>1 and value[0]=='0') or int(value)>9223372036854775807:
        raise ValueError('EXACT_DECIMAL_REQUIRED')
    return int(value)


class PurchaseBilling:
    def __init__(self,path,scope,source_issuer,authority_database):
        fields={'tenant','domain','work','owner','account','dimension','unit','reservation','original','meter','recordId'}
        if set(scope)!=fields or not all(isinstance(v,str) and v and v.isascii() and len(v)<=128 for v in scope.values()):raise ValueError('BILL_SCOPE_REQUIRED')
        if {'PURCHASE':'TEST_CNY_FEN','QUERY':'TEST_QUERY_UNITS'}.get(scope['dimension'])!=scope['unit']:raise ValueError('BILL_UNIT_SCOPE')
        self.path,self.scope,self.authority=Path(path),dict(scope),Path(authority_database).resolve()
        if self.path.resolve()==self.authority:raise ValueError('BILLING_JOURNAL_MUST_NOT_BE_B_AUTHORITY')
        self.issuer=source_issuer;self.key=Ed25519PublicKey.from_public_bytes(bytes.fromhex(source_issuer))
        self.path.parent.mkdir(parents=True,exist_ok=True)
        with self.db() as db:
            db.executescript('''
                CREATE TABLE IF NOT EXISTS identity(singleton INTEGER PRIMARY KEY CHECK(singleton=1),body BLOB NOT NULL);
                CREATE TABLE IF NOT EXISTS source_bills(revision INTEGER PRIMARY KEY,digest TEXT UNIQUE NOT NULL,body BLOB NOT NULL);
                CREATE TABLE IF NOT EXISTS source_attestations(digest TEXT PRIMARY KEY,bill_digest TEXT NOT NULL,envelope BLOB NOT NULL);
                CREATE TABLE IF NOT EXISTS intents(digest TEXT PRIMARY KEY,name TEXT UNIQUE NOT NULL,payload BLOB NOT NULL,attestation TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS committed(digest TEXT PRIMARY KEY,usage_ref BLOB NOT NULL,proof BLOB NOT NULL);
                CREATE TABLE IF NOT EXISTS head(singleton INTEGER PRIMARY KEY CHECK(singleton=1),digest TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS disputes(revision INTEGER PRIMARY KEY,body BLOB NOT NULL);
                CREATE TABLE IF NOT EXISTS waits(identity TEXT PRIMARY KEY,body BLOB NOT NULL);
            ''')
            for table in ('identity','source_bills','source_attestations','intents','committed','disputes'):
                for operation in ('UPDATE','DELETE'):
                    db.execute(f"CREATE TRIGGER IF NOT EXISTS {table}_no_{operation.lower()} BEFORE {operation} ON {table} BEGIN SELECT RAISE(ABORT,'immutable billing lineage'); END")
            identity=canonical(dict(scope=self.scope,issuer=source_issuer,authority=str(self.authority)))
            db.execute('INSERT OR IGNORE INTO identity VALUES(1,?)',(identity,))
            if db.execute('SELECT body FROM identity WHERE singleton=1').fetchone()[0]!=identity:raise RuntimeError('BILLING_IDENTITY_CONFLICT')

    @contextmanager
    def db(self):
        with closing(sqlite3.connect(self.path)) as db:
            db.execute('PRAGMA journal_mode=WAL');db.execute('PRAGMA synchronous=FULL')
            with db:yield db

    def ref(self,name):return dict(tenantId=self.scope['tenant'],authorityDomain=self.scope['domain'],objectId=name)
    def usage(self,bill,previous_ref=None):
        s=self.scope;record=bill['recordId']
        usage=dict(meterAuthority=self.ref(s['meter']),accountRef=self.ref(s['account']),resourceDimension=s['dimension'],unit=s['unit'],
            billableInvocationRef=self.ref(s['reservation']),streamId=s['original'],recordId=record,revision=bill['revision'],mode='CUMULATIVE',
            amount=bill['amount'],finalFlag=bill['final'],evidenceRef=self.ref(record))
        if previous_ref is not None:usage['correctionOf']=previous_ref
        return usage

    def wait(self,state,digest,detail=None):
        result=dict(state=state,owner=self.scope['owner'],billDigest=digest,detail=detail)
        with self.db() as db:db.execute('INSERT OR IGNORE INTO waits VALUES(?,?)',(bill_digest(result),canonical(result)))
        return result

    def verify(self,envelope):
        if set(envelope)!={'statement','signature'}:raise ValueError('SOURCE_ENVELOPE_FIELDS')
        statement=envelope['statement']
        if set(statement)!={'version','scope','bill','previousBillDigest'} or statement['version']!='agentos-source-bill/1' or statement['scope']!=self.scope:raise ValueError('SOURCE_SCOPE_REQUIRED')
        self.key.verify(bytes.fromhex(envelope['signature']),source_message(statement))
        bill=statement['bill'];s=self.scope
        if set(bill)!={'dimension','original','recordId','revision','amount','final'}:raise ValueError('SOURCE_BILL_FIELDS')
        if (bill['dimension'],bill['original'],bill['recordId'])!=(s['dimension'],s['original'],s['recordId']) or type(bill['final']) is not bool:raise ValueError('SOURCE_BILL_IDENTITY')
        if quantity(bill['revision'])<1:raise ValueError('SOURCE_REVISION_REQUIRED')
        quantity(bill['amount'])
        previous=statement['previousBillDigest']
        if previous is not None and (not isinstance(previous,str) or len(previous)!=64 or any(c not in '0123456789abcdef' for c in previous)):raise ValueError('SOURCE_PREDECESSOR_DIGEST')
        return bill,previous

    def original_usage(self,usage):
        """Read B's actual current receipt, with all original supporting rows."""
        try:return self._original_usage(usage)
        except (sqlite3.Error,ValueError,KeyError,TypeError):return None,'B_ORIGINAL_UNAVAILABLE'

    def _original_usage(self,usage):
        s=self.scope;digest=bill_digest(usage)
        if not self.authority.is_file():return None,'B_AUTHORITY_MISSING'
        with closing(sqlite3.connect(self.authority.as_uri()+'?mode=ro',uri=True)) as db:
            db.execute('BEGIN')
            owner=db.execute('''SELECT w.owner,a.work_id,a.dimension,a.unit FROM reservations r
                JOIN allocations a USING(tenant_id,domain_id,allocation_id)
                JOIN work_items w ON w.tenant_id=a.tenant_id AND w.domain_id=a.domain_id AND w.work_id=a.work_id
                WHERE r.tenant_id=? AND r.domain_id=? AND r.reservation_id=?''',(s['tenant'],s['domain'],s['reservation'])).fetchone()
            if owner!=(s['owner'],s['work'],s['dimension'],s['unit']):return None,'B_WORK_OWNER_SCOPE_MISMATCH'
            row=db.execute('SELECT body FROM usage_meter_states WHERE tenant_id=? AND domain_id=? AND reservation_id=?',(s['tenant'],s['domain'],s['reservation'])).fetchone()
            if row is None:
                any_charge=db.execute('SELECT 1 FROM usage_charge_entries WHERE tenant_id=? AND domain_id=? AND reservation_id=?',(s['tenant'],s['domain'],s['reservation'])).fetchone()
                return None,'B_ORIGINAL_INCOMPLETE' if any_charge else 'ABSENT'
            cumulative=json.loads(row[0]).get('cumulative') or {}
            if (str(cumulative.get('revision')),str(cumulative.get('amount')),cumulative.get('digest'))!=(usage['revision'],usage['amount'],digest):return None,'B_CURRENT_USAGE_DIFFERENT'
            receipt=cumulative.get('receipt')
            if not isinstance(receipt,str) or not receipt:return None,'B_RECEIPT_MISSING'
            charge=db.execute('SELECT body FROM usage_charge_entries WHERE tenant_id=? AND domain_id=? AND reservation_id=? AND usage_id=?',(s['tenant'],s['domain'],s['reservation'],receipt)).fetchall()
            observation=db.execute('SELECT fingerprint,body FROM usage_observations WHERE tenant_id=? AND domain_id=? AND meter=? AND account=? AND stream=? AND record_id=? AND revision=?',(s['tenant'],s['domain'],s['meter'],s['account'],s['original'],usage['recordId'],int(usage['revision']))).fetchall()
            if len(charge)!=1 or json.loads(charge[0][0])!=usage or len(observation)!=1 or observation[0][0]!=digest or json.loads(observation[0][1])!=usage:return None,'B_ORIGINAL_ROWS_MISMATCH'
            facts=db.execute("SELECT body FROM facts WHERE tenant_id=? AND domain_id=? AND json_extract(CAST(body AS TEXT),'$.command.payloadType')='RecordUsage' AND json_extract(CAST(body AS TEXT),'$.command.payload.billableInvocationRef.objectId')=? AND json_extract(CAST(body AS TEXT),'$.result.status')='COMMITTED' ORDER BY commit_seq",(s['tenant'],s['domain'],s['reservation'])).fetchall()
            for raw, in facts:
                fact=json.loads(raw);result=fact['result']['result']
                if fact['command']['payload']==usage and result.get('usageRef')==self.ref(receipt):
                    return dict(usageRef=self.ref(receipt),payloadDigest=digest,originalFactDigest=bill_digest(fact),result=result),'MATCH'
        return None,'B_ORIGINAL_COMMITTED_RECEIPT_MISSING'

    def _finish(self,digest,proof):
        with self.db() as db:
            db.execute('INSERT OR IGNORE INTO committed VALUES(?,?,?)',(digest,canonical(proof['usageRef']),canonical(proof)))
            old=db.execute('SELECT usage_ref FROM committed WHERE digest=?',(digest,)).fetchone()[0]
            if json.loads(old)!=proof['usageRef']:raise RuntimeError('BILL_USAGE_RECEIPT_CONFLICT')
            db.execute('INSERT INTO head VALUES(1,?) ON CONFLICT(singleton) DO UPDATE SET digest=excluded.digest',(digest,))

    def observe(self,envelope,submit):
        """submit(name, usage) must journal/replay the same real B RecordUsage.

        Returned refs alone are insufficient. B readback is mandatory, and
        uncertain RPCs retain the exact intent without advancing the Source head.
        """
        envelope_digest=bill_digest(envelope)
        try:bill,previous=self.verify(envelope)
        except (ValueError,KeyError,TypeError,InvalidSignature):return self.wait('WAIT_SOURCE_BILL_AUTHORITY',envelope_digest)
        digest=bill_digest(bill);revision=quantity(bill['revision'])
        with self.db() as db:
            db.execute('INSERT OR IGNORE INTO source_attestations VALUES(?,?,?)',(envelope_digest,digest,canonical(envelope)))
            known=db.execute('SELECT digest FROM source_bills WHERE revision=?',(revision,)).fetchone()
            if known is not None and known[0]!=digest:
                db.execute('INSERT OR IGNORE INTO disputes VALUES(?,?)',(revision,canonical(envelope)))
            else:db.execute('INSERT OR IGNORE INTO source_bills VALUES(?,?,?)',(revision,digest,canonical(bill)))
            disputed=db.execute('SELECT 1 FROM disputes LIMIT 1').fetchone() is not None
            head=db.execute('SELECT b.digest,b.body,c.usage_ref,i.payload FROM head h JOIN source_bills b ON b.digest=h.digest JOIN committed c ON c.digest=b.digest JOIN intents i ON i.digest=b.digest WHERE h.singleton=1').fetchone()
            committed=db.execute('SELECT c.usage_ref,s.envelope FROM committed c JOIN intents i ON i.digest=c.digest JOIN source_attestations s ON s.digest=i.attestation WHERE c.digest=?',(digest,)).fetchone()
            pending=db.execute('SELECT i.digest FROM intents i LEFT JOIN committed c ON c.digest=i.digest WHERE c.digest IS NULL AND i.digest<>? LIMIT 1',(digest,)).fetchone()
        if disputed:return self.wait('WAIT_BILL_DISPUTE',digest)
        if committed is not None:
            if previous!=json.loads(committed[1])['statement']['previousBillDigest']:return self.wait('WAIT_SOURCE_BILL_PREDECESSOR',digest)
            return dict(state='STALE' if head and revision<quantity(json.loads(head[1])['revision']) else 'REPLAY',owner=self.scope['owner'],billDigest=digest,usageRef=json.loads(committed[0]))
        if head and revision<quantity(json.loads(head[1])['revision']):return self.wait('STALE',digest)
        if pending:return self.wait('WAIT_B_RECEIPT',digest,dict(pendingBillDigest=pending[0]))
        previous_ref=None
        if head:
            old_bill=json.loads(head[1]);needs_parent=old_bill['final'] or quantity(bill['amount'])<quantity(old_bill['amount']) or previous is not None
            if needs_parent and previous!=head[0]:return self.wait('WAIT_SOURCE_BILL_PREDECESSOR',digest)
            if previous is not None:previous_ref=json.loads(head[2])
        elif revision!=1 or previous is not None:return self.wait('WAIT_SOURCE_BILL_PREDECESSOR',digest)
        usage=self.usage(bill,previous_ref);proof,observed=self.original_usage(usage)
        if proof is None:
            if head:
                prior,status=self.original_usage(json.loads(head[3]))
                if prior is None or prior['usageRef']!=json.loads(head[2]):return self.wait('WAIT_ORIGINAL_USAGE',digest,status)
            elif observed!='ABSENT':return self.wait('WAIT_ORIGINAL_USAGE',digest,observed)
        name='bill-lineage-'+bill_digest(dict(scope=self.scope,usage=usage))
        with self.db() as db:
            db.execute('INSERT OR IGNORE INTO intents VALUES(?,?,?,?)',(digest,name,canonical(usage),envelope_digest))
            stored=db.execute('SELECT name,payload FROM intents WHERE digest=?',(digest,)).fetchone()
            if stored!=(name,canonical(usage)):raise RuntimeError('BILL_INTENT_CONFLICT')
        if proof is not None:
            self._finish(digest,proof)
            return dict(state='ADOPTED_ORIGINAL',owner=self.scope['owner'],billDigest=digest,usageRef=proof['usageRef'])
        try:result=submit(name,usage)
        except (RuntimeError,OSError,TimeoutError) as error:return self.wait('WAIT_B_RECEIPT',digest,type(error).__name__)
        proof,status=self.original_usage(usage)
        if proof is None or not isinstance(result,dict) or result.get('usageRef')!=proof['usageRef']:return self.wait('WAIT_ORIGINAL_USAGE',digest,status)
        self._finish(digest,proof)
        return dict(state='RECORDED',owner=self.scope['owner'],billDigest=digest,usageRef=proof['usageRef'])
