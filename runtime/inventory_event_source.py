"""Independent local inventory owner: inventory and immutable signed outbox share a commit."""
from contextlib import closing
from datetime import datetime
import hashlib,json,re,sqlite3
from pathlib import Path
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat

VERSION='agentos-inventory-event/1'
DOMAIN=VERSION.encode()+b'\0'
def canonical(value):return json.dumps(value,sort_keys=True,separators=(',',':'),ensure_ascii=False,allow_nan=False).encode('utf-8')
def identifier(value):return isinstance(value,str) and re.fullmatch(r'[A-Za-z0-9_:\-./]{1,128}',value) is not None
def scope_checked(scope):
    fields={'sourceRef','sourceStreamRef','resourceRef'}
    if not isinstance(scope,dict) or set(scope)!=fields:raise ValueError('INVENTORY_SOURCE_SCOPE')
    for ref in scope.values():
        if not isinstance(ref,dict) or set(ref)!={'tenantId','authorityDomain','objectId'} or not all(identifier(value) for value in ref.values()):raise ValueError('INVENTORY_SOURCE_SCOPE')
    if len({(ref['tenantId'],ref['authorityDomain']) for ref in scope.values()})!=1:raise ValueError('INVENTORY_SOURCE_SCOPE')
    return json.loads(canonical(scope))
def instant(value):
    if not isinstance(value,str) or re.fullmatch(r'[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.000Z',value) is None:raise ValueError('INVENTORY_EVENT_TIME')
    return datetime.fromisoformat(value.replace('Z','+00:00'))

class InventoryEventOutbox:
    APP_ID=0x49564f31
    def __init__(self,path,*,scope,signer,commit_lookup=None):
        self.path=Path(path);self.scope=scope_checked(scope);self.signer=signer
        self.commit_lookup=commit_lookup
        self.issuer=signer.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw).hex()
        self.path.parent.mkdir(parents=True,exist_ok=True)
        identity=canonical(dict(version=VERSION,scope=self.scope,issuer=self.issuer))
        with closing(self.connect()) as db:
            db.execute('BEGIN IMMEDIATE')
            tables=db.execute("SELECT count(*) FROM sqlite_schema WHERE type='table' AND name NOT LIKE 'sqlite_%'").fetchone()[0]
            if tables and db.execute('PRAGMA application_id').fetchone()[0]!=self.APP_ID:raise ValueError('FOREIGN_INVENTORY_OUTBOX')
            db.execute('CREATE TABLE IF NOT EXISTS inventory_identity(id INTEGER PRIMARY KEY CHECK(id=1),body BLOB NOT NULL)')
            db.execute('CREATE TABLE IF NOT EXISTS inventory(event TEXT PRIMARY KEY,version INTEGER UNIQUE NOT NULL,quantity INTEGER NOT NULL CHECK(quantity>=0))')
            db.execute('CREATE TABLE IF NOT EXISTS inventory_outbox(event TEXT PRIMARY KEY,sequence INTEGER UNIQUE NOT NULL,envelope BLOB NOT NULL,digest TEXT NOT NULL,acknowledgement BLOB)')
            db.execute('INSERT OR IGNORE INTO inventory_identity VALUES(1,?)',(identity,))
            if db.execute('SELECT body FROM inventory_identity WHERE id=1').fetchone()[0]!=identity:raise ValueError('INVENTORY_OUTBOX_IDENTITY_CONFLICT')
            db.execute('PRAGMA application_id='+str(self.APP_ID));db.commit()
            legacy=db.execute('SELECT event,digest,acknowledgement FROM inventory_outbox WHERE acknowledgement IS NOT NULL ORDER BY sequence').fetchall()
        for event,digest,receipt in legacy:
            try:self._check_ack(event,digest,json.loads(receipt))
            except Exception as error:raise ValueError('INVENTORY_ACK_LEGACY_UNPROVEN') from error
    def connect(self):
        db=sqlite3.connect(self.path,timeout=1,isolation_level=None);db.execute('PRAGMA synchronous=FULL');return db
    @staticmethod
    def digest(envelope):return hashlib.sha256(canonical(envelope)).hexdigest()
    def publish(self,*,event_id,sequence,quantity,effective_at,expires_at):
        if not identifier(event_id) or type(sequence) is not int or not 1<=sequence<=2**63-1 or type(quantity) is not int or not 0<=quantity<=2**63-1:raise ValueError('INVENTORY_EVENT_VALUE')
        if instant(effective_at)>=instant(expires_at):raise ValueError('INVENTORY_EVENT_WINDOW')
        statement=dict(version=VERSION,scope=self.scope,eventId=event_id,sourceSeq=str(sequence),sourceVersion=str(sequence),quantity=str(quantity),effectiveAt=effective_at,expiresAt=expires_at)
        envelope=dict(statement=statement,signature=self.signer.sign(DOMAIN+canonical(statement)).hex());raw=canonical(envelope);digest=self.digest(envelope)
        with closing(self.connect()) as db:
            db.execute('BEGIN IMMEDIATE');row=db.execute('SELECT envelope FROM inventory_outbox WHERE event=?',(event_id,)).fetchone()
            if row:
                if row[0]!=raw:raise ValueError('INVENTORY_EVENT_CONFLICT')
                db.commit();return json.loads(raw)
            count,head=db.execute('SELECT count(*),coalesce(max(sequence),0) FROM inventory_outbox').fetchone()
            if count>=10000:raise ValueError('INVENTORY_OUTBOX_CAPACITY')
            if sequence!=head+1:raise ValueError('INVENTORY_SOURCE_SEQUENCE_GAP')
            db.execute('INSERT INTO inventory VALUES(?,?,?)',(event_id,sequence,quantity))
            db.execute('INSERT INTO inventory_outbox VALUES(?,?,?,?,NULL)',(event_id,sequence,raw,digest));db.commit()
        return json.loads(raw)
    def pending(self):
        with closing(self.connect()) as db:row=db.execute('SELECT envelope FROM inventory_outbox WHERE acknowledgement IS NULL ORDER BY sequence LIMIT 1').fetchone()
        return json.loads(row[0]) if row else None
    def original(self,event_id):
        with closing(self.connect()) as db:row=db.execute('SELECT envelope FROM inventory_outbox WHERE event=?',(event_id,)).fetchone()
        return json.loads(row[0]) if row else None
    def _check_ack(self,event_id,digest,receipt):
        if not isinstance(receipt,dict) or receipt.get('status')!='COMMITTED' or not identifier(receipt.get('requestId')):raise ValueError('INVENTORY_ACK_NATIVE_COMMIT_REQUIRED')
        request='standing-source1-'+digest
        if receipt['requestId']!=request or not callable(self.commit_lookup):raise ValueError('INVENTORY_ACK_NATIVE_COMMIT_REQUIRED')
        original=self.commit_lookup(request)
        envelope=self.original(event_id)
        if not isinstance(original,dict) or envelope is None or self.digest(envelope)!=digest or original.get('result')!=receipt:
            raise ValueError('INVENTORY_ACK_ORIGINAL_MISMATCH')
        # This lookup belongs to Source's pinned B installation; the caller's
        # receipt is compared with the original and never serves as its proof.
        from standing_event_service import StandingEventBridge
        from types import SimpleNamespace
        try:
            command=original['command']
            revision=command['expectedVersions']['domain']['revision']
            expected=StandingEventBridge._packet(SimpleNamespace(scope=self.scope),envelope['statement'],digest,revision)['args']['command']
        except (KeyError,TypeError,ValueError) as error:raise ValueError('INVENTORY_ACK_ORIGINAL_MISMATCH') from error
        if command!=expected:raise ValueError('INVENTORY_ACK_ORIGINAL_MISMATCH')
    def acknowledge(self,event_id,digest,receipt):
        self._check_ack(event_id,digest,receipt)
        raw=canonical(receipt)
        with closing(self.connect()) as db:
            db.execute('BEGIN IMMEDIATE');row=db.execute('SELECT digest,acknowledgement FROM inventory_outbox WHERE event=?',(event_id,)).fetchone()
            if row is None or row[0]!=digest or row[1] is not None and row[1]!=raw:raise ValueError('INVENTORY_ACK_ORIGINAL_MISMATCH')
            earlier=db.execute('SELECT count(*) FROM inventory_outbox WHERE acknowledgement IS NULL AND sequence<(SELECT sequence FROM inventory_outbox WHERE event=?)',(event_id,)).fetchone()[0]
            if earlier:raise ValueError('INVENTORY_ACK_SEQUENCE_GAP')
            db.execute('UPDATE inventory_outbox SET acknowledgement=? WHERE event=?',(raw,event_id));db.commit()
