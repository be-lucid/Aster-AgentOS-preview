"""Signed Source outbox to the normal native standing intake, with original-only recovery."""
from contextlib import closing
import hashlib,json,re,sqlite3
from pathlib import Path
from threading import RLock
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from inventory_event_source import VERSION,DOMAIN,canonical,identifier,scope_checked,instant
from services_commands import ServicesCommands
from kernel_client import extension_wire

class StandingEventBridge:
    APP_ID=0x53564531
    def __init__(self,*,kernel,role,scope,issuer,channel,journal,recovery_only=False):
        if not identifier(role) or type(recovery_only) is not bool or not callable(getattr(channel,'pending',None)) or not callable(getattr(channel,'acknowledge',None)):raise ValueError('STANDING_EVENT_CONFIGURATION')
        if not isinstance(issuer,str) or re.fullmatch('[0-9a-f]{64}',issuer) is None:raise ValueError('STANDING_EVENT_ISSUER')
        self.kernel=kernel;self.role=role;self.scope=scope_checked(scope);self.issuer=issuer;self.public_key=Ed25519PublicKey.from_public_bytes(bytes.fromhex(issuer));self.channel=channel;self.path=Path(journal).resolve();self.recovery_only=recovery_only;self.lock=RLock()
        protected=[getattr(kernel,'config',None),getattr(kernel,'database',None),getattr(channel,'path',None)]
        command_line=getattr(kernel,'command_line',[])
        if len(command_line)>1:protected.append(command_line[1])
        if any(value is not None and self.path==Path(value).resolve() for value in protected):raise ValueError('STANDING_EVENT_JOURNAL_PATH_ALIAS')
        self.path.parent.mkdir(parents=True,exist_ok=True)
        identity=canonical(dict(scope=self.scope,issuer=issuer,role=role,version=VERSION))
        with closing(sqlite3.connect(self.path,isolation_level=None)) as db:
            db.execute('PRAGMA synchronous=FULL');db.execute('BEGIN IMMEDIATE')
            tables=db.execute("SELECT count(*) FROM sqlite_schema WHERE type='table' AND name NOT LIKE 'sqlite_%'").fetchone()[0]
            if tables and db.execute('PRAGMA application_id').fetchone()[0]!=self.APP_ID:raise ValueError('FOREIGN_STANDING_EVENT_JOURNAL')
            db.execute('CREATE TABLE IF NOT EXISTS event_identity(id INTEGER PRIMARY KEY CHECK(id=1),body BLOB NOT NULL)')
            db.execute('INSERT OR IGNORE INTO event_identity VALUES(1,?)',(identity,))
            if db.execute('SELECT body FROM event_identity WHERE id=1').fetchone()[0]!=identity:raise ValueError('STANDING_EVENT_JOURNAL_IDENTITY_CONFLICT')
            db.execute('PRAGMA application_id='+str(self.APP_ID));db.commit()
        self.commands=ServicesCommands(self.path,kernel.rpc)
    def _verified(self,envelope):
        if not isinstance(envelope,dict) or set(envelope)!={'statement','signature'} or len(canonical(envelope))>8192:raise ValueError('STANDING_EVENT_ENVELOPE')
        statement=envelope['statement'];fields={'version','scope','eventId','sourceSeq','sourceVersion','quantity','effectiveAt','expiresAt'}
        if not isinstance(statement,dict) or set(statement)!=fields or statement['version']!=VERSION or statement['scope']!=self.scope or not identifier(statement['eventId']):raise ValueError('STANDING_EVENT_SCOPE')
        for field in ('sourceSeq','sourceVersion','quantity'):
            value=statement[field]
            if not isinstance(value,str) or re.fullmatch('0|[1-9][0-9]{0,18}',value) is None or int(value)>2**63-1 or field!='quantity' and int(value)==0:raise ValueError('STANDING_EVENT_QUANTITY')
        if instant(statement['effectiveAt'])>=instant(statement['expiresAt']):raise ValueError('STANDING_EVENT_WINDOW')
        signature=envelope['signature']
        if not isinstance(signature,str) or re.fullmatch('[0-9a-f]{128}',signature) is None:raise ValueError('STANDING_EVENT_SIGNATURE')
        try:self.public_key.verify(bytes.fromhex(signature),DOMAIN+canonical(statement))
        except InvalidSignature:raise ValueError('STANDING_EVENT_SIGNATURE') from None
        return statement,hashlib.sha256(canonical(envelope)).hexdigest()
    def _packet(self,statement,digest,revision):
        if not isinstance(revision,str) or re.fullmatch('0|[1-9][0-9]*',revision) is None:raise ValueError('STANDING_EVENT_DOMAIN_REVISION')
        scope=self.scope;witness=scope['resourceRef']['objectId'];fact=dict(onHand=statement['quantity'])
        payload=dict(scope,sourceSeq=statement['sourceSeq'],sourceVersion=statement['sourceVersion'],eventId=statement['eventId'],effectiveAt=statement['effectiveAt'],expiresAt=statement['expiresAt'],contentDigest=hashlib.sha256(canonical(fact)).hexdigest(),witnessRef=scope['resourceRef'])
        domain=dict(scope['sourceRef'],objectId=scope['sourceRef']['authorityDomain'])
        versions=dict(domain=dict(ref=domain,revision=revision),sourceStream=dict(ref=scope['sourceStreamRef'],revision='0'))
        command=extension_wire('standing-source1-'+digest,'AdoptStandingObservation','v40-standing-1',scope['sourceStreamRef'],payload,versions,statement['expiresAt'])
        return dict(args=dict(command=command),witnesses={'standing-observations':{witness:fact}})
    def tick(self):
        with self.lock:
            envelope=self.channel.pending()
            if envelope is None:return None
            statement,digest=self._verified(envelope);request='standing-source1-'+digest
            original=self.commands.original(self.role,request);confirmed=None;record=None
            if original is None:
                record=self.kernel.rpc(self.role,'request',dict(request=request))
                if record is None and self.recovery_only:raise RuntimeError('STANDING_EVENT_ORIGINAL_UNKNOWN_RECOVERY_ONLY')
            if original is None and record is not None:
                if not isinstance(record,dict):raise ValueError('STANDING_EVENT_ORIGINAL_MISMATCH')
                command=record.get('command',{})
                try:expected=self._packet(statement,digest,command['expectedVersions']['domain']['revision'])
                except (KeyError,TypeError):raise ValueError('STANDING_EVENT_ORIGINAL_MISMATCH') from None
                if command!=expected['args']['command']:raise ValueError('STANDING_EVENT_ORIGINAL_MISMATCH')
                receipt=record.get('result');confirmed=record
            else:
                if original is None:
                    domain=self.kernel.rpc(self.role,'domain')
                    if domain.get('mode')!='SERVING':raise RuntimeError('STANDING_EVENT_B_NOT_SERVING')
                    packet=self._packet(statement,digest,domain['revision'])
                else:
                    try:packet=self._packet(statement,digest,original['args']['command']['expectedVersions']['domain']['revision'])
                    except (KeyError,TypeError):raise ValueError('STANDING_EVENT_ORIGINAL_MISMATCH') from None
                    if original!=packet:raise ValueError('STANDING_EVENT_ORIGINAL_MISMATCH')
                command=packet['args']['command'];receipt=self.commands.rpc(self.role,'submit',packet['args'],packet['witnesses'])
            if not isinstance(receipt,dict) or receipt.get('requestId')!=request or receipt.get('status')!='COMMITTED':raise RuntimeError('STANDING_EVENT_NATIVE_COMMIT_NOT_CONFIRMED')
            # A local cached receipt cannot establish that this current,
            # authenticated B owns the original. Recheck the exact original
            # before advancing Source's durable cursor, including ACK retries.
            if confirmed is None:confirmed=self.kernel.rpc(self.role,'request',dict(request=request))
            if not isinstance(confirmed,dict):raise RuntimeError('STANDING_EVENT_NATIVE_ORIGINAL_NOT_VISIBLE')
            if confirmed.get('command')!=command or confirmed.get('result')!=receipt:raise ValueError('STANDING_EVENT_NATIVE_ORIGINAL_MISMATCH')
            self.channel.acknowledge(statement['eventId'],digest,receipt)
            return receipt

class StandingEventConfig:
    """Private background configuration; Source publishing remains a separate capability."""
    def __init__(self,*,role,scope,issuer,channel,journal,poll_interval=0.1,recovery_only=False,enabled=False):
        if type(enabled) is not bool or type(recovery_only) is not bool:raise ValueError('STANDING_EVENT_CONFIGURATION')
        self.role=role;self.scope=scope_checked(scope);self.issuer=issuer;self.channel=channel;self.journal=Path(journal);self.poll_interval=poll_interval;self.recovery_only=recovery_only;self.enabled=enabled
    def validate(self,permissions,principals):
        if not self.enabled:return
        if set(permissions.get(self.role,()))!={'standing.observe','standing.read'} or principals.get(self.role)!=self.scope['sourceRef']['objectId']:raise ValueError('STANDING_EVENT_DEDICATED_SOURCE_ROLE_REQUIRED')
    def create(self,kernel):return StandingEventService(self,kernel)

from background_service import BackgroundService
class StandingEventService(BackgroundService):
    def __init__(self,config,kernel):
        super().__init__('standing-source-outbox',config.poll_interval)
        self.config=config;self.kernel=kernel;self.bridge=None;self.last_receipt=None;self.last_error=None
        if config.enabled:
            self.bridge=StandingEventBridge(kernel=kernel,role=config.role,scope=config.scope,issuer=config.issuer,channel=config.channel,journal=config.journal,recovery_only=config.recovery_only)
    def start(self):
        if self.config.enabled:super().start()
    def tick(self):
        if self.bridge is None:return None
        try:
            receipt=self.bridge.tick();self.last_error=None
            if receipt is not None:self.last_receipt=receipt
            return receipt
        except ValueError as error:
            self.last_error=str(error);raise RuntimeError('STANDING_EVENT_SOURCE_REJECTED:'+str(error)) from error
        except BaseException as error:self.last_error=str(error);raise
