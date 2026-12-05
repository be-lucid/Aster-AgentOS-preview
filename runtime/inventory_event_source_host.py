"""Local independent inventory Source. Private stdio only; no network or SDK execution."""
from contextlib import closing
import hashlib,hmac,json,re,sqlite3,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'clients/python'))
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from inventory_event_source import InventoryEventOutbox,canonical

def sha(path):return hashlib.sha256(path.read_bytes()).hexdigest()
def pairs(values):
    result={}
    for name,value in values:
        if name in result:raise ValueError('DUPLICATE_JSON_KEY')
        result[name]=value
    return result
def loads(raw):return json.loads(raw.decode('utf-8'),object_pairs_hook=pairs,parse_constant=lambda value:(_ for _ in ()).throw(ValueError('NON_JSON_NUMBER')))
def main():
    if len(sys.argv)!=3:raise ValueError('PINNED_SOURCE_CONFIGURATION_REQUIRED')
    config_path=Path(sys.argv[1]).resolve()
    from installation_security import assert_private_path,assert_private_ancestry,assert_secret_path
    assert_private_ancestry(config_path.parent);assert_private_path(config_path)
    if config_path.stat().st_size>16384 or sha(config_path)!=sys.argv[2]:raise ValueError('SOURCE_CONFIGURATION_PIN')
    config=loads(config_path.read_bytes())
    fields={'version','scope','database','signerKeyPath','signerKeySha256','readTokenSha256','publishTokenSha256'}
    if not isinstance(config,dict) or set(config)-{'bCommit'}!=fields or config['version']!='agentos-inventory-source-host/1':raise ValueError('SOURCE_CONFIGURATION')
    for name in ('signerKeySha256','readTokenSha256','publishTokenSha256'):
        if not isinstance(config[name],str) or re.fullmatch('[0-9a-f]{64}',config[name]) is None:raise ValueError('SOURCE_CONFIGURATION')
    if config['readTokenSha256']==config['publishTokenSha256']:raise ValueError('SOURCE_DISTINCT_CAPABILITIES_REQUIRED')
    database=Path(config['database']).resolve();key=Path(config['signerKeyPath']).absolute()
    assert_secret_path(key)
    if database.exists():assert_private_path(database)
    if not database.is_relative_to(config_path.parent) or not key.is_relative_to(config_path.parent) or len({database,key,config_path})!=3:raise ValueError('SOURCE_PRIVATE_STATE_PATH_SCOPE')
    if key.stat().st_size!=32 or sha(key)!=config['signerKeySha256']:raise ValueError('SOURCE_SIGNING_KEY_PIN')
    lookup=None
    if 'bCommit' in config:
        pin=config['bCommit']
        if not isinstance(pin,dict) or set(pin)!={'database','installationId','logicalClientId'} or re.fullmatch('[0-9a-f]{32}',pin['installationId']) is None:raise ValueError('SOURCE_B_INSTALLATION_PIN')
        bpath=Path(pin['database']).resolve()
        if bpath in {database,key,config_path} or not bpath.is_file():raise ValueError('SOURCE_B_INSTALLATION_PIN')
        assert_private_ancestry(bpath.parent);assert_private_path(bpath)
        def lookup(request):
            scope=config['scope']['sourceRef']
            with closing(sqlite3.connect(bpath.as_uri()+'?mode=ro',uri=True)) as b:
                b.execute('BEGIN')
                if b.execute('SELECT installation_id FROM authority_installation WHERE installation_key=1').fetchone()!=(pin['installationId'],):raise ValueError('SOURCE_B_INSTALLATION_PIN')
                rows=b.execute("SELECT i.canonical_body,r.result_body FROM command_inbox i JOIN command_results r USING(tenant_id,domain_id,logical_client_id,request_id,fingerprint) WHERE i.tenant_id=? AND i.domain_id=? AND i.logical_client_id=? AND i.request_id=? AND i.state='FINAL' AND r.status='COMMITTED'",(scope['tenantId'],scope['authorityDomain'],pin['logicalClientId'],request)).fetchall()
                if len(rows)!=1:return None
                return dict(command=loads(rows[0][0]),result=loads(rows[0][1]))
    source=InventoryEventOutbox(database,scope=config['scope'],signer=Ed25519PrivateKey.from_private_bytes(key.read_bytes()),commit_lookup=lookup)
    for raw in iter(lambda:sys.stdin.buffer.readline(32769),b''):
        if len(raw)>32768:
            print(json.dumps(dict(error='SOURCE_FRAME_LIMIT')),flush=True);break
        try:
            packet=loads(raw)
            if not isinstance(packet,dict) or set(packet)!={'token','method','args'} or not isinstance(packet['args'],dict):raise ValueError('SOURCE_INVALID_REQUEST')
            token=packet['token'];method=packet['method'];args=packet['args']
            if not isinstance(token,str) or not 0<len(token)<=256:raise PermissionError()
            token_hash=hashlib.sha256(token.encode()).hexdigest();reader=hmac.compare_digest(token_hash,config['readTokenSha256']);publisher=hmac.compare_digest(token_hash,config['publishTokenSha256'])
            if not reader and not publisher:raise PermissionError()
            if method=='publish':
                if not publisher:raise PermissionError()
                if set(args)!={'eventId','sequence','quantity','effectiveAt','expiresAt'}:raise ValueError('SOURCE_INVALID_REQUEST')
                result=source.publish(event_id=args['eventId'],sequence=args['sequence'],quantity=args['quantity'],effective_at=args['effectiveAt'],expires_at=args['expiresAt'])
            elif method=='pending':
                if not reader:raise PermissionError()
                if args:raise ValueError('SOURCE_INVALID_REQUEST')
                result=source.pending()
            elif method=='original':
                if not reader:raise PermissionError()
                if set(args)!={'eventId'}:raise ValueError('SOURCE_INVALID_REQUEST')
                result=source.original(args['eventId'])
            elif method=='acknowledge':
                if not reader:raise PermissionError()
                if set(args)!={'eventId','digest','receipt'}:raise ValueError('SOURCE_INVALID_REQUEST')
                source.acknowledge(args['eventId'],args['digest'],args['receipt']);result=dict(acknowledged=True,eventId=args['eventId'])
            elif method=='state':
                if args:raise ValueError('SOURCE_INVALID_REQUEST')
                with closing(source.connect()) as db:
                    events=db.execute('SELECT count(*) FROM inventory_outbox').fetchone()[0]
                    pending=db.execute('SELECT count(*) FROM inventory_outbox WHERE acknowledgement IS NULL').fetchone()[0]
                result=dict(version='agentos-inventory-source-host/1',scope=source.scope,issuer=source.issuer,events=events,pending=pending,publicNetworkListenerEnabled=False)
            else:raise ValueError('SOURCE_INVALID_REQUEST')
            response=dict(ok=result)
        except PermissionError:response=dict(error='SOURCE_DENIED')
        except (ValueError,KeyError,TypeError,UnicodeError,OverflowError,RecursionError):response=dict(error='SOURCE_INVALID_REQUEST')
        except sqlite3.Error:response=dict(error='SOURCE_STORAGE_UNAVAILABLE')
        output=canonical(response)
        if len(output)>131072:output=canonical(dict(error='SOURCE_RESPONSE_LIMIT'))
        sys.stdout.buffer.write(output+b'\n');sys.stdout.buffer.flush()

if __name__=='__main__':main()
