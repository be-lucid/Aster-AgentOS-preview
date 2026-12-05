"""Independent fixed local gateway query meter, not an ERP or Provider invoice.

The declared source charges one TEST_QUERY_UNITS when it accepts an original
gateway query service request. Transport retries of that identity are free.
"""
import hashlib,json,re,secrets,sqlite3,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT/'clients/python'))
from agentos_contracts import canonical,parse_strict
def main():
 if len(sys.argv)!=4:raise ValueError('FIXED_SOURCE_CONFIGURATION_REQUIRED')
 path=Path(sys.argv[1]).resolve();path.parent.mkdir(parents=True,exist_ok=True);tenant,domain=sys.argv[2:]
 db=sqlite3.connect(path);db.execute('PRAGMA journal_mode=WAL');db.execute('PRAGMA synchronous=FULL');db.executescript('CREATE TABLE IF NOT EXISTS identity(singleton INTEGER PRIMARY KEY CHECK(singleton=1),tenant TEXT,domain TEXT,installation TEXT);CREATE TABLE IF NOT EXISTS bills(query_id TEXT PRIMARY KEY,intent_digest TEXT NOT NULL,body BLOB NOT NULL);CREATE TRIGGER IF NOT EXISTS bill_no_update BEFORE UPDATE ON bills BEGIN SELECT RAISE(ABORT,"immutable bill"); END;CREATE TRIGGER IF NOT EXISTS bill_no_delete BEFORE DELETE ON bills BEGIN SELECT RAISE(ABORT,"retain bill"); END;')
 db.execute('INSERT OR IGNORE INTO identity VALUES(1,?,?,?)',(tenant,domain,secrets.token_hex(16)));db.commit();identity=db.execute('SELECT tenant,domain,installation FROM identity').fetchone()
 if identity[:2]!=(tenant,domain):raise ValueError('SOURCE_IDENTITY_MISMATCH')
 try:
  while True:
   raw=sys.stdin.buffer.readline(65537)
   if not raw:break
   try:
    if len(raw)>65536:raise ValueError('FRAME_LIMIT')
    p=parse_strict(raw)
    if set(p)!={'queryId','originalIntentDigest'}:raise ValueError('INVALID_SOURCE_REQUEST')
    q,d=p['queryId'],p['originalIntentDigest']
    if not isinstance(q,str) or not re.fullmatch(r'[A-Za-z0-9_.:-]{1,128}',q) or not isinstance(d,str) or not re.fullmatch('[0-9a-f]{64}',d):raise ValueError('INVALID_SOURCE_REQUEST')
    old=db.execute('SELECT intent_digest,body FROM bills WHERE query_id=?',(q,)).fetchone()
    if old:
     if old[0]!=d:raise ValueError('IDEMPOTENCY_CONFLICT')
     value=json.loads(old[1])
    else:
     value={'sourceProtocol':'local-gateway-query-meter/1','tenantId':tenant,'authorityDomain':domain,'sourceInstallationId':identity[2],'queryId':q,'originalIntentDigest':d,'billId':'local-query-bill:'+hashlib.sha256(q.encode()).hexdigest(),'dimension':'QUERY','unit':'TEST_QUERY_UNITS','amount':'1','revision':'1','finalFlag':True,'billingPoint':'ORIGINAL_GATEWAY_QUERY_SERVICE_ACCEPTANCE_NOT_PEER_RESULT','providerCurrency':None}
     db.execute('INSERT INTO bills VALUES(?,?,?)',(q,d,canonical(value)));db.commit()
    result={'ok':value}
   except BaseException as error:result={'error':str(error)}
   sys.stdout.buffer.write(canonical(result)+b'\n');sys.stdout.buffer.flush()
   if len(raw)>65536:break
 finally:db.close()
if __name__=='__main__':main()
