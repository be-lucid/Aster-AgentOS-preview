"""Protected connector observer: free replay of accepted-call facts; never INVOKE.

The fixed source price includes this read-only stream. Credentials stay in the
connector, outside native workers. FULL spool commits precede cursor advancement.
"""
import hashlib,hmac,json,sqlite3,urllib.parse,urllib.request
from agentos_contracts import canonical,parse_strict
class ServiceEvents:
    def __init__(self,path,origin,token,correlation,max_spool_bytes=128*1024*1024,*,source_public_key=None):
        if type(max_spool_bytes) is not int or not 1<=max_spool_bytes<=128*1024*1024:raise ValueError('SPOOL_CAPACITY')
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        if source_public_key is None:raise ValueError('SOURCE_PUBLIC_KEY_REQUIRED')
        self.source_key=Ed25519PublicKey.from_public_bytes(bytes.fromhex(source_public_key))
        self.max_spool_bytes=max_spool_bytes
        if not origin.startswith('http://127.0.0.1:'):raise ValueError('SOURCE_IDENTITY_DENIED')
        self.db=sqlite3.connect(path);self.db.execute('PRAGMA journal_mode=WAL');self.db.execute('PRAGMA synchronous=FULL');self.db.execute('CREATE TABLE IF NOT EXISTS events(correlation TEXT NOT NULL,cursor INTEGER NOT NULL,body BLOB NOT NULL,PRIMARY KEY(correlation,cursor))')
        self.origin=origin;self.token=token;self.correlation=correlation
    def merge(self,envelope):
        from cryptography.exceptions import InvalidSignature
        event=envelope['source']
        try:self.source_key.verify(bytes.fromhex(envelope['signature']),b'agentos-fixed-service-receipt/2\0'+canonical(event))
        except (InvalidSignature,ValueError,TypeError):raise ValueError('UNAUTHENTICATED_SOURCE') from None
        source=event['body']['source']
        if (source.get('account'),source.get('generation'),source.get('clientCorrelation'))!=('phase2-scripted','1',self.correlation):raise ValueError('SOURCE_IDENTITY_DENIED')
        cursor=int(event['cursor']);raw=canonical(event)
        old=self.db.execute('SELECT body FROM events WHERE correlation=? AND cursor=?',(self.correlation,cursor)).fetchone()
        if old:
            if old[0]!=raw:raise ValueError('DISPUTED')
            return False
        head=self.head()
        if cursor!=head+1:raise ValueError('SOURCE_CURSOR_GAP')
        used=self.db.execute('SELECT coalesce(sum(length(body)),0) FROM events').fetchone()[0]
        if len(raw)>262144 or used+len(raw)>self.max_spool_bytes:raise ValueError('SPOOL_CAPACITY_EXCEEDED')
        self.db.execute('INSERT INTO events VALUES(?,?,?)',(self.correlation,cursor,raw));self.db.commit();return True
    def head(self):return self.db.execute('SELECT coalesce(max(cursor),0) FROM events WHERE correlation=?',(self.correlation,)).fetchone()[0]
    def poll(self,after=None,drop_after_first=False):
        query=urllib.parse.urlencode(dict(account='phase2-scripted',generation='1',correlation=self.correlation))
        route='/events?'+query
        signature=hmac.new(self.token.encode(),b'agentos-fixed-service-request/2\0'+route.encode()+b'\0',hashlib.sha256).hexdigest()
        request=urllib.request.Request(self.origin+route,headers={'Authorization':'AgentOS-HMAC '+signature,'Last-Event-ID':str(self.head() if after is None else after)})
        if drop_after_first:request.add_header('X-Dev-Drop-Stream','after-first-event')
        # No redirects, retries, proxy or refresh. A disconnect leaves the last
        # committed cursor; reconnect is observation of the original call only.
        class NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self,*args):return None
        opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect())
        accepted=0
        with opener.open(request,timeout=10) as response:
            if response.headers.get_content_type()!='text/event-stream':raise ValueError('INVALID_STREAM')
            while line:=response.readline(262145):
                if len(line)>262144:raise ValueError('FRAME_LIMIT')
                if line.startswith(b'data: '):accepted+=self.merge(parse_strict(line[6:].strip()))
        return accepted
    def close(self):self.db.close()
