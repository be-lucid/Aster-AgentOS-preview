"""Loopback-only synthetic Service. Rust owns source truth; the facade never reads B.

No HTTP retries, redirects, arbitrary task, or public finish route. Execution is
launched only after Rust returns the first durable acceptance opportunity.
"""
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
import json
import io,time,socket
import os
from pathlib import Path
import subprocess
import threading
import urllib.parse
ROOT=Path(__file__).resolve().parents[1]

class DeadlineReader(io.RawIOBase):
    def __init__(self,connection,seconds=5):
        self.connection=connection;self.deadline=time.monotonic()+seconds;self.header=bytearray();self.headers_done=False
    def readable(self):return True
    def readinto(self,buffer):
        left=self.deadline-time.monotonic()
        if left<=0:raise TimeoutError('REQUEST_DEADLINE')
        self.connection.settimeout(left);size=self.connection.recv_into(buffer)
        if not self.headers_done:
            self.header.extend(buffer[:size]);cut=self.header.find(b'\r\n\r\n')
            if (cut<0 and len(self.header)>8192) or cut>8192:raise ValueError('HEADER_LIMIT')
            if cut>=0:self.headers_done=True;self.header.clear()
        return size

class BoundedHTTPServer(ThreadingHTTPServer):
    daemon_threads=True
    allow_reuse_address=False
    def __init__(self,*args,**kwargs):self.slots=threading.BoundedSemaphore(16);super().__init__(*args,**kwargs)
    def server_bind(self):
        if hasattr(socket,'SO_EXCLUSIVEADDRUSE'):
            self.socket.setsockopt(socket.SOL_SOCKET,socket.SO_EXCLUSIVEADDRUSE,1)
        super().server_bind()
    def process_request(self,request,address):
        if not self.slots.acquire(blocking=False):self.shutdown_request(request);return
        try:super().process_request(request,address)
        except BaseException:self.slots.release();raise
    def process_request_thread(self,request,address):
        try:super().process_request_thread(request,address)
        finally:self.slots.release()
    def handle_error(self,*args):pass

class FixedService:
    def __init__(self,root,token,port=0,report_profile='fixed-report-v1'):
        if report_profile not in {'fixed-report-v1','delivery-inspection-v1'}:raise ValueError('FIXED_REPORT_PROFILE_REQUIRED')
        self.report_profile=report_profile
        self.root=Path(root).absolute()
        if '..' in self.root.parts or not self.root.is_relative_to(ROOT/'evidence'):raise ValueError('SOURCE_ROOT_SCOPE')
        from installation_security import assert_private_ancestry,assert_private_path,assert_secret_path,atomic_write_secret
        parent = self.root
        while not parent.exists():
            parent = parent.parent
        assert_private_ancestry(parent)
        self.root.mkdir(parents=True,exist_ok=True)
        assert_private_ancestry(self.root)
        assert_private_path(self.root, secret=True, include_inherited_children=True)
        import secrets
        sample = self.root / ('.source-inheritance-' + secrets.token_hex(16))
        with sample.open('xb'):
            pass
        try:
            assert_secret_path(sample)
        finally:
            sample.unlink()
        database = self.root/'source.db'
        for name in ('source.db', 'source.db-wal', 'source.db-shm', 'source.db-journal', 'source-stderr.txt'):
            leaf = self.root/name
            if os.path.lexists(leaf):
                assert_secret_path(leaf)
        from source_signer import original_signer
        self.receipt_key,self.source_public_key=original_signer(self.root)
        self.token=token;self.lock=threading.Lock();self.jobs=[];self.errors=[]
        self.image=Path(json.loads((ROOT/'config/engine-profiles/agentscope-image.json').read_text())['image'])
        stderr_path = self.root/'source-stderr.txt'
        if not stderr_path.exists():
            try:atomic_write_secret(stderr_path,b'',create_only=True)
            except FileExistsError:pass
        assert_secret_path(stderr_path)
        with stderr_path.open('ab') as errors:
            self.process=subprocess.Popen([str(ROOT/'target/debug/service-source.exe'),str(database),
                    self.source_public_key,os.path.normcase(str(self.root.resolve()))],stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,stderr=errors,creationflags=subprocess.CREATE_NO_WINDOW)
        # The native store verifies the database and SQLite sidecars before admitting HTTP.
        try:
            self.rpc({'method':'counts'})
        except BaseException:
            self.process.stdin.close()
            self.process.stdout.close()
            self.process.wait(10)
            raise
        owner=self
        class Handler(BaseHTTPRequestHandler):
            def setup(self):
                super().setup();self.rfile.close();self.rfile=io.BufferedReader(DeadlineReader(self.connection))
            def handle(self):
                try:super().handle()
                except (TimeoutError,OSError,ValueError):self.close_connection=True
            def log_message(self,*args):pass
            def do_GET(self):
                if not owner.authenticate(self.headers.get('Authorization'),self.path,b''):return self.respond(403,{'error':'DENIED'})
                route=urllib.parse.urlsplit(self.path)
                if route.path!='/events':return self.respond(404,{'error':'UNSUPPORTED'})
                try:
                    pairs=urllib.parse.parse_qs(route.query,strict_parsing=True)
                    if set(pairs)!={'account','generation','correlation'} or any(len(v)!=1 for v in pairs.values()):raise ValueError('INVALID_QUERY')
                    query={k:v[0] for k,v in pairs.items()};after=self.headers.get('Last-Event-ID','0')
                    owner.rpc({'method':'received','route':'events','request':query})
                    value=owner.rpc(dict(query,method='events',after=after))
                    raw=b''.join(('id: '+e['cursor']+'\ndata: '+json.dumps(owner.sign(e),separators=(',',':'))+'\n\n').encode() for e in value['events'])
                    self.send_response(200);self.send_header('Content-Type','text/event-stream');self.send_header('Content-Length',str(len(raw)));self.end_headers()
                    if self.headers.get('X-Dev-Drop-Stream')=='after-first-event' and raw:
                        self.wfile.write(raw.split(b'\n\n',1)[0]+b'\n\n');self.wfile.flush();self.close_connection=True;return
                    self.wfile.write(raw)
                except (ValueError,KeyError,RuntimeError) as e:return self.respond(409,{'error':str(e)})
            def respond(self,code,value):
                raw=json.dumps(value,separators=(',',':')).encode();self.send_response(code);self.send_header('Content-Type','application/json');self.send_header('Content-Length',str(len(raw)));self.end_headers();self.wfile.write(raw)
            def do_POST(self):
                if self.headers.get('Transfer-Encoding') or len(self.headers.get_all('Content-Length',[]))!=1:return self.respond(400,{'error':'FRAME_LENGTH'})
                try:length=int(self.headers.get('Content-Length','0'))
                except ValueError:return self.respond(400,{'error':'FRAME_LENGTH'})
                if not 0<length<=262144:return self.respond(413,{'error':'FRAME_LIMIT'})
                from sys import path
                if str(ROOT/'clients/python') not in path:path.insert(0,str(ROOT/'clients/python'))
                from agentos_contracts import parse_strict
                try:
                    data=self.rfile.read(length)
                    if not owner.authenticate(self.headers.get('Authorization'),self.path,data):return self.respond(403,{'error':'DENIED'})
                    body=parse_strict(data);route=urllib.parse.urlsplit(self.path).path
                    if not isinstance(body,dict):raise ValueError('INVALID_SERVICE_REQUEST')
                    nonce=body.get('requestNonce');operation=body.get('operation')
                    import re
                    allowed={'/invoke':{'service.invoke.1'},'/cancel':{'service.cancel.1'},'/query':{'service.query.1','service.cancel.query.1'}}
                    if not isinstance(nonce,str) or re.fullmatch(r'[0-9a-f]{64}',nonce) is None or not isinstance(operation,str) or operation not in allowed.get(route,set()):raise ValueError('REQUEST_BINDING_REQUIRED')
                    owner.rpc({'method':'received','route':route[1:],'request':body})
                    del body['requestNonce'],body['operation']
                    if route=='/invoke':
                        value=owner.rpc({'method':'accept','request':body})
                        if value['executeAllowed']:
                            job=threading.Thread(target=owner.execute,args=(body,),daemon=True);owner.jobs.append(job);job.start()
                        if self.headers.get('X-Dev-Drop-Reply')=='1':self.close_connection=True;return
                    elif route in {'/query','/cancel'}:
                        if set(body)!={'account','generation','correlation'}:raise ValueError('INVALID_QUERY')
                        value=owner.rpc(dict(body,method=route[1:]))
                        if self.headers.get('X-Dev-Drop-Reply')=='1':self.close_connection=True;return
                    else:return self.respond(404,{'error':'UNSUPPORTED'})
                    return self.respond(200,owner.sign(value,nonce,operation))
                except (ValueError,KeyError,RuntimeError) as e:return self.respond(422,{'error':str(e)})
        self.server=None
        try:
            self.server=BoundedHTTPServer(('127.0.0.1',port),Handler);self.server.daemon_threads=True
            self.thread=threading.Thread(target=self.server.serve_forever,daemon=True);self.thread.start()
        except BaseException as error:
            failures=[]
            if self.server is not None:
                try:self.server.server_close()
                except BaseException as cleanup:failures.append(cleanup)
            try:self.process.stdin.close()
            except BaseException as cleanup:failures.append(cleanup)
            try:
                try:self.process.wait(10)
                except subprocess.TimeoutExpired:self.process.kill();self.process.wait(10)
            except BaseException as cleanup:failures.append(cleanup)
            try:self.process.stdout.close()
            except BaseException as cleanup:failures.append(cleanup)
            if failures:error.add_note('SOURCE_STARTUP_CLEANUP_INCOMPLETE: '+'; '.join(map(str,failures)))
            raise
        self.origin='http://127.0.0.1:'+str(self.server.server_port)
    def authenticate(self,authorization,route,data):
        expected=hmac.new(self.token.encode(),b'agentos-fixed-service-request/2\0'+route.encode()+b'\0'+data,hashlib.sha256).hexdigest()
        return isinstance(authorization,str) and hmac.compare_digest(authorization,'AgentOS-HMAC '+expected)
    def sign(self,value,nonce=None,operation=None):
        import sys
        if str(ROOT/'clients/python') not in sys.path:sys.path.insert(0,str(ROOT/'clients/python'))
        from agentos_contracts import canonical
        if nonce is None:return {'source':value,'signature':self.receipt_key.sign(b'agentos-fixed-service-receipt/2\0'+canonical(value)).hex()}
        result={'source':value,'requestNonce':nonce,'operation':operation}
        return dict(result,signature=self.receipt_key.sign(b'agentos-fixed-service-receipt/3\0'+canonical(result)).hex())
    def rpc(self,request):
        with self.lock:
            self.process.stdin.write(json.dumps(request,separators=(',',':')).encode()+b'\n');self.process.stdin.flush()
            line=self.process.stdout.readline(262145)
            if not line or len(line)>262144:raise RuntimeError('SOURCE_UNKNOWN')
            result=json.loads(line)
            if 'error' in result:raise RuntimeError(result['error'])
            return result['ok']
    def execute(self,body):
        try:
            # Credentials and arbitrary environment settings do not reach the SDK.
            env={k:v for k,v in os.environ.items() if k.upper() in {'SYSTEMROOT','WINDIR'}}
            result=subprocess.run([str(self.image/'python/python.exe'),'-B',str(ROOT/'runtime/service_sdk_executor.py'),'--profile',self.report_profile],stdin=subprocess.DEVNULL,capture_output=True,timeout=30,env=env,creationflags=subprocess.CREATE_NO_WINDOW)
            if result.returncode:raise RuntimeError('EXECUTOR_FAILED:'+result.stderr.decode(errors='replace')[:1000])
            output=json.loads(result.stdout)
            self.rpc({'method':'finish','account':body['account'],'generation':body['generation'],'correlation':body['clientCorrelation'],'result':output})
        except Exception as error:self.errors.append(str(error))
    def close(self):
        self.server.shutdown();self.server.server_close();self.thread.join(5)
        for job in self.jobs:job.join(35)
        self.process.stdin.close();self.process.wait(10);self.process.stdout.close()
