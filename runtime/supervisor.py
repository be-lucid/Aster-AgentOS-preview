"""Durable owned-worker supervisor. OS receipts are private and never read from worker stdout."""
import ctypes as C
from ctypes import wintypes as W
import hashlib
import json
import os
import msvcrt
from pathlib import Path
import _winapi
import sqlite3
import subprocess
import threading
import time
import uuid
from concurrent.futures import Future
ROOT=Path(__file__).resolve().parents[1]
import sys
sys.path.insert(0,str(ROOT/'clients/python'))
from agentos_contracts import parse_strict,canonical
from v40_2_stop_journal import StopJournal
import adapter_v40
TERMINAL={'EXITED','FAILED','STOPPED_BEFORE_START'}
ADAPTER_PUBLICATION_LOCK=threading.RLock()

def body_digest(value):return hashlib.sha256(json.dumps(value,sort_keys=True,separators=(',',':')).encode()).hexdigest()

def open_receipt(path):
    # Atomic MoveFileEx publication must not be blocked by our own read handle.
    kernel=C.WinDLL('kernel32',use_last_error=True)
    kernel.CreateFileW.argtypes=[W.LPCWSTR,W.DWORD,W.DWORD,C.c_void_p,W.DWORD,W.DWORD,W.HANDLE]
    kernel.CreateFileW.restype=W.HANDLE
    kernel.CloseHandle.argtypes=[W.HANDLE];kernel.CloseHandle.restype=W.BOOL
    handle=kernel.CreateFileW(str(path),0x80000000,7,None,3,0,None)
    if handle==W.HANDLE(-1).value:raise C.WinError(C.get_last_error())
    try:descriptor=msvcrt.open_osfhandle(handle,os.O_RDONLY|os.O_BINARY)
    except BaseException:kernel.CloseHandle(handle);raise
    return os.fdopen(descriptor,'rb')

def pipe(*args,**kwargs):
    # Journal recovery never creates adapter channels. Load the execution-only
    # stdlib event loop helper at the original pipe-creation boundary.
    from asyncio.windows_utils import pipe as create_pipe
    return create_pipe(*args,**kwargs)

class Supervisor:
    def __init__(self,state_dir,image=None,*,recovery_rpc=None,image_lease=None,defer_execution_image=False):
        self.root=Path(state_dir).resolve()
        if not self.root.is_relative_to(ROOT):raise ValueError('state escaped workspace')
        self.root.mkdir(parents=True,exist_ok=True)
        from installation_security import assert_private_path,assert_private_ancestry
        assert_private_ancestry(ROOT)
        for trusted_path in (ROOT,ROOT/'runtime/supervisor.py',ROOT/'.tools/native-worker-backend/supervisor-backend.exe',self.root):
            assert_private_path(trusted_path)
        from capabilities import registered_image
        self.image=Path(image or registered_image()['image'])
        if not any(self.image.resolve().is_relative_to(ROOT/p) for p in ['.tools/native-worker','.tools/agentscope-images']):raise ValueError('image escaped staged root')
        self._image_lease=image_lease;self._execution_image_ready=False;self._adapter_lease=None;self._owns_image_lease=False
        self._execution_image_lock=threading.RLock();self._expected_adapter_identity=None
        if defer_execution_image:
            if image_lease is None or not (self.root/'supervisor.db').is_file():raise ValueError('DEFERRED_IMAGE_RECOVERY_ONLY')
            from adapter_installation import registered_adapter
            engine='agentscope/python' if self.image.resolve().is_relative_to(ROOT/'.tools/agentscope-images') else 'openjiuwen/python'
            spec=registered_adapter(ROOT,engine);self._expected_adapter_identity=spec['digest']
            self.adapter=self.image/spec['relativePath'];self._adapter_digest=spec['digest']
        else:self._ensure_execution_image()
        self.db=None
        try:
            self.db=sqlite3.connect(self.root/'supervisor.db',check_same_thread=False)
            self.db.execute('PRAGMA journal_mode=WAL');self.db.execute('PRAGMA synchronous=FULL')
            self.db.executescript('CREATE TABLE IF NOT EXISTS dispatches(dispatch_id TEXT PRIMARY KEY,fingerprint TEXT NOT NULL,state TEXT NOT NULL,private_dir TEXT NOT NULL,worker_dir TEXT NOT NULL,profile TEXT NOT NULL,receipt TEXT); CREATE TABLE IF NOT EXISTS signals(signal_id TEXT PRIMARY KEY,dispatch_id TEXT NOT NULL,fingerprint TEXT NOT NULL); CREATE TABLE IF NOT EXISTS starts(start_dispatch TEXT PRIMARY KEY,prepare_dispatch TEXT NOT NULL UNIQUE,fingerprint TEXT NOT NULL);')
            self.processes={};self.protocol_errors={};self.lock=threading.RLock()
            self.start_guards={};self.start_guard_readers={};self.prepared_authorities={}
            self.adapter_channels={}
            self.stop_journal = StopJournal(self.root / 'stop-reconciliation.db', canonical)
            self.recovery_rpc = recovery_rpc
            self.startup_recovery = {}
            if recovery_rpc is not None:self.startup_recovery = self.recover_stops()
        except BaseException as start_error:
            for resource in (self.db,self._adapter_lease,self._image_lease if self._owns_image_lease else None):
                if resource is not None:
                    try:resource.close()
                    except BaseException as cleanup_error:start_error.add_note('Constructor cleanup failed: '+type(cleanup_error).__name__)
            raise

    def _execution_sources(self):
        sources=[ROOT/'runtime/worker_boot.py',ROOT/'runtime/worker_boundary_probes.py',ROOT/'clients/python/agentos_contracts.py',ROOT/'runtime/adapter_v40.py']
        if (ROOT/'runtime/worker_startup_timing.py').is_file():sources.append(ROOT/'runtime/worker_startup_timing.py')
        if (ROOT/'runtime/worker_tempdir.py').is_file():sources.append(ROOT/'runtime/worker_tempdir.py')
        if self.image.resolve().is_relative_to(ROOT/'.tools/agentscope-images'):sources.extend([ROOT/'runtime/agentscope_worker.py',ROOT/'runtime/delivery_agents.py',ROOT/'runtime/agentscope_original_disposition.py'])
        else:sources.extend([ROOT/'runtime/delivery_workflow.py',ROOT/'runtime/purchase_workflow.py'])
        return sources

    def _ensure_execution_image(self):
        with self._execution_image_lock:
            if self._execution_image_ready:return
            from capabilities import registered_image
            from supervisor_image_verification import verified_image_identity
            from adapter_installation import registered_adapter,acquire_adapter
            from image_lease import VerifiedImageLease
            engine='agentscope/python' if self.image.resolve().is_relative_to(ROOT/'.tools/agentscope-images') else 'openjiuwen/python'
            manifest=registered_image(engine);spec=registered_adapter(ROOT,engine)
            if self._image_lease is None:
                self._image_lease=VerifiedImageLease(self.image,{row['path']:row['sha256'] for row in manifest['files']})
                self._owns_image_lease=True
            try:
                checked_identity=verified_image_identity(self.image,manifest,self._image_lease)
                if self._expected_adapter_identity is not None and spec['digest']!=self._expected_adapter_identity:raise ValueError('ADAPTER_SOURCE_CHANGED')
                self._adapter_lease=acquire_adapter(self.image,spec)
            except BaseException:
                if self._owns_image_lease:
                    self._image_lease.close();self._image_lease=None;self._owns_image_lease=False
                raise
            self.adapter=self.image/spec['relativePath'];self._adapter_digest=spec['digest']
            self.verified_image_identity=checked_identity
            self._execution_image_ready=True

    def recover_stops(self):
        if self.recovery_rpc is None:
            return {}
        owner = getattr(self.recovery_rpc, '__self__', None)
        return self.stop_journal.recover_pending(
            getattr(owner, 'stop_rpc', self.recovery_rpc),
            lookup=getattr(owner, 'stop_result', None),
        )

    def submit_stop_observation(self, rpc, dispatch, role, command, witnesses=None):
        if command["payloadType"] not in {"SetRunMode", "ObserveRun"}:
            raise ValueError("Expected a stop or terminal observation")
        request = command["requestId"]
        owner = getattr(rpc, '__self__', None)
        with self.stop_journal.lock:
            self.stop_journal.stage(dispatch, role, command, witnesses)
            previous = self.stop_journal.receipt(dispatch, request)
            if previous is not None:
                return previous
            return self.stop_journal.recover(
                getattr(owner, 'stop_rpc', rpc), dispatch,
                lookup=getattr(owner, 'stop_result', None), only=request,
            )[request]
    def row(self,dispatch):
        row=self.db.execute('SELECT fingerprint,state,private_dir,worker_dir,profile,receipt FROM dispatches WHERE dispatch_id=?',(dispatch,)).fetchone()
        if not row:raise KeyError('unknown dispatch')
        return row
    def _previous_observation(self,state,old):
        if old:
            receipt=json.loads(old)
            if state in {'START_INTENT','START_UNKNOWN','CREATED_SUSPENDED','RUNNING'} and receipt['state'] in {'PREPARING','PREPARED'}:
                return dict(receipt,state='START_UNKNOWN',jobZeroActive=False)
            return receipt
        return {'state':'START_UNKNOWN' if state=='START_INTENT' else state,'jobZeroActive':False}
    def observe(self,dispatch):
        with self.lock:
            fp,state,private,work,profile,old=self.row(dispatch)
            path=Path(private)/'os-receipt.json'
            if path.exists():
                try:
                    with open_receipt(path) as stream:body=stream.read(16385)
                    if len(body)>16384:raise ValueError('OS_RECEIPT_LIMIT')
                    receipt=parse_strict(body)
                except (PermissionError,FileNotFoundError):
                    # Atomic Win32 replacement can briefly hold an exclusive metadata lock.
                    # Keep the last durable observation; never invent zero/cleanup success.
                    return self._previous_observation(state,old)
                # Private C backend is the sole writer; worker stdout is never a receipt.
                state=receipt['state']
                if self.row(dispatch)[1] in {'START_INTENT','START_UNKNOWN','CREATED_SUSPENDED','RUNNING'} and state in {'PREPARING','PREPARED'}:
                    state='START_UNKNOWN';receipt=dict(receipt,state=state,jobZeroActive=False)
                self.db.execute('UPDATE dispatches SET state=?,receipt=? WHERE dispatch_id=?',(state,json.dumps(receipt),dispatch));self.db.commit()
                return receipt
            return self._previous_observation(state,old)
    def wait_state(self,dispatch,states,seconds=20):
        deadline=time.monotonic()+seconds
        while time.monotonic()<deadline:
            r=self.observe(dispatch)
            if r['state'] in states:return r
            process = self.processes.get(dispatch)
            if process is not None and process.poll() is not None and states == {'PREPARED','FAILED'}:
                # Recheck the receipt after polling so a final atomic publication wins.
                r = self.observe(dispatch)
                if r['state'] in states:return r
                raise RuntimeError(f'PREPARE_BACKEND_EXIT_NO_WITNESS:{process.returncode}')
            time.sleep(.01)
        raise TimeoutError('supervisor state deadline')
    def wait_job_zero(self,dispatch,seconds=20):
        deadline=time.monotonic()+seconds
        while time.monotonic()<deadline:
            receipt=self.observe(dispatch)
            if receipt.get('jobZeroActive') is True and receipt.get('activeProcesses')==0:return receipt
            time.sleep(.01)
        raise TimeoutError('supervisor job-zero deadline')
    def wait_cleanup(self,dispatch,seconds=20):
        deadline=time.monotonic()+seconds
        while time.monotonic()<deadline:
            receipt=self.observe(dispatch)
            if receipt.get('state') in TERMINAL and receipt.get('jobZeroActive') is True and receipt.get('activeProcesses')==0 and receipt.get('cleanupComplete') is True:return receipt
            time.sleep(.01)
        raise TimeoutError('supervisor cleanup-complete deadline')
    def _begin_prepare(self,dispatch,manifest,authority_db):
        self._ensure_execution_image()
        fp=body_digest(manifest)
        with self.lock:
            old=self.db.execute('SELECT fingerprint FROM dispatches WHERE dispatch_id=?',(dispatch,)).fetchone()
            if old:
                if old[0]!=fp:raise ValueError('IDEMPOTENCY_CONFLICT')
                return self.observe(dispatch),False
            nonce=uuid.uuid4().hex;private=self.root/nonce/'private';work=self.root/nonce/'worker'
            private.mkdir(parents=True);work.mkdir()
            profile='AgentOS.V38.D4.'+nonce
            self.db.execute('INSERT INTO dispatches VALUES(?,?,?,?,?,?,NULL)',(dispatch,fp,'PREPARE_INTENT',str(private),str(work),profile));self.db.commit()
            # New private directory keeps backend receipts and stop controls outside worker ACLs.
            self.prepared_authorities[dispatch]=(str(Path(authority_db).resolve()),manifest.get('binding'))
            command=[str(ROOT/'.tools/native-worker-backend/supervisor-backend.exe'),profile,str(ROOT),str(self.image),str(self.adapter/'worker_boot.py'),str(work),str(private/'os-receipt.json'),str(private/'stop'),str(os.getpid()),str(Path(authority_db).resolve()),manifest.get('binding',''),dispatch]
            clean={k:v for k,v in os.environ.items() if k.upper() in {'SYSTEMROOT','WINDIR','PATH'}}
            clean['PATH']=str(ROOT/'.tools/gcc-runtime/ucrt64/bin')+';'+clean.get('PATH','')
            with (private/'backend-stderr.txt').open('wb') as backend_stderr:
                p=subprocess.Popen(command,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=backend_stderr,env=clean,creationflags=subprocess.CREATE_NO_WINDOW)
            self.processes[dispatch]=p
        return self.observe(dispatch),True
    def begin_prepare(self,dispatch,manifest,authority_db):
        """Persist/launch once; the owner retains its original phase deadline."""
        return self._begin_prepare(dispatch,manifest,authority_db)[0]
    def poll_prepare(self,dispatch):
        """One original OS observation, without sleeping or opening a new job."""
        receipt=self.observe(dispatch)
        if receipt['state'] not in {'PREPARED','FAILED'}:
            process=self.processes.get(dispatch)
            if process is not None and process.poll() is not None:
                receipt=self.observe(dispatch)
                if receipt['state'] not in {'PREPARED','FAILED'}:
                    raise RuntimeError(f'PREPARE_BACKEND_EXIT_NO_WITNESS:{process.returncode}')
        return receipt
    def prepare(self,dispatch,manifest,authority_db):
        receipt,created=self._begin_prepare(dispatch,manifest,authority_db)
        if not created:return receipt
        receipt=self.wait_state(dispatch,{'PREPARED','FAILED'},60)
        if receipt['state']!='PREPARED':raise RuntimeError('PREPARE_FAILED:'+json.dumps(receipt))
        return receipt
    def start(self,dispatch,boot,recheck,start_dispatch=None,*,adapter_binding=None,adapter_profile=None,adapter_deadline=None,adapter_context=None):
        self._ensure_execution_image()
        phase_deadline=min(time.monotonic()+20,adapter_deadline or float('inf'))
        with self.lock:
            start_dispatch=start_dispatch or dispatch
            fp=body_digest(boot if adapter_binding is None else {
                'boot':boot,'bindingRef':adapter_binding,'profileRef':adapter_profile})
            existing=self.db.execute('SELECT prepare_dispatch,fingerprint FROM starts WHERE start_dispatch=?',(start_dispatch,)).fetchone()
            if existing:
                if existing!=(dispatch,fp):raise ValueError('IDEMPOTENCY_CONFLICT')
                return self.observe(dispatch)
            _,state,private,work,profile,_=self.row(dispatch)
            if state!='PREPARED':return self.observe(dispatch)
            if not recheck():
                self._stop_internal(dispatch,'denied-before-start')
                return self.wait_state(dispatch,TERMINAL)
            self.db.execute('INSERT INTO starts VALUES(?,?,?)',(start_dispatch,dispatch,fp))
            self.db.execute("UPDATE dispatches SET state='START_INTENT' WHERE dispatch_id=?",(dispatch,));self.db.commit()
            p=self.processes.get(dispatch)
            if p is None:return {'state':'START_UNKNOWN','jobZeroActive':False}
            self._stage_start_guard(dispatch,p,recheck,start_dispatch,boot)
            self._send_start(p)
        created=self.wait_state(dispatch,{'CREATED_SUSPENDED',*TERMINAL},max(0,phase_deadline-time.monotonic()))
        if created['state']!='CREATED_SUSPENDED':return created
        if not recheck():
            self._stop_internal(dispatch,'denied-after-create')
            return self.wait_state(dispatch,TERMINAL)
        # Duplicate only private named-pipe ends. No network socket enters the worker.
        left,right=pipe(overlapped=(True,True))
        control_read,control_write = (_winapi.CreatePipe(None, 64) if adapter_binding is not None else (None,None))
        target=_winapi.OpenProcess(0x1040,False,created['pid'])
        try:
            kernel=C.WinDLL('kernel32',use_last_error=True)
            kernel.GetProcessTimes.argtypes=[W.HANDLE,C.POINTER(W.FILETIME),C.POINTER(W.FILETIME),C.POINTER(W.FILETIME),C.POINTER(W.FILETIME)]
            kernel.GetProcessTimes.restype=W.BOOL
            stamps=[W.FILETIME() for _ in range(4)]
            if not kernel.GetProcessTimes(target,*[C.byref(t) for t in stamps]) or str((stamps[0].dwHighDateTime<<32)|stamps[0].dwLowDateTime)!=created['creationTime']:
                raise RuntimeError('PROCESS_IDENTITY_CHANGED_BEFORE_HANDLE_TRANSFER')
            handles=[_winapi.DuplicateHandle(_winapi.GetCurrentProcess(),h,target,0,False,_winapi.DUPLICATE_SAME_ACCESS) for h in [left,right]]
            if adapter_binding is None:
                packet=dict(boot,selfPipe=[str(h) for h in handles])
            else:
                worker_control = _winapi.DuplicateHandle(_winapi.GetCurrentProcess(),control_read,target,0,False,_winapi.DUPLICATE_SAME_ACCESS)
                packet={'adapterLaunch':True,'profileRef':adapter_profile,'selfPipe':[str(h) for h in handles],
                        'controlHandle':str(worker_control),'bindingRef':adapter_binding,'startDispatchRef':start_dispatch,
                        **adapter_context}
                self.adapter_channels[dispatch] = {'session':adapter_v40.Session(uuid.uuid4().hex),'control':control_write,'binding':adapter_binding,
                    'context':adapter_context}
                control_write = None
            self._send_resume(p,packet)
            # A sent RESUME is not an OS acknowledgement. In particular, do
            # not let B record RUNNING before the native guard checks INTENT.
            try:
                resumed=self.wait_state(dispatch,{'RUNNING',*TERMINAL},max(0,phase_deadline-time.monotonic()))
            except BaseException:
                self._stop_internal(dispatch,'original-resume-ack-failed');raise
            if resumed['state']!='RUNNING':return resumed
            if adapter_binding is not None:
                try:
                    self._adapter_handshake(dispatch,boot,adapter_binding,start_dispatch,adapter_profile,adapter_deadline)
                except (ValueError, OSError, EOFError, TimeoutError):
                    self.stop(dispatch,'adapter-handshake-'+dispatch)
                    self.wait_cleanup(dispatch)
                    raise
            return created
        finally:
            _winapi.CloseHandle(target);_winapi.CloseHandle(left);_winapi.CloseHandle(right)
            if control_read is not None:_winapi.CloseHandle(control_read)
            if control_write is not None:_winapi.CloseHandle(control_write)

    def _adapter_handshake(self, dispatch, boot, binding, start, profile, deadline):
        channel = self.adapter_channels[dispatch]
        future = Future()
        process = self.processes[dispatch]
        def receive():
            try:
                future.set_result(adapter_v40.frame(process.stdout))
            except Exception as error:
                future.set_exception(error)
        threading.Thread(target=receive,daemon=True).start()
        end = time.monotonic() + 5
        if deadline is not None:
            end = min(end,deadline)
        def remaining():
            return max(0,end-time.monotonic())
        self._adapter_lease.identity()
        adapter_v40.hello(future.result(timeout=remaining()),profile,self._adapter_digest)
        if channel['session'].stopping or remaining()==0:raise TimeoutError('ADAPTER_HANDSHAKE_TIMEOUT')
        epoch=channel['session'].epoch
        self._adapter_write(process,{"type":"WELCOME","protocolVersion":adapter_v40.VERSION,
            "bindingRef":binding,"startDispatchRef":start,"channelEpoch":epoch,"enabledFeatures":[]})
        channel['projection']=boot
        ingress=adapter_v40.Ingress(channel['session'])
        channel['ingress']=ingress
        reader=threading.Thread(target=self._read_adapter_output,args=(dispatch,process,ingress),daemon=True)
        channel['reader']=reader
        reader.start()

    def _read_adapter_output(self,dispatch,process,ingress):
        error=None
        try:
            while True:
                ingress.receive(adapter_v40.frame(process.stdout))
        except EOFError:
            pass
        except (ValueError,UnicodeError,OSError,RecursionError) as fault:
            if not ingress.session.stopping:
                error=fault
                # Publish the fault before Stop wakes a caller waiting for input.
                with ingress.ready:
                    ingress.error=error
                self.stop(dispatch,'adapter-ingress-'+dispatch)
            # Keep draining the pipe through backend termination. The Worker
            # can still have buffered output after Stop is durably recorded.
            try:
                while process.stdout.read(8192):
                    pass
            except OSError:
                pass
        finally:
            ingress.finish(error)

    def authorize_projection(self,dispatch,recheck):
        with self.lock:
            channel=self.adapter_channels[dispatch]
            if channel['session'].stopping:raise ValueError('ADAPTER_STOPPING')
            channel['projectionRecheck']=recheck

    @staticmethod
    def _adapter_write(process, value):
        process.stdin.write(adapter_v40.packet(value))
        process.stdin.flush()
    def _send_start(self,process):
        process.stdin.write(b'START\n'+self._guard_frame(process));process.stdin.flush()
    def _send_resume(self,process,packet):
        process.stdin.write(b'RESUME\n'+self._guard_frame(process)+canonical(packet)+b'\n');process.stdin.flush()
    def _guard_frame(self,process):
        guard=self.start_guards.get(process.pid)
        reader=getattr(self,'start_guard_readers',{}).get(process.pid)
        if reader is not None:
            current=reader()
            # Only current evidence may change. Original authority, token,
            # identity and boot bytes remain bound to the first staged scope.
            def scope(value):
                envelope=value['envelope'];request=envelope['request']
                return (value['configuration'],value['database'],request['token'],request['method'],request['args'],envelope['boot'])
            if scope(current)!=scope(guard):raise ValueError('START_GUARD_ORIGINAL_LAUNCH')
            guard=current
        if guard is None:raise ValueError('START_GUARD_REQUIRED')
        path=guard['configuration']
        if any(c in path for c in ('\r','\n','\0','"')):raise ValueError('START_GUARD_CONFIGURATION')
        frame=canonical(guard['envelope'])
        if len(frame)>256*1024:raise ValueError('START_GUARD_LIMIT')
        return path.encode('utf-8')+b'\n'+frame+b'\n'
    def _stage_start_guard(self,dispatch,process,recheck,start,boot):
        from copy import deepcopy
        guard=getattr(recheck,'start_guard',None);reader=guard if callable(guard) else None
        if reader is not None:guard=reader()
        if not isinstance(guard,dict):raise ValueError('START_GUARD_REQUIRED')
        database,binding=self.prepared_authorities.get(dispatch,(None,None))
        if not binding or database!=guard.get('database'):raise ValueError('START_GUARD_AUTHORITY')
        envelope=guard.get('envelope',{});request=envelope.get('request',{})
        if request.get('args')!=dict(binding=binding,dispatch=start) or request.get('method')!='recheck' or envelope.get('boot')!=boot:
            raise ValueError('START_GUARD_ORIGINAL_LAUNCH')
        self.start_guards[process.pid]=deepcopy(guard)
        if reader is not None:
            if not hasattr(self,'start_guard_readers'):self.start_guard_readers={}
            self.start_guard_readers[process.pid]=reader
    def _stop_internal(self,dispatch,reason):
        with self.lock:
            old=self.db.execute('SELECT fingerprint FROM signals WHERE signal_id=?',(reason,)).fetchone()
            fingerprint=body_digest({'dispatch':dispatch,'mode':'STOP'})
            signal=reason if old is not None and old[0]==fingerprint else reason+'-'+dispatch
            return self.stop(dispatch,signal)
    def stop(self,dispatch,signal_id):
        with self.lock:
            _,_,private,_,_,_=self.row(dispatch);fp=body_digest({'dispatch':dispatch,'mode':'STOP'})
            old=self.db.execute('SELECT fingerprint FROM signals WHERE signal_id=?',(signal_id,)).fetchone()
            if old and old[0]!=fp:raise ValueError('IDEMPOTENCY_CONFLICT')
            self.db.execute('INSERT OR IGNORE INTO signals VALUES(?,?,?)',(signal_id,dispatch,fp));self.db.commit()
            Path(private,'stop').write_text('STOP',encoding='ascii')
            channel=self.adapter_channels.get(dispatch)
            if channel is not None:
                session=channel['session']
                session.control(signal_id)
                session.stopping=True
                if 'ingress' in channel:channel['ingress'].finish()
                # EOF is an advisory control signal. The private stop file drives
                # the trusted backend even when the Worker never reads this pipe.
                if channel['control'] is not None:
                    _winapi.CloseHandle(channel['control'])
                    channel['control']=None
    def read_event(self,dispatch):
        if dispatch in self.adapter_channels:
            try:
                return self._adapter_event(dispatch)
            except (ValueError, OSError, TimeoutError):
                if not self.adapter_channels[dispatch]['session'].stopping:
                    self.stop(dispatch,'adapter-protocol-'+dispatch)
                raise
        line=self.processes[dispatch].stdout.readline(256*1024+1)
        if not line:return None
        if len(line)>256*1024:raise ValueError('FRAME_LIMIT')
        try:
            event=parse_strict(line)
            if not isinstance(event,dict) or not isinstance(event.get('event'),str):raise ValueError('NATIVE_EVENT_SHAPE')
            return event
        except (ValueError,UnicodeError) as error:
            private=Path(self.row(dispatch)[2]);path=private/'worker-protocol-error.bin'
            path.write_bytes(line[:16384]);self.protocol_errors[dispatch]=path
            raise ValueError('NATIVE_PROTOCOL_ERROR:'+repr(line[:120])) from error

    def _adapter_event(self, dispatch):
        channel=self.adapter_channels[dispatch]
        session=channel['session']
        while True:
            row=channel['ingress'].take()
            if row is None:
                return None
            event_fields={
                'booted':'event pid loop environmentKeys credentialInherited',
                'native-loaded':'event sources'+(' engineNamespace' if 'engineNamespace' in row else ''),
                'finished':'event result nativeSession authority',
                'interrupted':'event nativeSession resumeAcrossProcess checkpointFormat',
                'worker-error':'event errorType error',
                'context-loaded':'event materials',
            }
            if row.get('type') is None and isinstance(row.get('event'),str) and row['event'] in event_fields:
                adapter_v40.exact(row,event_fields[row['event']])
                return row
            call,operation,body=adapter_v40.request(row,session.epoch)
            session.admit(row)
            if operation=='Project':
                if body!=channel['context'] or call!='boot' or 'projection' not in channel or 'projectionRecheck' not in channel:
                    raise ValueError('ADAPTER_PROJECT_DENIED')
                try:
                    allowed=channel['projectionRecheck']()
                except (RuntimeError,OSError) as error:
                    raise ValueError('ADAPTER_PROJECT_DENIED') from error
                if not allowed or session.stopping:
                    raise ValueError('ADAPTER_PROJECT_DENIED')
                self.respond(dispatch,{'call':call,'result':channel['projection']})
                continue
            if operation=='Propose':
                if set(body)=={'riskModelStep','parameters'} and isinstance(body['riskModelStep'],dict) and isinstance(body['parameters'],dict):
                    return {'event':'adapter-request','call':call,'operation':'RiskModel','request':body}
                if set(body)=={'riskStep'} and isinstance(body['riskStep'],dict):
                    return {'event':'adapter-request','call':call,'operation':'RiskInventory','request':body['riskStep']}
                if 'proposalId' in body:
                    contract,parameters,proposal,evidence=adapter_v40.proposal(body,channel['binding'])
                    kind={'native.read.1':'READ','native.search.1':'SEARCH','native.model.1':'MODEL'}.get(contract)
                    if kind is None or evidence:
                        raise ValueError('ADAPTER_OPERATION_UNSUPPORTED')
                    return {'event':'request','call':call,'kind':kind,'request':parameters,'operationProposal':proposal}
                if (set(body) not in ({'kind','parameters'},{'kind','parameters','operationProposal'})
                        or not isinstance(body['kind'],str) or not isinstance(body['parameters'],dict)
                        or ('operationProposal' in body and not isinstance(body['operationProposal'],dict))):
                    raise ValueError('ADAPTER_OPERATION_FIELDS')
                event={'event':'request','call':call,'kind':body['kind'],'request':body['parameters']}
                if 'operationProposal' in body:
                    event['operationProposal']=body['operationProposal']
                return event
            if operation in {'Reconcile','QueryOriginal','ContributeCandidate','OriginalDisposition'}:
                return {'event':'adapter-request','call':call,'operation':operation,'request':body}
            raise ValueError('ADAPTER_OPERATION_UNSUPPORTED')
    def respond(self,dispatch,value):
        if dispatch in self.adapter_channels:
            channel=self.adapter_channels[dispatch]
            session=channel['session']
            call=session.pending
            if session.stopping or call is None or value['call']!=call:
                raise ValueError('ADAPTER_RESPONSE_IDENTITY')
            session.responding=True
            try:
                self._adapter_write(self.processes[dispatch],adapter_v40.response(
                    call,session.epoch,value.get('result'),status=value.get('status','OBSERVED'),
                    reason=value.get('reasonCode'),original=value.get('originalRef')))
            except (ValueError,TypeError,OSError):
                self.stop(dispatch,'adapter-response-'+dispatch)
                raise
            session.complete(call)
            return
        data=canonical(value)
        if len(data)>256*1024:raise ValueError('FRAME_LIMIT')
        p=self.processes[dispatch];p.stdin.write(data+b'\n');p.stdin.flush()
    def release_completed(self,dispatch):
        receipt=self.observe(dispatch)
        if receipt.get('state') not in TERMINAL or not receipt.get('jobZeroActive') or not receipt.get('cleanupComplete'):raise RuntimeError('OWNED_JOB_NOT_FULLY_CLEANED')
        process=self.processes.get(dispatch)
        if process is None:return receipt
        process.wait(timeout=5)
        channel=self.adapter_channels.pop(dispatch,None)
        if channel and 'reader' in channel:channel['reader'].join(timeout=5)
        if process.stdin:process.stdin.close()
        if process.stdout:process.stdout.close()
        del self.processes[dispatch]
        self.start_guards.pop(process.pid,None);getattr(self,'start_guard_readers',{}).pop(process.pid,None);self.prepared_authorities.pop(dispatch,None)
        if channel and channel['control'] is not None:_winapi.CloseHandle(channel['control'])
        return receipt
    def close(self):
        for dispatch,p in list(self.processes.items()):
            self.stop(dispatch,'supervisor-close-'+dispatch)
            try:p.wait(timeout=20)
            except subprocess.TimeoutExpired:p.kill();p.wait(timeout=5)
            channel=self.adapter_channels.pop(dispatch,None)
            if channel and 'reader' in channel:channel['reader'].join(timeout=5)
            if p.stdin:p.stdin.close()
            if p.stdout:
                path=self.protocol_errors.get(dispatch)
                if path:
                    with path.open('ab') as stream:stream.write(p.stdout.read(16384))
                p.stdout.close()
        self.start_guards.clear();self.start_guard_readers.clear();self.prepared_authorities.clear()
        if self._adapter_lease is not None or self._owns_image_lease:
            for dispatch in self.processes:
                receipt=self.observe(dispatch)
                if not (receipt.get('cleanupComplete') and receipt.get('jobZeroActive') and receipt.get('activeProcesses')==0):
                    raise RuntimeError('IMAGE_LEASE_ORIGINAL_JOB_EXIT_REQUIRED')
        if self._adapter_lease is not None:self._adapter_lease.close()
        if self._owns_image_lease:self._image_lease.close()
        self.db.close()
