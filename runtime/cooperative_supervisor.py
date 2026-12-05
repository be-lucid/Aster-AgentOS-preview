"""Single-owner start transitions; background threads only read original pipes."""
from concurrent.futures import Future
from contextlib import closing
from pathlib import Path
import threading,time,uuid,sqlite3,json,hashlib
from supervisor import Supervisor,body_digest,TERMINAL,C,W,_winapi,pipe,canonical,adapter_v40


class PollingIngress:
    def __init__(self,original):self.original=original
    def __getattr__(self,name):return getattr(self.original,name)
    @property
    def error(self):return self.original.error
    @error.setter
    def error(self,value):self.original.error=value
    def take(self):
        with self.original.ready:
            if not self.original.closed and not self.original.frames:raise BlockingIOError('ORIGINAL_PIPE_PENDING')
            return self.original.take()


class CooperativeSupervisor(Supervisor):
    def __init__(self,*args,**options):
        super().__init__(*args,**options)
        self.owner=threading.get_ident();self.cooperative={}

    def record_backend_exit(self,dispatch,process,profile,receipt):
        # The native backend owns the AppContainer job and writes the private
        # OS receipt. A Python controller thread is never reported as exited.
        if process.poll() is None:raise RuntimeError('SUPERVISOR_BACKEND_STILL_ACTIVE')
        if not (receipt.get('state') in TERMINAL and receipt.get('cleanupComplete') and receipt.get('jobZeroActive')
                and receipt.get('activeProcesses')==0):raise RuntimeError('SUPERVISOR_BACKEND_CLEANUP_UNPROVEN')
        body=dict(dispatch=dispatch,pid=process.pid,instanceNonce=hashlib.sha256(profile.encode()).hexdigest(),
            executable=str(process.args[0]),waitCompleted=True,exitCode=process.returncode,receipt=receipt)
        with closing(sqlite3.connect(self.root/'backend-exits.db')) as db,db:
            db.execute('PRAGMA synchronous=FULL')
            db.execute('CREATE TABLE IF NOT EXISTS backend_exits(dispatch TEXT PRIMARY KEY,body BLOB NOT NULL)')
            raw=canonical(body);db.execute('INSERT OR IGNORE INTO backend_exits VALUES(?,?)',(dispatch,raw))
            if db.execute('SELECT body FROM backend_exits WHERE dispatch=?',(dispatch,)).fetchone()[0]!=raw:
                raise RuntimeError('SUPERVISOR_BACKEND_EXIT_CONFLICT')

    def release_completed(self,dispatch):
        process=self.processes.get(dispatch);profile=self.row(dispatch)[4]
        receipt=super().release_completed(dispatch)
        if process is not None:self.record_backend_exit(dispatch,process,profile,receipt)
        return receipt

    def close(self):
        from supervisor import open_receipt
        owned=[(dispatch,process,self.row(dispatch)[3:5],self.row(dispatch)[2]) for dispatch,process in self.processes.items()]
        super().close()
        for dispatch,process,(_,profile),private in owned:
            with open_receipt(Path(private)/'os-receipt.json') as source:receipt=json.load(source)
            self.record_backend_exit(dispatch,process,profile,receipt)

    def check_owner(self):
        if self.owner!=threading.get_ident():raise RuntimeError('SERVICES_SUPERVISOR_OWNER_REQUIRED')

    def begin_start(self,dispatch,boot,recheck,start_dispatch,*,adapter_binding=None,adapter_profile=None,adapter_context=None,adapter_deadline=None):
        self.check_owner();self._ensure_execution_image()
        fp=body_digest(boot if adapter_binding is None else dict(boot=boot,bindingRef=adapter_binding,profileRef=adapter_profile))
        with self.lock:
            existing=self.db.execute('SELECT prepare_dispatch,fingerprint FROM starts WHERE start_dispatch=?',(start_dispatch,)).fetchone()
            if existing:
                if existing!=(dispatch,fp):raise ValueError('IDEMPOTENCY_CONFLICT')
                return self.observe(dispatch)
            if self.row(dispatch)[1]!='PREPARED':return self.observe(dispatch)
            if not recheck():
                self._stop_internal(dispatch,'denied-before-start');return self.observe(dispatch)
            self.db.execute('INSERT INTO starts VALUES(?,?,?)',(start_dispatch,dispatch,fp))
            self.db.execute("UPDATE dispatches SET state='START_INTENT' WHERE dispatch_id=?",(dispatch,));self.db.commit()
            process=self.processes.get(dispatch)
            if process is None:return dict(state='START_UNKNOWN',jobZeroActive=False)
            self._stage_start_guard(dispatch,process,recheck,start_dispatch,boot)
            self.cooperative[dispatch]=dict(stage='CREATING',boot=boot,recheck=recheck,start=start_dispatch,
                binding=adapter_binding,profile=adapter_profile,context=adapter_context,deadline=adapter_deadline)
            self._send_start(process)
        return self.observe(dispatch)

    def poll_start(self,dispatch):
        self.check_owner();state=self.cooperative.get(dispatch)
        receipt=self.observe(dispatch)
        if state is None:return dict(receipt,handshakeReady=False)
        if receipt['state'] in TERMINAL:return dict(receipt,handshakeReady=False)
        if state['deadline'] is not None and time.monotonic()>=state['deadline']:
            self._stop_internal(dispatch,'original-start-deadline');raise TimeoutError('ORIGINAL_START_DEADLINE')
        if state['stage']=='CREATING' and receipt['state']=='CREATED_SUSPENDED':
            if not state['recheck']():
                self._stop_internal(dispatch,'denied-after-create');return self.observe(dispatch)
            state['created']=receipt
            try:self.resume_original(dispatch,state)
            except BaseException:
                self._stop_internal(dispatch,'original-resume-failed');raise
            return dict(receipt,handshakeReady=False)
        if state['stage']=='RESUMING':
            if receipt['state']!='RUNNING':return dict(receipt,handshakeReady=False)
            state['stage']=state.pop('afterResume')
        if state['stage']=='HELLO':
            if not state['hello'].done():
                if time.monotonic()>=state['helloEnd']:
                    self._stop_internal(dispatch,'original-handshake-deadline');raise TimeoutError('ADAPTER_HANDSHAKE_TIMEOUT')
                return dict(receipt,handshakeReady=False)
            channel=self.adapter_channels[dispatch];process=self.processes[dispatch]
            try:
                self._adapter_lease.identity()
                adapter_v40.hello(state['hello'].result(),state['profile'],self._adapter_digest)
            except BaseException:
                self.stop(dispatch,'adapter-handshake-'+dispatch);raise
            if channel['session'].stopping or time.monotonic()>=state['helloEnd']:
                self._stop_internal(dispatch,'original-handshake-deadline');raise TimeoutError('ADAPTER_HANDSHAKE_TIMEOUT')
            self._adapter_write(process,dict(type='WELCOME',protocolVersion=adapter_v40.VERSION,bindingRef=state['binding'],
                startDispatchRef=state['start'],channelEpoch=channel['session'].epoch,enabledFeatures=[]))
            channel['projection']=state['boot']
            ingress=PollingIngress(adapter_v40.Ingress(channel['session']));channel['ingress']=ingress
            reader=threading.Thread(target=self._read_adapter_output,args=(dispatch,process,ingress),daemon=True)
            channel['reader']=reader;reader.start();state['stage']='READY'
        return dict(state.get('created',receipt),handshakeReady=state['stage']=='READY')

    def resume_original(self,dispatch,state):
        """Transfer only the same private handles, after original PID/CT recheck."""
        created=state['created'];process=self.processes[dispatch]
        left,right=pipe(overlapped=(True,True));control_read,control_write=(_winapi.CreatePipe(None,64) if state['binding'] is not None else (None,None))
        target=_winapi.OpenProcess(0x1040,False,created['pid'])
        try:
            kernel=C.WinDLL('kernel32',use_last_error=True)
            kernel.GetProcessTimes.argtypes=[W.HANDLE,C.POINTER(W.FILETIME),C.POINTER(W.FILETIME),C.POINTER(W.FILETIME),C.POINTER(W.FILETIME)]
            kernel.GetProcessTimes.restype=W.BOOL;stamps=[W.FILETIME() for _ in range(4)]
            if not kernel.GetProcessTimes(target,*[C.byref(t) for t in stamps]) or str((stamps[0].dwHighDateTime<<32)|stamps[0].dwLowDateTime)!=created['creationTime']:
                raise RuntimeError('PROCESS_IDENTITY_CHANGED_BEFORE_HANDLE_TRANSFER')
            handles=[_winapi.DuplicateHandle(_winapi.GetCurrentProcess(),handle,target,0,False,_winapi.DUPLICATE_SAME_ACCESS) for handle in (left,right)]
            if state['binding'] is None:
                self._send_resume(process,dict(state['boot'],selfPipe=[str(h) for h in handles]))
                state.update(stage='RESUMING',afterResume='READY');return
            worker_control=_winapi.DuplicateHandle(_winapi.GetCurrentProcess(),control_read,target,0,False,_winapi.DUPLICATE_SAME_ACCESS)
            packet=dict(adapterLaunch=True,profileRef=state['profile'],selfPipe=[str(h) for h in handles],
                controlHandle=str(worker_control),bindingRef=state['binding'],startDispatchRef=state['start'],**state['context'])
            self.adapter_channels[dispatch]=dict(session=adapter_v40.Session(uuid.uuid4().hex),control=control_write,
                binding=state['binding'],context=state['context']);control_write=None
            self._send_resume(process,packet)
            future=Future()
            def receive():
                try:future.set_result(adapter_v40.frame(process.stdout))
                except BaseException as error:future.set_exception(error)
            state.update(stage='RESUMING',afterResume='HELLO',hello=future,helloEnd=min(time.monotonic()+5,state['deadline'] or float('inf')))
            reader=threading.Thread(target=receive,name='services-original-hello',daemon=True)
            state['helloReader']=reader;reader.start()
        finally:
            _winapi.CloseHandle(target);_winapi.CloseHandle(left);_winapi.CloseHandle(right)
            if control_read is not None:_winapi.CloseHandle(control_read)
            if control_write is not None:_winapi.CloseHandle(control_write)

    def poll_event(self,dispatch):
        self.check_owner()
        try:return self._adapter_event(dispatch)
        except BlockingIOError:return dict(event='pending')
        except (ValueError,OSError,TimeoutError):
            self.stop(dispatch,'adapter-protocol-'+dispatch);raise
