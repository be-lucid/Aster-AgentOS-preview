"""Private live-parent duplication of independently verified, deny-write file objects.

Nothing here restores handles from a PID, a disk descriptor or a prior parent.
The launching parent owns the original Popen process handles and the cache is
memory-only. Fresh children still validate all final paths and the namespace.
"""
import ctypes as C
from ctypes import wintypes as W
import hashlib,json,os,secrets,sys,threading,time
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
from kernel_client import canonical

def digest(v):return hashlib.sha256(canonical(v)).hexdigest()
def api():
    k=C.WinDLL('kernel32',use_last_error=True)
    k.DuplicateHandle.argtypes=[W.HANDLE,W.HANDLE,W.HANDLE,C.POINTER(W.HANDLE),W.DWORD,W.BOOL,W.DWORD];k.DuplicateHandle.restype=W.BOOL
    k.GetCurrentProcess.restype=W.HANDLE;k.CloseHandle.argtypes=[W.HANDLE]
    k.GetFinalPathNameByHandleW.argtypes=[W.HANDLE,W.LPWSTR,W.DWORD,W.DWORD];k.GetFinalPathNameByHandleW.restype=W.DWORD
    k.CreateFileW.argtypes=[W.LPCWSTR,W.DWORD,W.DWORD,C.c_void_p,W.DWORD,W.DWORD,W.HANDLE];k.CreateFileW.restype=W.HANDLE
    return k
def duplicate(k,source,handle,target):
    result=W.HANDLE()
    if not k.DuplicateHandle(source,handle,target,C.byref(result),0,False,2):raise C.WinError(C.get_last_error())
    return result.value

def close_remote(k,target,handle):
    local=W.HANDLE()
    if k.DuplicateHandle(target,handle,k.GetCurrentProcess(),C.byref(local),0,False,3):k.CloseHandle(local)

def path_case(value):
    # The common SDK path is ASCII. Preserve the exact Win32 invariant case
    # mapping for every non-ASCII name through ntpath's original OS routine.
    if os.name=='nt' and value.isascii():return value.replace('/','\\').lower()
    return os.path.normcase(value)

def validate_handles(k,image,expected,handles,*,native_scope=None):
    if native_scope is not None:return native_scope.paths(handles,expected)
    if len(handles)!=len(expected) or len(set(handles))!=len(handles):raise RuntimeError('IMAGE_CONTINUITY_HANDLE_SCOPE')
    root=path_case(str(Path(image).resolve()));actual=set();buffer=C.create_unicode_buffer(32768)
    def final(handle,flags):
        size=k.GetFinalPathNameByHandleW(handle,buffer,len(buffer),flags)
        if size==0 or size>=len(buffer):raise RuntimeError('IMAGE_CONTINUITY_FINAL_PATH')
        value=buffer.value
        if value.startswith('\\\\?\\UNC\\'):value='\\\\'+value[8:]
        elif value.startswith('\\\\?\\'):value=value[4:]
        return path_case(value)
    directory=k.CreateFileW(str(Path(image).resolve()),0x80,1,None,3,0x02000000,None)
    if directory==W.HANDLE(-1).value:raise C.WinError(C.get_last_error())
    try:
        # Bind the current DOS namespace to this exact opened directory, then
        # retain the NT volume identity for every normalized file-object path.
        if final(directory,0)!=root:raise RuntimeError('IMAGE_CONTINUITY_FINAL_PATH')
        prefix=final(directory,2)+'\\'
        for handle in handles:
            if type(handle) is not int or handle<=0:raise RuntimeError('IMAGE_CONTINUITY_HANDLE_SCOPE')
            value=final(handle,2)
            if not value.startswith(prefix):raise RuntimeError('IMAGE_CONTINUITY_FINAL_PATH')
            actual.add(value[len(prefix):].replace('\\','/'))
    finally:k.CloseHandle(directory)
    if actual!={path_case(v).replace('\\','/') for v in expected}:raise RuntimeError('IMAGE_CONTINUITY_FILE_SET')
def graph(candidate):
    install=Path(candidate['root']).resolve();result={}
    for relative in candidate['images'].values():
        image=(install/relative).resolve()
        if not image.is_relative_to(install/'.tools'):raise RuntimeError('IMAGE_CONTINUITY_IMAGE_SCOPE')
        expected={n[len(relative)+1:]:h for n,h in candidate['files'].items() if n.startswith(relative+'/')}
        if not expected:raise RuntimeError('IMAGE_CONTINUITY_EMPTY')
        result[str(image)]=expected
    return result

class LiveImageLeaseCache:
    def __init__(self,candidate):self.candidate=candidate;self.expected=graph(candidate);self.leases=None;self.kernel=api()
    def _state_lock(self):
        if not hasattr(self,'_continuity_lock'):self._continuity_lock=threading.RLock()
        return self._continuity_lock
    def _fingerprint(self):
        return tuple((image,tuple(handles),tuple(self.expected[image].items())) for image,handles in self.leases.items())
    def _native(self,image):return getattr(getattr(self,'originals',{}).get(image),'native_scope',None)
    def prepare(self):
        """No child or authority is created; validate only held original objects."""
        with self._state_lock():
            if self.leases is None:raise RuntimeError('IMAGE_CONTINUITY_PREPARATION_REQUIRES_ORIGINALS')
            self._prepared=None
            with ThreadPoolExecutor(max_workers=2) as pool:
                list(pool.map(lambda item:validate_handles(self.kernel,item[0],self.expected[item[0]],item[1],**({'native_scope':self._native(item[0])} if self._native(item[0]) is not None else {})),self.leases.items()))
            self._prepared=self._fingerprint()
            return True
    def borrow(self,child):
        with self._state_lock():return self._borrow(child)
    def _borrow(self,child):
        if self.leases is None:
            # This parent independently verifies every byte and acquires its
            # own deny-write/delete handles. No child boolean or disk cache
            # can establish content authority.
            from controller_recovery import acquire_image_leases
            originals=acquire_image_leases(Path(self.candidate['root']),self.candidate)
            self.leases={image:lease.files for image,lease in originals.items()}
            self.originals=originals
        k=self.kernel;prepared=getattr(self,'_prepared',None);self._prepared=None;created=[]
        if prepared is not None and prepared!=self._fingerprint():raise RuntimeError('IMAGE_CONTINUITY_PREPARATION_CHANGED')
        def borrow_image(item):
            image,handles=item
            if prepared is None:validate_handles(k,image,self.expected[image],handles,**({'native_scope':self._native(image)} if self._native(image) is not None else {}))
            # These handles belong to this exact newly created Popen, even if
            # it exits before receiving the reply; Windows closes them on exit.
            copies=[]
            native=self._native(image)
            if native is not None and getattr(getattr(native,'backend',None),'duplicate_available',False):
                copies=native.duplicate_handles(int(child._handle),handles,self.expected[image]);created.extend(copies)
            else:
                for handle in handles:
                    copied=duplicate(k,k.GetCurrentProcess(),handle,int(child._handle));created.append(copied);copies.append(copied)
            return image,dict(handles=copies,expectedDigest=digest(self.expected[image]),contentVerified=True)
        try:
            with ThreadPoolExecutor(max_workers=2) as pool:result=dict(pool.map(borrow_image,self.leases.items()))
        except BaseException:
            for handle in created:close_remote(k,int(child._handle),handle)
            raise
        return dict(state='LIVE_ORIGINAL_FILE_OBJECTS',images=result,parentPrepared=prepared is not None)
    def close(self):
        with self._state_lock():return self._close()
    def _close(self):
        self._prepared=None
        if self.leases is not None:
            for lease in self.originals.values():lease.close()
            self.leases=None;self.originals={}

def rpc(operation,checkpoint,**payload):
    path=Path(checkpoint).resolve();request=secrets.token_hex(16)
    print(canonical(dict(operation=operation,requestId=request,checkpoint=str(path),checkpointSha256=hashlib.sha256(path.read_bytes()).hexdigest(),**payload)).decode(),flush=True)
    line=sys.stdin.buffer.readline(1024*1024+1)
    if len(line)>1024*1024 or not line.endswith(b'\n'):raise RuntimeError('IMAGE_CONTINUITY_PARENT_FRAME')
    reply=json.loads(line)
    if reply.get('operation')!='image-lease-response' or reply.get('requestId')!=request or 'error' in reply:raise RuntimeError('IMAGE_CONTINUITY_PARENT_SCOPE:'+str(reply.get('error')))
    return reply['result']

def borrow_from_parent(checkpoint,candidate,observer=None):
    if os.environ.get('V40_IMAGE_LEASE_PARENT')!='1':return None
    reply=rpc('borrow-image-leases',checkpoint)
    if reply.get('state')!='LIVE_ORIGINAL_FILE_OBJECTS':raise RuntimeError('IMAGE_CONTINUITY_PARENT_SCOPE')
    from image_lease import VerifiedImageLease
    descriptions=reply['images'];expected_graph=graph(candidate);leases={};k=api()
    try:
        from image_lease_native import load_backend
        native=load_backend(candidate)
        if set(descriptions)!=set(expected_graph):raise RuntimeError('IMAGE_CONTINUITY_IMAGE_SCOPE')
        for image,expected in expected_graph.items():
            description=descriptions[image];handles=description['handles']
            lease=VerifiedImageLease.__new__(VerifiedImageLease)
            lease.observer=observer;lease.image=Path(image);lease.expected=expected;lease.files=handles;lease.lock=threading.Lock();lease.closed=False;lease.kernel=k
            leases[image]=lease
            lease.native_scope=native.bind(image,expected) if native is not None else None
            lease._pin_expected()
            if description['expectedDigest']!=digest(expected) or description.get('contentVerified') is not True:raise RuntimeError('IMAGE_CONTINUITY_ORIGINAL_VERIFICATION_REQUIRED')
        def validate_image(item):
            image,lease=item
            started=time.perf_counter_ns()
            # Both independent complete gates observe the held originals. Join
            # both before returning authority or closing any duplicated handle.
            with ThreadPoolExecutor(max_workers=2) as checks:
                options={'native_scope':lease.native_scope} if lease.native_scope is not None else {}
                paths=checks.submit(validate_handles,k,image,lease.expected,lease.files,**options)
                namespace=checks.submit(lease.identity)
                paths.result();namespace.result()
            lease._record('image.live_parent_continuity',time.perf_counter_ns()-started)
        # Both tasks complete before exception cleanup closes any file object.
        with ThreadPoolExecutor(max_workers=2) as pool:
            list(pool.map(validate_image,leases.items()))
        return leases
    except BaseException:
        adopted={h for lease in leases.values() for h in lease.files}
        for description in descriptions.values():
            for h in description.get('handles',[]):
                if h not in adopted:k.CloseHandle(h)
        for lease in leases.values():lease.close()
        raise
