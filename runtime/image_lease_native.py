"""Opt-in pinned Win32 metadata loops; original content/authority gates remain."""
import ctypes as C
from ctypes import wintypes as W
import hashlib,os,threading,struct
from pathlib import Path
from types import MappingProxyType

RELATIVE='target/debug/image-verifier.dll'

def _exports(data):
    """Reject an incompatible PE before its loader initialization can run."""
    try:
        u16=lambda at:struct.unpack_from('<H',data,at)[0]
        u32=lambda at:struct.unpack_from('<I',data,at)[0]
        pe=u32(60);optional=pe+24
        if data[:2]!=b'MZ' or data[pe:pe+4]!=b'PE\0\0' or u16(pe+4)!=0x8664 or u16(optional)!=0x20b:raise ValueError()
        export,size=u32(optional+112),u32(optional+116);sections=optional+u16(pe+20)
        def offset(rva,length=1):
            for i in range(u16(pe+6)):
                s=sections+40*i;start=u32(s+12);raw=u32(s+16);at=u32(s+20)+rva-start
                if start<=rva and rva-start+length<=raw and 0<=at<=len(data)-length:return at
            raise ValueError()
        at=offset(export,40);count=u32(at+24);names=offset(u32(at+32),count*4);ordinals=offset(u32(at+36),count*2);functions=offset(u32(at+28),u32(at+20)*4)
        if count>1024:raise ValueError()
        found=set()
        for i in range(count):
            name_at=offset(u32(names+4*i));end=data.find(b'\0',name_at,name_at+128)
            if end<0:raise ValueError()
            ordinal=u16(ordinals+2*i)
            if ordinal>=u32(at+20):raise ValueError()
            target=u32(functions+4*ordinal)
            if export<=target<export+size:continue
            offset(target);found.add(data[name_at:end].decode('ascii'))
        if not {'IvAbi','IvCreate','IvClose','IvPaths','IvNamespace'}<=found:raise ValueError()
        return found
    except (ValueError,IndexError,struct.error,UnicodeError):raise RuntimeError('IMAGE_NATIVE_ABI') from None

def load_backend(candidate):
    return NativeImageVerifier(candidate) if 'imageContinuityVerifier' in candidate else None

class NativeImageVerifier:
    def __init__(self,candidate):
        declaration=candidate.get('imageContinuityVerifier');self.closed=True;self.pin=None;self._active=0;self.lock=threading.RLock()
        if (os.name!='nt' or not isinstance(declaration,dict) or set(declaration)!={'version','path','sha256'}
                or declaration['version']!='win32-held-image/1' or declaration['path']!=RELATIVE
                or candidate.get('files',{}).get(RELATIVE)!=declaration['sha256']):raise RuntimeError('IMAGE_NATIVE_DECLARATION')
        self.root=Path(candidate['root']).resolve();path=(self.root/RELATIVE).resolve()
        if not path.is_relative_to(self.root) or path!=self.root/RELATIVE:raise RuntimeError('IMAGE_NATIVE_DLL_SCOPE')
        k=C.WinDLL('kernel32',use_last_error=True);self.kernel=k
        k.CreateFileW.argtypes=[W.LPCWSTR,W.DWORD,W.DWORD,C.c_void_p,W.DWORD,W.DWORD,W.HANDLE];k.CreateFileW.restype=W.HANDLE
        k.CloseHandle.argtypes=[W.HANDLE];k.ReadFile.argtypes=[W.HANDLE,C.c_void_p,W.DWORD,C.POINTER(W.DWORD),C.c_void_p];k.ReadFile.restype=W.BOOL
        k.FreeLibrary.argtypes=[W.HMODULE];k.FreeLibrary.restype=W.BOOL
        handle=k.CreateFileW(str(path),0x80000000,1,None,3,0x00200000,None)
        if handle==W.HANDLE(-1).value:raise RuntimeError('IMAGE_NATIVE_DLL_PIN')
        self.pin=handle
        try:
            if getattr(path.lstat(),'st_file_attributes',0)&0x400:raise RuntimeError('IMAGE_NATIVE_DLL_REPARSE')
            buffer=C.create_string_buffer(128*1024);count=W.DWORD();digest=hashlib.sha256();chunks=[];total=0
            while True:
                if not k.ReadFile(handle,buffer,len(buffer),C.byref(count),None):raise RuntimeError('IMAGE_NATIVE_DLL_READ')
                if not count.value:break
                total+=count.value
                if total>16*1024*1024:raise RuntimeError('IMAGE_NATIVE_DLL_SIZE')
                block=bytes(memoryview(buffer).cast('B')[:count.value]);chunks.append(block);digest.update(block)
            if digest.hexdigest()!=declaration['sha256']:raise RuntimeError('IMAGE_NATIVE_DLL_PIN')
            exports=_exports(b''.join(chunks))
            lib=C.WinDLL(str(path),winmode=0x00000100|0x00001000);self.library=lib
            lib.IvAbi.restype=C.c_uint32
            lib.IvCreate.argtypes=[C.POINTER(C.c_wchar_p),C.c_uint32,C.POINTER(C.c_void_p)];lib.IvCreate.restype=C.c_uint32
            lib.IvClose.argtypes=[C.c_void_p];lib.IvClose.restype=None
            lib.IvPaths.argtypes=[C.c_void_p,C.c_wchar_p,C.POINTER(C.c_size_t),C.c_uint32];lib.IvPaths.restype=C.c_uint32
            lib.IvNamespace.argtypes=[C.c_void_p,C.c_wchar_p,C.POINTER(C.c_uint64),C.c_uint32];lib.IvNamespace.restype=C.c_uint32
            self.duplicate_available='IvDuplicate' in exports
            if self.duplicate_available:
                lib.IvDuplicate.argtypes=[C.c_void_p,C.c_size_t,C.POINTER(C.c_size_t),C.c_uint32,C.POINTER(C.c_size_t)];lib.IvDuplicate.restype=C.c_uint32
            if lib.IvAbi()!=1:raise RuntimeError('IMAGE_NATIVE_ABI')
            self.closed=False
        except BaseException:
            if hasattr(self,'library'):k.FreeLibrary(self.library._handle);del self.library
            k.CloseHandle(handle);self.pin=None;raise
    def bind(self,image,expected):
        with self.lock:
            if self.closed:raise RuntimeError('IMAGE_NATIVE_CLOSED')
            if getattr(Path(image).lstat(),'st_file_attributes',0)&0x400:raise ValueError('IMAGE_LEASE_REPARSE_POINT')
            scope=NativeImageScope(self,Path(image).resolve(),expected);self._active+=1;return scope
    def close(self):
        with self.lock:
            if self.closed:return
            if self._active:raise RuntimeError('IMAGE_NATIVE_SCOPES_ACTIVE')
            self.closed=True;self.kernel.FreeLibrary(self.library._handle);self.kernel.CloseHandle(self.pin);self.pin=None
    def __del__(self):
        try:self.close()
        except Exception:pass

class NativeImageScope:
    def __init__(self,backend,image,expected):
        self.backend=backend;self.image=image;self.expected=MappingProxyType(dict(expected));self.names=tuple(expected);self.pointer=C.c_void_p();self.lock=threading.RLock();self.active=0
        if (not self.names or len(self.names)>100000 or any(not isinstance(n,str) or '\0' in n for n in self.names)):raise RuntimeError('IMAGE_NATIVE_SCOPE')
        names=(C.c_wchar_p*len(self.names))(*self.names)
        code=backend.library.IvCreate(names,len(self.names),C.byref(self.pointer))
        if code:raise RuntimeError('IMAGE_NATIVE_SCOPE:'+str(code))
    def _enter(self,expected):
        with self.lock:
            if not self.pointer or self.backend.closed:raise RuntimeError('IMAGE_NATIVE_CLOSED')
            if dict(expected)!=self.expected:raise RuntimeError('IMAGE_NATIVE_EXPECTED_CHANGED')
            self.active+=1
    def paths(self,handles,expected):
        self._enter(expected)
        try:
            if (len(handles)!=len(self.names) or len(set(handles))!=len(handles)
                    or any(type(h) is not int or h<=0 or h>2**(8*C.sizeof(C.c_size_t))-1 for h in handles)):raise RuntimeError('IMAGE_CONTINUITY_HANDLE_SCOPE')
            values=(C.c_size_t*len(handles))(*handles)
            code=self.backend.library.IvPaths(self.pointer,str(self.image),values,len(handles))
            if code:raise RuntimeError('IMAGE_CONTINUITY_NATIVE_PATH:'+str(code))
        finally:
            with self.lock:self.active-=1
    def namespace(self,expected,expected_sizes=None):
        self._enter(expected)
        try:
            sizes=None
            if expected_sizes is not None:
                if set(expected_sizes)!=set(self.names) or any(type(v) is not int or v<0 or v>2**64-1 for v in expected_sizes.values()):raise ValueError('IMAGE_MANIFEST_ENTRY')
                sizes=(C.c_uint64*len(self.names))(*(expected_sizes[n] for n in self.names))
            code=self.backend.library.IvNamespace(self.pointer,str(self.image),sizes,int(sizes is not None))
            if code==5:raise ValueError('IMAGE_EXTRA_OR_MISSING_FILE')
            if code==6:raise ValueError('IMAGE_LEASE_REPARSE_POINT')
            if code==7:raise ValueError('IMAGE_MANIFEST_ENTRY')
            if code:raise RuntimeError('IMAGE_NATIVE_NAMESPACE:'+str(code))
        finally:
            with self.lock:self.active-=1
    def duplicate_handles(self,target,handles,expected):
        self._enter(expected)
        try:
            maximum=2**(8*C.sizeof(C.c_size_t))-1
            if not self.backend.duplicate_available:raise RuntimeError('IMAGE_NATIVE_DUPLICATION_UNSUPPORTED')
            if (type(target) is not int or not 0<target<=maximum or len(handles)!=len(self.names)
                    or len(set(handles))!=len(handles) or any(type(h) is not int or not 0<h<=maximum for h in handles)):raise RuntimeError('IMAGE_NATIVE_DUPLICATE_SCOPE')
            values=(C.c_size_t*len(handles))(*handles);copies=(C.c_size_t*len(handles))()
            code=self.backend.library.IvDuplicate(self.pointer,target,values,len(handles),copies)
            if code:raise RuntimeError('IMAGE_NATIVE_DUPLICATE:'+str(code))
            return list(copies)
        finally:
            with self.lock:self.active-=1
    def close(self):
        with self.lock:
            if not self.pointer:return
            if self.active:raise RuntimeError('IMAGE_NATIVE_SCOPE_ACTIVE')
            self.backend.library.IvClose(self.pointer);self.pointer=C.c_void_p()
            with self.backend.lock:self.backend._active-=1
    def __del__(self):
        try:self.close()
        except Exception:pass
