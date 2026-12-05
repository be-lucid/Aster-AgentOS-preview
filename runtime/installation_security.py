"""Fail closed on writable Host code, credentials or authority state (Windows)."""
import ctypes as C
from ctypes import wintypes as W
import os
from pathlib import Path

def assert_private_path(path,*,volume_root=False,secret=False,include_inherited_children=False):
    if os.name!='nt':raise RuntimeError('WINDOWS_INSTALLATION_SECURITY_REQUIRED')
    path=Path(path).absolute()
    if getattr(path.lstat(),'st_file_attributes',0)&0x400:raise ValueError('INSTALLATION_REPARSE_POINT')
    adv=C.WinDLL('advapi32',use_last_error=True);kernel=C.WinDLL('kernel32',use_last_error=True)
    kernel.GetCurrentProcess.restype=W.HANDLE
    adv.OpenProcessToken.argtypes=[W.HANDLE,W.DWORD,C.POINTER(W.HANDLE)]
    adv.GetTokenInformation.argtypes=[W.HANDLE,C.c_int,C.c_void_p,W.DWORD,C.POINTER(W.DWORD)]
    adv.GetNamedSecurityInfoW.argtypes=[W.LPWSTR,C.c_int,W.DWORD,C.POINTER(C.c_void_p),C.c_void_p,C.POINTER(C.c_void_p),C.c_void_p,C.POINTER(C.c_void_p)]
    adv.GetNamedSecurityInfoW.restype=W.DWORD
    adv.GetAce.argtypes=[C.c_void_p,W.DWORD,C.POINTER(C.c_void_p)]
    adv.ConvertSidToStringSidW.argtypes=[C.c_void_p,C.POINTER(C.c_void_p)]
    kernel.LocalFree.argtypes=[C.c_void_p];kernel.CloseHandle.argtypes=[W.HANDLE]
    def sid_text(sid):
        value=C.c_void_p()
        if not adv.ConvertSidToStringSidW(sid,C.byref(value)):raise C.WinError(C.get_last_error())
        try:return C.wstring_at(value)
        finally:kernel.LocalFree(value)
    token=W.HANDLE();size=W.DWORD()
    if not adv.OpenProcessToken(kernel.GetCurrentProcess(),8,C.byref(token)):raise C.WinError(C.get_last_error())
    try:
        adv.GetTokenInformation(token,1,None,0,C.byref(size));buf=C.create_string_buffer(size.value)
        if not adv.GetTokenInformation(token,1,buf,size,C.byref(size)):raise C.WinError(C.get_last_error())
        current=sid_text(C.c_void_p.from_buffer(buf).value)
    finally:kernel.CloseHandle(token)
    trusted={current,'S-1-5-18','S-1-5-32-544'}
    owner=C.c_void_p();acl=C.c_void_p();descriptor=C.c_void_p()
    code=adv.GetNamedSecurityInfoW(str(path),1,5,C.byref(owner),None,C.byref(acl),None,C.byref(descriptor))
    if code:raise C.WinError(code)
    try:
        if not owner.value or not acl.value or sid_text(owner) not in trusted:raise ValueError('INSTALLATION_UNTRUSTED_OWNER')
        trusted.add('S-1-3-4') # OWNER RIGHTS applies to the already verified owner.
        count=C.c_ushort.from_address(acl.value+4).value
        for index in range(count):
            ace=C.c_void_p()
            if not adv.GetAce(acl,index,C.byref(ace)):raise C.WinError(C.get_last_error())
            kind=C.c_ubyte.from_address(ace.value).value
            flags=C.c_ubyte.from_address(ace.value+1).value
            if flags&8 and not include_inherited_children:continue
            if kind==0:
                rights=C.c_uint32.from_address(ace.value+4).value
                mask=0x100C0040 if volume_root else 0x500D0156
                if secret:mask|=0x90000001
                if rights&mask and sid_text(ace.value+8) not in trusted:raise ValueError('INSTALLATION_UNTRUSTED_WRITER')
            elif kind not in (1,2,3,17):raise ValueError('INSTALLATION_UNSUPPORTED_ACE')
    finally:kernel.LocalFree(descriptor)

def assert_private_ancestry(path):
    path=Path(path).absolute()
    for ancestor in (path,*path.parents):
        assert_private_path(ancestor,volume_root=ancestor==Path(ancestor.anchor))
    return path


def assert_secret_path(path):
    assert_private_ancestry(Path(path).absolute().parent)
    assert_private_path(path,secret=True)

def _write_private_temp(path,data):
    import secrets,msvcrt
    temporary=path.with_name(path.name+'.private-'+secrets.token_hex(16))
    adv=C.WinDLL('advapi32',use_last_error=True);kernel=C.WinDLL('kernel32',use_last_error=True)
    class Attributes(C.Structure):_fields_=[('length',W.DWORD),('descriptor',C.c_void_p),('inherit',W.BOOL)]
    descriptor=C.c_void_p()
    adv.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes=[W.LPCWSTR,W.DWORD,C.POINTER(C.c_void_p),C.c_void_p]
    if not adv.ConvertStringSecurityDescriptorToSecurityDescriptorW('D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;OW)',1,C.byref(descriptor),None):raise C.WinError(C.get_last_error())
    kernel.CreateFileW.argtypes=[W.LPCWSTR,W.DWORD,W.DWORD,C.POINTER(Attributes),W.DWORD,W.DWORD,W.HANDLE];kernel.CreateFileW.restype=W.HANDLE
    kernel.LocalFree.argtypes=[C.c_void_p];kernel.CloseHandle.argtypes=[W.HANDLE]
    try:
        attributes=Attributes(C.sizeof(Attributes),descriptor,False)
        handle=kernel.CreateFileW(str(temporary),0x40000000,0,C.byref(attributes),1,0x80,None)
        if handle==W.HANDLE(-1).value:raise C.WinError(C.get_last_error())
    finally:kernel.LocalFree(descriptor)
    try:fd=msvcrt.open_osfhandle(handle,os.O_BINARY|os.O_WRONLY)
    except BaseException:kernel.CloseHandle(handle);raise
    try:
        with os.fdopen(fd,'wb') as stream:
            assert_secret_path(temporary) # Empty private leaf, before the first secret byte.
            stream.write(data);stream.flush();os.fsync(stream.fileno())
    except BaseException:
        temporary.unlink(missing_ok=True);raise
    return temporary

def atomic_write_secret(path,data,*,create_only=False):
    path=Path(path).absolute();assert_private_ancestry(path.parent)
    if path.exists():
        assert_secret_path(path)
        if create_only:raise FileExistsError(str(path))
    temporary=_write_private_temp(path,data)
    try:
        if create_only:os.link(temporary,path) # Atomic no-clobber publication of complete bytes.
        else:os.replace(temporary,path)
    finally:temporary.unlink(missing_ok=True)
