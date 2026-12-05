"""Private proposal: retain exact verified executable bytes; recheck its bound path before use.

CreateFileW share rules and FILE_FLAG_BACKUP_SEMANTICS:
https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-createfilew
Directory reads include FILE_LIST_DIRECTORY (1); attributes alone do not deny DELETE sharing.
No authorization decision, database state or clock is cached here.
"""
from contextlib import contextmanager
import ctypes as C
from ctypes import wintypes as W
import hashlib,os,threading,time
from pathlib import Path
class PinnedReadonlyExecutable:
 def __init__(self,path,expected):
  self.path=Path(path).resolve(strict=True);self.expected=expected;self.lock=threading.RLock();self.closed=True;self.handles=[];self.file=None
  if not isinstance(expected,str) or len(expected)!=64 or any(c not in '0123456789abcdef' for c in expected):raise ValueError('READONLY_EXECUTABLE_DIGEST')
  self.kernel=k=C.WinDLL('kernel32',use_last_error=True)
  k.CreateFileW.argtypes=[W.LPCWSTR,W.DWORD,W.DWORD,C.c_void_p,W.DWORD,W.DWORD,W.HANDLE];k.CreateFileW.restype=W.HANDLE
  k.CloseHandle.argtypes=[W.HANDLE];k.CloseHandle.restype=W.BOOL
  k.ReadFile.argtypes=[W.HANDLE,C.c_void_p,W.DWORD,C.POINTER(W.DWORD),C.c_void_p];k.ReadFile.restype=W.BOOL
  k.GetFinalPathNameByHandleW.argtypes=[W.HANDLE,W.LPWSTR,W.DWORD,W.DWORD];k.GetFinalPathNameByHandleW.restype=W.DWORD
  k.GetFileInformationByHandleEx.argtypes=[W.HANDLE,C.c_int,C.c_void_p,W.DWORD];k.GetFileInformationByHandleEx.restype=W.BOOL
  class Tags(C.Structure):_fields_=[('attributes',W.DWORD),('tag',W.DWORD)]
  def acquire(path,access,directory):
   handle=k.CreateFileW(str(path),access,1,None,3,0x00200000|(0x02000000 if directory else 0),None)
   if handle==W.HANDLE(-1).value:raise C.WinError(C.get_last_error())
   self.handles.append(handle);info=Tags()
   if not k.GetFileInformationByHandleEx(handle,9,C.byref(info),C.sizeof(info)):raise C.WinError(C.get_last_error())
   if info.attributes&0x400 or bool(info.attributes&0x10)!=directory:raise RuntimeError('READONLY_EXECUTABLE_OBJECT_TYPE')
   return handle
  began=time.perf_counter_ns()
  try:
   # Open top down so a retained ancestor cannot be renamed while acquiring a descendant.
   directories=list(reversed(self.path.parent.parents))+[self.path.parent]
   for directory in directories:
    if directory==Path(directory.anchor):continue
    acquire(directory,0x81,True)
   self.file=acquire(self.path,0x80000000,False)
   buffer=C.create_string_buffer(256*1024);count=W.DWORD();digest=hashlib.sha256();self.bytes=0
   while True:
    if not k.ReadFile(self.file,buffer,len(buffer),C.byref(count),None):raise C.WinError(C.get_last_error())
    if not count.value:break
    self.bytes+=count.value;digest.update(memoryview(buffer).cast('B')[:count.value])
   if digest.hexdigest()!=expected:raise RuntimeError('READONLY_EXECUTABLE_CONTENT_CHANGED')
   self.initialHashAndPinNanoseconds=time.perf_counter_ns()-began;self.closed=False;self._validate_path()
  except BaseException:
   for h in reversed(self.handles):k.CloseHandle(h)
   self.handles=[];self.file=None;self.closed=True;raise
 def _validate_path(self):
  if self.closed or self.file is None:raise RuntimeError('READONLY_EXECUTABLE_CLOSED')
  buffer=C.create_unicode_buffer(32768);n=self.kernel.GetFinalPathNameByHandleW(self.file,buffer,len(buffer),0)
  if not 0<n<len(buffer):raise RuntimeError('READONLY_EXECUTABLE_FINAL_PATH')
  actual=buffer.value
  if actual.startswith('\\\\?\\UNC\\'):actual='\\\\'+actual[8:]
  elif actual.startswith('\\\\?\\'):actual=actual[4:]
  if os.path.normcase(actual)!=os.path.normcase(str(self.path)):raise RuntimeError('READONLY_EXECUTABLE_FINAL_PATH')
 @contextmanager
 def borrow(self):
  with self.lock:
   self._validate_path();yield self.path
 def close(self):
  with self.lock:
   if self.closed:return
   for handle in reversed(self.handles):
    if not self.kernel.CloseHandle(handle):raise C.WinError(C.get_last_error())
   self.handles=[];self.file=None;self.closed=True
 def __del__(self):
  try:self.close()
  except Exception:pass
