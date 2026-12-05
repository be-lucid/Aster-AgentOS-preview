"""Controller-owned immutable file handles, retained across hosted gateway loss."""
from concurrent.futures import ThreadPoolExecutor
import ctypes as C
from ctypes import wintypes as W
import hashlib
import json
import os
import stat
from pathlib import Path
from threading import Lock, local
from time import perf_counter_ns
from types import MappingProxyType


class VerifiedImageLease:
    def __init__(self, image, expected, *, observer=None,native_backend=None):
        self.observer = observer
        acquisition_started = perf_counter_ns() if observer is not None else None
        self.image, self.expected = Path(image).resolve(), dict(expected)
        self._pin_expected()
        self.files, self.lock = [], Lock()
        self.closed = False
        self.native_scope=None
        kernel = C.WinDLL('kernel32', use_last_error=True)
        kernel.CreateFileW.argtypes = [W.LPCWSTR, W.DWORD, W.DWORD, C.c_void_p, W.DWORD, W.DWORD, W.HANDLE]
        kernel.CreateFileW.restype = W.HANDLE
        kernel.CloseHandle.argtypes = [W.HANDLE]
        kernel.GetFinalPathNameByHandleW.argtypes=[W.HANDLE,W.LPWSTR,W.DWORD,W.DWORD]
        kernel.GetFinalPathNameByHandleW.restype=W.DWORD
        kernel.ReadFile.argtypes=[W.HANDLE,C.c_void_p,W.DWORD,C.POINTER(W.DWORD),C.c_void_p]
        kernel.ReadFile.restype=W.BOOL
        self.kernel = kernel
        readers=local()
        prefix=os.path.normcase(str(self.image))+os.sep
        def hold_original(item):
            name, expected_digest = item
            relative=Path(name)
            if relative.is_absolute() or '..' in relative.parts:raise ValueError('IMAGE_LEASE_PATH')
            path = self.image / name
            def open_handle():
                handle = kernel.CreateFileW(str(path), 0x80000000, 1, None, 3, 0, None)
                if handle == W.HANDLE(-1).value:
                    raise C.WinError(C.get_last_error())
                return handle
            handle = self._timed('file.open_handle', open_handle, relative_file=name)
            with self.lock:
                self.files.append(handle)
            def final_path():
                final=C.create_unicode_buffer(32768)
                size=kernel.GetFinalPathNameByHandleW(handle,final,len(final),0)
                if size==0:raise C.WinError(C.get_last_error())
                if size>=len(final):raise ValueError('IMAGE_LEASE_PATH')
                actual=final.value
                if actual.startswith('\\\\?\\UNC\\'):actual='\\\\'+actual[8:]
                elif actual.startswith('\\\\?\\'):actual=actual[4:]
                if not os.path.normcase(actual).startswith(prefix):raise ValueError('IMAGE_LEASE_PATH')
            self._timed('file.final_path', final_path, relative_file=name)
            # Hash the exact retained file object. Opening the pathname again
            # costs another reader and does not establish identity with this
            # lease when a directory namespace changes during acquisition.
            total=0
            def check_content():
                nonlocal total
                if not hasattr(readers,'buffer'):readers.buffer=C.create_string_buffer(256*1024)
                buffer=readers.buffer;count=W.DWORD();digest=hashlib.sha256()
                while True:
                    if not kernel.ReadFile(handle,buffer,len(buffer),C.byref(count),None):raise C.WinError(C.get_last_error())
                    if count.value==0:break
                    total+=count.value;digest.update(memoryview(buffer).cast('B')[:count.value])
                if digest.hexdigest() != expected_digest:
                    raise ValueError('IMAGE_LEASE_CONTENT_CHANGED:' + name)
            self._timed('file.hash_content', check_content, relative_file=name, byte_count=lambda:total)
        def hold(item):
            return self._timed('file.hold_total', lambda: hold_original(item), relative_file=item[0])
        acquisition_error = None
        try:
            if native_backend is not None:self.native_scope=native_backend.bind(self.image,self.expected)
            with ThreadPoolExecutor(max_workers=8) as pool:
                self._timed('image.pool_wait', lambda: list(pool.map(hold, self.expected.items())))
            self.identity()
        except BaseException as error:
            acquisition_error = type(error).__name__
            self.close()
            raise
        finally:
            if acquisition_started is not None:
                self._record('image.acquire_total', perf_counter_ns()-acquisition_started, error_type=acquisition_error)

    def _record(self, phase, elapsed, **metadata):
        if self.observer is not None:
            try:
                self.observer.record(str(self.image), phase, elapsed, **metadata)
            except BaseException:
                # Diagnostics cannot grant trust or hide an original failure.
                pass

    def _timed(self, phase, operation, *, relative_file=None, byte_count=0):
        if self.observer is None:
            return operation()
        started = perf_counter_ns();error_type = None
        try:
            return operation()
        except BaseException as error:
            error_type = type(error).__name__
            raise
        finally:
            elapsed = perf_counter_ns()-started
            try:
                amount = byte_count() if callable(byte_count) else byte_count
            except BaseException:
                amount = 0
            self._record(phase, elapsed, relative_file=relative_file, byte_count=amount, error_type=error_type)

    def _pin_expected(self):
        # Static expected names/hashes only, never actual identity/metadata.
        self._original_expected=MappingProxyType(dict(self.expected))
        self._expected_snapshot_digest=hashlib.sha256(json.dumps(self.expected,sort_keys=True,separators=(',',':')).encode()).hexdigest()

    def identity(self, *, expected_sizes=None):
        return self._timed('image.identity_total', lambda:self._identity(expected_sizes))

    def _identity(self, expected_sizes=None):
        if self.closed or len(self.files) != len(self.expected):
            raise RuntimeError('IMAGE_LEASE_CLOSED')
        if type(self.expected) is not dict or self.expected!=self._original_expected:raise RuntimeError('IMAGE_LEASE_EXPECTED_CHANGED')
        if expected_sizes is not None and set(expected_sizes)!=set(self.expected):raise ValueError('IMAGE_MANIFEST_ENTRY')
        def namespace_walk():
            native=getattr(self,'native_scope',None)
            if native is not None:return native.namespace(self.expected,expected_sizes)
            actual=set();pending=[(self.image,'')]
            if getattr(os.lstat(self.image),'st_file_attributes',0)&0x400:raise ValueError('IMAGE_LEASE_REPARSE_POINT')
            while pending:
                directory,prefix=pending.pop()
                # A fresh scandir on every call supplies this walk's Win32
                # metadata. Nothing is cached across checks or replaces the
                # original file-content hash/retained handles.
                with os.scandir(directory) as entries:
                    for entry in entries:
                        info=entry.stat(follow_symlinks=False);attrs=getattr(info,'st_file_attributes',0)
                        if attrs&0x400:raise ValueError('IMAGE_LEASE_REPARSE_POINT')
                        name=prefix+entry.name
                        if stat.S_ISDIR(info.st_mode):pending.append((entry.path,name+'/'))
                        else:
                            actual.add(name)
                            if expected_sizes is not None and name in expected_sizes and info.st_size!=expected_sizes[name]:raise ValueError('IMAGE_MANIFEST_ENTRY')
            if actual != set(self.expected):
                raise ValueError('IMAGE_EXTRA_OR_MISSING_FILE')
        self._timed('image.namespace_walk', namespace_walk)
        return dict(imageDigest=self.image.name, fileCount=len(self.files), holderPid=os.getpid(),
                    snapshotDigest=self._timed('image.snapshot_digest', lambda:self._expected_snapshot_digest))

    def close(self):
        return self._timed('image.close_total', self._close)

    def _close(self):
        self.closed = True
        native=getattr(self,'native_scope',None)
        if native is not None:native.close()
        for handle in self.files:
            self._timed('file.close_lease', lambda: self.kernel.CloseHandle(handle))
        self.files.clear()

