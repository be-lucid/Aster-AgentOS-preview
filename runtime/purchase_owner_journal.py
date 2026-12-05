"""Unsigned parent evidence. This module confers no B permission or issuer signature."""
from contextlib import closing
from pathlib import Path
import ctypes,hashlib,json,os,sqlite3
from ctypes import wintypes
from kernel_client import canonical

def digest(value):return hashlib.sha256(canonical(value)).hexdigest()

class OwnerJournal:
    """FULL append-only hashchain with a live head protecting against valid rollback."""
    def __init__(self,path,origin):
        self.path=Path(path);self.origin=json.loads(canonical(origin));self.anchor=None
        with closing(sqlite3.connect(self.path)) as db,db:
            db.execute('PRAGMA synchronous=FULL')
            db.executescript('CREATE TABLE IF NOT EXISTS owner_evidence_origin(id INTEGER PRIMARY KEY CHECK(id=1),body TEXT NOT NULL);'
                'CREATE TABLE IF NOT EXISTS owner_evidence_entries(sequence INTEGER PRIMARY KEY,body TEXT NOT NULL);'
                "CREATE TRIGGER IF NOT EXISTS owner_origin_no_update BEFORE UPDATE ON owner_evidence_origin BEGIN SELECT RAISE(ABORT,'append only'); END;"
                "CREATE TRIGGER IF NOT EXISTS owner_origin_no_delete BEFORE DELETE ON owner_evidence_origin BEGIN SELECT RAISE(ABORT,'append only'); END;"
                "CREATE TRIGGER IF NOT EXISTS owner_entries_no_update BEFORE UPDATE ON owner_evidence_entries BEGIN SELECT RAISE(ABORT,'append only'); END;"
                "CREATE TRIGGER IF NOT EXISTS owner_entries_no_delete BEFORE DELETE ON owner_evidence_entries BEGIN SELECT RAISE(ABORT,'append only'); END;")
            db.execute('INSERT OR IGNORE INTO owner_evidence_origin VALUES(1,?)',(canonical(self.origin).decode(),))
            if db.execute('SELECT body FROM owner_evidence_origin WHERE id=1').fetchone()[0]!=canonical(self.origin).decode():raise RuntimeError('OWNER_ORIGIN_CHANGED')
            result=self.read(db);self.anchor=(len(result['entries']),result['headSha256'])
    def read(self,db):
        try:
            origin=db.execute('SELECT body FROM owner_evidence_origin WHERE id=1').fetchone()
            if origin is None or json.loads(origin[0])!=self.origin:raise RuntimeError('OWNER_HISTORY_CHANGED')
            previous=digest(self.origin);entries=[]
            for number,(sequence,body) in enumerate(db.execute('SELECT sequence,body FROM owner_evidence_entries ORDER BY sequence'),1):
                entry=json.loads(body)
                if sequence!=number or entry['sequence']!=str(number) or entry['previousSha256']!=previous:raise RuntimeError('OWNER_HISTORY_CHANGED')
                previous=digest({key:entry[key] for key in ('sequence','previousSha256','kind','body')})
                if entry['sha256']!=previous:raise RuntimeError('OWNER_HISTORY_CHANGED')
                entries.append(entry)
            if self.anchor is not None and (len(entries),previous)!=self.anchor:raise RuntimeError('OWNER_HISTORY_CHANGED')
            return dict(origin=self.origin,entries=entries,headSha256=previous)
        except (sqlite3.Error,ValueError,KeyError,TypeError) as error:raise RuntimeError('OWNER_HISTORY_CHANGED') from error
    def append_in_transaction(self,db,kind,body):
        if not db.in_transaction:raise RuntimeError('OWNER_TRANSACTION_REQUIRED')
        current=self.read(db)
        entry=dict(sequence=str(len(current['entries'])+1),previousSha256=current['headSha256'],kind=kind,body=body)
        entry['sha256']=digest(entry)
        db.execute('INSERT INTO owner_evidence_entries VALUES(?,?)',(int(entry['sequence']),canonical(entry).decode()))
        return entry
    def accept_committed(self,entry):self.anchor=(int(entry['sequence']),entry['sha256'])
    def append(self,kind,body):
        with closing(sqlite3.connect(self.path)) as db,db:
            db.execute('PRAGMA synchronous=FULL');db.execute('BEGIN IMMEDIATE')
            entry=self.append_in_transaction(db,kind,body)
        self.accept_committed(entry);return entry
    def export_unsigned(self):
        with closing(sqlite3.connect(self.path)) as db:return self.read(db)

class NativeIdentityProvider:
    """Use the original Popen creation HANDLE. Never obtain a process by PID."""
    def __init__(self):
        if os.name!='nt':raise RuntimeError('WINDOWS_CREATION_HANDLE_REQUIRED')
        self.api=ctypes.WinDLL('kernel32',use_last_error=True)
        self.api.GetCurrentProcess.restype=wintypes.HANDLE
        self.api.GetProcessTimes.argtypes=[wintypes.HANDLE]+[ctypes.POINTER(wintypes.FILETIME)]*4
        self.api.GetProcessTimes.restype=wintypes.BOOL
        self.api.CreateFileW.argtypes=[wintypes.LPCWSTR,wintypes.DWORD,wintypes.DWORD,ctypes.c_void_p,wintypes.DWORD,wintypes.DWORD,wintypes.HANDLE]
        self.api.CreateFileW.restype=wintypes.HANDLE
        self.api.CloseHandle.argtypes=[wintypes.HANDLE];self.api.CloseHandle.restype=wintypes.BOOL
    def process_identity(self,child=None):
        handle=self.api.GetCurrentProcess() if child is None else int(child._handle)
        times=[wintypes.FILETIME() for _ in range(4)]
        if not self.api.GetProcessTimes(handle,*[ctypes.byref(value) for value in times]):raise ctypes.WinError(ctypes.get_last_error())
        return dict(pid=str(os.getpid() if child is None else child.pid),creationTime=str((times[0].dwHighDateTime<<32)|times[0].dwLowDateTime))
    def database_identity(self,path):
        class Information(ctypes.Structure):
            _fields_=[('attributes',wintypes.DWORD),('creation',wintypes.FILETIME),('access',wintypes.FILETIME),('write',wintypes.FILETIME),('volume',wintypes.DWORD),('sizeHigh',wintypes.DWORD),('sizeLow',wintypes.DWORD),('links',wintypes.DWORD),('indexHigh',wintypes.DWORD),('indexLow',wintypes.DWORD)]
        self.api.GetFileInformationByHandle.argtypes=[wintypes.HANDLE,ctypes.POINTER(Information)]
        self.api.GetFileInformationByHandle.restype=wintypes.BOOL
        handle=self.api.CreateFileW(str(Path(path).resolve()),0,3,None,3,0,None)
        if handle==ctypes.c_void_p(-1).value:raise ctypes.WinError(ctypes.get_last_error())
        try:
            info=Information()
            if not self.api.GetFileInformationByHandle(handle,ctypes.byref(info)):raise ctypes.WinError(ctypes.get_last_error())
            return f'{info.volume:08x}:{info.indexHigh:08x}{info.indexLow:08x}'
        finally:self.api.CloseHandle(handle)
    def authority(self,root):
        path=Path(root).resolve().parent.parent/'authority/b.db'
        with closing(sqlite3.connect(path.as_uri()+'?mode=ro',uri=True)) as db:
            row=db.execute('SELECT installation_id FROM authority_installation WHERE installation_key=1').fetchone()
        if row is None:raise RuntimeError('OWNER_AUTHORITY_IDENTITY_REQUIRED')
        # PurchasePipeOwner is the fixed single-domain reference profile.
        return dict(installationId=row[0],tenant='t',domain='d')
