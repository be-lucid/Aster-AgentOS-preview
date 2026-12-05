"""Opt-in Windows process-tree fence for a dedicated fixed-service manager.

The owning process must be dedicated and call begin before starting service
children. This module does not schedule restarts, issue grants, or send effects.
"""
import ctypes as C,hashlib,json,os,re,time,uuid
from ctypes import wintypes as W
from pathlib import Path
from agentos_contracts import canonical
ROOT=Path(__file__).resolve().parents[1]
_FAILED_JOB_HANDLES=[]

class _Basic(C.Structure):
    _fields_=[('PerProcessUserTimeLimit',C.c_longlong),('PerJobUserTimeLimit',C.c_longlong),('LimitFlags',W.DWORD),('MinimumWorkingSetSize',C.c_size_t),('MaximumWorkingSetSize',C.c_size_t),('ActiveProcessLimit',W.DWORD),('Affinity',C.c_size_t),('PriorityClass',W.DWORD),('SchedulingClass',W.DWORD)]
class _Io(C.Structure):
    _fields_=[(n,C.c_ulonglong) for n in ('ReadOperationCount','WriteOperationCount','OtherOperationCount','ReadTransferCount','WriteTransferCount','OtherTransferCount')]
class _Extended(C.Structure):
    _fields_=[('BasicLimitInformation',_Basic),('IoInfo',_Io),('ProcessMemoryLimit',C.c_size_t),('JobMemoryLimit',C.c_size_t),('PeakProcessMemoryUsed',C.c_size_t),('PeakJobMemoryUsed',C.c_size_t)]
class _Accounting(C.Structure):
    _fields_=[('TotalUserTime',C.c_longlong),('TotalKernelTime',C.c_longlong),('ThisPeriodTotalUserTime',C.c_longlong),('ThisPeriodTotalKernelTime',C.c_longlong),('TotalPageFaultCount',W.DWORD),('TotalProcesses',W.DWORD),('ActiveProcesses',W.DWORD),('TotalTerminatedProcesses',W.DWORD)]

def _kernel():
    if os.name!='nt':raise RuntimeError('WINDOWS_JOB_FENCE_REQUIRED')
    k=C.WinDLL('kernel32',use_last_error=True);H=W.HANDLE;D=W.DWORD
    k.CreateJobObjectW.argtypes=[C.c_void_p,W.LPCWSTR];k.CreateJobObjectW.restype=H;k.OpenJobObjectW.argtypes=[D,W.BOOL,W.LPCWSTR];k.OpenJobObjectW.restype=H
    k.SetInformationJobObject.argtypes=[H,C.c_int,C.c_void_p,D];k.AssignProcessToJobObject.argtypes=[H,H];k.IsProcessInJob.argtypes=[H,H,C.POINTER(W.BOOL)];k.GetCurrentProcess.restype=H
    k.OpenProcess.argtypes=[D,W.BOOL,D];k.OpenProcess.restype=H;k.WaitForSingleObject.argtypes=[H,D];k.CloseHandle.argtypes=[H]
    k.TerminateJobObject.argtypes=[H,W.UINT];k.QueryInformationJobObject.argtypes=[H,C.c_int,C.c_void_p,D,C.c_void_p]
    k.GetProcessTimes.argtypes=[H,C.POINTER(W.FILETIME),C.POINTER(W.FILETIME),C.POINTER(W.FILETIME),C.POINTER(W.FILETIME)];k.ProcessIdToSessionId.argtypes=[D,C.POINTER(D)]
    return k

def _birth(k,handle):
    created=W.FILETIME();exited=W.FILETIME();kernel=W.FILETIME();user=W.FILETIME()
    if not k.GetProcessTimes(handle,C.byref(created),C.byref(exited),C.byref(kernel),C.byref(user)):raise C.WinError(C.get_last_error())
    return str((created.dwHighDateTime<<32)|created.dwLowDateTime)
def _session(k,pid):
    value=W.DWORD()
    if not k.ProcessIdToSessionId(pid,C.byref(value)):raise C.WinError(C.get_last_error())
    return value.value

def _validate_epoch(epoch,root,pin,current_session):
    if (not isinstance(epoch,dict) or set(epoch)!={'version','manifestSha256','root','managerPid','managerBirth','session','job'} or epoch['version']!='service-manager-generation/1'
        or not re.fullmatch(r'[0-9a-f]{64}',pin or '') or epoch['manifestSha256']!=pin or epoch['root']!=str(root)
        or type(epoch['managerPid']) is not int or not 0<epoch['managerPid']<2**32 or not isinstance(epoch['managerBirth'],str) or not epoch['managerBirth'].isdecimal()
        or type(epoch['session']) is not int or epoch['session']!=current_session or not isinstance(epoch['job'],str) or not re.fullmatch(r'Local\\AgentOSDemoJob-[0-9a-f]{32}',epoch['job'])):
        raise RuntimeError('SERVICE_GENERATION_IDENTITY_INVALID')

def begin(root,pin):
    """Enroll this dedicated manager and record its epoch before starting children.

    The returned guard must remain reachable for this process lifetime. Do not
    invoke from an embedding application that owns unrelated child processes.
    """
    from installation_security import assert_private_ancestry,atomic_write_secret
    state=Path(root).absolute();evidence=ROOT/'evidence'
    if '..' in state.parts or state==evidence or not state.is_relative_to(evidence):raise ValueError('SOURCE_ROOT_SCOPE')
    if not re.fullmatch(r'[0-9a-f]{64}',pin or ''):raise ValueError('SERVICE_GENERATION_MANIFEST_REQUIRED')
    assert_private_ancestry(state);k=_kernel();name='Local\\AgentOSDemoJob-'+uuid.uuid4().hex
    C.set_last_error(0);job=k.CreateJobObjectW(None,name)
    if not job:raise C.WinError(C.get_last_error())
    if C.get_last_error()==183:k.CloseHandle(job);raise RuntimeError('SERVICE_GENERATION_JOB_COLLISION')
    limits=_Extended();limits.BasicLimitInformation.LimitFlags=0x2000;assigned=False
    try:
        if not k.SetInformationJobObject(job,9,C.byref(limits),C.sizeof(limits)):raise C.WinError(C.get_last_error())
        if not k.AssignProcessToJobObject(job,k.GetCurrentProcess()):raise C.WinError(C.get_last_error())
        assigned=True;member=W.BOOL()
        if not k.IsProcessInJob(k.GetCurrentProcess(),job,C.byref(member)) or not member.value:raise RuntimeError('SERVICE_GENERATION_JOB_MEMBERSHIP_REQUIRED')
        epoch={'version':'service-manager-generation/1','manifestSha256':pin,'root':str(state),'managerPid':os.getpid(),'managerBirth':_birth(k,k.GetCurrentProcess()),'session':_session(k,os.getpid()),'job':name}
        atomic_write_secret(state/'generation-epoch.json',canonical(epoch),create_only=True)
        return {'jobHandle':job,'ownerPid':os.getpid(),'manifestSha256':pin,'root':str(state)}
    except BaseException as error:
        if assigned:
            clear=_Extended()
            if not k.SetInformationJobObject(job,9,C.byref(clear),C.sizeof(clear)):
                _FAILED_JOB_HANDLES.append(job);error.add_note('GENERATION_JOB_HANDLE_RETAINED_UNTIL_PROCESS_EXIT');raise
        k.CloseHandle(job);raise

def fence(root,pin):
    """Fence one recorded same-session generation; never reissue a send."""
    from installation_security import assert_private_ancestry,assert_secret_path
    from installation_manifest import _pairs
    state=Path(root).absolute();evidence=ROOT/'evidence'
    if '..' in state.parts or state==evidence or not state.is_relative_to(evidence):raise ValueError('SOURCE_ROOT_SCOPE')
    assert_private_ancestry(state);path=state/'generation-epoch.json';assert_secret_path(path)
    with path.open('rb') as stream:raw=stream.read(16385)
    if len(raw)>16384:raise RuntimeError('SERVICE_GENERATION_RECORD_LIMIT')
    epoch=json.loads(raw,object_pairs_hook=_pairs);k=_kernel();_validate_epoch(epoch,state,pin,_session(k,os.getpid()))
    old=k.OpenProcess(0x101000,False,epoch['managerPid'])
    if old:
        try:
            if _birth(k,old)==epoch['managerBirth'] and k.WaitForSingleObject(old,0)!=0:raise RuntimeError('SERVICE_OLD_MANAGER_STILL_ACTIVE')
        finally:k.CloseHandle(old)
    elif C.get_last_error()!=87:raise C.WinError(C.get_last_error())
    # Do not keep another handle open: that could prevent kill-on-last-close.
    # A still-present Job is not evidence that it cannot admit another process.
    end=time.monotonic()+30
    while time.monotonic()<end:
        job=k.OpenJobObjectW(0x0004,False,epoch['job'])
        if not job:
            if C.get_last_error()==2:return {'status':'ABSENT_AFTER_MANAGER_EXIT','epochSha256':hashlib.sha256(raw).hexdigest()}
            raise C.WinError(C.get_last_error())
        k.CloseHandle(job);time.sleep(.05)
    raise RuntimeError('SERVICE_OLD_JOB_STILL_PRESENT')
