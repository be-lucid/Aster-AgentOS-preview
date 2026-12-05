/* Synthetic regression for the product desktop helper. No B/provider/state DB.
 * Compile with -municode -luserenv -ladvapi32 -lws2_32 -luser32.
 */
#define wmain original_probe_main
#include "probe_appcontainer.c"
#undef wmain
#include "../runtime/win_worker_desktop.h"

int wmain(int argc,wchar_t **argv) {
    if(argc==5 && wcscmp(argv[1],L"--child")==0){
        SetDllDirectoryW(argv[2]);
        wchar_t own[256];DWORD needed=0;
        if(!GetUserObjectInformationW(GetProcessWindowStation(),UOI_NAME,own,sizeof(own),&needed) || wcscmp(own,argv[3]))return 10;
        HWINSTA other=OpenWindowStationW(argv[4],FALSE,WINSTA_READATTRIBUTES|READ_CONTROL);
        if(other){CloseWindowStation(other);return 11;}if(GetLastError()!=ERROR_ACCESS_DENIED)return 12;
        HWINSTA modify=OpenWindowStationW(own,FALSE,WRITE_DAC|WRITE_OWNER);
        if(modify){CloseWindowStation(modify);return 13;}if(GetLastError()!=ERROR_ACCESS_DENIED)return 14;
        wchar_t path[32768];swprintf(path,32768,L"%ls\\DLLs\\_ctypes.pyd",argv[2]);
        if(!LoadLibraryExW(path,NULL,LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR|LOAD_LIBRARY_SEARCH_DEFAULT_DIRS))return 15;
        HANDLE f=CreateFileW(L"desktop-pass.txt",GENERIC_WRITE,0,NULL,CREATE_NEW,FILE_ATTRIBUTE_NORMAL,NULL);
        if(f==INVALID_HANDLE_VALUE)return 16;CloseHandle(f);return 0;
    }
    if(argc!=3)return 2; /* a private Python directory copy and fresh work dir */
    wchar_t profile[128],other_profile[128];
    swprintf(profile,128,L"AgentOS.DesktopTest.%lu",GetCurrentProcessId());
    swprintf(other_profile,128,L"AgentOS.DesktopOther.%lu",GetCurrentProcessId());
    PSID sid=NULL,other_sid=NULL;WorkerDesktop scope={0},other_scope={0};DWORD failure=0,code=99;
    HANDLE job=NULL;PROCESS_INFORMATION process={0};
    const char *stage="profile";
    if(FAILED(CreateAppContainerProfile(profile,profile,L"Synthetic desktop test",NULL,0,&sid)))return 3;
    wchar_t exe[32768];GetModuleFileNameW(NULL,exe,32768);
    const wchar_t *paths[]={exe,argv[1],argv[2]};size_t granted=0;
    for(size_t i=0;i<3;i++){
        stage="file-acl";
        failure=acl_change(paths[i],sid,i==2?FILE_GENERIC_READ|FILE_GENERIC_WRITE|FILE_GENERIC_EXECUTE:FILE_GENERIC_READ|FILE_GENERIC_EXECUTE,GRANT_ACCESS,i?SUB_CONTAINERS_AND_OBJECTS_INHERIT:NO_INHERITANCE);
        if(failure)goto done;granted++;
    }
    stage="integrity";failure=own_low_integrity(argv[2]);if(failure)goto done;
    stage="other-profile";
    if(FAILED(CreateAppContainerProfile(other_profile,other_profile,L"Other synthetic profile",NULL,0,&other_sid))){failure=ERROR_ACCESS_DENIED;goto done;}
    stage="desktop";failure=worker_desktop_create(&scope,profile,sid);if(failure)goto done;
    WorkerDesktop duplicate={0};
    if(!worker_desktop_create(&duplicate,profile,sid)){worker_desktop_close(&duplicate);failure=ERROR_INVALID_DATA;goto done;}
    stage="other-desktop";failure=worker_desktop_create(&other_scope,other_profile,other_sid);if(failure)goto done;
    stage="job";
    job=CreateJobObjectW(NULL,NULL);if(!job){failure=GetLastError();goto done;}
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits={0};limits.BasicLimitInformation.LimitFlags=JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    if(!SetInformationJobObject(job,JobObjectExtendedLimitInformation,&limits,sizeof(limits))){failure=GetLastError();goto done;}
    SIZE_T bytes=0;InitializeProcThreadAttributeList(NULL,2,0,&bytes);
    LPPROC_THREAD_ATTRIBUTE_LIST attrs=HeapAlloc(GetProcessHeap(),HEAP_ZERO_MEMORY,bytes);
    if(!attrs){failure=ERROR_NOT_ENOUGH_MEMORY;goto done;}
    if(!InitializeProcThreadAttributeList(attrs,2,0,&bytes)){failure=GetLastError();HeapFree(GetProcessHeap(),0,attrs);goto done;}
    SECURITY_CAPABILITIES caps={0};caps.AppContainerSid=sid;
    STARTUPINFOEXW si={0};si.StartupInfo.cb=sizeof(si);si.lpAttributeList=attrs;si.StartupInfo.lpDesktop=scope.name;
    wchar_t station[256];wcscpy(station,scope.name);*wcschr(station,L'\\')=0;
    wchar_t other_station[256];wcscpy(other_station,other_scope.name);*wcschr(other_station,L'\\')=0;
    wchar_t cmd[32768];swprintf(cmd,32768,L"\"%ls\" --child \"%ls\" \"%ls\" \"%ls\"",exe,argv[1],station,other_station);
    wchar_t env[32768]={0},*cursor=env,system_root[MAX_PATH];GetWindowsDirectoryW(system_root,MAX_PATH);
    const wchar_t *keys[]={L"APPDATA",L"HOME",L"LOCALAPPDATA",L"SystemRoot",L"TEMP",L"TMP",L"USERPROFILE"};
    for(size_t i=0;i<7;i++){int n=swprintf(cursor,(size_t)(32768-(cursor-env)),L"%ls=%ls",keys[i],i==3?system_root:argv[2]);cursor+=n+1;}*cursor=0;
    stage="spawn";
    if(!UpdateProcThreadAttribute(attrs,0,PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES,&caps,sizeof(caps),NULL,NULL) ||
       !UpdateProcThreadAttribute(attrs,0,PROC_THREAD_ATTRIBUTE_JOB_LIST,&job,sizeof(job),NULL,NULL) ||
       !CreateProcessW(exe,cmd,NULL,NULL,FALSE,CREATE_NO_WINDOW|CREATE_UNICODE_ENVIRONMENT|EXTENDED_STARTUPINFO_PRESENT,env,argv[2],&si.StartupInfo,&process))failure=GetLastError();
    DeleteProcThreadAttributeList(attrs);HeapFree(GetProcessHeap(),0,attrs);
    if(process.hProcess){if(WaitForSingleObject(process.hProcess,15000)!=WAIT_OBJECT_0){TerminateJobObject(job,99);WaitForSingleObject(process.hProcess,5000);}GetExitCodeProcess(process.hProcess,&code);}
done:
    if(job){TerminateJobObject(job,99);CloseHandle(job);}
    if(process.hThread)CloseHandle(process.hThread);if(process.hProcess)CloseHandle(process.hProcess);
    DWORD closed=worker_desktop_close(&scope);if(closed&&!failure)failure=closed;
    closed=worker_desktop_close(&other_scope);if(closed&&!failure)failure=closed;
    for(size_t i=granted;i>0;i--){DWORD e=acl_change(paths[i-1],sid,0,REVOKE_ACCESS,NO_INHERITANCE);if(e&&!failure)failure=e;}
    if(other_sid){if(FAILED(DeleteAppContainerProfile(other_profile))&&!failure)failure=ERROR_ACCESS_DENIED;FreeSid(other_sid);}
    if(FAILED(DeleteAppContainerProfile(profile))&&!failure)failure=ERROR_ACCESS_DENIED;FreeSid(sid);
    printf("{\"childExit\":%lu,\"cleanupError\":%lu,\"stage\":\"%s\",\"scope\":\"PRIVATE_DESKTOP_DLL_AND_OTHER_PROFILE_DENIAL_ONLY\"}\n",(unsigned long)code,(unsigned long)failure,stage);
    return code||failure?1:0;
}
