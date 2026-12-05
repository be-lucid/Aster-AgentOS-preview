/* D4 owned-process backend. Reuse the already exercised Win32 ACL helpers. */
#define wmain d0_reference_main
#include "../tools/probe_appcontainer.c"
#undef wmain
#include "win_acl.h"
#include "win_acl_batch.h"
#include "win_worker_desktop.h"

static HANDLE s_parent=NULL,s_job=NULL;
static WorkerDesktop s_desktop={0};
static const wchar_t *s_stop=NULL,*s_report=NULL;
static int s_cleanup_complete=0;
/* Keep the image request out of the legacy mutex's private-directory queue.
   The caller may do this early only after the original job reached zero. */
static DWORD s_revoke_grants(const wchar_t *const *paths,PSID sid,size_t granted,int image_only,DWORD failure) {
    for(size_t i=granted;i>0;i--){
        if((i==1)!=image_only)continue;
        DWORD error=(i==1?v40_image_acl_change:v38_acl_change)(paths[i-1],sid,0,REVOKE_ACCESS,NO_INHERITANCE);
        if(error&&!failure)failure=error;
    }
    return failure;
}
static char s_guard_code[65]="NONE";
static int s_guard_create=0,s_guard_resume=0,s_guard_denied=0,s_guard_locked=0,s_guard_phase=0;
static int s_stats_valid=0;
static ULONGLONG s_user_ticks=0,s_kernel_ticks=0,s_io_write_bytes=0,s_job_peak_bytes=0;
static int s_json(const char *state,DWORD pid,ULONGLONG created,DWORD code,DWORD active,int zero,DWORD error,const char *probe) {
    wchar_t temp[32768];swprintf(temp,32768,L"%ls.tmp",s_report);
    HANDLE f=CreateFileW(temp,GENERIC_WRITE,0,NULL,CREATE_ALWAYS,FILE_ATTRIBUTE_NORMAL,NULL);
    if(f==INVALID_HANDLE_VALUE)return 0;
    char data[8192];int length=snprintf(data,sizeof(data),"{\"state\":\"%s\",\"pid\":%lu,\"creationTime\":\"%llu\",\"exitCode\":%lu,\"activeProcesses\":%lu,\"jobZeroActive\":%s,\"cleanupComplete\":%s,\"error\":%lu,\"probe\":%s,\"launchGuard\":{\"createChecked\":%s,\"resumeChecked\":%s,\"deniedPhase\":%d,\"lockedAtPublication\":%s,\"phase\":%d,\"denialCode\":\"%s\"},\"osAccounting\":{\"valid\":%s,\"scope\":\"OWN_JOB_INCLUDING_POLICY_PROBE_AND_DESCENDANTS\",\"user100ns\":\"%llu\",\"kernel100ns\":\"%llu\",\"allIoWriteTransferBytes\":\"%llu\",\"jobPeakMemoryBytes\":\"%llu\"}}\n",state,(unsigned long)pid,(unsigned long long)created,(unsigned long)code,(unsigned long)active,zero?"true":"false",s_cleanup_complete?"true":"false",(unsigned long)error,probe?probe:"null",s_guard_create?"true":"false",s_guard_resume?"true":"false",s_guard_denied,s_guard_locked?"true":"false",s_guard_phase,s_guard_code,s_stats_valid?"true":"false",(unsigned long long)s_user_ticks,(unsigned long long)s_kernel_ticks,(unsigned long long)s_io_write_bytes,(unsigned long long)s_job_peak_bytes);
    DWORD written=0;BOOL ok=length>0 && (size_t)length<sizeof(data) && WriteFile(f,data,(DWORD)length,&written,NULL) && written==(DWORD)length && FlushFileBuffers(f);
    CloseHandle(f);if(!ok)return 0;
    ULONGLONG start=GetTickCount64();do {
        /* ReplaceFile supports an existing shared-delete reader; MoveFileEx
           alone can return ACCESS_DENIED even with that reader sharing mode. */
        if(ReplaceFileW(s_report,temp,NULL,0,NULL,NULL))return 1;
        DWORD error=GetLastError();
        if(error==ERROR_FILE_NOT_FOUND && MoveFileExW(temp,s_report,MOVEFILE_WRITE_THROUGH))return 1;
        error=GetLastError();
        if(error!=ERROR_SHARING_VIOLATION && error!=ERROR_ACCESS_DENIED)break;
        Sleep(5);
    }while(GetTickCount64()-start<500);return 0;
}
#include "win_control_line.h"
#include "start_guard_native.h"
typedef struct {HANDLE from,to;} SCopy;
static DWORD WINAPI s_copy(LPVOID input) {
    SCopy *pair=(SCopy*)input;char buffer[8192];DWORD got=0,written=0;
    while(ReadFile(pair->from,buffer,sizeof(buffer),&got,NULL)&&got) {
        DWORD offset=0;while(offset<got){if(!WriteFile(pair->to,buffer+offset,got-offset,&written,NULL)||!written)return 0;offset+=written;}
    }return 0;
}
static int s_probe(int argc,wchar_t **argv) {
    if(argc!=5)return 2;
    HANDLE file=CreateFileW(argv[2],GENERIC_READ,FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,NULL,OPEN_EXISTING,0,NULL);
    DWORD file_error=file==INVALID_HANDLE_VALUE?GetLastError():0;if(file!=INVALID_HANDLE_VALUE)CloseHandle(file);
    wchar_t own[32768];swprintf(own,32768,L"%ls\\positive.txt",argv[3]);
    file=CreateFileW(own,GENERIC_WRITE,0,NULL,CREATE_ALWAYS,0,NULL);int writable=file!=INVALID_HANDLE_VALUE;if(writable)CloseHandle(file);
    HANDLE parent=OpenProcess(PROCESS_VM_READ|PROCESS_DUP_HANDLE,FALSE,(DWORD)wcstoul(argv[4],NULL,10));
    DWORD parent_error=parent?0:GetLastError();if(parent)CloseHandle(parent);
    HANDLE token=NULL;DWORD is_container=0,bytes=0;
    if(OpenProcessToken(GetCurrentProcess(),TOKEN_QUERY,&token)){GetTokenInformation(token,TokenIsAppContainer,&is_container,sizeof(is_container),&bytes);CloseHandle(token);}
    int secret=GetEnvironmentVariableW(L"V38_SYNTHETIC_CREDENTIAL",NULL,0)!=0;
    DWORD queue_error=v40_image_acl_worker_queue_error();
    int queue_denied=queue_error==ERROR_ACCESS_DENIED||queue_error==ERROR_FILE_NOT_FOUND;
    printf("{\"isAppContainer\":%lu,\"authorityError\":%lu,\"ownWritable\":%s,\"parentAccessError\":%lu,\"credentialInherited\":%s,\"imageAclQueueWriteError\":%lu}",(unsigned long)is_container,(unsigned long)file_error,writable?"true":"false",(unsigned long)parent_error,secret?"true":"false",(unsigned long)queue_error);fflush(stdout);
    return is_container==1&&file_error==ERROR_ACCESS_DENIED&&writable&&parent_error==ERROR_ACCESS_DENIED&&!secret&&queue_denied?0:3;
}
static int s_spawn(const wchar_t *exe,wchar_t *cmd,const wchar_t *cwd,wchar_t *environment,PSID sid,HANDLE input,HANDLE output,HANDLE error,PROCESS_INFORMATION *process) {
    SIZE_T size=0;InitializeProcThreadAttributeList(NULL,3,0,&size);
    LPPROC_THREAD_ATTRIBUTE_LIST attrs=HeapAlloc(GetProcessHeap(),HEAP_ZERO_MEMORY,size);if(!attrs)return 0;
    int initialized=0,ok=0;if(!InitializeProcThreadAttributeList(attrs,3,0,&size))goto done;initialized=1;
    SECURITY_CAPABILITIES caps={0};caps.AppContainerSid=sid;HANDLE handles[3]={input};size_t count=1;
    if(output!=input)handles[count++]=output;if(error!=input&&error!=output)handles[count++]=error;
    if(!UpdateProcThreadAttribute(attrs,0,PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES,&caps,sizeof(caps),NULL,NULL))goto done;
    if(!UpdateProcThreadAttribute(attrs,0,PROC_THREAD_ATTRIBUTE_HANDLE_LIST,handles,count*sizeof(HANDLE),NULL,NULL))goto done;
    if(!UpdateProcThreadAttribute(attrs,0,PROC_THREAD_ATTRIBUTE_JOB_LIST,&s_job,sizeof(s_job),NULL,NULL))goto done;
    STARTUPINFOEXW si={0};si.StartupInfo.cb=sizeof(si);si.StartupInfo.dwFlags=STARTF_USESTDHANDLES;si.StartupInfo.hStdInput=input;si.StartupInfo.hStdOutput=output;si.StartupInfo.hStdError=error;si.lpAttributeList=attrs;
    si.StartupInfo.lpDesktop=s_desktop.name;
    ok=CreateProcessW(exe,cmd,NULL,NULL,TRUE,CREATE_SUSPENDED|CREATE_NO_WINDOW|CREATE_UNICODE_ENVIRONMENT|EXTENDED_STARTUPINFO_PRESENT,environment,cwd,&si.StartupInfo,process)!=0;
    if(ok){
        HANDLE token=NULL;DWORD needed=0;int same=0;
        if(OpenProcessToken(process->hProcess,TOKEN_QUERY,&token)){
            GetTokenInformation(token,TokenAppContainerSid,NULL,0,&needed);
            void *info=HeapAlloc(GetProcessHeap(),HEAP_ZERO_MEMORY,needed);
            if(info&&GetTokenInformation(token,TokenAppContainerSid,info,needed,&needed))same=EqualSid(((TOKEN_APPCONTAINER_INFORMATION*)info)->TokenAppContainer,sid);
            if(info)HeapFree(GetProcessHeap(),0,info);CloseHandle(token);
        }
        if(!same){TerminateProcess(process->hProcess,87);WaitForSingleObject(process->hProcess,5000);CloseHandle(process->hProcess);CloseHandle(process->hThread);ZeroMemory(process,sizeof(*process));SetLastError(ERROR_ACCESS_DENIED);ok=0;}
    }
done: if(initialized)DeleteProcThreadAttributeList(attrs);HeapFree(GetProcessHeap(),0,attrs);return ok;
}
int wmain(int argc,wchar_t **argv) {
    if(argc>1&&wcscmp(argv[1],L"--policy-probe")==0)return s_probe(argc,argv);
    /* profile root image entry work protected-report protected-stop parent-pid authority-db */
    if(argc!=12)return 2;
    s_report=argv[6];s_stop=argv[7];DWORD parent_pid=(DWORD)wcstoul(argv[8],NULL,10);
    s_parent=OpenProcess(SYNCHRONIZE,FALSE,parent_pid);if(!s_parent)return 3;
    PSID sid=NULL;HRESULT hr=CreateAppContainerProfile(argv[1],L"AgentOS v3.8 native worker",L"Owned D4 scoped worker",NULL,0,&sid);
    if(FAILED(hr)){
        DWORD app_container=0,size=0;
        HANDLE token=NULL;
        if(OpenProcessToken(GetCurrentProcess(),TOKEN_QUERY,&token)){
            if(!GetTokenInformation(token,TokenIsAppContainer,&app_container,sizeof(app_container),&size))
                app_container=2;
            CloseHandle(token);
        }else app_container=2;
        char detail[128];
        snprintf(detail,sizeof(detail),"{\"stage\":\"CreateAppContainerProfile\",\"callerIsAppContainer\":%lu}",
                 (unsigned long)app_container);
        s_json("FAILED",0,0,0,0,0,(DWORD)hr,detail);
        fprintf(stderr,"CreateAppContainerProfile HRESULT=0x%08lx callerIsAppContainer=%lu\n",
                (unsigned long)(DWORD)hr,(unsigned long)app_container);
        CloseHandle(s_parent);
        return 4;
    }
    wchar_t exe[32768],backend_dir[32768],tools[32768],images[32768],system_root[MAX_PATH],python[32768];
    GetModuleFileNameW(NULL,exe,32768);wcscpy(backend_dir,exe);*wcsrchr(backend_dir,L'\\')=0;
    swprintf(tools,32768,L"%ls\\.tools",argv[2]);swprintf(images,32768,L"%ls\\native-worker",tools);swprintf(python,32768,L"%ls\\python\\python.exe",argv[3]);
    /* Grant only exact image/executable/private work, never mutate ancestor DACLs.
     * Traversal is checked by the actual AppContainer policy/native probes. */
    const wchar_t *paths[]={argv[3],exe,argv[5]};
    DWORD rights[]={FILE_GENERIC_READ|FILE_GENERIC_EXECUTE,FILE_GENERIC_READ|FILE_GENERIC_EXECUTE,FILE_GENERIC_READ|FILE_GENERIC_WRITE|FILE_GENERIC_EXECUTE};
    size_t granted=0;DWORD failure=0,code=0,active=0;int zero=0,prepared=0;char probe[4096]="null",command[32]={0};PROCESS_INFORMATION process={0};
    HANDLE child_in=NULL,write_in=NULL,read_out=NULL,child_out=NULL,child_err=NULL,nul=NULL,threads[3]={0};SCopy copies[3];
    SECURITY_ATTRIBUTES sa={sizeof(sa),NULL,TRUE};ULONGLONG creation=0;
    failure=worker_desktop_create(&s_desktop,argv[1],sid);if(failure)goto done;
    for(size_t i=0;i<3;i++){
        /* A queued update can be unknown after an interrupted acknowledgement.
           Revoke this exact SID on failure too; never leave a later grant behind
           a successful cleanup receipt. No SDK target exists at this stage. */
        if(i==0)granted=1;
        failure=(i==0?v40_image_acl_change:v38_acl_change)(paths[i],sid,rights[i],GRANT_ACCESS,(i==0||i==2)?SUB_CONTAINERS_AND_OBJECTS_INHERIT:NO_INHERITANCE);
        if(failure)goto done;granted=i+1;
    }
    failure=own_low_integrity(argv[5]);if(failure)goto done;
    s_job=CreateJobObjectW(NULL,NULL);if(!s_job){failure=GetLastError();goto done;}
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits={0};limits.BasicLimitInformation.LimitFlags=JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE|JOB_OBJECT_LIMIT_ACTIVE_PROCESS|JOB_OBJECT_LIMIT_JOB_MEMORY;limits.BasicLimitInformation.ActiveProcessLimit=4;limits.JobMemoryLimit=(SIZE_T)1024*1024*1024;
    if(!SetInformationJobObject(s_job,JobObjectExtendedLimitInformation,&limits,sizeof(limits))){failure=GetLastError();goto done;}
    wchar_t environment[32768]={0},*cursor=environment,cache[32768];GetWindowsDirectoryW(system_root,MAX_PATH);swprintf(cache,32768,L"%ls\\token-cache",argv[3]);
    const wchar_t *keys[]={L"APPDATA",L"HOME",L"LOCALAPPDATA",L"OPENBLAS_NUM_THREADS",L"SystemRoot",L"TEMP",L"TIKTOKEN_CACHE_DIR",L"TMP",L"USERPROFILE"};const wchar_t *values[]={argv[5],argv[5],argv[5],L"1",system_root,argv[5],cache,argv[5],argv[5]};
    for(size_t i=0;i<9;i++){int n=swprintf(cursor,(size_t)(32768-(cursor-environment)),L"%ls=%ls",keys[i],values[i]);cursor+=n+1;}*cursor=0;
    nul=CreateFileW(L"NUL",GENERIC_READ|GENERIC_WRITE,FILE_SHARE_READ|FILE_SHARE_WRITE,&sa,OPEN_EXISTING,0,NULL);if(nul==INVALID_HANDLE_VALUE){nul=NULL;failure=GetLastError();goto done;}
    if(!CreatePipe(&read_out,&child_out,&sa,0)){failure=GetLastError();goto done;}SetHandleInformation(read_out,HANDLE_FLAG_INHERIT,0);
    s_json("PREPARING",0,0,0,0,0,0,NULL);
    wchar_t cmd[32768];swprintf(cmd,32768,L"\"%ls\" --policy-probe \"%ls\" \"%ls\" %lu",exe,argv[9],argv[5],(unsigned long)parent_pid);
    if(!s_spawn(exe,cmd,argv[5],environment,sid,nul,child_out,nul,&process)){failure=GetLastError();goto done;}
    ResumeThread(process.hThread);CloseHandle(process.hThread);process.hThread=NULL;
    if(WaitForSingleObject(process.hProcess,5000)!=WAIT_OBJECT_0){failure=WAIT_TIMEOUT;goto done;}GetExitCodeProcess(process.hProcess,&code);CloseHandle(process.hProcess);process.hProcess=NULL;
    DWORD available=0,got=0;if(PeekNamedPipe(read_out,NULL,0,NULL,&available,NULL)&&available&&available<sizeof(probe)){ReadFile(read_out,probe,available,&got,NULL);probe[got]=0;}
    if(code||!got){failure=ERROR_ACCESS_DENIED;goto done;}
    /* The policy probe is not a native invocation. Never publish its PID as Start. */
    ZeroMemory(&process,sizeof(process));code=0;
    prepared=1;if(!s_json("PREPARED",0,0,0,0,1,0,probe)){failure=ERROR_WRITE_FAULT;goto done;}
    DWORD start_command=s_line(command,sizeof(command),120000);
    if(start_command!=ERROR_SUCCESS){
        if(start_command!=S_CONTROL_STOPPED && start_command!=WAIT_TIMEOUT)failure=start_command;
        goto done;
    }
    if(strcmp(command,"START")!=0){failure=ERROR_INVALID_DATA;goto done;}
    if(s_stopped()){zero=1;goto done;}
    if(!CreatePipe(&child_in,&write_in,&sa,0)){failure=GetLastError();goto done;}SetHandleInformation(write_in,HANDLE_FLAG_INHERIT,0);
    /* No protected report handle is ever inherited by the worker. */
    child_err=child_out;
    swprintf(cmd,32768,L"\"%ls\" -I -S -B \"%ls\" \"%ls\"",python,argv[4],argv[3]);
    if(!s_guard_enter(argv[2],argv[9],argv[10],argv[11],1,0,0,probe)){zero=1;goto done;}
    if(!s_spawn(python,cmd,argv[5],environment,sid,child_in,child_out,child_err,&process)){failure=GetLastError();goto done;}
    FILETIME created,exit_time,kernel,user;if(!GetProcessTimes(process.hProcess,&created,&exit_time,&kernel,&user)){failure=GetLastError();goto done;}creation=((ULONGLONG)created.dwHighDateTime<<32)|created.dwLowDateTime;
    if(!s_json("CREATED_SUSPENDED",process.dwProcessId,creation,0,1,0,0,probe)){failure=ERROR_WRITE_FAULT;goto done;}
    if(!s_guard_created_in_window(creation))goto done;
    s_guard_leave();
    if(!s_json("CREATED_SUSPENDED",process.dwProcessId,creation,0,1,0,0,probe)){failure=ERROR_WRITE_FAULT;goto done;}
    DWORD resume_command=s_line(command,sizeof(command),30000);
    if(resume_command!=ERROR_SUCCESS){
        if(resume_command!=S_CONTROL_STOPPED)failure=resume_command;
        goto done;
    }
    if(strcmp(command,"RESUME")!=0){failure=ERROR_INVALID_DATA;goto done;}
    if(s_stopped())goto done;
    if(!s_guard_enter(argv[2],argv[9],argv[10],argv[11],2,process.dwProcessId,creation,probe))goto done;
    DWORD resumed=ResumeThread(process.hThread);
    if(resumed!=1){failure=resumed==(DWORD)-1?GetLastError():ERROR_INVALID_DATA;goto done;}
    CloseHandle(process.hThread);process.hThread=NULL;
    copies[0]=(SCopy){GetStdHandle(STD_INPUT_HANDLE),write_in};copies[1]=(SCopy){read_out,GetStdHandle(STD_OUTPUT_HANDLE)};
    threads[0]=CreateThread(NULL,0,s_copy,&copies[0],0,NULL);threads[1]=CreateThread(NULL,0,s_copy,&copies[1],0,NULL);
    if(!threads[0]||!threads[1]){failure=GetLastError();goto done;}
    if(!s_json("RUNNING",process.dwProcessId,creation,0,1,0,0,probe)){failure=ERROR_WRITE_FAULT;goto done;}
    s_guard_leave();
    if(!s_json("RUNNING",process.dwProcessId,creation,0,1,0,0,probe)){failure=ERROR_WRITE_FAULT;goto done;}
    ULONGLONG start=GetTickCount64();
    while(!s_stopped()&&GetTickCount64()-start<120000&&WaitForSingleObject(process.hProcess,10)==WAIT_TIMEOUT){}
done:
    s_guard_leave();
    if(s_job){TerminateJobObject(s_job,86);JOBOBJECT_BASIC_ACCOUNTING_INFORMATION accounting={0};ULONGLONG start=GetTickCount64();do{if(QueryInformationJobObject(s_job,JobObjectBasicAccountingInformation,&accounting,sizeof(accounting),NULL)){active=accounting.ActiveProcesses;if(!active){zero=1;break;}}Sleep(10);}while(GetTickCount64()-start<5000);}
    if(s_job && zero){
        JOBOBJECT_BASIC_AND_IO_ACCOUNTING_INFORMATION statistics={0};JOBOBJECT_EXTENDED_LIMIT_INFORMATION peaks={0};
        if(QueryInformationJobObject(s_job,JobObjectBasicAndIoAccountingInformation,&statistics,sizeof(statistics),NULL) && QueryInformationJobObject(s_job,JobObjectExtendedLimitInformation,&peaks,sizeof(peaks),NULL)){
            s_stats_valid=1;s_user_ticks=(ULONGLONG)statistics.BasicInfo.TotalUserTime.QuadPart;s_kernel_ticks=(ULONGLONG)statistics.BasicInfo.TotalKernelTime.QuadPart;s_io_write_bytes=statistics.IoInfo.WriteTransferCount;s_job_peak_bytes=(ULONGLONG)peaks.PeakJobMemoryUsed;
        }
    }
    if(process.hProcess){WaitForSingleObject(process.hProcess,5000);GetExitCodeProcess(process.hProcess,&code);}
    /* Job exit and ACL/profile cleanup are distinct facts. Publish the first
       independently; cleanupComplete remains false until the final receipt. */
    if(zero)s_json("CLEANUP_PENDING",process.dwProcessId,creation,code,active,1,failure,probe);
    int image_revoke_attempted=0;
    if(zero){failure=s_revoke_grants(paths,sid,granted,1,failure);image_revoke_attempted=1;}
    for(size_t i=0;i<2;i++)if(threads[i]){CancelSynchronousIo(threads[i]);WaitForSingleObject(threads[i],500);CloseHandle(threads[i]);}
    if(process.hThread)CloseHandle(process.hThread);if(process.hProcess)CloseHandle(process.hProcess);
    if(write_in)CloseHandle(write_in);if(child_in)CloseHandle(child_in);if(read_out)CloseHandle(read_out);if(child_out)CloseHandle(child_out);if(nul)CloseHandle(nul);if(s_job)CloseHandle(s_job);
    failure=s_revoke_grants(paths,sid,granted,0,failure);
    if(!image_revoke_attempted)failure=s_revoke_grants(paths,sid,granted,1,failure);
    DWORD desktop_error=worker_desktop_close(&s_desktop);if(desktop_error&&!failure)failure=desktop_error;
    HRESULT cleanup=DeleteAppContainerProfile(argv[1]);FreeSid(sid);CloseHandle(s_parent);
    if(FAILED(cleanup)&&!failure)failure=(DWORD)cleanup;
    s_cleanup_complete=zero&&!failure;
    s_json(failure?"FAILED":process.dwProcessId?"EXITED":prepared?"STOPPED_BEFORE_START":"FAILED",process.dwProcessId,creation,code,active,zero,failure,probe);
    return failure?1:0;
}
