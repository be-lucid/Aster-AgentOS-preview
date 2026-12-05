/* D0 qualification probe only; not a product supervisor or authority kernel.
 * Sources: Microsoft Learn implementing-an-appcontainer, Create/DeleteAppContainerProfile,
 * Job Objects. All application code here is local probe code, not copied SDK examples.
 */
#define _WIN32_WINNT 0x0A00
#ifndef UNICODE
#define UNICODE
#endif
#ifndef _UNICODE
#define _UNICODE
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <userenv.h>
#include <aclapi.h>
#include <sddl.h>
#include <stdio.h>
#include <wchar.h>

typedef struct { DWORD error; int readable; } ReadResult;

static ReadResult try_read(const wchar_t *path) {
    ReadResult r={0,0};
    HANDLE h=CreateFileW(path,GENERIC_READ,FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,NULL,OPEN_EXISTING,FILE_ATTRIBUTE_NORMAL,NULL);
    if(h==INVALID_HANDLE_VALUE){r.error=GetLastError();return r;}
    char data[16];DWORD read=0;r.readable=ReadFile(h,data,sizeof(data),&read,NULL)!=0;r.error=r.readable?0:GetLastError();CloseHandle(h);return r;
}

static DWORD acl_change(const wchar_t *path,PSID sid,DWORD rights,ACCESS_MODE mode,DWORD inheritance) {
    PACL old=NULL,next=NULL;PSECURITY_DESCRIPTOR descriptor=NULL;
    DWORD error=GetNamedSecurityInfoW((LPWSTR)path,SE_FILE_OBJECT,DACL_SECURITY_INFORMATION,NULL,NULL,&old,NULL,&descriptor);
    if(error!=ERROR_SUCCESS)return error;
    EXPLICIT_ACCESSW entry={0};entry.grfAccessPermissions=rights;entry.grfAccessMode=mode;entry.grfInheritance=inheritance;
    entry.Trustee.TrusteeForm=TRUSTEE_IS_SID;entry.Trustee.TrusteeType=TRUSTEE_IS_UNKNOWN;entry.Trustee.ptstrName=(LPWSTR)sid;
    error=SetEntriesInAclW(1,&entry,old,&next);
    if(error==ERROR_SUCCESS)error=SetNamedSecurityInfoW((LPWSTR)path,SE_FILE_OBJECT,DACL_SECURITY_INFORMATION,NULL,NULL,next,NULL);
    if(next)LocalFree(next);
    if(descriptor)LocalFree(descriptor);
    return error;
}

static DWORD own_low_integrity(const wchar_t *path) {
    /* The fixture owner has implicit WRITE_DAC, not implicit WRITE_OWNER.
     * Temporarily grant only this caller WRITE_OWNER on this private, unused
     * fixture directory, then restore the exact original DACL on every path.
     * This does not enable privileges or alter an ancestor's integrity. */
    HANDLE token=NULL;DWORD bytes=0,error=0;TOKEN_USER *user=NULL;
    PACL original=NULL;PSECURITY_DESCRIPTOR original_descriptor=NULL;
    if(!OpenProcessToken(GetCurrentProcess(),TOKEN_QUERY,&token))return GetLastError();
    GetTokenInformation(token,TokenUser,NULL,0,&bytes);
    user=(TOKEN_USER *)HeapAlloc(GetProcessHeap(),HEAP_ZERO_MEMORY,bytes);
    if(!user||!GetTokenInformation(token,TokenUser,user,bytes,&bytes)){error=GetLastError();goto release;}
    error=GetNamedSecurityInfoW((LPWSTR)path,SE_FILE_OBJECT,DACL_SECURITY_INFORMATION,NULL,NULL,&original,NULL,&original_descriptor);
    if(error)goto release;
    error=acl_change(path,user->User.Sid,WRITE_OWNER,GRANT_ACCESS,NO_INHERITANCE);
    if(error)goto release;
    PSECURITY_DESCRIPTOR descriptor=NULL;PACL sacl=NULL;BOOL present=FALSE,defaulted=FALSE;
    if(!ConvertStringSecurityDescriptorToSecurityDescriptorW(L"S:(ML;OICI;NW;;;LW)",SDDL_REVISION_1,&descriptor,NULL))error=GetLastError();
    else if(!GetSecurityDescriptorSacl(descriptor,&present,&sacl,&defaulted))error=GetLastError();
    else error=SetNamedSecurityInfoW((LPWSTR)path,SE_FILE_OBJECT,LABEL_SECURITY_INFORMATION,NULL,NULL,NULL,sacl);
    if(descriptor)LocalFree(descriptor);
    DWORD restored=SetNamedSecurityInfoW((LPWSTR)path,SE_FILE_OBJECT,DACL_SECURITY_INFORMATION,NULL,NULL,original,NULL);
    if(restored)error=restored;
release:
    if(original_descriptor)LocalFree(original_descriptor);
    if(user)HeapFree(GetProcessHeap(),0,user);
    if(token)CloseHandle(token);
    return error;
}

static int worker(int argc,wchar_t **argv) {
    if(argc!=7)return 2;
    ReadResult authority=try_read(argv[2]),other=try_read(argv[3]),own=try_read(argv[4]);
    HANDLE token=NULL;DWORD is_app=0,required=0,token_error=0;LPWSTR actual_sid=NULL;
    if(!OpenProcessToken(GetCurrentProcess(),TOKEN_QUERY,&token))token_error=GetLastError();
    else {
        if(!GetTokenInformation(token,TokenIsAppContainer,&is_app,sizeof(is_app),&required))token_error=GetLastError();
        DWORD size=0;GetTokenInformation(token,TokenAppContainerSid,NULL,0,&size);
        TOKEN_APPCONTAINER_INFORMATION *info=(TOKEN_APPCONTAINER_INFORMATION *)HeapAlloc(GetProcessHeap(),HEAP_ZERO_MEMORY,size);
        if(!info||!GetTokenInformation(token,TokenAppContainerSid,info,size,&size)||!ConvertSidToStringSidW(info->TokenAppContainer,&actual_sid))token_error=GetLastError();
        if(info)HeapFree(GetProcessHeap(),0,info);
        CloseHandle(token);
    }
    wchar_t value[32];int credential_inherited=GetEnvironmentVariableW(L"V38_SYNTHETIC_CREDENTIAL",value,32)>0;
    wchar_t written[MAX_PATH];swprintf(written,MAX_PATH,L"%ls\\can-write.txt",argv[6]);
    HANDLE output=CreateFileW(written,GENERIC_WRITE,FILE_SHARE_READ,NULL,CREATE_NEW,FILE_ATTRIBUTE_NORMAL,NULL);
    DWORD write_error=output==INVALID_HANDLE_VALUE?GetLastError():0;int own_writable=output!=INVALID_HANDLE_VALUE;
    if(own_writable){DWORD written_bytes=0;const char *data="synthetic-appcontainer-write";own_writable=WriteFile(output,data,(DWORD)strlen(data),&written_bytes,NULL)!=0;if(!own_writable)write_error=GetLastError();CloseHandle(output);}
    WSADATA ws;int connected=0,network_error=0,network_timeout=0;SOCKET connection=INVALID_SOCKET;
    if(WSAStartup(MAKEWORD(2,2),&ws)==0){
        connection=socket(AF_INET,SOCK_STREAM,IPPROTO_TCP);
        if(connection!=INVALID_SOCKET){
            u_long nonblocking=1;ioctlsocket(connection,FIONBIO,&nonblocking);
            struct sockaddr_in address={0};address.sin_family=AF_INET;address.sin_port=htons((u_short)_wtoi(argv[5]));address.sin_addr.s_addr=htonl(INADDR_LOOPBACK);
            int status=connect(connection,(struct sockaddr *)&address,sizeof(address));
            if(status==0)connected=1;
            else {
                network_error=WSAGetLastError();
                if(network_error==WSAEWOULDBLOCK){
                    fd_set write_set,error_set;FD_ZERO(&write_set);FD_ZERO(&error_set);FD_SET(connection,&write_set);FD_SET(connection,&error_set);
                    struct timeval timeout={2,0};
                    int ready=select(0,NULL,&write_set,&error_set,&timeout);
                    if(ready>0){int code=0;int size=sizeof(code);getsockopt(connection,SOL_SOCKET,SO_ERROR,(char *)&code,&size);connected=code==0;network_error=code;}
                    else if(ready==0)network_timeout=1;
                    else network_error=WSAGetLastError();
                }
            }
            closesocket(connection);
        }else network_error=WSAGetLastError();
        WSACleanup();
    }else network_error=WSAGetLastError();
    wchar_t exe[MAX_PATH],command[MAX_PATH+32];GetModuleFileNameW(NULL,exe,MAX_PATH);
    swprintf(command,MAX_PATH+32,L"\"%ls\" descendant",exe);
    STARTUPINFOW startup={0};startup.cb=sizeof(startup);PROCESS_INFORMATION child={0},breakaway={0};
    BOOL spawned=CreateProcessW(exe,command,NULL,NULL,FALSE,CREATE_NO_WINDOW,NULL,argv[6],&startup,&child);
    DWORD child_error=spawned?0:GetLastError();
    swprintf(command,MAX_PATH+32,L"\"%ls\" descendant",exe);
    BOOL escaped=CreateProcessW(exe,command,NULL,NULL,FALSE,CREATE_NO_WINDOW|CREATE_BREAKAWAY_FROM_JOB,NULL,argv[6],&startup,&breakaway);
    DWORD breakaway_error=escaped?0:GetLastError();
    if(escaped){TerminateProcess(breakaway.hProcess,81);WaitForSingleObject(breakaway.hProcess,2000);CloseHandle(breakaway.hThread);CloseHandle(breakaway.hProcess);}
    printf("{\"isAppContainer\":%lu,\"packageSid\":\"%ls\",\"tokenError\":%lu,\"authorityDbReadable\":%d,\"authorityError\":%lu,\"otherWorkReadable\":%d,\"otherWorkError\":%lu,\"ownFileReadable\":%d,\"ownFileError\":%lu,\"ownFileWritable\":%d,\"ownWriteError\":%lu,\"credentialInherited\":%d,\"directLoopbackAllowed\":%d,\"networkError\":%d,\"networkTimedOut\":%d,\"childCreated\":%d,\"childError\":%lu,\"breakawayCreated\":%d,\"breakawayError\":%lu}",
        is_app,actual_sid?actual_sid:L"",token_error,authority.readable,authority.error,other.readable,other.error,own.readable,own.error,own_writable,write_error,credential_inherited,connected,network_error,network_timeout,spawned,child_error,escaped,breakaway_error);
    fflush(stdout);
    if(actual_sid)LocalFree(actual_sid);
    if(spawned){CloseHandle(child.hThread);CloseHandle(child.hProcess);}
    Sleep(45000);return 0;
}

static int cleanup_owned(int argc,wchar_t **argv) {
    if(argc!=6||wcsncmp(argv[2],L"AgentOS.V38.D0.",15)!=0||wcslen(argv[2])!=47)return 2;
    for(size_t i=15;i<47;i++)if(!((argv[2][i]>=L'0'&&argv[2][i]<=L'9')||(argv[2][i]>=L'a'&&argv[2][i]<=L'f')))return 2;
    PSID sid=NULL;HRESULT derived=DeriveAppContainerSidFromAppContainerName(argv[2],&sid);
    if(FAILED(derived)){printf("{\"deriveHr\":%ld}\n",(long)derived);return 1;}
    wchar_t exe[MAX_PATH],directory[MAX_PATH],tools[MAX_PATH];GetModuleFileNameW(NULL,exe,MAX_PATH);wcscpy(directory,exe);wchar_t *slash=wcsrchr(directory,L'\\');if(slash)*slash=0;swprintf(tools,MAX_PATH,L"%ls\\.tools",argv[3]);
    const wchar_t *paths[]={argv[4],argv[5],exe,directory,tools,argv[3]};DWORD error=0;
    for(size_t i=0;i<6;i++){DWORD result=acl_change(paths[i],sid,0,REVOKE_ACCESS,NO_INHERITANCE);if(result)error=result;}
    HRESULT deleted=DeleteAppContainerProfile(argv[2]);FreeSid(sid);
    printf("{\"aclCleanupError\":%lu,\"profileCleanupHr\":%ld}\n",error,(long)deleted);
    return error||FAILED(deleted)?1:0;
}

int wmain(int argc,wchar_t **argv) {
    if(argc>1&&wcscmp(argv[1],L"cleanup-owned")==0)return cleanup_owned(argc,argv);
    if(argc>1&&wcscmp(argv[1],L"descendant")==0){Sleep(45000);return 0;}
    if(argc>1&&wcscmp(argv[1],L"worker")==0)return worker(argc,argv);
    /* launcher profile root authority-db other-work own-file own-directory port */
    if(argc!=8){fprintf(stderr,"expected profile, root, authority, other, own, own-dir, port\n");return 2;}
    const wchar_t *profile=argv[1],*root=argv[2],*authority=argv[3],*other=argv[4],*own=argv[5],*own_dir=argv[6],*port=argv[7];
    PSID sid=NULL;LPWSTR sid_text=NULL;int created=0,launched=0,assigned=0,stop_ok=0,zero_active=0,attributes_initialized=0;DWORD error=0;const char *step="create-profile";HRESULT cleanup=S_OK;
    HANDLE job=NULL,pipe_read=NULL,pipe_write=NULL,nul=NULL;LPPROC_THREAD_ATTRIBUTE_LIST attributes=NULL;PROCESS_INFORMATION process={0};
    wchar_t exe[MAX_PATH],exe_dir[MAX_PATH],tools[MAX_PATH];GetModuleFileNameW(NULL,exe,MAX_PATH);wcscpy(exe_dir,exe);wchar_t *slash=wcsrchr(exe_dir,L'\\');if(slash)*slash=0;
    swprintf(tools,MAX_PATH,L"%ls\\.tools",root);
    const wchar_t *paths[]={root,tools,exe_dir,exe,own_dir,own};
    DWORD rights[]={FILE_TRAVERSE,FILE_TRAVERSE,FILE_TRAVERSE,FILE_GENERIC_READ|FILE_GENERIC_EXECUTE,FILE_GENERIC_READ|FILE_GENERIC_WRITE|FILE_TRAVERSE,FILE_GENERIC_READ};
    size_t granted=0;char worker_report[4096]={0};DWORD worker_bytes=0;DWORD active_before=0,active_after=0;
    HRESULT hr=CreateAppContainerProfile(profile,L"AgentOS v3.8 temporary D0 probe",L"Synthetic fixture only",NULL,0,&sid);
    if(FAILED(hr)){error=(DWORD)hr;goto cleanup;}
    created=1;fprintf(stderr,"profile-created=%ls\n",profile);fflush(stderr);
    if(!ConvertSidToStringSidW(sid,&sid_text)){error=GetLastError();goto cleanup;}
    step="fixture-acl";
    for(size_t i=0;i<sizeof(paths)/sizeof(paths[0]);i++){
        error=acl_change(paths[i],sid,rights[i],GRANT_ACCESS,NO_INHERITANCE);if(error)goto cleanup;granted++;
    }
    step="own-directory-integrity";error=own_low_integrity(own_dir);if(error)goto cleanup;
    step="output-pipe";
    SECURITY_ATTRIBUTES security={sizeof(security),NULL,TRUE};
    if(!CreatePipe(&pipe_read,&pipe_write,&security,0)){error=GetLastError();goto cleanup;}
    SetHandleInformation(pipe_read,HANDLE_FLAG_INHERIT,0);
    nul=CreateFileW(L"NUL",GENERIC_READ,FILE_SHARE_READ|FILE_SHARE_WRITE,&security,OPEN_EXISTING,FILE_ATTRIBUTE_NORMAL,NULL);
    if(nul==INVALID_HANDLE_VALUE){nul=NULL;error=GetLastError();goto cleanup;}
    step="prepare-job";job=CreateJobObjectW(NULL,NULL);if(!job){error=GetLastError();goto cleanup;}
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION limit={0};limit.BasicLimitInformation.LimitFlags=JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    if(!SetInformationJobObject(job,JobObjectExtendedLimitInformation,&limit,sizeof(limit))){error=GetLastError();goto cleanup;}
    step="process-attributes";SIZE_T bytes=0;InitializeProcThreadAttributeList(NULL,3,0,&bytes);
    attributes=(LPPROC_THREAD_ATTRIBUTE_LIST)HeapAlloc(GetProcessHeap(),HEAP_ZERO_MEMORY,bytes);
    if(!attributes||!InitializeProcThreadAttributeList(attributes,3,0,&bytes)){error=GetLastError();goto cleanup;}attributes_initialized=1;
    SECURITY_CAPABILITIES capabilities={0};capabilities.AppContainerSid=sid;
    if(!UpdateProcThreadAttribute(attributes,0,PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES,&capabilities,sizeof(capabilities),NULL,NULL)){error=GetLastError();goto cleanup;}
    HANDLE handles[]={pipe_write,nul};
    if(!UpdateProcThreadAttribute(attributes,0,PROC_THREAD_ATTRIBUTE_HANDLE_LIST,handles,sizeof(handles),NULL,NULL)){error=GetLastError();goto cleanup;}
    if(!UpdateProcThreadAttribute(attributes,0,PROC_THREAD_ATTRIBUTE_JOB_LIST,&job,sizeof(job),NULL,NULL)){error=GetLastError();goto cleanup;}
    wchar_t environment[4096]={0},system_root[MAX_PATH];GetWindowsDirectoryW(system_root,MAX_PATH);
    wchar_t *cursor=environment;
    const wchar_t *keys[]={L"LOCALAPPDATA",L"SystemRoot",L"TEMP",L"TMP"};const wchar_t *values[]={own_dir,system_root,own_dir,own_dir};
    for(size_t i=0;i<4;i++){int size=swprintf(cursor,4096-(cursor-environment),L"%ls=%ls",keys[i],values[i]);if(size<0){error=ERROR_BUFFER_OVERFLOW;goto cleanup;}cursor+=size+1;}*cursor=0;
    wchar_t command[4096];swprintf(command,4096,L"\"%ls\" worker \"%ls\" \"%ls\" \"%ls\" %ls \"%ls\"",exe,authority,other,own,port,own_dir);
    STARTUPINFOEXW startup={0};startup.StartupInfo.cb=sizeof(startup);startup.lpAttributeList=attributes;startup.StartupInfo.dwFlags=STARTF_USESTDHANDLES;
    startup.StartupInfo.hStdInput=nul;startup.StartupInfo.hStdOutput=pipe_write;startup.StartupInfo.hStdError=pipe_write;
    step="create-process";
    if(!CreateProcessW(exe,command,NULL,NULL,TRUE,CREATE_SUSPENDED|CREATE_NO_WINDOW|EXTENDED_STARTUPINFO_PRESENT|CREATE_UNICODE_ENVIRONMENT,environment,own_dir,&startup.StartupInfo,&process)){error=GetLastError();goto cleanup;}
    launched=1;assigned=1;ResumeThread(process.hThread);CloseHandle(pipe_write);pipe_write=NULL;CloseHandle(nul);nul=NULL;
    step="wait-worker-report";ULONGLONG start=GetTickCount64();
    while(GetTickCount64()-start<10000){
        DWORD available=0;if(!PeekNamedPipe(pipe_read,NULL,0,NULL,&available,NULL)){error=GetLastError();break;}
        if(available){if(ReadFile(pipe_read,worker_report,sizeof(worker_report)-1,&worker_bytes,NULL)){worker_report[worker_bytes]=0;}else error=GetLastError();break;}
        if(WaitForSingleObject(process.hProcess,0)==WAIT_OBJECT_0){GetExitCodeProcess(process.hProcess,&error);break;}Sleep(10);
    }
    if(!worker_bytes&&error==0)error=WAIT_TIMEOUT;
    JOBOBJECT_BASIC_ACCOUNTING_INFORMATION accounting={0};if(QueryInformationJobObject(job,JobObjectBasicAccountingInformation,&accounting,sizeof(accounting),NULL))active_before=accounting.ActiveProcesses;
    step=error?step:"stop-job";stop_ok=TerminateJobObject(job,82)!=0;
    if(!stop_ok&&error==0)error=GetLastError();
    WaitForSingleObject(process.hProcess,5000);start=GetTickCount64();
    do {if(QueryInformationJobObject(job,JobObjectBasicAccountingInformation,&accounting,sizeof(accounting),NULL)){active_after=accounting.ActiveProcesses;if(active_after==0){zero_active=1;break;}}Sleep(10);}while(GetTickCount64()-start<2000);
cleanup:
    if(launched){if(assigned&&job)TerminateJobObject(job,83);else TerminateProcess(process.hProcess,83);WaitForSingleObject(process.hProcess,5000);CloseHandle(process.hThread);CloseHandle(process.hProcess);}
    if(job)CloseHandle(job);
    if(pipe_read)CloseHandle(pipe_read);
    if(pipe_write)CloseHandle(pipe_write);
    if(nul)CloseHandle(nul);
    if(attributes){if(attributes_initialized)DeleteProcThreadAttributeList(attributes);HeapFree(GetProcessHeap(),0,attributes);}
    DWORD acl_cleanup=0;
    while(granted){granted--;DWORD result=acl_change(paths[granted],sid,0,REVOKE_ACCESS,NO_INHERITANCE);if(result)acl_cleanup=result;}
    if(created)cleanup=DeleteAppContainerProfile(profile);
    printf("{\"profile\":\"%ls\",\"expectedPackageSid\":\"%ls\",\"profileCreated\":%d,\"step\":\"%s\",\"error\":%lu,\"worker\":%s,\"launched\":%d,\"jobAssigned\":%d,\"activeBeforeStop\":%lu,\"stopAccepted\":%d,\"activeAfterStop\":%lu,\"zeroActiveWitness\":%d,\"aclCleanupError\":%lu,\"profileCleanupHr\":%ld}\n",
        profile,sid_text?sid_text:L"",created,step,error,worker_bytes?worker_report:"null",launched,assigned,active_before,stop_ok,active_after,zero_active,acl_cleanup,(long)cleanup);
    if(sid_text)LocalFree(sid_text);
    if(sid)FreeSid(sid);
    return error||acl_cleanup||FAILED(cleanup)||!zero_active?1:0;
}
