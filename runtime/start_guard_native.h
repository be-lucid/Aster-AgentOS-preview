/* The actor that can create/resume owns exclusion. A verifier crash cannot
   release it. sqlite3.c is the same pinned amalgamation used by the Rust Core. */
#include "sqlite3.h"
#define S_GUARD_FRAME (256u*1024u)
static sqlite3 *s_guard_db=NULL;
static ULONGLONG s_guard_create_until=0;
/* An observed late birth remains a real birth, but must never be resumed. */
static int s_guard_created_in_window(ULONGLONG creation) {
    if(s_guard_create_until && creation<s_guard_create_until)return 1;
    s_guard_denied=1;
    strcpy(s_guard_code,"CREATED_AFTER_ORIGINAL_WINDOW");
    return 0;
}
static HANDLE s_guard_configuration=NULL;
static void s_guard_leave(void) {
    if(s_guard_db){sqlite3_exec(s_guard_db,"ROLLBACK",NULL,NULL,NULL);sqlite3_close(s_guard_db);s_guard_db=NULL;}
    if(s_guard_configuration){CloseHandle(s_guard_configuration);s_guard_configuration=NULL;}
    s_guard_locked=0;
}
typedef struct {HANDLE pipe;char *bytes;DWORD length;int ok;} SGuardInput;
static DWORD WINAPI s_guard_write(LPVOID value) {
    SGuardInput *input=(SGuardInput*)value;DWORD offset=0;
    while(offset<input->length){DWORD sent=0;
        if(!WriteFile(input->pipe,input->bytes+offset,input->length-offset,&sent,NULL)||!sent)break;
        offset+=sent;
    }
    input->ok=offset==input->length;CloseHandle(input->pipe);return 0;
}
static int s_guard_verify(const wchar_t *root,const wchar_t *authority,const wchar_t *configuration,
                          const wchar_t *binding,const wchar_t *prepare,char *request,ULONGLONG *until) {
    if(wcspbrk(binding,L"\"\\\r\n")||wcspbrk(prepare,L"\"\\\r\n"))return 0;
    HANDLE input=NULL,writer=NULL,reader=NULL,output=NULL,nul_guard=NULL,thread=NULL;
    PROCESS_INFORMATION child={0};SECURITY_ATTRIBUTES sa={sizeof(sa),NULL,TRUE};int ok=0;
    SGuardInput bytes={0};wchar_t executable[32768],command[32768];
    swprintf(executable,32768,L"%ls\\target\\debug\\kernel-host.exe",root);
    int n=swprintf(command,32768,L"\"%ls\" \"%ls\" \"%ls\" --verify-start-guard \"%ls\" \"%ls\"",executable,authority,configuration,binding,prepare);
    if(n<=0||n>=32768)goto done;
    if(!CreatePipe(&input,&writer,&sa,S_GUARD_FRAME+1)||!CreatePipe(&reader,&output,&sa,4096))goto done;
    SetHandleInformation(writer,HANDLE_FLAG_INHERIT,0);SetHandleInformation(reader,HANDLE_FLAG_INHERIT,0);
    nul_guard=CreateFileW(L"NUL",GENERIC_WRITE,FILE_SHARE_READ|FILE_SHARE_WRITE,&sa,OPEN_EXISTING,0,NULL);
    if(nul_guard==INVALID_HANDLE_VALUE){nul_guard=NULL;goto done;}
    SIZE_T size=0;InitializeProcThreadAttributeList(NULL,1,0,&size);
    LPPROC_THREAD_ATTRIBUTE_LIST attributes=HeapAlloc(GetProcessHeap(),HEAP_ZERO_MEMORY,size);
    if(!attributes)goto done;
    int initialized=InitializeProcThreadAttributeList(attributes,1,0,&size)!=0;
    HANDLE handles[3]={input,output,nul_guard};
    STARTUPINFOEXW startup={0};startup.StartupInfo.cb=sizeof(startup);startup.StartupInfo.dwFlags=STARTF_USESTDHANDLES;
    startup.StartupInfo.hStdInput=input;startup.StartupInfo.hStdOutput=output;startup.StartupInfo.hStdError=nul_guard;startup.lpAttributeList=attributes;
    int started=initialized&&UpdateProcThreadAttribute(attributes,0,PROC_THREAD_ATTRIBUTE_HANDLE_LIST,handles,sizeof(handles),NULL,NULL)
        &&CreateProcessW(executable,command,NULL,NULL,TRUE,CREATE_NO_WINDOW|EXTENDED_STARTUPINFO_PRESENT,NULL,root,&startup.StartupInfo,&child);
    if(initialized)DeleteProcThreadAttributeList(attributes);HeapFree(GetProcessHeap(),0,attributes);
    if(!started)goto done;
    CloseHandle(input);input=NULL;CloseHandle(output);output=NULL;
    bytes=(SGuardInput){writer,request,(DWORD)strlen(request),0};
    thread=CreateThread(NULL,0,s_guard_write,&bytes,0,NULL);if(!thread)goto done;writer=NULL;
    char reply[128]={0};DWORD length=0;ULONGLONG began=GetTickCount64();int output_closed=0;
    while(GetTickCount64()-began<5000&&!s_stopped()){
        DWORD available=0,got=0;
        if(!output_closed&&!PeekNamedPipe(reader,NULL,0,NULL,&available,NULL)){
            DWORD error=GetLastError();
            if(error==ERROR_BROKEN_PIPE||error==ERROR_PIPE_NOT_CONNECTED||error==ERROR_NO_DATA)output_closed=1;
            else break;
        }
        /* EOF and process termination are different events. A valid final
           reply can precede stdout closure and DLL/process teardown. Still
           require original child exit code zero before accepting that reply. */
        if(available){
            DWORD room=(DWORD)sizeof(reply)-1-length;if(!room)break;
            if(!ReadFile(reader,reply+length,available<room?available:room,&got,NULL)||!got)break;
            length+=got;reply[length]=0;
        }
        if(WaitForSingleObject(child.hProcess,0)==WAIT_OBJECT_0){
            /* The final stdout write may occur after the preceding Peek. */
            while(PeekNamedPipe(reader,NULL,0,NULL,&available,NULL)&&available&&length<sizeof(reply)-1){
                DWORD room=(DWORD)sizeof(reply)-1-length;
                if(!ReadFile(reader,reply+length,available<room?available:room,&got,NULL)||!got)break;
                length+=got;reply[length]=0;
            }
            DWORD code=1;GetExitCodeProcess(child.hProcess,&code);
            if(code==0&&strncmp(reply,"DENY ",5)==0){
                size_t count=strcspn(reply+5,"\r\n");int safe=count>0&&count<=64;
                for(size_t i=0;i<count&&safe;i++)safe=(reply[5+i]>='A'&&reply[5+i]<='Z')||(reply[5+i]>='0'&&reply[5+i]<='9')||reply[5+i]=='_';
                if(safe){memcpy(s_guard_code,reply+5,count);s_guard_code[count]=0;}
            }
            if(code==0&&strchr(reply,'\n')){
                unsigned long long deadline=0;int consumed=0;
                if(sscanf(reply,"ALLOW %llu%n",&deadline,&consumed)==1&&strcmp(reply+consumed,"\r\n")==0){*until=(ULONGLONG)deadline;ok=1;}
                else if(sscanf(reply,"ALLOW %llu%n",&deadline,&consumed)==1&&strcmp(reply+consumed,"\n")==0){*until=(ULONGLONG)deadline;ok=1;}
            }
            break;
        }
        Sleep(1);
    }
done:
    if(child.hProcess){if(WaitForSingleObject(child.hProcess,0)!=WAIT_OBJECT_0)TerminateProcess(child.hProcess,89);WaitForSingleObject(child.hProcess,5000);}
    if(thread){CancelSynchronousIo(thread);WaitForSingleObject(thread,INFINITE);if(!bytes.ok)ok=0;CloseHandle(thread);}
    if(child.hThread)CloseHandle(child.hThread);if(child.hProcess)CloseHandle(child.hProcess);
    if(input)CloseHandle(input);if(writer)CloseHandle(writer);if(reader)CloseHandle(reader);if(output)CloseHandle(output);if(nul_guard)CloseHandle(nul_guard);
    return ok&&!s_stopped();
}
static int s_guard_enter(const wchar_t *root,const wchar_t *authority,const wchar_t *binding,const wchar_t *prepare,
                         int phase,DWORD pid,ULONGLONG creation,const char *probe) {
    char configuration_bytes[32768],authority_bytes[32768];wchar_t configuration[32768];
    char *request=HeapAlloc(GetProcessHeap(),HEAP_ZERO_MEMORY,S_GUARD_FRAME+1);int allowed=0;ULONGLONG until=0;
    strcpy(s_guard_code,"CONTROL_CONFIGURATION_READ_FAILED");if(!request)goto done;
    if(s_line(configuration_bytes,sizeof(configuration_bytes),5000)!=ERROR_SUCCESS)goto done;
    strcpy(s_guard_code,"CONTROL_ENVELOPE_READ_FAILED");
    if(s_line(request,S_GUARD_FRAME+1,5000)!=ERROR_SUCCESS)goto done;
    strcpy(s_guard_code,"CONFIGURATION_LOCK_FAILED");
    if(strchr(configuration_bytes,'"')||!MultiByteToWideChar(CP_UTF8,MB_ERR_INVALID_CHARS,configuration_bytes,-1,configuration,32768))goto done;
    s_guard_configuration=CreateFileW(configuration,GENERIC_READ,FILE_SHARE_READ,NULL,OPEN_EXISTING,FILE_ATTRIBUTE_NORMAL,NULL);
    if(s_guard_configuration==INVALID_HANDLE_VALUE){s_guard_configuration=NULL;goto done;}
    strcpy(s_guard_code,"B_WRITE_EXCLUSION_FAILED");
    if(!WideCharToMultiByte(CP_UTF8,WC_ERR_INVALID_CHARS,authority,-1,authority_bytes,sizeof(authority_bytes),NULL,NULL))goto done;
    if(sqlite3_libversion_number()<3051003||sqlite3_open_v2(authority_bytes,&s_guard_db,SQLITE_OPEN_READWRITE|SQLITE_OPEN_PRIVATECACHE|SQLITE_OPEN_NOMUTEX,NULL)!=SQLITE_OK)goto done;
    sqlite3_busy_timeout(s_guard_db,2000);
    if(sqlite3_exec(s_guard_db,"BEGIN IMMEDIATE;PRAGMA query_only=ON;",NULL,NULL,NULL)!=SQLITE_OK)goto done;
    s_guard_locked=1;s_guard_phase=phase;
    strcpy(s_guard_code,"GUARD_PUBLICATION_FAILED");
    if(!s_json(pid?"CREATED_SUSPENDED":"PREPARED",pid,creation,0,pid?1:0,pid?0:1,0,probe))goto done;
    strcpy(s_guard_code,"VERIFIER_NO_COMPLETE_ALLOW");
    if(!s_guard_verify(root,authority,configuration,binding,prepare,request,&until))goto done;
    FILETIME now;GetSystemTimeAsFileTime(&now);
    ULONGLONG ticks=((ULONGLONG)now.dwHighDateTime<<32)|now.dwLowDateTime;
    if(ticks>=until){strcpy(s_guard_code,"ORIGINAL_WINDOW_EXPIRED");goto done;}
    if(s_stopped())goto done;
    strcpy(s_guard_code,"NONE");allowed=1;if(phase==1){s_guard_create_until=until;s_guard_create=1;}else s_guard_resume=1;
done:
    if(request){SecureZeroMemory(request,S_GUARD_FRAME+1);HeapFree(GetProcessHeap(),0,request);}
    if(!allowed){s_guard_denied=phase;s_guard_leave();}
    return allowed;
}
