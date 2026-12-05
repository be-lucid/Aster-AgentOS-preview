#ifndef AGENTOS_WIN_IMAGE_ACL_BATCH_H
#define AGENTOS_WIN_IMAGE_ACL_BATCH_H
/* Private image-only coalescing. Each SID keeps the legacy rights and the
   existing ACL mutex remains the sole permission-update linearization lock. */
#include <sddl.h>
#define V40_ACL_SLOTS 32
#define V40_ACL_PATH 32768
#define V40_ACL_MAGIC 0x3441434cUL
#define V40_ACL_PENDING 1
#define V40_ACL_APPLYING 2
#define V40_ACL_ACK 3

typedef struct {
 DWORD state,pid,error,sid_bytes,rights,mode,inheritance;
 ULONGLONG sequence,creation;
 DWORD sid[SECURITY_MAX_SID_SIZE/sizeof(DWORD)];
 wchar_t path[V40_ACL_PATH];
} V40AclRequest;
typedef struct {DWORD magic,version,slots,bytes;ULONGLONG next;V40AclRequest requests[V40_ACL_SLOTS];} V40AclQueue;
typedef struct {HANDLE queue_lock,apply_lock,mapping;V40AclQueue *queue;ULONGLONG creation;} V40AclContext;
static V40AclContext v40_acl_context={0};
static DWORD v40_acl_names(wchar_t *mapping,wchar_t *lock) {
 HANDLE token=NULL;DWORD needed=0;TOKEN_USER *user=NULL;wchar_t *sid=NULL;DWORD error=ERROR_SUCCESS;
 if(!OpenProcessToken(GetCurrentProcess(),TOKEN_QUERY,&token))return GetLastError();
 GetTokenInformation(token,TokenUser,NULL,0,&needed);
 if(!needed){error=GetLastError();goto done;}
 user=HeapAlloc(GetProcessHeap(),0,needed);if(!user){error=ERROR_NOT_ENOUGH_MEMORY;goto done;}
 if(!GetTokenInformation(token,TokenUser,user,needed,&needed)||!ConvertSidToStringSidW(user->User.Sid,&sid)){error=GetLastError();goto done;}
 if(swprintf(mapping,384,L"Local\\AgentOS.v40.ImageAclQueue.v1.%ls",sid)<0 || swprintf(lock,384,L"Local\\AgentOS.v40.ImageAclQueueLock.v1.%ls",sid)<0)error=ERROR_BUFFER_OVERFLOW;
 done:if(sid)LocalFree(sid);if(user)HeapFree(GetProcessHeap(),0,user);if(token)CloseHandle(token);return error;
}
static DWORD v40_acl_take(HANDLE lock,DWORD timeout) {
 DWORD wait=WaitForSingleObject(lock,timeout);
 return wait==WAIT_OBJECT_0||wait==WAIT_ABANDONED?ERROR_SUCCESS:wait==WAIT_TIMEOUT?ERROR_TIMEOUT:GetLastError();
}
static DWORD v40_acl_open(void) {
 V40AclContext *c=&v40_acl_context;if(c->queue)return ERROR_SUCCESS;
 wchar_t mapping[384],lock[384];DWORD error=v40_acl_names(mapping,lock);if(error)return error;
 HANDLE token=NULL;DWORD needed=0;TOKEN_USER *user=NULL;wchar_t *sid=NULL;PSECURITY_DESCRIPTOR sd=NULL;wchar_t sddl[512];
 if(!OpenProcessToken(GetCurrentProcess(),TOKEN_QUERY,&token))return GetLastError();
 GetTokenInformation(token,TokenUser,NULL,0,&needed);user=HeapAlloc(GetProcessHeap(),0,needed);
 if(!user){error=ERROR_NOT_ENOUGH_MEMORY;goto done;}
 if(!GetTokenInformation(token,TokenUser,user,needed,&needed)||!ConvertSidToStringSidW(user->User.Sid,&sid)){error=GetLastError();goto done;}
 if(swprintf(sddl,512,L"D:P(A;;GA;;;SY)(A;;GA;;;%ls)",sid)<0){error=ERROR_BUFFER_OVERFLOW;goto done;}
 if(!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl,SDDL_REVISION_1,&sd,NULL)){error=GetLastError();goto done;}
 SECURITY_ATTRIBUTES sa={sizeof(sa),sd,FALSE};
 c->queue_lock=CreateMutexW(&sa,FALSE,lock);
 c->apply_lock=CreateMutexW(NULL,FALSE,L"Local\\AgentOS.v38.OwnedAclMerge.v1");
 if(!c->queue_lock||!c->apply_lock){error=GetLastError();goto done;}
 error=v40_acl_take(c->queue_lock,30000);if(error)goto done;
 SetLastError(ERROR_SUCCESS);c->mapping=CreateFileMappingW(INVALID_HANDLE_VALUE,&sa,PAGE_READWRITE,0,(DWORD)sizeof(V40AclQueue),mapping);
 DWORD existing=GetLastError();
 if(!c->mapping){error=GetLastError();ReleaseMutex(c->queue_lock);goto done;}
 c->queue=MapViewOfFile(c->mapping,FILE_MAP_READ|FILE_MAP_WRITE,0,0,sizeof(V40AclQueue));
 if(!c->queue){error=GetLastError();ReleaseMutex(c->queue_lock);goto done;}
 if(existing!=ERROR_ALREADY_EXISTS){ZeroMemory(c->queue,sizeof(*c->queue));c->queue->magic=V40_ACL_MAGIC;c->queue->version=1;c->queue->slots=V40_ACL_SLOTS;c->queue->bytes=sizeof(V40AclQueue);c->queue->next=1;}
 if(c->queue->magic!=V40_ACL_MAGIC||c->queue->version!=1||c->queue->slots!=V40_ACL_SLOTS||c->queue->bytes!=sizeof(V40AclQueue)){error=ERROR_INVALID_DATA;ReleaseMutex(c->queue_lock);goto done;}
 FILETIME created,exited,kernel,user_time;
 if(!GetProcessTimes(GetCurrentProcess(),&created,&exited,&kernel,&user_time))error=GetLastError();
 else c->creation=((ULONGLONG)created.dwHighDateTime<<32)|created.dwLowDateTime;
 if(!ReleaseMutex(c->queue_lock)&&!error)error=GetLastError();
 done:
 if(sd)LocalFree(sd);if(sid)LocalFree(sid);if(user)HeapFree(GetProcessHeap(),0,user);if(token)CloseHandle(token);
 if(error){if(c->queue)UnmapViewOfFile(c->queue);if(c->mapping)CloseHandle(c->mapping);if(c->queue_lock)CloseHandle(c->queue_lock);if(c->apply_lock)CloseHandle(c->apply_lock);ZeroMemory(c,sizeof(*c));}
 return error;
}
static int v40_acl_dead_ack(const V40AclRequest *r) {
 if(r->state!=V40_ACL_ACK)return 0;
 HANDLE process=OpenProcess(SYNCHRONIZE|PROCESS_QUERY_LIMITED_INFORMATION,FALSE,r->pid);
 if(!process)return GetLastError()==ERROR_INVALID_PARAMETER;
 FILETIME created,exited,kernel,user;int dead=0;
 if(GetProcessTimes(process,&created,&exited,&kernel,&user)){
  ULONGLONG actual=((ULONGLONG)created.dwHighDateTime<<32)|created.dwLowDateTime;
  dead=actual!=r->creation||WaitForSingleObject(process,0)==WAIT_OBJECT_0;
 }
 CloseHandle(process);return dead;
}
static int v40_acl_valid_request(const V40AclRequest *r) {
 size_t n=0;while(n<V40_ACL_PATH&&r->path[n])n++;
 return n>0&&n<V40_ACL_PATH&&r->sid_bytes<=SECURITY_MAX_SID_SIZE&&r->sid_bytes>=8&&IsValidSid((PSID)r->sid)&&GetLengthSid((PSID)r->sid)==r->sid_bytes
  &&((r->mode==GRANT_ACCESS&&r->rights==(FILE_GENERIC_READ|FILE_GENERIC_EXECUTE)&&r->inheritance==SUB_CONTAINERS_AND_OBJECTS_INHERIT)
    ||(r->mode==REVOKE_ACCESS&&!r->rights&&r->inheritance==NO_INHERITANCE));
}
/* Reapplying an interrupted grant must not grow duplicate per-SID ACEs. */
static int v40_acl_already_granted(PACL acl,const V40AclRequest *r) {
 if(r->mode!=GRANT_ACCESS)return 0;
 for(DWORD i=0;i<acl->AceCount;i++){
  ACE_HEADER *header=NULL;if(!GetAce(acl,i,(void**)&header))return 0;
  if(header->AceType==ACCESS_ALLOWED_ACE_TYPE && !(header->AceFlags&INHERITED_ACE)
    && (DWORD)(header->AceFlags&(OBJECT_INHERIT_ACE|CONTAINER_INHERIT_ACE|INHERIT_ONLY_ACE|NO_PROPAGATE_INHERIT_ACE))==r->inheritance){
   ACCESS_ALLOWED_ACE *ace=(ACCESS_ALLOWED_ACE*)header;
   if(EqualSid((PSID)&ace->SidStart,(PSID)r->sid)&&(ace->Mask&r->rights)==r->rights)return 1;
  }
 }
 return 0;
}
static DWORD v40_acl_apply(const wchar_t *path,V40AclQueue *q,const DWORD *indices,DWORD count) {
 PACL old=NULL,next=NULL;PSECURITY_DESCRIPTOR descriptor=NULL;
 DWORD error=GetNamedSecurityInfoW((LPWSTR)path,SE_FILE_OBJECT,DACL_SECURITY_INFORMATION,NULL,NULL,&old,NULL,&descriptor);
 if(error)return error;
 if(!old||!IsValidAcl(old)){error=ERROR_INVALID_ACL;goto done;}
 EXPLICIT_ACCESSW entries[V40_ACL_SLOTS];DWORD changes=0;ZeroMemory(entries,sizeof(entries));
 for(DWORD i=0;i<count;i++){
  V40AclRequest *r=&q->requests[indices[i]];if(v40_acl_already_granted(old,r))continue;
  EXPLICIT_ACCESSW *entry=&entries[changes++];entry->grfAccessPermissions=r->rights;entry->grfAccessMode=(ACCESS_MODE)r->mode;entry->grfInheritance=r->inheritance;
  entry->Trustee.TrusteeForm=TRUSTEE_IS_SID;entry->Trustee.TrusteeType=TRUSTEE_IS_UNKNOWN;entry->Trustee.ptstrName=(LPWSTR)r->sid;
 }
 if(changes){error=SetEntriesInAclW(changes,entries,old,&next);if(!error)error=SetNamedSecurityInfoW((LPWSTR)path,SE_FILE_OBJECT,DACL_SECURITY_INFORMATION,NULL,NULL,next,NULL);}
#ifdef V40_ACL_BATCH_TRACE
 fprintf(stderr,"V40_ACL_BATCH_APPLY %lu %lu %lu\n",(unsigned long)count,(unsigned long)changes,(unsigned long)error);fflush(stderr);
#endif
#ifdef V40_ACL_BATCH_TEST_HOOK
 if(GetEnvironmentVariableW(L"V40_ACL_DIE_AFTER_APPLY",NULL,0))ExitProcess(77);
#endif
 done:if(next)LocalFree(next);if(descriptor)LocalFree(descriptor);return error;
}
static DWORD v40_image_acl_change(const wchar_t *path,PSID sid,DWORD rights,ACCESS_MODE mode,DWORD inheritance) {
 if(!path||!sid||!IsValidSid(sid))return ERROR_INVALID_PARAMETER;
 size_t length=0;while(length<V40_ACL_PATH&&path[length])length++;if(!length||length>=V40_ACL_PATH)return ERROR_BUFFER_OVERFLOW;
 DWORD sid_bytes=GetLengthSid(sid);if(sid_bytes>SECURITY_MAX_SID_SIZE)return ERROR_INVALID_SID;
 if(!((mode==GRANT_ACCESS&&rights==(FILE_GENERIC_READ|FILE_GENERIC_EXECUTE)&&inheritance==SUB_CONTAINERS_AND_OBJECTS_INHERIT)||(mode==REVOKE_ACCESS&&!rights&&inheritance==NO_INHERITANCE)))return ERROR_INVALID_PARAMETER;
 DWORD error=v40_acl_open();if(error)return error;V40AclContext *c=&v40_acl_context;V40AclQueue *q=c->queue;
 error=v40_acl_take(c->queue_lock,30000);if(error)return error;
 if(q->magic!=V40_ACL_MAGIC||q->version!=1||q->slots!=V40_ACL_SLOTS||q->bytes!=sizeof(V40AclQueue)){ReleaseMutex(c->queue_lock);return ERROR_INVALID_DATA;}
 DWORD index=V40_ACL_SLOTS;
 for(DWORD i=0;i<V40_ACL_SLOTS;i++)if(!q->requests[i].state||v40_acl_dead_ack(&q->requests[i])){index=i;break;}
 if(index==V40_ACL_SLOTS){ReleaseMutex(c->queue_lock);return ERROR_NOT_ENOUGH_QUOTA;}
 if(!q->next||q->next==~(ULONGLONG)0){ReleaseMutex(c->queue_lock);return ERROR_ARITHMETIC_OVERFLOW;}
 V40AclRequest *own=&q->requests[index];ULONGLONG sequence=q->next++;
 own->pid=GetCurrentProcessId();own->creation=c->creation;own->sequence=sequence;own->error=ERROR_IO_PENDING;own->sid_bytes=sid_bytes;own->rights=rights;own->mode=mode;own->inheritance=inheritance;
 CopySid(SECURITY_MAX_SID_SIZE,(PSID)own->sid,sid);wcscpy(own->path,path);own->state=V40_ACL_PENDING;ReleaseMutex(c->queue_lock);
#ifdef V40_ACL_BATCH_TEST_HOOK
 if(GetEnvironmentVariableW(L"V40_ACL_ENQUEUE_NOTICE",NULL,0)){fputs("{\"queued\":true}\n",stdout);fflush(stdout);}
#endif
 ULONGLONG until=GetTickCount64()+30000;
 for(;;){
  ULONGLONG now=GetTickCount64();DWORD remaining=now>=until?0:(DWORD)(until-now);
  error=v40_acl_take(c->apply_lock,remaining);
  if(error){
   DWORD lock_error=v40_acl_take(c->queue_lock,30000);if(lock_error)return lock_error;
   if(own->sequence!=sequence){ReleaseMutex(c->queue_lock);return ERROR_INVALID_DATA;}
   if(own->state==V40_ACL_ACK){DWORD actual=own->error;own->state=0;ReleaseMutex(c->queue_lock);return actual;}
   /* Only an update not selected by any leader can be cancelled. Applying
      updates keep their exact identity and remain unknown until acknowledged. */
   if(own->state==V40_ACL_PENDING)own->state=0;
   ReleaseMutex(c->queue_lock);return error;
  }
  error=v40_acl_take(c->queue_lock,30000);if(error){ReleaseMutex(c->apply_lock);return error;}
  if(own->sequence!=sequence){ReleaseMutex(c->queue_lock);ReleaseMutex(c->apply_lock);return ERROR_INVALID_DATA;}
  if(own->state==V40_ACL_ACK){DWORD actual=own->error;own->state=0;ReleaseMutex(c->queue_lock);ReleaseMutex(c->apply_lock);return actual;}
  ReleaseMutex(c->queue_lock);
#ifdef V40_ACL_BATCH_TEST_HOOK
  if(GetEnvironmentVariableW(L"V40_ACL_HOLD_LEADER",NULL,0)){
   char gate[32];fputs("{\"leaderGate\":true}\n",stdout);fflush(stdout);
   if(!fgets(gate,sizeof(gate),stdin)){ReleaseMutex(c->apply_lock);return ERROR_BROKEN_PIPE;}
  }
#endif
  /* The short coalescing window adds no business validity or START authority. */
  Sleep(50);
  error=v40_acl_take(c->queue_lock,30000);if(error){ReleaseMutex(c->apply_lock);return error;}
  if(own->sequence!=sequence){ReleaseMutex(c->queue_lock);ReleaseMutex(c->apply_lock);return ERROR_INVALID_DATA;}
  if(own->state==V40_ACL_ACK){DWORD actual=own->error;own->state=0;ReleaseMutex(c->queue_lock);ReleaseMutex(c->apply_lock);return actual;}
  DWORD pending[V40_ACL_SLOTS],count=0;
  for(DWORD i=0;i<V40_ACL_SLOTS;i++){
   V40AclRequest *r=&q->requests[i];
   if((r->state==V40_ACL_PENDING||r->state==V40_ACL_APPLYING)&&_wcsicmp(r->path,path)==0){
    if(!v40_acl_valid_request(r)){ReleaseMutex(c->queue_lock);ReleaseMutex(c->apply_lock);return ERROR_INVALID_DATA;}
    DWORD at=count;while(at&&q->requests[pending[at-1]].sequence>r->sequence){pending[at]=pending[at-1];at--;}pending[at]=i;count++;
   }
  }
  DWORD indices[V40_ACL_SLOTS],selected=0;
  for(DWORD i=0;i<count;i++){
   DWORD candidate=pending[i];int duplicate=0;
   for(DWORD j=0;j<selected;j++)if(EqualSid((PSID)q->requests[indices[j]].sid,(PSID)q->requests[candidate].sid)){duplicate=1;break;}
   if(!duplicate){indices[selected++]=candidate;q->requests[candidate].state=V40_ACL_APPLYING;}
  }
  ReleaseMutex(c->queue_lock);
  if(!selected){ReleaseMutex(c->apply_lock);return ERROR_INVALID_DATA;}
  DWORD applied=v40_acl_apply(path,q,indices,selected);
  error=v40_acl_take(c->queue_lock,30000);if(error){ReleaseMutex(c->apply_lock);return error;}
  for(DWORD i=0;i<selected;i++){V40AclRequest *r=&q->requests[indices[i]];r->error=applied;r->state=V40_ACL_ACK;}
  int complete=own->state==V40_ACL_ACK;DWORD actual=own->error;if(complete)own->state=0;
  ReleaseMutex(c->queue_lock);ReleaseMutex(c->apply_lock);
  if(complete)return actual;
 }
}
/* The parent keeps this mapping alive. A capsule must not obtain a writable
   handle through either its namespace or the protected object DACL. */
static inline DWORD v40_image_acl_worker_queue_error(void) {
 wchar_t mapping[384],lock[384];DWORD error=v40_acl_names(mapping,lock);if(error)return error;
 HANDLE handle=OpenFileMappingW(FILE_MAP_WRITE,FALSE,mapping);
 if(handle){CloseHandle(handle);return ERROR_SUCCESS;}
 return GetLastError();
}

#endif
