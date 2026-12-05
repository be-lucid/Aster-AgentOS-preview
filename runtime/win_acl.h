/* Owned Host ACL updates; Source: Microsoft Learn SetNamedSecurityInfoW. */
#ifndef V38_WIN_ACL_H
#define V38_WIN_ACL_H
#include <windows.h>
#include <aclapi.h>
#ifdef V38_ACL_TEST_HOOK
static int v38_acl_test_locked=1;
static DWORD v38_acl_test_pause_ms=500;
#endif
static DWORD v38_acl_change(const wchar_t *path,PSID sid,DWORD rights,ACCESS_MODE mode,DWORD inheritance) {
    HANDLE mutex=NULL;int owned=0;
    int lock_required=1;
#ifdef V38_ACL_TEST_HOOK
    lock_required=v38_acl_test_locked;
#endif
    if(lock_required) {
        /* Default token DACL; non-inheritable. Never transfer this handle to a worker. */
        mutex=CreateMutexW(NULL,FALSE,L"Local\\AgentOS.v38.OwnedAclMerge.v1");
        if(!mutex)return GetLastError();
        DWORD wait=WaitForSingleObject(mutex,30000);
        if(wait!=WAIT_OBJECT_0 && wait!=WAIT_ABANDONED) {
            DWORD failure=wait==WAIT_FAILED?GetLastError():ERROR_TIMEOUT;
            CloseHandle(mutex);return failure;
        }
        owned=1;
    }
    PACL old=NULL,next=NULL;PSECURITY_DESCRIPTOR descriptor=NULL;
    DWORD error=GetNamedSecurityInfoW((LPWSTR)path,SE_FILE_OBJECT,DACL_SECURITY_INFORMATION,NULL,NULL,&old,NULL,&descriptor);
    if(error!=ERROR_SUCCESS)goto done;
    if(!old || !IsValidAcl(old)){error=ERROR_INVALID_ACL;goto done;}
#ifdef V38_ACL_TEST_HOOK
    fputs("ACL_READ\n",stdout);fflush(stdout);Sleep(v38_acl_test_pause_ms);
#endif
    EXPLICIT_ACCESSW entry={0};entry.grfAccessPermissions=rights;entry.grfAccessMode=mode;entry.grfInheritance=inheritance;
    entry.Trustee.TrusteeForm=TRUSTEE_IS_SID;entry.Trustee.TrusteeType=TRUSTEE_IS_UNKNOWN;entry.Trustee.ptstrName=(LPWSTR)sid;
    error=SetEntriesInAclW(1,&entry,old,&next);
    if(error==ERROR_SUCCESS)error=SetNamedSecurityInfoW((LPWSTR)path,SE_FILE_OBJECT,DACL_SECURITY_INFORMATION,NULL,NULL,next,NULL);
done:
    if(next)LocalFree(next);
    if(descriptor)LocalFree(descriptor);
    if(owned && !ReleaseMutex(mutex) && !error)error=GetLastError();
    if(mutex)CloseHandle(mutex);
    return error;
}
#endif
