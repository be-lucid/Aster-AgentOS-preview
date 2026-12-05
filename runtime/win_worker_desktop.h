/* A private noninteractive desktop for exactly one AppContainer profile.
 * USER32 dependencies (including ole32/_ctypes) need a connectable desktop in
 * service session 0. Never grant access to the caller's interactive desktop.
 * The backend is single-threaded while temporarily selecting the new station.
 */
#ifndef AGENTOS_WIN_WORKER_DESKTOP_H
#define AGENTOS_WIN_WORKER_DESKTOP_H
typedef struct {
    HWINSTA station;
    HDESK desktop;
    wchar_t name[256];
} WorkerDesktop;

static DWORD worker_desktop_close(WorkerDesktop *scope) {
    DWORD error=0;
    if(scope->desktop){if(!CloseDesktop(scope->desktop))error=GetLastError();else scope->desktop=NULL;}
    if(scope->station){if(!CloseWindowStation(scope->station)){if(!error)error=GetLastError();}else scope->station=NULL;}
    return error;
}

static DWORD worker_desktop_create(WorkerDesktop *scope,const wchar_t *profile,PSID app_sid) {
    DWORD error=0,bytes=0;HANDLE token=NULL;TOKEN_USER *user=NULL;
    LPWSTR owner_text=NULL,app_text=NULL;PSECURITY_DESCRIPTOR descriptor=NULL;
    HWINSTA previous=GetProcessWindowStation();int switched=0;
    if(!previous)return GetLastError();
    if(wcslen(profile)>180 || wcschr(profile,L'\\') || wcschr(profile,L'/'))return ERROR_INVALID_NAME;
    if(!OpenProcessToken(GetCurrentProcess(),TOKEN_QUERY,&token))return GetLastError();
    GetTokenInformation(token,TokenUser,NULL,0,&bytes);
    user=HeapAlloc(GetProcessHeap(),HEAP_ZERO_MEMORY,bytes);
    if(!user){error=ERROR_NOT_ENOUGH_MEMORY;goto done;}
    if(!GetTokenInformation(token,TokenUser,user,bytes,&bytes)){error=GetLastError();goto done;}
    if(!ConvertSidToStringSidW(user->User.Sid,&owner_text) || !ConvertSidToStringSidW(app_sid,&app_text)){error=GetLastError();goto done;}
    wchar_t sddl[512];
    /* Protected DACL: trusted owner can manage the objects; this profile gets
     * object use rights, never WRITE_DAC/WRITE_OWNER. No broad package ACE.
     * Low label applies only to these new private USER objects.
     */
    swprintf(sddl,512,L"D:P(A;;GA;;;%ls)(A;;0x0002037f;;;%ls)S:(ML;;NW;;;LW)",owner_text,app_text);
    if(!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl,SDDL_REVISION_1,&descriptor,NULL)){error=GetLastError();goto done;}
    SECURITY_ATTRIBUTES attributes={sizeof(attributes),descriptor,FALSE};
    wchar_t station_name[224];swprintf(station_name,224,L"%ls.WindowStation",profile);
    scope->station=CreateWindowStationW(station_name,CWF_CREATE_ONLY,WINSTA_ALL_ACCESS,&attributes);
    if(!scope->station){error=GetLastError();goto done;}
    if(!SetProcessWindowStation(scope->station)){error=GetLastError();goto done;}
    switched=1;
    LocalFree(descriptor);descriptor=NULL;
    swprintf(sddl,512,L"D:P(A;;GA;;;%ls)(A;;0x000201ff;;;%ls)S:(ML;;NW;;;LW)",owner_text,app_text);
    if(!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl,SDDL_REVISION_1,&descriptor,NULL)){error=GetLastError();goto done;}
    attributes.lpSecurityDescriptor=descriptor;
    scope->desktop=CreateDesktopW(L"Worker",NULL,NULL,0,0x000F01FF,&attributes);
    if(!scope->desktop){error=GetLastError();goto done;}
    swprintf(scope->name,256,L"%ls\\Worker",station_name);
done:
    if(switched && !SetProcessWindowStation(previous))error=GetLastError();
    if(descriptor)LocalFree(descriptor);if(owner_text)LocalFree(owner_text);if(app_text)LocalFree(app_text);
    if(user)HeapFree(GetProcessHeap(),0,user);if(token)CloseHandle(token);
    if(error)worker_desktop_close(scope);
    return error;
}
#endif
