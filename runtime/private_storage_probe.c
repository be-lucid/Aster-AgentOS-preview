#ifndef UNICODE
#define UNICODE
#endif
#ifndef _UNICODE
#define _UNICODE
#endif
#include <windows.h>
#include <aclapi.h>
#include <sddl.h>
#include <wchar.h>
#include <stdlib.h>
static PSID user; static WCHAR *us;
static int trusted(PSID sid,int owner){LPWSTR s=0;int ok=0;if(!sid||!ConvertSidToStringSidW(sid,&s))return 0;ok=!wcscmp(s,us)||!wcscmp(s,L"S-1-5-18")||!wcscmp(s,L"S-1-5-32-544")||(!owner&&!wcscmp(s,L"S-1-3-4"));LocalFree(s);return ok;}
static int check(WCHAR *p,int secret){WCHAR name[32768];DWORD full=GetFullPathNameW(p,32768,name,0);if(!full||full>=32768||name[1]!=L':'||name[2]!=L'\\')return 1;int leaf=1;for(;;){DWORD a=GetFileAttributesW(name);if(a==INVALID_FILE_ATTRIBUTES||(a&FILE_ATTRIBUTE_REPARSE_POINT))return 2;PSID owner=0;PACL acl=0;PSECURITY_DESCRIPTOR sd=0;if(GetNamedSecurityInfoW(name,SE_FILE_OBJECT,OWNER_SECURITY_INFORMATION|DACL_SECURITY_INFORMATION,&owner,0,&acl,0,&sd))return 3;int ok=owner&&acl&&trusted(owner,1);DWORD mask=wcslen(name)==3?0x100C0040:0x500D0156;if(secret&&leaf)mask|=0x90000001;for(DWORD i=0;ok&&i<acl->AceCount;i++){PACE_HEADER h;if(!GetAce(acl,i,(void**)&h)){ok=0;break;}if((h->AceFlags&INHERIT_ONLY_ACE)&&!(secret==2&&leaf))continue;if(h->AceType==ACCESS_ALLOWED_ACE_TYPE){ACCESS_ALLOWED_ACE *v=(void*)h;if((v->Mask&mask)&&!trusted(&v->SidStart,0))ok=0;}else if(h->AceType!=ACCESS_DENIED_ACE_TYPE&&h->AceType!=SYSTEM_AUDIT_ACE_TYPE&&h->AceType!=SYSTEM_ALARM_ACE_TYPE&&h->AceType!=SYSTEM_MANDATORY_LABEL_ACE_TYPE)ok=0;}LocalFree(sd);if(!ok)return 4;if(wcslen(name)==3)break;WCHAR *end=wcsrchr(name,L'\\');if(!end)return 5;if(end==name+2)end++;*end=0;leaf=0;}return 0;}
int wmain(int n,WCHAR **v){HANDLE tok=0;DWORD size=0;if(!OpenProcessToken(GetCurrentProcess(),TOKEN_QUERY,&tok))return 10;GetTokenInformation(tok,TokenUser,0,0,&size);TOKEN_USER *t=malloc(size);if(!t||!GetTokenInformation(tok,TokenUser,t,size,&size))return 11;CloseHandle(tok);user=t->User.Sid;if(!ConvertSidToStringSidW(user,&us))return 12;int code=20;if(n==3&&!wcscmp(v[1],L"check"))code=check(v[2],0);else if(n==3&&!wcscmp(v[1],L"secret"))code=check(v[2],1);else if(n==3&&!wcscmp(v[1],L"state"))code=check(v[2],2);else if(n==3&&!wcscmp(v[1],L"mkdir")){WCHAR sddl[512];swprintf(sddl,512,L"D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;%ls)",us);PSECURITY_DESCRIPTOR sd=0;if(ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl,SDDL_REVISION_1,&sd,0)){SECURITY_ATTRIBUTES sa={sizeof(sa),sd,FALSE};code=CreateDirectoryW(v[2],&sa)?0:21;LocalFree(sd);}}LocalFree(us);free(t);return code;}
