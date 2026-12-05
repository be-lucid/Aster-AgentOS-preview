#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#define EXPORT __declspec(dllexport)
#define LIMIT 32768
#define MAGIC 0x49564D31u
enum { IV_OK=0, IV_SCOPE=1, IV_MEMORY=2, IV_OS=3, IV_PATH=4, IV_SET=5, IV_REPARSE=6, IV_SIZE=7 };
typedef struct { wchar_t *name; uint32_t index; } Entry;
typedef struct { uint32_t magic,count; Entry *exact,*folded; } Context;

static wchar_t *copy_name(const wchar_t *s) {
    size_t n=wcslen(s); if(n>=LIMIT)return NULL;
    wchar_t *p=(wchar_t*)malloc((n+1)*sizeof(wchar_t)); if(p)memcpy(p,s,(n+1)*sizeof(wchar_t)); return p;
}
static int fold(wchar_t *s) {
    int ascii=1; for(wchar_t *p=s;*p;p++){if(*p==L'/')*p=L'\\';if(*p>127)ascii=0;}
    if(ascii){for(wchar_t *p=s;*p;p++)if(*p>=L'A'&&*p<=L'Z')*p+=L'a'-L'A';return 1;}
    wchar_t *temp=(wchar_t*)malloc(LIMIT*sizeof(wchar_t));if(!temp)return 0;
    int n=LCMapStringEx(LOCALE_NAME_INVARIANT,LCMAP_LOWERCASE,s,-1,temp,LIMIT,NULL,NULL,0);
    if(n>0)memcpy(s,temp,(size_t)n*sizeof(wchar_t));free(temp);return n>0;
}
static int entry_cmp(const void *a,const void *b){return wcscmp(((const Entry*)a)->name,((const Entry*)b)->name);}
static int handle_cmp(const void *a,const void *b){uintptr_t x=*(const uintptr_t*)a,y=*(const uintptr_t*)b;return x<y?-1:x>y?1:0;}
static Entry *find(Entry *entries,uint32_t count,wchar_t *name){Entry key={name,0};return (Entry*)bsearch(&key,entries,count,sizeof(Entry),entry_cmp);}
static int valid_name(const wchar_t *name) {
    if(!name||!*name||wcslen(name)>=LIMIT||wcschr(name,L':')||name[0]==L'/'||name[0]==L'\\')return 0;
    const wchar_t *part=name;
    for(const wchar_t *p=name;;p++){
        if(*p==L'\\')return 0;
        if(*p==L'/'||!*p){size_t n=(size_t)(p-part);if(!n||part[n-1]==L'.'||part[n-1]==L' '||(n==1&&*part==L'.')||(n==2&&part[0]==L'.'&&part[1]==L'.'))return 0;part=p+1;}
        if(!*p)break;
    }return 1;
}
EXPORT uint32_t IvAbi(void){return 1;}
EXPORT void IvClose(Context *c){
    if(!c||c->magic!=MAGIC)return;
    c->magic=0;
    if(c->exact)for(uint32_t i=0;i<c->count;i++)free(c->exact[i].name);
    if(c->folded)for(uint32_t i=0;i<c->count;i++)free(c->folded[i].name);
    free(c->exact);free(c->folded);free(c);
}
EXPORT uint32_t IvCreate(const wchar_t **names,uint32_t count,Context **out){
    if(!out)return IV_SCOPE;*out=NULL;
    if(!names||!count||count>100000)return IV_SCOPE;
    Context *c=(Context*)calloc(1,sizeof(Context));if(!c)return IV_MEMORY;
    c->magic=MAGIC;c->count=count;c->exact=(Entry*)calloc(count,sizeof(Entry));c->folded=(Entry*)calloc(count,sizeof(Entry));
    if(!c->exact||!c->folded){IvClose(c);return IV_MEMORY;}
    size_t total=0;
    for(uint32_t i=0;i<count;i++){
        if(!valid_name(names[i])||(total+=wcslen(names[i]))>16000000){IvClose(c);return IV_SCOPE;}
        wchar_t normalized[LIMIT];wcscpy(normalized,names[i]);
        if(!fold(normalized)){IvClose(c);return IV_MEMORY;}
        c->exact[i].name=copy_name(names[i]);c->folded[i].name=copy_name(normalized);c->exact[i].index=c->folded[i].index=i;
        if(!c->exact[i].name||!c->folded[i].name){IvClose(c);return IV_MEMORY;}
        for(wchar_t *p=c->exact[i].name;*p;p++)if(*p==L'/')*p=L'\\';
    }
    qsort(c->exact,count,sizeof(Entry),entry_cmp);qsort(c->folded,count,sizeof(Entry),entry_cmp);
    for(uint32_t i=1;i<count;i++)if(!wcscmp(c->folded[i-1].name,c->folded[i].name)){IvClose(c);return IV_SCOPE;}
    *out=c;return IV_OK;
}
static wchar_t *long_path(const wchar_t *root){
    size_t n=wcslen(root);if(n+9>=LIMIT)return NULL;
    wchar_t *p=(wchar_t*)calloc(LIMIT,sizeof(wchar_t));if(!p)return NULL;
    if(!wcsncmp(root,L"\\\\?\\",4))wcscpy(p,root);
    else if(!wcsncmp(root,L"\\\\",2)){wcscpy(p,L"\\\\?\\UNC\\");wcscat(p,root+2);}
    else {wcscpy(p,L"\\\\?\\");wcscat(p,root);}return p;
}
static int final(HANDLE handle,DWORD flags,wchar_t *out){DWORD n=GetFinalPathNameByHandleW(handle,out,LIMIT,flags);return n>0&&n<LIMIT;}
static void dos_path(wchar_t *s){
    if(!wcsncmp(s,L"\\\\?\\UNC\\",8)){memmove(s+2,s+8,(wcslen(s+8)+1)*sizeof(wchar_t));s[0]=s[1]=L'\\';}
    else if(!wcsncmp(s,L"\\\\?\\",4))memmove(s,s+4,(wcslen(s+4)+1)*sizeof(wchar_t));
}
typedef struct {Context *context;const uintptr_t *handles;const wchar_t *prefix;size_t prefix_len;uint32_t begin,end;LONG *seen;LONG *error;} PathWork;
static DWORD WINAPI path_worker(void *argument){
    PathWork *w=(PathWork*)argument;wchar_t *actual=(wchar_t*)malloc(LIMIT*sizeof(wchar_t));
    if(!actual){InterlockedCompareExchange(w->error,IV_MEMORY,0);return 0;}
    for(uint32_t i=w->begin;i<w->end;i++){
        if(!final((HANDLE)w->handles[i],VOLUME_NAME_NT,actual)||!fold(actual)||wcsncmp(actual,w->prefix,w->prefix_len)){InterlockedCompareExchange(w->error,IV_PATH,0);continue;}
        Entry *e=find(w->context->folded,w->context->count,actual+w->prefix_len);
        if(!e||InterlockedCompareExchange(&w->seen[e->index],1,0)!=0)InterlockedCompareExchange(w->error,IV_SET,0);
    }
    free(actual);return 0;
}
EXPORT uint32_t IvPaths(Context *c,const wchar_t *root,const uintptr_t *handles,uint32_t count){
    if(!c||c->magic!=MAGIC||!root||!handles||count!=c->count)return IV_SCOPE;
    uint32_t code=IV_OK;HANDLE directory=INVALID_HANDLE_VALUE;size_t prefix_len=0;
    wchar_t *opened=long_path(root),*actual=(wchar_t*)malloc(LIMIT*sizeof(wchar_t)),*prefix=(wchar_t*)malloc(LIMIT*sizeof(wchar_t)),*resolved=(wchar_t*)malloc(LIMIT*sizeof(wchar_t));
    LONG *seen=(LONG*)calloc(count,sizeof(LONG));uintptr_t *unique=(uintptr_t*)malloc(count*sizeof(uintptr_t));
    if(!opened||!actual||!prefix||!resolved||!seen||!unique){code=IV_MEMORY;goto done;}
    wcscpy(resolved,root);
    memcpy(unique,handles,count*sizeof(uintptr_t));qsort(unique,count,sizeof(uintptr_t),handle_cmp);
    for(uint32_t i=0;i<count;i++)if(!unique[i]||(i&&unique[i]==unique[i-1])){code=IV_SCOPE;goto done;}
    directory=CreateFileW(opened,FILE_READ_ATTRIBUTES,FILE_SHARE_READ,NULL,OPEN_EXISTING,FILE_FLAG_BACKUP_SEMANTICS,NULL);
    if(directory==INVALID_HANDLE_VALUE){code=IV_OS;goto done;}
    if(!final(directory,0,actual)){code=IV_PATH;goto done;}dos_path(actual);
    if(!fold(actual)||!fold(resolved)||wcscmp(actual,resolved)){code=IV_PATH;goto done;}
    if(!final(directory,VOLUME_NAME_NT,prefix)||!fold(prefix)){code=IV_PATH;goto done;}
    prefix_len=wcslen(prefix);if(prefix_len+2>=LIMIT){code=IV_PATH;goto done;}prefix[prefix_len++]=L'\\';prefix[prefix_len]=0;
    HANDLE threads[8];PathWork work[8];DWORD launched=0,n=count<8?count:8;LONG failure=0;
    for(DWORD i=0;i<n;i++){
        work[i]=(PathWork){c,handles,prefix,prefix_len,(uint32_t)((uint64_t)count*i/n),(uint32_t)((uint64_t)count*(i+1)/n),seen,&failure};
        threads[launched]=CreateThread(NULL,0,path_worker,&work[i],0,NULL);
        if(!threads[launched]){InterlockedCompareExchange(&failure,IV_OS,0);break;}launched++;
    }
    if(launched&&WaitForMultipleObjects(launched,threads,TRUE,INFINITE)!=WAIT_OBJECT_0)InterlockedCompareExchange(&failure,IV_OS,0);
    for(DWORD i=0;i<launched;i++){WaitForSingleObject(threads[i],INFINITE);CloseHandle(threads[i]);}
    code=(uint32_t)failure;
done:
    if(directory!=INVALID_HANDLE_VALUE)CloseHandle(directory);
    free(opened);free(actual);free(prefix);free(resolved);free(seen);free(unique);return code;
}

/* Optional ABI1 acceleration. The caller owns the exact retained Popen process
 * handle; every source is still duplicated with the same access and no inherit.
 * No validation or authority is inferred from duplication succeeding. */
EXPORT uint32_t IvDuplicate(Context *c,uintptr_t target,const uintptr_t *handles,uint32_t count,uintptr_t *copies){
    if(!c||c->magic!=MAGIC||!target||!handles||!copies||count!=c->count)return IV_SCOPE;
    uint32_t made=0;memset(copies,0,count*sizeof(uintptr_t));HANDLE own=GetCurrentProcess();
    for(;made<count;made++){
        HANDLE copied=NULL;
        if(!DuplicateHandle(own,(HANDLE)handles[made],(HANDLE)target,&copied,0,FALSE,DUPLICATE_SAME_ACCESS))break;
        copies[made]=(uintptr_t)copied;
    }
    if(made==count)return IV_OK;
    for(uint32_t i=0;i<made;i++){
        HANDLE local=NULL;
        if(DuplicateHandle((HANDLE)target,(HANDLE)copies[i],own,&local,0,FALSE,DUPLICATE_SAME_ACCESS|DUPLICATE_CLOSE_SOURCE))CloseHandle(local);
        copies[i]=0;
    }
    return IV_OS;
}
typedef struct Pending { wchar_t *path,*relative;struct Pending *next; } Pending;
static void free_pending(Pending *p){while(p){Pending *next=p->next;free(p->path);free(p->relative);free(p);p=next;}}
EXPORT uint32_t IvNamespace(Context *c,const wchar_t *root,const uint64_t *sizes,uint32_t strict){
    if(!c||c->magic!=MAGIC||!root||strict>1||(strict&&!sizes))return IV_SCOPE;
    uint32_t code=IV_OK,found=0;HANDLE search=INVALID_HANDLE_VALUE;Pending *pending=NULL,*active=NULL;
    unsigned char *seen=(unsigned char*)calloc(c->count,1);wchar_t *opened=long_path(root);
    if(!seen||!opened){code=IV_MEMORY;goto done;}
    DWORD attrs=GetFileAttributesW(opened);if(attrs==INVALID_FILE_ATTRIBUTES){code=IV_OS;goto done;}if(attrs&FILE_ATTRIBUTE_REPARSE_POINT){code=IV_REPARSE;goto done;}
    pending=(Pending*)calloc(1,sizeof(Pending));if(!pending){code=IV_MEMORY;goto done;}
    pending->path=opened;opened=NULL;pending->relative=copy_name(L"");if(!pending->relative){code=IV_MEMORY;goto done;}
    while(pending){
        active=pending;pending=active->next;active->next=NULL;
        size_t plen=wcslen(active->path),rlen=wcslen(active->relative);if(plen+3>=LIMIT){code=IV_PATH;goto done;}
        wchar_t *pattern=(wchar_t*)malloc(LIMIT*sizeof(wchar_t));if(!pattern){code=IV_MEMORY;goto done;}
        wcscpy(pattern,active->path);wcscat(pattern,L"\\*");WIN32_FIND_DATAW data;
        search=FindFirstFileExW(pattern,FindExInfoBasic,&data,FindExSearchNameMatch,NULL,0);free(pattern);
        if(search==INVALID_HANDLE_VALUE){code=IV_OS;goto done;}
        do {
            if(!wcscmp(data.cFileName,L".")||!wcscmp(data.cFileName,L".."))continue;
            DWORD a=data.dwFileAttributes;int dir=(a&FILE_ATTRIBUTE_DIRECTORY)!=0;
            if(a&FILE_ATTRIBUTE_REPARSE_POINT){code=IV_REPARSE;goto done;}
            size_t n=wcslen(data.cFileName);if(plen+n+2>=LIMIT||rlen+n+2>=LIMIT){code=IV_PATH;goto done;}
            wchar_t relative[LIMIT];wcscpy(relative,active->relative);wcscat(relative,data.cFileName);
            if(dir){
                Pending *next=(Pending*)calloc(1,sizeof(Pending));if(!next){code=IV_MEMORY;goto done;}
                next->path=(wchar_t*)malloc((plen+n+2)*sizeof(wchar_t));
                wcscat(relative,L"\\");next->relative=copy_name(relative);
                if(!next->path||!next->relative){free_pending(next);code=IV_MEMORY;goto done;}
                wcscpy(next->path,active->path);wcscat(next->path,L"\\");wcscat(next->path,data.cFileName);next->next=pending;pending=next;
            } else {
                Entry *e=find(c->exact,c->count,relative);if(!e||seen[e->index]){code=IV_SET;goto done;}
                uint64_t size=((uint64_t)data.nFileSizeHigh<<32)|data.nFileSizeLow;
                if(strict&&sizes[e->index]!=size){code=IV_SIZE;goto done;}seen[e->index]=1;found++;
            }
        }while(FindNextFileW(search,&data));
        if(GetLastError()!=ERROR_NO_MORE_FILES){code=IV_OS;goto done;}
        FindClose(search);search=INVALID_HANDLE_VALUE;free_pending(active);active=NULL;
    }
    if(found!=c->count)code=IV_SET;
done:
    if(search!=INVALID_HANDLE_VALUE)FindClose(search);free_pending(active);free_pending(pending);free(opened);free(seen);return code;
}
