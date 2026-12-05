/* Private metadata-only process probe prototype. Not installed in a candidate.
 * No process mutation, debugging, memory access or business authority.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <fcntl.h>
#include <io.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int positive(const char *text, uint64_t maximum, uint64_t *value) {
    uint64_t number=0;
    if (!text || !*text || text[0]=='0') return 0;
    for (const unsigned char *at=(const unsigned char *)text; *at; ++at) {
        if (*at<'0' || *at>'9') return 0;
        unsigned int digit=(unsigned int)(*at-'0');
        if (number>maximum/10 || (number==maximum/10 && digit>maximum%10)) return 0;
        number=number*10+digit;
    }
    if (!number || number>maximum) return 0;
    *value=number;return 1;
}

static int line(char *buffer, size_t capacity) {
    if (!fgets(buffer,(int)capacity,stdin)) return 0;
    size_t size=strlen(buffer);
    if (!size || buffer[size-1]!='\n') return 0;
    buffer[size-1]='\0';return 1;
}

static int creation_time(DWORD pid, uint64_t *creation) {
    HANDLE process=OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION|SYNCHRONIZE,FALSE,pid);
    if (!process) return 0;
    FILETIME born,exited,kernel,user;
    int valid=GetProcessTimes(process,&born,&exited,&kernel,&user)!=0;
    if (valid) {
        ULARGE_INTEGER instant;instant.LowPart=born.dwLowDateTime;instant.HighPart=born.dwHighDateTime;
        *creation=(uint64_t)instant.QuadPart;
        valid=*creation!=0 && WaitForSingleObject(process,0)==WAIT_TIMEOUT;
    }
    CloseHandle(process);return valid;
}

int main(int argc, char **argv) {
    if (_setmode(_fileno(stdin),_O_BINARY)==-1 || _setmode(_fileno(stdout),_O_BINARY)==-1) return 4;
    if (argc==3 && strcmp(argv[1],"own")==0) {
        uint64_t pid,creation;
        if (!positive(argv[2],UINT32_MAX,&pid)) return 2;
        if (!creation_time((DWORD)pid,&creation)) return 3;
        if (printf("OWN %llu %llu\n",(unsigned long long)pid,(unsigned long long)creation)<0 || fflush(stdout)) return 4;
        return 0;
    }
    if (argc!=2 || strcmp(argv[1],"alive")!=0) return 2;
    char buffer[128];uint64_t count,pids[6],expected[6];
    if (!line(buffer,sizeof(buffer)) || !positive(buffer,6,&count)) return 2;
    for (uint64_t i=0;i<count;++i) {
        if (!line(buffer,sizeof(buffer))) return 2;
        char *space=strchr(buffer,' ');
        if (!space) return 2;
        *space='\0';
        if (!positive(buffer,UINT32_MAX,&pids[i]) || !positive(space+1,UINT64_MAX,&expected[i])) return 2;
    }
    if (fgetc(stdin)!=EOF || ferror(stdin)) return 2;
    for (uint64_t i=0;i<count;++i) {
        uint64_t actual;
        if (!creation_time((DWORD)pids[i],&actual) || actual!=expected[i]) return 3;
    }
    static const char success[]="LIVE_SDK_ACTORS_VALID";
    if (fwrite(success,1,sizeof(success)-1,stdout)!=sizeof(success)-1 || fflush(stdout)) return 4;
    return 0;
}
