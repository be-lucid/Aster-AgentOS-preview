/* Private control pipe. A broken pipe is not by itself proof of parent exit. */
#define S_CONTROL_STOPPED ((DWORD)0xffffffffu)

static int s_stopped(void) {
    return WaitForSingleObject(s_parent, 0) == WAIT_OBJECT_0
        || GetFileAttributesW(s_stop) != INVALID_FILE_ATTRIBUTES;
}

static DWORD s_pipe_failure(DWORD error) {
    if (error == ERROR_BROKEN_PIPE || error == ERROR_PIPE_NOT_CONNECTED || error == ERROR_NO_DATA) {
        /* TerminateProcess may close inherited handles before signaling the process object. */
        ULONGLONG start = GetTickCount64();
        do {
            if (s_stopped()) return S_CONTROL_STOPPED;
            DWORD state = WaitForSingleObject(s_parent, 10);
            if (state == WAIT_OBJECT_0) return S_CONTROL_STOPPED;
            if (state == WAIT_FAILED) return GetLastError();
        } while (GetTickCount64() - start < 1000);
    }
    return error;
}

static DWORD s_line(char *line, size_t capacity, DWORD millis) {
    /* Probe chunks, then consume at most through the first newline. Never
       read ahead into the worker frame that the later pipe pump must forward.
       Per-byte filesystem probes can exhaust the existing guard deadline. */
    unsigned char buffered[4096];
    ULONGLONG start = GetTickCount64();
    size_t length = 0;
    HANDLE input = GetStdHandle(STD_INPUT_HANDLE);
    while (GetTickCount64() - start < millis) {
        if (s_stopped()) return S_CONTROL_STOPPED;
        DWORD available=0,visible=0,read=0;
        if (!PeekNamedPipe(input,buffered,sizeof(buffered),&visible,&available,NULL)) return s_pipe_failure(GetLastError());
        if (!visible) {Sleep(5);continue;}
        DWORD count=visible;
        for(DWORD i=0;i<visible;i++)if(buffered[i]=='\n'){count=i+1;break;}
        if(!ReadFile(input,buffered,count,&read,NULL))return s_pipe_failure(GetLastError());
        if(!read)return s_pipe_failure(ERROR_BROKEN_PIPE);
        for(DWORD i=0;i<read;i++){
            unsigned char next=buffered[i];buffered[i]=0;
            if (next == '\n') {
                line[length] = 0;
                return s_stopped() ? S_CONTROL_STOPPED : ERROR_SUCCESS;
            }
            if(next==0)return ERROR_INVALID_DATA;
            if (length + 1 >= capacity) return ERROR_INVALID_DATA;
            line[length++] = (char)next;
        }
    }
    return s_stopped() ? S_CONTROL_STOPPED : WAIT_TIMEOUT;
}
