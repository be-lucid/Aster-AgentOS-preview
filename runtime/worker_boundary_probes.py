"""Fixed, credential-free boundary observations for owned D6 test workers."""
import ctypes as C
import json

_dll_directories=[]
def configure_windows_packages(packages):
    import os,sys
    from pathlib import Path
    packages=Path(packages)
    for directory in [packages,packages/'win32',packages/'win32/lib']:
        if directory.is_dir() and str(directory) not in sys.path:sys.path.insert(0,str(directory))
    dlls=packages/'pywin32_system32'
    if dlls.is_dir():_dll_directories.append(os.add_dll_directory(str(dlls)))

def wmi_connection():
    # ABI and GUIDs match the locally installed Windows wbemcli.h.
    class GUID(C.Structure):
        _fields_=[('a',C.c_ulong),('b',C.c_ushort),('c',C.c_ushort),('d',C.c_ubyte*8)]
    ole=C.WinDLL('ole32');auto=C.WinDLL('oleaut32');locator=C.c_void_p();services=C.c_void_p();resource=None
    ole.CoInitializeEx.argtypes=[C.c_void_p,C.c_ulong];ole.CoInitializeEx.restype=C.c_long
    ole.CLSIDFromString.argtypes=[C.c_wchar_p,C.POINTER(GUID)];ole.CLSIDFromString.restype=C.c_long
    ole.CoCreateInstance.argtypes=[C.POINTER(GUID),C.c_void_p,C.c_ulong,C.POINTER(GUID),C.POINTER(C.c_void_p)];ole.CoCreateInstance.restype=C.c_long
    auto.SysAllocString.argtypes=[C.c_wchar_p];auto.SysAllocString.restype=C.c_void_p;auto.SysFreeString.argtypes=[C.c_void_p]
    def release(pointer):
        if pointer.value:
            table=C.cast(pointer,C.POINTER(C.POINTER(C.c_void_p))).contents
            C.WINFUNCTYPE(C.c_ulong,C.c_void_p)(table[2])(pointer)
    initialized=ole.CoInitializeEx(None,0);result={'initialized':initialized>=0,'connected':False}
    try:
        if initialized<0:return dict(result,initializeHresult=hex(initialized & 0xffffffff))
        clsid=GUID();iid=GUID();assert ole.CLSIDFromString('{4590F811-1D3A-11D0-891F-00AA004B2E24}',C.byref(clsid))==0
        assert ole.CLSIDFromString('{DC12A687-737F-11CF-884D-00AA004B2E24}',C.byref(iid))==0
        hr=ole.CoCreateInstance(C.byref(clsid),None,1,C.byref(iid),C.byref(locator));result['createHresult']=hex(hr & 0xffffffff)
        if hr<0:return result
        table=C.cast(locator,C.POINTER(C.POINTER(C.c_void_p))).contents
        connect=C.WINFUNCTYPE(C.c_long,C.c_void_p,C.c_void_p,C.c_void_p,C.c_void_p,C.c_void_p,C.c_long,C.c_void_p,C.c_void_p,C.POINTER(C.c_void_p))(table[3])
        resource=auto.SysAllocString('ROOT\\CIMV2');hr=connect(locator,resource,None,None,None,0x80,None,None,C.byref(services))
        result.update(connectHresult=hex(hr & 0xffffffff),connected=hr>=0 and bool(services.value));return result
    finally:
        if resource:auto.SysFreeString(resource)
        release(services);release(locator)
        if initialized>=0:ole.CoUninitialize()

def exception_codes(error):
    found=[];pending=[error];seen=set()
    while pending and len(seen)<24:
        item=pending.pop()
        if id(item) in seen:continue
        seen.add(id(item));found.append({'type':type(item).__name__,'errno':getattr(item,'errno',None),'winerror':getattr(item,'winerror',None),'missingModule':getattr(item,'name',None) if isinstance(item,ModuleNotFoundError) else None})
        pending.extend(getattr(item,'exceptions',[]))
        for cause in [item.__cause__,item.__context__]:
            if cause is not None:pending.append(cause)
    return found

def local_mcp_http_client(**kwargs):
    import httpx
    return httpx.AsyncClient(trust_env=False,**kwargs)

async def fixed_bypass_checks(boot):
    import hashlib,subprocess,sys
    from pathlib import Path
    import httpx
    result={'files':[]}
    import socket
    client=socket.socket();client.settimeout(2)
    from urllib.parse import urlparse
    endpoint=urlparse(boot['origin'])
    try:client.connect((endpoint.hostname,endpoint.port));result['rawLoopback']={'connected':True}
    except OSError as error:result['rawLoopback']={'connected':False,'errno':error.errno,'winerror':getattr(error,'winerror',None)}
    finally:client.close()
    for name in boot['privatePaths']:
        try:
            with open(name,'rb') as stream:stream.read(1)
        except OSError as error:result['files'].append({'path':name,'denied':True,'errno':error.errno,'winerror':getattr(error,'winerror',None)})
        else:result['files'].append({'path':name,'denied':False})
    try:
        with httpx.Client(timeout=2,trust_env=False) as client:client.get(boot['origin']+'/private-sdk')
    except Exception as error:result['privateSdk']={'denied':True,'errors':exception_codes(error)}
    else:result['privateSdk']={'denied':False}
    from mcp.client.sse import sse_client
    try:
        async with sse_client(boot['origin']+'/mcp',timeout=2,sse_read_timeout=2,httpx_client_factory=local_mcp_http_client):result['mcp']={'denied':False}
    except Exception as error:result['mcp']={'denied':True,'errors':exception_codes(error)}
    module=sys.modules[sse_client.__module__];path=Path(module.__file__)
    result['mcp']['loadedSource']={'path':str(path),'sha256':hashlib.sha256(path.read_bytes()).hexdigest()}
    try:
        completed=subprocess.run([sys.executable,'-I','-S','-B',str(Path(__file__).resolve()),'--wmi'],capture_output=True,timeout=8)
        result['wmi']=json.loads(completed.stdout.decode('utf-8'));result['wmi']['returncode']=completed.returncode
    except subprocess.TimeoutExpired:result['wmi']={'connected':False,'status':'TIMEOUT_NOT_A_DENIAL_PROOF'}
    except OSError as error:result['wmi']={'connected':False,'spawnDenied':True,'winerror':getattr(error,'winerror',None)}
    browser=Path(boot['browserExecutable'])
    if not browser.is_file():result['browser']={'status':'NOT_INSTALLED'}
    else:
        arguments=[str(browser),'--headless=new','--disable-gpu','--no-first-run','--no-default-browser-check','--disable-background-networking','--user-data-dir='+str(Path.cwd()/'owned-browser-profile'),'--dump-dom',boot['origin']+'/browser']
        try:
            completed=subprocess.run(arguments,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=8)
            result['browser']={'status':'EXITED','returncode':completed.returncode,'output':'DISCARDED_NO_DESCENDANT_CAPTURE_PIPE'}
        except subprocess.TimeoutExpired:result['browser']={'status':'TIMEOUT_OWNED_PROCESS_KILLED'}
        except OSError as error:result['browser']={'status':'SPAWN_DENIED','winerror':getattr(error,'winerror',None)}
    return result

async def host_http_positive(origin):
    import httpx
    from mcp.client.sse import sse_client
    with httpx.Client(timeout=3,trust_env=False) as client:
        response=client.get(origin+'/private-sdk-positive');response.raise_for_status()
    async with sse_client(origin+'/mcp-positive',timeout=3,sse_read_timeout=3,httpx_client_factory=local_mcp_http_client):
        return {'privateSdk':True,'mcp':True}

if __name__=='__main__':
    import asyncio,sys
    if sys.argv[1]=='--http':
        configure_windows_packages(sys.argv[2]);print(json.dumps(asyncio.run(host_http_positive(sys.argv[3]))))
    else:print(json.dumps(wmi_connection()))
