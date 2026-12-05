"""Worker-side diagnostics only; never authority, billing or cleanup evidence."""
from contextlib import contextmanager
from pathlib import Path
import json,os,threading,time

class StartupTiming:
    def __init__(self,path):
        self.path=Path(path);self.path.open('x',encoding='utf-8').close()
        self.lock=threading.RLock();self.local=threading.local();self.sequence=0;self.span_sequence=0;self.tempdir=None;self.import_observer=None
    def write(self,stage,event,span,parent,*,stamps=None,**extra):
        stamps=stamps or (time.monotonic_ns(),time.time_ns(),time.process_time_ns())
        with self.lock:
            emitting=getattr(self.local,'emitting',False);self.local.emitting=True
            try:
                self.sequence+=1
                row=dict(version='worker-startup/1',sequence=self.sequence,stage=stage,event=event,span=span,parentSpan=parent,pid=str(os.getpid()),
                    monotonicNs=str(stamps[0]),utcEpochNs=str(stamps[1]),cpuNs=str(stamps[2]),diagnosticOnly=True,**extra)
                with self.path.open('a',encoding='utf-8') as output:output.write(json.dumps(row,separators=(',',':'))+'\n')
            finally:self.local.emitting=emitting
    @contextmanager
    def span(self,stage,*,origin=None):
        stack=getattr(self.local,'stack',[]);self.local.stack=stack
        with self.lock:self.span_sequence+=1;span=str(self.span_sequence)
        parent=stack[-1] if stack else None;self.write(stage,'begin',span,parent,stamps=origin);stack.append(span)
        try:yield
        except BaseException as error:
            self.write(stage,'end',span,parent,outcome='RAISED',errorType=type(error).__name__,errno=getattr(error,'errno',None),winerror=getattr(error,'winerror',None));raise
        else:self.write(stage,'end',span,parent,outcome='RETURNED')
        finally:stack.pop()
    def call(self,stage,original,*args,**kwargs):
        with self.span(stage):return original(*args,**kwargs)
    def observe_tempdir(self,module):
        original=module._get_default_tempdir
        def observed(*args,**kwargs):return self.call('tempdir-probe',original,*args,**kwargs)
        self.tempdir=(module,original,observed);module._get_default_tempdir=observed
    def restore_tempdir(self):
        if self.tempdir is not None:
            module,original,observed=self.tempdir
            if module._get_default_tempdir is observed:module._get_default_tempdir=original
            self.tempdir=None
    def observe_imports(self,threshold_ns=50_000_000):
        import builtins
        original=builtins.__import__
        def observed(name,globals=None,locals=None,fromlist=(),level=0):
            if getattr(self.local,'emitting',False):return original(name,globals,locals,fromlist,level)
            start=time.monotonic_ns();cpu=time.process_time_ns();depth=getattr(self.local,'import_depth',0);self.local.import_depth=depth+1;error=None
            try:return original(name,globals,locals,fromlist,level)
            except BaseException as caught:error=type(caught).__name__;raise
            finally:
                elapsed=time.monotonic_ns()-start;cpu_elapsed=time.process_time_ns()-cpu;self.local.import_depth=depth
                if elapsed>=threshold_ns or error is not None:
                    stack=getattr(self.local,'stack',[])
                    self.write('python-import','import',None,stack[-1] if stack else None,module=name,level=level,fromlist=list(fromlist or ()),depth=depth,wallNanoseconds=str(elapsed),cpuNanoseconds=str(cpu_elapsed),errorType=error)
        self.import_observer=(builtins,original,observed);builtins.__import__=observed
    def restore_imports(self):
        if self.import_observer is not None:
            module,original,observed=self.import_observer
            if module.__import__ is observed:module.__import__=original
            self.import_observer=None
