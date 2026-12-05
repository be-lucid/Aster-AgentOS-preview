"""Private pipe client to the independent original-query meter source."""
import os,subprocess,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT/'clients/python'))
from agentos_contracts import canonical,parse_strict
class QueryMeter:
 def __init__(self,root,tenant,domain):
  self.root=Path(root);self.root.mkdir(parents=True,exist_ok=True);self.error=(self.root/'stderr.txt').open('ab');env={k:v for k,v in os.environ.items() if k.upper() in {'SYSTEMROOT','WINDIR'}};env['PYTHONDONTWRITEBYTECODE']='1'
  self.process=subprocess.Popen([sys.executable,'-I','-S','-B',str(ROOT/'runtime/query_meter_source.py'),str(self.root/'source.db'),tenant,domain],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=self.error,env=env,creationflags=subprocess.CREATE_NO_WINDOW if os.name=='nt' else 0)
 def commit(self,query,digest):
  self.process.stdin.write(canonical({'queryId':query,'originalIntentDigest':digest})+b'\n');self.process.stdin.flush();data=self.process.stdout.readline(65537)
  if not data:raise RuntimeError('ORIGINAL_QUERY_METER_UNKNOWN')
  if len(data)>65536:raise ValueError('METER_FRAME_LIMIT')
  result=parse_strict(data)
  if 'error' in result:raise RuntimeError(result['error'])
  return result['ok']
 def close(self):
  if not self.process.stdin.closed:self.process.stdin.close()
  self.process.wait(10);self.process.stdout.close();self.error.close()
  return {'pid':self.process.pid,'waitCompleted':True,'exitCode':self.process.returncode,'scope':'FIXED_LOCAL_QUERY_COUNTER_SOURCE_NO_CHILDREN'}
