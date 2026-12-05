"""Exercise a local development Worker with a real B start guard; no provider."""
import argparse,hashlib,json,os,sys,traceback
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
def sha(p):
 with p.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def main():
 p=argparse.ArgumentParser();p.add_argument('--receipt',type=Path,required=True);p.add_argument('--case',required=True);p.add_argument('--engine',choices=('openjiuwen/python','agentscope/python'),default='openjiuwen/python');a=p.parse_args()
 if not a.case or any(x not in 'abcdefghijklmnopqrstuvwxyz0123456789-' for x in a.case):raise ValueError('INVALID_CASE')
 receipt=json.loads(a.receipt.read_bytes());install=Path(receipt['root']).resolve(strict=True);manifest=install/'installation-manifest.json'
 if sha(manifest)!=receipt['manifestSha256']:raise ValueError('MANIFEST_CHANGED')
 body=json.loads(manifest.read_bytes())
 if body['status']!='LOCAL_DEVELOPMENT_STAGED_NOT_RELEASED':raise ValueError('DEVELOPMENT_STAGE_REQUIRED')
 for name in ('runtime/managed.py','runtime/supervisor.py','runtime/start_guard.py','target/debug/kernel-host.exe','.tools/native-worker-backend/supervisor-backend.exe'):
  if sha(install/name)!=body['files'][name]:raise ValueError('INPUT_CHANGED:'+name)
 state=install/'evidence'/('managed-'+a.case)
 if state.exists():raise ValueError('FRESH_CASE_REQUIRED')
 os.environ['AGENTOS_STATE_ROOT']=body['authorityRoot'];sys.path.insert(0,str(install/'runtime'))
 from managed import Managed
 result={'status':'IN_PROGRESS','stageManifestSha256':receipt['manifestSha256'],'state':str(state),'engine':a.engine,'scope':'DEVELOPMENT_ONLY_REAL_B_GUARDED_OWNED_WORKER_NO_PROVIDER'};manager=None
 try:
  manager=Managed(state)
  if a.engine=='agentscope/python':
   from supervisor import Supervisor
   from capabilities import registered_image,describe
   from agentos_contracts import canonical
   manager.supervisor.close();manager.supervisor=Supervisor(state/'supervisor-agentscope',registered_image(a.engine)['image'],recovery_rpc=manager.kernel.rpc)
   manager.capabilities=describe(manager.supervisor);manager.engine_build=hashlib.sha256(canonical({'image':manager.supervisor.image.name,'adapter':manager.supervisor.adapter.name})).hexdigest()
  manager.setup();run=manager.apply(manager.bind('local-smoke'));started=manager.start(run,{'smokeOnly':True})
  events=[]
  while True:
   event=manager.supervisor.read_event(run['prepare'])
   if event is None:break
   events.append(event)
  terminal=manager.supervisor.wait_cleanup(run['prepare'])
  result.update(started=started,terminal=terminal,binding=run['binding'],events=events,providerCalls=0)
  if not started.get('pid') or not terminal.get('jobZeroActive') or not terminal.get('cleanupComplete') or terminal.get('exitCode')!=0:raise RuntimeError('WORKER_EXIT_NOT_CLEAN')
  guard=terminal.get('launchGuard',{})
  if not guard.get('createChecked') or not guard.get('resumeChecked') or guard.get('deniedPhase')!=0:raise RuntimeError('B_START_GUARD_NOT_PROVEN')
  booted=[e for e in events if e.get('event')=='booted'];loaded=[e for e in events if e.get('event')=='native-loaded']
  if len(booted)!=1 or len(loaded)!=1 or booted[0].get('credentialInherited') is not False or any(e.get('event') in ('request','worker-error') for e in events):raise RuntimeError('NATIVE_LOAD_NOT_PROVEN')
  result.update(status='PASS_LOCAL_B_GUARDED_WORKER_SMOKE')
 except Exception as e:
  result.update(status='FAILED_PRESERVED',errorType=type(e).__name__,error=str(e));traceback.print_exc()
 finally:
  if manager is not None:
   try:manager.close()
   except Exception as error:result.update(status='FAILED_PRESERVED',cleanupError=str(error))
 out=ROOT/'provenance'/('managed-worker-'+a.case+'.json')
 with out.open('x',encoding='utf8') as f:json.dump(result,f,indent=2);f.write('\n')
 print(json.dumps(result,indent=2));return 0 if result['status'].startswith('PASS_') else 1
if __name__=='__main__':sys.exit(main())
