"""Prepare a fresh development source copy bound to two locally built helper pins."""
import argparse,hashlib,json,subprocess,sys
from pathlib import Path,PurePosixPath
ROOT=Path(__file__).resolve().parents[1]
def sha(p):
 with p.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def main():
 p=argparse.ArgumentParser();p.add_argument('--helpers',type=Path,required=True);p.add_argument('--out',type=Path,required=True);a=p.parse_args()
 local=(ROOT/'.local-build').resolve();out=a.out.resolve();helpers=a.helpers.resolve(strict=True)
 if out==local or not out.is_relative_to(local) or out.exists() or helpers==local or not helpers.is_relative_to(local):raise ValueError('FRESH_LOCAL_PATH_REQUIRED')
 subprocess.run([sys.executable,'-B',str(ROOT/'verify_candidate.py')],cwd=ROOT,check=True)
 receipt=json.loads((helpers/'build-receipt.json').read_bytes());expected={'private-storage-probe.exe':'runtime/private_storage_probe.c','process-identity-probe.exe':'runtime/process_identity_probe.c'}
 if receipt.get('status')!='DEVELOPMENT_ONLY_NOT_PINNED_OR_INSTALLED':raise ValueError('HELPER_RECEIPT_INVALID')
 rows={x['output']:x for x in receipt['helpers']}
 if set(rows)!=set(expected):raise ValueError('HELPER_SET_INVALID')
 for name,source in expected.items():
  r=rows[name]
  if r['source']!=source or sha(ROOT/source)!=r['sourceSha256'] or sha(helpers/name)!=r['sha256']:raise ValueError('HELPER_CHANGED')
 manifest=json.loads((ROOT/'REVIEW-MANIFEST.json').read_bytes());out.mkdir(parents=True);target=out/'source';target.mkdir()
 for name in manifest['files']:
  if not (name in ('Cargo.toml','Cargo.lock') or name.startswith(('src/','runtime/','clients/','contracts/','tests/','fixtures/','config/','private/','tools/'))):continue
  rel=PurePosixPath(name)
  if rel.is_absolute() or any(x in ('.','..') or ':' in x or chr(92) in x for x in rel.parts):raise ValueError('INVALID_PATH')
  source=ROOT.joinpath(*rel.parts);dest=target.joinpath(*rel.parts);raw=source.read_bytes()
  if hashlib.sha256(raw).hexdigest()!=manifest['files'][name]['sha256']:raise ValueError('SOURCE_CHANGED:'+name)
  dest.parent.mkdir(parents=True,exist_ok=True);dest.write_bytes(raw)
 for name,old,new in [('src/writer_identity.rs','4bd9226365e0494af3f113a772fffe5dc9d920f25914df2427fa4eb1d66fe214',rows['process-identity-probe.exe']['sha256']),('tests/native_process_identity_boundary.rs','4bd9226365e0494af3f113a772fffe5dc9d920f25914df2427fa4eb1d66fe214',rows['process-identity-probe.exe']['sha256']),('src/private_storage_probe_pin.rs','37fe8a2883d48ebc0253445a030dd3d7d8b10a0dcc0deb079858f032dab579d6',rows['private-storage-probe.exe']['sha256'])]:
  f=target/name;data=f.read_bytes();
  if data.count(old.encode())!=1:raise ValueError('PIN_SOURCE_CHANGED:'+name)
  f.write_bytes(data.replace(old.encode(),new.encode()))
 report={'status':'LOCAL_DEVELOPMENT_SOURCE_NOT_INSTALLED','candidateManifestSha256':sha(ROOT/'REVIEW-MANIFEST.json'),'helperReceiptSha256':sha(helpers/'build-receipt.json'),'helperPins':{n:r['sha256'] for n,r in rows.items()},'files':{x.relative_to(target).as_posix():sha(x) for x in sorted(target.rglob('*')) if x.is_file()}}
 (out/'source-receipt.json').write_text(json.dumps(report,indent=2)+'\n',encoding='utf8');print('DEVELOPMENT_SOURCE_READY; NOT AN INSTALLATION')
if __name__=='__main__':main()
