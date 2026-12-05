"""Normalize two pinned PyPI SDK files to the recorded CRLF C67 baseline."""
import argparse,hashlib,json,os,uuid
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
PINS={'openjiuwen/agent_teams/__init__.py':'90f9c5d7e89af2f547174b6db3c38533ed6abe1f9ff2c949dc6a2c09b8673dbe','openjiuwen/agent_teams/runtime/__init__.py':'68abffb37d4157717edab68cdae7bfdd933dedeff5a993cb93ab43d1a61e6b95'}
def sha(b):return hashlib.sha256(b).hexdigest()
def main():
 p=argparse.ArgumentParser();p.add_argument('--image-root',required=True,type=Path);a=p.parse_args();image=a.image_root.resolve(strict=True);local=(ROOT/'.local-build').resolve()
 if image==local or not image.is_relative_to(local):raise ValueError('IMAGE_COPY_MUST_BE_LOCAL')
 rows=json.loads((ROOT/'provenance/c67-sdk-patches.json').read_bytes())['patches'];expected={r['target']:r['beforeSha256'] for r in rows if r['engine']=='openjiuwen'}
 if set(expected)!=set(PINS):raise ValueError('SDK_PATCH_INVENTORY')
 changes=[]
 for name,official in PINS.items():
  f=image/name
  if f.is_symlink() or not f.resolve(strict=True).is_relative_to(image):raise ValueError('SDK_PATH_INVALID')
  raw=f.read_bytes()
  if sha(raw)==expected[name]:continue
  if sha(raw)!=official or b'\r\n' in raw:raise ValueError('OFFICIAL_WHEEL_INPUT_REQUIRED:'+name)
  new=raw.replace(b'\n',b'\r\n')
  if sha(new)!=expected[name]:raise ValueError('NORMALIZED_BASELINE_MISMATCH:'+name)
  changes.append((name,f,raw,new))
 if not changes:print('C67_CRLF_BASELINE_ALREADY_READY');return
 backup=local/('sdk-normalization-backup-'+uuid.uuid4().hex);backup.mkdir()
 for name,f,raw,new in changes:
  b=backup/name;b.parent.mkdir(parents=True,exist_ok=True)
  with b.open('xb') as out:out.write(raw);out.flush();os.fsync(out.fileno())
 (backup/'receipt.json').write_text(json.dumps({'status':'BEFORE_NORMALIZATION','image':str(image),'files':{n:sha(raw) for n,_,raw,_ in changes}},indent=2)+'\n',encoding='utf8')
 for name,f,raw,new in changes:
  if sha(f.read_bytes())!=sha(raw):raise ValueError('SDK_INPUT_CHANGED:'+name)
  tmp=f.with_name(f.name+'.c67-'+uuid.uuid4().hex+'.tmp')
  with tmp.open('xb') as out:out.write(new);out.flush();os.fsync(out.fileno())
  os.replace(tmp,f)
  if sha(f.read_bytes())!=expected[name]:raise ValueError('SDK_OUTPUT_CHANGED:'+name)
 print('C67_CRLF_BASELINE_READY; ORIGINALS_SAVED',backup)
if __name__=='__main__':main()
