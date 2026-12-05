"""Extract an exact C67 SDK wheel only into a fresh local development copy."""
import argparse,hashlib,json,stat,zipfile
from pathlib import Path,PurePosixPath
ROOT=Path(__file__).resolve().parents[1]
PINS={'openjiuwen':'cfe93af9642325adaabbac1b09630527d181a3af14b4d9e7b91fe1f777f7bf53','agentscope':'9b602aebc76d349425193469f2c4dd413d2bff837a4d22b27cac57653349877a'}
def sha(p):
 with p.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def main():
 p=argparse.ArgumentParser();p.add_argument('--engine',required=True,choices=sorted(PINS));p.add_argument('--wheel',required=True,type=Path);p.add_argument('--out',required=True,type=Path);a=p.parse_args();wheel=a.wheel.resolve(strict=True);local=(ROOT/'.local-build').resolve();out=a.out.resolve()
 if out==local or not out.is_relative_to(local) or out.exists():raise ValueError('FRESH_LOCAL_OUTPUT_REQUIRED')
 if sha(wheel)!=PINS[a.engine]:raise ValueError('OFFICIAL_WHEEL_DIGEST_MISMATCH')
 with zipfile.ZipFile(wheel) as z:
  infos=z.infolist();files=[i for i in infos if not i.is_dir()];names=[i.filename for i in files]
  if len(files)>20000 or sum(i.file_size for i in files)>200000000 or len({n.casefold() for n in names})!=len(names):raise ValueError('WHEEL_INVENTORY_INVALID')
  for i in infos:
   name=i.filename.rstrip('/') if i.is_dir() else i.filename;parts=PurePosixPath(name).parts
   if not parts or name!='/'.join(parts) or PurePosixPath(name).is_absolute() or any(x in ('.','..') or x.split('.')[0].upper() in {'CON','PRN','AUX','NUL',*(f'COM{n}' for n in range(1,10)),*(f'LPT{n}' for n in range(1,10))} or any(ord(c)<32 for c in x) or chr(92) in x or ':' in x or x.endswith(('.', ' ')) or any(c in x for c in '*?"<>|') for x in parts) or stat.S_ISLNK(i.external_attr>>16) or i.file_size>50000000:raise ValueError('WHEEL_PATH_INVALID')
  if z.testzip() is not None:raise ValueError('WHEEL_CRC_FAILED')
  out.mkdir(parents=True)
  for i in files:
   dest=out.joinpath(*PurePosixPath(i.filename).parts);dest.parent.mkdir(parents=True,exist_ok=True)
   with z.open(i) as f,dest.open('xb') as w:
    while chunk:=f.read(1048576):w.write(chunk)
 print('EXTRACTED_VERIFIED_WHEEL',a.engine,len(files),'local development copy only')
if __name__=='__main__':main()
