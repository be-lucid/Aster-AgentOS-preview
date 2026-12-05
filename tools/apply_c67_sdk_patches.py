"""Apply verified C67 SDK patches only to a local development image copy."""
import argparse,hashlib,json,os,subprocess
from pathlib import Path,PurePosixPath
ROOT=Path(__file__).resolve().parents[1]
def sha(path):
 with path.open('rb') as stream:return hashlib.file_digest(stream,'sha256').hexdigest()
def main():
 p=argparse.ArgumentParser();p.add_argument('--engine',choices=['openjiuwen','agentscope'],required=True);p.add_argument('--image-root',type=Path,required=True);args=p.parse_args(); image=args.image_root.resolve(strict=True); local=(ROOT/'.local-build').resolve()
 if image==local or not image.is_relative_to(local):raise ValueError('IMAGE_COPY_MUST_BE_LOCAL')
 receipt=json.loads((ROOT/'provenance/c67-sdk-patches.json').read_text(encoding='utf8')); rows=[r for r in receipt['patches'] if r['engine']==args.engine]
 if len(rows)!={'openjiuwen':2,'agentscope':5}[args.engine]:raise ValueError('SDK_PATCH_INVENTORY')
 patches=[]
 for row in rows:
  name=row['target']; parts=PurePosixPath(name).parts
  if not parts or PurePosixPath(name).is_absolute() or any(x in ('.','..') or ':' in x or '\\' in x for x in parts):raise ValueError('SDK_PATH_INVALID')
  target=image.joinpath(*parts);patch=(ROOT/row['patch']).resolve(strict=True)
  if not patch.is_relative_to((ROOT/'adapters/sdk-patches').resolve()) or target.is_symlink() or not target.resolve(strict=True).is_relative_to(image):raise ValueError('SDK_PATH_INVALID')
  if sha(target)!=row['beforeSha256'] or sha(patch)!=row['patchSha256']:raise ValueError('SDK_PATCH_INPUT_CHANGED:'+name)
  patches.append(str(patch))
 # Prevent a surrounding checkout or inherited Git variables from redirecting
 # patch paths to another work tree. Stop discovery at the image's parent.
 if (image/'.git').exists():raise ValueError('IMAGE_MUST_NOT_BE_GIT_REPOSITORY')
 env=os.environ.copy()
 for key in list(env):
  if key.startswith('GIT_'):env.pop(key)
 env['GIT_CEILING_DIRECTORIES']=str(image.parent)
 subprocess.run(['git','-c','core.autocrlf=false','apply','--whitespace=nowarn','--check',*patches],cwd=image,env=env,check=True,timeout=30)
 subprocess.run(['git','-c','core.autocrlf=false','apply','--whitespace=nowarn',*patches],cwd=image,env=env,check=True,timeout=30)
 for row in rows:
  if sha(image/row['target'])!=row['afterSha256']:raise ValueError('SDK_PATCH_OUTPUT_CHANGED:'+row['target'])
 print('SDK_PATCH_BYTES_MATCH_C67',args.engine,len(rows),'runtime and redistribution qualification pending')
if __name__=='__main__':main()
