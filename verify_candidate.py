"""Verify bytes in a local review candidate; this is not a license review."""
import hashlib,json
from pathlib import Path
root=Path(__file__).resolve().parent
m=json.loads((root/'REVIEW-MANIFEST.json').read_bytes())
actual={p.relative_to(root).as_posix() for p in root.rglob('*') if p.is_file() and p.name!='REVIEW-MANIFEST.json' and not any(part in ('.local-build','target','__pycache__','.git') for part in p.relative_to(root).parts)}
if actual!=set(m['files']):raise SystemExit('REVIEW_INVENTORY_CHANGED')
for name,row in m['files'].items():
 p=root/name
 if p.is_symlink() or hashlib.sha256(p.read_bytes()).hexdigest()!=row['sha256']:raise SystemExit('REVIEW_FILE_CHANGED:'+name)
print('LOCAL_REVIEW_BYTES_OK; NOT A LICENSE OR RELEASE APPROVAL')
