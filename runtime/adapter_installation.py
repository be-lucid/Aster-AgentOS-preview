"""Adapter identity comes from the protected installation registry, never live code."""
import hashlib,json
from pathlib import Path

def registered_adapter(root,engine):
    registry=json.loads((Path(root)/'config/adapter-manifests.json').read_bytes())
    if registry.get('version')!='agentos-adapter-installation/1':raise ValueError('ADAPTER_REGISTRATION_REQUIRED')
    spec=registry['engines'][engine]
    files=spec['files']
    if not isinstance(files,dict) or not files or any(Path(n).name!=n or not n.endswith('.py') for n in files):raise ValueError('ADAPTER_MANIFEST_PATH')
    digest=hashlib.sha256(json.dumps(files,sort_keys=True,separators=(',',':')).encode()).hexdigest()
    if spec['digest']!=digest or spec['relativePath']!='adapter/'+digest:raise ValueError('ADAPTER_MANIFEST_DIGEST')
    return spec

def acquire_adapter(image,spec):
    from image_lease import VerifiedImageLease
    path=Path(image)/spec['relativePath']
    # Full file set, reparse rejection and deny-write/delete handles remain live
    # until the Supervisor has waited for every child to exit.
    lease=VerifiedImageLease(path,spec['files'])
    try:lease.identity(expected_sizes={n:(path/n).stat().st_size for n in spec['files']})
    except BaseException:lease.close();raise
    return lease
