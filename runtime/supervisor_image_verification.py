"""Verify a registered image using its already acquired, complete live OS lease.

This is an opt-in Supervisor building block, not a new image/Source authority.
The caller must supply the trusted registered manifest and retain ownership of
the lease for the worker lifetime. No mtime/content cache, new lease acquisition,
file-content reads, lease replacement or handle closing occurs here. The existing
lease has already hashed every file while retaining write/delete-denying Win32
handles; its live namespace walk is still required for every verification.
"""
import hashlib
import json
import os
from functools import lru_cache
from pathlib import Path
from types import MappingProxyType
from image_lease import VerifiedImageLease

@lru_cache(maxsize=2)
def _manifest_index(encoded):
    """Index only the canonical manifest bytes. No filesystem observations are cached."""
    expected={};sizes={};aliases=set()
    for entry in json.loads(encoded):
        if not isinstance(entry,dict):raise ValueError('IMAGE_MANIFEST_ENTRY')
        name=entry.get('path');digest=entry.get('sha256');size=entry.get('bytes')
        parts=name.split('/') if isinstance(name,str) else ()
        if (not isinstance(name,str) or not name or '\\' in name or ':' in name
                or any(part in ('','.','..') or part.endswith((' ','.')) for part in parts)
                or name.casefold() in aliases):raise ValueError('IMAGE_MANIFEST_PATH')
        if (not isinstance(digest,str) or len(digest)!=64 or any(c not in '0123456789abcdef' for c in digest)
                or type(size) is not int or size<0):raise ValueError('IMAGE_MANIFEST_ENTRY')
        aliases.add(name.casefold());expected[name]=digest;sizes[name]=size
    snapshot=hashlib.sha256(json.dumps(expected,sort_keys=True,separators=(',',':')).encode()).hexdigest()
    return hashlib.sha256(encoded).hexdigest(),MappingProxyType(expected),MappingProxyType(sizes),snapshot

def verified_image_identity(image,registered_manifest,lease):
    """Return the identity observed by this Supervisor's strict live check."""
    if type(lease) is not VerifiedImageLease:raise TypeError('IMAGE_LEASE_TYPE')
    image=Path(image)
    manifest=registered_manifest
    if not isinstance(manifest,dict):raise ValueError('IMAGE_MANIFEST_CHANGED')
    try:registered=Path(manifest['image'])
    except (KeyError,TypeError):raise ValueError('IMAGE_NOT_REGISTERED') from None
    resolved=image.resolve()
    if resolved!=registered.resolve():raise ValueError('IMAGE_NOT_REGISTERED')
    if lease.image!=resolved:raise ValueError('IMAGE_LEASE_SCOPE')
    files=manifest.get('files')
    if not isinstance(files,list) or not files:raise ValueError('IMAGE_MANIFEST_CHANGED')
    encoded=json.dumps(files,sort_keys=True,separators=(',',':')).encode()
    digest,expected,sizes,snapshot=_manifest_index(encoded)
    if digest!=resolved.name or digest!=manifest.get('digest'):raise ValueError('IMAGE_MANIFEST_CHANGED')
    if lease.expected!=expected:raise ValueError('IMAGE_LEASE_SCOPE')
    # Do not trust a duck-typed/overridden digest producer. Use the canonical
    # lease implementation and preserve its closed/handle-count/namespace gates.
    identity=VerifiedImageLease.identity(lease,expected_sizes=sizes)
    if (identity['imageDigest']!=digest or identity['fileCount']!=len(expected)
            or identity['holderPid']!=os.getpid()
            or identity['snapshotDigest']!=snapshot):raise ValueError('IMAGE_LEASE_SCOPE')
    # identity() rejects directory reparses. Check requested path aliases and
    # leaf reparses too; an in-tree file symlink is not an ordinary image file.
    paths={image,registered,resolved}
    adapter=resolved/'adapter'
    if os.path.lexists(adapter):paths.add(adapter)
    for path in paths:
        if getattr(path.lstat(),'st_file_attributes',0)&0x400:raise ValueError('IMAGE_LEASE_REPARSE_POINT')
    return identity

def verify_held_image(image,registered_manifest,lease):
    return verified_image_identity(image,registered_manifest,lease)['imageDigest']
