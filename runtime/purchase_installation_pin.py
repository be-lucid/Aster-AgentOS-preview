"""Public purchase profile identity captured by the original checkpoint.

The caller supplies case_root from its authenticated original installation and
stores the returned pin in that checkpoint. No environment lookup, signing key,
Source argv construction, profile repair or fallback declaration is performed.
Signed package/issuer/argv checks remain the existing public installer's job.
"""
from pathlib import Path
import hashlib,stat
from agentos_contracts import canonical,parse_strict

VERSION='purchase-installation-pin/1'
FIELDS={'version','path','sourceSha256','canonicalSha256','profile','signedRequired'}
def sha(raw):return hashlib.sha256(raw).hexdigest()
def _hex(value):return isinstance(value,str) and len(value)==64 and all(c in '0123456789abcdef' for c in value)
def _path(case_root):return Path(case_root).resolve()/'purchase-installation.json'
def _expectations(required,signed_required):
    if type(required) is not bool or type(signed_required) is not bool:raise ValueError('PURCHASE_INSTALLATION_EXPECTATION')
def _signed(profile,required):
    installation='billingInstallation' in profile;source='billingSource' in profile
    if installation!=source or (required and not installation):raise RuntimeError('PURCHASE_SIGNED_INSTALLATION_REQUIRED')
    if installation and (not isinstance(profile['billingInstallation'],dict) or not isinstance(profile['billingSource'],dict)):raise RuntimeError('PURCHASE_SIGNED_INSTALLATION_REQUIRED')
def _load(path):
    try:
        info=path.lstat()
        if not stat.S_ISREG(info.st_mode) or getattr(info,'st_file_attributes',0)&0x400 or info.st_size>1024*1024:raise ValueError('profile file')
        raw=path.read_bytes();profile=parse_strict(raw)
        required={'credentialExpiry','approvalIssuer','qualificationIssuer','runId','image'}
        if not isinstance(profile,dict) or not required<=profile.keys() or any(not isinstance(profile[k],str) or not profile[k] for k in required):raise ValueError('profile shape')
        encoded=canonical(profile)
        return raw,encoded,profile
    except FileNotFoundError:raise
    except (ValueError,TypeError,KeyError,OSError,UnicodeError) as error:raise RuntimeError('PURCHASE_INSTALLATION_INVALID') from error

def capture_purchase_installation(case_root,*,required=False,signed_required=False):
    """Capture only the then-current fixed file, before the original checkpoint."""
    _expectations(required,signed_required);path=_path(case_root)
    try:raw,encoded,profile=_load(path)
    except FileNotFoundError:
        if required or signed_required:raise RuntimeError('PURCHASE_INSTALLATION_REQUIRED') from None
        return None
    _signed(profile,signed_required)
    return dict(version=VERSION,path=str(path),sourceSha256=sha(raw),canonicalSha256=sha(encoded),profile=profile,signedRequired=signed_required)

def read_pinned_purchase_installation(case_root,pin,*,required=False,signed_required=False):
    """Read exactly the original declaration; missing pins never adopt a file."""
    _expectations(required,signed_required);path=_path(case_root)
    if pin is None:
        if required or signed_required or path.exists():raise RuntimeError('PURCHASE_INSTALLATION_PIN_REQUIRED')
        return None
    if (not isinstance(pin,dict) or set(pin)!=FIELDS or pin['version']!=VERSION
            or type(pin['signedRequired']) is not bool or not isinstance(pin['profile'],dict)
            or not _hex(pin['sourceSha256']) or not _hex(pin['canonicalSha256'])
            or sha(canonical(pin['profile']))!=pin['canonicalSha256']):raise RuntimeError('PURCHASE_INSTALLATION_PIN_INVALID')
    if pin['path']!=str(path):raise RuntimeError('PURCHASE_INSTALLATION_PATH')
    _signed(pin['profile'],signed_required or pin['signedRequired'])
    try:raw,encoded,profile=_load(path)
    except FileNotFoundError:raise RuntimeError('PURCHASE_INSTALLATION_CHANGED') from None
    if sha(raw)!=pin['sourceSha256'] or sha(encoded)!=pin['canonicalSha256'] or profile!=pin['profile']:raise RuntimeError('PURCHASE_INSTALLATION_CHANGED')
    _signed(profile,signed_required or pin['signedRequired'])
    return profile
