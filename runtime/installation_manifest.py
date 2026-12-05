"""Bound manifest parsing to one bounded, digest-verified buffer."""
import hashlib,json,re,os,ntpath
from functools import lru_cache
from pathlib import Path

MAX_MANIFEST=32*1024*1024
def _validate_state_root(value):
    if not isinstance(value, str): raise ValueError('AGENTOS_STATE_ROOT_INVALID')
    drive, tail = ntpath.splitdrive(value)
    parts = re.split(r'[\\/]+', tail)
    def invalid(part):
        stem = part.split('.', 1)[0].upper()
        return (part in ('.', '..') or part.endswith(('.', ' '))
                or any(ord(c) < 32 or c in ':*?"<>|' for c in part)
                or stem in {'CON', 'PRN', 'AUX', 'NUL'}
                or bool(re.fullmatch(r'(COM|LPT)[1-9]', stem)))
    if (not re.fullmatch(r'[A-Za-z]:', drive) or not tail.startswith(('\\','/'))
            or not any(parts) or any(invalid(p) for p in parts if p)):
        raise ValueError('AGENTOS_STATE_ROOT_INVALID')
    return Path(value)

@lru_cache(maxsize=1)
def registry_root():
    """Resolve one explicit local authority namespace for this process."""
    return _validate_state_root(os.environ.get('AGENTOS_STATE_ROOT', '')) / '.authority-registry' / 'manifests'

C53_PUBLISHED_STATUS = 'FROZEN_SECURITY53_BOUNDED_LOCAL_VALIDATION_NOT_CERTIFIED'
C54_PUBLISHED_STATUS = 'FROZEN_SECURITY54_BOUNDED_LOCAL_VALIDATION_NOT_CERTIFIED'
C55_PUBLISHED_STATUS = 'FROZEN_SECURITY55_BOUNDED_LOCAL_VALIDATION_NOT_CERTIFIED'
C56_PUBLISHED_STATUS = 'FROZEN_SECURITY56_BOUNDED_LOCAL_VALIDATION_NOT_CERTIFIED'
C57_PUBLISHED_STATUS = 'FROZEN_SECURITY57_BOUNDED_LOCAL_VALIDATION_NOT_CERTIFIED'
C58_PUBLISHED_STATUS = 'FROZEN_SECURITY58_BOUNDED_LOCAL_VALIDATION_NOT_CERTIFIED'
C59_PUBLISHED_STATUS = 'FROZEN_SECURITY59_BOUNDED_LOCAL_VALIDATION_NOT_CERTIFIED'
C60_PUBLISHED_STATUS = 'FROZEN_SECURITY60_BOUNDED_LOCAL_VALIDATION_NOT_CERTIFIED'
C61_PUBLISHED_STATUS = 'FROZEN_SECURITY61_BOUNDED_LOCAL_VALIDATION_NOT_CERTIFIED'
C62_PUBLISHED_STATUS = 'FROZEN_SECURITY62_BOUNDED_LOCAL_VALIDATION_NOT_CERTIFIED'
_NEW_CHECKPOINT = object()


def require_manifest_pin(pin):
    if not isinstance(pin, str) or len(pin) != 64 or any(c not in '0123456789abcdef' for c in pin):
        raise ValueError('MANIFEST_PIN')

def _pairs(items):
    result={}
    for key,value in items:
        if key in result:raise ValueError('MANIFEST_DUPLICATE_KEY')
        result[key]=value
    return result

def read_manifest(path,expected_sha256):
    with Path(path).open('rb') as stream:raw=stream.read(MAX_MANIFEST+1)
    if len(raw)>MAX_MANIFEST:raise ValueError('MANIFEST_LIMIT')
    if hashlib.sha256(raw).hexdigest()!=expected_sha256:raise RuntimeError('MANIFEST_CHANGED')
    return json.loads(raw,object_pairs_hook=_pairs,parse_constant=lambda _:(_ for _ in ()).throw(ValueError('MANIFEST_NUMBER')))

def pinned_manifest(path,expected_sha256=_NEW_CHECKPOINT):
    """Legacy checkpoints resolve by their original digest, never adopt a new pin."""
    from installation_security import assert_private_ancestry
    REGISTRY=registry_root()
    path=Path(path).absolute()
    if expected_sha256 is _NEW_CHECKPOINT:
        # New checkpoints can only take their initial pin from protected bytes.
        assert_private_ancestry(path)
        with path.open('rb') as stream:raw=stream.read(MAX_MANIFEST+1)
        if len(raw)>MAX_MANIFEST:raise ValueError('MANIFEST_LIMIT')
        expected_sha256=hashlib.sha256(raw).hexdigest()
        candidate=json.loads(raw,object_pairs_hook=_pairs)
    else:
        require_manifest_pin(expected_sha256)
        try:candidate=read_manifest(path,expected_sha256)
        except (OSError,RuntimeError):candidate=read_manifest(REGISTRY/(expected_sha256+'.json'),expected_sha256)
    protected=REGISTRY/(expected_sha256+'.json')
    if not protected.exists():protected=Path(candidate['root'])/'installation-manifest.json'
    assert_private_ancestry(protected)
    original=read_manifest(protected,expected_sha256)
    if original!=candidate:raise RuntimeError('MANIFEST_CHANGED')
    return protected,original,expected_sha256

LEGACY_PINS={
 '12802f62ca2974ace96591f4e90ae36146654c048c2d8214d24163e2de2f42a1',
 '3274efca0de29be11d24dc7d497c7252114b1bdfee2a069c338cd5243a9fe49b',
 '564e80c5ae112dc9cfb8b258f8ddce3a0d24a91c530b8352a941a5fde7c6762e',
 'ad43a62ee56e0c28aa81f50a9c43a11a5881ab224a1e8577f12a7da869eed99e'}
def admit_manifest(path,pin):
    protected,body,original_pin=pinned_manifest(path,pin)
    return dict(status='QUARANTINED' if original_pin in LEGACY_PINS else 'RESOLUTION_ONLY_NOT_EXECUTION_ADMISSION',manifest=str(protected),manifestSha256=original_pin,root=body['root'],reason='ORIGINAL_WRITER_EXIT_AND_STATE_CUSTODY_REQUIRED',mayStartB=False)

def require_execution_admission(path,pin):
    REGISTRY=registry_root()
    resolved = pinned_manifest(path, pin)
    protected, candidate, original_pin = resolved
    if original_pin in LEGACY_PINS:
        raise RuntimeError('LEGACY_EXECUTION_QUARANTINED_ORIGINAL_WRITER_EXIT_AND_STATE_CUSTODY_REQUIRED')
    try:
        bound_root = _validate_state_root(candidate.get('authorityRoot'))
    except ValueError as error:
        raise RuntimeError('AUTHORITY_ROOT_BINDING') from error
    if ntpath.normcase(ntpath.normpath(str(bound_root))) != ntpath.normcase(ntpath.normpath(str(REGISTRY.parent.parent))):
        raise RuntimeError('AUTHORITY_ROOT_BINDING')
    status = candidate.get('status', '')
    if status.endswith('_STAGED_NOT_RELEASED'):
        raise RuntimeError('STAGED_EXECUTION_NOT_ADMITTED')
    target = candidate.get('root')
    root = Path(target).resolve() if isinstance(target, str) else None
    registered_identity = False
    for version, published in (('C53', C53_PUBLISHED_STATUS), ('C54', C54_PUBLISHED_STATUS),
                               ('C55', C55_PUBLISHED_STATUS), ('C56', C56_PUBLISHED_STATUS),
                               ('C57', C57_PUBLISHED_STATUS), ('C58', C58_PUBLISHED_STATUS),
                               ('C59', C59_PUBLISHED_STATUS), ('C60', C60_PUBLISHED_STATUS),
                               ('C61', C61_PUBLISHED_STATUS), ('C62', C62_PUBLISHED_STATUS)):
        install = REGISTRY.parent.parent / ('sv-r' + version[1:])
        if root != install and status != published:
            continue
        if root != install or status != published:
            raise RuntimeError(version + '_PUBLICATION_IDENTITY')
        registered_identity = True
        # pinned_manifest already validated one protected copy. Execution also
        # requires the other immutable publication leaf under the same digest.
        from installation_security import assert_private_ancestry
        registered = REGISTRY / (original_pin + '.json')
        authority = install / 'installation-manifest.json'
        other = authority if protected == registered else registered
        try:
            assert_private_ancestry(other)
            read_manifest(other, original_pin)
        except FileNotFoundError as error:
            raise RuntimeError(version + '_PUBLICATION_INCOMPLETE') from error
    if not registered_identity:
        successor_root = (re.fullmatch(r'sv-r([0-9]+)', root.name)
                          if root is not None and root.parent == REGISTRY.parent.parent else None)
        successor_status = re.match(r'FROZEN_SECURITY([0-9]+)(?:_|$)', status)
        if ((successor_root and int(successor_root[1]) >= 56)
                or (successor_status and int(successor_status[1]) >= 56)):
            raise RuntimeError('UNREGISTERED_EXECUTION_INSTALLATION')
    return resolved
