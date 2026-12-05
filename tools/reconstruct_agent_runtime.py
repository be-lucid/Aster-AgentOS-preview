"""Reconstruct a verified C67 SDK source copy from a pinned upstream snapshot."""
import argparse
import hashlib
import json
import subprocess
import sys
from pathlib import Path, PurePosixPath

ROOT = Path(__file__).resolve().parents[1]
RECORD = ROOT / 'adapters/agent-runtime-patches/manifest.json'

def digest(data):
    return hashlib.sha256(data).hexdigest()

def safe_path(name):
    if not isinstance(name, str):
        raise ValueError('INVALID_PATH')
    p = PurePosixPath(name)
    if not p.parts or p.is_absolute() or name != p.as_posix():
        raise ValueError('INVALID_PATH')
    reserved = {'CON', 'PRN', 'AUX', 'NUL'} | {f'COM{i}' for i in range(1, 10)} | {f'LPT{i}' for i in range(1, 10)}
    if any(x in ('.', '..') or '\\' in x or ':' in x or x.endswith(('.', ' ')) or any(ord(c) < 32 or c in '*?"<>|' for c in x) or x.split('.')[0].upper() in reserved for x in p.parts):
        raise ValueError('INVALID_PATH')
    return p

def reconstruct(source, out, record, patch_dir):
    source, out, patch_dir = Path(source).resolve(strict=True), Path(out).resolve(), Path(patch_dir).resolve(strict=True)
    if not source.is_dir() or out.exists() or out == source or out.is_relative_to(source):
        raise ValueError('FRESH_SEPARATE_OUTPUT_REQUIRED')
    files = record['files']
    if not isinstance(files, dict) or not files or len({n.casefold() for n in files}) != len(files):
        raise ValueError('INVALID_FILE_SET')
    verified = {}
    for name, row in files.items():
        rel = safe_path(name)
        path = source.joinpath(*rel.parts)
        for parent in (path, *path.parents):
            if parent == source:
                break
            if parent.is_symlink():
                raise ValueError('SOURCE_LINK_FORBIDDEN')
        if not path.resolve(strict=True).is_relative_to(source) or not path.is_file():
            raise ValueError('SOURCE_PATH_INVALID')
        if path.stat().st_size > 5_000_000:
            raise ValueError('SOURCE_SIZE_LIMIT:' + name)
        data = path.read_bytes().replace(b'\r\n', b'\n')
        if digest(data) != row['beforeLfSha256']:
            raise ValueError('SOURCE_DIGEST_MISMATCH:' + name)
        verified[name] = data
    patch_path = None
    if record.get('patch'):
        patch_name = safe_path(record['patch'])
        if len(patch_name.parts) != 1:
            raise ValueError('INVALID_PATCH_NAME')
        patch_path = patch_dir / patch_name.name
        if patch_path.is_symlink() or digest(patch_path.read_bytes()) != record['patchSha256']:
            raise ValueError('PATCH_DIGEST_MISMATCH')
    out.mkdir(parents=True, exist_ok=False)
    for name, data in verified.items():
        target = out.joinpath(*safe_path(name).parts)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
    if patch_path:
        git = ['git', '-c', 'core.autocrlf=false', '-c', 'core.eol=lf', 'apply']
        subprocess.run([*git, '--check', str(patch_path)], cwd=out, check=True, timeout=60)
        subprocess.run([*git, str(patch_path)], cwd=out, check=True, timeout=60)
    for name, row in files.items():
        if digest(out.joinpath(*safe_path(name).parts).read_bytes()) != row['afterLfSha256']:
            raise ValueError('RESULT_DIGEST_MISMATCH:' + name)
    return len(files)

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--source', type=Path, required=True, help='agent_runtime subtree at the pinned upstream commit')
    parser.add_argument('--out', type=Path, required=True, help='fresh path within .local-build')
    args = parser.parse_args()
    local = (ROOT / '.local-build').resolve()
    out = args.out.resolve()
    if out == local or not out.is_relative_to(local):
        raise ValueError('OUTPUT_MUST_BE_LOCAL_BUILD')
    subprocess.run([sys.executable, '-B', str(ROOT / 'verify_candidate.py')], cwd=ROOT, check=True)
    count = reconstruct(args.source, out, json.loads(RECORD.read_bytes()), RECORD.parent)
    print('C67_RUNTIME_SOURCE_RECONSTRUCTED', count, 'files; dependency and runtime qualification pending')

if __name__ == '__main__':
    main()
