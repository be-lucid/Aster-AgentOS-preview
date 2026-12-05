"""Prepare a fresh SDK package source from verified reconstruction and upstream metadata."""
import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(Path(__file__).resolve().parent))
from reconstruct_agent_runtime import digest, safe_path

def read_checked(root, name, expected):
    rel = safe_path(name)
    path = root.joinpath(*rel.parts)
    for parent in (path, *path.parents):
        if parent == root:
            break
        if parent.is_symlink():
            raise ValueError('SOURCE_LINK_FORBIDDEN')
    if not path.resolve(strict=True).is_relative_to(root) or not path.is_file():
        raise ValueError('SOURCE_PATH_INVALID')
    if path.stat().st_size > 5_000_000:
        raise ValueError('SOURCE_SIZE_LIMIT')
    data = path.read_bytes().replace(b'\r\n', b'\n')
    if digest(data) != expected:
        raise ValueError('SOURCE_DIGEST_MISMATCH:' + name)
    return data

def prepare(source, checkout, out, record):
    source = Path(source).resolve(strict=True)
    checkout = Path(checkout).resolve(strict=True)
    out = Path(out).resolve()
    if out.exists() or out == source or out == checkout or out.is_relative_to(source) or out.is_relative_to(checkout):
        raise ValueError('FRESH_SEPARATE_OUTPUT_REQUIRED')
    files, metadata = record['files'], record['packageInputs']
    if (not files or not metadata or len({x.casefold() for x in files}) != len(files)
            or len({x.casefold() for x in metadata}) != len(metadata)):
        raise ValueError('INVALID_FILE_SET')
    verified = {n: read_checked(source, n, row['afterLfSha256']) for n, row in files.items()}
    checked_metadata = {}
    for dest, row in metadata.items():
        if len(safe_path(dest).parts) != 1 or dest == 'agent_runtime':
            raise ValueError('INVALID_METADATA_DESTINATION')
        checked_metadata[dest] = read_checked(checkout, row['path'], row['sha256Lf'])
    out.mkdir(parents=True, exist_ok=False)
    for name, data in verified.items():
        target = (out / 'agent_runtime').joinpath(*safe_path(name).parts)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
    for name, data in checked_metadata.items():
        (out / name).write_bytes(data)
    if record.get('supplyDeclaredReadme'):
        (out / 'agent_runtime/README.md').write_bytes(checked_metadata['README.md'])
    return len(verified)

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--source', required=True, type=Path, help='verified reconstructed agent_runtime')
    parser.add_argument('--checkout', required=True, type=Path, help='official checkout at pinned commit')
    parser.add_argument('--out', required=True, type=Path, help='fresh output below .local-build')
    args = parser.parse_args()
    local = (ROOT / '.local-build').resolve()
    out = args.out.resolve()
    if out == local or not out.is_relative_to(local):
        raise ValueError('OUTPUT_MUST_BE_LOCAL_BUILD')
    import subprocess
    subprocess.run([sys.executable, '-B', str(ROOT / 'verify_candidate.py')], cwd=ROOT, check=True)
    record = json.loads((ROOT / 'adapters/agent-runtime-patches/manifest.json').read_bytes())
    count = prepare(args.source, args.checkout, out, record)
    print('C67_RUNTIME_PACKAGE_SOURCE_READY', count, 'files; installation and qualification are separate')

if __name__ == '__main__':
    main()
