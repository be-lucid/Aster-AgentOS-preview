"""Build local Windows helpers into a fresh, non-installed workspace directory.

Outputs are development inputs only: pinning them into a new product build and
independently verifying that installation are separate, required steps.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[1]

def digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--cc', required=True, type=Path)
    parser.add_argument('--out', required=True, type=Path)
    args = parser.parse_args()
    cc = args.cc.resolve(strict=True)
    compiler_hash = digest(cc)
    output = args.out.resolve()
    area = (ROOT / '.local-build').resolve()
    if not output.is_relative_to(area) or output == area:
        raise ValueError('OUTPUT_MUST_BE_FRESH_WORKSPACE_BUILD_DIRECTORY')
    output.mkdir(parents=True, exist_ok=False)
    env = os.environ.copy()
    env['PATH'] = str(cc.parent) + os.pathsep + env.get('PATH', '')
    jobs = [
        ('private-storage-probe.exe', 'runtime/private_storage_probe.c', ['-municode'], ['-ladvapi32']),
        ('process-identity-probe.exe', 'runtime/process_identity_probe.c', [], []),
    ]
    entries = []
    for name, source, flags, libs in jobs:
        src = ROOT / source
        source_hash = digest(src)
        exe = output / name
        command = [str(cc), '-O2', '-Wall', '-Wextra', '-Werror', *flags,
                   str(src), '-o', str(exe), *libs, '-static-libgcc',
                   '-Wl,--no-insert-timestamp']
        subprocess.run(command, env=env, cwd=ROOT, check=True, timeout=120)
        if digest(src) != source_hash or digest(cc) != compiler_hash:
            raise ValueError('BUILD_INPUT_CHANGED')
        entries.append({'source': source, 'sourceSha256': source_hash,
                        'output': name, 'sha256': digest(exe),
                        'compilerArguments': command[1:]})
    report = {'status':'DEVELOPMENT_ONLY_NOT_PINNED_OR_INSTALLED',
              'compilerSha256':compiler_hash, 'helpers':entries}
    (output / 'build-receipt.json').write_text(json.dumps(report, indent=2) + '\n', encoding='utf-8')
    print(json.dumps(report, indent=2))

if __name__ == '__main__':
    main()
