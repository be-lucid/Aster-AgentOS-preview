import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

class PatchGitContextTests(unittest.TestCase):
    def test_patches_apply_inside_parent_git_checkout(self):
        (ROOT / '.local-build').mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(dir=ROOT / '.local-build') as temp:
            root = Path(temp)
            subprocess.run(['git', 'init', '-q', str(root)], check=True)
            image = root / '.local-build/image'
            image.mkdir(parents=True)
            patches = root / 'adapters/sdk-patches'
            patches.mkdir(parents=True)
            rows = []
            for i in range(2):
                name = f'file{i}.txt'
                before, after = b'old\n', b'new\n'
                (image / name).write_bytes(before)
                data = f'diff --git a/{name} b/{name}\n--- a/{name}\n+++ b/{name}\n@@ -1 +1 @@\n-old\n+new\n'.encode()
                patch = patches / f'{i}.patch'
                patch.write_bytes(data)
                digest = lambda value: hashlib.sha256(value).hexdigest()
                rows.append({'engine':'openjiuwen','target':name,'patch':patch.relative_to(root).as_posix(),
                             'beforeSha256':digest(before),'afterSha256':digest(after),'patchSha256':digest(data)})
            (root / 'provenance').mkdir()
            (root / 'provenance/c67-sdk-patches.json').write_text(json.dumps({'patches':rows}))
            script = (ROOT / 'tools/apply_c67_sdk_patches.py').read_text()
            script = script.replace('ROOT=Path(__file__).resolve().parents[1]', f'ROOT=Path({str(root)!r})')
            runner = root / 'apply.py'
            runner.write_text(script)
            env = os.environ.copy()
            env['GIT_CONFIG_GLOBAL'] = os.devnull
            env['GIT_CONFIG_NOSYSTEM'] = '1'
            result = subprocess.run([sys.executable, '-B', str(runner), '--engine', 'openjiuwen', '--image-root', str(image)], capture_output=True, text=True, env=env)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual((image / 'file0.txt').read_bytes(), b'new\n')

if __name__ == '__main__':
    unittest.main()
