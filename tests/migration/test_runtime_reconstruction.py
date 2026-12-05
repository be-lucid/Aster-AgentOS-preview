import hashlib
import importlib.util
import shutil
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('runtime_reconstruction', ROOT / 'tools/reconstruct_agent_runtime.py')
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)

def sha(data):
    return hashlib.sha256(data).hexdigest()

class RuntimeReconstructionTests(unittest.TestCase):
    def setUp(self):
        (ROOT / '.local-build').mkdir(exist_ok=True)
        self.temp = tempfile.TemporaryDirectory(dir=ROOT / '.local-build')
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.source = self.root / 'source'
        self.source.mkdir()
        (self.source / 'module.py').write_bytes(b'upstream\r\n')
        self.manifest = {'files': {'module.py': {'beforeLfSha256': sha(b'upstream\n'), 'afterLfSha256': sha(b'upstream\n')}}}

    def test_normalizes_only_verified_input(self):
        out = self.root / 'result'
        module.reconstruct(self.source, out, self.manifest, self.root)
        self.assertEqual((out / 'module.py').read_bytes(), b'upstream\n')

    def test_tampered_input_rejected_before_output_exists(self):
        (self.source / 'module.py').write_bytes(b'tampered\n')
        out = self.root / 'result'
        with self.assertRaises(ValueError):
            module.reconstruct(self.source, out, self.manifest, self.root)
        self.assertFalse(out.exists())

    def test_rejects_path_escape_before_output_exists(self):
        self.manifest['files']['../escape.py'] = self.manifest['files'].pop('module.py')
        out = self.root / 'result'
        with self.assertRaises(ValueError):
            module.reconstruct(self.source, out, self.manifest, self.root)
        self.assertFalse(out.exists())

    def test_rejects_tampered_patch_before_output_exists(self):
        (self.root / 'changes.patch').write_bytes(b'untrusted')
        self.manifest.update(patch='changes.patch', patchSha256=sha(b'expected'))
        out = self.root / 'result'
        with self.assertRaises(ValueError):
            module.reconstruct(self.source, out, self.manifest, self.root)
        self.assertFalse(out.exists())

    @unittest.skipUnless(shutil.which('git'), 'Git required for patch verification')
    def test_patch_output_stays_lf_under_user_git_settings(self):
        patch = b'--- a/module.py\n+++ b/module.py\n@@ -1 +1 @@\n-upstream\n+modified\n'
        (self.root / 'changes.patch').write_bytes(patch)
        self.manifest['files']['module.py']['afterLfSha256'] = sha(b'modified\n')
        self.manifest.update(patch='changes.patch', patchSha256=sha(patch))
        out = self.root / 'result'
        module.reconstruct(self.source, out, self.manifest, self.root)
        self.assertEqual((out / 'module.py').read_bytes(), b'modified\n')

if __name__ == '__main__':
    unittest.main()
