import hashlib
import importlib.util
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('runtime_package', ROOT / 'tools/prepare_agent_runtime_package.py')
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)

def sha(data):
    return hashlib.sha256(data).hexdigest()

class RuntimePackagePreparationTests(unittest.TestCase):
    def setUp(self):
        (ROOT / '.local-build').mkdir(exist_ok=True)
        self.temp = tempfile.TemporaryDirectory(dir=ROOT / '.local-build')
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.source = self.root / 'source'
        self.checkout = self.root / 'checkout'
        self.source.mkdir()
        self.checkout.mkdir()
        (self.source / 'module.py').write_bytes(b'source\n')
        (self.checkout / 'pyproject.toml').write_bytes(b'metadata\n')
        self.record = {'files': {'module.py': {'afterLfSha256': sha(b'source\n')}},
                       'packageInputs': {'pyproject.toml': {'path': 'pyproject.toml', 'sha256Lf': sha(b'metadata\n')}}}

    def test_prepares_only_verified_inputs(self):
        out = self.root / 'output'
        module.prepare(self.source, self.checkout, out, self.record)
        self.assertEqual((out / 'agent_runtime/module.py').read_bytes(), b'source\n')
        self.assertEqual((out / 'pyproject.toml').read_bytes(), b'metadata\n')

    def test_changed_metadata_fails_before_creating_output(self):
        (self.checkout / 'pyproject.toml').write_bytes(b'changed\n')
        out = self.root / 'output'
        with self.assertRaises(ValueError):
            module.prepare(self.source, self.checkout, out, self.record)
        self.assertFalse(out.exists())

    def test_changed_runtime_fails_before_creating_output(self):
        (self.source / 'module.py').write_bytes(b'changed\n')
        out = self.root / 'output'
        with self.assertRaises(ValueError):
            module.prepare(self.source, self.checkout, out, self.record)
        self.assertFalse(out.exists())

    def test_metadata_path_escape_is_rejected(self):
        self.record['packageInputs']['pyproject.toml']['path'] = '../outside'
        out = self.root / 'output'
        with self.assertRaises(ValueError):
            module.prepare(self.source, self.checkout, out, self.record)
        self.assertFalse(out.exists())

    def test_case_colliding_metadata_destinations_are_rejected(self):
        self.record['packageInputs']['PYPROJECT.TOML'] = self.record['packageInputs']['pyproject.toml']
        out = self.root / 'output'
        with self.assertRaises(ValueError):
            module.prepare(self.source, self.checkout, out, self.record)
        self.assertFalse(out.exists())

    def test_supplies_verified_readme_at_declared_upstream_path(self):
        (self.checkout / 'README.md').write_bytes(b'upstream readme\n')
        self.record['packageInputs']['README.md'] = {'path': 'README.md', 'sha256Lf': sha(b'upstream readme\n')}
        self.record['supplyDeclaredReadme'] = True
        out = self.root / 'readme-output'
        module.prepare(self.source, self.checkout, out, self.record)
        self.assertEqual((out / 'agent_runtime/README.md').read_bytes(), b'upstream readme\n')

if __name__ == '__main__':
    unittest.main()
