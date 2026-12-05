import hashlib,importlib.util,json,sys,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
ROOT=Path(__file__).resolve().parents[2]
spec=importlib.util.spec_from_file_location('normalizer',ROOT/'tools/normalize_c67_openjiuwen.py');mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod)
class NormalizeTests(unittest.TestCase):
 def setUp(self):
  (ROOT/'.local-build').mkdir(exist_ok=True);self.temp=tempfile.TemporaryDirectory(dir=ROOT/'.local-build');self.root=Path(self.temp.name);(self.root/'.local-build').mkdir();(self.root/'provenance').mkdir();self.image=self.root/'.local-build/image';self.image.mkdir()
  self.raw={'openjiuwen/a.py':b'one\ntwo\n','openjiuwen/b.py':b'three\nfour\n'};self.pins={n:hashlib.sha256(b).hexdigest() for n,b in self.raw.items()}
  rows=[]
  for n,b in self.raw.items():
   p=self.image/n;p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(b);rows.append({'engine':'openjiuwen','target':n,'beforeSha256':hashlib.sha256(b.replace(b'\n',b'\r\n')).hexdigest()})
  (self.root/'provenance/c67-sdk-patches.json').write_text(json.dumps({'patches':rows}))
 def tearDown(self):self.temp.cleanup()
 def run_normalizer(self):
  with patch.object(mod,'ROOT',self.root),patch.object(mod,'PINS',self.pins),patch.object(sys,'argv',['normalize','--image-root',str(self.image)]):mod.main()
 def test_pinned_conversion_and_idempotence(self):
  self.run_normalizer();self.run_normalizer()
  for n,b in self.raw.items():self.assertEqual((self.image/n).read_bytes(),b.replace(b'\n',b'\r\n'))
 def test_wrong_input_rejected_before_mutation(self):
  p=self.image/'openjiuwen/b.py';p.write_bytes(b'changed');before=(self.image/'openjiuwen/a.py').read_bytes()
  with self.assertRaisesRegex(ValueError,'OFFICIAL_WHEEL_INPUT_REQUIRED'):self.run_normalizer()
  self.assertEqual((self.image/'openjiuwen/a.py').read_bytes(),before);self.assertEqual(p.read_bytes(),b'changed')
if __name__=='__main__':unittest.main()
