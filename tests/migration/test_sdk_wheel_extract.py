import hashlib,importlib.util,sys,tempfile,unittest,zipfile
from pathlib import Path
from unittest.mock import patch
ROOT=Path(__file__).resolve().parents[2];spec=importlib.util.spec_from_file_location('wheel_extract',ROOT/'tools/extract_c67_sdk_wheel.py');mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod)
class WheelTests(unittest.TestCase):
 def setUp(self):
  (ROOT/'.local-build').mkdir(exist_ok=True);self.tmp=tempfile.TemporaryDirectory(dir=ROOT/'.local-build');self.root=Path(self.tmp.name);(self.root/'.local-build').mkdir();self.wheel=self.root/'input.whl';self.out=self.root/'.local-build/image'
 def tearDown(self):self.tmp.cleanup()
 def make(self,name):
  with zipfile.ZipFile(self.wheel,'w') as z:z.writestr(name,b'test')
  return hashlib.sha256(self.wheel.read_bytes()).hexdigest()
 def run_tool(self,pin):
  with patch.object(mod,'ROOT',self.root),patch.object(mod,'PINS',{'openjiuwen':pin}),patch.object(sys,'argv',['tool','--engine','openjiuwen','--wheel',str(self.wheel),'--out',str(self.out)]):mod.main()
 def test_extract_verified(self):
  self.run_tool(self.make('openjiuwen/__init__.py'));self.assertEqual((self.out/'openjiuwen/__init__.py').read_bytes(),b'test')
 def test_reject_traversal_before_writing(self):
  pin=self.make('../outside');
  with self.assertRaisesRegex(ValueError,'WHEEL_PATH_INVALID'):self.run_tool(pin)
  self.assertFalse(self.out.exists())
 def test_reject_wrong_hash_before_writing(self):
  self.make('openjiuwen/__init__.py')
  with self.assertRaisesRegex(ValueError,'OFFICIAL_WHEEL_DIGEST_MISMATCH'):self.run_tool('0'*64)
  self.assertFalse(self.out.exists())
if __name__=='__main__':unittest.main()
