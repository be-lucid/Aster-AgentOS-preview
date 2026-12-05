import importlib.util,json,unittest
from pathlib import Path
from unittest.mock import patch
root=Path(__file__).resolve().parents[2];spec=importlib.util.spec_from_file_location('offline_report_example',root/'examples/offline_report.py');example=importlib.util.module_from_spec(spec);spec.loader.exec_module(example)
class OfflineReportTests(unittest.TestCase):
 def test_expected_synthetic_result(self):
  result=example.run();self.assertEqual(result['decision'],'REPORT_ONLY');self.assertEqual(result['totalMinor'],'60');self.assertEqual(len(result['sourceRefs']),5)
 def test_model_cannot_request_arbitrary_file(self):
  class Fake:
   def __call__(self,request):return {'content':'','tool_calls':[{'function':{'name':'baseline_read_document','arguments':json.dumps({'documentId':'../../outside'})}}]}
  with patch.object(example,'Scripted',return_value=Fake()):
   with self.assertRaisesRegex(ValueError,'UNEXPECTED_SYNTHETIC_TOOL'):example.run()
if __name__=='__main__':unittest.main()
