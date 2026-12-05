import tomllib
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
class CargoTargetInventoryTests(unittest.TestCase):
    def test_integration_targets_exclude_embedded_fragments(self):
        manifest = tomllib.loads((ROOT / 'Cargo.toml').read_text(encoding='utf-8'))
        self.assertFalse(manifest['package'].get('autotests', True))
        names = {entry['name'] for entry in manifest['test']}
        fragments = {'as_successor_r16','as_successor_r17','as_successor_r18','native_process_identity_boundary','query_first_send_r20','query_window_host_bridge_controls','query_window_host_controls_v3','query_window_native_controls','query_window17_host_bridge_controls','query_window17_host_controls','r21_query_recold'}
        all_files = {path.stem for path in (ROOT / 'tests').glob('*.rs')}
        self.assertEqual(names, all_files - fragments)
        self.assertEqual(len(manifest['test']), len(names))
