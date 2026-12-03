"""Partial or cross-module inventory returns must fail the actual parent gate."""
import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from autonomy.records import Refused
from run_program_inventory import verify_exports


class ProgramInventoryTests(unittest.TestCase):
    def authored(self, root):
        directory = root / 'fixture.exe'
        directory.mkdir()
        raw = b'{"kind":"type","path":"/authored"}\n'
        (directory / 'records-000.jsonl').write_bytes(raw)
        report = {'schema': 1, 'module': 'fixture.exe', 'input_sha256': 'a' * 64,
                  'request_sha256': 'b' * 64, 'database_inventory_complete': True, 'no_wx_maps': True,
                  'target_code_executed': False, 'full_autoanalysis_run': False,
                  'database_annotations_semantics_verified': False,
                  'shards': ['records-000.jsonl'], 'rows': 1, 'record_counts': {'type': 1},
                  'record_bytes': len(raw)}
        (directory / 'report.json').write_text(json.dumps(report))
        return directory, report, [{'name': 'fixture.exe', 'sha256': 'a' * 64}]

    def test_return_gate_accepts_authored_row_then_rejects_incomplete_accounting(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            directory, report, modules = self.authored(root)
            self.assertEqual(len(verify_exports(root, modules, 'b' * 64)), 1)
            report['rows'] = 2
            report['record_counts']['type'] = 2
            (directory / 'report.json').write_text(json.dumps(report))
            with self.assertRaisesRegex(Refused, 'accounting differs'):
                verify_exports(root, modules, 'b' * 64)

    def test_return_gate_rejects_unrequested_modules_and_request_identity(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            unused_directory, unused_report, modules = self.authored(root)
            with self.assertRaisesRegex(Refused, 'identity differs'):
                verify_exports(root, modules, 'c' * 64)
            (root / 'unrequested.dll').mkdir()
            with self.assertRaisesRegex(Refused, 'coverage differs'):
                verify_exports(root, modules, 'b' * 64)


if __name__ == '__main__':
    unittest.main()
