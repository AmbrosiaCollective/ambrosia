"""Accounting controls detect gaps, double counting and invented body proof."""
import json
from pathlib import Path
import struct
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
sys.path.insert(0, str(Path(__file__).parent))
from pe_inventory import Image
from region_accounting import account, code_disposition, partition, verified_ranges
from test_inventory import synthetic_image


class RegionTests(unittest.TestCase):
    def test_overlapping_evidence_partitions_every_byte_once(self):
        result = list(partition(10, 30, {'unwind_candidate': [(12, 20), (18, 24)],
                                       'normal_flow_verified': [(15, 18)]}))
        self.assertEqual([(a, b) for a, b, unused in result],
                         [(10, 12), (12, 15), (15, 18), (18, 24), (24, 30)])
        self.assertEqual(sum(b - a for a, b, unused in result), 20)
        self.assertEqual(code_disposition(result[2][2]), 'normal_flow_verified_semantics_pending')
        self.assertEqual(code_disposition(result[1][2]), 'unwind_candidate_boundary_unverified')
        self.assertEqual(code_disposition(result[0][2]), 'code_region_unclassified')

    def test_outside_claim_and_zero_width_region_fail(self):
        with self.assertRaisesRegex(ValueError, 'escapes'):
            list(partition(10, 20, {'candidate': [(9, 12)]}))
        with self.assertRaisesRegex(ValueError, 'extent'):
            list(partition(10, 10, {}))

    def test_adjacent_claims_and_unknown_only_extent_are_complete(self):
        self.assertEqual(list(partition(0, 8, {})), [(0, 8, ())])
        self.assertEqual(list(partition(0, 8, {'a': [(0, 4), (4, 8)]})), [(0, 8, ('a',))])

    def test_body_proof_cannot_be_inferred_from_candidate_or_conflicting_ownership(self):
        image = Image(synthetic_image())
        function = {'rva': 0x1000, 'normal_flow_closed': True, 'report_sha256': 'a' * 64,
                    'ranges': [{'begin': 0x1000, 'end': 0x1002}]}
        self.assertEqual(verified_ranges(image, [function]), [(0x1000, 0x1002)])
        changed = {**function, 'normal_flow_closed': False}
        with self.assertRaisesRegex(ValueError, 'closure'):
            verified_ranges(image, [changed])
        overlapping = {**function, 'rva': 0x1001}
        with self.assertRaisesRegex(ValueError, 'ownership overlap'):
            verified_ranges(image, [function, overlapping])
        with self.assertRaisesRegex(ValueError, 'omits entry'):
            verified_ranges(image, [{**function, 'rva': 0x1010}])

    def test_full_fixture_accounting_reconciles_file_image_and_section_bytes(self):
        data = synthetic_image()
        struct.pack_into('<I', data, 152 + 60, 512)
        image = Image(data)
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            result = account(image, {'module': 'fixture.exe', 'input_sha256': 'b' * 64,
                                     'verified_functions': []}, output)
            summary = json.loads((output / 'summary.json').read_text())
            self.assertEqual(sum(summary['file_disposition_bytes'].values()), len(image.data))
            self.assertEqual(sum(summary['virtual_image_disposition_bytes'].values()), image.image_size)
            self.assertEqual(sum(summary['section_disposition_bytes'].values()),
                             sum(max(s.virtual_size, s.raw_size) for s in image.sections))
            self.assertEqual(summary['verified_function_entries'], 0)
            self.assertNotIn('normal_flow_verified_semantics_pending', summary['section_disposition_bytes'])
            self.assertTrue(result['region_accounting_complete'])
            self.assertFalse(result['target_executed'])

    def test_missing_header_extent_fails_instead_of_inventing_coverage(self):
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaisesRegex(ValueError, 'invalid header extent'):
                account(Image(synthetic_image()), {'module': 'bad.exe', 'input_sha256': 'b' * 64,
                                                   'verified_functions': []}, Path(directory))


if __name__ == '__main__':
    unittest.main()
