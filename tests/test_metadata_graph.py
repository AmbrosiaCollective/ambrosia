"""Relocated pointer runs remain candidates and malformed metadata fails closed."""
import json
from pathlib import Path
import struct
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
sys.path.insert(0, str(Path(__file__).parent))
from metadata_graph import inspect, relocation_sites
from pe_inventory import Image
from test_inventory import synthetic_image


def relocated_fixture():
    data = synthetic_image()
    struct.pack_into('<II', data, 152 + 112 + 5 * 8, 0x2180, 12)
    struct.pack_into('<IIHH', data, 1408, 0x2000, 12, 0xa120, 0xa128)
    struct.pack_into('<QQ', data, 1312, 0x140001000, 0x140001010)
    return data


class MetadataTests(unittest.TestCase):
    def observe(self, data):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            result = inspect(Image(data), {'module': 'fixture.exe', 'input_sha256': 'b' * 64}, output)
            summary = json.loads((output / 'summary.json').read_text())
            records = [json.loads(line) for name in summary['shards']
                       for line in (output / name).read_text().splitlines()]
            return result, summary, records

    def test_code_pointer_run_is_not_promoted_to_a_vtable_or_verified_function(self):
        result, summary, rows = self.observe(relocated_fixture())
        runs = [row for row in rows if row['kind'] == 'readonly_code_pointer_run_candidate']
        self.assertEqual(len(runs), 1)
        self.assertEqual((runs[0]['begin'], runs[0]['end'], runs[0]['slots']), (0x2120, 0x2130, 2))
        self.assertFalse(runs[0]['vtable_or_initializer_identity_verified'])
        self.assertFalse(runs[0]['rtti_verified'])
        self.assertEqual(summary['relocated_initial_value_kinds']['executable_address_candidate'], 2)
        self.assertFalse(result['target_executed'])

    def test_null_data_and_unknown_relocation_types_have_explicit_dispositions(self):
        data = relocated_fixture()
        struct.pack_into('<QQ', data, 1312, 0, 0x140002000)
        unused_result, summary, rows = self.observe(data)
        self.assertEqual(summary['relocated_initial_value_kinds'],
                         {'null_initial_value': 1, 'data_or_gap_address_candidate': 1})
        self.assertNotIn('readonly_code_pointer_run_candidates', summary['counts'])
        struct.pack_into('<H', data, 1416, 0x3120)
        unused_result, summary, rows = self.observe(data)
        unsupported = [row for row in rows if row.get('relocation_type') == 3]
        self.assertEqual(unsupported[0]['disposition'], 'unsupported_relocation_type_semantics_pending')

    def test_duplicate_sites_disable_order_complete_enumeration(self):
        data = relocated_fixture()
        struct.pack_into('<H', data, 1418, 0xa120)
        unused_result, summary, unused_rows = self.observe(data)
        self.assertFalse(summary['relocation_sites_strictly_ordered'])
        self.assertFalse(summary['pointer_run_enumeration_order_complete'])
        self.assertEqual(summary['counts']['relocation_sites'], 2)

    def test_invalid_block_fails_instead_of_skipping_relocations(self):
        data = relocated_fixture()
        struct.pack_into('<I', data, 1412, 7)
        with self.assertRaisesRegex(ValueError, 'invalid relocation block'):
            list(relocation_sites(Image(data)))


if __name__ == '__main__':
    unittest.main()
