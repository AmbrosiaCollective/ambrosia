"""Authored interval, unwind and candidate inventory controls; no target code."""
import json
from pathlib import Path
import struct
import sys
import tempfile
import unittest
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
sys.path.insert(0, str(Path(__file__).parent))
from test_inventory import synthetic_image
from pe_inventory import Image
from phase2_census import Shards, ghidra_entries, interval_bytes, merged_ranges, unwind_detail


class CensusTests(unittest.TestCase):
    def test_union_does_not_double_count_overlap_or_adjacency(self):
        ranges = merged_ranges([(10, 20), (15, 30), (30, 40), (50, 60)])
        self.assertEqual(ranges, [(10, 40), (50, 60)])
        self.assertEqual(interval_bytes(ranges, 18, 55), 27)
        with self.assertRaisesRegex(ValueError, 'invalid interval'):
            merged_ranges([(8, 8)])

    def test_chained_unwind_uses_aligned_code_slots(self):
        data = synthetic_image()
        image = Image(data)
        entry = image.functions()[0]
        section = image.section_for(entry.unwind, 20)
        offset = section.raw_offset + entry.unwind - section.rva
        data[offset:offset + 4] = bytes([1 | (4 << 3), 0, 1, 0])
        struct.pack_into('<III', data, offset + 8, 0x1000, 0x1002, entry.unwind)
        detail = unwind_detail(Image(data), entry)
        self.assertEqual(detail['chain']['begin'], 0x1000)
        self.assertEqual(detail['code_slots'], 1)
        self.assertFalse(detail['semantics_verified'])
        data[offset] = 1 | (5 << 3)
        with self.assertRaisesRegex(ValueError, 'also names a handler'):
            unwind_detail(Image(data), entry)

    def test_ghidra_duplicate_entries_are_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            table = root / 'functions.tsv'
            header = 'entry\tname\tbody_addresses\tsignature\n'
            row = '140001000\tFixture\t1\tundefined Fixture(void)\n'
            table.write_text(header + row)
            output = Shards(root, 'first')
            entries, summary = ghidra_entries(table, 0x140000000, output)
            output.close()
            self.assertEqual(entries, {0x1000})
            self.assertEqual(summary['body_sizes']['placeholder_one_address'], 1)
            self.assertFalse(summary['source_variable_total_known'])
            table.write_text(header + row + row)
            output = Shards(root, 'duplicate')
            try:
                with self.assertRaisesRegex(ValueError, 'duplicate'):
                    ghidra_entries(table, 0x140000000, output)
            finally:
                output.close()

    def test_shards_preserve_rows_and_enforce_individual_record_bound(self):
        with tempfile.TemporaryDirectory() as temporary:
            output = Shards(Path(temporary), 'rows')
            try:
                output.add({'kind': 'authored', 'value': 7})
                with self.assertRaisesRegex(ValueError, 'row exceeds bound'):
                    output.add({'large': 'x' * 65536})
            finally:
                output.close()
            self.assertEqual(json.loads((Path(temporary) / output.files[0]).read_text())['value'], 7)


if __name__ == '__main__':
    unittest.main()
