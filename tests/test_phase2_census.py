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
from llvm_decode import Decoder
from pe_inventory import Image
from phase2_census import Shards, ghidra_entries, interval_bytes, merged_ranges, unwind_detail, root_decode, reference_candidates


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

    def test_llvm_direct_call_target_uses_encoded_signed_displacement(self):
        data = synthetic_image()
        image = Image(data)
        section = image.section_for(0x1000, 6)
        offset = section.raw_offset
        data[offset:offset + 6] = bytes.fromhex('e805000000c3')
        decoder = Decoder()
        try:
            samples = root_decode(Image(data), [{'kind': 'fixture', 'rva': 0x1000}], decoder)
        finally:
            decoder.close()
        instruction = samples[0]['instructions'][0]
        self.assertEqual(instruction['size'], 5)
        self.assertEqual(instruction['direct_relative_target_rva'], 0x100a)
        self.assertEqual(reference_candidates(instruction)[0]['kind'], 'direct_call')
        self.assertEqual(samples[0]['stop'], 'control_boundary')

    def test_reference_targets_use_instruction_end_and_signed_displacements(self):
        row = {'rva': 0x1000, 'size': 7, 'text': 'mov eax, dword ptr [rip - 0x17]'}
        self.assertEqual(reference_candidates(row)[0]['target_rva'], 0xff0)
        row = {'rva': 0x1000, 'size': 6, 'text': 'call qword ptr [rip + 42]'}
        self.assertEqual(reference_candidates(row)[0]['target_rva'], 0x1030)
        row = {'rva': 0x1000, 'size': 5, 'text': 'call 0x2000', 'direct_relative_target_rva': 0x2000}
        self.assertEqual(reference_candidates(row)[0]['kind'], 'direct_call')
        self.assertEqual(reference_candidates({'rva': 0x1000, 'size': 2, 'text': 'call qword ptr [rax]'}), [])

    def test_sample_limit_does_not_report_a_truncated_instruction_as_bad_code(self):
        class FiveByteDecoder:
            def instruction(self, data, address):
                if len(data) < 5:
                    raise ValueError('truncated synthetic instruction')
                return {'size': 5, 'text': 'mov eax, 7'}
        result = root_decode(Image(synthetic_image()), [{'kind': 'fixture', 'rva': 0x1000}], FiveByteDecoder())
        self.assertEqual(result[0]['stop'], 'bounded_sample_limit')
        self.assertEqual(len(result[0]['instructions']), 51)
        self.assertNotIn('error', result[0])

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
