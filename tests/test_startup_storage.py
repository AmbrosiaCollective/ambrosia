"""Authored static storage/dispatch and zero-fill contracts; no code executes."""
from pathlib import Path
import struct
import sys
import unittest
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
sys.path.insert(0, str(Path(__file__).parent))
sys.path.insert(0, '/packages')
from test_inventory import synthetic_image
from pe_inventory import Image
from startup_storage import callback_table, dispatch_contract, virtual_bytes
from x64_flow import FlowDecoder


class StorageTests(unittest.TestCase):
    def test_zero_fill_and_raw_boundary_have_distinct_provenance(self):
        data = synthetic_image()
        struct.pack_into('<I', data, 392 + 40 + 8, 1024)
        image = Image(data)
        value = virtual_bytes(image, 0x21fc, 8)
        self.assertEqual((value['file_backed_bytes'], value['zero_fill_bytes']), (4, 4))
        self.assertEqual(virtual_bytes(image, 0x2200, 8)['hex'], '00' * 8)
        with self.assertRaisesRegex(ValueError, 'unique section'):
            virtual_bytes(image, 0x23fc, 8)

    def test_callback_table_rejects_writable_and_noncode_pointers(self):
        data = synthetic_image()
        struct.pack_into('<QQ', data, 1280, 0x140001000, 0)
        table = callback_table(Image(data), 0x2100, 0x2110)
        self.assertEqual(table['nonzero_slots'], 1)
        self.assertEqual(table['entries'][0]['target_rva'], 0x1000)
        struct.pack_into('<Q', data, 1280, 0x140002000)
        with self.assertRaisesRegex(ValueError, 'not executable'):
            callback_table(Image(data), 0x2100, 0x2110)
        struct.pack_into('<Q', data, 1280, 0x140001000)
        struct.pack_into('<I', data, 392 + 40 + 36, 0xc0000040)
        with self.assertRaisesRegex(ValueError, 'not read-only'):
            callback_table(Image(data), 0x2100, 0x2110)

    def test_dispatch_cell_is_checked_against_declared_field(self):
        data = synthetic_image()
        struct.pack_into('<II', data, 152 + 112 + 10 * 8, 0x2080, 128)
        struct.pack_into('<I', data, 1152, 128)
        struct.pack_into('<Q', data, 1152 + 120, 0x140002180)
        struct.pack_into('<Q', data, 1408, 0x140001000)
        data[512:514] = bytes.fromhex('ffe0')
        decoder = FlowDecoder()
        try:
            value = dispatch_contract(Image(data), 0x2180, decoder)
            self.assertTrue(value['stub_jumps_through_rax'])
            self.assertFalse(value['ultimate_callback_static_resolution_claimed'])
            with self.assertRaisesRegex(ValueError, 'not declared guard dispatch'):
                dispatch_contract(Image(data), 0x2188, decoder)
        finally:
            decoder.close()


if __name__ == '__main__':
    unittest.main()
