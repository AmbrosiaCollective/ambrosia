"""Synthetic format and decoder rejection controls; no game data."""
from pathlib import Path
import struct
import sys
import unittest

sys.path.insert(0, str(Path(__file__).parents[1] / 'tools'))
from pe_inventory import Image, InvalidImage
from llvm_decode import Decoder


def synthetic_image():
    data = bytearray(2048)
    data[:2] = b'MZ'
    struct.pack_into('<I', data, 0x3c, 128)
    data[128:132] = b'PE\0\0'
    struct.pack_into('<HHIIIHH', data, 132, 0x8664, 2, 0, 0, 0, 240, 0)
    optional = 152
    struct.pack_into('<H', data, optional, 0x20b)
    struct.pack_into('<I', data, optional + 16, 0x1000)
    struct.pack_into('<Q', data, optional + 24, 0x140000000)
    struct.pack_into('<I', data, optional + 56, 0x3000)
    struct.pack_into('<I', data, optional + 108, 16)
    struct.pack_into('<II', data, optional + 112 + 24, 0x2000, 12)
    table = optional + 240
    struct.pack_into('<IIII', data, table + 8, 512, 0x1000, 512, 512)
    struct.pack_into('<I', data, table + 36, 0x60000020)
    struct.pack_into('<IIII', data, table + 48, 512, 0x2000, 512, 1024)
    struct.pack_into('<I', data, table + 76, 0x40000040)
    struct.pack_into('<III', data, 1024, 0x1000, 0x1004, 0x2010)
    data[512:516] = b'\x31\xc0\x90\xc3'
    data[1040:1044] = b'\x01\x00\x00\x00'
    return data


class FormatTests(unittest.TestCase):
    def test_valid_metadata_and_executable_bytes(self):
        image = Image(synthetic_image())
        self.assertEqual(len(image.functions()), 1)
        self.assertEqual(image.read_rva(0x1000, 4), b'\x31\xc0\x90\xc3')

    def test_truncated_image(self):
        with self.assertRaises(InvalidImage):
            Image(synthetic_image()[:400])

    def test_exception_directory_not_record_aligned(self):
        data = synthetic_image()
        struct.pack_into('<I', data, 152 + 112 + 28, 13)
        with self.assertRaises(InvalidImage):
            Image(data).functions()

    def test_nonexecuting_function_range(self):
        data = synthetic_image()
        struct.pack_into('<III', data, 1024, 0x2000, 0x2004, 0x2010)
        with self.assertRaises(InvalidImage):
            Image(data).functions()

    def test_unbacked_virtual_tail(self):
        data = synthetic_image()
        struct.pack_into('<I', data, 392 + 8, 768)
        image = Image(data)
        with self.assertRaises(InvalidImage):
            image.read_rva(0x1200, 1)

    def test_overlapping_sections(self):
        data = synthetic_image()
        struct.pack_into('<I', data, 392 + 40 + 12, 0x1100)
        with self.assertRaises(InvalidImage):
            Image(data)

    def test_duplicate_runtime_range(self):
        data = synthetic_image()
        struct.pack_into('<I', data, 152 + 112 + 28, 24)
        struct.pack_into('<III', data, 1036, 0x1000, 0x1004, 0x2010)
        with self.assertRaises(InvalidImage):
            Image(data).functions()

    def test_negative_rva_and_cross_section_read(self):
        image = Image(synthetic_image())
        for rva, size in ((-1, 4), (0x11ff, 2), (0x1000, 0)):
            with self.subTest(rva=rva, size=size), self.assertRaises(InvalidImage):
                image.read_rva(rva, size)


class DecoderTests(unittest.TestCase):
    def setUp(self):
        self.decoder = Decoder()

    def tearDown(self):
        self.decoder.close()

    def test_handwritten_boundary_and_return(self):
        decoded = self.decoder.decode(b'\x31\xc0\xc3', 0)
        self.assertEqual([item['size'] for item in decoded], [2, 1])
        self.assertIn('xor', decoded[0]['text'])
        self.assertIn('ret', decoded[1]['text'])

    def test_truncated_instruction_fails_without_resync(self):
        with self.assertRaises(ValueError):
            self.decoder.decode(b'\x48\x8b', 0)

    def test_decode_budget(self):
        for data in (b'', b'\x90' * 4097):
            with self.assertRaises(ValueError):
                self.decoder.decode(data, 0)


if __name__ == '__main__':
    unittest.main()
