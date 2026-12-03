"""Authored module metadata and read-only inventory controls; no target code."""
import hashlib
from contextlib import redirect_stdout
import io
import json
from pathlib import Path
import struct
import sys
import tempfile
import unittest
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
sys.path.insert(0, str(Path(__file__).parent))
from test_inventory import synthetic_image
from pe_inventory import Image, InvalidImage
from phase0_inventory import debug_records, exports, imports, inventory_file, pe_metadata, relocations, scan


def set_directory(data, index, rva, size):
    struct.pack_into('<II', data, 152 + 112 + index * 8, rva, size)


def metadata_fixture():
    data = synthetic_image()
    set_directory(data, 13, 0x2040, 64)
    struct.pack_into('<8I', data, 1088, 1, 0x2090, 0, 0x20c0, 0x20a0, 0, 0, 0)
    data[1168:1180] = b'fixture.dll\0'
    struct.pack_into('<QQQ', data, 1184, 0x20e0, (1 << 63) | 7, 0)
    data[1250:1261] = b'FixtureAPI\0'
    set_directory(data, 0, 0x2100, 96)
    struct.pack_into('<IIHH7I', data, 1280, 0, 0, 0, 0, 0x2090, 3, 2, 1, 0x2128, 0x2130, 0x2138)
    struct.pack_into('<II', data, 1320, 0x1000, 0x2140)
    struct.pack_into('<I', data, 1328, 0x2150)
    struct.pack_into('<H', data, 1336, 0)
    data[1344:1356] = b'other.Entry\0'
    data[1360:1368] = b'ExportA\0'
    set_directory(data, 5, 0x2160, 12)
    struct.pack_into('<IIHH', data, 1376, 0x2000, 12, 0xa180, 0)
    set_directory(data, 9, 0x2180, 40)
    struct.pack_into('<Q', data, 1408 + 24, 0x1400021b0)
    struct.pack_into('<QQ', data, 1456, 0x140001000, 0)
    return data


class PhaseZeroTests(unittest.TestCase):
    def test_nested_and_dotted_names_share_one_membership_order(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / 'data').mkdir()
            (root / 'data/a.bin').write_bytes(b'one')
            (root / 'data.rpf').write_bytes(b'two')
            output = io.StringIO()
            with redirect_stdout(output):
                scan(root, {})
            records = [json.loads(line) for line in output.getvalue().splitlines()]
            self.assertEqual([value['record']['path'] for value in records if value['event'] == 'file'],
                             ['data.rpf', 'data/a.bin'])
            self.assertEqual(records[-1]['event'], 'complete')
            self.assertEqual(records[-1]['files'], 2)

    def test_directoryless_data_pe_is_not_called_an_executable_module(self):
        data = synthetic_image()
        struct.pack_into('<I', data, 152 + 108, 0)
        struct.pack_into('<I', data, 152 + 16, 0)
        struct.pack_into('<I', data, 392 + 36, 0x40000040)
        value = pe_metadata(data)
        self.assertEqual(value['code_kind'], 'data_only')
        self.assertEqual(value['imports'], [])
        self.assertEqual(value['roots'], [])

    def test_directoryless_executable_is_not_silently_downgraded_to_data(self):
        data = synthetic_image()
        struct.pack_into('<I', data, 152 + 108, 0)
        with self.assertRaisesRegex(InvalidImage, 'executable entry'):
            pe_metadata(data)

    def test_delay_names_and_ordinals(self):
        values = imports(Image(metadata_fixture()), delayed=True)
        self.assertEqual(values, [{'library': 'fixture.dll', 'name': 'FixtureAPI'},
                                  {'library': 'fixture.dll', 'ordinal': 7}])

    def test_delay_descriptor_requires_terminator(self):
        data = metadata_fixture()
        set_directory(data, 13, 0x2040, 32)
        with self.assertRaisesRegex(InvalidImage, 'unterminated delay-import descriptors'):
            imports(Image(data), delayed=True)

    def test_delay_attributes_are_rejected(self):
        data = metadata_fixture()
        struct.pack_into('<I', data, 1088, 2)
        with self.assertRaisesRegex(InvalidImage, 'attributes'):
            imports(Image(data), delayed=True)

    def test_exports_include_named_and_forwarded_ordinals(self):
        values = exports(Image(metadata_fixture()))
        self.assertEqual(values[0], {'ordinal': 3, 'names': ['ExportA'], 'rva': 0x1000})
        self.assertEqual(values[1]['ordinal'], 4)
        self.assertEqual(values[1]['forwarder'], 'other.Entry')

    def test_export_name_must_address_real_slot(self):
        data = metadata_fixture()
        struct.pack_into('<H', data, 1336, 2)
        with self.assertRaisesRegex(InvalidImage, 'ordinal outside'):
            exports(Image(data))

    def test_export_can_name_zero_initialized_virtual_data(self):
        data = metadata_fixture()
        struct.pack_into('<I', data, 392 + 40 + 8, 1024)
        struct.pack_into('<I', data, 1320, 0x2200)
        value = exports(Image(data))[0]
        self.assertEqual(value['rva'], 0x2200)
        self.assertEqual(value['storage'], 'virtual_zero_fill')

    def test_export_cannot_escape_the_virtual_image(self):
        data = metadata_fixture()
        struct.pack_into('<I', data, 1320, 0x3000)
        with self.assertRaisesRegex(InvalidImage, 'outside mapped'):
            exports(Image(data))

    def test_relocation_types_count_padding_separately(self):
        self.assertEqual(relocations(Image(metadata_fixture())), {'entries': 1, 'types': {'10': 1}})

    def test_relocation_extent_is_checked(self):
        data = metadata_fixture()
        struct.pack_into('<I', data, 1380, 14)
        with self.assertRaisesRegex(InvalidImage, 'relocation block'):
            relocations(Image(data))

    def test_metadata_has_tls_and_explicit_constructor_roots(self):
        value = pe_metadata(metadata_fixture(), [{'kind': 'fixture_initializer', 'begin_rva': 0x21b0, 'end_rva': 0x21c0}])
        self.assertEqual(value['code_kind'], 'native')
        self.assertEqual(value['roots'], [{'kind': 'entry', 'rva': 0x1000}, {'kind': 'tls_callback', 'rva': 0x1000}])
        self.assertEqual(value['constructor_tables'][0]['roots'][0]['rva'], 0x1000)
        self.assertEqual(value['unwind_ranges'], 1)

    def test_codeview_path_and_identity(self):
        data = synthetic_image()
        set_directory(data, 6, 0x2040, 28)
        payload = b'RSDS' + bytes(range(16)) + struct.pack('<I', 2) + b'fixture.pdb\0'
        struct.pack_into('<IIHHIIII', data, 1088, 0, 0, 0, 0, 2, len(payload), 0x2080, 1152)
        data[1152:1152 + len(payload)] = payload
        value = debug_records(Image(data))[0]
        self.assertEqual(value['pdb_path'], 'fixture.pdb')
        self.assertEqual(value['pdb_age'], 2)
        self.assertEqual(value['pdb_guid_bytes'], bytes(range(16)).hex())

    def test_debug_record_size_must_be_aligned(self):
        data = synthetic_image()
        set_directory(data, 6, 0x2040, 27)
        with self.assertRaisesRegex(InvalidImage, 'debug directory size'):
            debug_records(Image(data))

    def test_file_hash_and_zip_listing_do_not_extract(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            path = root / 'fixture.zip'
            with zipfile.ZipFile(path, 'w') as archive:
                archive.writestr('../escape.exe', b'authored fixture data')
            value = inventory_file(path, 'fixture.zip', {}, lambda *args: None)
            self.assertEqual(value['sha256'], hashlib.sha256(path.read_bytes()).hexdigest())
            self.assertEqual(value['members'][0]['name'], '../escape.exe')
            self.assertEqual(value['disposition'], 'archive_metadata_only')
            self.assertEqual([entry.name for entry in root.iterdir()], ['fixture.zip'])

    def test_symlink_is_not_an_input(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / 'data').write_bytes(b'fixture')
            (root / 'alias').symlink_to(root / 'data')
            with self.assertRaisesRegex(ValueError, 'symlink'):
                scan(root, {})

if __name__ == '__main__':
    unittest.main()
