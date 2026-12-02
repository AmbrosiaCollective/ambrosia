"""Authored control-flow, import and TLS fixtures for bounded startup analysis."""
from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
sys.path.insert(0, str(Path(__file__).parent))
from test_inventory import synthetic_image
from pe_inventory import Image, InvalidImage
from pe_startup import callback_table, import_slots, startup_roots
from startup_graph import StartupGraph
from x64_flow import FlowDecoder


def fixture():
    data = synthetic_image()
    struct.pack_into('<I', data, 152 + 112 + 28, 36)
    struct.pack_into('<III', data, 1024, 0x1000, 0x100a, 0x2040)
    struct.pack_into('<III', data, 1036, 0x1020, 0x1027, 0x2044)
    struct.pack_into('<III', data, 1048, 0x1040, 0x1041, 0x2048)
    data[1088:1100] = b'\x01\0\0\0' * 3
    data[512:522] = bytes.fromhex('e8 1b 00 00 00 75 02 31 c0 c3')
    data[544:551] = bytes.fromhex('ff 15 da 10 00 00 c3')
    data[576] = 0xc3
    struct.pack_into('<II', data, 152 + 112 + 8, 0x2080, 40)
    struct.pack_into('<IIIII', data, 1152, 0x20e0, 0, 0, 0x20b0, 0x2100)
    data[1200:1211] = b'fixture.dll'
    data[1211] = 0
    struct.pack_into('<QQ', data, 1248, 0x2120, 0)
    struct.pack_into('<QQ', data, 1280, 0x2120, 0)
    data[1314:1325] = b'FixtureCall'
    data[1325] = 0
    struct.pack_into('<II', data, 152 + 112 + 9 * 8, 0x2140, 40)
    struct.pack_into('<Q', data, 1344 + 24, 0x140002180)
    struct.pack_into('<QQ', data, 1408, 0x140001040, 0)
    return data


def replace_entry(data, code):
    data[512:512 + len(code)] = code
    struct.pack_into('<I', data, 1028, 0x1000 + len(code))


class StartupTests(unittest.TestCase):
    def setUp(self):
        self.decoder = FlowDecoder()

    def tearDown(self):
        self.decoder.close()

    def graph(self, data=None, **budgets):
        return StartupGraph(Image(data if data is not None else fixture()),
                            self.decoder, **budgets).build()

    def test_direct_call_tls_and_import_are_independently_present(self):
        graph = self.graph()
        self.assertEqual(graph['roots'], [{'kind': 'entry', 'rva': 0x1000},
                                         {'kind': 'tls_callback', 'rva': 0x1040}])
        self.assertEqual({node['rva'] for node in graph['nodes']}, {0x1000, 0x1020, 0x1040})
        edges = [edge for node in graph['nodes'] for edge in node['edges']]
        self.assertEqual(edges[0]['target_rva'], 0x1020)
        named = next(edge for edge in edges if edge['resolution'] == 'named_import')
        self.assertEqual(named['slot_rva'], 0x2100)
        self.assertEqual(named['import'], {'library': 'fixture.dll', 'name': 'FixtureCall'})
        entry = graph['nodes'][0]
        self.assertEqual([item['rva'] for item in entry['instructions']],
                         [0x1000, 0x1005, 0x1007, 0x1009])
        self.assertFalse(graph['summary']['game_code_executed'])
        self.assertFalse(graph['summary']['complete_dependency_graph'])

    def test_register_indirect_call_remains_unresolved(self):
        data = fixture()
        replace_entry(data, bytes.fromhex('ff d0 c3'))
        graph = self.graph(data)
        self.assertEqual(graph['nodes'][0]['edges'][0]['resolution'], 'unresolved_indirect')

    def test_tail_jump_has_no_fallthrough(self):
        data = fixture()
        replace_entry(data, bytes.fromhex('e9 1b 00 00 00'))
        graph = self.graph(data)
        self.assertEqual(len(graph['nodes'][0]['instructions']), 1)
        self.assertEqual(graph['nodes'][0]['edges'][0]['kind'], 'jump')
        self.assertIn(0x1020, [node['rva'] for node in graph['nodes']])

    def test_conflicting_instruction_boundaries_stop(self):
        data = fixture()
        replace_entry(data, bytes.fromhex('75 01 48 31 c0 c3'))
        node = self.graph(data)['nodes'][0]
        self.assertIn('overlapping_instruction_boundaries', [stop['reason'] for stop in node['stops']])

    def test_node_budget_retains_pending_dependencies(self):
        graph = self.graph(max_nodes=1)
        self.assertEqual(len(graph['nodes']), 1)
        self.assertEqual(set(graph['pending_rvas']), {0x1020, 0x1040})

    def test_instruction_budget_stops_without_claiming_completion(self):
        graph = self.graph(max_instructions=1)
        self.assertEqual(graph['summary']['instructions_checked'], 1)
        self.assertIn('instruction_budget', [stop['reason'] for stop in graph['nodes'][0]['stops']])
        self.assertFalse(graph['summary']['dynamic_startup_coverage'])

    def test_non_executable_direct_target_is_not_followed(self):
        data = fixture()
        replace_entry(data, bytes.fromhex('e8 fb 0f 00 00 c3'))
        edge = self.graph(data)['nodes'][0]['edges'][0]
        self.assertEqual(edge['target_rva'], 0x2000)
        self.assertEqual(edge['resolution'], 'invalid_target')

    def test_unterminated_import_descriptors_are_rejected(self):
        data = fixture()
        struct.pack_into('<I', data, 152 + 112 + 12, 20)
        with self.assertRaises(InvalidImage):
            import_slots(Image(data))

    def test_data_pointer_is_not_admitted_as_tls_code(self):
        data = fixture()
        struct.pack_into('<Q', data, 1408, 0x140002000)
        with self.assertRaises(InvalidImage):
            startup_roots(Image(data))

    def test_ordinal_import(self):
        data = fixture()
        struct.pack_into('<Q', data, 1248, (1 << 63) | 12)
        self.assertEqual(import_slots(Image(data))[0x2100],
                         {'library': 'fixture.dll', 'ordinal': 12})

    def test_delay_imports_are_explicitly_reported(self):
        data = fixture()
        struct.pack_into('<II', data, 152 + 112 + 13 * 8, 0x2190, 8)
        self.assertTrue(self.graph(data)['summary']['delay_import_directory_present'])

    def test_reviewed_callback_table_adds_roots_without_duplicate_work(self):
        image = Image(fixture())
        roots = callback_table(image, 0x2180, 0x2190)
        self.assertEqual(roots, [{'kind': 'table_callback', 'rva': 0x1040,
                                 'slot_rva': 0x2180}])
        graph = StartupGraph(image, self.decoder).build([(0x2180, 0x2190)])
        self.assertEqual(graph['summary']['table_callback_roots'], 1)
        self.assertEqual(len([node for node in graph['nodes'] if node['rva'] == 0x1040]), 1)

    def test_callback_table_rejects_non_code_and_invalid_extents(self):
        data = fixture()
        struct.pack_into('<Q', data, 1408, 0x140002000)
        for begin, end in ((0x2180, 0x2190), (0x1000, 0x1008), (0x2180, 0x2181),
                           (0x2180, 0x2170), (0x2180, 0x5188)):
            with self.subTest(begin=begin, end=end), self.assertRaises(InvalidImage):
                callback_table(Image(data), begin, end)

    def test_large_authored_initializer_array(self):
        data = fixture()
        data.extend(bytes(32768))
        struct.pack_into('<I', data, 152 + 56, 0xb000)
        struct.pack_into('<I', data, 392 + 48, 32768)
        struct.pack_into('<I', data, 392 + 56, 32768)
        struct.pack_into('<Q', data, 1024 + 0x1000, 0x140001040)
        roots = callback_table(Image(data), 0x3000, 0x3000 + 1115 * 8)
        self.assertEqual(roots, [{'kind': 'table_callback', 'rva': 0x1040,
                                 'slot_rva': 0x3000}])
        with self.assertRaises(InvalidImage):
            callback_table(Image(data), 0, 4097 * 8)

    def test_unwindless_root_is_marked_exploratory(self):
        data = fixture()
        struct.pack_into('<I', data, 152 + 112 + 28, 24)
        graph = self.graph(data)
        node = next(node for node in graph['nodes'] if node['rva'] == 0x1040)
        self.assertEqual(node['boundary'], 'bounded_unwindless')
        self.assertEqual(len(node['instructions']), 1)

    def test_decoder_length_disagreement_is_rejected(self):
        self.decoder.llvm.instruction = lambda data, address: {'size': 2, 'text': 'wrong'}
        with self.assertRaises(ValueError):
            self.decoder.decode(b'\xc3', 0)

    def test_lock_prefix_is_one_atomic_instruction(self):
        data = bytes.fromhex('f0 48 0f b1 0d 00 00 00 00')
        instruction = self.decoder.decode(data, 0)
        self.assertEqual(instruction['size'], 9)
        self.assertEqual(instruction['kind'], 'ordinary')
        self.assertEqual(instruction['data_addresses'], [9])
        self.assertTrue(instruction['text'].startswith('lock cmpxchg'))

    def test_truncated_lock_is_rejected_by_llvm_alone(self):
        with self.assertRaises(ValueError):
            self.decoder.llvm.instruction(b'\xf0', 0)

    def test_invalid_lock_operation_is_rejected_by_llvm_alone(self):
        for data in (bytes.fromhex('f0 90'), bytes.fromhex('f0 01 c8')):
            with self.subTest(data=data), self.assertRaises(ValueError):
                self.decoder.llvm.instruction(data, 0)

    def test_repeat_string_instructions_keep_complete_boundaries(self):
        for data in (bytes.fromhex('f3 a4'), bytes.fromhex('f2 ae')):
            with self.subTest(data=data):
                self.assertEqual(self.decoder.decode(data, 0)['size'], 2)

    def test_reject_excessive_budgets(self):
        for budgets in ({'max_nodes': 257}, {'max_instructions': 32769}, {'per_node': 4097}):
            with self.subTest(budgets=budgets), self.assertRaises(ValueError):
                StartupGraph(Image(fixture()), self.decoder, **budgets)


if __name__ == '__main__':
    unittest.main()
