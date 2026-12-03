"""Synthetic admission and saved-state integrity tests; no Ghidra or target run."""
import copy
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from autonomy.records import Refused
from autonomy.whole_module import SOURCE_FILES, digest_object, module_records, persistent_tree, run_stage, select_records, tree_resources, verify_saved_programs, profile_bounds


def bundle():
    return {'schema': 1, 'purpose': 'authored_qualification', 'modules': [
        {'name': 'fixture.exe', 'path': '/fixture.exe', 'sha256': 'a' * 64, 'bytes': 2048,
         'image_base': 0x140000000, 'sections': [{'rva': 0x1000}]}]}


class WholeModuleTests(unittest.TestCase):
    def test_long_import_profile_changes_only_resource_selection(self):
        normal = profile_bounds()
        extended = profile_bounds(long_import=True)
        self.assertEqual((normal['maximum_wall'], normal['file_mib'], normal['cpu_soft']), (1200, 256, 900))
        self.assertEqual((extended['maximum_wall'], extended['file_mib'], extended['cpu_soft'], extended['cpu_hard']),
                         (5400, 1024, 3600, 3660))
        self.assertEqual(extended['guard'], 'ghidra_whole_import_guard.py')
        with self.assertRaisesRegex(Refused, 'cannot be combined'):
            profile_bounds(large_db=True, long_import=True)

    def test_long_import_profile_refuses_autoanalysis_before_tool_access(self):
        with self.assertRaisesRegex(Refused, 'import and inspection only'):
            run_stage(Path('/missing'), Path('/missing'), bundle(), 'fixture.exe', Path('/missing'),
                      'reject-analysis', 'analyze', Path('/missing'), 'a' * 64, Path('/missing'),
                      long_import=True)

    def test_profile_wall_ceilings_are_checked_before_tool_access(self):
        for extended, wall in ((False, 1201), (True, 5401)):
            with self.subTest(extended=extended), self.assertRaisesRegex(Refused, 'wall budget'):
                run_stage(Path('/missing'), Path('/missing'), bundle(), 'fixture.exe', Path('/missing'),
                          'reject-wall', 'import', Path('/missing'), 'a' * 64, Path('/missing'),
                          wall=wall, long_import=extended)

    def test_watchdog_follows_children_created_by_nonleader_threads(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            for pid, rss, ticks in ((1, 1, 2), (2, 3, 10), (3, 7, 20)):
                process = root / str(pid)
                (process / 'task' / str(pid)).mkdir(parents=True)
                (process / 'status').write_text(f'VmRSS: {rss} kB\n')
                fields = ['0'] * 20
                fields[0] = 'S'
                fields[11] = str(ticks)
                fields[19] = str(pid * 100)
                (process / 'stat').write_text(f'{pid} (fixture worker) ' + ' '.join(fields))
                (process / 'task' / str(pid) / 'children').write_text('2' if pid == 1 else '')
            (root / '2/task/20').mkdir()
            (root / '2/task/20/children').write_text('3')
            samples = {}
            resident, count = tree_resources(1, samples, root)
            self.assertEqual((resident, count), (11 * 1024, 3))
            self.assertEqual(sum(samples.values()), 32)
            tree_resources(1, samples, root)
            self.assertEqual(sum(samples.values()), 32)

    def test_zero_exit_without_script_receipt_does_not_activate_a_generation(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            for name in SOURCE_FILES:
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text('authored source identity fixture')
            image = root / 'fixture.exe'
            image.write_bytes(b'MZ')
            bridge = root / 'bridge.so'
            bridge.write_bytes(b'authored adapter identity fixture')
            receipt = root / 'toolchain.json'
            receipt.write_text(json.dumps({'authored_toolchain': True}))
            value = bundle()
            value['modules'][0].update(path=str(image), bytes=2,
                sha256=hashlib.sha256(image.read_bytes()).hexdigest())

            @contextmanager
            def fake_command(*args, **kwargs):
                yield ['synthetic-service']

            def fake_run(command, attempt, state, wall, large_db=False, interrupt_probe=False, long_import=False):
                guards = {f'fixture_guard_{index}': True for index in range(41)}
                (attempt / 'service.stdout.log').write_text(json.dumps({'ghidra_guards': guards}) + '\n')
                (attempt / 'service.stderr.log').write_text('')
                return {'returncode': 0, 'stop_reason': None}

            state = root / 'work/private/state'
            with patch('autonomy.whole_module.pins', return_value={'authored_toolchain': True}), \
                 patch('autonomy.whole_module.command', fake_command), \
                 patch('autonomy.whole_module.run_process', fake_run):
                result = run_stage(root, root, value, 'fixture.exe', state, 'missing-receipt', 'import',
                    bridge, hashlib.sha256(bridge.read_bytes()).hexdigest(), receipt)
            self.assertFalse(result['accepted'])
            self.assertEqual(result['reason'], 'no_complete_script_receipt')
            self.assertFalse((state / 'current.json').exists())

    def assert_rejected_import_preserves_checkpoint(self, saved_name, missing_field=None):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            for name in SOURCE_FILES:
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text('authored source identity fixture')
            image = root / 'fixture.exe'
            image.write_bytes(b'MZ')
            bridge = root / 'bridge.so'
            bridge.write_bytes(b'authored adapter fixture')
            receipt = root / 'toolchain.json'
            receipt.write_text(json.dumps({'authored_toolchain': True}))
            value = bundle()
            value['modules'][0].update(path=str(image), bytes=2,
                sha256=hashlib.sha256(image.read_bytes()).hexdigest())

            @contextmanager
            def fake_command(*args, **kwargs):
                yield ['synthetic-service']

            def fake_run(command, attempt, state, wall, large_db=False, interrupt_probe=False, long_import=False):
                guards = {f'fixture_guard_{index}': True for index in range(41)}
                (attempt / 'service.stdout.log').write_text(json.dumps({'ghidra_guards': guards}) + '\n')
                request = attempt / 'request.json'
                report = {'inspection_complete': True, 'request_sha256': hashlib.sha256(request.read_bytes()).hexdigest(),
                          'input_sha256': value['modules'][0]['sha256'], 'no_wx_maps': True,
                          'target_code_executed': False, 'function_count': 0, 'analysis_timed_out': False,
                          'analysis_settings_sha256': 'c' * 64, 'coverage': {}, 'bookmark_counts': {}}
                if missing_field:
                    report.pop(missing_field)
                (attempt / 'exports/report.json').write_text(json.dumps(report))
                (attempt / 'exports/ghidra.log').write_text(
                    f'REPORT: Save succeeded for: /{saved_name} (Recovery:/{saved_name})\n')
                (state / 'generations' / attempt.name / 'projects/Recovery.gpr').touch()
                return {'returncode': 0, 'stop_reason': None}

            state = root / 'work/private/state'
            with patch('autonomy.whole_module.pins', return_value={'authored_toolchain': True}), \
                 patch('autonomy.whole_module.command', fake_command), \
                 patch('autonomy.whole_module.run_process', fake_run), \
                 self.assertRaises((Refused, KeyError)):
                run_stage(root, root, value, 'fixture.exe', state, 'missing-save', 'import',
                    bridge, hashlib.sha256(bridge.read_bytes()).hexdigest(), receipt)
            self.assertFalse((state / 'current.json').exists())

    def test_saves_for_other_programs_cannot_mask_a_missing_requested_save(self):
        self.assert_rejected_import_preserves_checkpoint('other.dll')

    def test_missing_completion_flag_cannot_activate_a_checkpoint(self):
        self.assert_rejected_import_preserves_checkpoint('fixture.exe', 'analysis_timed_out')

    def test_processed_save_receipts_match_exact_program_paths(self):
        selected = [{'name': 'fixture.exe'}, {'name': 'support.dll'}]
        good = ('REPORT: Save succeeded for processed file: /fixture.exe\n'
                'REPORT: Save succeeded for processed file: /support.dll\n')
        verify_saved_programs(good, selected, 'analyze')
        for log in (good.replace('/fixture.exe', '/fixture.exe.backup'),
                    good.replace('/fixture.exe', '/support.dll'),
                    good + 'REPORT: Error trying to save changes to file: /fixture.exe\n'):
            with self.subTest(log=log), self.assertRaisesRegex(Refused, 'requested program'):
                verify_saved_programs(log, selected, 'analyze')

    def test_batch_import_skips_existing_and_analysis_slice_is_explicit(self):
        records = [{'name': name} for name in ('first.dll', 'second.dll', 'third.exe')]
        selected = select_records(records, None, 'import', {'first.dll': {}}, 0, 1)
        self.assertEqual([item['name'] for item in selected], ['second.dll'])
        selected = select_records(records, None, 'analyze', {item['name']: {} for item in records}, 1, 2)
        self.assertEqual([item['name'] for item in selected], ['second.dll', 'third.exe'])
        with self.assertRaisesRegex(Refused, 'batch slice'):
            select_records(records, None, 'inspect', {}, -1, 4)

    def test_explicit_fixture_bundle_is_admitted(self):
        self.assertEqual(module_records(bundle())[0]['name'], 'fixture.exe')

    def test_path_traversal_is_not_a_module_name(self):
        value = bundle()
        value['modules'][0]['name'] = '../fixture.exe'
        with self.assertRaisesRegex(Refused, 'unsafe module name'):
            module_records(value)

    def test_case_insensitive_duplicates_are_rejected(self):
        value = bundle()
        value['modules'].append({**value['modules'][0], 'name': 'FIXTURE.EXE'})
        with self.assertRaisesRegex(Refused, 'duplicate'):
            module_records(value)

    def test_oversized_and_invalid_identity_are_rejected(self):
        for field, replacement in (('bytes', 256 * 1024**2 + 1), ('sha256', 'bad'), ('image_base', -1)):
            value = bundle()
            value['modules'][0][field] = replacement
            with self.subTest(field=field), self.assertRaises(Refused):
                module_records(value)

    def test_unbounded_module_count_is_rejected(self):
        value = bundle()
        value['modules'] *= 65
        with self.assertRaisesRegex(Refused, 'module count'):
            module_records(value)

    def test_saved_tree_uses_content_not_only_timestamps(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / 'projects').mkdir()
            path = root / 'projects/database'
            path.write_bytes(b'first')
            previous_time = path.stat().st_mtime_ns
            before = persistent_tree(root)
            path.write_bytes(b'other')
            os.utime(path, ns=(previous_time, previous_time))
            self.assertNotEqual(before, persistent_tree(root))

    def test_saved_tree_has_no_symlink_alias(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / 'cache').mkdir()
            (root / 'cache/target').write_bytes(b'fixture')
            (root / 'cache/alias').symlink_to(root / 'cache/target')
            with self.assertRaisesRegex(Refused, 'symlink'):
                persistent_tree(root)

    def test_settings_digest_is_order_independent_but_content_sensitive(self):
        self.assertEqual(digest_object({'one': 1, 'two': 2}), digest_object({'two': 2, 'one': 1}))
        changed = copy.deepcopy(bundle())
        changed['modules'][0]['sha256'] = 'b' * 64
        self.assertNotEqual(digest_object(bundle()), digest_object(changed))


if __name__ == '__main__':
    unittest.main()
