"""Synthetic controller gates and negative controls; launches no analysis tools."""
import json
import io
import base64
import hashlib
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from autonomy.configuration import verify_case
from autonomy.controller import execute, stage_ok, write_target_snapshot
from autonomy.processes import exclusive
from autonomy.records import (atomic_json, code_digest, identifier, public_summary,
                               read_json, Refused, sha256, transition)
import autodecomp


class ControllerTests(unittest.TestCase):
    def test_duplicate_json_keys_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / 'record.json'
            path.write_text('{"enabled":false,"enabled":true}', encoding='utf-8', newline='\n')
            with self.assertRaises(Refused):
                read_json(path)

    def test_atomic_state_replacement(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / 'state.json'
            atomic_json(path, {'state': 'queued'})
            atomic_json(path, {'state': 'held'})
            self.assertEqual(read_json(path), {'state': 'held'})
            self.assertEqual(list(path.parent.glob('.record-*')), [])

    def test_symlink_output_refused(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            original = root / 'original'
            original.write_bytes(b'private')
            (root / 'alias').symlink_to(original)
            with self.assertRaises(Refused):
                atomic_json(root / 'alias', {'changed': True})
            self.assertEqual(original.read_bytes(), b'private')

    def test_concurrent_controller_refused(self):
        with tempfile.TemporaryDirectory() as temporary:
            with exclusive(Path(temporary) / 'lock'):
                with self.assertRaises(Refused), exclusive(Path(temporary) / 'lock'):
                    self.fail('second lock was acquired')

    def test_no_stage_skipping(self):
        job = {'state': 'queued'}
        with self.assertRaises(Refused):
            transition(job, 'queued', 'compiled', {'returncode': 0, 'timed_out': False})
        self.assertEqual(job['state'], 'queued')

    def test_failed_and_timed_out_stages_do_not_advance(self):
        for receipt in ({'returncode': 1, 'timed_out': False},
                        {'returncode': 0, 'timed_out': True}):
            with self.subTest(receipt=receipt):
                job = {'state': 'queued'}
                with self.assertRaises(Refused):
                    transition(job, 'queued', 'checked', receipt)
                self.assertEqual(job['state'], 'queued')

    def test_valid_stage_requires_exact_previous_state(self):
        job = {'state': 'queued'}
        receipt = {'returncode': 0, 'timed_out': False}
        transition(job, 'queued', 'checked', receipt)
        self.assertEqual(job['receipts']['checked'], receipt)
        with self.assertRaises(Refused):
            transition(job, 'queued', 'checked', receipt)

    def test_watchdog_failure_not_success(self):
        with self.assertRaises(Refused):
            stage_ok({'returncode': 0, 'timed_out': False, 'stop_reason': 'output_limit'})

    def test_summary_excludes_private_details(self):
        result = public_summary([{'id': 'sensitive-function', 'state': 'held',
                                  'rva': 123, 'private_failure': 'private path'}])
        text = json.dumps(result)
        for field in ('sensitive-function', 'rva', 'private path'):
            self.assertNotIn(field, text)
        self.assertEqual(result['states'], {'held': 1})

    def test_identifier_prevents_path_escape(self):
        for value in ('../escape', 'a/b', '', '/absolute', 'bad name'):
            with self.assertRaises(Refused):
                identifier(value)

    def test_construction_hold_precedes_any_spawn(self):
        with patch('autonomy.controller.read_json', return_value={'launch_enabled': False}), \
             patch('autonomy.controller.run') as spawn:
            with self.assertRaises(Refused):
                execute(ROOT, Path('unused'), Path('unused'), True)
            spawn.assert_not_called()

    def test_disabled_execution_precedes_readiness_or_spawn(self):
        with patch('autonomy.controller.read_json', return_value={'launch_enabled': True}), \
             patch('autonomy.controller.load', return_value=({'execution_enabled': False}, {})), \
             patch('autonomy.controller.run') as spawn:
            with self.assertRaises(Refused):
                execute(ROOT, Path('unused'), Path('unused'), True)
            spawn.assert_not_called()

    def test_missing_explicit_execute_refused(self):
        with patch('autonomy.controller.read_json', return_value={'launch_enabled': True}), \
             patch('autonomy.controller.load', return_value=({'execution_enabled': True}, {})), \
             patch('autonomy.controller.run') as spawn:
            with self.assertRaises(Refused):
                execute(ROOT, Path('unused'), Path('unused'), False)
            spawn.assert_not_called()

    def test_unqualified_receipt_refused(self):
        with patch('autonomy.controller.read_json', side_effect=[{'launch_enabled': True}, {'schema': 1, 'passed': False}]), \
             patch('autonomy.controller.load', return_value=({'execution_enabled': True}, {})), \
             patch('autonomy.controller.run') as spawn:
            with self.assertRaises(Refused):
                execute(ROOT, Path('unused'), Path('unused'), True)
            spawn.assert_not_called()

    def test_code_change_invalidates_digest(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / 'autonomy').mkdir()
            path = root / 'autonomy/worker.py'
            path.write_bytes(b'first')
            before = code_digest(root)
            path.write_bytes(b'second')
            self.assertNotEqual(code_digest(root), before)

    def test_changed_harness_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            target = root / 'target.json'
            harness = root / 'harness.py'
            atomic_json(target, {})
            harness.write_bytes(b'reviewed')
            case = {'target': str(target), 'target_sha256': sha256(target),
                    'harness': str(harness), 'harness_sha256': sha256(harness)}
            harness.write_bytes(b'changed')
            with self.assertRaises(Refused):
                verify_case(case, 'unused')

    def test_cli_failure_is_nonzero(self):
        arguments = ['autodecomp.py', 'run', '--config', 'unused', '--ready', 'unused', '--execute']
        with patch.object(sys, 'argv', arguments), patch('autodecomp.execute', return_value={'states': {'failed': 1}}), \
                patch('sys.stdout', new_callable=io.StringIO):
            self.assertEqual(autodecomp.main(), 1)

    def test_cli_held_queue_is_not_a_failure(self):
        arguments = ['autodecomp.py', 'run', '--config', 'unused', '--ready', 'unused', '--execute']
        with patch.object(sys, 'argv', arguments), patch('autodecomp.execute', return_value={'states': {'held': 1}}), \
                patch('sys.stdout', new_callable=io.StringIO):
            self.assertEqual(autodecomp.main(), 0)

    def test_changed_snapshot_rejected_before_write(self):
        with tempfile.TemporaryDirectory() as temporary:
            result = {'independent_decoders_agree': True, 'reviewed_target_matches': True,
                      'game_code_executed': False, 'code_base64': base64.b64encode(b'bad').decode(),
                      'input_sha256': 'input', 'virtual_address': 4096}
            target = {'size': 3, 'code_sha256': hashlib.sha256(b'yes').hexdigest(), 'input_sha256': 'input'}
            with self.assertRaises(Refused):
                write_target_snapshot(result, target, temporary)
            self.assertFalse((Path(temporary) / 'target.bin').exists())

    def test_snapshot_preserves_bytes_and_original_address(self):
        with tempfile.TemporaryDirectory() as temporary:
            result = {'independent_decoders_agree': True, 'reviewed_target_matches': True,
                      'game_code_executed': False, 'code_base64': base64.b64encode(b'yes').decode(),
                      'input_sha256': 'input', 'virtual_address': 4096}
            target = {'size': 3, 'code_sha256': hashlib.sha256(b'yes').hexdigest(), 'input_sha256': 'input'}
            path, address = write_target_snapshot(result, target, temporary)
            self.assertEqual(path.read_bytes(), b'yes')
            self.assertEqual(address, 4096)


if __name__ == '__main__':
    unittest.main()
