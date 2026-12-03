"""Negative controls for historical-reference admission, using authored records."""
from pathlib import Path
import hashlib
import json
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from phase0_reference import isolation_line, measure_trace, verify_snapshot


class ReferenceTests(unittest.TestCase):
    def test_changed_snapshot_member_is_rejected_before_provenance_admission(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            original = b'authored reference source'
            (root / 'member.txt').write_bytes(b'changed reference source')
            manifest = {'files': {'member.txt': {'bytes': len(original),
                        'sha256': hashlib.sha256(original).hexdigest()}}, 'bytes': len(original)}
            (root / 'manifest.json').write_text(json.dumps(manifest))
            with self.assertRaisesRegex(ValueError, 'identity mismatch'):
                verify_snapshot(root)

    def records(self):
        run = {'returncode': 78, 'timed_out': False, 'rss_watchdog_exceeded': False,
               'rss_monitor_failed': False, 'wall_seconds': 1.0,
               'observed_peak_process_tree_rss_bytes': 1000, 'limits': {}}
        host = {**run, 'returncode': 0}
        isolation = json.dumps({'checks': {'fixture_guard': True}})
        return ['begin\nwindow\nSTOP', 'ISOLATION ' + isolation, run,
                'HOST_GRAPHICS_ISOLATION ' + isolation, host,
                json.dumps({'presentation_broker_stopped': True}),
                [('begin', 'begin'), ('window', 'window')], 'STOP']

    def test_records_actual_evidence_without_promoting_it_to_menu(self):
        result = measure_trace(*self.records())
        self.assertEqual(result['ordered_milestones'][-1], {'event': 'window', 'line': 2})
        self.assertFalse(result['rendered_game_menu_verified'])
        self.assertFalse(result['input_responsiveness_verified'])

    def test_wrong_stop_is_rejected(self):
        values = self.records()
        values[0] = 'begin\nwindow\nWRONG'
        with self.assertRaisesRegex(ValueError, 'stop differs'):
            measure_trace(*values)

    def test_reordered_initialization_is_rejected(self):
        values = self.records()
        values[0] = 'window\nbegin\nSTOP'
        with self.assertRaisesRegex(ValueError, 'reordered'):
            measure_trace(*values)

    def test_timeout_is_not_a_completed_reference(self):
        values = self.records()
        values[2]['timed_out'] = True
        with self.assertRaisesRegex(ValueError, 'intentional stop'):
            measure_trace(*values)

    def test_failed_or_duplicate_isolation_is_rejected(self):
        with self.assertRaisesRegex(ValueError, 'failed historical'):
            isolation_line('ISOLATION {"checks":{"guard":false}}', 'ISOLATION ')
        with self.assertRaisesRegex(ValueError, 'ambiguous'):
            isolation_line('ISOLATION {}\nISOLATION {}', 'ISOLATION ')


if __name__ == '__main__':
    unittest.main()
