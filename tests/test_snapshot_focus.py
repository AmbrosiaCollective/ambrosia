"""Authored lineage, tree-integrity and cold-cache export checks."""
import json
from pathlib import Path
import sys
import tempfile
import unittest
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from autonomy.focused import SOURCES
from autonomy.records import atomic_json, Refused, sha256
from autonomy.whole_module import digest_object, persistent_tree
from snapshot_focus_origin import export_snapshot


def fixture(root):
    for name in (*SOURCES, 'tools/snapshot_focus_origin.py'):
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text('authored code identity only')
    sources = {name: sha256(root / name) for name in SOURCES}
    private = root / 'work/private'
    private.mkdir(parents=True)
    paths = []
    for name in ('base', 'focused'):
        attempt = private / name / 'attempts/accepted'
        generation = private / name / 'generations/accepted'
        attempt.mkdir(parents=True)
        for directory in ('projects', 'settings', 'cache'):
            (generation / directory).mkdir(parents=True)
        (generation / 'projects/Recovery.gpr').write_bytes(b'authored database stand-in')
        (generation / 'cache/old').write_bytes(b'cache must be discarded')
        paths.append((attempt, generation))
    attempt, generation = paths[0]
    core = {'sources': sources, 'toolchain': 'a' * 64, 'bridge': 'b' * 64, 'modules': [{'name': 'fixture.exe'}]}
    saved = {'core_sha256': digest_object(core), 'generation': 'generations/accepted',
             'saved_tree': persistent_tree(generation), 'modules': {'fixture.exe': {'input_sha256': 'c' * 64}}}
    atomic_json(attempt / 'core.json', core)
    atomic_json(attempt / 'saved-generation.json', saved)
    atomic_json(attempt / 'result.json', {'accepted': True})
    base = attempt / 'saved-generation.json'
    attempt, generation = paths[1]
    core = {'sources': sources, 'origin_sha256': sha256(base), 'toolchain_sha256': 'a' * 64,
            'bridge_sha256': 'b' * 64, 'module': 'fixture.exe'}
    saved = {'core_sha256': digest_object(core), 'generation': 'generations/accepted',
             'saved_tree': persistent_tree(generation), 'accepted_bodies': 1}
    atomic_json(attempt / 'core.json', core)
    atomic_json(attempt / 'saved-generation.json', saved)
    atomic_json(attempt / 'result.json', {'accepted': True})
    (attempt / 'exports').mkdir()
    report = {'inspection_complete': True, 'target_code_executed': False, 'full_autoanalysis_run': False,
              'no_wx_maps': True, 'accepted_bodies': 1,
              'functions': [{'rva': 4096, 'accepted_body': True, 'control_flow_closed': True}]}
    atomic_json(attempt / 'exports/report.json', report)
    atomic_json(attempt / 'artifact-hashes.json', {'report.json': {'sha256': sha256(attempt / 'exports/report.json')}})
    return base, attempt / 'saved-generation.json'


class SnapshotTests(unittest.TestCase):
    def test_verified_project_is_copied_with_cold_cache(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            base, focused = fixture(root)
            output = root / 'work/private/snapshot'
            result = export_snapshot(root, base, focused, output)
            self.assertTrue(result['context_snapshot_only'])
            self.assertEqual(result['focused_bodies_retained'], 1)
            self.assertFalse(list((output / 'generations/context/cache').iterdir()))
            record = json.loads((output / 'attempts/context/saved-generation.json').read_text())
            self.assertFalse(record['origin_analysis_completion_claimed'])
            self.assertEqual(record['modules']['fixture.exe']['focused_body_rvas'], [4096])

    def test_changed_origin_or_source_is_rejected_before_export(self):
        for changed in ('database', 'source'):
            with self.subTest(changed=changed), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                base, focused = fixture(root)
                if changed == 'database':
                    (root / 'work/private/focused/generations/accepted/projects/Recovery.gpr').write_bytes(b'changed')
                else:
                    (root / SOURCES[0]).write_text('changed source identity')
                output = root / 'work/private/snapshot'
                with self.assertRaises(Refused):
                    export_snapshot(root, base, focused, output)
                self.assertFalse(output.exists())


if __name__ == '__main__':
    unittest.main()
