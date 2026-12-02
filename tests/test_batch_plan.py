"""Authored admission failures for the bounded static batch format."""
import hashlib
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from autonomy.batch_plan import encode, parse


def fixture():
    return [{'address': 0x140001000, 'code': b'\x31\xc0\xc3', 'instructions': [
        {'address': 0x140001000, 'size': 2, 'kind': 'normal'},
        {'address': 0x140001002, 'size': 1, 'kind': 'return'}]}]


class BatchPlanTests(unittest.TestCase):
    def test_roundtrip_disjoint_original_addresses(self):
        targets = fixture()
        second = {'address': 0x170001000, 'code': b'\xc3', 'instructions': [
            {'address': 0x170001000, 'size': 1, 'kind': 'return'}]}
        plan, snapshot = encode(targets + [second])
        self.assertEqual(len(snapshot), 4)
        self.assertEqual([item['address'] for item in parse(plan, snapshot)],
                         [0x140001000, 0x170001000])

    def test_snapshot_corruption(self):
        plan, snapshot = encode(fixture())
        with self.assertRaises(ValueError):
            parse(plan, snapshot[:-1] + b'\x90')

    def test_target_hash_corruption(self):
        plan, snapshot = encode(fixture())
        plan = plan.replace(hashlib.sha256(snapshot).hexdigest(), '0' * 64, 2)
        with self.assertRaises(ValueError):
            parse(plan, snapshot)

    def test_overlap_and_repeated_targets(self):
        target = fixture()[0]
        with self.assertRaises(ValueError):
            encode([target, target])

    def test_missing_entry_and_overlapping_instructions(self):
        target = fixture()[0]
        target['instructions'][0]['address'] += 1
        with self.assertRaises(ValueError):
            encode([target])

    def test_unknown_flow(self):
        target = fixture()[0]
        target['instructions'][0]['kind'] = 'syscall'
        with self.assertRaises(ValueError):
            encode([target])

    def test_byte_and_count_budgets(self):
        for size in (0, 4097, 65537):
            target = fixture()[0]
            target['code'] = b'\x90' * size
            with self.assertRaises(ValueError):
                encode([target])
        targets = []
        for index in range(33):
            target = fixture()[0]
            target['address'] += index * 4096
            for instruction in target['instructions']:
                instruction['address'] += index * 4096
            targets.append(target)
        with self.assertRaises(ValueError):
            encode(targets)

    def test_incomplete_snapshot_and_command_text(self):
        plan, snapshot = encode(fixture())
        for corrupt in (plan.replace('\t0\t3\t', '\t1\t3\t'),
                        plan + 'I\t$(id)\t1\tnormal\n', plan + 'run\n'):
            with self.assertRaises(ValueError):
                parse(corrupt, snapshot)


if __name__ == '__main__':
    unittest.main()
