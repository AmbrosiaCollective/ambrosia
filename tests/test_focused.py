"""Authored focused-plan gates and input-independent control flow; no target code."""
import copy
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from autonomy.focused import validate_plan
from autonomy.records import Refused


def fixture():
    module = {'sha256': 'a' * 64}
    plan = {
        'schema': 1,
        'input_sha256': 'a' * 64,
        'target_executed': False,
        'independent_decoders': ['Capstone', 'LLVM18'],
        'targets': [{
            'rva': 0x1000,
            'end_rva': 0x1003,
            'code_sha256': 'b' * 64,
            'instructions': [{'rva': 0x1000, 'size': 2}, {'rva': 0x1002, 'size': 1}],
        }],
    }
    return module, plan


class FocusTests(unittest.TestCase):
    def test_bounded_plan_is_admitted(self):
        module, plan = fixture()
        self.assertEqual(len(validate_plan(plan, module)), 1)

    def test_missing_or_wrong_input_and_decoder_receipts_fail(self):
        changes = [('input_sha256', 'c' * 64), ('target_executed', True), ('independent_decoders', ['LLVM18'])]
        for field, value in changes:
            module, plan = fixture()
            plan[field] = value
            with self.subTest(field=field), self.assertRaises(Refused):
                validate_plan(plan, module)

    def test_overlapping_function_candidates_fail(self):
        module, plan = fixture()
        plan['targets'].append(copy.deepcopy(plan['targets'][0]))
        with self.assertRaisesRegex(Refused, 'overlapping focused'):
            validate_plan(plan, module)

    def test_instruction_overlap_or_omitted_entry_fails(self):
        cases = [[{'rva': 0x1001, 'size': 2}], [{'rva': 0x1000, 'size': 3}, {'rva': 0x1002, 'size': 1}]]
        for instructions in cases:
            module, plan = fixture()
            plan['targets'][0]['instructions'] = instructions
            with self.subTest(instructions=instructions), self.assertRaises(Refused):
                validate_plan(plan, module)

    def test_truncated_extent_and_invalid_byte_hash_fail(self):
        for field, value in [('end_rva', 0x2001), ('end_rva', 0x1004), ('code_sha256', 'bad')]:
            module, plan = fixture()
            plan['targets'][0][field] = value
            with self.subTest(field=field, value=value), self.assertRaises(Refused):
                validate_plan(plan, module)

    def test_too_many_targets_fail(self):
        module, plan = fixture()
        plan['targets'] *= 33
        with self.assertRaisesRegex(Refused, 'target count'):
            validate_plan(plan, module)


if __name__ == '__main__':
    unittest.main()
