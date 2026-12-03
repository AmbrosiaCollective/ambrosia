"""Module identity and declared providers stay separate from semantic proof."""
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from inventory_join import normalize_ranges, resolve_binding


class InventoryJoinTests(unittest.TestCase):
    def test_local_provider_missing_symbol_and_forwarder_have_distinct_dispositions(self):
        target = {'ordinal': 7, 'names': ['Work'], 'rva': 0x1000}
        providers = {'provider.dll': {('name', 'Work'): target, ('ordinal', 7): target}}
        binding = {'library': 'PROVIDER.DLL', 'name': 'Work'}
        status, result = resolve_binding(binding, providers)
        self.assertEqual(status, 'declared_local_export_match_semantics_unverified')
        self.assertEqual(result['rva'], 0x1000)
        self.assertEqual(resolve_binding({**binding, 'name': 'Missing'}, providers)[0],
                         'available_provider_missing_declared_export')
        self.assertEqual(resolve_binding({**binding, 'library': 'absent.dll'}, providers)[0],
                         'provider_not_in_available_module_set')
        target['forwarder'] = 'other.Work'
        self.assertEqual(resolve_binding(binding, providers)[0], 'available_provider_forwarded_export_unresolved')

    def test_range_normalization_preserves_noncontiguous_ownership(self):
        function = {'body_ranges': [{'begin_rva': 10, 'last_rva': 12}, {'begin_rva': 20, 'last_rva': 23}]}
        self.assertEqual(normalize_ranges(function), [{'begin': 10, 'end': 13}, {'begin': 20, 'end': 24}])


if __name__ == '__main__':
    unittest.main()
