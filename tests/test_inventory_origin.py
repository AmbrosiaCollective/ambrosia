"""Old source bytes may qualify data reads; changed history/database must fail."""
from pathlib import Path
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).parent))
from autonomy.focused import SOURCES
from autonomy.inventory_origin import read_inventory_origin
from autonomy.records import Refused
from test_snapshot_focus import fixture


class InventoryOriginTests(unittest.TestCase):
    def history(self, root):
        base, unused_focused = fixture(root)
        history = root / 'historical'
        history.mkdir(mode=0o700)
        for name in SOURCES:
            destination = history / name
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(root / name, destination)
        return base, history

    def test_historical_data_read_does_not_requalify_resuming_changed_sources(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            receipt, history = self.history(root)
            (root / SOURCES[0]).write_text('new runtime source identity')
            with self.assertRaises(Refused):
                read_inventory_origin(root, receipt)
            unused_saved, unused_core, unused_generation, lineage = read_inventory_origin(root, receipt, history)
            self.assertFalse(lineage['historical_code_executed'])
            self.assertFalse(lineage['resumed_analysis_qualified'])
            self.assertEqual(len(lineage['historical_sources']), len(SOURCES))

    def test_changed_history_or_project_cannot_be_read_as_qualified_data(self):
        for changed in ('history', 'project'):
            with self.subTest(changed=changed), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                receipt, history = self.history(root)
                if changed == 'history':
                    (history / SOURCES[0]).write_text('wrong history')
                else:
                    (root / 'work/private/base/generations/accepted/projects/Recovery.gpr').write_text('changed project')
                with self.assertRaises(Refused):
                    read_inventory_origin(root, receipt, history)


if __name__ == '__main__':
    unittest.main()
