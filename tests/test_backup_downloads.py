import tempfile
import unittest
from pathlib import Path
from app.router_backups import list_backups, backup_files

class DownloadTests(unittest.TestCase):
    def test_listing_and_validation(self):
        with tempfile.TemporaryDirectory() as root:
            name = 'patchpilot-20261202-120000-000000-12345678'
            pair = Path(root) / '1' / name
            pair.mkdir(parents=True)
            for ext in ('backup', 'rsc'):
                (pair / f'{name}.{ext}').write_bytes(b'data')
            self.assertEqual(len(list_backups(1, root)), 1)
            self.assertEqual(list_backups(1, root)[0]['sizes']['rsc'], 4)
            self.assertIsNone(backup_files(2, name, root))
            self.assertIsNone(backup_files(1, '../1/' + name, root))
            self.assertIsNone(backup_files(1, name + '.partial', root))
            (pair / f'{name}.rsc').unlink()
            self.assertEqual(list_backups(1, root), [])
            (pair / f'{name}.rsc').symlink_to(pair / f'{name}.backup')
            self.assertIsNone(backup_files(1, name, root))
