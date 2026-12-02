import importlib.util
from pathlib import Path
import sqlite3
import tempfile
import tarfile
import io
import unittest

spec = importlib.util.spec_from_file_location('recovery', Path(__file__).resolve().parents[1] / 'tools/recovery.py')
r = importlib.util.module_from_spec(spec)
spec.loader.exec_module(r)

class RecoveryTests(unittest.TestCase):
    def test_roundtrip_and_retention(self):
        with tempfile.TemporaryDirectory() as t:
            root = Path(t); data = root / 'data'; data.mkdir()
            for name in r.REQUIRED[1:]:
                p = data / name; p.parent.mkdir(exist_ok=True); p.write_text('original')
            with sqlite3.connect(data / 'patchpilot.db') as db:
                db.execute('create table settings(key text, value text)')
                db.execute("insert into settings values('token','secret')")
            (data / 'router-backups').mkdir(); (data / 'router-backups' / 'sample').write_text('router')
            archive = root / 'settings.tar.gz'; r.backup(root, archive)
            self.assertEqual(archive.stat().st_mode & 0o777, 0o600)
            (data / 'secret.key').write_text('changed')
            old = r.restore(root, archive)
            self.assertEqual((data / 'secret.key').read_text(), 'original')
            self.assertEqual((old / 'secret.key').read_text(), 'changed')
            self.assertFalse((data / 'router-backups').exists())
            with sqlite3.connect(data / 'patchpilot.db') as db:
                self.assertEqual(db.execute('select value from settings').fetchone(), ('secret',))
            r.backup(root, root / 'full.tar.gz', True)
    def test_reject_traversal(self):
        with tempfile.TemporaryDirectory() as t:
            root = Path(t); (root / 'data').mkdir(); archive = root / 'bad.tar.gz'
            with tarfile.open(archive, 'w:gz') as tar:
                info = tarfile.TarInfo('data/../../escape'); info.size = 1; tar.addfile(info, io.BytesIO(b'x'))
            with self.assertRaises(ValueError): r.restore(root, archive)
            self.assertTrue((root / 'data').is_dir())

if __name__ == '__main__': unittest.main()
