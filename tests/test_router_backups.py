import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from app.router_backups import archive


class FakeRouter:
    def __init__(self, corrupt=False):
        self.files = {}
        self.corrupt = corrupt
        self.events = []

    def backup_file(self, name, ext):
        assert not self.files, 'previous file must be removed first'
        self.files[f'{name}.{ext}'] = b'backup data'
        self.events.append(('create', ext))

    def stat(self, name):
        return SimpleNamespace(st_size=len(self.files[name]))

    def getfo(self, name, out):
        out.write(self.files[name][:-1] if self.corrupt else self.files[name])

    def remove(self, name):
        del self.files[name]
        self.events.append(('remove', name.rsplit('.', 1)[1]))


class RouterBackupTests(unittest.TestCase):
    def test_retention_and_sequential_cleanup(self):
        with tempfile.TemporaryDirectory() as root:
            router = FakeRouter()
            created = [archive(12, router, router, lambda _: None, root) for _ in range(7)]
            pairs = list((Path(root) / '12').iterdir())
            self.assertEqual(len(pairs), 2)
            self.assertEqual(set(pairs), set(created[-2:]))
            self.assertTrue(all(len(list(p.iterdir())) == 2 for p in pairs))
            self.assertFalse(router.files)
            self.assertEqual(router.events[:4], [('create', 'backup'), ('remove', 'backup'), ('create', 'rsc'), ('remove', 'rsc')])
            archive(13, router, router, lambda _: None, root)
            self.assertEqual(len(list((Path(root) / '13').iterdir())), 1)

    def test_failed_transfer_preserves_remote_and_old_backups(self):
        with tempfile.TemporaryDirectory() as root:
            router = FakeRouter()
            good = archive(12, router, router, lambda _: None, root)
            router.corrupt = True
            with self.assertRaisesRegex(RuntimeError, 'size verification'):
                archive(12, router, router, lambda _: None, root)
            self.assertTrue(good.exists())
            self.assertEqual(len(router.files), 1)
            self.assertTrue(any(p.name.endswith('.partial') for p in good.parent.iterdir()))
