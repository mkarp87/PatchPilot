import unittest
import tempfile
from pathlib import Path
from unittest.mock import patch
from app import operations, db
import io, tarfile

class OperationsTests(unittest.TestCase):
    def test_snapshot_and_report(self):
        with tempfile.TemporaryDirectory() as t:
            root=Path(t); path=root/'patchpilot.db'
            with patch.object(db,'DB_PATH',path), patch.object(operations,'DB_PATH',path), patch.object(operations,'DATA_DIR',root):
                db.init()
                (root/'keys').mkdir()
                for name in ('secret.key','session.key','keys/id_ed25519','keys/id_ed25519.pub'):
                    (root/name).write_text('fixture')
                db.ex("INSERT INTO linux_hosts(name,address,status) VALUES ('=test','localhost','ok')")
                self.assertIn("'=test",operations.csv_report())
                self.assertIn('1/1 current',operations.report('health'))
                self.assertGreater(operations.storage()['total'],0)
                output=io.BytesIO(); operations.recovery_export(output); output.seek(0)
                with tarfile.open(fileobj=output,mode='r:gz') as tar:
                    self.assertIn('data/patchpilot.db',tar.getnames())
                    self.assertIn('data/keys/id_ed25519',tar.getnames())
