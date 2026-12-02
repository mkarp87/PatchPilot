import tempfile
import unittest
from pathlib import Path
from datetime import datetime, timezone, timedelta
from unittest.mock import patch
from app import db, log_retention

class RetentionTests(unittest.TestCase):
    def test_retention(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(db, 'DB_PATH', Path(tmp)/'test.db'):
            db.init()
            self.assertEqual(log_retention.retention_days(), 14)
            def insert(status, age, finished=True):
                stamp = (datetime.now(timezone.utc)-timedelta(days=age)).isoformat()
                return db.ex('INSERT INTO jobs(status,created,finished,log) VALUES(?,?,?,?)', (status,stamp,stamp if finished else None,'output'))
            old = insert('success', 15)
            recent = insert('failed', 13)
            active = insert('running', 100, False)
            interrupted = insert('failed', 20, False)
            self.assertEqual(log_retention.prune(), 2)
            for jid, expected in [(old,''),(recent,'output'),(active,'output'),(interrupted,'')]:
                self.assertEqual(db.one('SELECT log FROM jobs WHERE id=?',(jid,))['log'],expected)
            db.set_setting('log_retention_days',90)
            self.assertEqual(log_retention.prune(),0)
            db.set_setting('log_retention_days',91)
            self.assertEqual(log_retention.retention_days(),14)
            db.set_setting('log_retention_days',1)
            self.assertEqual(log_retention.prune(),1)
