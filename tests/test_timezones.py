import os
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch
from app import db, timezones


class TimezoneTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        dbpath = patch.object(db, 'DB_PATH', Path(tmp.name) / 'test.db')
        dbpath.start()
        self.addCleanup(dbpath.stop)
        db.init()

    def test_default_and_persisted_override(self):
        with patch.dict(os.environ, {'TZ': 'America/Chicago'}):
            self.assertEqual(timezones.current().key, 'America/Chicago')
            db.set_setting('timezone', 'America/New_York')
            self.assertEqual(timezones.current().key, 'America/New_York')
            self.assertIn('America/New_York', timezones.choices())
            db.set_setting('timezone', 'invalid/zone')
            self.assertEqual(timezones.current().key, 'America/Chicago')

    def test_dst_and_utc_storage(self):
        db.set_setting('timezone', 'America/New_York')
        self.assertEqual(timezones.display('2026-01-01T12:00:00+00:00'), '2026-01-01 07:00:00 EST')
        self.assertEqual(timezones.display('2026-07-01 12:00:00 UTC'), '2026-07-01 08:00:00 EDT')
        self.assertEqual(timezones.local(datetime(2026, 7, 1, 12, tzinfo=timezone.utc).timestamp()).hour, 8)
        self.assertTrue(db.now().endswith('+00:00'))

    def test_invalid_display(self):
        self.assertEqual(timezones.display(None), 'Never')
        self.assertEqual(timezones.display('unknown'), 'unknown')
