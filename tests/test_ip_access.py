import unittest
from app.ip_access import allowed, parse_allowlist

class IPAccessTests(unittest.TestCase):
    def test_exact_and_subnet(self):
        self.assertTrue(allowed('192.168.1.10', '192.168.1.10, 10.0.0.0/28'))
        self.assertTrue(allowed('10.0.0.5', '192.168.1.10, 10.0.0.0/28'))
        self.assertFalse(allowed('10.0.0.16', '10.0.0.0/28'))
    def test_fail_closed(self):
        for value in ('', 'garbage', '0.0.0.0/0', '::/0', '10.0.0.1/24'):
            self.assertFalse(allowed('10.0.0.1', value))
        self.assertFalse(allowed(None, '10.0.0.1'))
    def test_mapped_address(self):
        self.assertTrue(allowed('::ffff:10.0.0.1', '10.0.0.1'))
