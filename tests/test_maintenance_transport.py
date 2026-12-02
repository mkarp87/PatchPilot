import unittest
from unittest.mock import patch
from app import mikrotik


class MaintenanceTransportTests(unittest.TestCase):
    def test_default_and_explicit_modes(self):
        original = {'transport': 'rest', 'address': '10.0.0.1'}
        for setting, expected in [('ssh', 'ssh'), ('auto', 'auto'), ('rest', 'rest'), ('invalid', 'ssh'), (None, 'ssh')]:
            with self.subTest(setting=setting), patch.object(mikrotik.db, 'get_setting', return_value=setting):
                self.assertEqual(mikrotik.maintenance_device(original)['transport'], expected)
                self.assertEqual(original['transport'], 'rest')
        with patch.object(mikrotik.db, 'get_setting', side_effect=lambda key, default: default):
            self.assertEqual(mikrotik.maintenance_device(original)['transport'], 'ssh')

    def test_connection_order(self):
        dev = {'transport': 'rest'}
        with patch.object(mikrotik.db, 'get_setting', return_value='ssh'), \
             patch.object(mikrotik, 'SshTransport') as ssh, patch.object(mikrotik, 'RestTransport') as rest:
            mikrotik.connect(mikrotik.maintenance_device(dev), 'user', 'password')
            ssh.assert_called_once()
            rest.assert_not_called()
            mikrotik.connect(dev, 'user', 'password')
            rest.assert_called_once()
