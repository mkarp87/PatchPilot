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

    def test_rest_maintenance_uses_ssh_for_backup_and_stops_on_failure(self):
        from unittest.mock import MagicMock
        dev = {'name': 'Pamlico', 'address': '192.0.2.1', 'transport': 'auto',
               'username': 'patchpilot', 'password_enc': 'encrypted'}
        job = MagicMock()
        rest = MagicMock(spec=mikrotik.RestTransport)
        rest.name = 'rest'
        ssh_type = mikrotik.SshTransport
        ssh = MagicMock(spec=ssh_type)
        ssh.client = MagicMock()
        sftp = ssh.client.open_sftp.return_value.__enter__.return_value
        with patch.object(mikrotik.db, 'one', return_value=dev), \
             patch.object(mikrotik.db, 'update'), \
             patch.object(mikrotik, 'maintenance_device', return_value=dev), \
             patch.object(mikrotik, '_group', return_value={'mt_backup': 1}), \
             patch.object(mikrotik, 'connect', return_value=rest), \
             patch.object(mikrotik, '_refresh', return_value={'installed': '7.1', 'latest': '7.2'}), \
             patch.object(mikrotik.router_policy, 'alert'), \
             patch.object(mikrotik.router_policy, 'target', return_value=None), \
             patch.object(mikrotik.router_policy, 'install_target', return_value='7.2'), \
             patch.object(mikrotik.security, 'decrypt', return_value='password'), \
             patch.object(mikrotik, 'SshTransport', type('FakeSSH', (), {'__new__': lambda cls, *args: ssh})), \
             patch.object(mikrotik.router_backups, 'archive', side_effect=RuntimeError('export failed')) as archive:
            self.assertFalse(mikrotik.update_device(job, 1))
        archive.assert_called_once_with(1, ssh, sftp, job.log)
        rest.install.assert_not_called()
        rest.close.assert_called_once()
        ssh.close.assert_called_once()
