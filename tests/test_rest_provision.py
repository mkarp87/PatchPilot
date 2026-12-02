import re
import unittest
from unittest.mock import patch
from app.rest_provision import repair


class SSH:
    def __init__(self):
        self.commands = []
        self.version = '7.23.1'
        self.field = 'address'
        self.row = dict(disabled='true', port='443', address='', certificate='trusted')
    def status(self): return {'major': '7', 'installed': self.version}
    def run(self, command):
        self.commands.append(command)
        if command.startswith(':put'):
            prop = re.search(r'\] ([\w-]+)\]', command).group(1)
            if prop == self.field:
                prop = 'address'
            return ('PPVAL|' if 'PPVAL|' in command else '') + self.row[prop] + '\n'
        if command.startswith('/ip service set'):
            self.row['disabled'] = 'true' if 'disabled=yes' in command else 'false'
            address = re.search(self.field + r'="([^"]*)"', command)
            certificate = re.search(r'certificate="([^"]*)"', command)
            if address: self.row['address'] = address.group(1)
            if certificate: self.row['certificate'] = certificate.group(1)
    @property
    def writes(self): return [c for c in self.commands if c.startswith('/ip service set')]


class RepairTests(unittest.TestCase):
    def setUp(self):
        self.ssh = SSH()
        self.dev = dict(rest_scheme='https', verify_tls=True)
        self.sleep = patch('app.rest_provision.time.sleep').start()
        self.addCleanup(patch.stopall)
    def run_repair(self, probe=lambda: None, diagnose=False, source='10.0.0.1/32'):
        return repair(self.dev, self.ssh, probe, lambda msg: None, source, diagnose)
    def test_success(self):
        self.assertEqual(self.run_repair(), 'healthy')
        self.assertIn('address="10.0.0.1/32"', self.ssh.writes[0])
    def test_diagnose(self):
        self.assertTrue(self.run_repair(diagnose=True).startswith('eligible'))
        self.assertFalse(self.ssh.writes)
    def test_rollback(self):
        def fail(): raise RuntimeError('TLS failure')
        self.assertIn('restored and verified', self.run_repair(fail))
        self.assertIn('disabled=yes', self.ssh.writes[-1])
        self.assertEqual(self.ssh.row['address'], '')
    def test_unrestricted(self):
        self.assertIn('restricted', self.run_repair(source='0.0.0.0/0'))
        self.assertFalse(self.ssh.writes)
    def test_new_service_property(self):
        self.ssh.version = '7.25.2'
        self.ssh.field = 'available-from'
        self.assertEqual(self.run_repair(), 'healthy')
        self.assertIn('available-from="10.0.0.1/32"', self.ssh.writes[0])
    def test_service_error_diagnostic(self):
        run = self.ssh.run
        def fail(command):
            if 'disabled=no' in command: raise RuntimeError('syntax error secret')
            return run(command)
        self.ssh.run = fail
        result = self.run_repair()
        self.assertIn('service configuration failed', result)
        self.assertIn('property rejected', result)
        self.assertNotIn('secret', result)
    def test_enabled_repair_no_mutation(self):
        self.ssh.row.update(disabled='false', address='10.0.0.1/32')
        self.assertEqual(self.run_repair(), 'healthy')
        self.assertFalse(self.ssh.writes)
    def test_retry_transient(self):
        from unittest.mock import Mock
        probe = Mock(side_effect=[RuntimeError('connection closed'), RuntimeError('connection refused'), None])
        self.assertEqual(self.run_repair(probe), 'healthy')
        self.assertEqual(probe.call_count, 3)
    def test_dont_retry_tls_or_authentication(self):
        from unittest.mock import Mock
        probe = Mock(side_effect=RuntimeError('certificate verify failed'))
        self.assertIn('TLS certificate verification failed', self.run_repair(probe))
        self.assertEqual(probe.call_count, 1)
    def test_readback_mismatch(self):
        run = self.ssh.run
        def ignore_enable(cmd):
            if 'disabled=no' in cmd:
                return ''
            return run(cmd)
        self.ssh.run = ignore_enable
        self.assertIn('did not match', self.run_repair())

    def test_internal_certificate_reference_preserves_service(self):
        self.ssh.version = '7.25.2'
        self.ssh.field = 'available-from'
        self.ssh.row.update(disabled='false', address='192.0.2.10/32', certificate='*7')
        run = self.ssh.run
        def direct(command):
            if command == ':put [/certificate get *7 name]':
                return 'pp-rest-0123456789abcdef.p12_0\r\n'
            if command.startswith(':put [/certificate find where name='):
                return '*7\r\n'
            return run(command)
        self.ssh.run = direct
        self.assertEqual(self.run_repair(source='192.0.2.0/24'), 'healthy')
        self.assertFalse(self.ssh.writes)

    def test_unresolved_internal_reference_never_mutates(self):
        self.ssh.row['certificate'] = '*7'
        logs = []
        with patch('app.rest_provision.rest_certificates.install') as issue:
            result = repair(self.dev, self.ssh, lambda: None, logs.append, '192.0.2.10/32', mode='self')
        self.assertIn('could not read', result)
        self.assertTrue(any('could not resolve assigned certificate ID' in line for line in logs))
        issue.assert_not_called()
        self.assertFalse(self.ssh.writes)

    def test_certificate_resolution_from_service_detail(self):
        self.ssh.version = '7.25.2'
        self.ssh.field = 'available-from'
        self.ssh.row.update(disabled='false', address='192.0.2.10/32', certificate='*7')
        name = 'pp-rest-0123456789abcdef.p12_0'
        run = self.ssh.run
        def direct(command):
            if command.startswith('/ip service print detail'):
                return '0 name="www-ssl" port=443 available-from=192.0.2.10/32 certificate='+name+'\n'
            if command.startswith(':foreach i in=[/certificate find where name='):
                return 'PPNAME|'+name+'\r\nPPDONE\r\n'
            if '/certificate' in command:
                return 'PPDONE\r\n'
            return run(command)
        self.ssh.run = direct
        self.assertEqual(self.run_repair(), 'healthy')
        self.assertFalse(self.ssh.writes)

    def test_typed_service_reference(self):
        self.ssh.row.update(disabled='false', address='192.0.2.10/32', certificate='*7')
        run = self.ssh.run
        def direct(command):
            if command.startswith(':local c '):
                return 'PPID|*7\nPPNAME|trusted\nPPDONE\n'
            if '/certificate' in command:
                return ''
            return run(command)
        self.ssh.run = direct
        self.assertEqual(self.run_repair(), 'healthy')
        self.assertFalse(self.ssh.writes)

    def test_readback_normalizes_routeros_values(self):
        self.ssh.row.update(disabled='NO', port='0443', address='192.0.2.10; 198.51.100.0/24')
        self.assertEqual(self.run_repair(), 'healthy')
        self.assertFalse(self.ssh.writes)

    def test_readback_differences_logged(self):
        logs = []
        run = self.ssh.run
        def ignore_enable(cmd):
            if 'disabled=no' in cmd:
                return ''
            return run(cmd)
        self.ssh.run = ignore_enable
        result = repair(self.dev, self.ssh, lambda: None, logs.append, '192.0.2.10/32')
        self.assertIn('restored and verified', result)
        self.assertTrue(any('readback disabled: expected=False; actual=True' in line for line in logs))

    def test_724_uses_new_property_even_when_legacy_alias_returns_empty(self):
        self.ssh.version = '7.24.1'
        self.ssh.field = 'available-from'
        run = self.ssh.run
        def alias(command):
            if command.startswith(':put') and ' address]' in command:
                return 'PPVAL|\n' if 'PPVAL|' in command else ''
            return run(command)
        self.ssh.run = alias
        self.assertEqual(self.run_repair(), 'healthy')
        self.assertTrue(all('available-from=' in c for c in self.ssh.writes if 'certificate=' in c))

    def test_service_detail_overrides_version(self):
        self.ssh.field = 'available-from'
        run = self.ssh.run
        def detail(command):
            if command.startswith('/ip service print detail'):
                return '0 X name="www-ssl" available-from="" certificate=trusted'
            return run(command)
        self.ssh.run = detail
        self.assertEqual(self.run_repair(), 'healthy')
        self.assertTrue(all('available-from=' in c for c in self.ssh.writes if 'certificate=' in c))

    def test_ignored_restriction_never_enables_https(self):
        run = self.ssh.run
        def ignore(command):
            if command.startswith('/ip service set'):
                self.ssh.commands.append(command)
                self.ssh.row['disabled'] = 'true'
                return ''
            return run(command)
        self.ssh.run = ignore
        self.assertIn('restored and verified', self.run_repair())
        self.assertFalse(any('disabled=no' in c for c in self.ssh.writes))
