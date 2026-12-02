import unittest
from unittest.mock import patch
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from app import rest_certificates as rc
from app.rest_provision import repair
from test_rest_provision import SSH

class CertificateTests(unittest.TestCase):
    def test_direct_fingerprint_lookup(self):
        from unittest.mock import Mock
        ssh = Mock()
        ssh.run.return_value = 'PPCERT|pp-rest-0123456789abcdef.p12_0\r\n'
        fp = '1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef'
        self.assertEqual(rc.lookup_imported_certificate(ssh, fp), 'pp-rest-0123456789abcdef.p12_0')
        self.assertIn('[find where fingerprint="'+fp+'"] name', ssh.run.call_args.args[0])
        ssh.protocol_rows.assert_not_called()
    def test_lookup_rejects_missing_or_ambiguous_output(self):
        from unittest.mock import Mock
        ssh = Mock()
        for output in ('', 'PPCERT|', 'PPCERT|unexpected', 'PPCERT|pp-rest-0123456789abcdef.p12_0\nPPCERT|pp-rest-0123456789abcdef.p12_1'):
            ssh.run.return_value = output
            with self.assertRaises(rc.CertificateProvisionError):
                rc.lookup_imported_certificate(ssh, 'a'*64)
    def test_self_signed_ip(self):
        _, cert, ca = rc.issue('192.0.2.10', 'self')
        self.assertIsNone(ca)
        self.assertEqual(cert.issuer, cert.subject)
        self.assertEqual(str(cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value[0].value), '192.0.2.10')
    def test_ca_reuse(self):
        saved = {}
        with patch.object(rc.db, 'get_setting', side_effect=lambda k: saved.get(k)), patch.object(rc.db, 'set_setting', side_effect=lambda k,v: saved.update({k:v})), patch.object(rc.security, 'encrypt', side_effect=lambda s:s), patch.object(rc.security, 'decrypt', side_effect=lambda s:s):
            _, a, ca = rc.issue('router.example', 'ca')
            _, b, cb = rc.issue('192.0.2.11', 'ca')
        self.assertEqual(ca.fingerprint(hashes.SHA256()), cb.fingerprint(hashes.SHA256()))
        self.assertEqual(a.issuer, ca.subject)
        self.assertNotEqual(a.serial_number, b.serial_number)
    @patch('app.rest_provision.time.sleep')
    def test_missing_certificate_modes(self, sleep):
        for mode in ('manual','self','ca'):
            ssh = SSH()
            ssh.row['certificate'] = 'none'
            dev = dict(rest_scheme='https',verify_tls=True, address='192.0.2.10')
            with patch.object(rc,'find_reusable',return_value=(None,None)), patch.object(rc,'install',return_value=('pp-test','pem')) as install:
                result = repair(dev,ssh,lambda: None,lambda _:None,'192.0.2.1/32',mode=mode)
                if mode == 'manual':
                    self.assertIn('manual mode', result)
                    install.assert_not_called()
                else:
                    self.assertEqual(result,'healthy')
                    self.assertEqual(dev['rest_trust_pem'],'pem')
                    self.assertIn('certificate="pp-test"',ssh.writes[0])
                    self.assertIn('disabled=yes',ssh.writes[0])
                    self.assertEqual(ssh.row['certificate'],'pp-test')
    @patch('app.rest_provision.time.sleep')
    def test_rollback_trust(self, sleep):
        ssh = SSH()
        ssh.row.update(disabled='false', certificate='none')
        dev = dict(rest_scheme='https',verify_tls=True,rest_trust_pem='old', address='192.0.2.10')
        def fail(): raise RuntimeError()
        with patch.object(rc,'find_reusable',return_value=(None,None)), patch.object(rc,'install',return_value=('pp-test','new')):
            self.assertIn('restored',repair(dev,ssh,fail,lambda _:None,'192.0.2.1/32',mode='self'))
        self.assertEqual(dev['rest_trust_pem'],'old')
        self.assertIn('disabled=no',ssh.writes[-1])
        self.assertIn('certificate="none"',ssh.writes[-1])
    def test_reuse_assigned_and_orphan(self):
        from unittest.mock import Mock
        _, cert, _ = rc.issue('192.0.2.10', 'self')
        name = 'pp-rest-0123456789abcdef.p12_0'
        ssh = Mock()
        ssh.run.return_value = f'PPNAME|{name}\nPPDONE\n'
        with patch.object(rc, 'export_public', return_value=cert):
            for assigned in (name, ''):
                found, pem = rc.find_reusable({'address':'192.0.2.10'}, ssh, 'self', assigned)
                self.assertEqual(found, name)
                self.assertIn('BEGIN CERTIFICATE', pem)
    def test_recovery_failure_stops_issuance(self):
        from unittest.mock import Mock
        ssh = Mock()
        ssh.run.return_value = 'PPNAME|pp-rest-0123456789abcdef.p12_0\nPPDONE\n'
        with patch.object(rc, 'export_public', side_effect=rc.CertificateProvisionError('export failed')):
            with self.assertRaises(rc.CertificateProvisionError):
                rc.find_reusable({'address':'192.0.2.10'}, ssh, 'self')
    @patch('app.rest_provision.time.sleep')
    def test_retry_uses_same_certificate(self, sleep):
        ssh = SSH()
        ssh.row['certificate'] = 'none'
        dev = dict(address='192.0.2.10', rest_scheme='https', verify_tls=True)
        with patch.object(rc, 'find_reusable', side_effect=[(None,None), ('pp-test','pem')]), patch.object(rc,'install', return_value=('pp-test','pem')) as install:
            def fail(): raise RuntimeError('certificate verify failed')
            self.assertIn('restored', repair(dev,ssh,fail,lambda _:None,'192.0.2.1/32',mode='self'))
            self.assertEqual(repair(dev,ssh,lambda: None,lambda _:None,'192.0.2.1/32',mode='self'), 'healthy')
            install.assert_called_once()

    def test_unresolved_import_blocks_new_issuance(self):
        ssh = SSH()
        ssh.row['certificate'] = 'none'
        dev = dict(address='192.0.2.10', rest_scheme='https', verify_tls=True, rest_pending_cert='a'*64)
        with patch.object(rc,'find_reusable',return_value=(None,None)), patch.object(rc,'install') as install:
            self.assertIn('previous import outcome unresolved', repair(dev,ssh,lambda:None,lambda _:None,'192.0.2.1/32',mode='self'))
            install.assert_not_called()
