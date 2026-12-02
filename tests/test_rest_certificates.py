import unittest
from unittest.mock import patch
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from app import rest_certificates as rc
from app.rest_provision import repair
from test_rest_provision import SSH

class CertificateTests(unittest.TestCase):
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
    def test_missing_certificate_modes(self):
        for mode in ('manual','self','ca'):
            ssh = SSH()
            ssh.protocol_rows = lambda *args: [dict(name='www-ssl',disabled='true',port='443',address='',certificate='none')]
            dev = dict(rest_scheme='https',verify_tls=True)
            with patch.object(rc,'install',return_value=('pp-test','pem')) as install:
                result = repair(dev,ssh,lambda: None,lambda _:None,'192.0.2.1/32',mode=mode)
                if mode == 'manual':
                    self.assertIn('manual mode', result)
                    install.assert_not_called()
                else:
                    self.assertEqual(result,'healthy')
                    self.assertEqual(dev['rest_trust_pem'],'pem')
                    self.assertIn('certificate="pp-test"',ssh.commands[-1])
    def test_rollback_trust(self):
        ssh = SSH()
        ssh.protocol_rows = lambda *args: [dict(name='www-ssl',disabled='false',port='443',address='',certificate='none')]
        dev = dict(rest_scheme='https',verify_tls=True,rest_trust_pem='old')
        def fail(): raise RuntimeError()
        with patch.object(rc,'install',return_value=('pp-test','new')):
            self.assertIn('restored',repair(dev,ssh,fail,lambda _:None,'192.0.2.1/32',mode='self'))
        self.assertEqual(dev['rest_trust_pem'],'old')
        self.assertIn('disabled=no',ssh.commands[-1])
        self.assertIn('certificate="none"',ssh.commands[-1])
