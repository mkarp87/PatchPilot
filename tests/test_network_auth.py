import unittest
from types import SimpleNamespace
from app import network_auth

class NetworkAuthTests(unittest.TestCase):
    def request(self, trusted=False, user=None):
        return SimpleNamespace(session={'user':user} if user else {}, state=SimpleNamespace(ip_authenticated=trusted))

    def test_trusted_ip_can_submit_without_login(self):
        r=self.request(True)
        token=network_auth.form_token(r)
        network_auth.require(r,token)
        self.assertNotIn('user',r.session)
        self.assertEqual(token,network_auth.form_token(r))

    def test_revoked_trust_cannot_reuse_token(self):
        r=self.request(True)
        token=network_auth.form_token(r)
        r.state.ip_authenticated=False
        with self.assertRaises(ValueError): network_auth.require(r,token)

    def test_login_can_submit(self):
        r=self.request(user='admin')
        network_auth.require(r,network_auth.form_token(r))

    def test_missing_wrong_or_nonascii_token_rejected(self):
        r=self.request(True)
        network_auth.form_token(r)
        for token in ('','wrong','\u00e9'):
            with self.assertRaises(ValueError): network_auth.require(r,token)

    def test_unauthorized_cannot_get_token(self):
        r=self.request()
        self.assertEqual(network_auth.form_token(r),'')
        with self.assertRaises(ValueError): network_auth.require(r,'')
