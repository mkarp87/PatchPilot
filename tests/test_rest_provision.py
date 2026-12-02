import unittest
from app.rest_provision import repair

class SSH:
    def __init__(self):
        self.commands = []
    def status(self): return {'major': '7'}
    def protocol_rows(self, path, fields):
        return [dict(name='www-ssl', disabled='true', port='443', address='', certificate='trusted')]
    def run(self, command): self.commands.append(command)

class RepairTests(unittest.TestCase):
    def setUp(self):
        self.ssh = SSH()
        self.dev = dict(rest_scheme='https', verify_tls=True)
    def run_repair(self, probe=lambda: None, diagnose=False, source='10.0.0.1/32'):
        return repair(self.dev, self.ssh, probe, lambda msg: None, source, diagnose)
    def test_success(self):
        self.assertEqual(self.run_repair(), 'healthy')
        self.assertIn('address="10.0.0.1/32"', self.ssh.commands[0])
    def test_diagnose(self):
        self.assertTrue(self.run_repair(diagnose=True).startswith('eligible'))
        self.assertFalse(self.ssh.commands)
    def test_rollback(self):
        def fail(): raise RuntimeError('TLS failure')
        self.assertIn('restored', self.run_repair(fail))
        self.assertIn('disabled=yes', self.ssh.commands[-1])
    def test_unrestricted(self):
        self.assertIn('restricted', self.run_repair(source='0.0.0.0/0'))
        self.assertFalse(self.ssh.commands)
