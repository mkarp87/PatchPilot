import unittest
from app.protocol_health import healthy, compare, wait_recovery, HealthError

class ProtocolTests(unittest.TestCase):
    def test_bgp_identity(self):
        rows = [{'established':'true','remote.address':'192.0.2.1','remote.as':'64512'}]
        baseline = {'bgp':healthy('bgp',rows)}
        self.assertEqual(compare(baseline,baseline),[])
        self.assertTrue(compare(baseline,{'bgp':[]}))
    def test_ospf(self):
        self.assertEqual(compare({'ospf':[('peer','2-way')]},{'ospf':[('peer','full')]}),[])
        self.assertTrue(compare({'ospf':[('peer','full')]},{'ospf':[('peer','2-way')]}))
    def test_two_samples(self):
        calls=[]
        def capture():
            calls.append(1)
            return {'bgp':[]}
        wait_recovery({'bgp':[]},capture,lambda x:None,sleep=lambda x:None)
        self.assertEqual(len(calls),2)
    def test_timeout(self):
        with self.assertRaises(HealthError):
            wait_recovery({'bgp':[('peer','established')]},lambda:{'bgp':[]},lambda x:None,timeout=0)
