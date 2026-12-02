import unittest
from unittest.mock import patch, Mock
from app import router_policy as p

class PolicyTests(unittest.TestCase):
    def test_versions(self):
        self.assertTrue(p.newer('7.25.10','7.25.2'))
        self.assertTrue(p.newer('7.25','7.25rc2'))
        self.assertFalse(p.newer('7.25beta2','7.25rc1'))
        self.assertFalse(p.newer('unknown','7.25'))
    def test_compliance(self):
        st=dict(installed='7.25.2',latest='7.26',routerboard=True,fw_current='7.25.2',fw_upgrade='7.25.2')
        self.assertEqual(p.status(st,True,'7.25.2'),'compliant')
        self.assertEqual(p.status(st),'noncompliant')
        st['fw_current']='7.24'
        self.assertEqual(p.status(st,True,'7.25.2'),'noncompliant')
    def test_install_guard(self):
        self.assertEqual(p.install_target('7.25.2','7.26','7.25.2'),'7.25.2')
        self.assertEqual(p.install_target('7.25.2','7.26','7.26'),'7.26')
        for args in [('7.24','7.26','7.25.2'),('7.26','7.25.2','7.25.2'),('7.24','7.26','7.25.2','7.26')]:
            with self.assertRaises(ValueError): p.install_target(*args)
    def test_alert(self):
        store={'mt_compliance_version':'7.25.2'}
        tg=Mock();tg.enabled.return_value=True;tg.cfg.return_value={'notify':True};tg.esc.side_effect=str
        with patch.object(p.db,'get_setting',side_effect=store.get),patch.object(p.db,'set_setting',side_effect=store.__setitem__):
            p.alert('7.26',tg,Mock());p.alert('7.26',tg,Mock());p.alert('7.27',tg,Mock())
            self.assertEqual(tg.send.call_count,2)
            tg.send.side_effect=RuntimeError();p.alert('7.28',tg,Mock());tg.send.side_effect=None;p.alert('7.28',tg,Mock())
            self.assertEqual(tg.send.call_count,4)

    def test_inheritance(self):
        with patch.object(p.db,'get_setting',return_value='7.25.2'), patch.object(p.db,'one',return_value={'mt_compliance_override':'7.26'}):
            self.assertEqual(p.policy({'group_id':1}),('7.26','Group override'))
            self.assertEqual(p.policy({'group_id':1,'compliance_override':'7.27'}),('7.27','Router override'))
            self.assertEqual(p.policy({}),('7.25.2','Global'))
        with patch.object(p.db,'get_setting',return_value=''), patch.object(p.db,'one',return_value={'mt_compliance_override':None}):
            self.assertEqual(p.policy({'group_id':1}),('','Channel latest'))
