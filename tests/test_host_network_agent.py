import importlib.util
import unittest
from pathlib import Path
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('host_agent', Path(__file__).resolve().parents[1]/'tools/host_network_agent.py')
a = importlib.util.module_from_spec(spec)
spec.loader.exec_module(a)

class HostNetworkTests(unittest.TestCase):
    cfg = {'lan_interface':'eth0','management_interfaces':['eth1','eth2']}
    def test_protected_interfaces(self):
        for name in ('eth0','eth3','lo','eth1;id'):
            with self.assertRaises(ValueError):
                a.interface(name,self.cfg)
    def test_default_route_protection(self):
        with patch.object(a,'ip',side_effect=['[{}]','[{"dev":"eth1"}]']):
            with self.assertRaisesRegex(ValueError,'default route'):
                a.interface('eth1',self.cfg)
    def test_requested_routes(self):
        for dest,gw,iface in [('198.18.0.0/16','192.0.2.1','eth1'),('198.51.100.0/24','203.0.113.1','eth2')]:
            with patch.object(a,'interface',return_value=iface),patch.object(a,'ip',return_value='[{"addr_info":[{"family":"inet","local":"192.168.1.10","prefixlen":24}]}]'):
                self.assertEqual(a.route({'destination':dest,'gateway':gw,'interface':iface},self.cfg),{'destination':dest,'gateway':gw,'interface':iface})
    def test_route_conflict(self):
        row={'destination':'198.18.0.0/16','gateway':'192.0.2.1','interface':'eth1'}
        with patch.object(a,'routes',return_value=[{'dst':'198.18.1.0/24'}]),patch.object(a,'ip') as cmd:
            with self.assertRaisesRegex(ValueError,'Overlapping'):
                a.apply_route(row,{'routes':[]})
            cmd.assert_not_called()
    def test_unowned_remove(self):
        with self.assertRaisesRegex(ValueError,'not owned'):
            a.apply_route({'destination':'198.18.0.0/16','gateway':'192.0.2.1','interface':'eth1'},{'routes':[]},True)
    def test_apply_and_verify(self):
        row={'destination':'198.18.0.0/16','gateway':'192.0.2.1','interface':'eth1'}
        live={'dst':row['destination'],'gateway':row['gateway'],'dev':'eth1','protocol':242}
        state={'routes':[]}
        with patch.object(a,'routes',side_effect=[[],[live]]),patch.object(a,'ip') as cmd,patch.object(a,'save_state'):
            a.apply_route(row,state)
            self.assertEqual(state['routes'],[row]); self.assertEqual(cmd.call_args.args[:3],('-4','route','add'))

    def test_lan_ipv6_only(self):
        from tempfile import TemporaryDirectory
        with TemporaryDirectory() as tmp:
            root=Path(tmp); target=root/'eth0'/'disable_ipv6'; target.parent.mkdir(); target.write_text('0')
            state={'ipv6':{}}
            real_path=a.Path
            with patch.object(a,'ip',return_value='[{}]'), patch.object(a,'Path',side_effect=lambda p: root if p=='/proc/sys/net/ipv6/conf' else real_path(p)), patch.object(a,'save_state') as save:
                a.ipv6('eth0',True,self.cfg,state)
                self.assertEqual(target.read_text(),'1'); self.assertTrue(state['ipv6']['eth0']); save.assert_called_once_with(state)
                a.ipv6('eth0',False,self.cfg,state)
                self.assertEqual(target.read_text(),'0'); self.assertFalse(state['ipv6']['eth0'])
                with self.assertRaises(ValueError): a.ipv6('lo',True,self.cfg,state)
                with self.assertRaises(ValueError): a.ipv6('eth3',True,self.cfg,state)
                with self.assertRaises(ValueError): a.interface('eth0',self.cfg,protect_default=False)
