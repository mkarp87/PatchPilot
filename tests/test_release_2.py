import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import Mock, patch
from app import rest_certificates as rc, rest_provision as rp, db, bulk_router_settings as bulk, listener_settings as listener
from test_rest_provision import SSH
from test_host_network_agent import a as agent


class StaleReferenceTests(unittest.TestCase):
    def router(self, count='0\n', tagged='PPCOUNT|0\nPPDONE\n'):
        ssh = SSH()
        ssh.version = '7.25.2'; ssh.field = 'available-from'
        ssh.row.update(certificate='*7', disabled='false', address='192.0.2.10/32')
        run = ssh.run
        def call(cmd):
            if cmd == '/certificate print count-only': return count
            if cmd.startswith(':put ("PPCOUNT|"'): return tagged
            if '/certificate' in cmd: return ''
            if cmd.startswith('/ip service print'): return '0 name="www-ssl" certificate=*7'
            return run(cmd)
        ssh.run = call
        return ssh

    def test_confirmed_empty_store_recovers_once(self):
        ssh = self.router(); logs = []
        dev = dict(rest_scheme='https',verify_tls=True,address='192.0.2.1')
        with patch.object(rc,'find_reusable',return_value=(None,None)), patch.object(rc,'install',return_value=('pp-test','pem')) as install, patch.object(rp.time,'sleep'):
            self.assertEqual(rp.repair(dev,ssh,lambda:None,logs.append,'192.0.2.0/24',mode='self'),'healthy')
        install.assert_called_once()
        self.assertEqual(ssh.row['certificate'],'pp-test')
        self.assertEqual(ssh.row['address'],'192.0.2.10/32')
        self.assertTrue(any('confirmed empty' in line for line in logs))

    def test_ambiguous_or_nonempty_store_never_issues(self):
        for count, tagged in [('1','PPCOUNT|0\nPPDONE'),('0','PPCOUNT|1\nPPDONE'),('0',''),('','PPCOUNT|0\nPPDONE')]:
            ssh = self.router(count,tagged)
            with patch.object(rc,'install') as install:
                result = rp.repair(dict(rest_scheme='https',verify_tls=True),ssh,lambda:None,lambda _:None,'192.0.2.10/32',mode='self')
            self.assertIn('could not read',result)
            self.assertFalse(ssh.writes); install.assert_not_called()

    def test_stale_repair_failure_rolls_back_to_safe_disabled(self):
        ssh=self.router()
        with patch.object(rc,'find_reusable',return_value=(None,None)),patch.object(rc,'install',return_value=('pp-test','pem')),patch.object(rp.time,'sleep'):
            result=rp.repair(dict(rest_scheme='https',verify_tls=True,address='192.0.2.1'),ssh,Mock(side_effect=RuntimeError('certificate verify failed')),lambda _:None,'192.0.2.0/24',mode='self')
        self.assertIn('safe disabled service state restored and verified',result)
        self.assertEqual(ssh.row['certificate'],'none'); self.assertEqual(ssh.row['disabled'],'true')

    def test_manual_mode_never_recovers_stale_reference(self):
        ssh=self.router()
        with patch.object(rc,'install') as install:
            self.assertIn('could not read',rp.repair(dict(rest_scheme='https',verify_tls=True),ssh,lambda:None,lambda _:None,'192.0.2.0/24'))
        install.assert_not_called(); self.assertFalse(ssh.writes)


class RenewalTests(unittest.TestCase):
    name='pp-rest-0123456789abcdef.p12_0'
    other='pp-rest-abcdef0123456789.p12_0'
    def test_not_due_preserves_assigned(self):
        _, cert, _ = rc.issue('192.0.2.1','self')
        with patch.object(rc,'export_public',return_value=cert):
            name,pem=rc.renewal_candidate({'address':'192.0.2.1'},Mock(),'self',self.name)
        self.assertEqual(name,self.name); self.assertIn('BEGIN CERTIFICATE',pem)
    def test_due_reuses_newer_candidate(self):
        old=Mock(not_valid_after_utc=datetime.now(timezone.utc)+timedelta(days=5))
        new=Mock(not_valid_after_utc=datetime.now(timezone.utc)+timedelta(days=365))
        ssh=Mock(); ssh.run.return_value=f'PPNAME|{self.name}\nPPNAME|{self.other}\nPPDONE\n'
        with patch.object(rc,'export_public',side_effect=[old,new]),patch.object(rc,'suitable_trust',return_value='pem'):
            self.assertEqual(rc.renewal_candidate({'address':'192.0.2.1'},ssh,'self',self.name),(self.other,'pem'))
    def test_manual_or_unmanaged_certificate_rejected(self):
        for mode,name in [('manual',self.name),('self','admin-cert')]:
            with self.assertRaises(rc.CertificateProvisionError): rc.renewal_candidate({'address':'192.0.2.1'},Mock(),mode,name)
    def test_renewal_failure_preserves_old_trust_and_assignment(self):
        ssh=SSH(); ssh.row.update(certificate=self.name,disabled='false',address='192.0.2.10/32')
        dev=dict(rest_scheme='https',verify_tls=True,address='192.0.2.1',rest_trust_pem='old')
        with patch.object(rc,'renewal_candidate',return_value=(self.other,'new')),patch.object(rp.time,'sleep'):
            result=rp.repair(dev,ssh,Mock(side_effect=RuntimeError('certificate verify failed')),lambda _:None,'192.0.2.10/32',mode='self',renew=True)
        self.assertIn('restored and verified',result); self.assertEqual(dev['rest_trust_pem'],'old'); self.assertEqual(ssh.row['certificate'],self.name)


class NetworkPolicyTests(unittest.TestCase):
    cfg={'lan_interface':'eth0','management_interfaces':['eth1','eth2']}
    lan={'dst':'default','gateway':'192.0.2.1','dev':'eth0','protocol':'16','metric':1024}
    mgmt={'dst':'default','gateway':'198.51.100.1','dev':'eth1','protocol':'16','metric':1024}
    static={'dst':'default','gateway':'198.51.100.2','dev':'eth1','protocol':'4','metric':2048}
    def test_dhcp_suppression_only_dhcp_management_defaults(self):
        with patch.object(agent,'interface',return_value='eth1'),patch.object(agent,'routes',side_effect=[[self.lan,self.mgmt,self.static],[self.lan,self.mgmt,self.static],[self.lan,self.static]]),patch.object(agent,'ip') as cmd:
            removed=agent.suppress_dhcp_defaults('eth1',self.cfg)
        self.assertEqual(len(removed),1); self.assertEqual(cmd.call_args.args[:3],('-4','route','del'))
        self.assertIn('198.51.100.1',cmd.call_args.args); self.assertNotIn('198.51.100.2',cmd.call_args.args)
    def test_dhcp_suppression_needs_lan(self):
        with patch.object(agent,'interface'),patch.object(agent,'routes',return_value=[self.mgmt]),patch.object(agent,'ip') as cmd:
            with self.assertRaisesRegex(ValueError,'LAN default'): agent.suppress_dhcp_defaults('eth1',self.cfg)
        cmd.assert_not_called()
    def test_global_ipv6_snapshot_restore(self):
        values={'default':'0','eth0':'0','eth1':'1','lo':'0'}
        def write(new): values.update(new)
        state={'global_ipv6':None,'ipv6':{'eth1':True}}
        with patch.object(agent,'ipv6_snapshot',side_effect=lambda:dict(values)),patch.object(agent,'write_ipv6_snapshot',side_effect=write),patch.object(agent,'save_state'):
            agent.global_ipv6(True,state)
            self.assertTrue(all(v=='1' for v in values.values()))
            agent.global_ipv6(False,state)
        self.assertEqual(values,{'default':'0','eth0':'0','eth1':'1','lo':'0'}); self.assertIsNone(state['global_ipv6'])
    def test_global_ipv6_persistence_failure_rolls_back(self):
        values={'default':'0','eth0':'0'}
        with patch.object(agent,'ipv6_snapshot',side_effect=lambda:dict(values)),patch.object(agent,'write_ipv6_snapshot',side_effect=lambda new:values.update(new)),patch.object(agent,'save_state',side_effect=OSError('disk')):
            with self.assertRaises(OSError): agent.global_ipv6(True,{'global_ipv6':None,'ipv6':{}})
        self.assertEqual(values,{'default':'0','eth0':'0'})
    def test_route_removal_persistence_failure_restores_route(self):
        row={'destination':'198.18.0.0/16','gateway':'192.0.2.1','interface':'eth1'}
        live={'dst':row['destination'],'gateway':row['gateway'],'dev':'eth1','protocol':242}
        with patch.object(agent,'routes',side_effect=[[live],[],[live]]),patch.object(agent,'ip') as cmd,patch.object(agent,'save_state',side_effect=OSError('disk')):
            with self.assertRaisesRegex(ValueError,'Persistent route state'): agent.apply_route(row,{'routes':[row]},True)
        self.assertEqual([c.args[2] for c in cmd.call_args_list],['del','add'])
    def test_listener_firewall_update_only_changes_port(self):
        state={'access':{'eth1':{'web':False,'ssh':True,'web_port':8080}}}
        with patch.object(agent,'interface'),patch.object(agent,'apply_firewall') as fw,patch.object(agent,'save_state'):
            agent.listener_port(8443,self.cfg,state)
        self.assertEqual(state['access']['eth1'],{'web':False,'ssh':True,'web_port':8443}); fw.assert_called_once()


class ListenerTests(unittest.TestCase):
    def test_requested_port_preflight_and_sync(self):
        controller=Mock()
        with patch.object(listener,'saved_port',return_value=8443),patch.object(listener,'preflight'):
            self.assertEqual(listener.choose_port('192.0.2.10',8080,controller),(8443,''))
        controller.assert_called_once_with(8443)
    def test_port_conflict_falls_back(self):
        controller=Mock()
        with patch.object(listener,'saved_port',return_value=8443),patch.object(listener,'preflight',side_effect=[OSError('busy'),None]):
            port,notice=listener.choose_port('192.0.2.10',8080,controller)
        self.assertEqual(port,8080); self.assertIn('fallback',notice); controller.assert_called_once_with(8080)
    def test_active_marker(self):
        with tempfile.TemporaryDirectory() as temp,patch.object(listener,'ACTIVE',Path(temp)/'active.json'):
            self.assertEqual(listener.active_port(8080),8080)
            listener.record_active(8443,''); self.assertEqual(listener.active_port(8080),8443)


class BulkTests(unittest.TestCase):
    def test_fields_and_validation(self):
        self.assertEqual(bulk.fields(transport='auto',secure='yes'),{'transport':'auto','rest_scheme':'https','verify_tls':1})
        for kw in ({'transport':'invalid'},{'rest_port':'65536'},{'group':'bad'},{'secure':'no'},{}):
            with self.assertRaises(ValueError): bulk.fields(**kw)
    def test_transaction_changes_only_selected_fields(self):
        with tempfile.TemporaryDirectory() as tmp,patch.object(db,'DB_PATH',Path(tmp)/'test.db'):
            db.init(); a=db.ex("INSERT INTO mikrotik_devices(name,address,transport,rest_scheme,rest_port,username) VALUES('A','192.0.2.1','ssh','http',80,'user')"); b=db.ex("INSERT INTO mikrotik_devices(name,address,transport) VALUES('B','192.0.2.2','ssh')")
            self.assertEqual(bulk.apply([a],bulk.fields(transport='auto',secure='yes')),1)
            row=db.one('SELECT * FROM mikrotik_devices WHERE id=?',(a,)); other=db.one('SELECT * FROM mikrotik_devices WHERE id=?',(b,))
            self.assertEqual((row['transport'],row['rest_port'],row['username']),('auto',443,'user')); self.assertEqual(other['transport'],'ssh')
            with self.assertRaises(ValueError): bulk.apply([a,99999],bulk.fields(transport='rest'))
            self.assertEqual(db.one('SELECT transport FROM mikrotik_devices WHERE id=?',(a,))['transport'],'auto')
