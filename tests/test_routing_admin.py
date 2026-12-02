import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch, Mock
from app import db, jobs, management_networks as mn, rest_certificates as rc, host_entrypoint
from app.rest_provision import repair
from test_rest_provision import SSH


class RoutingAdminTests(unittest.TestCase):
    def test_four_column_user_routes(self):
        text = '198.18.0.0/16 | 192.0.2.1 | eth1 | host\n198.51.100.0/24 | 203.0.113.1 | eth2 | host'
        rows = mn.parse_profiles(text)
        self.assertEqual(rows[0]['sources'], '')
        self.assertEqual(rows[0]['gateway'], '192.0.2.1')
        self.assertEqual(rows[1]['interface'], 'eth2')
        self.assertEqual(mn.host_route_commands(rows), ['sudo ip -4 route add 198.18.0.0/16 via 192.0.2.1 dev eth1', 'sudo ip -4 route add 198.51.100.0/24 via 203.0.113.1 dev eth2'])
        with patch.object(mn, 'profiles', return_value=rows):
            self.assertEqual(mn.source_for('198.18.0.5','192.0.2.109/32'), '192.0.2.109/32')
        with patch.object(mn, 'host_network', return_value=True), patch.object(mn, '_kernel_routes', return_value=[{'dst':'198.18.0.0/16','gateway':'192.0.2.1','dev':'eth1'}]):
            self.assertEqual([r['status'] for r in mn.plan_status(rows)], ['Present','Not installed'])
        with patch.object(mn, 'host_network', return_value=False):
            self.assertEqual(mn.plan_status(rows)[0]['status'], 'Outside current network namespace')

    def test_isolation_both_directions(self):
        plan = mn.isolation_rules(['eth0','eth1','eth2'])
        self.assertEqual(plan.count('counter drop'), 6)
        self.assertIn('iifname "eth1" oifname "eth2" counter drop', plan)
        self.assertIn('iifname "eth2" oifname "eth1" counter drop', plan)
        self.assertNotIn('flush ruleset',plan)
        with self.assertRaises(ValueError): mn.parse_isolation('eth0,eth1;rm')

    def test_host_mode_disables_container_route_writes(self):
        with patch.dict(os.environ, {'PATCHPILOT_NETWORK_MODE':'host','PATCHPILOT_MANAGE_CONTAINER_ROUTES':'1','PATCHPILOT_WEB_BIND':'192.168.50.10'}):
            self.assertFalse(mn.route_writes_enabled())
            self.assertEqual(host_entrypoint.bind_address(), '192.168.50.10')
        for addr in ('','0.0.0.0','::','example.com','224.0.0.1'):
            with patch.dict(os.environ, {'PATCHPILOT_WEB_BIND':addr}):
                with self.assertRaises(SystemExit): host_entrypoint.bind_address()

    def test_certificate_internal_id(self):
        ssh = Mock()
        ssh.run.return_value = 'PPNAME|pp-rest-0123456789abcdef.p12_0\r\nPPDONE\r\n'
        self.assertEqual(rc.resolve_name(ssh,'*7'),'pp-rest-0123456789abcdef.p12_0')
        self.assertIn('/certificate get $i name',ssh.run.call_args.args[0])
        ssh.run.return_value = ''
        with self.assertRaises(rc.CertificateProvisionError): rc.resolve_name(ssh,'*7')

    def test_failed_probe_retains_recovered_trust(self):
        ssh = SSH()
        name = 'pp-rest-0123456789abcdef.p12_0'
        ssh.row.update(disabled='false',certificate=name,address='192.0.2.109/32')
        dev = dict(address='192.0.2.1',rest_scheme='https',verify_tls=True)
        with patch.object(rc,'find_reusable',return_value=(name,'recovered-pem')), patch.object(rc,'install') as install, patch('app.rest_provision.time.sleep'):
            result = repair(dev,ssh,Mock(side_effect=RuntimeError('connection closed')),lambda _:None,'192.0.2.0/24',mode='self')
            self.assertIn('service unchanged',result)
            self.assertEqual(dev['rest_trust_pem'],'recovered-pem')
            self.assertTrue(dev['_recovered_assigned_trust'])
            install.assert_not_called()
            self.assertFalse(ssh.writes)

    def test_clear_history_preserves_active_and_referenced(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(db,'DB_PATH',Path(tmp)/'test.db'):
            db.init()
            def insert(status):
                return db.ex('INSERT INTO jobs(status,created,log) VALUES(?,?,?)',(status,db.now(),'output'))
            clear = [insert(s) for s in ('success','failed','cancelled','deferred')]
            keep = [insert(s) for s in ('running','queued','waiting')]
            approved, fired, preview = (insert('success') for _ in range(3))
            db.ex('INSERT INTO approvals(job_id,fired_job_id,status) VALUES(?,?,?)',(approved,fired,'now'))
            db.set_setting(f'cleanup_preview_{preview}',{'host_id':1})
            self.assertEqual(jobs.clear_history(),len(clear))
            self.assertEqual({r['id'] for r in db.q('SELECT id FROM jobs')},set(keep+[approved,fired,preview]))
