import unittest
from unittest.mock import patch
from app import management_networks as mn


class ManagementTests(unittest.TestCase):
    def test_validate_and_plan(self):
        rows = mn.parse_profiles('10.1.0.0/16 | 10.1.0.5/32 | eth1 | 10.1.0.1 | host\n10.2.0.0/16 | 10.2.0.5 | eth2 | 10.2.0.1 | container')
        self.assertEqual(mn.host_route_commands(rows), ['sudo ip -4 route add 10.1.0.0/16 via 10.1.0.1 dev eth1'])
        for text in ('0.0.0.0/0 | 10.0.0.1 | eth1 |', '10.1.0.0/16 | 0.0.0.0/0 | eth1 |', '10.1.0.0/16 | 10.1.0.2 | eth1;rm |'):
            with self.assertRaises(ValueError): mn.parse_profiles(text)
    def test_longest_prefix(self):
        rows = mn.parse_profiles('10.0.0.0/8 | 10.0.0.1 | eth1 |\n10.99.30.0/24 | 10.99.30.2 | eth2 |')
        with patch.object(mn, 'profiles', return_value=rows):
            self.assertEqual(mn.source_for('10.99.30.1','192.0.2.1/32'), '10.99.30.2/32')
            self.assertEqual(mn.source_for('10.2.30.1','192.0.2.1/32'), '10.0.0.1/32')
            self.assertEqual(mn.source_for('192.0.2.9','192.0.2.1/32'), '192.0.2.1/32')
    def test_route_refuses_overlap(self):
        row = mn.parse_profiles('10.1.0.0/16 | 10.1.0.5 | eth1 | 192.0.2.1 | container')[0]
        with patch.object(mn,'_kernel_routes',return_value=[{'dst':'10.1.0.0/24','dev':'wg0'}]),patch.object(mn,'_ip') as cmd:
            with self.assertRaises(ValueError): mn._add(row)
            cmd.assert_not_called()
    def test_route_add_verified(self):
        row = mn.parse_profiles('10.1.0.0/16 | 10.1.0.5 | eth1 | 192.0.2.1 | container')[0]
        r = dict(dst=row['destination'], gateway=row['gateway'], dev=row['interface'], protocol='242')
        with patch.object(mn,'_kernel_routes',side_effect=[[{'dst':'default'}],[r]]), patch.object(mn,'_ip') as cmd:
            mn._add(row)
            self.assertIn('add',cmd.call_args.args[0])
            self.assertNotIn('replace',cmd.call_args.args[0])

    def test_container_writes_off_by_default(self):
        with patch.object(mn,'route_writes_enabled',return_value=False),patch.object(mn,'_ip') as cmd:
            with self.assertRaises(ValueError): mn.change_route('10.0.0.0/8','add')
            mn.restore_routes()
            cmd.assert_not_called()
