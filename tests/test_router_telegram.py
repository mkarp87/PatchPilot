import unittest
from unittest.mock import patch
from app import telegram as t, mikrotik, jobs

class RouterTelegramTests(unittest.TestCase):
    def setUp(self):
        t._target_menus.clear()
        t._update_requests.clear()
        self.c = {'allowed': ['1'], 'chat_id': '2', 'approve_manual': True}
        self.row = {'id': 7, 'name': 'Branch routers', 'halt_on_failure': 1}
        self.members = [{'id': 12, 'name': 'First'}, {'id': 9, 'name': 'Second'}]

    def test_group_picker_and_confirmation(self):
        with patch.object(t, 'cfg', return_value=self.c), patch.object(t, '_targets', return_value=[self.row]), patch.object(t, '_members', return_value=self.members), patch.object(t, '_call') as call, patch.object(t, 'send'), patch.object(jobs, 'submit', return_value=55) as submit:
            t._handle_message({'chat': {'id': 2}, 'from': {'id': 1}, 'text': '/upgradegroup'})
            cq = {'from': {'id': 1}, 'message': {'chat': {'id': 2}}, 'data': call.call_args.kwargs['reply_markup']['inline_keyboard'][0][0]['callback_data']}
            self.assertEqual(t._pick_target(cq, self.c), 'Review the confirmation message')
            token = next(iter(t._update_requests))
            cq['data'] = f'tu:{token}:yes'
            self.assertEqual(t._confirm_update(cq, self.c), 'Queued job #55')
            self.assertEqual(submit.call_args.args[2:6], (mikrotik.update_batch, [12, 9], True, True))
            self.assertEqual(submit.call_args.kwargs['group_id'], 7)
            self.assertIn('already used', t._confirm_update(cq, self.c))
            self.assertEqual(submit.call_count, 1)

    def test_firmware_policy(self):
        st = dict(installed='7.25.2', latest='7.25.2', routerboard=True, fw_current='7.24.5', fw_upgrade='7.25.2')
        self.assertEqual(mikrotik._compliance(st, True), 'noncompliant')
        self.assertEqual(mikrotik._compliance(st, False), 'compliant')
        st['fw_current'] = st['fw_upgrade']
        self.assertEqual(mikrotik._compliance(st, True), 'compliant')
