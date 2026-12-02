import unittest
from unittest.mock import patch
from app import telegram as t

class PickerTests(unittest.TestCase):
    def setUp(self):
        t._target_menus.clear()
        t._update_requests.clear()
        self.c = {'allowed': ['1', '3'], 'chat_id': '2'}
        self.row = {'id': 7, 'name': 'Radio Servers'}

    def test_picker_and_confirmation(self):
        for group in (False, True):
            with patch.object(t, 'cfg', return_value=self.c), patch.object(t, '_targets', return_value=[self.row]), patch.object(t, '_call') as call, patch.object(t, 'send') as send, patch.object(t, '_members', return_value=[self.row]):
                t._handle_message({'chat': {'id': 2}, 'from': {'id': 1}, 'text': '/updategroup' if group else '/update'})
                data = call.call_args.kwargs['reply_markup']['inline_keyboard'][0][0]['callback_data']
                cq = {'from': {'id': 3}, 'message': {'chat': {'id': 2}}, 'data': data}
                self.assertEqual(t._pick_target(cq, self.c), 'Only the requester can select')
                cq['from']['id'] = 1
                self.assertEqual(t._pick_target(cq, self.c), 'Review the confirmation message')
                self.assertIn('Confirm update', send.call_args.args[0])
                self.assertEqual(next(reversed(t._update_requests.values()))[3], group)
                self.assertIn('already used', t._pick_target(cq, self.c))

    def test_cancel(self):
        with patch.object(t, '_call') as call:
            t._show_targets('1', '2', True, [self.row])
            data = call.call_args.kwargs['reply_markup']['inline_keyboard'][-1][0]['callback_data']
            self.assertEqual(t._pick_target({'from': {'id': 1}, 'message': {'chat': {'id': 2}}, 'data': data}, self.c), 'Cancelled')
            self.assertFalse(t._target_menus)
            self.assertFalse(t._update_requests)
