import unittest
from unittest.mock import patch
from app import telegram as t, telegram_extra as extra

class TelegramExtraTests(unittest.TestCase):
    def setUp(self):
        t._update_requests.clear()
        self.c = {'allowed':['1'], 'chat_id':'2'}

    def test_denied(self):
        with patch.object(t,'send') as send, patch.object(extra.db,'q') as q:
            extra.dispatch('pending','','3','2',self.c)
            q.assert_not_called()
            self.assertIn('Not authorized',send.call_args.args[0])

    def test_reboot_confirmation_and_cancel(self):
        row = {'id':1,'name':'test'}
        with patch.object(t,'_targets',return_value=[row]), patch.object(t,'send'):
            extra.dispatch('reboot','TEST','1','2',self.c)
            self.assertEqual(next(iter(t._update_requests.values()))[-1],'reboot')
            extra.dispatch('cancel','','3','2',self.c)
            self.assertEqual(len(t._update_requests),1)
            extra.dispatch('cancel','','1','2',self.c)
            self.assertFalse(t._update_requests)

    def test_pending_escapes_names(self):
        with patch.object(extra.db,'q',return_value=[dict(name='<host>',pending_count=2,security_count=1,last_check=None)]), patch.object(t,'send') as send:
            extra.dispatch('pending','','1','2',self.c)
            self.assertIn('&lt;host&gt;',send.call_args.args[0])
