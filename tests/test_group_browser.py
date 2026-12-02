"""Offline browser regression: no network devices or maintenance jobs are contacted."""
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from jinja2 import Environment, FileSystemLoader

ROOT = Path(__file__).resolve().parents[1]


@unittest.skipUnless(os.environ.get('PP_BROWSER_TESTS') == '1' and shutil.which('chromium'), 'Set PP_BROWSER_TESTS=1 with Chromium installed')
class GroupBrowserTests(unittest.TestCase):
    def test_group_controls(self):
        env = Environment(loader=FileSystemLoader(ROOT / 'app/templates'), autoescape=True)
        env.filters['ago'] = str
        devices = [dict(id=i, name=f'Device {i}', status='current', display_rank=i) for i in range(1, 4)]
        sections = [dict(name='A', members=devices[:2]), dict(name='B', members=devices[2:])]
        for page in ('servers', 'routers'):
            with self.subTest(page=page), tempfile.TemporaryDirectory() as tmp:
                html = env.get_template(page + '.html').render(request=SimpleNamespace(url=SimpleNamespace(path='/' + page)), hosts=devices, devs=devices, groups=[], sections=sections, cmap={}, rollouts=[], app_js_version='test')
                html = html.replace('/static/app.js?v=test', (ROOT / 'app/static/app.js').as_uri())
                script = '''<script>
                document.addEventListener('DOMContentLoaded', () => {
                  const assert = (ok, msg) => { if (!ok) throw Error(msg); };
                  try {
                    const form = document.querySelector('#batch');
                    const groups = [...form.querySelectorAll('.inventory-group')];
                    const ids = () => [...form.querySelectorAll('input[name=ids]:checked')].map(x=>x.value).join(',');
                    const group = groups[0].querySelector('[data-select-group]');
                    const all = form.querySelector('[data-select-all]');
                    group.click(); assert(ids()==='1,2', 'group selection');
                    assert(all.indeterminate, 'global mixed state');
                    groups[0].querySelector('input[name=ids]').click();
                    assert(group.indeterminate, 'group mixed state');
                    all.click(); assert(ids()==='1,2,3', 'select all');
                    all.click(); assert(ids()==='', 'clear all');
                    let submitted = null;
                    form.addEventListener('submit', e => {
                      e.preventDefault(); submitted = new FormData(form, e.submitter);
                    });
                    window.confirm = () => true;
                    for (const btn of groups[0].querySelectorAll('button')) {
                      groups[1].querySelector('[data-select-group]').click();
                      submitted = null; btn.click();
                      const expected = btn.textContent.includes('Staged') ? 'rollout' : btn.textContent.includes('Upgrade') ? 'update' : 'check';
                      assert(submitted && submitted.get('action')===expected, 'action '+expected);
                      assert(submitted.getAll('ids').join(',')==='1,2', 'group-only payload');
                      assert(submitted.get('halt')==='1', 'halt policy');
                      if (form.action.endsWith('/servers/batch')) assert(submitted.get('reboot')==='1', 'reboot policy');
                    }
                    window.confirm = () => false;
                    submitted = null; groups[1].querySelector('button').click();
                    assert(!submitted && ids()==='1,2', 'cancel preserves selection');
                    document.body.setAttribute('data-test-result','PASS');
                  } catch(e) { document.body.setAttribute('data-test-result','FAIL: '+e.message); }
                });
                </script>'''
                path = Path(tmp) / 'page.html'
                path.write_text(html.replace('</body>', script + '</body>'))
                result = subprocess.run(['chromium', '--headless', '--no-sandbox', '--disable-dev-shm-usage', '--disable-gpu', '--dump-dom', '--user-data-dir='+tmp+'/profile', path.as_uri()], capture_output=True, text=True, timeout=30)
                self.assertIn('data-test-result="PASS"', result.stdout, result.stdout[:1500] + result.stderr[-1000:])
