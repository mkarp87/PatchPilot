import base64
import contextlib
import importlib.util
import io
import json
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('agent', Path(__file__).resolve().parents[1] / 'app/ansible/files/pp_agent.py')
a = importlib.util.module_from_spec(spec)
spec.loader.exec_module(a)
OLD = '2020-01-01T00:00:00Z'
POLICY = dict(hours=168, dangling_images=True, unused_images=False, stopped_containers=False, unused_networks=False, unused_volumes=False, build_cache=False)

class CleanupTests(unittest.TestCase):
    def test_preview_excludes_referenced_tagged_and_recent(self):
        containers = [{'Image':'used','Mounts':[], 'NetworkSettings':{}}]
        images = [{'Id':i,'Created':date,'RepoTags':tags,'Size':100} for i,date,tags in [('used',OLD,[]),('eligible',OLD,[]),('tagged',OLD,['a:b']),('recent','2999-01-01T00:00:00Z',[])]]
        def docker(*args, **kwargs):
            if args[:2] == ('container','ls'): out='c'
            elif args[:2] == ('container','inspect'): out=json.dumps(containers)
            elif args[:2] == ('image','ls'): out='used eligible tagged recent'
            elif args[:2] == ('image','inspect'): out=json.dumps(images)
            else: self.fail(str(args))
            return SimpleNamespace(stdout=out)
        with patch.object(a,'docker',side_effect=docker):
            self.assertEqual([i['id'] for i in a.cleanup_plan(POLICY)['items']], ['eligible'])
    def test_apply_only_reviewed_still_eligible(self):
        def item(i): return dict(kind='image',id=i,name=i,created=OLD,size=100)
        approved={'items':[item('keep'),item('changed')],'cache':None}
        payload=base64.b64encode(json.dumps({'policy':POLICY,'approved':approved}).encode()).decode()
        with patch.object(a,'cleanup_plan',return_value={'items':[item('keep'),item('new')]}), patch.object(a,'docker',return_value=SimpleNamespace(stdout='ok',stderr='',returncode=0)) as d, contextlib.redirect_stdout(io.StringIO()) as out:
            with self.assertRaises(SystemExit) as e: a.cmd_cleanup([payload])
            self.assertEqual(e.exception.code,0)
            self.assertEqual([c.args for c in d.call_args_list if 'rm' in c.args],[('image','rm','--no-prune','keep')])
            self.assertIn('Skipped changed',out.getvalue())
    def test_preview_never_deletes(self):
        payload=base64.b64encode(json.dumps({'policy':POLICY}).encode()).decode()
        with patch.object(a,'cleanup_plan',return_value={'items':[],'cache':None}), patch.object(a,'docker') as d, contextlib.redirect_stdout(io.StringIO()):
            a.cmd_cleanup([payload]); d.assert_not_called()

if __name__ == '__main__': unittest.main()
