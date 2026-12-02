import ast
import unittest
from pathlib import Path
from jinja2 import Environment, FileSystemLoader

ROOT = Path(__file__).resolve().parents[1]
# Load the pure grouping helper without importing network dependencies.
node = next(n for n in ast.parse((ROOT/'app/main.py').read_text()).body if isinstance(n, ast.FunctionDef) and n.name == 'inventory_sections')
ns = {}
exec(compile(ast.Module(body=[node], type_ignores=[]), 'main.py', 'exec'), ns)

class InventoryTests(unittest.TestCase):
    def test_sections_and_global_order(self):
        devices = [dict(id=1, group_id=2), dict(id=2, group_id=1), dict(id=3, group_id=2), dict(id=4, group_id=None)]
        groups = [dict(id=1,name='A'),dict(id=2,name='B'),dict(id=3,name='Empty')]
        sections = ns['inventory_sections'](devices, groups)
        self.assertEqual([s['name'] for s in sections], ['A','B','Ungrouped'])
        self.assertEqual([[d['display_rank'] for d in s['members']] for s in sections], [[2],[1,3],[4]])

    def test_templates_render(self):
        from types import SimpleNamespace
        env = Environment(loader=FileSystemLoader(ROOT/'app/templates'), autoescape=True)
        env.filters['ago'] = str
        devices = [dict(id=1, group_id=2, name='First', status='current'),dict(id=2,group_id=None,name='Second',status='current')]
        groups = [dict(id=2,name='Branch & Office')]
        sections = ns['inventory_sections'](devices,groups)
        for page in ('servers','routers'):
            html = env.get_template(page+'.html').render(request=SimpleNamespace(url=SimpleNamespace(path='/'+page)), hosts=devices, devs=devices, groups=groups, sections=sections, cmap={}, rollouts=[])
            self.assertEqual(html.count('>Upgrade group</button>'),2)
            self.assertEqual(html.count('name="ids"'),2)
            self.assertIn('Branch &amp; Office',html)
            self.assertIn('Ungrouped',html)
