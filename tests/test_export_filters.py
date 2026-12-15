"""The agent export uses the same filters as the agent table (1.57.1: the sync filter was missing)."""
import os
import re
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)


def _body(src: str, name: str) -> str:
    i = src.index('function %s(' % name)
    j = src.index('\n        }\n', i)
    return src[i:j]


class TestExportFilters(unittest.TestCase):
    def test_export_applies_every_table_filter(self):
        src = open(os.path.join(ROOT, 'lib', 'web_ui.py'), encoding='utf-8').read()
        table = set(re.findall(r"getFilterValues\('(\w+)'\)", _body(src, 'renderAgents')))
        export = set(re.findall(r"getFilterValues\('(\w+)'\)", _body(src, 'getFilteredAgents')))
        self.assertIn('syncFilter', table)
        self.assertEqual(table - export, set())
        self.assertIn('a.synced', _body(src, 'getFilteredAgents'))


if __name__ == '__main__':
    unittest.main()
