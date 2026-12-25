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
        self.assertIn('getFilteredAgents()', _body(src, 'renderAgents'))        # one filter for both
        used = set(re.findall(r"getFilterValues\('(\w+)'\)", _body(src, 'getFilteredAgents')))
        shown = set(re.findall(r'id="(\w+Filter)Wrap"', src[src.index('id="agents-panel"'):src.index('id="groups-panel"')]))
        self.assertIn('syncFilter', shown)
        self.assertEqual(shown - used, {'columnsFilter'})        # which columns, not which rows
        self.assertIn('a.synced', _body(src, 'getFilteredAgents'))


if __name__ == '__main__':
    unittest.main()
