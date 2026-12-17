"""Inventory headings and message rows (v1.59.2, reported from an iPad).

The inventory table showed the API field names (name, version, vendor) on a Chinese page,
and a loading row spanned two of the table's six columns, so the spinner sat on the left.
"""
import os
import re
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WEB = open(os.path.join(ROOT, 'lib', 'web_ui.py'), encoding='utf-8').read()
ENGINE = open(os.path.join(ROOT, 'lib', 'i18n_engine.js'), encoding='utf-8').read()


def labels():
    block = WEB[WEB.index('const INV_LABELS = {'):]
    block = block[:block.index('};')]
    return dict(re.findall(r"'([a-z_.]+)': '([^']+)'", block))


def dict_keys(lang):
    start = ENGINE.index("    '%s': {" % lang)
    end = ENGINE.index('\n    }', start)
    return set(re.findall(r"^      '((?:[^'\\]|\\.)*)':", ENGINE[start:end], re.M))


class TestInventoryHeadings(unittest.TestCase):

    def test_every_inventory_column_has_a_heading(self):
        lab = labels()
        cols = set()
        for name in ('INVENTORY_TYPES = {', 'INVENTORY_INDEXER = {'):
            block = WEB[WEB.index(name):]
            block = block[:block.index('\n    }')]
            for lst in re.findall(r"\[([^\]]*)\]", block):
                cols.update(re.findall(r"'([a-z_.]+)'", lst))
        cols -= {'packages', 'ports', 'processes', 'services', 'users', 'hotfixes', 'netiface', 'os', 'browser_extensions',
                 'interfaces', 'system'}
        missing = sorted(c for c in cols if c not in lab)
        self.assertEqual(missing, [], 'inventory columns without a heading')

    def test_every_heading_is_translated(self):
        for lang in ('zh-TW', 'ja'):
            keys = dict_keys(lang)
            missing = sorted({v for v in labels().values() if v not in keys})
            self.assertEqual(missing, [], lang)

    def test_message_rows_span_the_table(self):
        seg = WEB[WEB.index('function onInventoryTypeChange()'):WEB.index('function exportInventoryCsv()')]
        self.assertNotIn('colspan="2"', seg, 'inventory message rows use invSpan()')
        self.assertIn('jtFullSpan(t); jtDecorateTable(t);', WEB, 'every table gets its message rows widened')


if __name__ == '__main__':
    unittest.main()
