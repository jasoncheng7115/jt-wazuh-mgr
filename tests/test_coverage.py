"""ATT&CK coverage: which techniques a loaded rule would notice, and whether the logs of that rule arrive."""
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from lib import ai_coverage as cov  # noqa: E402

RULES = '''<!-- <rule id="1" level="9"><mitre><id>T1003</id></mitre></rule> -->
<group name="a,">
  <rule id="100" level="5"><mitre><id>T1110</id><id>T1078.001</id></mitre></rule>
  <rule level='0' id='101'><mitre><id>T1021</id></mitre></rule>
  <rule id="102" level="3" frequency="8"><description>&lt;id&gt; no</description></rule>
</group>'''


class TestRules(unittest.TestCase):
    def files(self, **texts):
        d = tempfile.mkdtemp()
        for n, t in texts.items():
            with open(os.path.join(d, n + '.xml'), 'w') as fh:
                fh.write(t)
        return d

    def test_rule_files(self):
        r = cov.rules_4x([self.files(ssh=RULES)])
        self.assertEqual(r, {'100': (5, ['T1078.001', 'T1110'], 'ssh.xml'), '101': (0, ['T1021'], 'ssh.xml'), '102': (3, [], 'ssh.xml')})

    def test_a_site_rule_replaces_the_shipped_one(self):
        site = self.files(local='<rule id="100" level="0" overwrite="yes"></rule>')
        self.assertEqual(cov.rules_4x([self.files(ssh=RULES), site])['100'], (0, [], 'local.xml'))

    def test_a_folder_that_is_missing(self):
        self.assertEqual(cov.rules_4x(['/nonexistent']), {})

    def test_documents_of_5x(self):
        r = cov.rules_5x([{'id': 'a', 'logsource': {'product': 'linux'}, 'mitre': {'technique': {'id': ['T1110']}}, 'tags': ['attack.t1078.001', 'attack.persistence']},
                          {'id': 'b', 'enabled': False, 'tags': ['attack.t1003']}, {'id': 'c', 'mitre': {'technique': {'id': 'bad'}}}, 'x', {}])
        self.assertEqual(r, {'a': (3, ['T1078.001', 'T1110'], 'linux'), 'c': (3, [], '')})


class TestJudge(unittest.TestCase):
    def rows(self, rules, fired=None, active=(), platforms=('Linux', 'Windows')):
        return {r['id']: r for r in cov.judge(rules, fired or {}, active, platforms)}

    def test_the_four_states(self):
        rules = {'1': (5, ['T1110'], 'ssh'), '2': (5, ['T1021'], 'ssh'), '3': (5, ['T1003'], 'sysmon'), '4': (2, ['T1055'], 'ssh')}
        r = self.rows(rules, {'T1110': (7, 2)}, ['ssh'])
        self.assertEqual({k: r[k]['state'] for k in ('T1110', 'T1021', 'T1003', 'T1055')}, {'T1110': 'seen', 'T1021': 'quiet', 'T1003': 'unsure', 'T1055': 'none'})
        self.assertEqual((r['T1110']['alerts'], r['T1110']['hosts'], r['T1003']['silent']), (7, 2, ['sysmon']))

    def test_a_sub_technique_speaks_for_its_parent_only(self):
        r = self.rows({'1': (5, ['T1110.003'], 'ssh')}, active=['ssh'])
        self.assertEqual([r[k]['state'] for k in ('T1110', 'T1110.003', 'T1110.001')], ['quiet', 'quiet', 'none'])
        r = self.rows({'1': (5, ['T1110'], 'ssh')}, active=['ssh'])
        self.assertEqual([r[k]['state'] for k in ('T1110', 'T1110.003')], ['quiet', 'none'])

    def test_only_the_platforms_in_use(self):
        self.assertNotIn('T1547.001', self.rows({}, platforms=['Linux']))       # registry run keys
        self.assertIn('T1547.001', self.rows({}, platforms=['Windows']))
        self.assertFalse(self.rows({}, platforms=[]))

    def test_what_happens_outside_is_left_out(self):
        r = self.rows({}, platforms=['PRE', 'Linux'])
        self.assertFalse([k for k in r if k.startswith('T1595')])
        self.assertFalse([1 for x in r.values() for t in x['tactics'] if t in cov.OUTSIDE])

    def test_the_summary_counts_every_technique_once(self):
        rows = cov.judge({'1': (5, ['T1078'], 'ssh')}, {}, ['ssh'], ['Linux'])
        s = cov.summary(rows)
        self.assertEqual(sum(s['all'].values()), sum('.' not in r['id'] for r in rows))
        self.assertEqual(s['all']['quiet'], 1)
        self.assertEqual(sum(v['quiet'] for v in s['tactics'].values()), 4)      # valid accounts: four tactics

    def test_the_list_of_techniques(self):
        c = cov.catalogue()
        self.assertGreater(len(c), 600)
        for k, (name, tactics, platforms) in c.items():
            self.assertTrue(cov.TECH.match(k) and name and tactics and platforms, k)



class TestSite(unittest.TestCase):
    """What is read from the site: the rule files, the alerts, the systems and the packs."""

    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.saved = (cov.RULES_4X, cov.CONF_4X, cov.ai_indexer.search, cov.ai_indexer.load_conn, cov.ai_indexer.server_major, os.environ.get('JTWM_AI_DATA'))
        os.environ['JTWM_AI_DATA'] = self.dir
        cov.ai_indexer.load_conn = lambda: {'url': 'https://x'}
        cov.ai_indexer.server_major = lambda: 4

    def tearDown(self):
        cov.RULES_4X, cov.CONF_4X, cov.ai_indexer.search, cov.ai_indexer.load_conn, cov.ai_indexer.server_major, old = self.saved
        os.environ.pop('JTWM_AI_DATA') if old is None else os.environ.update(JTWM_AI_DATA=old)

    def files(self, **texts):
        d = tempfile.mkdtemp()
        for n, t in texts.items():
            with open(os.path.join(d, n), 'w') as fh:
                fh.write(t)
        return d

    @staticmethod
    def search(index, body):
        if 'inventory' in index:
            return {'aggregations': {'p': {'buckets': [{'key': 'ubuntu'}, {'key': 'windows'}]}}}
        return {'aggregations': {'t': {'buckets': [{'key': 'T1110', 'doc_count': 5, 'hosts': {'value': 2}}]}, 'r': {'buckets': [{'key': '100', 'doc_count': 5}]}}}

    def test_a_whole_run(self):
        d = self.files(**{'ssh.xml': '<rule id="100" level="5"><mitre><id>T1110</id></mitre></rule><rule id="101" level="5"><mitre><id>T1021</id></mitre></rule>',
                          'old.xml': '<rule id="102" level="5"><mitre><id>T1003</id></mitre></rule>',
                          'ossec.conf': '<!-- <rule_exclude>ssh.xml</rule_exclude> --><ruleset><rule_exclude>ruleset/rules/old.xml</rule_exclude></ruleset>'})
        cov.RULES_4X, cov.CONF_4X, cov.ai_indexer.search = (d,), os.path.join(d, 'ossec.conf'), self.search
        cov.refresh()
        v = cov.view()
        r = {x['id']: x for x in v['rows']}
        self.assertEqual([r[k]['state'] for k in ('T1110', 'T1021', 'T1003')], ['seen', 'quiet', 'none'])      # a left out file is no rule
        self.assertEqual((v['platforms'], v['rules'], r['T1110']['alerts'], r['T1110']['rule_ids']), (['Linux', 'Windows'], 2, 5, ['100']))
        self.assertIn('jt-win-attack', r['T1003']['packs'])
        self.assertFalse(cov.stale(60))

    def test_no_rule_files_is_an_error_not_a_gap_everywhere(self):
        cov.RULES_4X, cov.ai_indexer.search = ('/nonexistent',), self.search
        with self.assertRaises(cov.CoverageError):
            cov.refresh()

    def test_5x_keeps_the_list_and_not_the_account(self):
        cov.ai_indexer.server_major, cov.ai_indexer.search = (lambda: 5), self.search
        cov.refresh()
        self.assertEqual(cov.view()['rules'], 0)
        with self.assertRaises(cov.CoverageError):
            cov.set_rules([{'id': 'x', 'enabled': False}])
        self.assertEqual(cov.set_rules([{'id': 'u', 'sigma_id': 'demo-100', 'logsource': {'product': 'linux'}, 'mitre': {'technique': {'id': ['T1110']}}},
                                        {'id': 'v', 'sigma_id': 'demo-101', 'logsource': {'product': 'linux'}, 'tags': ['attack.t1021']}]), 2)
        cov.refresh()
        r = {x['id']: x['state'] for x in cov.view()['rows']}
        self.assertEqual((r['T1110'], r['T1021'], r['T1003']), ('seen', 'quiet', 'none'))

    def test_a_pack_that_is_loaded_is_not_suggested(self):
        have = cov.rules_4x([os.path.join(cov.PACKS, 'jt-win-attack', 'rules')])
        self.assertNotIn('jt-win-attack', {p for ps in cov.from_packs(have, 4).values() for p in ps})

    def test_the_inventory_may_be_missing(self):
        def none(index, body):
            raise cov.ai_indexer.IndexerError('no index')
        cov.ai_indexer.search = none
        self.assertEqual(cov.platforms(), ['Linux', 'Windows', 'macOS'])


if __name__ == '__main__':
    unittest.main()
