"""The Wazuh 5.x (beta) views: pack catalogue, extended monitor format, ruleset browser,
log test and active response overview. The indexer is a fake; nothing leaves the machine."""
import os
import sys
import unittest
import unittest.mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, '.vendor'))

from lib import pack5  # noqa: E402

PACKS = os.path.join(ROOT, 'packs')


class FakeIndexer:
    def __init__(self, answers):
        self.answers = answers          # list of (method, path prefix, response)
        self.calls = []

    def call(self, method, path, body=None, ok=(200, 201)):
        self.calls.append((method, path, body))
        for m, prefix, resp in self.answers:
            if m == method and path.startswith(prefix):
                return resp(body) if callable(resp) else resp
        return {}


class TestCatalogue(unittest.TestCase):
    def test_every_ported_pack_is_listed_with_its_counts(self):
        cat = {p['id']: p for p in pack5.catalog(PACKS)}
        for pid in ('jt-fail2ban', 'jt-zimbra', 'jt-web', 'jt-ioc', 'jt-modsecurity', 'jt-account-guard'):
            self.assertIn(pid, cat)
            self.assertTrue(cat[pid]['beta'])
        self.assertTrue(cat['jt-account-guard']['rules_only'])
        self.assertGreater(cat['jt-account-guard']['monitors'], 0)
        self.assertGreater(cat['jt-zimbra']['rules'], 50)

    def test_the_second_read_comes_from_the_cache_and_matches(self):
        first = pack5.catalog(PACKS)
        self.assertEqual(pack5.catalog(PACKS), first)


class TestExtendedMonitors(unittest.TestCase):
    def test_every_shipped_monitor_builds(self):
        for c in pack5.catalog(PACKS):
            content = pack5.load(os.path.join(PACKS, c['id'], 'v5'))
            for m in content['monitors']:
                with self.subTest(pack=c['id'], monitor=m['id']):
                    body = pack5.monitor_body(c['id'], m)
                    trig = body['triggers'][0]['bucket_level_trigger']
                    self.assertIn(trig['severity'], set(pack5.SEVERITY.values()))
                    self.assertTrue(trig['condition']['script']['source'])

    def test_metrics_exclude_and_several_sources(self):
        m = {'id': '1', 'title': 't', 'source': ['findings', 'events'], 'window': '10m', 'level': 'high',
             'match': {'wazuh.rule.tags': 'jt.auth.failure'}, 'exclude': {'source.ip': '192.0.2.1'},
             'group_by': ['source.ip'],
             'metrics': {'fails': {'count': {'wazuh.rule.tags': 'jt.auth.failure'}},
                         'users': {'distinct': ['user.name']}},
             'condition': 'fails >= 3 && users >= 2'}
        body = pack5.monitor_body('jt-x', m)
        search = body['inputs'][0]['search']
        self.assertEqual(len(search['indices']), 2)
        self.assertIn('must_not', search['query']['query']['bool'])
        cond = body['triggers'][0]['bucket_level_trigger']['condition']
        self.assertEqual(cond['script']['source'], 'params.fails >= 3 && params.users >= 2')
        self.assertEqual(set(cond['buckets_path']), {'fails', 'users'})

    def test_an_unknown_metric_is_refused_rather_than_weakened(self):
        m = {'id': '1', 'title': 't', 'source': 'findings', 'window': '10m', 'level': 'high', 'match': {},
             'group_by': ['source.ip'], 'metrics': {'x': {'median': 'y'}}, 'condition': 'x > 1'}
        with self.assertRaises(ValueError):
            pack5.monitor_body('jt-x', m)


class TestBrowseAndLogtest(unittest.TestCase):
    def test_browse_refuses_an_unknown_kind_or_space(self):
        ix = FakeIndexer([])
        with self.assertRaises(pack5.Pack5Error):
            pack5.browse(ix, 'secrets', 'custom')
        with self.assertRaises(pack5.Pack5Error):
            pack5.browse(ix, 'rules', 'other')
        self.assertEqual(ix.calls, [])

    def test_browse_reads_only_the_chosen_space(self):
        ix = FakeIndexer([('POST', '/wazuh-threatintel-rules', {'hits': {'total': {'value': 0}, 'hits': []}})])
        pack5.browse(ix, 'rules', 'custom', 'fail2ban')
        method, path, body = ix.calls[0]
        self.assertIn('wazuh-threatintel-rules', path)
        self.assertIn({'term': {'space.name': 'custom'}}, body['query']['bool']['filter'])

    def test_logtest_refuses_an_empty_or_huge_line(self):
        ix = FakeIndexer([])
        for bad in ('', 'x' * 64001):
            with self.assertRaises(pack5.Pack5Error):
                pack5.logtest(ix, bad, 'loc', 'custom')
        self.assertEqual(ix.calls, [])


class TestActiveResponseOverview(unittest.TestCase):
    def test_channels_are_listed_with_what_sends_to_them(self):
        configs = {'config_list': [{'config_id': 'c1', 'config': {
            'name': 'block', 'config_type': 'active_response',
            'active_response': {'type': 'stateful', 'executable': 'firewall-drop', 'location': 'local',
                                'stateful_timeout': 600}}}]}
        ix = FakeIndexer([('GET', '/_plugins/_notifications/configs', configs)])
        out = pack5.ar_overview(ix)
        self.assertEqual(out['channels'][0]['name'], 'block')
        self.assertEqual(out['channels'][0]['used_by'], [])


if __name__ == '__main__':
    unittest.main()


class TestInstallOnA50Indexer(unittest.TestCase):
    """What the 5.0.0 GA Content Manager did to the installer on the test box (2026-12-18)."""

    def test_create_waits_out_the_name_of_a_just_deleted_integration(self):
        calls = {'n': 0}

        def post(body):
            calls['n'] += 1
            if calls['n'] < 3:
                raise pack5.Pack5Error("POST /_plugins/_content_manager/integrations: HTTP 409 A integration "
                                       "with the name 'jt-x' already exists in the draft space.")
            return {'message': 'new-id'}

        class Ix:
            def call(self, method, path, body=None, ok=(200, 201)):
                return post(body)
        sleep, pack5.time.sleep = pack5.time.sleep, lambda s: None
        try:
            self.assertEqual(pack5._create_integration(Ix(), {'metadata': {'title': 'jt-x'}}), 'new-id')
        finally:
            pack5.time.sleep = sleep
        self.assertEqual(calls['n'], 3)

    def test_other_errors_are_not_retried(self):
        class Ix:
            n = 0

            def call(self, method, path, body=None, ok=(200, 201)):
                Ix.n += 1
                raise pack5.Pack5Error('POST x: HTTP 400 bad')
        with self.assertRaises(pack5.Pack5Error):
            pack5._create_integration(Ix(), {})
        self.assertEqual(Ix.n, 1)

    def _promote_with(self, space, ids):
        preview = {'changes': {'rules': [{'id': 'mine', 'operation': 'add'}, {'id': 'other', 'operation': 'add'},
                                         {'id': 'stale', 'operation': 'remove'}],
                               'policy': [{'id': 'p', 'operation': 'update'}]}}
        ix = FakeIndexer([('GET', pack5.CM + '/promote', preview), ('POST', pack5.CM + '/promote', {})])
        pack5._promote(ix, space, ids, [])
        return [c for m, p, b in ix.calls if m == 'POST' for c in b['changes']['rules']]

    def test_draft_goes_to_test_whole(self):
        # promoting part of the draft left test with same-named copies and the engine refused the import
        self.assertEqual({c['id'] for c in self._promote_with('draft', {'mine'})}, {'mine', 'other', 'stale'})

    def test_only_the_packs_own_changes_reach_custom(self):
        self.assertEqual({c['id'] for c in self._promote_with('test', {'mine'})}, {'mine'})

    def test_a_reset_draft_is_reported_instead_of_a_name_collision(self):
        base_custom = {'id': 'b1', 'metadata': {'title': 'jt-base'}}

        def search(index, query, size=500, source=None):
            space = query['bool']['filter'][0]['term']['space.name']
            return [{'_source': {'document': base_custom}}] if 'integrations' in index and space == 'custom' else []
        ix = FakeIndexer([('GET', '/_cluster/settings', {'defaults': {}})])
        ix.search = search
        with self.assertRaises(pack5.Pack5Error) as e:
            pack5.install(ix, PACKS, os.path.join(ROOT, 'packs5-base'), 'jt-fail2ban', '1')
        self.assertIn('reset', str(e.exception))
        self.assertFalse([c for c in ix.calls if c[0] == 'POST'], 'nothing is created when the draft is out of step')

    def test_the_monitor_limit_is_raised_with_the_others(self):
        self.assertGreaterEqual(pack5.SETTINGS_FLOOR['plugins.alerting.monitor.max_monitors'], 200)


class TestDecoderOrder(unittest.TestCase):
    def test_broad_packs_go_last_and_the_rest_keep_their_order(self):
        docs = [{'id': i, 'metadata': {'title': t}} for i, t in
                (('a', 'jt-ioc'), ('b', 'jt-web'), ('c', 'jt-docker'), ('d', 'jt-pmg'), ('e', 'site-own'))]
        with unittest.mock.patch.object(pack5, '_space_docs', lambda ix, kind, space, q=None: docs):
            self.assertEqual(pack5._ordered(None, ['a', 'b', 'c', 'd', 'e']), ['b', 'd', 'e', 'c', 'a'])
        # jt-ioc takes every Windows event: behind it the file hashes of Sysmon are never looked up
        self.assertLess(pack5.GENERIC_LAST.index('jt-malware-hash'), pack5.GENERIC_LAST.index('jt-ioc'))
        self.assertEqual(pack5.GENERIC_LAST[-1], 'jt-syslog-relay')

    def test_a_pack_that_shares_lines_with_another_goes_right_before_it(self):
        docs = [{'id': i, 'metadata': {'title': t}} for i, t in
                (('a', 'jt-opnsense'), ('b', 'jt-web'), ('c', 'jt-openvpn'), ('d', 'jt-ioc'))]
        with unittest.mock.patch.object(pack5, '_space_docs', lambda ix, kind, space, q=None: docs):
            self.assertEqual(pack5._ordered(None, ['a', 'b', 'c', 'd']), ['c', 'a', 'b', 'd'])
            self.assertEqual(pack5._ordered(None, ['c', 'b', 'a']), ['c', 'b', 'a'])
            self.assertEqual(pack5._ordered(None, ['a', 'b']), ['a', 'b'])


class TestScriptTemplateFloor(unittest.TestCase):
    """With all packs installed (about 300 monitors) the default mustache template cache (100) and
    compile rate (75/5m) make every monitor run fail; the install raises both, never lowers them."""

    def _run(self, current):
        from lib import pack5
        calls = []

        class Ix:
            def call(self, method, path, body=None):
                calls.append((method, path, body))
                return {'persistent': current, 'defaults': {'plugins.alerting.monitor.max_monitors': '500'}}
        log = []
        pack5._ensure_settings(Ix(), log)
        puts = [b for m, p, b in calls if m == 'PUT']
        return puts[0]['persistent'] if puts else {}

    def test_raises_defaults(self):
        got = self._run({})
        self.assertEqual(got['script.context.template.cache_max_size'], 2000)
        self.assertEqual(got['script.context.template.max_compilations_rate'], '2000/5m')
        self.assertEqual(got['search.query.max_query_string_length'], 200000)

    def test_keeps_higher_or_unlimited(self):
        got = self._run({'script.context.template.cache_max_size': '5000',
                         'script.context.template.max_compilations_rate': 'unlimited',
                         'search.query.max_query_string_length': '500000'})
        self.assertEqual(got, {})
        got = self._run({'script.context.template.max_compilations_rate': '3000/1m'})
        self.assertNotIn('script.context.template.max_compilations_rate', got)
