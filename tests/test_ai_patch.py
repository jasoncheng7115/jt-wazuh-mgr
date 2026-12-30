"""Patch plan (v1.61.0): fixable vulnerable packages per agent, priority, due dates and tracking.

The indexer is a fake that answers the plan's queries the way wazuh-states-vulnerabilities-* does
(the shapes were read from a 4.14.10 manager on 2026-12-18)."""
import json
import os
import sys
import tempfile
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from lib import ai_indexer, ai_patch, ai_store, ai_tools, ai_v5  # noqa: E402
from test_ai import AIDirs, RouteBase  # noqa: E402


def bucket(aid, pkg, agent, version, ptype, conds, cves, sev, score, platform='ubuntu'):
    return {'key': {'a': aid, 'p': pkg}, 'doc_count': len(cves),
            'cond': {'buckets': [{'key': c} for c in conds]},
            'cves': {'buckets': [{'key': c} for c in cves]}, 'n': {'value': len(cves)},
            'sev': {'buckets': [{'key': s} for s in sev]}, 'score': {'value': score},
            'first': {'value_as_string': '2026-12-01T00:00:00.000Z'},
            'top': {'hits': {'hits': [{'_source': {'agent': {'name': agent},
                                                   'package': {'version': version, 'type': ptype},
                                                   'host': {'os': {'full': 'Ubuntu 24.04', 'platform': platform}}}}]}}}


class FakeIndex:
    """Answers the four kinds of query collect() sends, paging the composite one."""

    def __init__(self, rows, kev_rows=(), reporting=('001', '002', '003')):
        self.ports = {}
        self.rows, self.kev_rows, self.reporting, self.calls = list(rows), list(kev_rows), list(reporting), []

    def __call__(self, index, body):
        self.calls.append(body)
        aggs = body.get('aggs') or {}
        if index == ai_patch.PORTS:
            return {'aggregations': {'a': {'buckets': [
                {'key': a, 'p': {'buckets': [{'key': proc, 'i': {'buckets': [{'key': ip, 'n': {'buckets': [{'key': n}]}} for ip, n in socks]}}
                                             for proc, socks in progs.items()]}} for a, progs in self.ports.items()]}}}
        if 'g' in aggs:
            comp = aggs['g']['composite']
            if len(comp['sources']) == 1:           # who reports at all
                return {'aggregations': {'g': {'buckets': [{'key': {'a': a}} for a in self.reporting]}}}
            is_kev = any('terms' in f and 'vulnerability.id' in f['terms'] for f in body['query']['bool']['filter'])
            src = self.kev_rows if is_kev else self.rows
            start = int((comp.get('after') or {}).get('i', 0))
            page = src[start:start + comp['size']]
            out = {'buckets': page}
            if page:
                out['after_key'] = {'i': start + len(page), 'a': page[-1]['key']['a']}
            return {'aggregations': {'g': out}}
        if 'n' in aggs:
            return {'hits': {'total': {'value': 7}}, 'aggregations': {'n': {'value': 5}, 'a': {'value': 2}}}
        return {'aggregations': {'a': {'buckets': [{'key': a} for a in self.reporting]}}}


ROWS = [
    bucket('001', 'openssl', 'web1', '3.0.2-0ubuntu1.10', 'deb', ['Package less than 3.0.2-0ubuntu1.12',
                                                                 'Package less than 3.0.2-0ubuntu1.15'],
           ['CVE-2026-0001', 'CVE-2026-0002'], ['High', 'Critical'], 9.8),
    bucket('002', 'linux-image-6.8.0-100-generic', 'db1', '6.8.0-100.100', 'deb', ['Package less than 0:6.8.0-151'],
           ['CVE-2026-0003'], ['High'], 7.8),
    bucket('003', 'requests', 'app1', '2.25.0', 'pypi', ['Package less than 2.32.4'], ['CVE-2024-0004'], ['Medium'], 5.6),
    bucket('002', 'libsmbclient', 'db1', '2:4.15.13+dfsg-0ubuntu0.20.04.8', 'deb',
           ['Package less than 2:4.15.13+dfsg-0ubuntu0.20.04.8+esm1'], ['CVE-2026-0005'], ['Critical'], 10.0),
]


class TestVersions(unittest.TestCase):
    def test_debian_ordering(self):
        k = ai_patch._vkey
        self.assertLess(k('1.2~rc1'), k('1.2'))
        self.assertLess(k('1.2'), k('1.2.1'))
        self.assertLess(k('1.9'), k('1.10'))
        self.assertGreater(k('1:0.1'), k('9.9'))
        self.assertLess(k('2.38-4ubuntu2.12'), k('2.38-4ubuntu2.13'))

    def test_target_is_the_highest_fix_and_ignores_unfixed(self):
        self.assertEqual(ai_patch.target_of(['Package less than 0:6.8.0-149', 'Package default status',
                                             'Package less than 0:6.8.0-151']), ('0:6.8.0-151', False))
        self.assertEqual(ai_patch.target_of(['Package less than or equal to 3.0']), ('3.0', True))
        self.assertEqual(ai_patch.target_of(['Package default status']), ('', False))

    def test_ubuntu_pro_only_fixes(self):
        self.assertTrue(ai_patch.esm_only('2:4.15.13+dfsg-0ubuntu0.20.04.8+esm1'))
        self.assertTrue(ai_patch.esm_only('1.0-1~esm2'))
        self.assertFalse(ai_patch.esm_only('1.0-1ubuntu0.1'))
        self.assertIn('Ubuntu Pro', ai_patch.command('deb', 'libsmbclient', '2:4.15.13+esm1'))


class TestCommands(unittest.TestCase):
    def test_each_package_kind_gets_its_own_way(self):
        c = ai_patch.command
        self.assertTrue(c('deb', 'openssl', '3.0.2-1').startswith('apt-get update && apt-get install --only-upgrade'))
        self.assertIn('reboot', c('deb', 'linux-image-6.8.0-100-generic', '6.8.0-151'))
        self.assertIn('dnf upgrade', c('rpm', 'openssl', '3.0'))
        self.assertIn('pip install --upgrade', c('pypi', 'requests', '2.32.4'))
        self.assertIn('snap refresh', c('snap', 'lxd', '5.21'))
        self.assertIn('Windows Update', c('windows', 'Microsoft Windows 11', '10.0.26100.1'))
        self.assertIn('winget', c('win', 'Mozilla Firefox', '136.0'))
        self.assertIn('macOS Software Update', c('macos', 'macOS', '26.6', 'darwin'))
        self.assertIn('0.20.04.8', c('deb', 'x', '0:0.20.04.8'))
        self.assertNotIn('0:0.20', c('deb', 'x', '0:0.20.04.8'))     # the zero epoch is not shown

    def test_a_package_name_cannot_break_out_of_the_quotes(self):
        cmd = ai_patch.command('deb', "evil'; rm -rf /; echo '", '1.0')
        self.assertEqual(cmd.count("'"), 2)


class TestPriority(unittest.TestCase):
    def test_order(self):
        p = ai_patch.priority
        self.assertEqual(p('Medium', True, False), 1)          # on KEV, whatever the score
        self.assertEqual(p('Critical', False, True), 1)
        self.assertEqual(p('Critical', False, False), 2)
        self.assertEqual(p('High', False, True), 2)
        self.assertEqual(p('High', False, False), 3)
        self.assertEqual(p('Medium', False, True), 4)


class TestCollect(unittest.TestCase):
    def test_plan_from_the_index(self):
        fake = FakeIndex(ROWS, kev_rows=[{'key': {'a': '003', 'p': 'requests'}, 'c': {'buckets': [{'key': 'CVE-2024-0004'}]}}])
        plan = ai_patch.collect(fake, frozenset({'CVE-2024-0004'}), ['web1'], None)
        by = {i['package']: i for i in plan['items']}
        self.assertEqual(by['openssl']['target'], '3.0.2-0ubuntu1.15')
        self.assertEqual(by['openssl']['severity'], 'Critical')
        self.assertEqual(by['openssl']['priority'], 1)           # Critical on an exposed agent
        self.assertTrue(by['openssl']['exposed'])
        self.assertEqual(by['requests']['priority'], 1)          # KEV
        self.assertEqual(by['requests']['kev'], ['CVE-2024-0004'])
        self.assertEqual(by['linux-image-6.8.0-100-generic']['target'], '6.8.0-151')
        self.assertEqual(by['linux-image-6.8.0-100-generic']['priority'], 3)
        self.assertTrue(by['libsmbclient']['esm'])
        self.assertEqual(plan['nofix'], {'rows': 7, 'cves': 5, 'agents': 2})
        self.assertEqual([i['priority'] for i in plan['items']], sorted(i['priority'] for i in plan['items']))
        # only CVEs with a fixed version are read for the plan
        first = fake.calls[0]['query']['bool']['filter']
        self.assertIn({'prefix': {'vulnerability.scanner.condition': 'Package less than'}}, first)

    def test_composite_pages_are_followed(self):
        many = [bucket('%03d' % i, 'pkg%d' % i, 'h%d' % i, '1.0', 'deb', ['Package less than 1.1'], ['CVE-1'], ['Low'], 2.0)
                for i in range(ai_patch.PAGE * 2 + 3)]
        plan = ai_patch.collect(FakeIndex(many), frozenset(), [], None)
        self.assertEqual(len(plan['items']), ai_patch.PAGE * 2 + 3)

    def test_exposed_by_group(self):
        plan = ai_patch.collect(FakeIndex(ROWS), frozenset(), ['dmz'], lambda: {'db1': ['default', 'dmz']})
        by = {i['package']: i for i in plan['items']}
        self.assertTrue(by['libsmbclient']['exposed'])
        self.assertFalse(by['openssl']['exposed'])


class TestTracking(AIDirs):
    def test_open_fixed_gone_and_back(self):
        t0 = time.time() - 40 * 86400
        r = ai_patch.store(ai_patch.collect(FakeIndex(ROWS), frozenset(), [], None), now=t0)
        self.assertEqual(r['added'], 4)
        # openssl updated on 001 (it still reports); 003 removed (reports nothing any more)
        left = [ROWS[1], ROWS[3]]
        r = ai_patch.store(ai_patch.collect(FakeIndex(left, reporting=('001', '002')), frozenset(), [], None), now=t0 + 3600)
        self.assertEqual((r['fixed'], r['gone'], r['open']), (1, 1, 2))
        states = dict(ai_store._read('SELECT package, state FROM patch_item', ()))
        self.assertEqual(states, {'openssl': 'fixed', 'requests': 'gone', 'linux-image-6.8.0-100-generic': 'open',
                                  'libsmbclient': 'open'})
        r = ai_patch.store(ai_patch.collect(FakeIndex(ROWS), frozenset(), [], None), now=t0 + 7200)
        self.assertEqual(r['reopened'], 2)

    def test_due_and_overdue(self):
        now = time.time()
        ai_patch.store(ai_patch.collect(FakeIndex(ROWS), frozenset(), [], None), now=now - 20 * 86400)
        v = ai_patch.view({'patch_sla': {'3': 30, '2': 14}}, now=now)
        by = {i['package']: i for i in v['items']}
        self.assertTrue(by['libsmbclient']['overdue'])               # priority 2: 14 days
        self.assertFalse(by['linux-image-6.8.0-100-generic']['overdue'])   # priority 3: 30 days
        self.assertEqual(v['summary']['overdue'], 2)                 # openssl (P2) and libsmbclient (P2)
        self.assertEqual(v['summary']['agents'], 3)

    def test_a_plan_that_could_not_be_read_whole(self):
        """Agents beyond the end are not called updated, and the page says that the plan is not complete."""
        ai_patch.store(ai_patch.collect(FakeIndex(ROWS), frozenset(), [], None))
        first = sorted(ROWS, key=lambda b: b['key']['a'])
        with mock.patch.object(ai_patch, 'PAGE', 1), mock.patch.object(ai_patch, 'MAX_PAGES', 2):
            plan = ai_patch.collect(FakeIndex(first), frozenset(), [], None)
        self.assertEqual((plan['cut'], len(plan['items'])), ('002', 2))
        r = ai_patch.store(plan)
        self.assertEqual((r['fixed'], r['gone']), (0, 0))
        self.assertEqual(ai_patch.view({})['summary']['open'], 4)
        self.assertEqual(ai_patch.meta()['cut'], '002')

    def test_filters(self):
        fake = FakeIndex(ROWS, kev_rows=[{'key': {'a': '003', 'p': 'requests'}, 'c': {'buckets': [{'key': 'CVE-2024-0004'}]}}])
        now = time.time()
        ai_patch.store(ai_patch.collect(fake, frozenset({'CVE-2024-0004'}), ['db1'], None), now=now - 10 * 86400)
        got = lambda **w: sorted(i['package'] for i in ai_patch.select({}, now, **w)[1])
        self.assertEqual(got(kev=True), ['requests'])
        self.assertEqual(got(exposed=True), ['libsmbclient', 'linux-image-6.8.0-100-generic'])
        self.assertEqual(got(esm=True), ['libsmbclient'])
        self.assertEqual(got(listens=True), [])
        self.assertEqual(got(overdue=True), ['libsmbclient', 'requests'])            # priority 1: 7 days
        self.assertEqual(got(priorities=(1,)), ['libsmbclient', 'requests'])
        self.assertEqual(got(agent='001'), ['openssl'])
        self.assertEqual(got(agent='web1'), ['openssl'])
        self.assertEqual(got(package='LIB'), ['libsmbclient'])
        self.assertEqual(got(q='DB'), ['libsmbclient', 'linux-image-6.8.0-100-generic'])
        self.assertEqual(got(q="%' OR 1=1"), [])
        self.assertEqual(got(names={'app1'}), ['requests'])
        n, rows = ai_patch.select({}, now, limit=2)
        self.assertEqual((n, [i['priority'] for i in rows]), (4, [1, 1]))
        v = ai_patch.view({}, now, limit=1, q='openssl')
        self.assertEqual((v['summary']['open'], v['matching'], len(v['items']), v['summary']['kev']), (4, 1, 1, 1))

    def test_a_plan_stored_by_an_older_version(self):
        con = ai_store._db()
        con.execute('CREATE TABLE patch_item (key TEXT PRIMARY KEY, agent_id TEXT, agent TEXT, package TEXT, state TEXT, priority INTEGER, '
                    'data TEXT, first_seen REAL, last_seen REAL, closed_at REAL)')
        con.execute('INSERT INTO patch_item VALUES (?,?,?,?,?,?,?,?,?,NULL)', ('001|x', '001', 'web1', 'x', 'open', 1, json.dumps(
            {'key': '001|x', 'agent_id': '001', 'agent': 'web1', 'package': 'x', 'priority': 1, 'kev': ['CVE-2026-1'], 'score': 9.8, 'esm': False}), 1.0, 2.0))
        con.commit()
        con.close()
        self.assertEqual([i['package'] for i in ai_patch.select({}, kev=True)[1]], ['x'])

    def test_sla_ignores_nonsense(self):
        self.assertEqual(ai_patch.sla({'patch_sla': {'1': 0, '2': 'x', '9': 5, '3': 45}}),
                         {'1': 7, '2': 14, '3': 45, '4': 90})


class TestKevList(unittest.TestCase):
    def test_reads_the_jt_kev_list(self):
        with tempfile.NamedTemporaryFile('w', suffix='-jt-kev', delete=False) as fh:
            fh.write('CVE-2024-0004:Example (added 2024-01-01)\nCVE-2021-44228:Apache Log4j\n')
        try:
            with mock.patch.object(ai_patch, 'KEV_PATHS', (fh.name,)):
                ids, src = ai_patch.kev_ids({})
            self.assertEqual((ids, src), (frozenset({'CVE-2024-0004', 'CVE-2021-44228'}), 'jt-kev'))
        finally:
            os.unlink(fh.name)

    def test_no_list_and_no_lookup_is_not_an_error(self):
        with mock.patch.object(ai_patch, 'KEV_PATHS', ('/nonexistent/jt-kev',)):
            self.assertEqual(ai_patch.kev_ids({}), (frozenset(), ''))


class TestChatTool(AIDirs):
    def test_offered_and_reads_the_stored_plan(self):
        self.assertIn('patch_plan', ai_tools.CORE_TOOLS)
        ai_patch.store(ai_patch.collect(FakeIndex(ROWS), frozenset(), ['web1'], None))

        class Ctx:
            settings = {}
        notes = []
        out = ai_tools.BY_NAME['patch_plan'].fn({'priority': '1', 'limit': 5}, Ctx(), notes)
        self.assertEqual([r['package'] for r in out['rows']], ['openssl'])
        self.assertTrue(out['rows'][0]['run'].startswith('apt-get'))
        self.assertEqual(out['no_fix_yet']['cves'], 5)
        out = ai_tools.BY_NAME['patch_plan'].fn({'agent': 'db1'}, Ctx(), notes)
        self.assertEqual({r['agent'] for r in out['rows']}, {'db1'})

    def test_no_indexer_says_what_to_set_up(self):
        class Ctx:
            settings = {}
        with self.assertRaises(ai_tools.ToolError) as e:
            ai_tools.BY_NAME['patch_plan'].fn({}, Ctx(), [])
        self.assertIn('indexer connection', str(e.exception))


class TestListening(unittest.TestCase):
    def plan(self, ports):
        ix = FakeIndex([bucket('001', p, 'web1', '1', 'deb', ['Package less than 2'], ['CVE-2026-0001'], [sev], 8.0)
                        for p, sev in (('nginx', 'Critical'), ('openssh-server', 'High'), ('openssh-client', 'High'), ('libssl3', 'High'))])
        ix.ports = ports
        return {i['package']: (i['priority'], i['ports']) for i in ai_patch.collect(ix)['items']}

    def test_only_what_other_hosts_reach_comes_earlier(self):
        p = self.plan({'001': {'nginx': [('0.0.0.0', 443), ('::', 443), ('127.0.0.1', 8080)], 'sshd': [('127.0.0.1', 22), ('::1', 22)]}, '002': {'sshd': [('0.0.0.0', 22)]}})
        self.assertEqual(p, {'nginx': (1, [443]), 'openssh-server': (3, []), 'openssh-client': (3, []), 'libssl3': (3, [])})
        p = self.plan({'001': {'sshd': [('10.0.1.11', 22)]}})
        self.assertEqual((p['openssh-server'], p['openssh-client'], p['nginx']), ((2, [22]), (3, []), (2, [])))

    def test_an_index_that_may_not_be_read_changes_nothing(self):
        def refused(index, body):
            raise ai_indexer.IndexerError('The indexer refused the account (HTTP 403)')
        self.assertEqual(ai_patch.listening(refused), {})

    def test_names(self):
        for proc, pkg, want in (('postgres', 'postgresql-16', True), ('postgres', 'postgresql-client-16', False), ('named', 'bind9', True), ('named', 'bind9-libs', False),
                                ('smbd', 'samba', True), ('smbd', 'samba-common', False), ('apache2', 'apache2', True), ('nginx', 'nginx', True), ('master', 'postfix', True)):
            with self.subTest(pkg=pkg):
                self.assertEqual(bool(ai_patch.ports_of(pkg, {proc: [1]})), want)


class TestStatesOn5x(unittest.TestCase):
    """5.x keeps the agent of a state document under wazuh.agent; with the 4.x names the plan was always empty there."""

    def test_names_but_no_values(self):
        body = {'query': {'bool': {'filter': [{'term': {'agent.name': 'agent.name'}}, {'exists': {'field': 'agent.id'}}],
                                   'must': [{'query_string': {'query': 'agent.name:web AND package.name:"agent.id 1" AND wazuh.agent.id:1'}}]}},
                'aggs': {'g': {'composite': {'sources': [{'a': {'terms': {'field': 'agent.id'}}}]}}, 't': {'top_hits': {'_source': ['agent.name', 'package.name']}}},
                'sort': [{'agent.name': 'asc'}]}
        out = ai_v5.states_body(body)
        self.assertEqual(out['query']['bool']['filter'], [{'term': {'wazuh.agent.name': 'agent.name'}}, {'exists': {'field': 'wazuh.agent.id'}}])
        self.assertEqual(out['query']['bool']['must'][0]['query_string']['query'], 'wazuh.agent.name:web AND package.name:"agent.id 1" AND wazuh.agent.id:1')
        self.assertEqual(out['aggs']['g']['composite']['sources'][0]['a']['terms']['field'], 'wazuh.agent.id')
        self.assertEqual(out['aggs']['t']['top_hits']['_source'], ['wazuh.agent.name', 'package.name'])
        self.assertEqual(out['sort'], [{'wazuh.agent.name': 'asc'}])
        self.assertIn('agent.name', body['query']['bool']['filter'][0]['term'])       # the caller's body is not touched

    def test_documents_come_back_with_agent(self):
        d = {'hits': {'hits': [{'_source': {'wazuh': {'agent': {'id': '001'}}}}]}, 'aggregations': {'g': {'buckets': [{'top': {'hits': {'hits': [{'_source': {'wazuh': {'agent': {'name': 'web'}}}}]}}}]}}}
        ai_v5.states_response(d)
        self.assertEqual(d['hits']['hits'][0]['_source']['agent'], {'id': '001'})
        self.assertEqual(d['aggregations']['g']['buckets'][0]['top']['hits']['hits'][0]['_source']['agent'], {'name': 'web'})


class TestPatchRoutes(RouteBase):
    def test_settings_are_checked(self):
        self.assertEqual(self.post('/api/ai/patch/settings', {'exposed': ['revproxy', 'bad name;']}).status_code, 400)
        self.assertEqual(self.post('/api/ai/patch/settings', {'exposed': [], 'sla': {'1': 0}}).status_code, 400)
        self.assertEqual(self.post('/api/ai/patch/settings', {'exposed': [], 'sla': {'7': 3}}).status_code, 400)
        r = self.post('/api/ai/patch/settings', {'exposed': 'revproxy, mail1\ndmz', 'sla': {'1': 3}})
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
        s = ai_store.load_settings()
        self.assertEqual(s['patch_exposed'], ['revproxy', 'mail1', 'dmz'])
        self.assertEqual(ai_patch.sla(s)['1'], 3)

    def test_view_without_indexer_says_so(self):
        r = self.client.get('/api/ai/patch')
        self.assertEqual(r.status_code, 200)
        self.assertFalse(r.get_json()['indexer'])
        self.assertEqual(self.post('/api/ai/patch/refresh', {}).status_code, 400)

    def test_needs_a_session(self):
        with self.client.session_transaction() as sess:
            sess.clear()
        self.assertIn(self.client.get('/api/ai/patch').status_code, (302, 401))


if __name__ == '__main__':
    unittest.main()
