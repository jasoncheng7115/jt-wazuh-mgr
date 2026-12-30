"""Unusual behaviour, attack paths and threat hunting (v1.69.0). The program finds them; a model only proposes ideas
and tests a person's hypothesis. The queries run on the small search engine of the browser tests, on 4.x alerts and
on the 5.x findings and events they correspond to."""
import json
import time
import unittest
from unittest import mock

from test_soc import DAY, Index, engine  # noqa: E402  (test_soc puts the paths in place)
from lib import (ai_auto, ai_behavior, ai_chain, ai_hunt, ai_indexer, ai_investigate, ai_llm, ai_logins,  # noqa: E402
                 ai_risk, ai_store, ai_tools)
from test_ai import RouteBase  # noqa: E402

WEB, DB, FILES, QUIET = ('001', 'web-01'), ('002', 'db-01'), ('005', 'file-01'), ('009', 'quiet')


class Site(Index):
    """Logins and sudo go to the 5.x events, everything goes to the alerts; host addresses are in the inventory."""

    def setUp(self):
        super().setUp()
        for a in self.patches():
            a.start()
            self.addCleanup(a.stop)
        self.nets = [('web-01', '10.0.1.11'), ('db-01', '10.0.1.12'), ('file-01', '10.0.1.15'), ('web-01', '172.17.0.1'), ('db-01', '172.17.0.1'),  # preflight:allow-example (docker default bridge)
                     ('web-01', '127.0.0.1'), ('web-01', 'fe80::1')]

    def patches(self):
        plain = ai_indexer.search

        def search(index, body, *a, **k):
            if index.startswith('wazuh-states-inventory-networks'):
                rows = [engine.network(n, ip, self.five) for n, ip in self.nets]
                return {'hits': {}, 'aggregations': engine.aggregate(rows, body.get('aggs'))}
            return plain(index, body, *a, **k)
        return [mock.patch.object(ai_indexer, 'search', search),
                mock.patch.object(ai_indexer, 'count', lambda index, q=None: search(index, {'size': 0, 'query': q})['hits']['total']['value'])]

    def login(self, host, user, ip, minutes, ok=True, country='', n=1):
        for i in range(n):
            self.keep(engine.login(host, user, ip, minutes + i * 0.01, ok, country))

    def sudo(self, host, user, command, minutes):
        self.keep(engine.alert(5402, 3, 'Successful sudo to ROOT executed.', host, minutes, ('syslog', 'sudo'), data={'srcuser': user, 'command': command}))

    def keep(self, a):
        self.alerts.append(a)
        self.events.append(engine.as_event(a))

    def step(self, rule, level, host, minutes, tactic='Persistence', tech='T1543', src='', n=1, groups=('local',)):
        for i in range(n):
            a = engine.alert(rule, level, 'Rule %s' % rule, host, minutes + i * 0.01, groups, data={'srcip': src} if src else {})
            a['rule']['mitre'] = {'id': [tech], 'technique': ['x'], 'tactic': [tactic]} if tactic else {}
            self.alerts.append(a)

    def daily(self, *args, days=range(2, 15), **kw):
        for d in days:
            self.login(*args, d * DAY + 60, **kw)

    def codes(self, name, kind='account'):
        r = next((r for r in ai_behavior.compute({})['rows'] if (r['kind'], r['name']) == (kind, name)), None)
        return {f['code']: f for f in r['findings']} if r else {}


class TestBehavior(Site):
    def test_what_an_account_always_does_is_no_finding(self):
        self.history()
        self.daily(WEB, 'alice', '203.0.113.10', country='Taiwan')
        self.login(WEB, 'alice', '203.0.113.10', 60, country='Taiwan')
        self.assertEqual(ai_behavior.compute({})['rows'], [])

    def test_a_new_country_network_host_and_source(self):
        self.history()
        self.daily(WEB, 'alice', '203.0.113.10', country='Taiwan')
        self.daily(WEB, 'bob', '203.0.113.10', country='Taiwan')
        self.daily(WEB, 'carol', '10.0.1.15')
        self.login(WEB, 'alice', '198.51.100.7', 60, country='Atlantis')
        self.login(DB, 'bob', '198.51.100.7', 60, country='Taiwan')
        self.login(WEB, 'carol', '10.0.1.99', 60)
        a, b, c = self.codes('alice'), self.codes('bob'), self.codes('carol')
        self.assertEqual((a['new_country']['values'], a['new_country']['usual']), (['Atlantis'], 'Taiwan'))
        self.assertNotIn('new_network', a)                      # the country says it already
        self.assertEqual(set(b), {'new_network', 'new_host'})
        self.assertEqual((b['new_host']['values'], b['new_host']['usual']), (['db-01'], 'web-01'))
        self.assertEqual((set(c), c['new_source']['values']), ({'new_source'}, ['10.0.1.99']))
        for f in a.values():
            self.assertIn('alice', f['query'])

    def test_sessions_a_program_opens_are_no_logins(self):
        self.history()
        self.daily(WEB, 'alice', '10.0.1.15')
        self.login(DB, 'alice', '127.0.0.1', 60)
        self.assertEqual(self.codes('alice'), {})

    def test_an_hour_never_used_and_an_account_that_comes_back(self):
        self.history()
        now = time.time()
        for d in range(2, 15):
            self.login(WEB, 'alice', '10.0.1.15', d * DAY + 13 * 60)
        self.login(WEB, 'alice', '10.0.1.15', 60)               # twelve hours from the usual one
        self.login(WEB, 'ghost', '10.0.1.15', 60)
        a = self.codes('alice')
        self.assertEqual(set(a), {'odd_hour'})
        self.assertEqual(a['odd_hour']['values'], [time.strftime('%H:00', time.localtime(now - 3600))])
        self.assertEqual(set(self.codes('ghost')), {'returned'})

    def test_far_more_hosts_and_failures_than_ever(self):
        self.history()
        for d in range(2, 15):
            self.login(WEB, 'alice', '10.0.1.99', d * DAY + 60)
            self.login(WEB, 'alice', '10.0.1.99', d * DAY + 60, ok=False, n=2)
        for i in range(8):
            self.login(('0%d' % (20 + i), 'host-%d' % i), 'alice', '10.0.1.99', 60)
        self.login(WEB, 'alice', '10.0.1.99', 60, ok=False, n=30)
        a = self.codes('alice')
        self.assertEqual(a['many_hosts']['count'], 8)
        self.assertNotIn('new_host', a)
        self.assertEqual((a['many_failures']['values'], a['many_failures']['usual']), (['30'], '2'))
        self.assertIn('many_hosts', self.codes('10.0.1.99', 'address'))

    def test_a_program_run_with_sudo_for_the_first_time(self):
        self.history()
        for d in range(2, 15):
            self.sudo(WEB, 'alice', '/usr/bin/apt update', d * DAY)
        self.sudo(WEB, 'alice', '/usr/bin/apt install x', 50)
        self.assertEqual(self.codes('alice'), {})
        self.sudo(WEB, 'alice', 'LANG=C /usr/bin/nmap -sS 10.0.1.0/24', 40)
        self.assertEqual(self.codes('alice')['new_program']['values'], ['nmap'])

    def read(self, user, name, minutes, host=FILES):
        kw = dict(data={'dstuser': user}, syscheck={'path': name}) if self.five else dict(data={'audit': {'auid': user, 'file': {'name': name}}})
        self.alerts.append(engine.alert(133800, 3, 'read', host, minutes, ('jt_file_read',), **kw))

    def test_confidential_files_copied_a_few_at_a_time(self):
        self.history()
        uid = 'alice' if self.five else '1001'
        who = 'alice' if self.five else 'uid 1001 (file-01)'
        for d in range(7):
            for i in range(12):
                self.read(uid, '/srv/hr/%d-%d' % (d, i), d * DAY + 60 + i)
                self.read('unset' if self.five else '4294967295', '/srv/hr/%d-%d' % (d, i), d * DAY + 60 + i)      # a service, nobody logged in
                self.read('bob' if self.five else '1002', '/srv/hr/plan-%d' % i, d * DAY + 60 + i)              # the same dozen files every day
        for i in range(10):
            self.read(uid, '/srv/hr/old-%d' % i, 9 * DAY + i)
        f = self.codes(who)['many_files']
        self.assertEqual((f['values'], f['usual']), (['84'], '10'))
        self.assertIn(uid, f['query'])
        self.assertEqual([r['name'] for r in ai_behavior.compute({})['rows'] if any(x['code'] == 'many_files' for x in r['findings'])], [who])
        for i in range(30):                                     # as many in the week before: that is the job
            self.read(uid, '/srv/hr/older-%d' % i, 10 * DAY + i)
        self.assertEqual(self.codes(who), {})

    def test_too_few_days_say_nothing(self):
        self.history(3)
        self.login(WEB, 'alice', '10.0.1.15', 60)
        self.assertEqual(ai_behavior.compute({}), {'rows': [], 'learning': True})

    def test_normal_is_not_shown_until_the_days_are_over(self):
        self.history()
        self.daily(WEB, 'alice', '10.0.1.15')
        self.login(DB, 'alice', '10.0.1.15', 60)
        ai_behavior.refresh({})
        self.assertEqual([r['name'] for r in ai_behavior.view()['rows']], ['alice'])
        ai_behavior.set_normal('account', 'alice', 'new_host', 'db-01', 30, 'me', 'moved')
        ai_behavior.refresh({})
        v = ai_behavior.view()
        self.assertEqual((v['rows'], v['normal'][0]['value'], v['normal'][0]['by']), ([], 'db-01', 'me'))
        self.login(FILES, 'alice', '10.0.1.15', 50)             # another host is not covered
        ai_behavior.refresh({}, time.time() + 1)
        self.assertEqual(ai_behavior.view()['rows'][0]['findings'][0]['values'], ['file-01'])
        ai_behavior.set_normal('account', 'alice', 'new_host', 'db-01', 0, 'me', '')
        self.assertEqual(ai_behavior.view()['normal'], [])
        for bad in (('x', 'a', 'new_host', ''), ('account', '', 'new_host', ''), ('account', 'a', 'x', '')):
            with self.assertRaises(ai_behavior.BehaviorError):
                ai_behavior.set_normal(*bad, 1, 'me', '')

    def test_it_raises_the_risk_of_the_account_and_of_the_host_behind_an_address(self):
        self.history()
        self.step(100, 12, WEB, 60)
        plain = next(r for r in ai_risk.compute({}) if r['name'] == 'web-01')['score']
        with mock.patch.object(ai_behavior, 'scores', lambda: {('address', '10.0.1.11'): 40.0}):
            r = next(r for r in ai_risk.compute({}) if r['name'] == 'web-01')
        self.assertGreater(r['score'], plain)
        self.assertIn({'code': 'unusual', 'value': '40'}, r['context'])


class TestBehavior5(TestBehavior):
    five = True


class TestLogins(Site):
    def test_an_address_of_several_hosts_names_none(self):
        self.assertEqual(ai_logins.host_addresses(), {'10.0.1.11': 'web-01', '10.0.1.12': 'db-01', '10.0.1.15': 'file-01'})

    def test_addresses(self):
        self.assertTrue(ai_logins.is_internal('10.0.2.3'))
        self.assertFalse(ai_logins.is_internal('127.0.0.1'))
        self.assertFalse(ai_logins.is_internal('8.8.8.8'))
        self.assertTrue(ai_logins.is_public('8.8.8.8'))
        self.assertFalse(ai_logins.is_public('nonsense'))

    def test_a_value_cannot_leave_its_quotes(self):
        self.assertEqual(ai_logins.quoted('a" OR *:* \\'), '"a\\" OR *:* \\\\"')


class TestLogins5(TestLogins):
    five = True


class TestChain(Site):
    def paths(self):
        return ai_chain.paths(ai_chain.collect({}))

    def story(self):
        self.history()
        self.step(1001, 12, WEB, 300)
        self.login(DB, 'deploy', '10.0.1.11', 280)
        self.step(1002, 12, DB, 270, 'Credential Access', 'T1003')

    def test_an_unusual_login_connects_two_hosts(self):
        self.story()
        (p,) = self.paths()
        self.assertEqual([h['name'] for h in p['hosts']], ['web-01', 'db-01'])
        self.assertEqual([s['kind'] for s in p['steps']], ['alert', 'link', 'alert'])
        self.assertEqual((p['steps'][1]['from'], p['steps'][1]['account']), ('web-01', 'deploy'))
        self.assertEqual(p['stages'], ['Persistence', 'Credential Access', 'Lateral Movement'])

    def test_a_usual_way_connects_nothing(self):
        self.story()
        self.daily(DB, 'deploy', '10.0.1.11')
        self.assertEqual(self.paths(), [])

    def test_time_only_runs_forward(self):
        self.history()
        self.step(1001, 12, WEB, 300)
        self.login(DB, 'deploy', '10.0.1.11', 600)              # before the first step on web-01
        self.step(1002, 12, DB, 590, 'Credential Access', 'T1003')
        self.assertEqual(self.paths(), [])

    def test_routine_alerts_are_no_steps(self):
        self.story()
        for d in range(3, 15):
            self.step(1002, 12, DB, d * DAY, 'Credential Access', 'T1003')
        self.assertEqual(self.paths(), [])

    def test_what_fires_everywhere_is_no_step(self):
        self.story()
        for i in range(6):
            self.step(1002, 12, ('0%d' % (30 + i), 'other-%d' % i), 200, 'Credential Access', 'T1003')
        self.assertEqual(self.paths(), [])

    def test_the_monitoring_itself_is_no_step(self):
        self.history()
        for k, t in enumerate(('Persistence', 'Execution', 'Impact')):
            self.step(1010 + k, 12, WEB, 100 + k, t, groups=('jt_wazuh_health',))
        self.assertEqual(self.paths(), [])

    def test_three_stages_on_one_host_are_a_path_and_two_are_not(self):
        self.history()
        self.step(1, 10, WEB, 100, 'Execution')
        self.step(2, 10, WEB, 90, 'Persistence')
        self.assertEqual(self.paths(), [])
        self.step(3, 10, WEB, 80, 'Exfiltration')
        self.assertEqual(len(self.paths()), 1)

    def test_an_entry_from_outside_needs_an_account_that_is_not_seen_there(self):
        self.history()
        self.daily(WEB, 'alice', '203.0.113.10', country='Taiwan')
        self.step(1, 12, WEB, 100, 'Persistence')
        self.login(WEB, 'alice', '203.0.113.99', 110, country='Taiwan')
        self.assertEqual(self.paths(), [])                      # another address of the same country
        self.login(WEB, 'alice', '198.51.100.7', 110, country='Atlantis')
        (p,) = self.paths()
        self.assertTrue(p['outside'])
        self.assertEqual(p['steps'][0]['kind'], 'entry')

    def test_one_outside_source_links_the_hosts_it_hit(self):
        self.history()
        self.step(1, 12, WEB, 100, 'Execution', src='198.51.100.7')
        self.step(2, 12, DB, 90, 'Persistence', src='198.51.100.7')
        (p,) = self.paths()
        self.assertEqual([s.get('how') for s in p['steps']], [None, 'source', None])

    def test_too_few_days_connect_nothing(self):
        self.story()
        self.alerts = [a for a in self.alerts if a['agent']['name'] != 'quiet']
        self.assertEqual(self.paths(), [])

    def test_a_path_keeps_its_number_and_comes_back_when_it_grows(self):
        self.story()
        self.assertEqual(len(ai_chain.refresh({})['new_ids']), 1)
        (p,) = ai_chain.view()['rows']
        ai_chain.dismiss(p['id'], True, 'me', 'planned work')
        self.assertEqual(ai_chain.refresh({}, time.time() + 1)['new_ids'], [])
        (q,) = ai_chain.view()['rows']
        self.assertEqual((q['id'], bool(q['dismissed']), q['reason']), (p['id'], True, 'planned work'))
        self.login(FILES, 'deploy', '10.0.1.12', 200)
        self.step(1003, 12, FILES, 190, 'Exfiltration', 'T1048')
        self.assertEqual(ai_chain.refresh({}, time.time() + 2)['new_ids'], [p['id']])
        (q,) = ai_chain.view()['rows']
        self.assertEqual((q['id'], q['dismissed'], len(q['hosts'])), (p['id'], None, 3))
        with self.assertRaises(ai_chain.ChainError):
            ai_chain.dismiss(999, True, 'me')
        self.assertIn('web-01 -> db-01', ai_chain.text_of(q))

    def test_a_trace_follows_usual_ways_too(self):
        self.story()
        self.daily(DB, 'deploy', '10.0.1.11')
        t = ai_chain.trace('host', 'WEB-01', settings={})
        self.assertEqual([h['name'] for h in t['paths'][0]['hosts']], ['web-01', 'db-01'])
        self.assertTrue(next(s for s in t['paths'][0]['steps'] if s['kind'] == 'link')['routine'])
        self.assertEqual([h['name'] for h in ai_chain.trace('address', '10.0.1.11', settings={})['paths'][0]['hosts']], ['web-01', 'db-01'])
        self.assertEqual(ai_chain.trace('account', 'deploy', settings={})['paths'][0]['hosts'][0]['name'], 'db-01')
        self.assertEqual(ai_chain.trace('account', 'nobody-here', settings={})['paths'], [])
        for bad in (('x', 'y', 48), ('host', '', 48), ('host', 'web-01', 5), ('host', 'no-such-host', 48)):
            with self.assertRaises(ai_chain.ChainError):
                ai_chain.trace(*bad, settings={})


class TestChain5(TestChain):
    five = True


class TestHunts(Site):
    def hunt(self, hid):
        return ai_hunt.run_one(next(h for h in ai_hunt.library() if h['id'] == hid), time.time())

    def test_the_library_is_sound(self):
        ids = [h['id'] for h in ai_hunt.library()]
        self.assertEqual(len(ids), len(set(ids)))
        for h in ai_hunt.library():
            self.assertIn(h['mode'], ai_hunt.MODES)
            self.assertTrue(not h['needs'] or h['needs'] in ai_hunt.NEEDS)
            engine.QueryString(h['query'], 'OR').test({})       # it can be read
            for t in h['techniques']:
                self.assertRegex(t, r'^T\d{4}(\.\d{3})?$')

    def test_new_on_the_host_and_not_what_it_always_has(self):
        for d in range(2, 15):
            self.step(1003, 10, WEB, d * DAY, 'Credential Access', 'T1003.001')
        self.step(1003, 10, WEB, 60, 'Credential Access', 'T1003.001')
        self.assertEqual(self.hunt('credentials')['state'], 'nothing')
        self.step(1003, 10, DB, 60, 'Credential Access', 'T1003.001', n=3)
        r = self.hunt('credentials')
        self.assertEqual([(x['host'], x['count'], x['rule_id']) for x in r['hits']], [('db-01', 3, '1003')])

    def test_rare_means_nowhere_before_and_on_few_hosts(self):
        self.step(1007, 10, WEB, 60)
        self.step(1008, 10, WEB, 60)
        self.step(1008, 10, DB, 3 * DAY)                            # another host had it
        for i in range(3):
            self.step(1009, 10, ('0%d' % (30 + i), 'other-%d' % i), 60)
        self.assertEqual([x['value'] for x in self.hunt('rare')['hits']], ['1007'])

    def test_missing_records_are_said_and_not_called_nothing(self):
        self.assertEqual(self.hunt('office')['state'], 'no_data')
        win = {'win': {'system': {'eventID': '1'}, 'eventdata': {'image': 'C:\\\\Windows\\\\cmd.exe', 'parentImage': 'C:\\\\Office\\\\WINWORD.EXE'}}}
        a = engine.alert(61603, 5, 'Process created', ('004', 'dc-01'), 60, ('sysmon_event1',), data=win)
        self.alerts.append(a)
        self.events.append({'@timestamp': a['timestamp'], 'event': {'code': '1'}, 'wazuh': {'agent': {'name': 'dc-01'}}})
        r = self.hunt('office')
        self.assertEqual((r['state'], r['hits'][0]['host']), ('found', 'dc-01'))

    def test_a_guessed_password(self):
        a = engine.alert(40112, 12, 'Failures, then a success', WEB, 60)
        a['rule']['mitre'] = {'id': ['T1078', 'T1110'], 'tactic': []}
        self.alerts.append(a)
        self.assertEqual(self.hunt('guessed')['state'], 'found')

    def test_a_run_a_checked_hit_and_the_next_run(self):
        self.step(1003, 10, DB, 60, 'Credential Access', 'T1003')
        self.assertGreater(ai_hunt.run()['new'], 0)
        h = next(h for h in ai_hunt.view()['hunts'] if h['id'] == 'credentials')
        self.assertEqual((h['open'], h['new'], h['hits'][0]['new']), (1, 1, True))
        ai_hunt.check('credentials', 'db-01', h['hits'][0]['value'], True, 'me', 'known')
        self.assertEqual(ai_hunt.run('credentials', time.time() + 1)['new'], 0)
        h = next(h for h in ai_hunt.view()['hunts'] if h['id'] == 'credentials')
        self.assertEqual((h['open'], h['new'], h['hits'][0]['by']), (0, 0, 'me'))
        with self.assertRaises(ai_hunt.HuntError):
            ai_hunt.check('credentials', 'x', 'y', True, 'me')
        with self.assertRaises(ai_hunt.HuntError):
            ai_hunt.run('no-such-hunt')

    def test_one_that_fails_does_not_stop_the_others(self):
        real = ai_hunt.run_one

        def one(h, now):
            if h['id'] == 'logs':
                raise ai_indexer.IndexerError('shard gone')
            return real(h, now)
        with mock.patch.object(ai_hunt, 'run_one', one):
            ai_hunt.run()
        state = {h['id']: (h['state'], h['error']) for h in ai_hunt.view()['hunts']}
        self.assertEqual(state['logs'], ('error', 'shard gone'))
        self.assertEqual(state['persistence'][0], 'nothing')

    def test_ideas_are_read_strictly(self):
        text = 'Here: {"ideas": [{"hypothesis": " a  b ", "why": 1, "technique": "T1078; x"}, {"why": "x"}, 5]}'
        self.assertEqual(ai_hunt.parse_ideas(text), [{'hypothesis': 'a b', 'why': '1', 'look_for': '', 'technique': ''}])
        for bad in ('', 'no json', '[1]', '{"ideas": 5}', '{"ideas": '):
            self.assertEqual(ai_hunt.parse_ideas(bad), [])

    def test_the_model_gets_no_addresses_and_no_accounts(self):
        self.login(WEB, 'alice', '10.0.1.15', 60)
        facts = json.dumps(ai_hunt.site_facts())
        self.assertNotIn('alice', facts)
        self.assertNotIn('10.0.1.15', facts)
        self.assertNotIn('web-01', facts)


class TestHunts5(TestHunts):
    five = True


class TestBackgroundAndTools(Site):
    class Ctx:
        settings = {}

    def tool(self, name, args):
        out = ai_tools.BY_NAME[name].fn(args, self.Ctx(), [])
        json.dumps(out)
        return out

    def test_the_background_keeps_all_three_fresh(self):
        self.history()
        done = ai_auto.soc_refresh(None)
        for name in ('behavior', 'paths', 'hunts', 'risk'):
            self.assertIn(name, done)
        self.assertEqual([x for x in ai_auto.soc_refresh(None) if x != 'gaps'], [])

    def test_one_that_fails_does_not_stop_the_scores(self):
        self.history()
        with mock.patch.object(ai_chain, 'refresh', side_effect=RuntimeError('x')), self.assertLogs('jtwm.ai.auto', 'WARNING'):
            self.assertIn('risk', ai_auto.soc_refresh(None))

    def test_the_chat_tools_read_the_stored_results(self):
        for name in ('unusual_behavior', 'attack_paths', 'hunt_results'):
            with self.assertRaises(ai_tools.ToolError):
                self.tool(name, {})
        for a in engine.soc_story():
            self.keep(a) if a.get('data', {}).get('dstuser') or a.get('data', {}).get('command') else self.alerts.append(a)
        self.history()
        ai_behavior.refresh({})
        ai_chain.refresh({})
        ai_hunt.run()
        self.assertEqual(self.tool('unusual_behavior', {'name': 'DEPLOY'})['rows'][0]['name'], 'deploy')
        self.assertEqual(self.tool('attack_paths', {})['paths'][0]['hosts_in_order'], ['web-01', 'db-01'])
        self.assertEqual(self.tool('attack_paths', {'trace': 'web-01', 'kind': 'host'})['paths'][0]['hosts_in_order'], ['web-01', 'db-01'])
        self.assertTrue(self.tool('hunt_results', {'hunt': 'exfiltration'})['hunts'][0]['hits'])
        for bad in ({'trace': 'x'}, {'trace': 'x', 'kind': 'host'}):
            with self.assertRaises(ai_tools.ToolError):
                self.tool('attack_paths', bad)


class TestRoutes(RouteBase):
    def call(self, method, path, body=None):
        r = self.client.open(path, method=method, data=json.dumps(body or {}), content_type='application/json', headers={'X-Requested-With': 'XMLHttpRequest'})
        return r.status_code, r.get_json()

    def test_without_an_indexer_they_say_so(self):
        with mock.patch.object(ai_indexer, 'load_conn', return_value=None):
            for path, again, code in (('/api/soc/behavior', '/refresh', 400), ('/api/soc/paths', '/refresh', 400), ('/api/soc/hunts', '/run', 409)):
                status, d = self.call('GET', path)
                self.assertEqual((status, d['indexer']), (200, False), path)
                self.assertEqual(self.call('POST', path + again)[0], code, path)
            self.assertEqual(self.call('POST', '/api/soc/paths/trace', {'kind': 'host', 'value': 'x'})[0], 400)

    def test_input_is_checked(self):
        for days in (None, 'x', -1, 366, True):
            self.assertEqual(self.call('POST', '/api/soc/behavior/normal', {'kind': 'account', 'name': 'a', 'code': 'new_host', 'days': days})[0], 400)
        self.assertEqual(self.call('POST', '/api/soc/behavior/normal', {'kind': 'x', 'name': 'a', 'code': 'new_host', 'days': 3})[0], 400)
        for cid in ('x', '9', '9' * 20):
            self.assertEqual(self.call('POST', '/api/soc/paths/%s/dismiss' % cid, {})[0], 404)
        self.assertEqual(self.call('POST', '/api/soc/hunts/check', {'hunt': 'x'})[0], 404)
        self.assertEqual(self.call('GET', '/api/soc/hunts/own/7')[0], 404)
        self.assertEqual(self.call('POST', '/api/soc/paths/1/case')[0], 409)            # AI off
        self.assertEqual(self.call('POST', '/api/soc/hunts/own', {'hypothesis': 'x' * 20})[0], 409)

    def on(self, **kw):
        s = ai_store.load_settings()
        s.update(enabled=True, chat_enabled=True, llm_servers=[{'name': 'A', 'url': 'http://127.0.0.1:1/v1', 'model': 'm'}], **kw)
        ai_store.save_settings(s)

    def test_a_hunt_from_a_hypothesis(self):
        self.on()
        self.assertEqual(self.call('POST', '/api/soc/hunts/own', {'hypothesis': 'short'})[0], 400)
        seen = {}

        def chat(server, ctx, history, question, lang, emit, **kw):
            seen.update(question=question, rules=kw['extra_rules'])
            return {'answer': '## Result' + chr(10) + 'nothing found', 'calls': [], 'tokens': 5, 'checks': []}
        verdict = json.dumps({'verdict': 'benign', 'confidence': 'medium', 'summary': 's', 'key_findings': [], 'recommended_actions': [],
                              'false_positive_notes': '', 'proposed_responses': []})
        with mock.patch.object(ai_investigate.ai_chat, 'run_chat', chat), \
                mock.patch.object(ai_llm, 'chat', return_value=ai_llm.Reply(content=verdict, tokens=3)):
            code, d = self.call('POST', '/api/soc/hunts/own', {'hypothesis': 'A service account logs in from workstations'})
            self.assertEqual(code, 200, d)
            for _ in range(100):
                inv = self.call('GET', '/api/soc/hunts/own/%d' % d['id'])[1]['investigation']
                if inv['status'] != 'running':
                    break
                time.sleep(0.05)
        self.assertEqual((inv['status'], inv['verdict'], inv['question']), ('done', 'benign', 'A service account logs in from workstations'))
        self.assertIn('THREAT HUNT', seen['rules'])
        self.assertIn('service account', seen['question'])
        self.assertEqual(ai_investigate.hunts()[0]['id'], d['id'])
        self.assertEqual(ai_investigate.for_case(1), [])

    def test_ideas(self):
        self.on()
        idea = json.dumps({'ideas': [{'hypothesis': 'h h h', 'why': 'w', 'look_for': 'l', 'technique': 'T1078'}]})
        with mock.patch.object(ai_hunt, 'site_facts', return_value={'x': 1}), mock.patch.object(ai_llm, 'chat', return_value=ai_llm.Reply(content=idea, tokens=3)) as c:
            code, d = self.call('POST', '/api/soc/hunts/ideas', {'lang': 'en'})
        self.assertEqual((code, d['ideas']['ideas'][0]['technique']), (200, 'T1078'))
        self.assertEqual(c.call_args.kwargs['response_format']['json_schema']['name'], 'hunt_ideas')
        with mock.patch.object(ai_hunt, 'site_facts', return_value={'x': 1}), mock.patch.object(ai_llm, 'chat', return_value=ai_llm.Reply(content='no', tokens=3)):
            self.assertEqual(self.call('POST', '/api/soc/hunts/ideas', {})[0], 502)

    def test_a_case_from_a_path(self):
        self.on()
        p = {'id': 4, 'level': 12, 'band': 'high', 'hosts': [{'name': 'web-01'}, {'name': 'db-01'}],
             'steps': [{'kind': 'entry', 'ts': 1.0, 'host': 'web-01', 'account': 'x', 'source': 'y'}]}
        with mock.patch.object(ai_chain, 'get', return_value=p):
            code, d = self.call('POST', '/api/soc/paths/4/case')
        self.assertEqual(code, 200, d)
        c = self.call('GET', '/api/ai/cases/%d' % d['id'])[1]
        self.assertIn('web-01 -> db-01', c['case']['title'])


if __name__ == '__main__':
    unittest.main()
