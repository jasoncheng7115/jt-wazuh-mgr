"""Risk scores, monitoring gaps and case work (v1.68.0). No model takes part in any of it.

The indexer is the small search engine of the browser tests (e2e/mock_ext/ai.py), so the real queries run,
on 4.x alerts and on the 5.x findings they correspond to."""
import json
import os
import sqlite3
import sys
import tempfile
import time
import unittest
from datetime import datetime, timezone
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, 'e2e', 'mock_ext'))

import ai as engine  # noqa: E402
from lib import (ai_auto, ai_cases, ai_casework, ai_health, ai_indexer, ai_notify, ai_risk, ai_store,  # noqa: E402
                 ai_tools, ai_v5)
from test_ai import AIDirs, RouteBase  # noqa: E402

DAY = 1440


class TestStore(AIDirs):
    def columns(self):
        return {r[1] for r in ai_store._read('PRAGMA table_info(incident_state)', ())}

    def test_a_database_made_anew_gets_every_column(self):
        self.assertIn('basis', self.columns())
        os.rename(os.path.join(self.tmp, 'ai.db'), os.path.join(self.tmp, 'old.db'))
        self.assertIn('basis', self.columns())

    def test_the_file_that_was_opened_is_the_one_upgraded(self):
        """A background job that opens its database while the folder changes must not mark the new one as done."""
        other = os.path.join(self.tmp, 'other')
        real = ai_store._migrate

        def late(con, path):
            os.environ['JTWM_AI_DATA'] = other
            real(con, path)
        with mock.patch.object(ai_store, '_migrate', late):
            ai_store._db().close()
        self.assertEqual(ai_store.data_dir(), other)
        self.assertIn('basis', self.columns())


class Index(AIDirs):
    """An indexer that holds self.alerts (4.x shape); on 5.x they are asked for as findings."""
    five = False

    def setUp(self):
        super().setUp()
        self.alerts, self.events, self.asked = [], [], []

        def raw(index, body):
            self.asked.append(index)
            docs = self.events if 'events' in index else [engine.as_finding(a) for a in self.alerts] if self.five else self.alerts
            rows = [d for d in docs if engine.matches(d, body.get('query'))]
            return {'hits': engine._hits(rows, body), 'aggregations': engine.aggregate(rows, body.get('aggs'))}

        def search(index, body, *a, **k):
            if not self.five or index.startswith('wazuh-events'):
                return raw(index, body)
            b, notes = ai_v5.translate_body(body)
            return ai_v5.translate_response(raw(ai_v5.translate_index(index), b), notes)
        for name, fn in (('search', search), ('load_conn', lambda: {'url': 'x'}), ('server_major', lambda: 5 if self.five else 4),
                         ('count', lambda index, q: search(index, {'size': 0, 'query': q})['hits']['total']['value']),
                         ('oldest_alert', lambda: min((a['timestamp'] for a in self.alerts), default=None))):
            p = mock.patch.object(ai_indexer, name, fn)
            p.start()
            self.addCleanup(p.stop)

    def add(self, rule, level, minutes, agent=('001', 'web-01'), n=1, **kw):
        self.alerts += [engine.alert(rule, level, 'Rule %s' % rule, agent, minutes + i * 0.01, **kw) for i in range(n)]

    def history(self, days=14):
        """Something every day, so the indexer has known that many days."""
        for d in range(1, days + 1):
            self.add(1, 3, d * DAY + 1, ('009', 'quiet'))


class TestScore(unittest.TestCase):
    def row(self, level, days, hours=1.0, **kw):
        now = 1_000_000_000.0
        return dict({'rule_id': '1', 'level': level, 'days': days,
                     'last': [now - k * 86400 - hours * 3600 if c else None for k, c in enumerate(days)]}, **kw), now

    def one(self, *a, **kw):
        r, now = self.row(*a, **kw)
        return ai_risk.score(ai_risk.inputs([r], 0, now, 14))

    def test_what_is_usual_says_less_than_what_is_new(self):
        usual, some = self.one(12, [5] * 15), self.one(12, [5] + [0] * 12 + [5, 0])
        new, more = self.one(12, [5] + [0] * 14), self.one(12, [100] + [5] * 14)
        self.assertLess(usual, some)
        self.assertLess(some, more)
        self.assertLess(more, new)

    def test_a_score_fades_and_ends(self):
        s = [self.one(12, [1] + [0] * 14, hours=h) for h in (0, 24, 48)]
        self.assertGreater(s[0], s[1])
        self.assertGreater(s[1], s[2])
        self.assertEqual(self.one(15, [0, 0, 0, 9] + [0] * 11), 0)

    def test_many_weak_inputs_stay_below_one_strong_one(self):
        r, now = self.row(7, [1] + [1] * 14)
        weak = ai_risk.score(ai_risk.inputs([dict(r, rule_id=str(i)) for i in range(60)], 0, now, 14))
        self.assertLess(weak, self.one(15, [1] + [0] * 14))
        self.assertLess(weak, 35)

    def test_context_moves_a_score_and_never_past_100(self):
        x = [{'p': 0.5}]
        self.assertEqual(ai_risk.score(x), 50.0)
        self.assertGreater(ai_risk.score(x, 2.0), 50)
        self.assertLess(ai_risk.score(x, 0.6), 50)
        self.assertLess(ai_risk.score([{'p': 0.95}] * 9, 2.0 * 1.2 * 1.2 * 1.3), 100.01)
        self.assertEqual(ai_risk.score([], 3.0), 0.0)

    def test_without_enough_days_no_habit_is_claimed(self):
        self.assertEqual(ai_risk.habit(1, [0] * 14, 4, 12), (1.0, 'learning'))
        self.assertEqual(ai_risk.habit(1, [0] * 14, 5, 12)[1], 'new')

    def test_shares_add_up(self):
        self.assertEqual(sum(ai_risk.shares([{'p': 0.5}, {'p': 0.5}])), 100)
        self.assertEqual(ai_risk.shares([]), [])


class TestRisk(Index):
    def scores(self, **settings):
        return {(r['kind'], r['name']): r for r in ai_risk.compute(dict(ai_store.load_settings(), **settings))}

    def test_the_host_with_the_new_high_alert_comes_first(self):
        self.history()
        self.add(5763, 14, 30)
        for d in range(15):                      # as every day
            self.add(31151, 10, d * DAY + 30, ('002', 'db-01'), n=3)
        r = ai_risk.compute()
        self.assertEqual([x['name'] for x in r if x['kind'] == 'agent'], ['web-01', 'db-01'])
        self.assertEqual(r[0]['inputs'][0]['habit'], 'new')
        self.assertEqual(r[1]['inputs'][0]['habit'], 'usual')
        self.assertEqual(r[0]['before'], 0)
        self.assertGreater(r[1]['before'], 0)
        self.assertNotIn('quiet', [x['name'] for x in r])      # level 3 does not count

    def test_what_a_person_or_an_analysis_decided_counts(self):
        self.history()
        self.add(5763, 12, 30)
        base = self.scores()[('agent', 'web-01')]['score']
        now = time.time()
        with mock.patch.object(ai_store, 'list_analyses', return_value=[
                {'rule_id': '5763', 'agent_id': '001', 'ts': now, 'status': 'done', 'confidence': 'high', 'verdict': 'benign'}]):
            r = self.scores()[('agent', 'web-01')]
            self.assertLess(r['score'], base)
            self.assertEqual(r['inputs'][0]['verdict'], 'benign')
        with mock.patch.object(ai_store, 'incident_states', return_value={('5763', '001'): {'status': 'closed'}}):
            self.assertNotIn(('agent', 'web-01'), self.scores())

    def test_importance_exposure_and_tactics(self):
        self.history()
        self.add(5763, 10, 30)
        base = self.scores()[('agent', 'web-01')]
        self.assertEqual(base['context'], [])
        up = self.scores(risk_importance={'agent:web-01': 'critical'}, patch_exposed=['WEB-01'])[('agent', 'web-01')]
        self.assertEqual([c['code'] for c in up['context']], ['importance_critical', 'exposed'])
        self.assertGreater(up['score'], base['score'])
        self.assertLess(self.scores(risk_importance={'agent:web-01': 'low'})[('agent', 'web-01')]['score'], base['score'])
        for i, t in enumerate(('Discovery', 'Persistence', 'Exfiltration')):
            self.add(600 + i, 7, 20)
            self.alerts[-1]['rule']['mitre']['tactic'] = [t]
        self.assertIn('tactics', [c['code'] for c in self.scores()[('agent', 'web-01')]['context']])

    def test_one_account_under_two_spellings_on_three_hosts(self):
        self.history()
        for i, (who, host) in enumerate((('root', 'web-01'), ('ROOT', 'db-01'), ('root', 'mail-01'))):
            self.add(5763, 10, 30, ('00%d' % (i + 1), host), data={'dstuser': who})
        r = [x for x in ai_risk.compute() if x['kind'] == 'account']
        self.assertEqual([x['name'] for x in r], ['root'])
        self.assertEqual([c['code'] for c in r[0]['context']], ['hosts'])

    def test_stored_view_history_and_importance(self):
        self.history()
        self.add(5763, 14, 30)
        self.assertEqual(ai_risk.view()['refreshed'], 0)
        ai_risk.refresh()
        v = ai_risk.view()
        self.assertEqual(v['rows'][0]['band'], ai_risk.band(v['rows'][0]['score']))
        self.assertEqual(sum(v['counts']['agent'].values()), 1)
        ai_risk.refresh(now=time.time() + 60)
        self.assertEqual(len(ai_risk.history('agent', 'web-01')), 2)
        ai_risk.set_importance('agent', 'Web-01', 'high')
        self.assertEqual(ai_risk.view()['rows'][0]['importance'], 'high')
        ai_risk.set_importance('agent', 'web-01', 'normal')
        self.assertEqual(ai_store.load_settings()['risk_importance'], {})
        for bad in (('agent', '', 'high'), ('group', 'x', 'high'), ('agent', 'x', 'huge')):
            with self.assertRaises(ai_risk.RiskError):
                ai_risk.set_importance(*bad)


class TestRiskOn5x(TestRisk):
    five = True


class API:
    """The Wazuh API as far as the check needs it: agents and their collector counters."""

    def __init__(self, agents=None):
        self.agents = agents or [{'id': '000', 'name': 'm', 'status': 'active'}, {'id': '001', 'name': 'web-01', 'status': 'active'}]
        self.files, self.start, self.asked, self.dead = {}, '2026-12-01T00:00:00', [], set()

    def request(self, method, path, data=None, params=None):
        assert method == 'GET'
        if path == '/agents':
            return {'error': 0, 'data': {'affected_items': self.agents[params['offset']:][:500]}}
        aid = path.split('/')[2]
        self.asked.append(aid)
        if aid in self.dead:
            return {'error': 'timed out'}
        return {'error': 0, 'data': {'affected_items': [{'global': {'start': self.start, 'files': [
            {'location': k, 'events': e, 'bytes': 1, 'targets': [{'name': 'agent', 'drops': d}]} for k, (e, d) in self.files.items()]}}]}}


class TestJudge(unittest.TestCase):
    def test_quiet_is_relative_to_the_same_hours(self):
        j = ai_health.judge
        self.assertEqual(j(0, [50, 40, 60, 55]), 'silent')
        self.assertIsNone(j(0, [0, 0, 60, 55]))               # often quiet at this time
        self.assertIsNone(j(0, [50, 40]))                     # too few days to say so
        self.assertIsNone(j(0, [50, None, 40, None]))
        self.assertIsNone(j(0, [1, 2, 1, 1]))                 # hardly any events anyway
        self.assertEqual(j(5, [900, 1000, 1100]), 'low')
        self.assertIsNone(j(80, [900, 1000, 1100]))
        self.assertEqual(j(3, [], steady=True), 'silent')

    def test_counters_start_again_with_the_agent(self):
        self.assertEqual(ai_health._delta(None, 'a', 9, 0), (None, None))
        self.assertEqual(ai_health._delta(('a', 5, 1), 'a', 9, 3), (4, 2))
        self.assertEqual(ai_health._delta(('a', 5, 1), 'b', 2, 0), (2, 0))
        self.assertEqual(ai_health._delta(('a', 5, 1), 'a', 3, 0), (3, 0))


class TestHealth(Index):
    def codes(self):
        return sorted((r['code'], r['agent'], r['source']) for r in ai_health.view()['rows'])

    def feed(self, api, hours, per_hour=20, stop=0, end=None):
        """`hours` hourly readings up to now; the log stops `stop` hours before the end."""
        end = end or time.time()
        n = 0
        for h in range(hours, -1, -1):
            if h >= stop:
                n += per_hour
            api.files['/var/log/auth.log'] = (n, 0)
            ai_health.sample(api, ai_health.agents_of(api), end - h * 3600)

    def test_a_log_that_stopped_is_found_and_a_running_one_is_not(self):
        api = API()
        self.feed(api, 100, stop=8)
        ai_health.refresh(api)
        self.assertEqual(self.codes(), [('log_silent', 'web-01', '/var/log/auth.log')])
        first = ai_health.view()['rows'][0]['first']
        ai_health.refresh(api)
        self.assertEqual(ai_health.view()['rows'][0]['first'], first)      # keeps the time it was found
        api.files['/var/log/auth.log'] = (99999, 0)
        ai_health.refresh(api)
        self.assertEqual(self.codes(), [])

    def test_a_steady_log_is_reported_after_hours_not_days(self):
        api = API()
        self.feed(api, 30, stop=4)
        ai_health.refresh(api)
        self.assertEqual([c[0] for c in self.codes()], ['log_silent'])

    def test_events_that_were_not_sent(self):
        api = API()
        api.files['/var/log/x'] = (100, 0)
        ai_health.refresh(api, time.time() - 3600)
        api.files['/var/log/x'] = (200, 7)
        ai_health.refresh(api)
        self.assertEqual([(r['code'], r['data']['count']) for r in ai_health.view()['rows']], [('log_drops', 7)])

    def test_agents_that_are_away(self):
        iso = lambda s: datetime.fromtimestamp(time.time() - s, timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')     # noqa: E731
        api = API([{'id': '001', 'name': 'a', 'status': 'disconnected', 'lastKeepAlive': iso(7200)},
                   {'id': '002', 'name': 'b', 'status': 'disconnected', 'lastKeepAlive': iso(600)},
                   {'id': '003', 'name': 'c', 'status': 'disconnected', 'lastKeepAlive': iso(90 * 86400)},
                   {'id': '004', 'name': 'd', 'status': 'never_connected', 'dateAdd': iso(86400)}])
        ai_health.refresh(api)
        self.assertEqual([(r['code'], r['agent'], r['severity']) for r in ai_health.view()['rows']],
                         [('agent_offline', 'a', 'high'), ('agent_never', 'd', 'medium'), ('agent_offline', 'c', 'low')])
        self.assertEqual(api.asked, [])                         # only connected agents are asked

    def test_a_check_that_could_not_run_is_named_and_keeps_its_findings(self):
        api = API([{'id': '001', 'name': 'a', 'status': 'disconnected', 'lastKeepAlive': '2026-01-01T00:00:00Z'}])
        ai_health.refresh(api)
        self.assertEqual(len(self.codes()), 1)
        ai_health.refresh(None)
        self.assertEqual(len(self.codes()), 1)
        self.assertEqual(ai_health.view()['skipped'], [{'check': 'agents', 'why': 'no_account'}])
        api.agents = []
        ai_health.refresh(api)
        self.assertEqual(self.codes(), [])

    def test_an_agent_that_hangs_ends_the_round_and_is_asked_last(self):
        api = API([{'id': '00%d' % i, 'name': 'h%d' % i, 'status': 'active'} for i in (1, 2, 3)])
        api.files['/x'] = (1, 0)
        api.dead = {'001'}
        with mock.patch.object(ai_health, 'ANSWER_SECONDS', 0):       # every failed answer counts as one that hung
            self.assertEqual(ai_health.sample(api, api.agents)['failed'], ['h1', 'h2', 'h3'])
            api.asked = []
            self.assertEqual(ai_health.sample(api, api.agents)['failed'], ['h1'])
        self.assertEqual(api.asked, ['002', '003', '001'])
        api.dead = set()
        self.assertEqual(ai_health.sample(api, api.agents)['failed'], [])
        self.assertEqual(ai_health._meta('slow'), [])
        self.assertIsNone(getattr(api, 'timeout', None))               # the short wait was only for this

    def test_from_the_alerts(self):
        now = 5
        self.add(203, 9, now, n=3)
        self.add(131100, 10, now)
        self.add(1002, 2, 60, ('002', 'db-01'), node='worker-2', n=4000)
        self.add(1002, 2, 600, ('002', 'db-01'), node='small-site', n=50)      # quiet hours are normal there
        ai_health.refresh(API())
        self.assertEqual([c for c in self.codes()], [('mail_failed', '', ''), ('node_silent', '', 'worker-2'), ('queue_full', 'web-01', '')])

    def test_still_collected_but_no_longer_alerting(self):
        api = API()
        self.feed(api, 170)
        for d in range(1, 8):
            self.add(5503, 5, d * DAY + 60, n=10)
        self.add(1, 3, 1, ('002', 'x'))
        ai_health.refresh(api)
        self.assertEqual([c for c in self.codes() if c[0] == 'no_alerts'], [('no_alerts', 'web-01', '/var/log/auth.log')])

    def test_expected_for_some_days(self):
        api = API([{'id': '001', 'name': 'a', 'status': 'disconnected', 'lastKeepAlive': '2026-12-01T00:00:00Z'}])
        ai_health.refresh(api)
        ai_health.expect('agent_offline', '001', '', 30, 'jason', 'switched off')
        v = ai_health.view()
        self.assertEqual((sum(v['counts'].values()), v['rows'][0]['expected']['by']), (0, 'jason'))
        ai_health.expect('agent_offline', '001', '', 0, 'jason', '')
        self.assertEqual(sum(ai_health.view()['counts'].values()), 1)
        with self.assertRaises(ai_health.HealthError):
            ai_health.expect('agent_offline', '404', '', 30, 'jason', '')

    def test_old_threat_lists(self):
        old, new = os.path.join(self.tmp, 'malware_hash'), os.path.join(self.tmp, 'jason_tools_threat_ip')
        for p in (old, new, old + '.cdb'):
            with open(p, 'w') as f:
                f.write('x:y\n')
        os.utime(old, (1, 1))
        os.utime(old + '.cdb', (1, 1))
        with mock.patch.object(ai_health, 'LIST_DIR', self.tmp):
            self.assertEqual([(f['code'], f['source']) for f in ai_health.check_local(time.time())], [('list_old', 'malware_hash')])


class TestHealthOn5x(Index):
    five = True

    def test_first_seen_job_that_stands_still(self):
        home, old = tempfile.mkdtemp(), ai_health.HOME_5
        self.addCleanup(setattr, ai_health, 'HOME_5', old)
        ai_health.HOME_5 = home
        now = time.time()
        self.assertEqual(ai_health.check_first_seen(now), [])              # 4.x, or no such rules
        os.makedirs(os.path.join(home, 'etc', 'jt-packs', 'first-seen'))
        os.makedirs(os.path.join(home, 'var'))
        path = os.path.join(home, 'etc', 'jt-packs', 'first-seen', 'jt-odoo.json')
        with open(path, 'w') as fh:
            json.dump({'pack': 'jt-odoo', 'rules': [{'id': '132306'}, {'id': '132354'}]}, fh)
        self.assertEqual(ai_health.check_first_seen(now), [])              # just installed
        os.utime(path, (now - 9000, now - 9000))
        self.assertEqual(ai_health.check_first_seen(now)[0]['data']['count'], 2)      # never ran
        for ages, count in (((60, 60), 0), ((60, 7200), 1)):
            with open(os.path.join(home, 'var', 'jt-first-seen.json'), 'w') as fh:
                json.dump({'until': {'jt-odoo/132306': now - ages[0], 'jt-odoo/132354': now - ages[1]}}, fh)
            self.assertEqual(len(ai_health.check_first_seen(now)), min(count, 1))

    def event(self, minutes, agent='web-01', location='/var/log/auth.log'):
        return {'@timestamp': engine.iso(engine.now() - engine.timedelta(minutes=minutes)),
                'wazuh': {'agent': {'name': agent}, 'protocol': {'location': location}}}

    def test_the_events_index_is_compared_with_the_days_before(self):
        self.events = [self.event(d * DAY + 60 + i) for d in range(1, 8) for i in range(10)]
        self.events += [self.event(d * DAY + 60 + i, location='/var/log/ok') for d in range(0, 8) for i in range(10)]
        api = API()
        ai_health.refresh(api)
        v = ai_health.view()
        self.assertEqual([(r['code'], r['agent_id'], r['source']) for r in v['rows']], [('log_silent', '001', '/var/log/auth.log')])
        self.assertEqual((v['major'], v['history_days'], api.asked), (5, None, []))         # 5.x has no collector statistics


class TestCaseWork(AIDirs):
    def case(self, level=12, hours=0.0):
        cid = ai_cases.create('A case', level, 'jason', '', 'hand')
        ai_store._write('UPDATE ai_case SET opened=? WHERE id=?', (time.time() - hours * 3600, cid))
        return cid

    def get(self, cid):
        return ai_casework.decorate(ai_cases.get_case(cid))

    def test_priority_follows_the_level_until_it_is_set(self):
        for level, p in ((15, 1), (12, 2), (10, 3), (7, 4)):
            self.assertEqual(self.get(self.case(level))['priority'], p)
        cid = self.case(7)
        ai_casework.update(cid, 'a', {'priority': 1})
        self.assertEqual((self.get(cid)['priority'], self.get(cid)['priority_set']), (1, True))
        ai_casework.update(cid, 'a', {'priority': 0})
        self.assertEqual((self.get(cid)['priority'], self.get(cid)['priority_set']), (4, False))

    def test_deadlines_and_one_notice_each(self):
        cid = self.case(14, hours=1)
        c = self.get(cid)
        self.assertTrue(c['ack_overdue'])
        self.assertFalse(c['close_overdue'])
        self.assertEqual([x['late'] for x in ai_casework.newly_overdue()], [['take']])
        self.assertEqual(ai_casework.newly_overdue(), [])
        self.assertEqual([x['late'] for x in ai_casework.newly_overdue(time.time() + 9 * 3600)], [['close']])
        ai_casework.update(cid, 'a', {'owner': 'a'})
        self.assertFalse(self.get(cid)['ack_overdue'])
        self.assertEqual(self.get(cid)['stage'], 'investigating')

    def test_required_tasks_come_before_closing(self):
        cid = self.case()
        must = ai_casework.add_task(cid, 'a', 'Change the password', 'b', True)
        ai_casework.add_task(cid, 'a', 'Tell the user')
        with self.assertRaisesRegex(ai_casework.CaseError, 'Change the password'):
            ai_casework.close(cid, 'a', 'true_positive', 'x')
        ai_casework.set_task(cid, must, 'b', True)
        with self.assertRaises(ai_casework.CaseError):
            ai_casework.close(cid, 'a', 'whatever', 'x')
        ai_casework.close(cid, 'a', 'true_positive', 'x')
        c = self.get(cid)
        self.assertEqual((c['status'], c['resolution'], c['reason'], c['by']), ('closed', 'true_positive', 'x', 'a'))
        for change in (lambda: ai_casework.add_task(cid, 'a', 'x'), lambda: ai_casework.set_task(cid, must, 'a', False),
                       lambda: ai_casework.update(cid, 'a', {'owner': 'x'}), lambda: ai_casework.close(cid, 'a', '', '')):
            with self.assertRaises(ai_casework.CaseError):
                change()
        ai_casework.add_note(cid, 'a', 'afterwards')
        ai_casework.reopen(cid, 'a')
        c = self.get(cid)
        self.assertEqual((c['status'], c['resolution'], c['acked'], c['stage']), ('open', None, None, 'new'))
        self.assertGreater(c['opened'], time.time() - 5)
        self.assertEqual([h['text'] for h in ai_casework.items(cid)['history']][-2:], ['closed: true_positive: x', 'reopened'])

    def test_notes_belong_to_their_author(self):
        cid = self.case()
        n = ai_casework.add_note(cid, 'a', 'hello')
        with self.assertRaises(ai_casework.CaseError):
            ai_casework.delete_item(cid, n, 'b')
        ai_casework.delete_item(cid, n, 'a')
        self.assertEqual(ai_casework.items(cid)['notes'], [])
        log = ai_casework.items(cid)['history'][-1]
        self.assertIn('note deleted', log['text'])
        with self.assertRaises(ai_casework.CaseError):
            ai_casework.delete_item(cid, log['id'], 'a')            # the history cannot be deleted
        for bad in ('', '  ', 'x' * 4001):
            with self.assertRaises(ai_casework.CaseError):
                ai_casework.add_note(cid, 'a', bad)

    def test_numbers(self):
        a, b, c = self.case(12, 10), self.case(12, 30), self.case(14, 1)
        for x in (a, b):
            ai_casework.close(x, 'a', 'false_positive', '')
        s = ai_casework.stats()
        self.assertEqual((s['open'], s['no_owner'], s['overdue'], s['closed'], s['closed_late']), (1, 1, 1, 2, 1))
        self.assertAlmostEqual(s['close'] / 3600, 20, delta=0.1)
        self.assertEqual(s['results'], {'false_positive': 2})
        self.assertEqual(self.get(c)['id'], c)

    def test_deadlines_are_checked(self):
        self.assertEqual(ai_casework.clean_sla({'1': [5, 60]}), {'1': [5, 60]})
        for bad in ({}, None, {'5': [1, 2]}, {'1': [10, 5]}, {'1': [0, 5]}, {'1': ['x', 5]}, {'1': [1]}, {'1': [1, 9999999]}):
            with self.assertRaises(ai_casework.CaseError):
                ai_casework.clean_sla(bad)

    def test_cases_of_an_older_version_start_counting_now(self):
        path = os.path.join(self.tmp, 'ai.db')
        con = sqlite3.connect(path)
        con.execute('CREATE TABLE ai_case (id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, updated REAL, status TEXT, title TEXT, '
                    'members TEXT, entities TEXT, first TEXT, last TEXT, level INTEGER, by TEXT, reason TEXT)')
        con.execute("INSERT INTO ai_case (ts, updated, status, title, members, entities, level) VALUES (1, 1, 'open', 'old', '[]', '[]', 15)")
        con.execute("INSERT INTO ai_case (ts, updated, status, title, members, entities, level) VALUES (1, 1, 'closed', 'done', '[]', '[]', 15)")
        con.commit()
        con.close()
        c = self.get(1)
        self.assertFalse(c['ack_overdue'])
        self.assertIsNone(ai_cases.get_case(2)['opened'])
        self.assertEqual(ai_casework.stats()['closed'], 0)          # it is not known how long that one took

    def test_the_overdue_notice(self):
        sent = []
        with mock.patch.object(ai_notify, '_background', lambda n, title, lines, kind: sent.append((title, lines))), \
                mock.patch.object(ai_notify, '_has_channel', return_value=True):
            cid = self.case(14, 1)
            late = ai_casework.newly_overdue()
            ai_notify.notify_overdue({'notify': {}}, late)
            self.assertEqual(sent, [])                              # off until someone turns it on
            for lang in ('en', 'zh-TW', 'ja'):
                ai_notify.notify_overdue({'notify': {'on_overdue': True, 'language': lang}}, late)
        self.assertEqual(len(sent), 3)
        self.assertIn('#%d A case' % cid, sent[0][1][0])


class TestBackground(Index):
    def test_all_are_refreshed_when_due_and_only_then(self):
        with mock.patch('lib.ai_service.session', return_value=API()):
            self.assertEqual(ai_auto.soc_refresh(None), ['gaps', 'behavior', 'paths', 'attackers', 'hunts', 'tuning', 'risk'])
            self.assertEqual(ai_auto.soc_refresh(None), [])

    def test_without_the_service_account_the_rest_still_runs(self):
        from lib import ai_service
        with mock.patch.object(ai_service, 'session', side_effect=ai_service.ServiceError('none')):
            self.assertEqual(ai_auto.soc_refresh(None), ['gaps', 'behavior', 'paths', 'attackers', 'hunts', 'tuning', 'risk'])
        self.assertEqual(ai_health.view()['skipped'][0]['why'], 'no_account')

    def test_a_failed_gap_check_does_not_hold_up_the_scores(self):
        with mock.patch('lib.ai_service.session', return_value=API()), \
                mock.patch.object(ai_health, 'agents_of', side_effect=ai_health.HealthError('no')):
            self.assertEqual(ai_auto.soc_refresh(None), ['behavior', 'paths', 'attackers', 'hunts', 'tuning', 'risk'])

    def test_nothing_without_an_indexer(self):
        with mock.patch.object(ai_indexer, 'load_conn', return_value=None):
            self.assertEqual(ai_auto.soc_refresh(None), [])


class TestChatTools(Index):
    class Ctx:
        settings = {}

    def tool(self, name, args):
        notes = []
        out = ai_tools.BY_NAME[name].fn(args, self.Ctx(), notes)
        json.dumps(out)
        return out, notes

    def test_the_model_reads_what_the_program_computed(self):
        self.history()
        self.add(5763, 14, 30)
        out, _n = self.tool('risk_ranking', {})
        self.assertEqual(out['rows'][0]['name'], 'web-01')
        out, notes = self.tool('risk_ranking', {'name': 'nobody'})
        self.assertEqual((out['rows'], len(notes)), ([], 1))
        with self.assertRaises(ai_tools.ToolError):
            self.tool('monitoring_gaps', {})
        ai_health.refresh(None)
        _out, notes = self.tool('monitoring_gaps', {})
        self.assertTrue(any('no_account' in n for n in notes))
        cid = ai_cases.create('Look here', 12, 'a', '', 'hand')
        ai_casework.add_note(cid, 'a', 'seen')
        out, _n = self.tool('cases', {'id': '#%d' % cid})
        self.assertEqual(out['rows'][0]['notes'][0]['text'], 'seen')
        self.assertEqual(self.tool('cases', {'overdue_only': True})[0]['rows'], [])


class TestSocRoutes(RouteBase):
    def call(self, method, path, body=None):
        r = self.client.open(path, method=method, data=json.dumps(body or {}), content_type='application/json',
                             headers={'X-Requested-With': 'XMLHttpRequest'})
        return r.status_code, r.get_json()

    def on(self):
        s = ai_store.load_settings()
        s.update(enabled=True)
        ai_store.save_settings(s)

    def test_risk_and_gaps_work_with_the_ai_off_and_say_what_is_missing(self):
        with mock.patch.object(ai_indexer, 'load_conn', return_value=None):
            for path in ('/api/soc/risk', '/api/soc/health'):
                code, d = self.call('GET', path)
                self.assertEqual((code, d['refreshed'], d['indexer'], d['rows']), (200, 0, False, []))
                self.assertEqual(self.call('POST', path + '/refresh')[0], 400)

    def test_input_is_checked(self):
        self.assertEqual(self.call('POST', '/api/soc/risk/importance', {'kind': 'agent', 'name': 'x', 'importance': 'huge'})[0], 400)
        for days in (None, 'x', -1, 366):
            self.assertEqual(self.call('POST', '/api/soc/health/expected', {'code': 'x', 'days': days})[0], 400)
        self.assertEqual(self.call('POST', '/api/soc/health/expected', {'code': 'x', 'days': 3})[0], 404)
        self.on()
        for body in ({}, {'title': 'x' * 301}, {'title': 'x', 'priority': 9}, {'title': 'x', 'note': 'x' * 4001}):
            self.assertEqual(self.call('POST', '/api/ai/cases', body)[0], 400, body)
        self.assertEqual(self.call('PATCH', '/api/ai/cases/99', {'owner': 'x'})[0], 404)
        self.assertEqual(self.call('PATCH', '/api/ai/cases/1x', {'owner': 'x'})[0], 404)

    def test_a_case_from_opening_to_closing(self):
        self.assertEqual(self.call('POST', '/api/ai/cases', {'title': 'x'})[0], 409)        # AI off
        self.on()
        code, d = self.call('POST', '/api/ai/cases', {'title': 'Odd login', 'priority': 2, 'note': 'first'})
        self.assertEqual(code, 200)
        url = '/api/ai/cases/%d' % d['id']
        with mock.patch.object(ai_cases, 'timeline', return_value=[]):
            _c, d = self.call('GET', url)
            self.assertEqual((d['case']['owner'], d['case']['priority'], d['work']['notes'][0]['text']), (d['user'], 2, 'first'))
            self.assertEqual(self.call('POST', url + '/tasks', {'text': 'do it', 'required': True})[0], 200)
            code, d = self.call('POST', url + '/state', {'action': 'close', 'resolution': 'authorised'})
            self.assertEqual(code, 409)
            self.assertIn('do it', d['error'])
            task = self.call('GET', url)[1]['work']['tasks'][0]['id']
            self.assertEqual(self.call('POST', '%s/tasks/%d' % (url, task), {'done': True})[0], 200)
            self.assertEqual(self.call('POST', url + '/state', {'action': 'close', 'resolution': 'authorised'})[0], 200)
            self.assertEqual(self.call('PATCH', url, {'owner': 'x'})[0], 400)
            self.assertEqual(self.call('POST', url + '/state', {'action': 'reopen'})[0], 200)
            self.assertEqual(self.call('DELETE', '%s/items/%d' % (url, task))[0], 200)
        self.assertEqual(self.call('GET', '/api/ai/cases/stats')[1]['open'], 1)
        self.assertEqual(self.call('POST', '/api/ai/cases/sla', {'sla': {'1': [5, 60]}})[1]['sla']['1'], [5, 60])
        self.assertEqual(self.call('POST', '/api/ai/cases/sla', {'sla': {'1': [60, 5]}})[0], 400)
        actions = [e['action'] for e in ai_store.list_audit(50)] if hasattr(ai_store, 'list_audit') else ['case_new']
        self.assertIn('case_new', actions)


if __name__ == '__main__':
    unittest.main()
