"""Known benign activity (ai_known), secrets masked before the LLM (ai_redact), counts that are not
counts, grouped results at their limit, and links to alerts older than the indexer keeps."""
import json
import os
import sys
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, 'tests'))
from lib import (ai_actions, ai_analysis, ai_auto, ai_cases, ai_chat, ai_indexer, ai_intel, ai_known,  # noqa: E402
                 ai_redact, ai_store, ai_tools, ai_websearch)
from test_ai import FIELDS, SPARK, AIDirs, RouteBase  # noqa: E402

WG = {'rule': '86601', 'agent': '007', 'condition': 'data.srcip:"203.0.113.7" AND data.dstport:51820',
      'reason': 'our WireGuard server'}


def _save(**kw):
    s, err = ai_store.clean_settings(kw, ai_store.load_settings())
    assert err is None, err
    ai_store.save_settings(s)
    return s


class TestConditions(unittest.TestCase):
    def test_refused(self):
        v = ai_known.validate_condition
        for bad in ('*', '*:*', '( * )', 'data.url:*admin', '?x', 'a:(b', 'a:b)', 'a:"b', 'x' * 1001, 'a:b\x00'):
            self.assertIsNotNone(v(bad), bad)
        for ok in ('', 'data.srcip:"203.0.113.7"', 'data.dstport:51820 AND NOT data.srcip:10.*',
                   'data.url:"/a(b)*"', 'agent.name:web\\*1', '(a:1 OR b:2) AND c:"x y"'):
            self.assertIsNone(v(ok), ok)

    def test_rules(self):
        r, err = ai_known.clean_rule(WG, user='tester')
        self.assertIsNone(err)
        self.assertEqual((r['by'], r['enabled'], len(r['id'])), ('tester', True, 8))
        for raw, msg in ((dict(WG, reason=''), 'why'), (dict(WG, rule='86601;x'), 'Rule'), (dict(WG, agent='7'), 'Agent'),
                         ({'rule': '*', 'agent': '*', 'reason': 'x'}, 'condition'), ({'rule': '*', 'agent': '007', 'reason': 'x'}, 'condition')):
            self.assertIn(msg, ai_known.clean_rule(raw)[1] or '', raw)
        r2, _ = ai_known.clean_rule(dict(WG, reason='changed', id=r['id']), user='someone', old=r)
        self.assertEqual((r2['id'], r2['by'], r2['ts']), (r['id'], 'tester', r['ts']))     # who added it stays

    def test_addresses(self):
        nets, err = ai_known.clean_addresses('8.8.4.4\n1.1.1.0/24, 2606:4700::/32')
        self.assertIsNone(err)
        self.assertEqual(nets, ['8.8.4.4/32', '1.1.1.0/24', '2606:4700::/32'])
        for bad in ('8.0.0.0/8', '2606::/16', '10.0.0.1', '203.0.113.7', 'host', ['8.8.8.8'] * 101):
            self.assertIsNotNone(ai_known.clean_addresses(bad)[1], bad)
        s = {'own_addresses': nets}
        self.assertTrue(ai_known.is_own('1.1.1.9', s))
        self.assertTrue(ai_known.is_own('2606:4700::1', s))
        self.assertFalse(ai_known.is_own('1.1.2.9', s))
        self.assertFalse(ai_known.is_own('not an ip', s))

    def test_changing_a_rule_keeps_its_expiry(self):
        old, _ = ai_known.clean_rule(dict(WG, until=2000000000), user='tester')
        kept, _ = ai_known.clean_rule(dict(WG, reason='changed', id=old['id']), old=old)
        self.assertEqual(kept['until'], 2000000000)
        gone, _ = ai_known.clean_rule(dict(WG, id=old['id'], until=0), old=old)
        self.assertNotIn('until', gone)


class TestApply(unittest.TestCase):
    S = {'known_benign': [dict(WG, id='aaaaaaaa', enabled=True),
                          {'id': 'bbbbbbbb', 'rule': '5710', 'agent': '001', 'condition': '', 'reason': 'lab', 'enabled': True},
                          {'id': 'cccccccc', 'rule': '5710', 'agent': '*', 'condition': 'data.srcip:"198.51.100.5"',
                           'reason': 'scanner', 'enabled': False}]}

    def test_rules_for(self):
        self.assertEqual([r['id'] for r in ai_known.rules_for(self.S, '86601', '007')], ['aaaaaaaa'])
        self.assertEqual([r['id'] for r in ai_known.rules_for(self.S, '5710', '002')], [])      # the * one is off
        self.assertEqual(ai_known.exclusion([])['bool'] if ai_known.exclusion([]) else None, None)

    def test_set_aside(self):
        rows = [{'rule_id': '86601', 'agent_id': '007', 'count': 40}, {'rule_id': '5710', 'agent_id': '001', 'count': 5},
                {'rule_id': '1', 'agent_id': '002', 'count': 3}]
        seen = []

        def count(q):
            seen.append(q)
            return 0
        ai_known.apply(self.S, rows, [{'range': {'timestamp': {'gte': 'now-24h'}}}], count)
        self.assertTrue(rows[0]['suppressed'])
        self.assertEqual(rows[0]['known_benign']['excluded'], 40)
        self.assertTrue(rows[1]['suppressed'] and rows[1]['known_benign']['all'])
        self.assertNotIn('known_benign', rows[2])
        self.assertEqual(len(seen), 1)                     # the unconditional rule needs no count
        q = seen[0]['bool']
        self.assertIn({'term': {'rule.id': '86601'}}, q['filter'])
        self.assertEqual(q['must_not'][0]['bool']['should'][0]['query_string']['query'], WG['condition'])

    def test_some_left_or_count_failed(self):
        rows = [{'rule_id': '86601', 'agent_id': '007', 'count': 40}]
        ai_known.apply(self.S, rows, [], lambda q: 12)
        self.assertEqual((rows[0]['count'], rows[0]['known_benign']['excluded']), (12, 28))
        self.assertNotIn('suppressed', rows[0])
        rows = [{'rule_id': '86601', 'agent_id': '007', 'count': 40}]

        def boom(q):
            raise ai_indexer.IndexerError('down')
        ai_known.apply(self.S, rows, [], boom)
        self.assertEqual(rows[0]['count'], 40)              # left as it was
        self.assertIn('down', rows[0]['known_benign']['error'])

    def test_count_budget(self):
        rows = [{'rule_id': '86601', 'agent_id': '007', 'count': 1} for _ in range(ai_known.COUNT_BUDGET + 3)]
        calls = []
        ai_known.apply(self.S, rows, [], lambda q: calls.append(1) or 1)
        self.assertEqual(len(calls), ai_known.COUNT_BUDGET)
        self.assertIn('not_counted', rows[-1]['known_benign'])

    def test_prompt_section(self):
        self.assertEqual(ai_known.prompt_section({}), '')
        text = ai_known.prompt_section(dict(self.S, own_addresses=['8.8.4.0/24']))
        self.assertIn('8.8.4.0/24', text)
        self.assertIn('our WireGuard server', text)
        self.assertNotIn('scanner', text)                   # a rule that is off is not told
        many = {'known_benign': [dict(WG, id='%08x' % i, reason='r' * 200, enabled=True) for i in range(80)]}
        text = ai_known.prompt_section(many)
        self.assertLessEqual(len(text), ai_known.PROMPT_CHARS + 20)


class TestWhereItApplies(AIDirs):
    def test_incident_list(self):
        _save(known_benign=[WG])

        def search(index, body):
            return {'aggregations': {'rules': {'buckets': [{'key': '86601', 'lvl': {'value': 3}, 'agents': {'buckets': [
                {'key': '007', 'doc_count': 40, 'srcips': {'value': 1}, 'first': {}, 'last': {},
                 'one': {'hits': {'hits': [{'_source': {'rule': {'level': 3}}}]}}}]}}]}}}
        with mock.patch.object(ai_indexer, 'search', side_effect=search), \
                mock.patch.object(ai_indexer, 'count', return_value=0):
            rows = ai_analysis.list_incidents(24, 3)
        self.assertTrue(rows[0]['suppressed'])
        with mock.patch.object(ai_analysis, 'list_incidents', return_value=rows), \
                mock.patch.object(ai_analysis, 'start') as st:
            _save(llm_servers=[SPARK], enabled=True, analysis_enabled=True)
            ai_auto.tick(object)
        st.assert_not_called()                             # nothing left: not analysed automatically

    def test_evidence_reads_what_is_left(self):
        _save(known_benign=[WG], own_addresses=['8.8.4.0/24'],
              intel={'misp': {'enabled': True, 'url': 'https://m.example', 'api_key': 'k'}})
        bodies = []

        def search(index, body):
            bodies.append(body)
            return {'hits': {'total': {'value': 2}, 'hits': [{'_source': {'rule': {'id': '86601'}, 'agent': {'id': '007'}}}]},
                    'aggregations': {'data.srcip': {'buckets': [{'key': '8.8.4.4', 'doc_count': 2}]},
                                     'first': {'value_as_string': '2026-12-14T01:00:00Z'},
                                     'last': {'value_as_string': '2026-12-14T02:00:00Z'}}}
        with mock.patch.object(ai_indexer, 'search', side_effect=search), \
                mock.patch.object(ai_indexer, 'count', return_value=38), \
                mock.patch.object(ai_intel, 'lookup') as lk:
            ev = ai_analysis.collect_evidence('86601', '007')
        kb = ev['incident']['known_benign']
        self.assertEqual((kb['excluded_alerts'], kb['whole_incident']), (38, False))
        flt = bodies[0]['query']['bool']['filter']
        self.assertTrue(any('must_not' in (c.get('bool') or {}) for c in flt))
        self.assertTrue(ev['source']['own_address'])
        lk.assert_not_called()                             # own addresses never go to MISP / Cortex

    def test_cases_leave_known_out(self):
        _save(known_benign=[dict(WG, condition='')], own_addresses=['8.8.4.0/24'])
        b = {'key': '1', 'doc_count': 3, 'lvl': {'value': 10}, 'first': {}, 'last': {},
             'data.srcip': {'buckets': [{'key': '8.8.4.4'}, {'key': '1.1.1.2'}]}, 'one': {'hits': {'hits': [{}]}}}

        def search(index, body):
            return {'aggregations': {'rules': {'buckets': [
                {'key': '86601', 'agents': {'buckets': [dict(b, key='007')]}},
                {'key': '5712', 'agents': {'buckets': [dict(b, key='002')]}}]}}}
        with mock.patch.object(ai_indexer, 'search', side_effect=search):
            got = ai_cases.incidents_with_entities()
        self.assertEqual([(r['rule_id'], r['agent_id']) for r in got], [('5712', '002')])
        self.assertEqual(got[0]['entities'], ['source:1.1.1.2'])

    def test_own_addresses_are_never_blocked_or_sent(self):
        self.assertIn('own public', ai_actions.check_block('8.8.4.4', 2400, site_public=['8.8.4.0/24']))
        s = {'own_addresses': ['8.8.4.0/24']}
        self.assertIn('own public', ai_intel.refusal('8.8.4.4', s))
        self.assertIsNone(ai_intel.refusal('1.1.1.7', s))
        self.assertIn('own public', ai_websearch.refusal('who is 8.8.4.4', {}, (), (), ['8.8.4.0/24']))
        self.assertIsNone(ai_websearch.refusal('who is 1.1.1.7', {}, (), (), ['8.8.4.0/24']))

    def test_chat_is_told(self):
        _save(known_benign=[WG], own_addresses=['8.8.4.0/24'])
        st = ai_store.load_settings()
        self.assertIn('our WireGuard server', ai_known.prompt_section(st))
        # the numbers of a rule the AI was told are not "unchecked"
        checks = ai_chat.answer_checks('q', 'Port 51820 is our WireGuard.', [{'name': 'count_alerts', 'ok': True}],
                                       ['{"count": 3}'], [ai_known.prompt_section(st)])
        self.assertEqual(checks, [])


class TestRoutes(RouteBase):
    def setUp(self):
        super().setUp()
        self.post('/api/ai/settings', {'llm_servers': [SPARK], 'enabled': True})

    def test_save_toggle_delete(self):
        r = self.post('/api/ai/known', {'action': 'save', 'rule': WG})
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
        rid = r.get_json()['rules'][0]['id']
        self.assertEqual(ai_store.load_settings()['known_benign'][0]['by'], 'tester')
        self.assertEqual(self.post('/api/ai/known', {'action': 'save', 'rule': dict(WG, condition='*')}).status_code, 400)
        r = self.post('/api/ai/known', {'action': 'save', 'rule': dict(WG, id=rid, reason='renamed')})
        self.assertEqual([x['reason'] for x in r.get_json()['rules']], ['renamed'])
        self.post('/api/ai/known', {'action': 'toggle', 'id': rid, 'enabled': False})
        self.assertFalse(ai_store.load_settings()['known_benign'][0]['enabled'])
        self.assertEqual(self.post('/api/ai/known', {'action': 'delete', 'id': 'ffffffff'}).status_code, 404)
        self.post('/api/ai/known', {'action': 'delete', 'id': rid})
        self.assertEqual(self.client.get('/api/ai/known').get_json()['rules'], [])
        actions = [a['action'] for a in ai_store.recent_audit(10)]
        self.assertIn('known_benign_delete', actions)

    def test_test_and_suggest(self):
        with mock.patch.object(ai_indexer, 'count', side_effect=[40, 3]):
            r = self.post('/api/ai/known/test', WG).get_json()
        self.assertEqual((r['total'], r['matched'], r['left']), (40, 37, 3))
        self.assertEqual(self.post('/api/ai/known/test', dict(WG, condition='*:*')).status_code, 400)
        with mock.patch.object(ai_indexer, 'search', return_value={'aggregations': {
                'data.dstport': {'buckets': [{'key': '51820', 'doc_count': 40}]}}}):
            d = self.client.get('/api/ai/known/suggest?rule=86601&agent=007').get_json()
        self.assertEqual(d['suggestions'], [{'field': 'data.dstport', 'value': '51820', 'count': 40}])
        self.assertEqual(self.client.get('/api/ai/known/suggest?rule=1;x&agent=007').status_code, 400)

    def test_own_addresses_setting(self):
        r = self.post('/api/ai/settings', {'own_addresses': '8.8.4.4\n1.1.1.0/24'})
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.get_json()['settings']['own_addresses'], ['8.8.4.4/32', '1.1.1.0/24'])
        self.assertEqual(self.post('/api/ai/settings', {'own_addresses': '10.0.0.0/8'}).status_code, 400)


class TestRedact(unittest.TestCase):
    def test_secrets_go_values_stay(self):
        r = ai_redact.redact
        for raw, gone in (('GET /api?token=abc123&x=1', 'abc123'), ('zulip_api_key=AbCdEf123 user=bob', 'AbCdEf123'),
                          ('curl --password hunter2 -u bob', 'hunter2'), ('Authorization: Bearer abc.def.ghi', 'abc.def'),
                          ('https://bob:s3cret@host/p', 's3cret'), ('db_password="p w"', 'p w'),
                          ('X-Api-Key: zzz999', 'zzz999'), ('ghp_' + 'a' * 30, 'a' * 30),
                          ('X-Acme-Ticket: q7Hd81kd', 'q7Hd81kd'), ('T=1abc2def3ghi4jkl5mno6pqr7stu; curl -u $T:token', '1abc2def3'),
                          ('curl -u 1abc2def3ghi4jkl5mno6pqr7stu:token x', '1abc2def3'), ("sed 's/Hunter2!x/***/g'", 'Hunter2!x')):
            self.assertNotIn(gone, r(raw), raw)
            self.assertIn('***', r(raw), raw)
        for keep in ('audit key="wazuh_fim" exe="/usr/bin/x"', 'srcip=1.2.3.4 dstport=51820', '"passwordLastSet":"%%1794"',
                     'TokenElevationType=%%1936', 'PasswordAuthentication=yes', 'cat /etc/passwd: No such file',
                     'commit=0123456789abcdef0123456789abcdef01234567', "sed 's/a.conf/b.conf/'"):
            self.assertEqual(r(keep), keep)

    def test_long_text_is_read_quickly(self):
        import time
        t0 = time.time()
        for t in ('s/a' * 30000, 'A=' + 'a' * 60000, 'x=a1 ' * 20000, '-u a1' * 15000, 'a1-' * 20000, 'a1_' * 20000, 'a1.' * 20000, 'x-a' * 20000):
            ai_redact.redact(t)
        self.assertLess(time.time() - t0, 20)

    def test_json_stays_json(self):
        d = json.dumps({'full_log': 'POST /login password=hunter2 {"secret":"s1"}', 'data': {'api_key': 'ZZZ', 'token': '%%1936'}})
        out = json.loads(ai_redact.redact(d))
        self.assertEqual(out['data'], {'api_key': '***', 'token': '%%1936'})
        self.assertNotIn('hunter2', out['full_log'])
        self.assertNotIn('s1', out['full_log'])

    def test_everything_sent_is_masked(self):
        self.assertNotIn('hunter2', ai_analysis.data_block({'full_log': 'login password=hunter2'}))


class TestCountsAndLimits(unittest.TestCase):
    def setUp(self):
        p = mock.patch.object(ai_tools, 'fields', return_value=FIELDS)
        p.start()
        self.addCleanup(p.stop)
        self.ctx = ai_tools.Ctx(user='tester')

    def test_a_count_without_a_number_is_an_error(self):
        with mock.patch.object(ai_indexer, 'request', return_value={'_shards': {'failed': 0}}):
            r = ai_tools.call_tool('count_alerts', {}, self.ctx)
        self.assertFalse(r['ok'])
        with mock.patch.object(ai_indexer, 'search', return_value={'aggregations': {'n': {'value': 0}, 'v': {'buckets': []}}}):
            r = ai_tools.call_tool('top_values', {'field': 'agent'}, self.ctx)
        self.assertFalse(r['ok'])
        self.assertIn('not 0', r['error'])

    def test_grouped_result_at_its_limit_is_partial(self):
        res = {'hits': {'total': {'value': 99}}, 'aggregations': {'n': {'value': 30}, 'v': {
            'sum_other_doc_count': 40, 'buckets': [{'key': 'a%d' % i, 'doc_count': 2} for i in range(10)]}}}
        with mock.patch.object(ai_indexer, 'search', return_value=res):
            r = ai_tools.call_tool('top_values', {'field': 'agent'}, self.ctx)
        self.assertIn('top 10', r['data']['partial'])
        rec = ai_chat.call_record('top_values', {'field': 'agent'}, r, 5)
        self.assertTrue(rec['partial'])
        checks = ai_chat.answer_checks('q', 'a0 has 2', [rec], [r['result']])
        self.assertIn('partial:1', checks)
        res['aggregations']['v'].update(sum_other_doc_count=0, buckets=res['aggregations']['v']['buckets'][:3])
        res['aggregations']['n']['value'] = 3
        with mock.patch.object(ai_indexer, 'search', return_value=res):
            r = ai_tools.call_tool('top_values', {'field': 'agent'}, self.ctx)
        self.assertNotIn('partial', r['data'])

    def test_dates_times_and_percentages_are_not_numbers_to_check(self):
        text = 'On 2026-12-14 at 13:45 and 12/14, 45% and 3.5% of 12月14日 alerts.'
        self.assertEqual(ai_chat.answer_checks('q', text, [{'name': 'count_alerts', 'ok': True}], ['{}']), [])


class TestRetention(unittest.TestCase):
    def test_retention_of(self):
        o = '2026-09-01T00:00:00.000Z'
        self.assertEqual(ai_indexer.retention_of('2026-08-01T00:00:00Z', '2026-08-02T00:00:00Z', o), 'expired')
        self.assertEqual(ai_indexer.retention_of('2026-08-31T00:00:00Z', '2026-09-02T00:00:00Z', o), 'partial')
        self.assertIsNone(ai_indexer.retention_of('2026-09-01T08:00:00+0800', '2026-09-03T00:00:00Z', o))
        self.assertIsNone(ai_indexer.retention_of('2026-08-01T00:00:00Z', '2026-08-02T00:00:00Z', None))

    def test_oldest_is_cached(self):
        ai_indexer._OLDEST.update(value=None, ts=0.0, ok=False)
        calls = []

        def search(index, body):
            calls.append(body)
            return {'aggregations': {'o': {'value_as_string': '2026-09-01T00:00:00.000Z'}}}
        with mock.patch.object(ai_indexer, 'search', side_effect=search):
            self.assertEqual(ai_indexer.oldest_alert(now=1000.0), '2026-09-01T00:00:00.000Z')
            ai_indexer.oldest_alert(now=1500.0)
            self.assertEqual(len(calls), 1)
            ai_indexer.oldest_alert(now=1700.0)
            self.assertEqual(len(calls), 2)
        self.assertIn('2000-01-01', json.dumps(calls[0]))       # a 1970 timestamp is not where the data starts
        with mock.patch.object(ai_indexer, 'search', side_effect=ai_indexer.IndexerError('down')):
            self.assertIsNone(ai_indexer.oldest_alert(now=5000.0))
        ai_indexer._OLDEST.update(value=None, ts=0.0, ok=False)


if __name__ == '__main__':
    unittest.main()
