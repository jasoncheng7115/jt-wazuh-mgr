"""What can be made of an AI chat answer: charts, dashboards, alerts, saved searches, block lists,
sharing, known-benign rules, comparison, cases, the shift handover, and the compression of long
conversations. The indexer, the dashboard and the LLM are replaced by fakes."""
import json
import os
import shutil
import subprocess
import sys
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import lib.web_ui as web_ui  # noqa: E402
from lib import (ai_alert, ai_blocklist, ai_cases, ai_charts, ai_chat, ai_compact, ai_compare,  # noqa: E402
                 ai_context_check, ai_dashboard, ai_false_positive, ai_handover, ai_indexer, ai_known, ai_llm,
                 ai_notify, ai_schedule, ai_store, ai_summary, ai_tools, ai_v5, pack5)
from tests.test_ai import SPARK, AIDirs, RouteBase  # noqa: E402

RANGE = {'from': '2026-12-09T00:00:00.000Z', 'to': '2026-12-10T00:00:00.000Z'}
COUNT = {'name': 'count_alerts', 'ok': True, 'args': {}, 'query': 'rule.level:>=12', 'count': 4, 'range': RANGE}
TOP = {'name': 'top_values', 'ok': True, 'args': {'field': 'data.srcip', 'limit': 5}, 'query': 'rule.groups:sshd',
       'count': 90, 'range': RANGE}
AGG = {'name': 'aggregate', 'ok': True, 'args': {'group_by': ['agent.name'], 'metrics': ['max:rule.level']},
       'query': '*', 'count': 9, 'range': RANGE}
OVER = {'name': 'alerts_over_time', 'ok': True, 'args': {'interval': '1h'}, 'query': '*', 'count': 9, 'range': RANGE}
CVE = {'name': 'lookup_cve', 'ok': True, 'args': {'cve': 'CVE-2026-1'}, 'query': ''}


FIELDS = {f: {'type': 'keyword', 'agg': True} for f in (
    'data.srcip', 'agent.name', 'agent.id', 'rule.id', 'rule.description', 'rule.groups', 'rule.level', 'timestamp')}

TELEGRAM = {'telegram': {'enabled': True, 'token': 't', 'chat_id': '1'}}


class FieldsBase(AIDirs):
    def setUp(self):
        super().setUp()
        p = mock.patch.object(ai_tools, 'fields', return_value=FIELDS)
        p.start()
        self.addCleanup(p.stop)


class TestCharts(FieldsBase):
    def test_only_searches_that_count_become_charts(self):
        specs = ai_charts.specs_from_calls([COUNT, TOP, AGG, OVER, CVE, dict(TOP, ok=False)])
        self.assertEqual([s['kind'] for s in specs], ['number', 'bar', specs[2]['kind'], 'timeseries'])
        self.assertEqual([s['id'] for s in specs], ['c%s' % s['id'][1:] for s in specs])
        self.assertEqual(len({s['id'] for s in specs}), 4)
        for s in specs:
            for lang in ('en', 'zh-TW', 'ja'):
                self.assertTrue(ai_charts.local_title(s, lang))

    def test_a_dashboard_is_built_from_the_recorded_searches_on_both_majors(self):
        specs = ai_charts.specs_from_calls([COUNT, TOP, OVER])
        picks = [{'id': s['id'], 'vis': '', 'title': ''} for s in specs]
        for major, pattern in ((4, 'wazuh-alerts-*'), (5, 'wazuh-findings-v5*')):
            objects, notes = ai_dashboard.build(specs, picks, 'SSH', ai_dashboard.timerange_for('1d'), '', major)
            self.assertEqual(len(objects), 4)
            self.assertEqual(objects[-1]['type'], 'dashboard')
            self.assertEqual(len(notes), 3)
            refs = {r['id'] for o in objects[:-1] for r in o['references']}
            self.assertEqual(refs, {pattern})
            text = ai_dashboard.ndjson(objects)
            self.assertEqual(len(text.strip().splitlines()), 4)
            if major == 5:
                self.assertNotIn('rule.groups', text)
                self.assertIn('source.ip', text)
                self.assertNotIn('field\\\\":\\\\"data.srcip', text)   # only the label keeps the name of the answer

    def test_a_dashboard_refuses_what_the_answer_did_not_have(self):
        specs = ai_charts.specs_from_calls([COUNT])
        with self.assertRaises(ValueError):
            ai_dashboard.build(specs, [{'id': 'c99'}], 'x', ai_dashboard.timerange_for('1d'))
        for choice in ('2y', ''):
            with self.assertRaises(ValueError):
                ai_dashboard.timerange_for(choice)
        with self.assertRaises(ValueError):
            ai_dashboard.timerange_for('custom', '2026-12-10T00:00', '2026-12-09T00:00')


class TestRuleLevelOn5x(unittest.TestCase):
    """rule.level is a word on 5.x, so max, min, avg and sum of it are computed from the counts per level."""

    LEVELS = {'buckets': [{'key': 'low', 'doc_count': 3}, {'key': 'high', 'doc_count': 1}]}

    def answer(self, body, fill):
        out, notes = ai_v5.translate_body(body)
        text = json.dumps(out)
        self.assertNotIn('"max": {"field": "wazuh.rule.level"', text)
        return ai_v5.translate_response(fill(out), notes)

    def names(self, aggs):
        return [k for k in aggs]

    def test_at_the_top_and_inside_a_bucket(self):
        body = {'size': 0, 'query': {'match_all': {}}, 'aggs': {
            'worst': {'max': {'field': 'rule.level'}},
            'a': {'terms': {'field': 'agent.name'}, 'aggs': {'worst': {'max': {'field': 'rule.level'}}}}}}

        def fill(out):
            aggs = out.get('aggs') or out.get('aggregations')
            inner = aggs['a']['aggs']
            top = {k: self.LEVELS for k in aggs if k != 'a'}
            return {'hits': {'total': {'value': 4}, 'hits': []}, 'aggregations': dict(top, a={'buckets': [
                dict({k: self.LEVELS for k in inner}, key='web', doc_count=4)]})}
        d = self.answer(body, fill)
        self.assertGreaterEqual(d['aggregations']['worst']['value'], 10)
        self.assertLessEqual(d['aggregations']['worst']['value'], 12)
        self.assertGreaterEqual(d['aggregations']['a']['buckets'][0]['worst']['value'], 10)

    def test_an_empty_answer_has_no_level(self):
        body = {'size': 0, 'aggs': {'worst': {'min': {'field': 'rule.level'}}}}
        d = self.answer(body, lambda out: {'hits': {'total': {'value': 0}, 'hits': []},
                                           'aggregations': {k: {'buckets': []} for k in out['aggs']}})
        self.assertIsNone(d['aggregations']['worst']['value'])


class TestCompare(FieldsBase):
    def test_the_same_period_earlier(self):
        rng = ai_compare.shifted(RANGE, 7)
        self.assertEqual(rng['from'][:10], '2026-12-02')
        self.assertEqual(rng['to'][:10], '2026-12-03')

    def test_new_and_gone_values(self):
        spec = ai_charts.specs_from_calls([TOP])[0]
        with mock.patch.object(ai_indexer, 'count', side_effect=[90, 30]):
            with mock.patch.object(ai_indexer, 'search', side_effect=self._search):
                r = ai_compare.run(spec, 7)
        self.assertTrue(r['ok'], r)
        self.assertEqual((r['now'], r['before'], r['pct']), (90, 30, 200))
        states = {str(x['key'][0] if isinstance(x['key'], list) else x['key']): x['state'] for x in r['rows']}
        self.assertEqual(states, {'10.0.0.1': 'both', '10.0.0.2': 'new', '10.0.0.3': 'gone'})

    def _search(self, index, body, *a, **k):
        early = '2026-12-02' in json.dumps(body)
        rows = [('10.0.0.1', 3), ('10.0.0.3', 2)] if early else [('10.0.0.1', 9), ('10.0.0.2', 4)]
        aggs = body.get('aggs') or body.get('aggregations')

        def fill(node):
            out = {}
            for name, a in node.items():
                if 'composite' in a:
                    src = list(a['composite']['sources'][0])[0]
                    out[name] = {'buckets': [{'key': {src: v}, 'doc_count': n} for v, n in rows]}
                elif 'terms' in a or 'multi_terms' in a:
                    out[name] = {'buckets': [{'key': v, 'doc_count': n} for v, n in rows], 'sum_other_doc_count': 0}
                else:
                    out[name] = {'value': 1}
            return out
        return {'hits': {'total': {'value': 9}, 'hits': []}, 'aggregations': fill(aggs or {})}


class TestBlocklist(AIDirs):
    MSG = {'role': 'assistant', 'content': 'Block 9.9.9.10, 10.0.0.5 and evil.example.', 'conv_id': 1,
           'calls': [dict(TOP, rows=[])]}

    def test_own_and_internal_addresses_are_left_out(self):
        found = ai_blocklist.candidates(self.MSG, ai_known._nets({'own_networks': ['9.9.9.128/25']}), [])
        values = [i['value'] for i in found['items']]
        self.assertIn('9.9.9.10', values)
        self.assertNotIn('10.0.0.5', values)
        self.assertIn('10.0.0.5', [x['value'] for x in found['left_out']])

    def test_every_format_renders_and_cannot_be_broken_out_of(self):
        items = [{'value': '9.9.9.10', 'kind': 'ip', 'feeds': []}, {'value': '198.51.100.0/24', 'kind': 'network', 'feeds': []}]
        for fmt in ai_blocklist.FORMATS:
            name, content, _left = ai_blocklist.render(items, fmt, 'jt-block', 'note\nend\nconfig system admin')
            self.assertIn('9.9.9.10', content)
            self.assertNotIn('\nconfig system admin', content)
            self.assertNotIn('/', name)
        with self.assertRaises(ai_blocklist.BlocklistError):
            ai_blocklist.render(items, 'fortigate', 'x"\nend', '')
        with self.assertRaises(ai_blocklist.BlocklistError):
            ai_blocklist.render(items, 'exe', 'x', '')


class TestKnownUntil(AIDirs):
    def test_an_expired_rule_no_longer_counts(self):
        base = {'rule': '5710', 'agent': '*', 'condition': '', 'reason': 'r', 'enabled': True}
        self.assertTrue(ai_known.active(base))
        self.assertTrue(ai_known.active(dict(base, until=int(time.time()) + 60)))
        self.assertFalse(ai_known.active(dict(base, until=int(time.time()) - 60)))
        s = {'known_benign': [dict(base, until=int(time.time()) - 60)]}
        self.assertFalse(ai_known.rules_for(s, '5710', '001'))


class TestCompact(AIDirs):
    def server(self):
        return ai_llm.LLMServer.from_dict(SPARK)

    def run_it(self, history, room, reply=None, boom=None, state=None):
        events, saved = [], []

        def fake(*a, **k):
            if boom:
                raise boom
            return ai_llm.parse_reply({'choices': [{'message': {'content': reply}, 'finish_reason': 'stop'}],
                                       'usage': {'total_tokens': 10}})
        with mock.patch.object(ai_llm, 'chat_stream', side_effect=fake):
            out = ai_compact.prepare(self.server(), history, state, text_of=lambda m: m['content'], room=room, ctx_tokens=32000,
                                     answer_tokens=4000, lang='en', allowed=lambda: None, emit=events.append, silent=None,
                                     spent=lambda r: None, save=lambda t, u: saved.append((t, u)))
        return out, events, saved

    @staticmethod
    def history(n):
        return [{'id': i, 'role': 'user' if i % 2 else 'assistant', 'content': ('host web%d ' % i) * 400} for i in range(1, n)]

    def test_a_short_conversation_is_untouched(self):
        h = [{'id': 1, 'role': 'user', 'content': 'hi'}]
        (turns, summary), events, saved = self.run_it(h, 20000, 'x')
        self.assertEqual((turns, summary, events, saved), (h, '', [], []))

    def test_a_long_one_is_summarised_and_kept(self):
        h = self.history(20)
        (turns, summary), events, saved = self.run_it(h, 6000, '- the user asked about web1 and web2')
        self.assertIn('web1', summary)
        self.assertLess(len(turns), len(h))
        self.assertEqual(saved[0][1], h[len(h) - len(turns) - 1]['id'])
        self.assertTrue(any(e.get('phase') == 'compacting' for e in events))

    def test_a_failure_answers_without_it(self):
        h = self.history(20)
        (turns, summary), _events, saved = self.run_it(h, 6000, boom=ai_llm.LLMError('down'))
        self.assertEqual((summary, saved), ('', []))
        self.assertEqual(turns, h)


class TestContextCheck(AIDirs):
    def test_settings_against_what_the_server_runs(self):
        need = ai_context_check.needs({}, 4)
        facts = {'context': 4096, 'source': 'ollama', 'server': 'ollama', 'loaded': True, 'model_max': 262144}
        out = ai_context_check.judge(set_value=32768, facts=facts, need=need, seen=None)
        codes = [f['code'] for f in out['findings']]
        self.assertIn('set_above_server', codes)
        self.assertEqual(out['level'], 'critical')
        facts = dict(facts, context=262144)
        out = ai_context_check.judge(set_value=0, facts=facts, need=need, seen=None)
        self.assertEqual(out['level'], 'ok')

    def test_a_request_larger_than_the_window_is_remembered(self):
        server = ai_store.servers({'llm_servers': [SPARK]})[0]
        facts = {'context': 16384, 'source': 'Ollama', 'server': 'ollama', 'loaded': True, 'model_max': 262144}
        with mock.patch.object(ai_llm, 'probe_facts', return_value=facts), \
                mock.patch.dict(ai_context_check._seen, clear=True):
            self.assertIsNone(ai_context_check.after_answer(server, 0))
            self.assertIsNone(ai_context_check.after_answer(server, 17000))        # estimates are not exact
            self.assertEqual(ai_context_check.after_answer(server, 30000)['window'], 16384)
            out = ai_context_check.check(server, {}, 5)
            self.assertNotEqual(out['level'], 'ok')
            self.assertEqual(out['facts']['context'], 16384)
        with mock.patch.object(ai_llm, 'probe_facts', side_effect=RuntimeError('x')):
            self.assertIsNone(ai_context_check.after_answer(server, 30000))


class FollowupBase(RouteBase):
    MAJOR = '4.14.9'

    def setUp(self):
        super().setUp()
        p = mock.patch.object(ai_tools, 'fields', return_value=FIELDS)
        p.start()
        self.addCleanup(p.stop)
        self.post('/api/ai/settings', {'llm_servers': [SPARK], 'enabled': True, 'chat_enabled': True})
        self.cid = ai_store.chat_new_conv('tester', 'SSH question', 'spark')
        ai_store.chat_add(self.cid, 'user', 'who logs in from 9.9.9.10?')
        self.mid = ai_store.chat_add(self.cid, 'assistant', 'It is 9.9.9.10.', calls=[COUNT, TOP, AGG, OVER])
        with self.client.session_transaction() as sess:
            sess['api_session'] = dict(sess.get('api_session') or {}, server_version=self.MAJOR)

    def url(self, tail, mid=None):
        return '/api/ai/messages/%s/%s' % (mid or self.mid, tail)


class TestFollowupRoutes(FollowupBase):
    PATHS = ('charts', 'saved-search', 'alert', 'false-positive', 'blocklist', 'compare', 'share')

    def test_login_and_ownership(self):
        anon = self.app.test_client()
        other = ai_store.chat_new_conv('someone', 'theirs')
        theirs = ai_store.chat_add(other, 'assistant', 'x', calls=[COUNT])
        for p in self.PATHS:
            self.assertIn(anon.get(self.url(p)).status_code, (401, 302), p)
            self.assertEqual(self.client.get(self.url(p)).status_code, 200, p)
            self.assertEqual(self.client.get(self.url(p, theirs)).status_code, 404, p)
            self.assertEqual(self.client.get(self.url(p, '1;x')).status_code, 404, p)
        self.assertEqual(self.post('/api/ai/conversations/%d/to-case' % other, {}).status_code, 404)
        self.assertEqual(self.client.get('/api/ai/handover/xyz').status_code, 404)

    def test_charts_carry_a_label(self):
        d = self.client.get(self.url('charts') + '?lang=zh-TW').get_json()
        self.assertEqual(len(d['charts']), 4)
        self.assertTrue(all(c['label'] for c in d['charts']))

    def test_dashboard(self):
        sent = {}

        def create(sess, base, objects):
            sent['n'] = len(objects)
            return 'dash-1'
        body = {'title': 'SSH', 'range': '1d', 'widgets': [{'id': 'c1', 'vis': '', 'title': ''}], 'url': 'https://d.example',
                'username': 'u', 'password': 'pw-secret'}
        self.assertEqual(self.post(self.url('dashboard'), dict(body, title='')).status_code, 400)
        self.assertEqual(self.post(self.url('dashboard'), dict(body, widgets=[])).status_code, 400)
        with mock.patch.object(ai_dashboard, 'create', side_effect=create), \
                mock.patch.object(web_ui.http_requests, 'Session') as S:
            s = S.return_value
            ok = mock.Mock(status_code=200, headers={}, text='{}', content=b'{}')
            ok.json.return_value = {'saved_objects': [], 'total': 0, 'attributes': {'title': 'wazuh-alerts-*'}, 'version': {'number': '2.19.4'}}
            for m in ('get', 'post', 'request'):
                getattr(s, m).return_value = ok
            first = self.client.get(self.url('charts')).get_json()['charts'][0]['id']
            r = self.post(self.url('dashboard'), dict(body, widgets=[{'id': first, 'vis': '', 'title': 'T'}]))
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
        self.assertEqual(sent['n'], 2)
        self.assertTrue(r.get_json()['url'].startswith('https://d.example/'))
        self.assertNotIn('pw-secret', json.dumps(self.client.get('/api/ai/audit').get_json()))

    def test_alert(self):
        got = {}

        class Ix:
            def __init__(self, *a, **k):
                pass

            def call(self, method, path, body=None, **k):
                got['path'], got['body'] = path, body
                return {'_id': 'mon-1'}
        body = {'k': 0, 'title': 'High alerts', 'op': '>', 'threshold': 5, 'window_min': 10, 'every_min': 5,
                'url': 'https://i.example:9200', 'username': 'u', 'password': 'pw-secret'}
        with mock.patch.object(pack5, 'Indexer', Ix):
            r = self.post(self.url('alert'), body)
            self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
            self.assertEqual(r.get_json()['id'], 'mon-1')
            self.assertFalse(got['body']['enabled'])
            for bad in ({'k': 77}, {'threshold': -1}, {'window_min': 0}, {'op': 'or 1'}, {'group_by': 'a b'}, {'title': ''}):
                self.assertEqual(self.post(self.url('alert'), dict(body, **bad)).status_code, 400, bad)

    def test_known_benign_and_case(self):
        case = ai_cases.create('SSH guesses', 10, 'tester', '', 'chat:1')
        self.assertIsInstance(case, int)
        d = self.client.get(self.url('false-positive')).get_json()
        self.assertIn('9.9.9.10', d['addresses'])
        self.assertEqual(self.post(self.url('false-positive'), {'addresses': ['198.51.100.1'], 'days': 7, 'reason': 'x'}).status_code, 400)
        self.assertEqual(self.post(self.url('false-positive'), {'addresses': ['9.9.9.10'], 'days': 7, 'reason': ''}).status_code, 400)
        r = self.post(self.url('false-positive'), {'addresses': ['9.9.9.10'], 'days': 7, 'reason': 'our scanner'})
        self.assertEqual(r.get_json(), {'rules': 1, 'cases': 0})
        rule = ai_store.load_settings()['known_benign'][-1]
        self.assertGreater(rule['until'], time.time())
        r = self.post(self.url('false-positive'), {'addresses': ['9.9.9.10'], 'days': 7, 'reason': 'again'})
        self.assertEqual(r.get_json()['rules'], 0)                 # already accepted

    def test_blocklist(self):
        d = self.client.get(self.url('blocklist')).get_json()
        self.assertIn('9.9.9.10', [i['value'] for i in d['items']])
        r = self.post(self.url('blocklist'), {'values': ['9.9.9.10'], 'format': 'plain', 'name': d['name']})
        self.assertIn('9.9.9.10', r.get_json()['content'])
        self.assertEqual(self.post(self.url('blocklist'), {'values': ['192.0.2.1'], 'format': 'plain'}).status_code, 400)

    def test_to_case_keeps_the_conversation(self):
        r = self.post('/api/ai/conversations/%d/to-case' % self.cid, {'title': 'T', 'severity': 'high', 'lang': 'zh-TW'})
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
        case = self.client.get('/api/ai/cases/%d' % r.get_json()['id']).get_json()
        case = case.get('case', case)
        self.assertEqual(case['title'], 'T')
        self.assertIn('9.9.9.10', case['note'])
        self.assertIn('rule.level:>=12', case['note'])
        self.assertEqual(self.post('/api/ai/conversations/%d/to-case' % self.cid, {'severity': 'x'}).status_code, 400)
        self.assertIn('T', [c['title'] for c in self.client.get('/api/ai/cases').get_json()['cases']])

    def test_share(self):
        s = ai_store.load_settings()
        ai_store.save_settings(dict(s, notify=dict(s.get('notify') or {}, channels=TELEGRAM)))
        with mock.patch.object(ai_notify, 'deliver', return_value=[{'channel': 'telegram', 'ok': True}]) as sent:
            d = self.client.get(self.url('share')).get_json()
            self.assertIn('9.9.9.10', d['preview'])
            self.assertEqual(d['channels'], ['telegram'])
            r = self.post(self.url('share'), {'channels': d['channels'], 'note': 'look\nhere', 'lang': 'en'})
            self.assertEqual(r.get_json()['sent'], ['telegram'])
            self.assertIn('look here', '\n'.join(sent.call_args[0][2]))
        self.assertEqual(self.post(self.url('share'), {'channels': ['nope']}).status_code, 400)

    def test_share_links_the_case_of_the_conversation(self):
        s = ai_store.load_settings()
        notify = dict(s.get('notify') or {}, channels=TELEGRAM)
        ai_store.save_settings(dict(s, notify=notify))
        self.assertIsNone(ai_cases.from_chat(self.cid))
        self.assertFalse(self.client.get(self.url('share')).get_json()['case'])
        case = self.post('/api/ai/conversations/%d/to-case' % self.cid, {'title': 'T', 'severity': 'high'}).get_json()['id']
        self.assertEqual(ai_cases.from_chat(self.cid), case)
        d = self.client.get(self.url('share')).get_json()
        self.assertEqual((d['case'], bool(d['case_linked'])), (case, False))         # no address of this page is set
        ai_store.save_settings(dict(ai_store.load_settings(), notify=dict(notify, link_base='https://mgr.example:5000')))
        self.assertTrue(self.client.get(self.url('share')).get_json()['case_linked'])
        with mock.patch.object(ai_notify, 'deliver', return_value=[{'channel': 'telegram', 'ok': True}]) as sent:
            self.post(self.url('share'), {'channels': ['telegram'], 'lang': 'en'})
        self.assertIn('https://mgr.example:5000/?case=%d' % case, '\n'.join(sent.call_args[0][2]))

    def dashboards(self):
        s = mock.Mock()
        s.request.return_value = s.get.return_value = s.post.return_value = mock.Mock(
            status_code=200, headers={}, text='{}', content=b'{}',
            json=mock.Mock(return_value={'saved_objects': [], 'total': 0, 'attributes': {'title': 'wazuh-alerts-*'},
                                         'version': {'number': '2.19.4'}}))
        return mock.patch.object(web_ui.http_requests, 'Session', return_value=s)

    def test_saved_search_keeps_the_chosen_range(self):
        got = []

        def create(sess, base, objects):
            got.append(json.dumps(objects))
            return 'ss-1'
        body = {'k': 0, 'title': 'SSH', 'url': 'https://d.example', 'username': 'u', 'password': 'pw-secret'}
        with mock.patch.object(ai_dashboard, 'create', side_effect=create), self.dashboards():
            urls = []
            for rng in ('7d', 'answer', "x');alert(1)"):
                r = self.post(self.url('saved-search'), dict(body, range=rng))
                self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
                urls.append(r.get_json()['url'])
        self.assertIn('/discover#/view/ss-1?_g=', urls[0])
        self.assertIn('from:now-7d,to:now)', urls[0])
        self.assertIn("from:'2026-12-09T00:00:00.000Z',to:'2026-12-10T00:00:00.000Z'", urls[1])
        self.assertIn('from:now-24h,to:now)', urls[2])
        self.assertIn('wazuh-findings-v5' if self.MAJOR.startswith('5') else 'wazuh-alerts-', got[0])
        self.assertEqual(self.post(self.url('saved-search'), dict(body, k=77)).status_code, 400)
        self.assertEqual(self.post(self.url('saved-search'), dict(body, title=' ')).status_code, 400)

    def test_searches_of_an_answer_link_to_discover(self):
        ai_store.save_settings(dict(ai_store.load_settings(), dashboard_url='https://d.example'))
        with mock.patch.object(ai_indexer, 'oldest_alert', return_value=''):
            d = self.client.get('/api/ai/conversations/%d' % self.cid).get_json()
        calls = [m for m in d['messages'] if m['role'] == 'assistant'][0]['calls']
        urls = [web_ui.http_requests.utils.unquote(c['dashboard_url']) for c in calls]
        self.assertEqual(len(urls), 4)
        if self.MAJOR.startswith('5'):
            self.assertTrue(all("indexPattern:'wazuh-findings-v5*'" in u for u in urls), urls)
            self.assertNotIn('data.srcip', urls[1])
            self.assertIn('wazuh.rule.level', urls[0])
        else:
            self.assertTrue(all("indexPattern:'wazuh-alerts-*'" in u for u in urls), urls)
            self.assertIn('rule.level:>=12', urls[0])

    def test_handover(self):
        d = self.client.get('/api/ai/handover?hours=12').get_json()
        self.assertEqual([c['id'] for c in d['conversations']], [self.cid])
        self.assertEqual(self.client.get('/api/ai/handover?hours=13').status_code, 400)
        rep = ai_llm.parse_reply({'choices': [{'message': {'content': '## Handover\n- [#%d] checked' % self.cid},
                                               'finish_reason': 'stop'}], 'usage': {'total_tokens': 10}})
        with mock.patch.object(ai_llm, 'chat_stream', return_value=rep), \
                mock.patch.object(ai_llm, 'profile', return_value={'context': 32000, 'source': 'set', 'known': True}):
            r = self.post('/api/ai/handover', {'hours': 12, 'ids': [str(self.cid)], 'llm': 'spark'})        # the page sends strings
            self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
            for _ in range(100):
                st = self.client.get('/api/ai/handover/' + r.get_json()['id']).get_json()
                if st['done']:
                    break
                time.sleep(0.05)
        self.assertEqual(st['error'], '')
        conv = ai_store.chat_messages(st['conversation_id'])
        self.assertIn('Handover', conv[-1]['content'])
        # a handover is not itself material for the next one
        self.assertEqual([c['id'] for c in self.client.get('/api/ai/handover?hours=12').get_json()['conversations']], [self.cid])


class TestFollowupRoutesOn5x(TestFollowupRoutes):
    """The same routes when the session is connected to Wazuh 5.x."""
    MAJOR = '5.0.0'


class TestMarkdown(unittest.TestCase):
    """The chat's own Markdown reader, run in node."""

    @classmethod
    def setUpClass(cls):
        node = shutil.which('node')
        if not node:
            raise unittest.SkipTest('node is not installed')
        path = os.path.join(os.path.dirname(web_ui.__file__), 'static', 'ai_chat.js')
        cls.run_js = lambda self, text: subprocess.run(
            [node, '-e', JS_MARKDOWN, path, text], capture_output=True, text=True, timeout=30)

    def html(self, text):
        r = self.run_js(text)
        self.assertEqual(r.returncode, 0, r.stderr[-600:])
        return r.stdout

    def test_blocks_inside_a_list_stay_in_the_list(self):
        h = self.html('1. First\n   - a\n   - b\n\n   ```bash\n   ls -l\n   ```\n2. Second\n')
        self.assertEqual(h.count('<ol'), 1)
        self.assertEqual(h.count('<ul'), 1)
        self.assertLess(h.index('ls -l'), h.index('Second'))
        self.assertLess(h.index('Second'), h.index('</ol>'))

    def test_a_list_keeps_its_first_number(self):
        self.assertIn('start="3"', self.html('3. three\n4. four\n'))

    def test_only_figures_are_right_aligned(self):
        h = self.html('|Address|Count|\n|---|---|\n|9.9.9.10|60|\n|198.51.100.7|30|\n')
        cells = [x for x in h.split('<t') if '9.9.9.10' in x or '>60' in x]
        self.assertEqual(len(cells), 2)
        self.assertNotIn('num', cells[0])
        self.assertIn('num', cells[1])

    def test_html_of_the_model_is_shown_as_text(self):
        h = self.html('a <img src=x onerror=alert(1)> [x](javascript:alert(1))')
        self.assertNotIn('<img', h)
        self.assertNotIn('href="javascript', h)


JS_MARKDOWN = '''
const noop = () => {}, el = () => new Proxy(function () {}, {get: (t, k) => k === Symbol.toPrimitive ? () => '' : k === 'length' ? 0 : el(),
    apply: () => el(), set: () => true});
global.window = global; global.document = {addEventListener: noop, getElementById: () => null, querySelector: () => null,
    querySelectorAll: () => [], documentElement: {getAttribute: () => 'en', lang: 'en'}, createElement: () => el(), body: el()};
global.addEventListener = noop; global.localStorage = {getItem: () => null, setItem: noop};
global.MutationObserver = function () { this.observe = noop; };
global.matchMedia = () => ({matches: false, addEventListener: noop});
(0, eval)(require('fs').readFileSync(process.argv[1], 'utf8'));
process.stdout.write(window.aicMarkdown(process.argv[2]));
'''


def reply(text, finish='stop'):
    return ai_llm.parse_reply({'choices': [{'message': {'content': text}, 'finish_reason': finish}], 'usage': {'total_tokens': 10}})


def wait_for(get, done):
    for _ in range(200):
        st = get()
        if done(st):
            return st
        time.sleep(0.02)
    raise AssertionError('not finished: %r' % (st,))


class TestSummary(FollowupBase):
    TEXT = json.dumps({'title': 'SSH <b>report</b>', 'summary': 'Seen 90 times from 9.9.9.10, 777 of them at 203.0.113.9.',
                       'findings': [{'title': 'One address', 'detail': 'It is <script>alert(1)</script> 9.9.9.10', 'charts': ['c1', 'zz']}],
                       'recommendations': ['Watch it'], 'limitations': '', 'chart_titles': []})
    DATA = {'ok': True, 'timerange': RANGE, 'group_by': [], 'metrics': [], 'rows': [], 'notes': [], 'count': 90}

    def make(self, body=None, answer=None, **kw):
        stream = mock.patch.object(ai_llm, 'chat_stream', side_effect=answer) if callable(answer) or isinstance(answer, Exception) \
            else mock.patch.object(ai_llm, 'chat_stream', return_value=reply(answer or self.TEXT))
        with stream, mock.patch.object(ai_charts, 'run_spec', return_value=self.DATA):
            r = self.post('/api/ai/conversations/%d/summary' % self.cid, dict({'llm': 'spark', 'lang': 'en'}, **(body or {})))
            if r.status_code != 200:
                return r, None
            jid = r.get_json()['job_id']
            return r, wait_for(lambda: self.client.get('/api/ai/summary-jobs/' + jid).get_json(), lambda d: d['done'])

    def test_a_report_is_made_and_says_what_it_could_not_find(self):
        r, st = self.make()
        self.assertEqual((st['error'], st['warning'], st['progress']), ('', '', 100))
        f = self.client.get(st['download'])
        html = f.get_data(as_text=True)
        self.assertIn("default-src 'none'", f.headers['Content-Security-Policy'])
        self.assertTrue(f.headers['Content-Disposition'].startswith('inline'))
        self.assertTrue(self.client.get(st['download'] + '?download=1').headers['Content-Disposition'].startswith('attachment'))
        self.assertNotIn('<script', html)
        self.assertNotIn('<b>report', html)
        self.assertIn('One address', html)
        for missing in ('777', '203.0.113.9'):                   # neither the conversation nor the queries have it
            self.assertIn(missing, html)
        self.assertEqual(ai_summary.unverified(ai_summary.parse_summary(self.TEXT, {'c1'}), 'Seen 90 times from 9.9.9.10'),
                         ['203.0.113.9', '777'])
        # opening the dialog again finds it; nobody else does
        d = self.client.get('/api/ai/conversations/%d/charts' % self.cid).get_json()
        self.assertEqual(d['job_id'], r.get_json()['job_id'])
        self.assertEqual(len(d['charts']), 4)
        with self.client.session_transaction() as sess:
            sess['api_session'] = dict(sess['api_session'], username='another')
        self.assertEqual(self.client.get(st['download']).status_code, 404)

    def test_without_the_text_there_is_still_a_report(self):
        for answer in ('no json here', ai_llm.LLMError('HTTP 500')):
            _r, st = self.make(answer=answer)
            self.assertEqual(st['error'], '')
            self.assertTrue(st['warning'])
            self.assertEqual(self.client.get(st['download']).status_code, 200)

    def test_a_cut_answer_is_asked_again_with_more_room(self):
        limits = []

        def stream(_server, _messages, max_tokens=0, **_k):
            limits.append(max_tokens)
            return reply('{"summary": "cut', 'length') if len(limits) == 1 else reply(self.TEXT)
        _r, st = self.make(answer=stream)
        self.assertEqual(st['warning'], '')
        self.assertGreater(limits[1], limits[0])

    def test_what_is_refused(self):
        self.assertEqual(self.make({'charts': ['c99']})[0].status_code, 400)
        self.assertEqual(self.make({'llm': 'nope'})[0].status_code, 400)
        empty = ai_store.chat_new_conv('tester', 'empty', 'spark')
        self.assertEqual(self.post('/api/ai/conversations/%d/summary' % empty, {}).status_code, 400)
        theirs = ai_store.chat_new_conv('someone', 'x', 'spark')
        self.assertEqual(self.post('/api/ai/conversations/%d/summary' % theirs, {}).status_code, 404)
        self.assertEqual(self.client.get('/api/ai/conversations/%d/charts' % theirs).status_code, 404)

    def test_every_language_has_every_word(self):
        self.assertTrue(ai_summary.parse_summary('```json\n%s\n```' % self.TEXT, {'c1'}))
        self.assertIsNone(ai_summary.parse_summary('[]', set()))
        for lang in ('zh-TW', 'ja'):
            _r, st = self.make({'lang': lang, 'title': 'My title', 'charts': []})
            self.assertIn('My title', self.client.get(st['download']).get_data(as_text=True))


class TestCron(unittest.TestCase):
    def at(self, *a):
        return time.mktime(tuple(a) + (0,) * (6 - len(a)) + (0, 0, -1))

    def test_next_run(self):
        t = self.at(2026, 12, 23, 8, 30)                          # a Wednesday
        for cron, want in (('0 9 * * *', (2026, 12, 23, 9, 0)), ('0 8 * * *', (2026, 12, 24, 8, 0)),
                           ('*/15 * * * *', (2026, 12, 23, 8, 45)), ('0 9 * * mon-fri', (2026, 12, 23, 9, 0)),
                           ('0 9 * * 1', (2026, 12, 28, 9, 0)), ('0 9 * * 7', (2026, 12, 27, 9, 0)),
                           ('0 0 1 * *', (2027, 1, 1, 0, 0)), ('0 0 29 2 *', (2028, 2, 29, 0, 0)),
                           ('0 9 1 * 1', (2026, 12, 28, 9, 0))):   # both day fields set: either one
            self.assertEqual(ai_schedule.next_run(cron, t), self.at(*want), cron)

    def test_what_is_not_a_time(self):
        for bad in ('', '* * * *', '60 * * * *', '0 24 * * *', '0 0 30 2 *', '*/0 * * * *', '5-1 * * * *', 'a b c d e',
                    '0 9 * * *; id'):
            self.assertTrue(ai_schedule.cron_problem(bad), bad)


class TestSchedules(FollowupBase):
    Q = {'name': 'Morning', 'question': 'what happened?', 'cron': '0 8 * * *', 'llm': 'spark', 'lang': 'en', 'notify': True}
    RES = {'answer': 'Nothing unusual.', 'calls': [COUNT], 'tools': [], 'tokens': 5, 'model': 'm', 'elapsed_ms': 1,
           'truncated': False, 'notes': [], 'checks': [], 'followups': [], 'chart_ideas': [], 'error': ''}

    def add(self, **kw):
        r = self.post('/api/ai/schedules', dict(self.Q, **kw))
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
        return r.get_json()['id']

    def run_with(self, sid, res, **mail):
        with mock.patch.object(ai_chat, 'run_chat', return_value=res), mock.patch.object(ai_schedule, '_api', return_value=None), \
                mock.patch.object(ai_indexer, 'server_major', return_value=4), \
                mock.patch.object(ai_notify, 'send_one', **mail) as send, \
                mock.patch.object(ai_notify, 'deliver', return_value=[{'channel': 'slack', 'ok': True}]) as deliver:
            return ai_schedule.run(sid), send, deliver

    def mail(self):
        s = ai_store.load_settings()
        ch = dict((s.get('notify') or {}).get('channels') or {},
                  email={'enabled': False, 'smtp_host': 'mail.example', 'from_addr': 'a@example.com', 'password': 'pw-secret'})
        ai_store.save_settings(dict(s, notify=dict(s.get('notify') or {}, channels=ch)))

    def test_saved_changed_listed_and_deleted(self):
        sid = self.add()
        self.assertEqual(self.post('/api/ai/schedules', dict(self.Q, id=sid, name='Evening', cron='0 20 * * *')).get_json()['id'], sid)
        rows = self.client.get('/api/ai/schedules').get_json()['schedules']
        self.assertEqual([(q['id'], q['name'], q['username']) for q in rows], [(sid, 'Evening', 'tester')])
        self.assertTrue(rows[0]['next_run'])
        self.assertEqual(self.client.delete('/api/ai/schedules/%d' % sid).status_code, 200)
        self.assertEqual(self.client.delete('/api/ai/schedules/%d' % sid).status_code, 404)

    def test_what_is_refused(self):
        for bad in ({'name': ' '}, {'question': ''}, {'cron': '99 * * * *'}, {'llm': 'nope'}, {'recipients': 'x'},
                    {'recipients': 'a@example.com'}, {'question': 'x' * 4001}, {'id': 12345}):
            self.assertIn(self.post('/api/ai/schedules', dict(self.Q, **bad)).status_code, (400, 404), bad)

    def test_an_answer_is_kept_and_announced(self):
        sid = self.add()
        out, _send, deliver = self.run_with(sid, self.RES)
        self.assertEqual((out['status'], out['error']), ('ok', ''))
        self.assertIn('Nothing unusual.', '\n'.join(deliver.call_args[0][2]))
        row = ai_schedule.row(ai_schedule.get(sid))
        self.assertEqual((row['last_status'], row['last_conversation_id']), ('ok', out['conversation_id']))
        self.assertEqual(ai_store.chat_messages(out['conversation_id'])[-1]['content'], 'Nothing unusual.')

    def test_mail_and_a_mail_that_fails(self):
        self.mail()
        sid = self.add(recipients='x@example.com, y@example.com', notify=False)
        out, send, deliver = self.run_with(sid, self.RES)
        self.assertEqual((out['status'], out['mailed']), ('ok', 2))
        self.assertIn('Nothing unusual.', '\n'.join(send.call_args[0][3]))
        deliver.assert_not_called()
        out, send, deliver = self.run_with(sid, self.RES, side_effect=RuntimeError('refused pw-secret'))
        self.assertEqual(out['status'], 'failed')
        self.assertNotIn('pw-secret', out['error'] + str(deliver.call_args[0][1:]))
        deliver.assert_called_once()                              # always said, also without "notify"

    def test_an_answer_that_could_not_be_checked_is_not_sent_as_a_result(self):
        self.mail()
        sid = self.add(recipients='x@example.com')
        for res in (dict(self.RES, calls=[]), dict(self.RES, calls=[dict(COUNT, ok=False, error='down')])):
            if not ai_schedule.unchecked(res):
                continue
            out, send, deliver = self.run_with(sid, res)
            self.assertEqual(out['status'], 'failed')
            send.assert_not_called()
            self.assertNotIn('Nothing unusual.', '\n'.join(deliver.call_args[0][2]))
        self.assertTrue(ai_schedule.unchecked(dict(self.RES, calls=[dict(COUNT, ok=False, error='down')])))

    def test_no_other_server_than_the_chosen_one(self):
        sid = self.add()
        self.post('/api/ai/settings', {'llm_servers': [dict(SPARK, name='other')]})
        out, _s, _d = self.run_with(sid, self.RES)
        self.assertEqual(out['status'], 'failed')
        self.assertIn('spark', out['error'])
        self.post('/api/ai/settings', {'chat_enabled': False})
        self.assertEqual(self.run_with(sid, self.RES)[0]['status'], 'skipped')

    def test_run_by_hand_once_at_a_time_and_due(self):
        sid = self.add()
        ai_schedule._RUNNING.add(sid)
        try:
            self.assertEqual(self.post('/api/ai/schedules/%d/run' % sid, {}).status_code, 409)
        finally:
            ai_schedule._RUNNING.discard(sid)
        with mock.patch.object(ai_schedule, '_go') as go:
            self.assertEqual(self.post('/api/ai/schedules/%d/run' % sid, {}).status_code, 202)
            wait_for(lambda: go.called, bool)
        ai_schedule._RUNNING.discard(sid)
        nxt = ai_schedule.next_run('0 8 * * *', time.time())
        self.assertEqual(ai_schedule.due(nxt - 30, nxt), [sid])
        self.assertEqual(ai_schedule.due(nxt, nxt + 30), [])
        self.post('/api/ai/schedules', dict(self.Q, id=sid, enabled=False))
        self.assertEqual(ai_schedule.due(nxt - 30, nxt), [])


class TestOpenLinks(RouteBase):
    def test_a_link_survives_the_login_page(self):
        anon = self.app.test_client()
        self.assertEqual(anon.get('/?c=12&x=1').status_code, 302)
        with anon.session_transaction() as sess:
            self.assertEqual(sess['open_after_login'], {'c': '12'})
        anon.get('/?c=//evil.example')
        with anon.session_transaction() as sess:
            self.assertEqual(sess['open_after_login'], {})


if __name__ == '__main__':
    unittest.main()
