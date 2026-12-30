"""ai_flows: what is always done when a case of a kind opens. Nothing in it may change a host without a person."""
import json
import os
import sys
import time
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, 'tests'))
from lib import ai_actions, ai_auto, ai_cases, ai_casework, ai_flows, ai_indexer, ai_investigate, ai_notify, ai_store  # noqa: E402
from test_ai import RouteBase, SPARK  # noqa: E402

PLAN = {'name': 'Web shell', 'enabled': True, 'reopened': False, 'cond': {'level': 10, 'rules': ['100100-100199', '5763'], 'agents': ['web-*'], 'words': []},
        'steps': [{'do': 'task', 'text': 'Keep a copy on {agents} ({sources}, {nothing})', 'required': True}, {'do': 'note', 'text': 'Case {case}'}, {'do': 'owner', 'text': 'alice'}, {'do': 'priority', 'value': 1}]}


def member(rule='100101', agent='web-01', level=12, text='Web shell found'):
    return {'rule_id': rule, 'agent_id': '001', 'agent_name': agent, 'description': text, 'level': level, 'count': 3, 'first': '2026-12-30T01:00:00Z', 'last': '2026-12-30T02:00:00Z'}


def case(members=None, opened=None, ts=None, status='open'):
    now = time.time()
    return int(ai_store._write('INSERT INTO ai_case (ts, updated, status, title, members, entities, first, last, level, by, reason, opened) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)',
                               (ts or now, now, status, 'Web shell on web-01', json.dumps(members if members is not None else [member()]), json.dumps(['source:203.0.113.7', 'account:bob']),
                                '2026-12-30T01:00:00Z', '2026-12-30T02:00:00Z', 12, '', '', opened or now)))


def no_api():
    raise AssertionError('no Wazuh session is needed for this')


class TestPlans(RouteBase):
    def ready(self, **change):
        return ai_flows.save(dict(PLAN, **change), 'alice')

    def test_what_a_plan_may_say(self):
        for bad in ({'name': ''}, {'name': 'x' * 101}, {'cond': {}}, {'cond': {'level': 17}}, {'cond': {'rules': ['1-']}}, {'cond': {'rules': ['200-100']}}, {'cond': {'agents': 5}},
                    {'steps': []}, {'steps': [{'do': 'run', 'text': 'rm -rf /'}]}, {'steps': [{'do': 'task', 'text': ' '}]}, {'steps': [{'do': 'priority', 'value': 5}]},
                    {'steps': [{'do': 'owner', 'text': 'a\nb'}]}, {'steps': [{'do': 'note', 'text': 'x'}] * 21}, {'steps': 'x'}, {'steps': [None]}):
            with self.assertRaises(ai_flows.FlowError, msg=bad):
                ai_flows.clean(dict(PLAN, **bad))
        self.assertEqual(ai_flows.clean(dict(PLAN, cond={'rules': ' 5763 \n100100 - 100199, 5763', 'level': ''}))['cond'], {'level': 0, 'rules': ['5763', '100100-100199'], 'agents': [], 'words': []})
        self.assertEqual(ai_flows.clean(dict(PLAN, steps=[{'do': 'block', 'command': 'x', 'approved': True}]))['steps'], [{'do': 'block'}], 'nothing else is kept')

    def test_when_it_applies(self):
        fit = lambda *m, **c: ai_flows.fits({'cond': dict({'level': 0, 'rules': [], 'agents': [], 'words': []}, **c)}, {'members': list(m)})    # noqa: E731
        self.assertTrue(fit(member(), level=12, rules=['100100-100199'], agents=['WEB-*'], words=['SHELL', 'x']))
        for c in ({'level': 13}, {'rules': ['100102']}, {'agents': ['web']}, {'words': ['trojan']}):
            self.assertFalse(fit(member(), **c), c)
        self.assertFalse(fit(member(level=15, agent='db'), member(level=3), level=10, agents=['web-*']), 'one incident has to meet all of them')
        self.assertFalse(fit(level=0, words=['x']), 'a case without incidents')
        self.assertFalse(fit(member(rule='odd'), rules=['1-999999']))

    def test_the_steps_run_once_for_each_opening(self):
        old = case(opened=time.time() - 60)
        f = self.ready()
        new = case()
        self.assertEqual(ai_flows.tick(no_api), [(f['id'], new)], 'not on a case opened before the plan was turned on')
        self.assertEqual(ai_flows.tick(no_api), [])
        c, items = ai_cases.get_case(new), ai_casework.items(new)
        self.assertEqual((c['owner'], c['priority'], c['acked']), ('alice', 1, None), 'a program taking notes is nobody taking the case')
        self.assertEqual([(t['text'], t['required'], t['by']) for t in items['tasks']], [('Keep a copy on web-01 (203.0.113.7, {nothing})', 1, 'plan')])
        self.assertEqual([n['text'] for n in items['notes']], ['Case #%d' % new])
        self.assertIn('response plan "Web shell"', items['history'][-1]['text'])
        self.assertEqual(ai_casework.items(old)['tasks'], [])
        # opened again: only a plan that says so
        ai_cases.set_state(new, 'closed', 'bob')
        ai_store._write('UPDATE ai_case SET ts=ts-100 WHERE id=?', (new,))
        ai_cases.set_state(new, 'open', 'bob')
        self.assertEqual(ai_flows.tick(no_api), [])
        ai_flows.save(dict(PLAN, reopened=True), 'alice', f['id'])
        self.assertEqual(ai_flows.tick(no_api), [(f['id'], new)])
        self.assertEqual([r['result'][:7] for r in ai_flows.runs(new)[0]['results']], ['done', 'done', 'skipped', 'skipped'], 'what a person or an earlier run set is kept')
        self.assertEqual(ai_flows.tick(no_api), [])

    def test_off_and_on_again_does_not_run_on_what_is_open(self):
        f = self.ready(enabled=False)
        case()
        self.assertEqual(ai_flows.tick(no_api), [])
        ai_flows.save(PLAN, 'alice', f['id'])
        self.assertEqual(ai_flows.tick(no_api), [])
        cid = case([member('1', level=3)])
        self.assertEqual(ai_flows.tick(no_api), [])
        ai_store._write('UPDATE ai_case SET members=? WHERE id=?', (json.dumps([member('1', level=3), member()]), cid))
        self.assertEqual(ai_flows.tick(no_api), [(f['id'], cid)], 'a case that comes to fit later')

    def test_a_step_that_fails_does_not_stop_the_others(self):
        f = self.ready(steps=[{'do': 'investigate'}, {'do': 'block'}, {'do': 'notify', 'text': ''}, {'do': 'note', 'text': 'last'}])
        cid = case()
        with mock.patch.object(ai_store, 'server_by_name', side_effect=RuntimeError('broken')), mock.patch.object(ai_actions, 'local_is_wazuh5', return_value=False), \
                mock.patch.object(ai_indexer, 'search', side_effect=ai_indexer.IndexerError('down')):
            ai_flows.tick(no_api)
        got = {r['do']: r['result'] for r in ai_flows.runs(cid)[0]['results']}
        self.assertEqual(got, {'investigate': 'failed: broken', 'block': 'failed: down', 'notify': 'skipped: no notification channel is on', 'note': 'done'})
        self.assertEqual(ai_flows.tick(no_api), [], 'and is not tried for ever')
        self.assertEqual(f['name'], 'Web shell')

    def test_a_block_is_only_proposed(self):
        self.ready(steps=[{'do': 'block'}])
        ai_store.save_settings(dict(ai_store.load_settings(), never_block=['198.51.0.0/16'], own_addresses=['8.8.4.0/24']))
        rows = {'data.srcip': [('8.8.8.8', '001', 40), ('10.0.0.9', '001', 9), ('8.8.4.4', '001', 8), ('1.1.1.1', '000', 7), ('9.9.9.9', '002', 3)]}

        def search(_index, body, *a, **k):
            field = body['aggs']['ip']['terms']['field']
            return {'aggregations': {'ip': {'buckets': [{'key': ip, 'agent': {'buckets': [{'key': ag, 'doc_count': n, 'rule': {'buckets': [{'key': '5763'}]}}]}} for ip, ag, n in rows.get(field, [])]}}}
        run = mock.Mock(side_effect=AssertionError('nothing may be sent to an agent'))
        with mock.patch.object(ai_indexer, 'search', search), mock.patch.object(ai_actions, 'local_is_wazuh5', return_value=False), mock.patch.object(ai_actions, 'run_proposal', run):
            cid = case()
            ai_flows.tick(no_api)
            self.assertEqual(ai_flows.runs(cid)[0]['results'], [{'do': 'block', 'result': 'proposed: 8.8.8.8, 9.9.9.9'}])
            props = ai_store.list_proposals()
            self.assertEqual(sorted((p['status'], p['params']['ip'], p['params']['agent_id'], p['rule_id']) for p in props), [('proposed', '8.8.8.8', '001', '5763'), ('proposed', '9.9.9.9', '002', '5763')])
            second = case()
            ai_flows.tick(no_api)
            self.assertIn('waiting already', ai_flows.runs(second)[0]['results'][0]['result'])
            self.assertEqual(len(ai_store.list_proposals()), 2)
        with mock.patch.object(ai_actions, 'local_is_wazuh5', return_value=True):
            cid = case()
            ai_flows.tick(no_api)
        self.assertIn('Wazuh 5.0 removed', ai_flows.runs(cid)[0]['results'][0]['result'])

    def test_investigation_and_message(self):
        self.ready(steps=[{'do': 'investigate'}, {'do': 'notify', 'text': 'Look at {title}'}])
        cid = case()
        sent = []
        with mock.patch.object(ai_store, 'server_by_name', return_value=mock.Mock(name='s')), mock.patch.object(ai_store, 'budget_left', return_value=None), \
                mock.patch.object(ai_investigate, 'start', return_value=(7, None)) as start, mock.patch.object(ai_notify, '_has_channel', return_value=True), \
                mock.patch.object(ai_notify, '_background', lambda n, title, lines, what: sent.append((title, lines, what))):
            ai_flows.tick(lambda: 'session')
        self.assertEqual((start.call_args.args[2], start.call_args.args[4]['id']), ('session', cid))
        self.assertEqual((sent[0][1][0], sent[0][2]), ('Look at Web shell on web-01', 'plan'))
        self.assertIn('Web shell', sent[0][0])
        self.assertEqual([r['result'] for r in ai_flows.runs(cid)[0]['results']], ['started: investigation #7', 'sent'])

    def test_a_case_a_page_found_first_is_still_announced(self):
        """The page groups the incidents as well as the background run: whoever finds a case tells."""
        cid = case()
        self.post('/api/ai/settings', {'enabled': True, 'llm_servers': [SPARK]})
        with mock.patch.object(ai_cases, 'refresh', return_value={'new_ids': [cid], 'reopened_ids': []}), mock.patch.object(ai_notify, 'notify_case') as told:
            self.assertEqual(self.client.get('/api/ai/cases?refresh=1').status_code, 200)
        self.assertEqual(told.call_args.args[1]['id'], cid)
        with mock.patch.object(ai_notify, 'notify_case') as told:
            ai_auto.announce({}, {'new_ids': list(range(9)), 'reopened_ids': [cid]})
        self.assertEqual(told.call_count, 6)


class TestRoutes(RouteBase):
    def test_all_of_them(self):
        self.assertIn(self.client.get('/api/ai/flows').status_code, (403, 409), 'AI is off')
        self.post('/api/ai/settings', {'enabled': True, 'llm_servers': [SPARK]})
        for lang in ('en', 'zh-TW', 'ja', 'xx'):
            d = self.client.get('/api/ai/flows?lang=' + lang).get_json()
            self.assertEqual((d['plans'], len(d['examples'])), ([], 3))
            for x in d['examples']:
                self.assertFalse(ai_flows.clean(x)['enabled'], 'an example starts turned off')
        r = self.post('/api/ai/flows', PLAN)
        self.assertEqual(r.status_code, 200, r.get_json())
        p = r.get_json()['plan']
        self.assertEqual(self.post('/api/ai/flows', PLAN).status_code, 400, 'the same name')
        self.assertEqual(self.post('/api/ai/flows', {'name': 'x'}).status_code, 400)
        url = '/api/ai/flows/%d' % p['id']
        put = lambda b: self.client.put(url, json=b, headers=self.H if hasattr(self, 'H') else {})    # noqa: E731
        self.assertEqual(put(dict(PLAN, name='Other', updated=p['updated'])).status_code, 200)
        self.assertEqual(put(dict(PLAN, updated=p['updated'])).status_code, 409, 'someone else changed it')
        self.assertEqual(put(dict(PLAN, updated='x')).status_code, 400)
        cid = case()
        r = self.post('/api/ai/flows/preview', dict(PLAN, cond={'level': 12}))
        self.assertEqual((r.get_json()['matching'], r.get_json()['cases'][0]['id']), (1, cid))
        self.assertEqual(self.post('/api/ai/cases/%d/flows/%d' % (cid, p['id']), {}).status_code, 200)
        self.assertEqual(ai_flows.runs(cid)[0]['by'], ai_casework.items(cid)['history'][-1]['by'])
        d = self.client.get('/api/ai/cases/%d' % cid).get_json()['plans']
        self.assertEqual((len(d['runs']), d['plans']), (1, [{'id': p['id'], 'name': 'Other', 'fits': True}]))
        ai_cases.set_state(cid, 'closed', 'bob')
        self.assertEqual(self.post('/api/ai/cases/%d/flows/%d' % (cid, p['id']), {}).status_code, 400)
        self.assertEqual(self.post('/api/ai/cases/999/flows/%d' % p['id'], {}).status_code, 404)
        self.assertEqual(self.post('/api/ai/cases/x/flows/1', {}).status_code, 404)
        self.assertEqual(self.client.delete(url).status_code, 200)
        self.assertEqual(self.client.delete(url).status_code, 404)
        self.assertEqual(len(ai_flows.runs(cid)), 1, 'what it did stays')


if __name__ == '__main__':
    unittest.main()
