"""AI SOC phase 1: response verification, cases, investigations, MISP and Cortex, pack playbooks."""
import json
import os
import sys
import time
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, 'tests'))
from lib import ai_analysis, ai_cases, ai_casework, ai_indexer, ai_intel, ai_notify, ai_investigate, ai_llm, ai_past, ai_playbooks, ai_store, ai_verify  # noqa: E402
from test_ai import SPARK, AIDirs, RouteBase  # noqa: E402


def _proposal(action='block_ip', params=None, result=None, sent=None, verify=None):
    aid = ai_store.add_analysis({'rule_id': '5712', 'agent_id': '018'})
    pid = ai_store.add_proposal(aid, '5712', '018', action, params or {'ip': '8.8.8.8', 'agent_id': '018'}, 'x')
    ai_store.decide_proposal(pid, 'running', 'tester')
    ai_store.decide_proposal(pid, 'done', 'tester', result or {'timeout': 2400}, only_if='running')
    if sent is not None:
        ai_store._write('UPDATE proposal SET decided_ts=? WHERE id=?', (sent, pid))
    if verify:
        ai_store.set_verification(pid, verify)
    return ai_store.get_proposal(pid)


class TestVerification(AIDirs):
    def _hits(self, *cmds):
        return [{'timestamp': '2026-12-13T10:00:0%dZ' % i, 'data': {'command': c}} for i, c in enumerate(cmds)]

    def test_block_states(self):
        now = time.time()
        p = _proposal(sent=now - 60)
        with mock.patch.object(ai_verify, '_search', return_value=[]):
            self.assertEqual(ai_verify.verify(p, now)['state'], 'sent')                  # just sent
            self.assertEqual(ai_verify.verify(p, now + ai_verify.REPORT_WAIT)['state'], 'not_seen')
        with mock.patch.object(ai_verify, '_search', return_value=self._hits('add')):
            v = ai_verify.verify(p, now)
            self.assertEqual(v['state'], 'executed')
            self.assertIn('lift_due', v)
            self.assertEqual(ai_verify.verify(p, now + 2400 + ai_verify.LIFT_GRACE + 60)['state'], 'not_lifted')
        with mock.patch.object(ai_verify, '_search', return_value=self._hits('add', 'delete')):
            self.assertEqual(ai_verify.verify(p, now + 2500)['state'], 'lifted')

    def test_block_query_names_the_agent_the_rules_and_the_address(self):
        p = _proposal(sent=time.time())
        with mock.patch.object(ai_indexer, 'search', return_value={'hits': {'hits': []}}) as s:
            ai_verify.verify(p)
        body = json.dumps(s.call_args[0][1])
        for x in ('"018"', '"651"', '"652"', '"657"', '8.8.8.8'):
            self.assertIn(x, body)

    def test_quarantine(self):
        p = _proposal('quarantine_file', {'rule': 'Webshell_X', 'file': '/var/www/x.php', 'agent_id': '018'}, {}, time.time())
        moved = [{'timestamp': 't', 'data': {'yara': {'message': 'moved /var/www/x.php to /var/ossec/quarantine/1 (Webshell_X, sha256 aa)'}}}]
        refused = [{'timestamp': 't', 'data': {'yara': {'message': 'refused /var/www/x.php: Webshell_X does not match it on a rescan'}}}]
        with mock.patch.object(ai_verify, '_search', return_value=moved):
            self.assertEqual(ai_verify.verify(p)['state'], 'done')
        with mock.patch.object(ai_verify, '_search', return_value=refused):
            v = ai_verify.verify(p)
            self.assertEqual(v['state'], 'refused')
            self.assertIn('does not match', v['detail'])

    def test_run_stores_changes_audits_problems_and_skips_final(self):
        p = _proposal(sent=time.time() - 3600)
        done = _proposal(sent=time.time() - 3600, verify={'state': 'lifted'})
        with mock.patch.object(ai_verify, '_search', return_value=[]):
            changed = ai_verify.run()
        self.assertEqual(changed, [(p['id'], 'sent', 'not_seen')])
        self.assertEqual(ai_store.get_proposal(p['id'])['verify']['state'], 'not_seen')
        self.assertEqual(ai_store.get_proposal(done['id'])['verify']['state'], 'lifted')
        self.assertTrue(any(a['action'] == 'response_not_seen' for a in ai_store.recent_audit(20)))

    def test_indexer_error_keeps_the_state(self):
        p = _proposal(sent=time.time() - 3600, verify={'state': 'executed'})
        with mock.patch.object(ai_verify, '_search', side_effect=ai_indexer.IndexerError('down')):
            self.assertEqual(ai_verify.run(), [])
        self.assertEqual(ai_store.get_proposal(p['id'])['verify']['state'], 'executed')


def _inc(rule, agent, ents, first='2026-01-01T10:00:00Z', last='2026-01-01T10:30:00Z', level=10):
    return {'rule_id': rule, 'agent_id': agent, 'agent_name': 'h' + agent, 'description': 'd', 'level': level, 'count': 3,
            'first': first, 'last': last, 'entities': sorted(ents)}


class TestCaseGrouping(unittest.TestCase):
    def test_two_shared_entities_link(self):
        g = ai_cases.group([_inc('5712', '001', {'source:203.0.113.5', 'account:bob'}),
                            _inc('100837', '002', {'source:203.0.113.5', 'account:bob'}),
                            _inc('31101', '003', {'source:203.0.113.5'})])        # one shared address: not linked
        self.assertEqual(len(g), 1)
        self.assertEqual({m['agent_id'] for m in g[0]['members']}, {'001', '002'})
        self.assertEqual(g[0]['entities'], ['account:bob', 'source:203.0.113.5'])
        self.assertEqual(ai_cases.HASH_MIN_LEVEL, 10)

    def test_several_shared_addresses_alone_do_not_link(self):
        g = ai_cases.group([_inc('31151', '001', {'source:203.0.113.5', 'source:203.0.113.6', 'source:203.0.113.7'}),
                            _inc('31333', '001', {'source:203.0.113.5', 'source:203.0.113.6', 'source:203.0.113.7'})])
        self.assertEqual(g, [])

    def test_a_shared_hash_alone_links(self):
        g = ai_cases.group([_inc('554', '001', {'hash:' + 'a' * 64}), _inc('92213', '002', {'hash:' + 'a' * 64})])
        self.assertEqual(len(g), 1)

    def test_far_apart_in_time_do_not_link(self):
        g = ai_cases.group([_inc('5712', '001', {'source:203.0.113.5', 'account:bob'}),
                            _inc('100837', '002', {'source:203.0.113.5', 'account:bob'},
                                 first='2026-01-01T14:00:00Z', last='2026-01-01T14:10:00Z')])
        self.assertEqual(g, [])

    def test_an_entity_in_most_incidents_links_nothing(self):
        incs = [_inc(str(5000 + i), '%03d' % i, {'source:198.51.100.1', 'account:monitor'}) for i in range(8)]
        self.assertEqual(ai_cases.group(incs), [])

    def test_an_outside_address_on_every_host_is_a_case(self):
        """What a site's own monitor has in common with everything links nothing; an attack on every host does."""
        incs = [_inc('5712', '%03d' % i, {'source:192.88.99.7', 'account:admin'}) for i in range(8)]
        g = ai_cases.group(incs)
        self.assertEqual([len(x['members']) for x in g], [8])
        self.assertEqual(g[0]['shared_by_all'], ['account:admin', 'source:192.88.99.7'])

    def test_the_groups_are_those_of_comparing_every_pair(self):
        """The links are found through the shared values. This compares with the plain definition: two incidents
        belong together when they share a file, or a source and an account, less than two hours apart."""
        import random
        rnd = random.Random(3)
        for _ in range(60):
            incs = []
            for i in range(30):
                t = rnd.randrange(0, 20)
                ents = {'source:10.0.0.%d' % rnd.randrange(9) for _ in range(rnd.randrange(3))} | {'account:u%d' % rnd.randrange(9) for _ in range(rnd.randrange(3))}
                if rnd.random() < .2:
                    ents.add('hash:%d' % rnd.randrange(6))
                incs.append(_inc(str(i), '001', ents, first='2026-01-01T%02d:00:00Z' % t, last='2026-01-01T%02d:30:00Z' % (t + rnd.randrange(4))))
            n = {e: sum(e in x['entities'] for x in incs) for x in incs for e in x['entities']}
            common = {e for e, c in n.items() if c >= 5 and c > ai_cases.COMMON_SHARE * 30}
            sets = [set(x['entities']) - common for x in incs]
            left, want = set(range(30)), []
            while left:
                todo, comp = [left.pop()], set()
                while todo:
                    i = todo.pop()
                    comp.add(i)
                    for j in list(left):
                        kinds = {e.split(':')[0] for e in sets[i] & sets[j]}
                        near = all(ai_cases._ts(incs[p]['first']) <= ai_cases._ts(incs[q]['last']) + ai_cases.GAP for p, q in ((i, j), (j, i)))
                        if near and ('hash' in kinds or len(kinds) > 1):
                            left.discard(j)
                            todo.append(j)
                if len(comp) > 1:
                    want.append(sorted(str(i) for i in comp))
            self.assertEqual(sorted(sorted(m['rule_id'] for m in g['members']) for g in ai_cases.group(incs)), sorted(want))

    def test_a_rule_on_more_agents_than_one_answer_lists(self):
        """An outbreak: every agent is read, in parts."""
        def search(index, body):
            rules = body['aggs'].get('rules')
            part = (body['aggs'].get('agents') or {}).get('terms', {}).get('include')
            ids = [i for i in range(430) if not part or i % part['num_partitions'] == part['partition']]
            asked.append(part)
            row = lambda i: {'key': '%03d' % i, 'doc_count': 6, 'lvl': {'value': 10}, 'first': {'value_as_string': '2026-01-01T10:00:00Z'}, 'last': {'value_as_string': '2026-01-01T10:05:00Z'},     # noqa: E731
                             'data.srcip': {'buckets': [{'key': '192.88.99.7'}]}, 'data.dstuser': {'buckets': [{'key': 'admin'}]}}
            if rules:
                return {'aggregations': {'rules': {'buckets': [{'key': '5712', 'n': {'value': 430}, 'agents': {'buckets': [row(i) for i in ids[:50]]}}]}}}
            return {'aggregations': {'agents': {'buckets': [row(i) for i in ids]}}}
        asked = []
        with mock.patch.object(ai_indexer, 'search', search):
            got = ai_cases.incidents_with_entities()
        self.assertEqual((len({x['agent_id'] for x in got}), len(asked)), (430, 4))
        self.assertEqual(len(ai_cases.group(got)[0]['members']), 430)

    def test_titles_are_readable(self):
        g = {'members': [{'rule_id': '906215', 'agent_id': '047', 'agent_name': 'dev1', 'level': 12, 'count': 5,
                          'description': '[HIGH] Web application artefact', 'files': ['jt-zbr-doc.jar']},
                         {'rule_id': '100806', 'agent_id': '002', 'agent_name': 'mail1', 'level': 15, 'count': 2,
                          'description': '[CRITICAL] Non-stock module in the Zimbra Java extension directory', 'files': []}],
             'entities': ['hash:' + 'a' * 64, 'hash:' + 'b' * 64]}
        t = ai_cases._title(g)
        self.assertTrue(t.startswith('Non-stock module in the Zimbra Java extension directory (+1 rules) on dev1, mail1'), t)
        self.assertIn('same files: jt-zbr-doc.jar', t)
        self.assertNotIn('a' * 64, t)
        g['members'][0]['files'] = []
        self.assertIn('2 identical files', ai_cases._title(g))

    def test_generic_accounts_are_not_entities(self):
        for a in ('SYSTEM', 'NT AUTHORITY\\SYSTEM', 'PC-004$', '-', 'Network Service'):
            self.assertEqual(ai_cases._norm_account(a), '', a)
        self.assertEqual(ai_cases._norm_account('JASON\\Bob'), 'bob')


class TestCaseStore(AIDirs):
    def test_refresh_creates_then_extends_a_case(self):
        a = _inc('5712', '001', {'source:203.0.113.5', 'account:bob'})
        b = _inc('100837', '002', {'source:203.0.113.5', 'account:bob'})
        c = _inc('60122', '003', {'source:203.0.113.5', 'account:bob'})
        with mock.patch.object(ai_cases, 'incidents_with_entities', return_value=[a, b]):
            r = ai_cases.refresh()
        self.assertEqual((r['new'], r['updated']), (1, 0))
        with mock.patch.object(ai_cases, 'incidents_with_entities', return_value=[a, b, c]):
            r = ai_cases.refresh()
        self.assertEqual((r['new'], r['updated']), (0, 1))
        case = ai_cases.list_cases()[0]
        self.assertEqual(len(case['members']), 3)
        self.assertTrue(ai_cases.set_state(case['id'], 'closed', 'alice', 'scanner'))
        self.assertEqual(ai_cases.list_cases('open'), [])
        with mock.patch.object(ai_cases, 'incidents_with_entities', return_value=[a, b]):
            r = ai_cases.refresh()                                       # the same alerts: it stays closed
        self.assertEqual((r['new'], r['reopened']), (0, 0))
        self.assertEqual(ai_cases.get_case(case['id'])['status'], 'closed')
        later = dict(b, last='2099-01-01T00:00:00Z')
        with mock.patch.object(ai_cases, 'incidents_with_entities', return_value=[a, later]):
            r = ai_cases.refresh()                                       # alerts after the closing open it again
        self.assertEqual((r['new'], r['reopened']), (0, 1))
        self.assertEqual(ai_cases.get_case(case['id'])['status'], 'open')
        self.assertEqual(ai_cases.get_case(case['id'])['by'], 'auto')

    def test_timeline_merges_alerts_analyses_and_responses(self):
        case = {'id': 1, 'members': [{'rule_id': '5712', 'agent_id': '018'}], 'first': '2026-12-13T10:00:00Z',
                'last': '2026-12-13T10:30:00Z'}
        _proposal(sent=time.time())
        hits = {'hits': {'total': {'value': 1}, 'hits': [{'_source': {'timestamp': '2026-12-13T10:01:00Z',
                                                                       'rule': {'id': '5712', 'level': 10, 'description': 'brute force'},
                                                                       'agent': {'id': '018', 'name': 'web'},
                                                                       'data': {'srcip': '203.0.113.5', 'dstuser': 'bob'}}}]}}
        with mock.patch.object(ai_indexer, 'search', return_value=hits):
            tl = ai_cases.timeline(case)
        kinds = [e['kind'] for e in tl]
        self.assertIn('alert', kinds)
        self.assertIn('analysis', kinds)
        self.assertIn('response', kinds)
        self.assertEqual([e for e in tl if e['kind'] == 'alert'][0]['source'], '203.0.113.5')
        self.assertEqual(tl, sorted(tl, key=lambda e: e['ts']))


class TestPastCases(AIDirs):
    """ai_past: what people decided about similar cases."""

    def case(self, members, ents, title='t'):
        cid = ai_cases.create(title, 10, 'alice', '', 'test')
        ai_store._write('UPDATE ai_case SET members=?, entities=? WHERE id=?',
                        (json.dumps([{'rule_id': r, 'agent_id': a} for r, a in members]), json.dumps(sorted(ents)), cid))
        return cid

    def test_what_counts_as_similar(self):
        same = self.case([('5712', '001')], {'source:203.0.113.5'})
        shared = self.case([('100', '009')], {'source:203.0.113.5', 'account:bob'})
        rule_only = self.case([('5712', '009')], {'source:198.51.100.1'})
        machine = self.case([('5712', '001')], {'source:203.0.113.5'})
        silent = self.case([('5712', '001')], {'source:203.0.113.5'})
        ai_casework.close(same, 'alice', 'false_positive', 'the nightly scanner')
        ai_casework.close(shared, 'bob', 'true_positive', 'stolen password')
        ai_casework.close(rule_only, 'bob', 'duplicate', '')
        ai_cases.set_state(machine, 'closed', 'auto', 'the AI said so', 'false_positive')
        ai_casework.close(silent, 'bob', '', '')
        now = self.case([('5712', '001'), ('200', '001')], {'source:203.0.113.5', 'account:bob'})
        got = ai_past.of_case(ai_cases.get_case(now))
        self.assertEqual([g['id'] for g in got], [same, shared])
        self.assertEqual((got[0]['result'], got[0]['reason'], got[0]['by']), ('false_positive', 'the nightly scanner', 'alice'))
        self.assertEqual((got[0]['same_incident'], got[1]['same_entities']), ([['5712', '001']], ['account:bob', 'source:203.0.113.5']))
        words = ai_past.for_incident('5712', '001', ['203.0.113.5'], ['EXAMPLE\\Bob'])
        self.assertEqual([w['case'] for w in words], [same, shared])
        self.assertIn('the same rule on the same agent', words[0]['in_common'])
        self.assertIn('account:bob', words[1]['in_common'])

    def test_the_analysis_gets_it(self):
        ai_casework.close(self.case([('5712', '001')], set()), 'alice', 'false_positive', 'the nightly scanner')
        empty = {'hits': {'total': {'value': 1}, 'hits': [{'_source': {'rule': {'id': '5712', 'level': 10}, 'agent': {'id': '001'}}}]},
                 'aggregations': {k: {'value_as_string': '2026-12-30T10:00:00.000Z'} for k in ('first', 'last')}}
        with mock.patch.object(ai_indexer, 'search', return_value=empty), mock.patch.object(ai_indexer, 'count', return_value=0):
            ev = ai_analysis.collect_evidence('5712', '001')
            self.assertNotIn('past_cases', ai_analysis.collect_evidence('999', '001'))
        self.assertEqual([p['reason'] for p in ev.get('past_cases') or []], ['the nightly scanner'])
        self.assertIn('data.past_cases', ai_analysis.SYSTEM)

    def test_an_opened_case_keeps_the_earlier_answer(self):
        cid = self.case([('5712', '001')], set())
        ai_casework.close(cid, 'alice', 'authorised', 'pentest until Friday')
        self.assertEqual(ai_past.of_case(ai_cases.get_case(cid)), [], 'a closed case does not list its own closing')
        ai_casework.reopen(cid, 'auto')
        self.assertEqual(ai_cases.get_case(cid)['resolution'], None)
        self.assertEqual([(g['id'], g['reason']) for g in ai_past.of_case(ai_cases.get_case(cid))], [(cid, 'pentest until Friday')])
        self.assertTrue(any('pentest until Friday' in h['text'] for h in ai_casework.items(cid)['history']))

    def test_what_is_everywhere_tells_nothing(self):
        for i in range(8):
            ai_casework.close(self.case([(str(i), '00%d' % i)], {'source:192.0.2.1', 'account:monitor'}), 'bob', 'false_positive', 'x')
        self.assertEqual(ai_past.similar([{'rule_id': '99', 'agent_id': '099'}], ['source:192.0.2.1', 'account:monitor']), [])

    def test_cases_closed_before_this_version(self):
        cid = self.case([('5712', '001')], set())
        ai_store._write("UPDATE ai_case SET status='closed', by='alice', reason='old', resolution='duplicate' WHERE id=?", (cid,))
        self.assertEqual([g['reason'] for g in ai_past.similar([{'rule_id': '5712', 'agent_id': '001'}], [])], ['old'])


class TestIntel(AIDirs):
    def test_settings(self):
        with self.assertRaises(ValueError):
            ai_intel.clean({'cortex': {'url': 'http://c.example:9001', 'api_key': 'k', 'analyzers': ['VirusTotal_Scan_3_1']}}, {})
        with self.assertRaises(ValueError):
            ai_intel.clean({'misp': {'enabled': True, 'url': 'https://m.example'}}, {})        # no key
        with self.assertRaises(ValueError):
            ai_intel.clean({'misp': {'url': 'https://m.example', 'fingerprint': 'zz'}}, {})
        out = ai_intel.clean({'cortex': {'url': 'http://c.example:9001', 'api_key': 'k'}}, {})
        self.assertEqual(out['cortex']['url'], 'http://c.example:9001/api')
        self.assertEqual(ai_intel.public(out)['cortex']['api_key'], ai_intel.MASK)
        kept = ai_intel.clean({'cortex': {'url': 'http://c.example:9001/api', 'api_key': ai_intel.MASK}}, out)
        self.assertEqual(kept['cortex']['api_key'], 'k')
        moved = ai_intel.clean({'cortex': {'url': 'http://other.example:9001/api', 'api_key': ai_intel.MASK}}, out)
        self.assertEqual(moved['cortex']['api_key'], '')                 # a key never follows another address

    def test_what_may_be_sent(self):
        s = {'websearch': {'internal_domains': ['example.org']}}
        for v in ('10.0.0.1', '192.168.0.5', '127.0.0.1', '100.64.0.1', 'hello world', 'host.example.org'):
            self.assertIsNotNone(ai_intel.refusal(v, s), v)
        self.assertIsNotNone(ai_intel.refusal('8.8.4.4', s, own_addresses=['8.8.4.4']))
        for v in ('8.8.8.8', 'a' * 64, 'evil.example.com'):
            self.assertIsNone(ai_intel.refusal(v, s), v)

    def test_lookup_caches_counts_and_caps_cortex(self):
        st = {'intel': {'misp': {'enabled': True, 'url': 'https://m', 'api_key': 'k'},
                        'cortex': {'enabled': True, 'url': 'http://c/api', 'api_key': 'k', 'max_per_day': 1}}}
        with mock.patch.object(ai_intel, 'misp_lookup', return_value={'matches': 1}) as m, \
                mock.patch.object(ai_intel, 'cortex_analyze', return_value={'verdict': 'malicious'}) as c:
            r1 = ai_intel.lookup(st, '8.8.8.8')
            r2 = ai_intel.lookup(st, '8.8.8.8')                          # cached
            r3 = ai_intel.lookup(st, '1.1.1.1')                          # Cortex daily cap used up
        self.assertEqual((m.call_count, c.call_count), (2, 1))
        self.assertEqual(r1['cortex']['verdict'], 'malicious')
        self.assertEqual(r2['misp'], {'matches': 1})
        self.assertIn('daily limit', ' '.join(r3['errors']))
        self.assertEqual(ai_intel.lookup(st, '10.0.0.1')['refused'], 'private and reserved addresses are never sent out')

    def test_a_service_error_is_reported_not_raised(self):
        st = {'intel': {'misp': {'enabled': True, 'url': 'https://m', 'api_key': 'k'}}}
        with mock.patch.object(ai_intel, 'misp_lookup', side_effect=ai_intel.IntelError('refused')):
            r = ai_intel.lookup(st, '8.8.8.8')
        self.assertEqual(r['errors'], ['MISP: refused'])

    def test_cortex_runs_only_configured_lookup_analyzers(self):
        cfg = {'url': 'http://c/api', 'api_key': 'k', 'analyzers': ['AbuseIPDB_1_0'], 'wait_seconds': 10}
        calls = []

        def fake(cfg_, method, path, body=None, **kw):
            calls.append((method, path))
            if path.startswith('/analyzer/type/'):
                return [{'id': 'a1', 'name': 'AbuseIPDB_1_0'}, {'id': 'a2', 'name': 'VirusTotal_Scan_3_1'},
                        {'id': 'a3', 'name': 'Shodan_Host_1_0'}]
            if path.endswith('/run'):
                return {'id': 'j1'}
            return {'status': 'Success', 'report': {'summary': {'taxonomies': [
                {'level': 'suspicious', 'namespace': 'AbuseIPDB', 'predicate': 'Score', 'value': '60'}]}}}
        with mock.patch.object(ai_intel, '_call', side_effect=fake):
            r = ai_intel.cortex_analyze(cfg, '8.8.8.8', 'ip')
        self.assertEqual(r['verdict'], 'suspicious')
        self.assertEqual([p for m, p in calls if p.endswith('/run')], ['/analyzer/a1/run'])

    def test_no_json_content_type_without_a_body(self):
        seen = []

        class R:
            status_code, text = 200, '{}'

            def json(self):
                return {}

        def fake(self_, method, url, headers=None, data=None, **kw):
            seen.append((method, dict(headers)))
            return R()
        with mock.patch('requests.Session.request', fake):
            ai_intel._call({'url': 'http://c/api', 'api_key': 'k'}, 'GET', '/analyzer', bearer=True)
            ai_intel._call({'url': 'http://c/api', 'api_key': 'k'}, 'POST', '/analyzer/a/run', {'data': 'x'}, bearer=True)
        self.assertNotIn('Content-Type', seen[0][1])          # Cortex answers 400 to it on a GET
        self.assertEqual(seen[1][1]['Content-Type'], 'application/json')
        self.assertEqual(seen[0][1]['Authorization'], 'Bearer k')

    def test_pinned_fingerprint_is_passed_to_the_connection(self):
        s, verify = ai_intel._session({'url': 'https://m', 'fingerprint': 'AB' * 32})
        self.assertFalse(verify)
        adapter = s.get_adapter('https://m')
        self.assertIsInstance(adapter, ai_intel._Pinned)
        self.assertEqual(adapter._fp, 'ab' * 32)


class TestPlaybooks(unittest.TestCase):
    def test_rules_find_their_pack(self):
        self.assertEqual([b['pack'] for b in ai_playbooks.for_rules(['100800'])], ['jt-zimbra'])
        self.assertEqual([b['pack'] for b in ai_playbooks.for_rules(['133350'])], ['jt-zimbra'])     # second range
        self.assertEqual([b['pack'] for b in ai_playbooks.for_rules(['134010', '132710'])], ['jt-account-guard', 'jt-win-attack'])
        self.assertEqual(ai_playbooks.for_rules(['5712', 'x']), [])
        for b in ai_playbooks.books():
            self.assertTrue(all(len(s) > 20 for s in b[3]), b[0])


class TestInvestigation(AIDirs):
    CASE = {'id': 7, 'title': '2 rules on 2 agents: bob', 'first': 'a', 'last': 'b', 'level': 10,
            'entities': ['account:bob', 'source:203.0.113.5'],
            'members': [{'rule_id': '100837', 'agent_id': '001', 'agent_name': 'mail', 'level': 10, 'count': 2,
                         'description': 'login', 'first': 'a', 'last': 'b'}]}

    def _run(self, checks=()):
        srv = ai_llm.LLMServer.from_dict(SPARK)
        verdict = ai_llm.Reply(content=json.dumps({'verdict': 'suspicious', 'confidence': 'high', 'summary': 's',
                                                   'key_findings': ['k'], 'recommended_actions': ['r'],
                                                   'false_positive_notes': '', 'proposed_responses': ['block_source']}),
                               tokens=5, model='m')
        seen = {}

        def fake_chat(server, ctx, history, question, lang, emit, **kw):
            seen.update(question=question, kw=kw)
            emit({'phase': 'tool', 'name': 'count_alerts', 'args': {'query': 'x'}})
            return {'answer': '## Summary\nbob logged in from 203.0.113.5', 'calls': [{'name': 'count_alerts', 'ok': True}],
                    'tokens': 100, 'model': 'm', 'checks': list(checks)}
        with mock.patch.object(ai_investigate.ai_chat, 'run_chat', side_effect=fake_chat), \
                mock.patch.object(ai_investigate.ai_analysis, 'ask', return_value=verdict):
            iid, err = ai_investigate.start({'investigation_max_rounds': 5}, srv, None, 'alice', self.CASE)
            self.assertIsNone(err)
            for _ in range(200):
                if ai_investigate.get(iid)['status'] != 'running' and 7 not in ai_investigate._running:
                    break
                time.sleep(0.05)
        return ai_investigate.get(iid), seen

    def test_report_verdict_and_limits(self):
        inv, seen = self._run()
        self.assertEqual(inv['status'], 'done', inv['error'])
        self.assertIn('203.0.113.5', inv['report'])
        self.assertEqual((inv['verdict'], inv['confidence']), ('suspicious', 'high'))
        self.assertEqual(inv['result']['proposed_responses'], [])          # an investigation proposes no response
        self.assertEqual(seen['kw']['max_rounds'], 5)
        self.assertEqual(seen['kw']['purpose'], 'investigation')
        self.assertIn('INVESTIGATION', seen['kw']['extra_rules'])
        self.assertIn('jt-zimbra', json.dumps(ai_playbooks.for_rules(['100837'])))
        self.assertIn('Playbook', seen['question'])                         # the zimbra pack's steps were given

    def test_unchecked_numbers_lower_the_confidence(self):
        inv, _ = self._run(checks=['unchecked_numbers:42'])
        self.assertEqual(inv['confidence'], 'medium')
        self.assertEqual(inv['checks'], ['unchecked_numbers:42'])

    def test_one_at_a_time(self):
        ai_investigate._running.add(99)
        try:
            _iid, err = ai_investigate.start({}, ai_llm.LLMServer.from_dict(SPARK), None, 'a', dict(self.CASE, id=8))
            self.assertIn('running already', err)
        finally:
            ai_investigate._running.discard(99)


class TestSocRoutes(RouteBase):
    def setUp(self):
        super().setUp()
        self.post('/api/ai/settings', {'llm_servers': [SPARK], 'enabled': True})

    def test_case_routes(self):
        a = _inc('5712', '001', {'source:203.0.113.5', 'account:bob'})
        b = _inc('100837', '002', {'source:203.0.113.5', 'account:bob'})
        with mock.patch.object(ai_cases, 'incidents_with_entities', return_value=[a, b]):
            r = self.client.get('/api/ai/cases?refresh=1')
        self.assertEqual(r.status_code, 200)
        cid = r.get_json()['cases'][0]['id']
        with mock.patch.object(ai_indexer, 'search', return_value={'hits': {'total': {'value': 0}, 'hits': []}}):
            d = self.client.get('/api/ai/cases/%d' % cid).get_json()
        self.assertEqual(d['case']['id'], cid)
        self.assertEqual(self.post('/api/ai/cases/%d/investigate' % cid, {}).status_code, 409)   # the chat is off
        self.assertEqual(self.post('/api/ai/cases/%d/state' % cid, {'action': 'close', 'reason': 'scan'}).status_code, 200)
        self.assertEqual(ai_cases.get_case(cid)['status'], 'closed')
        self.assertEqual(self.post('/api/ai/cases/%d/state' % cid, {'action': 'delete'}).status_code, 400)
        self.assertEqual(self.client.get('/api/ai/cases/x').status_code, 404)

    def test_intel_routes_need_it_on(self):
        self.assertEqual(self.post('/api/ai/intel/lookup', {'value': '8.8.8.8'}).status_code, 409)
        self.assertEqual(self.post('/api/ai/intel/test', {'service': 'misp'}).status_code, 400)
        self.assertEqual(self.post('/api/ai/intel/test', {'service': 'x'}).status_code, 400)
        self.post('/api/ai/settings', {'intel': {'misp': {'enabled': True, 'url': 'https://m.example', 'api_key': 'k'}}})
        with mock.patch.object(ai_intel, 'misp_lookup', return_value={'matches': 0}):
            self.assertEqual(self.post('/api/ai/intel/lookup', {'value': '10.0.0.1'}).status_code, 400)
            self.assertEqual(self.post('/api/ai/intel/lookup', {'value': '8.8.8.8'}).status_code, 200)
        self.assertEqual(self.client.get('/api/ai/settings').get_json()['settings']['intel']['misp']['api_key'], ai_intel.MASK)

    def test_verify_route(self):
        p = _proposal(sent=time.time())
        with mock.patch.object(ai_verify, '_search', return_value=[{'timestamp': 't', 'data': {'command': 'add'}}]):
            r = self.post('/api/ai/proposals/%d/verify' % p['id'], {})
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.get_json()['proposal']['verify']['state'], 'executed')


class TestSocNotifications(AIDirs):
    N = {'language': 'en', 'channels': {'zulip': {'enabled': True}}, 'on_cases': True, 'case_min_level': 10,
         'on_response_problem': True, 'digest_time': '08:30'}

    def test_settings(self):
        n, err = ai_notify.clean_notify({'digest_time': '25:00'}, {})
        self.assertIn('HH:MM', err)
        n, err = ai_notify.clean_notify({'digest_time': '', 'case_min_level': 12, 'on_cases': False}, {})
        self.assertIsNone(err)
        self.assertEqual((n['digest_time'], n['case_min_level'], n['on_cases']), ('', 12, False))
        self.assertEqual(ai_notify.DEFAULT_NOTIFY['digest_time'], '08:30')

    def test_case_notification_respects_level_and_switch(self):
        case = {'id': 3, 'title': '2 rules on 2 agents: bob', 'level': 12, 'first': '2026-01-01T10:00:00Z',
                'last': '2026-01-01T10:30:00Z', 'entities': ['account:bob', 'source:203.0.113.5'],
                'members': [{'rule_id': '5712', 'agent_id': '001', 'agent_name': 'h', 'level': 12}]}
        with mock.patch.object(ai_notify, '_background') as bg:
            ai_notify.notify_case({'notify': self.N}, case)
            ai_notify.notify_case({'notify': self.N}, dict(case, level=7))              # under the level
            ai_notify.notify_case({'notify': dict(self.N, on_cases=False)}, case)       # switched off
            ai_notify.notify_case({'notify': self.N}, case, reopened=True)
        self.assertEqual(bg.call_count, 2)
        self.assertIn('New case #3', bg.call_args_list[0][0][1])
        self.assertIn('opened again', bg.call_args_list[1][0][1])
        self.assertIn('203.0.113.5', ' '.join(bg.call_args_list[0][0][2]))

    def test_settings_saved_before_these_keys_get_their_defaults(self):
        old = {'language': 'en', 'channels': {'zulip': {'enabled': True}}, 'on_proposal': True}   # saved by 1.53
        later = time.mktime(time.strptime('2026-12-14 09:00', '%Y-%m-%d %H:%M'))
        case = {'id': 1, 'title': 't', 'level': 7, 'members': [], 'entities': []}
        with mock.patch.object(ai_notify, '_background') as bg:
            ai_notify.notify_case({'notify': old}, case)                   # under the default level 10
            self.assertTrue(ai_notify.maybe_digest({'notify': old}, later))  # the default 08:30
        self.assertEqual(bg.call_count, 1)
        self.assertEqual(ai_notify.public_notify(old)['digest_time'], '08:30')

    def test_zulip_text_has_no_entities_and_breaks_formatting(self):
        z = ai_notify._zulip('- #2 L15 file: x :smile: @all *x* `y` [t](u) 2026-12-13 20:20:40 192.168.0.5')
        self.assertNotIn('&#', z)
        self.assertIn('20:20:40', z)                      # times and addresses stay as they are
        self.assertIn('192.168.0.5', z)
        for bad in ('@all', '*x*', '`y`', '](', ':smile:'):
            self.assertNotIn(bad, z)
        self.assertTrue(z.startswith(ai_notify.ZW + '-'))

    def test_response_problem(self):
        p = {'id': 9, 'action': 'block_ip', 'params': {'ip': '8.8.8.8'}, 'agent_id': '018', 'rule_id': '5712'}
        with mock.patch.object(ai_notify, '_background') as bg:
            ai_notify.notify_response_problem({'notify': self.N}, p, 'not_lifted')
        self.assertIn('not lifted', bg.call_args[0][1])
        self.assertIn('8.8.8.8', bg.call_args[0][2][0])

    def test_digest_once_a_day_after_its_time(self):
        st = {'notify': self.N}
        morning = time.mktime(time.strptime('2026-12-14 07:00', '%Y-%m-%d %H:%M'))
        later = time.mktime(time.strptime('2026-12-14 09:00', '%Y-%m-%d %H:%M'))
        with mock.patch.object(ai_notify, '_background') as bg:
            self.assertFalse(ai_notify.maybe_digest(st, morning))
            self.assertTrue(ai_notify.maybe_digest(st, later))
            self.assertFalse(ai_notify.maybe_digest(st, later + 600))            # once a day
            self.assertFalse(ai_notify.maybe_digest({'notify': dict(self.N, digest_time='')}, later + 86400))
        self.assertEqual(bg.call_count, 1)
        self.assertEqual(bg.call_args[0][1], 'AI daily summary')

    def test_digest_counts_come_from_the_store(self):
        aid = ai_store.add_analysis({'rule_id': '5712', 'agent_id': '018'})
        ai_store.finish_analysis(aid, {'status': 'done', 'verdict': 'malicious', 'confidence': 'high', 'result': {}, 'evidence': {}})
        _proposal(sent=time.time(), verify={'state': 'not_seen'})
        with mock.patch.object(ai_cases, 'incidents_with_entities', return_value=[
                _inc('5712', '001', {'source:203.0.113.5', 'account:bob'}), _inc('100837', '002', {'source:203.0.113.5', 'account:bob'})]):
            ai_cases.refresh()
        lines = ai_notify.digest_lines('en', time.time() - 86400)
        text = '\n'.join(lines)
        self.assertIn('Analyses in 24 h: 2', text)            # the helper's analysis and this one
        self.assertIn('malicious 1', text)
        self.assertIn('Open cases: 1 (new in 24 h: 1)', text)
        self.assertIn('problems: 1', text)


if __name__ == '__main__':
    unittest.main()
