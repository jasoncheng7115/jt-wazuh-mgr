"""Wazuh 5.x (beta): the AI and the Active Response tab read findings as if they were alerts.

The finding in tests/data_v5_finding.json was written by a 5.0.0 GA manager (jt-fail2ban detector,
2026-12-18); addresses are documentation ranges.
"""
import io
import json
import json as _JSON
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from lib import ai_v5, ai_indexer  # noqa: E402

FINDING = json.load(io.open(os.path.join(os.path.dirname(__file__), 'data_v5_finding.json'), encoding='utf-8'))


class TestTranslateBody(unittest.TestCase):

    def test_fields_levels_and_rule_ids(self):
        b, notes = ai_v5.translate_body({
            'query': {'bool': {'filter': [{'range': {'timestamp': {'gte': 'now-1d'}}},
                                          {'range': {'rule.level': {'gte': 12}}},
                                          {'term': {'agent.name': 'web1'}},
                                          {'term': {'rule.id': '131012'}},
                                          {'exists': {'field': 'data.srcip'}}]}},
            'aggs': {'lv': {'terms': {'field': 'rule.level'}}, 'r': {'terms': {'field': 'rule.id'}}},
            'sort': [{'timestamp': 'desc'}]})
        f = b['query']['bool']['filter']
        self.assertEqual(f[0], {'range': {'@timestamp': {'gte': 'now-1d'}}})
        self.assertEqual(f[1], {'terms': {'wazuh.rule.level': ['critical', 'high']}}, 'L12+ is high and critical')
        self.assertEqual(f[2], {'term': {'wazuh.agent.name': 'web1'}})
        self.assertIn({'term': {'wazuh.rule.tags': 'jt.rule.131012'}}, f[3]['bool']['should'])
        self.assertEqual(f[4], {'exists': {'field': 'source.ip'}})
        self.assertEqual(b['aggs']['lv']['terms']['field'], 'wazuh.rule.level')
        self.assertEqual(b['sort'], [{'@timestamp': 'desc'}])
        self.assertEqual(notes['lv'], 'rule.level')

    def test_query_strings(self):
        q = ai_v5.translate_query_string('rule.level:>=10 AND agent.name:web1 AND data.srcip:192.0.2.1 AND rule.id:5710')
        self.assertIn('wazuh.rule.level:(high OR critical)', q)
        self.assertIn('wazuh.agent.name:web1', q)
        self.assertIn('source.ip:192.0.2.1', q)
        self.assertIn('wazuh.rule.tags:"jt.rule.5710"', q)
        self.assertEqual(ai_v5.translate_query_string('rule.level:[3 TO 6]'), 'wazuh.rule.level:(informational OR low)')
        self.assertEqual(ai_v5.translate_query_string('wazuh.agent.name:x'), 'wazuh.agent.name:x', '5.x names pass')

    def test_index(self):
        self.assertEqual(ai_v5.translate_index('wazuh-alerts-*'), 'wazuh-findings-v5-*')
        self.assertEqual(ai_v5.translate_index('wazuh-states-vulnerabilities-*'), 'wazuh-states-vulnerabilities-*')


class TestTranslateResponse(unittest.TestCase):

    def test_a_finding_reads_like_an_alert(self):
        a = ai_v5.to_alert(FINDING)
        self.assertEqual(a['rule']['id'], '131012')
        self.assertEqual(a['rule']['level'], 9, 'medium reads as the top of 7-9')
        self.assertIn('repeat offender', a['rule']['description'])
        self.assertEqual(a['agent'], {'id': '001', 'name': 'jt-ga-agent1'})
        self.assertEqual(a['data']['srcip'], '203.0.113.77')
        self.assertEqual(a['rule']['mitre']['id'], ['T1110'])
        self.assertTrue(a['full_log'])

    def test_aggregation_keys_and_merged_levels(self):
        _b, notes = ai_v5.translate_body({'aggs': {'lv': {'terms': {'field': 'rule.level'}},
                                                   'r': {'terms': {'field': 'rule.id'}}}})
        d = {'hits': {'hits': [{'_source': FINDING}]},
             'aggregations': {'lv': {'buckets': [{'key': 'high', 'doc_count': 2}, {'key': 'critical', 'doc_count': 1},
                                                 {'key': 'medium', 'doc_count': 4}]},
                              'r': {'buckets': [{'key': 'jt-fail2ban-131012', 'doc_count': 1}]}}}
        d = ai_v5.translate_response(d, notes)
        self.assertEqual([(b['key'], b['doc_count']) for b in d['aggregations']['lv']['buckets']], [(9, 4), (12, 2), (15, 1)])
        self.assertEqual(d['aggregations']['r']['buckets'][0]['key'], '131012')
        self.assertEqual(d['hits']['hits'][0]['_source']['rule']['id'], '131012')


class TestIndexerRouting(unittest.TestCase):
    """ai_indexer translates only on a 5.x manager, and only requests for wazuh-alerts-*."""

    def call(self, major, index, body):
        sent = {}

        class R:
            status_code = 200
            raw = None

            def close(self):
                pass

        def post(url, json=None, **kw):
            sent['url'], sent['body'] = url, json
            r = R()
            payload = b'{"hits": {"total": {"value": 1}, "hits": [{"_source": %s}]}}' % _JSON.dumps(FINDING).encode()

            class Raw:
                def read(self, n, decode_content=True):
                    return payload
            r.raw = Raw()
            return r
        with mock.patch.dict(os.environ, {'JTWM_WAZUH_MAJOR': str(major)}), \
                mock.patch.object(ai_indexer.requests, 'post', post):
            d = ai_indexer.request(index, '_search', body, conn={'url': 'https://x:9200', 'username': 'u', 'password': 'p'})
        return sent, d

    def test_4x_untouched(self):
        sent, d = self.call(4, 'wazuh-alerts-*', {'query': {'term': {'agent.name': 'a'}}})
        self.assertIn('/wazuh-alerts-*/_search', sent['url'])
        self.assertEqual(sent['body'], {'query': {'term': {'agent.name': 'a'}}})
        self.assertNotIn('v5', d['hits']['hits'][0]['_source'], 'a 4.x answer is returned as it came')

    def test_5x_translated(self):
        sent, d = self.call(5, 'wazuh-alerts-*', {'query': {'term': {'agent.name': 'a'}}})
        self.assertIn('/wazuh-findings-v5-*/_search', sent['url'])
        self.assertEqual(sent['body'], {'query': {'term': {'wazuh.agent.name': 'a'}}})
        self.assertEqual(d['hits']['hits'][0]['_source']['rule']['id'], '131012')

    def test_5x_states_name_the_agent_their_own_way(self):
        sent, _d = self.call(5, 'wazuh-states-vulnerabilities-*', {'query': {'term': {'agent.name': 'a'}}})
        self.assertIn('/wazuh-states-vulnerabilities-*/_search', sent['url'])
        self.assertEqual(sent['body'], {'query': {'term': {'wazuh.agent.name': 'a'}}})   # 5.0 keeps the agent there

    def test_v5_indices_are_allowed_and_writes_are_not(self):
        ai_indexer._check('wazuh-findings-v5-*', '_search')
        ai_indexer._check('wazuh-events-v5-*,wazuh-active-responses*', '_count')
        with self.assertRaises(ai_indexer.IndexerError):
            ai_indexer._check('.wazuh-cti-consumers', '_search')
        with self.assertRaises(ai_indexer.IndexerError):
            ai_indexer._check('wazuh-findings-v5-*', '_delete_by_query')


if __name__ == '__main__':
    unittest.main()
