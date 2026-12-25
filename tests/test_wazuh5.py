#!/usr/bin/env python3
"""Wazuh 5.0 GA support (beta), next to 4.x.

Every expectation here was checked against the 5.0.0 API specification and a live 5.0.0
manager (single-node, 2026-12-17): the removed and added endpoints, the file layout under
/var/wazuh-manager and /etc/wazuh-manager, daemon states that are objects, the enrollment
token fields, and the inventory that only exists in the indexer.
"""

import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import lib.web_ui as web_ui  # noqa: E402
from test_web_ui import WebUITestCase  # noqa: E402


class TestFeatureTable(unittest.TestCase):
    def test_five_has_the_new_features_and_four_does_not(self):
        five, four = web_ui.server_capabilities('5.0.0'), web_ui.server_capabilities('4.14.10')
        for name in ('enrollment_tokens', 'agent_reload', 'cluster_reload', 'vulnerability_scan'):
            self.assertTrue(five[name], name)
            self.assertFalse(four[name], name)
        for name in ('agent_runtime_config', 'syscollector_api', 'active_response', 'manager_endpoints'):
            self.assertFalse(five[name], name)
            self.assertTrue(four[name], name)

    def test_unknown_version_enables_everything(self):
        self.assertTrue(all(web_ui.server_capabilities('0.0.0').values()))

    def test_layouts(self):
        four, five = web_ui.wazuh_layout('4.14.10'), web_ui.wazuh_layout('5.0.0')
        self.assertEqual(four['conf'], '/var/ossec/etc/ossec.conf')
        self.assertEqual(five['conf'], '/etc/wazuh-manager/wazuh-manager.conf')
        self.assertEqual(five['shared'], '/etc/wazuh-manager/shared')
        self.assertEqual(five['control'], '/var/wazuh-manager/bin/wazuh-manager-control')
        self.assertEqual(web_ui.wazuh_layout('0.0.0'), four)     # unknown: the layout in use so far

    def test_daemon_states(self):
        self.assertEqual(web_ui.daemon_state('Running'), 'running')
        self.assertEqual(web_ui.daemon_state({'running': True, 'ready': True}), 'running')
        self.assertEqual(web_ui.daemon_state({'running': True, 'ready': False}), 'starting')
        self.assertEqual(web_ui.daemon_state({'running': False}), 'stopped')
        self.assertEqual(web_ui.daemon_state(None), 'unknown')


class FiveCase(WebUITestCase):
    reply = None

    def setUp(self):
        super().setUp()
        self.calls = []

        def fake(_self, method, endpoint, data=None, params=None):
            self.calls.append((method, endpoint, data, params))
            if self.reply is not None:
                return self.reply(method, endpoint, data, params)
            return {'error': 0, 'message': 'ok', 'data': {'affected_items': [], 'failed_items': []}}

        web_ui.WazuhAPISession.request = fake
        self.version('5.0.0')

    def version(self, v):
        with self.client.session_transaction() as sess:
            sess['api_session'] = dict(sess['api_session'], server_version=v)


class TestEnrollmentTokens(FiveCase):
    def test_four_x_is_refused(self):
        self.version('4.14.10')
        self.assertEqual(self.client.get('/api/enrollment-tokens').status_code, 501)
        self.assertEqual(self.client.post('/api/enrollment-tokens', json={'address': 'm1'}).status_code, 501)

    def test_list(self):
        self.reply = lambda *a: {'error': 0, 'data': {'affected_items': [
            {'id': 'A' * 22, 'address': 'm1', 'uses': 0, 'max_uses': 3, 'revoked': False}]}}
        d = self.client.get('/api/enrollment-tokens').get_json()
        self.assertEqual(d['tokens'][0]['address'], 'm1')
        self.assertEqual(self.calls[0][:2], ('GET', '/agents/enrollment-tokens'))

    def test_create_validates_and_passes_the_fields(self):
        for bad in ({}, {'address': 'a b'}, {'address': 'm1', 'ttl': '3w'}, {'address': 'm1', 'max_uses': -1},
                    {'address': 'm1', 'max_uses': 'x'}, {'address': 'm1', 'description': 'two\nlines'}):
            self.assertEqual(self.client.post('/api/enrollment-tokens', json=bad).status_code, 400, bad)
        self.assertEqual(self.calls, [])
        self.reply = lambda *a: {'error': 0, 'data': {'token': 'eyJ-secret', 'id': 'B' * 22, 'address': '192.0.2.10',
                                                      'expires': '2027-01-16T00:00:00+00:00', 'pin_hex': 'ab'}}
        d = self.client.post('/api/enrollment-tokens', json={'address': '192.0.2.10', 'ttl': '7d', 'max_uses': 5,
                                                              'description': 'lab', 'embed_ca': True}).get_json()
        self.assertEqual(d['token'], 'eyJ-secret')
        method, endpoint, body, _ = self.calls[-1]
        self.assertEqual((method, endpoint), ('POST', '/agents/enrollment-tokens'))
        self.assertEqual(body, {'address': '192.0.2.10', 'ttl': '7d', 'max_uses': 5, 'description': 'lab', 'embed_ca': True})

    def test_the_managers_refusal_is_passed_on(self):
        self.reply = lambda *a: {'title': 'Bad Request', 'detail': 'Enrollment token refused: address not in certificate SAN'}
        r = self.client.post('/api/enrollment-tokens', json={'address': '198.51.100.9'})
        self.assertEqual(r.status_code, 400)
        self.assertIn('certificate SAN', r.get_json()['error'])

    def test_token_text_is_not_logged(self):
        self.reply = lambda *a: {'error': 0, 'data': {'token': 'eyJ-secret-text', 'id': 'C' * 22, 'address': 'm1'}}
        with self.assertLogs('wazuh_mgr', level='INFO') as logs:
            self.client.post('/api/enrollment-tokens', json={'address': 'm1'})
        self.assertFalse(any('eyJ-secret-text' in line for line in logs.output))

    def test_revoke_and_purge(self):
        self.assertEqual(self.client.delete('/api/enrollment-tokens/short').status_code, 400)
        self.assertEqual(self.client.delete('/api/enrollment-tokens/' + 'D' * 22).status_code, 200)
        self.assertEqual(self.calls[-1][:2], ('DELETE', '/agents/enrollment-tokens/' + 'D' * 22))
        self.assertEqual(self.client.delete('/api/enrollment-tokens?status=everything').status_code, 400)
        self.client.delete('/api/enrollment-tokens?status=all')
        self.assertEqual(self.calls[-1][3], {'status': 'all'})


class TestReloadAndScan(FiveCase):
    def test_reload_agents(self):
        self.client.post('/api/agents/reload', json={'agent_ids': ['001', '002']})
        self.assertEqual(self.calls[-1][:2], ('PUT', '/agents/reload'))
        self.assertEqual(self.calls[-1][3], {'agents_list': '001,002'})
        self.client.post('/api/agents/reload', json={})
        self.assertIsNone(self.calls[-1][3])                     # every agent
        self.client.post('/api/agents/reload', json={'group': 'web'})
        self.assertEqual(self.calls[-1][1], '/agents/group/web/reload')
        self.assertEqual(self.client.post('/api/agents/reload', json={'group': '../x'}).status_code, 400)
        self.assertEqual(self.client.post('/api/agents/reload', json={'agent_ids': '001'}).status_code, 400)

    def test_part_of_the_agents_refused(self):
        self.reply = lambda *a: {'message': 'x', 'error': 2, 'data': {'affected_items': ['001'], 'failed_items': [
            {'error': {'code': 1707, 'message': 'agent is not active'}, 'id': ['002']}]}}
        for path in ('/api/agents/reload', '/api/agents/scan-vulnerability'):
            with self.subTest(path=path):
                r = self.client.post(path, json={'agent_ids': ['001', '002']})
                self.assertEqual(r.status_code, 200)
                self.assertEqual(r.get_json()['failed'], [{'id': '002', 'error': 'agent is not active'}])
                self.assertIn('1/2', r.get_json()['message'])

    def test_scan_and_cluster_reload(self):
        self.client.post('/api/agents/scan-vulnerability', json={'agent_ids': ['003']})
        self.assertEqual(self.calls[-1][:2], ('PUT', '/agents/scan/vulnerability'))
        self.client.post('/api/cluster/reload', json={'nodes': ['manager']})
        self.assertEqual(self.calls[-1][:2], ('PUT', '/cluster/reload'))
        self.assertEqual(self.calls[-1][3], {'nodes_list': 'manager'})
        self.assertEqual(self.client.post('/api/cluster/reload', json={'nodes': 'manager'}).status_code, 400)

    def test_four_x_is_refused(self):
        self.version('4.14.10')
        for path in ('/api/agents/reload', '/api/agents/scan-vulnerability', '/api/cluster/reload'):
            self.assertEqual(self.client.post(path, json={}).status_code, 501, path)


class TestNodesOnFive(FiveCase):
    def test_daemon_objects_are_read(self):
        def reply(method, endpoint, data, params):
            if endpoint == '/cluster/nodes':
                return {'error': 0, 'data': {'affected_items': [{'name': 'manager', 'type': 'master', 'version': '5.0.0',
                                                                 'ip': '192.0.2.10'}]}}
            if endpoint == '/cluster/manager/status':
                return {'error': 0, 'data': {'affected_items': [{'wazuh-manager-analysisd': {'running': True, 'ready': True},
                                                                 'wazuh-manager-remoted': {'running': False}}]}}
            return {'error': 0, 'data': {'affected_items': []}}
        self.reply = reply
        api = web_ui.WazuhAPISession('h', 1, 'u', 'p')
        api.token = 't'
        status = api.get_nodes_status()
        self.assertEqual({s['name']: s['status'] for s in status['manager']},
                         {'wazuh-manager-analysisd': 'running', 'wazuh-manager-remoted': 'stopped'})

    def test_daemon_stats_use_the_5x_names(self):
        self.client.get('/api/nodes/manager/daemon-stats')
        method, endpoint, _, params = self.calls[-1]
        self.assertEqual(endpoint, '/cluster/manager/daemons/stats')
        self.assertIn('wazuh-manager-analysisd', params['daemons_list'])
        self.assertFalse(any(c[1].startswith('/manager/') for c in self.calls))

    def test_runtime_config_is_refused(self):
        self.assertEqual(self.client.get('/api/agents/001/runtime-config?component=agent&configuration=client').status_code, 501)

    def test_capabilities_say_beta(self):
        d = self.client.get('/api/capabilities').get_json()
        self.assertTrue(d['beta'])
        self.assertIn('indexer_connection', d['capabilities'])
        self.assertNotIn('indexer_connection', d['unavailable'])
        self.version('4.14.10')
        self.assertFalse(self.client.get('/api/capabilities').get_json()['beta'])


class TestInventoryOnFive(FiveCase):
    AGENTS = {'error': 0, 'data': {'affected_items': [{'id': '001', 'name': 'web-1', 'status': 'active',
                                                       'os': {'name': 'Ubuntu'}}], 'total_affected_items': 1}}

    def setUp(self):
        super().setUp()
        self.reply = lambda m, e, d, p: self.AGENTS if e == '/agents' else {'error': 0, 'data': {}}

    def test_without_an_indexer_connection_it_says_what_is_needed(self):
        with mock.patch('lib.ai_indexer.load_conn', return_value=None):
            r = self.client.get('/api/inventory/search?type=packages&q=x')
        self.assertEqual(r.status_code, 501)
        self.assertTrue(r.get_json()['needs_indexer'])

    def test_it_reads_the_indexer(self):
        hit = {'_source': {'wazuh': {'agent': {'id': '001', 'name': 'web-1'}}, 'checksum': {},
                           'source': {'port': 3306, 'ip': ['127.0.0.1']}, 'process': {'name': 'mariadbd', 'pid': 392},
                           'network': {'transport': 'tcp'}}}
        with mock.patch('lib.ai_indexer.load_conn', return_value={'url': 'https://x'}), \
                mock.patch('lib.ai_indexer.search', return_value={'hits': {'total': {'value': 1}, 'hits': [hit]}}) as s:
            d = self.client.get('/api/inventory/search?type=ports&q=3306').get_json()
        index, body = s.call_args[0]
        self.assertEqual(index, 'wazuh-states-inventory-ports*')
        self.assertEqual(body['query']['bool']['filter'][0], {'terms': {'wazuh.agent.id': ['001']}})
        should = body['query']['bool']['must'][0]['bool']['should']
        self.assertIn({'term': {'source.port': 3306}}, should)        # a number means the port, as on 4.x
        self.assertEqual(d['rows'][0]['agent_name'], 'web-1')
        self.assertEqual(d['rows'][0]['source']['port'], 3306)
        self.assertNotIn('checksum', d['rows'][0])
        self.assertIn('source.port', d['columns'])
        self.assertEqual(d['source'], 'indexer')

    def test_text_search_is_a_wildcard(self):
        with mock.patch('lib.ai_indexer.load_conn', return_value={'url': 'https://x'}), \
                mock.patch('lib.ai_indexer.search', return_value={'hits': {'hits': []}}) as s:
            self.client.get('/api/inventory/search?type=packages&q=open*ssl')
        should = s.call_args[0][1]['query']['bool']['must'][0]['bool']['should']
        self.assertIn({'wildcard': {'package.name': {'value': '*open\\*ssl*', 'case_insensitive': True}}}, should)

    def test_four_x_still_uses_the_api(self):
        self.version('4.14.10')
        with mock.patch('lib.ai_indexer.search') as s:
            self.client.get('/api/inventory/search?type=packages&q=x')
        s.assert_not_called()
        self.assertTrue(any(c[1].startswith('/syscollector/') for c in self.calls))


class TestAIOnFive(unittest.TestCase):
    class Api:
        def __init__(self, version):
            self.version, self.calls = version, []

        def request(self, method, endpoint, data=None, params=None):
            self.calls.append((method, endpoint))
            if endpoint == '/':
                return {'data': {'api_version': self.version}}
            if endpoint == '/cluster/local/info':
                return {'error': 0, 'data': {'affected_items': [{'node': 'manager'}]}}
            return {'error': 0, 'data': {'affected_items': [], 'total_affected_items': 0}}

    def test_removed_tools_are_not_offered_on_five(self):
        from lib import ai_tools
        names4 = {d['function']['name'] for d in ai_tools.definitions(major=4)}
        names5 = {d['function']['name'] for d in ai_tools.definitions(major=5)}
        self.assertIn('get_rules', names4)
        self.assertNotIn('get_rules', names5)
        self.assertNotIn('agentSCA', names5)
        self.assertIn('list_agents', names5)
        self.assertEqual(names4 - names5, set(ai_tools.REMOVED_IN_5) & names4)

    def test_the_session_version_is_read_once(self):
        from lib import ai_tools
        api = self.Api('5.0.0')
        ctx = ai_tools.Ctx(api=api, user='u', settings={})
        self.assertEqual(ctx.server_major(), 5)
        self.assertEqual(ctx.server_major(), 5)
        self.assertEqual([c for c in api.calls if c[1] == '/'], [('GET', '/')])
        res = ai_tools.call_tool('get_rules', {}, ctx)
        self.assertFalse(res['ok'])
        self.assertIn('not available on Wazuh 5.x', res['error'])

    def test_manager_logs_use_the_cluster_endpoint_on_five(self):
        from lib import ai_tools
        api = self.Api('5.0.0')
        ai_tools.call_tool('manager_logs', {}, ai_tools.Ctx(api=api, user='u', settings={}))
        self.assertIn(('GET', '/cluster/manager/logs'), api.calls)
        self.assertNotIn(('GET', '/manager/logs'), api.calls)
        api4 = self.Api('4.14.10')
        ai_tools.call_tool('manager_logs', {}, ai_tools.Ctx(api=api4, user='u', settings={}))
        self.assertIn(('GET', '/manager/logs'), api4.calls)

    def test_no_active_response_on_five(self):
        from lib import ai_actions
        ok, res = ai_actions.run_proposal({'params': {'agent_id': '001', 'ip': '203.0.113.5'}, 'action': 'block_ip'},
                                          self.Api('5.0.0'))
        self.assertFalse(ok)
        self.assertIn('removed the active-response API', res['error'])
        ev = {'source': {'field': 'data.srcip', 'value': '203.0.113.5', 'private': False, 'distinct_sources': 1}}
        with mock.patch.object(ai_actions, 'local_is_wazuh5', return_value=True):
            self.assertEqual(ai_actions.candidates(ev, '001', '5712'), [])
        with mock.patch.object(ai_actions, 'local_is_wazuh5', return_value=False):
            self.assertEqual(ai_actions.candidates(ev, '001', '5712')[0]['action'], 'block_ip')


class TestStatsSummary(FiveCase):
    def test_the_nested_connection_counts_are_read(self):
        # 4.14 and 5.0 both answer {"connection": {...}}; it used to read as 0 agents
        self.reply = lambda *a: {'error': 0, 'data': {'connection': {'active': 3, 'disconnected': 1, 'never_connected': 0,
                                                                     'pending': 0, 'total': 4},
                                                      'configuration': {'synced': 4, 'not_synced': 0, 'total': 4}}}
        for v in ('5.0.0', '4.14.10'):
            self.version(v)
            d = self.client.get('/api/stats/summary').get_json()['summary']
            self.assertEqual((d['total_agents'], d['active_agents'], d['active_percentage']), (4, 3, 75.0), v)


if __name__ == '__main__':
    unittest.main()
