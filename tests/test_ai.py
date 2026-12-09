"""AI features, phase 0: LLM reply parsing, URL policy, settings, token limits, the
indexer allow-list, and the AI routes.

The settings and usage files go to a temporary directory (JTWM_AI_DIR / JTWM_AI_DATA),
never to /etc/jt-wazuh-mgr: the machine that runs the tests is often a real manager.
"""
import json
import os
import re
import shutil
import sys
import tempfile
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import lib.web_ui as web_ui  # noqa: E402
from lib import ai_indexer, ai_llm, ai_store  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class AIDirs(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix='jt-test-ai-')
        self._env = mock.patch.dict(os.environ, {'JTWM_AI_DIR': self.tmp, 'JTWM_AI_DATA': self.tmp})
        self._env.start()

    def tearDown(self):
        self._env.stop()
        shutil.rmtree(self.tmp, ignore_errors=True)


SPARK = {'name': 'spark', 'url': 'http://10.0.0.40:11434/v1', 'model': 'qwen3', 'api_key': 'sk-secret'}


class TestReplyParsing(unittest.TestCase):
    def test_tool_calls_field(self):
        r = ai_llm.parse_reply({'choices': [{'message': {'content': '', 'tool_calls': [
            {'id': 'c1', 'function': {'name': 'search', 'arguments': '{"q":"x"}'}}]}}],
            'usage': {'total_tokens': 42}})
        self.assertEqual(r.tool_calls[0]['name'], 'search')
        self.assertEqual(r.tokens, 42)

    def test_think_is_removed(self):
        r = ai_llm.parse_reply({'choices': [{'message': {'content': '<think>hmm</think>Answer'}}]})
        self.assertEqual(r.content, 'Answer')

    def test_text_tool_call(self):
        r = ai_llm.parse_reply({'choices': [{'message': {
            'content': 'ok <tool_call>{"name": "count", "arguments": {"rule": 5710}}</tool_call>'}}]})
        self.assertEqual(r.tool_calls[0]['name'], 'count')
        self.assertNotIn('tool_call', r.content)

    def test_bare_call_only_when_the_whole_reply_is_a_call(self):
        self.assertEqual(ai_llm.bare_call('```json\n{"name": "x", "arguments": {}}\n```')['name'], 'x')
        self.assertIsNone(ai_llm.bare_call('{"name": "x", "arguments": {}, "note": 1}'))
        self.assertIsNone(ai_llm.bare_call('The host {"name": "x"} is fine'))
        self.assertIsNone(ai_llm.bare_call('{"name": "", "arguments": {}}'))

    def test_flat_call_needs_an_offered_tool(self):
        tools = [{'function': {'name': 'count', 'parameters': {'properties': {'rule': {}}}}}]
        self.assertEqual(ai_llm.flat_call('{"name": "count", "rule": 1}', tools)['arguments'], {'rule': 1})
        self.assertIsNone(ai_llm.flat_call('{"name": "drop", "rule": 1}', tools))
        self.assertIsNone(ai_llm.flat_call('{"name": "count", "other": 1}', tools))


class TestUrlPolicy(unittest.TestCase):
    def test_private_ok_public_needs_permission(self):
        self.assertIsNone(ai_llm.check_url('http://10.0.0.5:11434/v1', False))
        self.assertIsNone(ai_llm.check_url('http://127.0.0.1:8080/v1', False))
        self.assertIn('outside the private network', ai_llm.check_url('https://8.8.8.8/v1', False))
        self.assertIsNone(ai_llm.check_url('https://8.8.8.8/v1', True))

    def test_link_local_is_never_allowed(self):
        for url in ('http://169.254.169.254/v1', 'http://[fe80::1]/v1', 'http://0.0.0.0/v1'):
            self.assertIn('link-local', ai_llm.check_url(url, True), url)

    def test_a_name_resolving_to_link_local_is_refused(self):
        fake = [(2, 1, 6, '', ('169.254.169.254', 0))]
        with mock.patch('socket.getaddrinfo', return_value=fake):
            self.assertIn('link-local', ai_llm.check_url('http://metadata.example/v1', True))

    def test_validate_server(self):
        self.assertIsNone(ai_llm.validate_server(SPARK))
        self.assertTrue(ai_llm.validate_server(dict(SPARK, url='http://u:p@10.0.0.1/v1')))
        self.assertTrue(ai_llm.validate_server(dict(SPARK, url='file:///etc/passwd')))
        self.assertTrue(ai_llm.validate_server(dict(SPARK, name='a/b')))
        self.assertTrue(ai_llm.validate_server(dict(SPARK, model='')))

    def test_public_masks_the_key(self):
        pub = ai_llm.LLMServer.from_dict(SPARK).public()
        self.assertEqual(pub['api_key'], ai_llm.MASK)
        self.assertNotIn('sk-secret', json.dumps(pub))


class TestSettings(AIDirs):
    def test_default_is_off(self):
        s = ai_store.load_settings()
        self.assertFalse(s['enabled'])
        self.assertFalse(s['analysis_enabled'])
        self.assertFalse(s['chat_enabled'])

    def test_cannot_enable_without_a_server(self):
        _s, err = ai_store.clean_settings({'enabled': True}, ai_store.load_settings())
        self.assertIn('Add an LLM server', err)

    def test_masked_key_kept_only_for_the_same_url(self):
        old, err = ai_store.clean_settings({'llm_servers': [SPARK]}, ai_store.load_settings())
        self.assertIsNone(err)
        same, _ = ai_store.clean_settings({'llm_servers': [dict(SPARK, api_key=ai_llm.MASK)]}, old)
        self.assertEqual(same['llm_servers'][0]['api_key'], 'sk-secret')
        moved, _ = ai_store.clean_settings(
            {'llm_servers': [dict(SPARK, api_key=ai_llm.MASK, url='http://10.0.0.9/v1')]}, old)
        self.assertEqual(moved['llm_servers'][0]['api_key'], '')

    def test_external_needs_acknowledgement(self):
        _s, err = ai_store.clean_settings({'llm_servers': [dict(SPARK, allow_external=True)]},
                                          ai_store.load_settings())
        self.assertIn('Confirm', err)
        s, err = ai_store.clean_settings({'llm_servers': [dict(SPARK, allow_external=True)],
                                          'external_ack': True}, ai_store.load_settings())
        self.assertIsNone(err)
        self.assertTrue(s['llm_servers'][0]['allow_external'])

    def test_duplicate_names_and_too_many(self):
        _s, err = ai_store.clean_settings({'llm_servers': [SPARK, SPARK]}, ai_store.load_settings())
        self.assertIn('Two servers', err)
        many = [dict(SPARK, name='s%d' % i) for i in range(11)]
        _s, err = ai_store.clean_settings({'llm_servers': many}, ai_store.load_settings())
        self.assertIn('At most', err)

    def test_default_llm_follows_existing_servers(self):
        s, _ = ai_store.clean_settings({'llm_servers': [SPARK], 'default_llm': 'nope'}, ai_store.load_settings())
        self.assertEqual(s['default_llm'], 'spark')

    def test_saved_file_is_private(self):
        s, _ = ai_store.clean_settings({'llm_servers': [SPARK]}, ai_store.load_settings())
        ai_store.save_settings(s)
        self.assertEqual(os.stat(ai_store.settings_path()).st_mode & 0o777, 0o600)
        self.assertEqual(ai_store.load_settings()['llm_servers'][0]['api_key'], 'sk-secret')

    def test_budget(self):
        srv = ai_llm.LLMServer.from_dict(dict(SPARK, daily_tokens=100))
        settings = dict(ai_store.DEFAULTS, user_daily_tokens=50)
        self.assertIsNone(ai_store.budget_left(settings, srv, 'alice'))
        ai_store.record_usage('alice', 'spark', 'qwen3', 'test', 60)
        self.assertIn('your daily', ai_store.budget_left(settings, srv, 'alice'))
        self.assertIsNone(ai_store.budget_left(settings, srv, 'bob'))
        ai_store.record_usage('bob', 'spark', 'qwen3', 'test', 45)
        self.assertIn("server's daily", ai_store.budget_left(settings, srv, 'bob'))
        self.assertEqual(ai_store.usage_summary()['today'], 105)


class TestIndexerAllowList(AIDirs):
    def test_only_wazuh_indices_and_read_operations(self):
        for index in ('wazuh-alerts-*', 'wazuh-alerts-4.x-2026.12.09', 'wazuh-archives-*',
                      'wazuh-states-vulnerabilities-*', 'wazuh-alerts-*,wazuh-archives-*'):
            ai_indexer._check(index, '_search')
        for index in ('.opendistro_security', '*', '_all', 'wazuh-alerts-*,.kibana', 'wazuh-alerts-*/_doc',
                      '../_cluster', 'wazuh-statistics-*', ''):
            with self.assertRaises(ai_indexer.IndexerError, msg=index):
                ai_indexer._check(index, '_search')
        for op in ('_delete_by_query', '_update_by_query', '_doc', '_bulk'):
            with self.assertRaises(ai_indexer.IndexerError, msg=op):
                ai_indexer._check('wazuh-alerts-*', op)

    def test_without_connection_file(self):
        st = ai_indexer.status()
        self.assertFalse(st['configured'])
        self.assertTrue(st['path'].startswith(self.tmp))

    def test_public_conn_hides_the_password(self):
        with open(os.path.join(self.tmp, 'indexer-ai.json'), 'w') as fh:
            json.dump({'url': 'https://10.0.0.1:9200', 'username': 'jtwm-ai', 'password': 'pw-secret'}, fh)
        self.assertNotIn('pw-secret', json.dumps(ai_indexer.public_conn()))


class TestRoutes(AIDirs):
    def setUp(self):
        super().setUp()
        self.app = web_ui.create_app()
        self.app.config['TESTING'] = True
        self.client = self.app.test_client()
        with self.client.session_transaction() as sess:
            sess['api_session'] = {'host': 'localhost', 'port': 55000, 'username': 'tester',
                                   'token': 'fake-token', 'session_exp': int(time.time()) + 3600}
        self.csrf = {}

    def post(self, path, body):
        return self.client.post(path, data=json.dumps(body), content_type='application/json',
                                headers={'X-Requested-With': 'XMLHttpRequest'})

    def test_routes_need_login(self):
        anon = self.app.test_client()
        for path in ('/api/ai/settings', '/api/ai/indexer/status', '/api/ai/audit'):
            self.assertIn(anon.get(path).status_code, (401, 302), path)

    def test_settings_round_trip_never_returns_the_key(self):
        r = self.post('/api/ai/settings', {'llm_servers': [SPARK]})
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
        r = self.client.get('/api/ai/settings')
        text = r.get_data(as_text=True)
        self.assertNotIn('sk-secret', text)
        self.assertEqual(r.get_json()['settings']['llm_servers'][0]['api_key'], ai_llm.MASK)
        entries = self.client.get('/api/ai/audit').get_json()['entries']
        self.assertEqual(entries[0]['action'], 'settings')
        self.assertNotIn('sk-secret', json.dumps(entries))

    def test_bad_settings_rejected(self):
        r = self.post('/api/ai/settings', {'enabled': True})
        self.assertEqual(r.status_code, 400)
        self.assertFalse(os.path.exists(ai_store.settings_path()))

    def test_llm_test_refuses_link_local_without_calling(self):
        bad = dict(SPARK, url='http://169.254.169.254/v1')
        with mock.patch('requests.post') as post, mock.patch('requests.get') as get:
            r = self.post('/api/ai/llm/test', {'server': bad})
        self.assertEqual(r.status_code, 200)
        self.assertFalse(r.get_json()['ok'])
        post.assert_not_called()
        get.assert_not_called()

    def test_form_cannot_borrow_a_key_for_another_url(self):
        self.post('/api/ai/settings', {'llm_servers': [SPARK]})
        seen = {}

        def fake_get(url, headers=None, **kw):
            seen['auth'] = (headers or {}).get('Authorization', '')
            raise ai_llm.requests.ConnectionError()
        with mock.patch.object(ai_llm.requests, 'get', side_effect=fake_get):
            self.post('/api/ai/llm/models', {'server': dict(SPARK, api_key=ai_llm.MASK, url='http://10.0.0.7/v1')})
        self.assertIn('auth', seen)  # the request was made, without the stored key
        self.assertNotIn('sk-secret', seen['auth'])


class TestPackaging(unittest.TestCase):
    def test_every_lib_module_is_installed(self):
        with open(os.path.join(ROOT, 'install.sh'), encoding='utf-8') as fh:
            text = fh.read()
        listed = set(re.search(r'^LIB_FILES="([^"]+)"', text, re.M).group(1).split())
        have = {f for f in os.listdir(os.path.join(ROOT, 'lib')) if f.endswith('.py')}
        self.assertEqual(have - listed, set())


if __name__ == '__main__':
    unittest.main()
