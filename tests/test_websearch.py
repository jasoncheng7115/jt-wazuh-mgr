"""AI chat web search through mcp_searxng (lib/ai_websearch.py): the MCP client against a fake
server, the outbound filter, and where the tool is (and is not) offered."""
import http.server
import json
import os
import sys
import threading
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from lib import ai_chat, ai_mcp, ai_store, ai_tools, ai_websearch  # noqa: E402
from tests.test_ai import AIDirs, RouteBase, SPARK  # noqa: E402

RESULT_TEXT = '\n'.join(
    ['1. Junk %d\n   網址：https://junk.example/p%d\n   摘要：spam\n   來源：bing' % (k, k) for k in range(5)] +
    ['6. Advisory\n   網址：https://advisory.example.org/cve\n   摘要：the fix is 1.2.3\n   來源：google',
     '7. Not a page\n   網址：javascript:alert(1)\n   摘要：x'])


class FakeSearxng(http.server.BaseHTTPRequestHandler):
    sessions = set()
    forget_next = False
    tools = ('web_search', 'code_search')
    calls = []

    def log_message(self, *a):
        pass

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers['Content-Length'])))
        FakeSearxng.calls.append((body.get('method'), self.headers.get('Mcp-Session-Id'), body.get('params')))
        if body.get('method') == 'initialize':
            sid = 's%d' % (len(FakeSearxng.sessions) + 1)
            FakeSearxng.sessions.add(sid)
            return self.reply({'jsonrpc': '2.0', 'id': body['id'], 'result': {'protocolVersion': '2025-06-18'}}, sid)
        if 'id' not in body:
            return self.reply(None)
        sid = self.headers.get('Mcp-Session-Id')
        if FakeSearxng.forget_next or sid not in FakeSearxng.sessions:
            FakeSearxng.forget_next = False
            FakeSearxng.sessions.discard(sid)
            self.send_response(404)
            self.end_headers()
            return
        if body['method'] == 'tools/list':
            return self.reply({'jsonrpc': '2.0', 'id': body['id'], 'result': {'tools': [{'name': n} for n in FakeSearxng.tools]}})
        return self.reply({'jsonrpc': '2.0', 'id': body['id'], 'result': {'content': [{'type': 'text', 'text': RESULT_TEXT}]}})

    def reply(self, obj, sid=None):
        self.send_response(200 if obj else 202)
        self.send_header('Content-Type', 'text/event-stream')
        if sid:
            self.send_header('Mcp-Session-Id', sid)
        self.end_headers()
        if obj:
            self.wfile.write(('event: message\r\ndata: %s\r\n\r\n' % json.dumps(obj, ensure_ascii=False)).encode())


class ServerCase(AIDirs):
    @classmethod
    def setUpClass(cls):
        cls.httpd = http.server.ThreadingHTTPServer(('127.0.0.1', 0), FakeSearxng)
        threading.Thread(target=cls.httpd.serve_forever, daemon=True).start()
        cls.url = 'http://127.0.0.1:%d/mcp' % cls.httpd.server_address[1]

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()

    def setUp(self):
        super().setUp()
        ai_websearch._sessions.clear()
        FakeSearxng.calls, FakeSearxng.tools = [], ('web_search', 'code_search')

    def cfg(self, **kw):
        return ai_websearch.clean(dict({'enabled': True, 'url': self.url, 'max_results': 8}, **kw))


class TestClient(ServerCase):
    def test_probe_lists_tools_and_never_searches(self):
        r = ai_websearch.probe(self.cfg())
        self.assertTrue(r['ok'])
        self.assertNotIn('tools/call', [c[0] for c in FakeSearxng.calls])
        FakeSearxng.tools = ('code_search',)
        self.assertFalse(ai_websearch.probe(self.cfg())['ok'])

    def test_search_keeps_two_per_site_and_only_web_pages(self):
        r = ai_websearch.search(self.cfg(), 'CVE-2026-1 nginx')
        hosts = [x['host'] for x in r['rows']]
        self.assertEqual(hosts, ['junk.example', 'junk.example', 'advisory.example.org'])
        call = [c for c in FakeSearxng.calls if c[0] == 'tools/call'][0]
        self.assertEqual(call[2]['arguments']['max_results'], 10)       # ask for 10, keep the best spread
        self.assertTrue(call[1])                                          # with the session id

    def test_a_forgotten_session_is_opened_again_once(self):
        ai_websearch.search(self.cfg(), 'x')
        FakeSearxng.forget_next = True
        self.assertEqual(len(ai_websearch.search(self.cfg(), 'y')['rows']), 3)
        self.assertEqual([c[0] for c in FakeSearxng.calls].count('initialize'), 2)


class TestFilter(unittest.TestCase):
    S = {'internal_domains': ['corp.example'], 'blocked_words': ['acme project']}

    def refused(self, q, names=(), ips=()):
        return ai_websearch.refusal(q, self.S, names, ips)

    def test_internal_data_is_refused(self):
        for q in ('error at 10.0.30.40', 'fe80::1 crash', 'login to mail1.corp.example', 'alice@corp.example',
                  'ACME Project outage', '10.0.0.5/24 route', '127.0.0.1 refused', '::1 bind'):
            self.assertIsNotNone(self.refused(q), q)
        self.assertIsNotNone(self.refused('webserver01 crashed', names=['webserver01']))
        self.assertIsNotNone(self.refused('203.0.113.9 scan', ips=['203.0.113.9']))

    def test_general_words_pass(self):
        for q in ('CVE-2026-142748', 'nginx 1.30.7 segfault 8.8.8.8', 'std::string crash at 12:30:45',
                  'Wazuh rule 5712 brute force', 'IIS 10 W3C log format'):
            self.assertIsNone(self.refused(q), q)

    def test_settings_are_clamped(self):
        c = ai_websearch.clean({'enabled': False, 'url': 'https://s.example/mcp', 'max_results': 99, 'timeout_seconds': 1,
                                'language': 'xx', 'blocked_words': 'A, B\nb', 'internal_domains': ['@Corp.Example']})
        self.assertEqual((c['max_results'], c['timeout_seconds'], c['language']), (10, 5, 'en-US'))
        self.assertEqual(c['blocked_words'], ['a', 'b'])
        self.assertEqual(c['internal_domains'], ['corp.example'])
        with self.assertRaises(ValueError):
            ai_websearch.clean({'url': 'file:///etc/passwd'})
        with self.assertRaises(ValueError):
            ai_websearch.clean({'enabled': True, 'url': ''})


class TestTool(ServerCase):
    def ctx(self, allow=True, per=2):
        c = ai_tools.Ctx(api=None, user='alice', settings={'websearch': self.cfg(max_per_question=per)})
        c.allow_web, c.web_used = allow, 0
        return c

    def test_only_when_the_chat_offers_it(self):
        self.assertNotIn('web_search', [t.name for t in ai_tools.TOOLS])          # not listed over /mcp
        self.assertFalse(ai_tools.call_tool('web_search', {'query': 'x'}, self.ctx(allow=False))['ok'])
        r = ai_mcp.handle({'jsonrpc': '2.0', 'id': 1, 'method': 'tools/list'}, self.ctx(), '1')
        self.assertNotIn('web_search', [t['name'] for t in r['result']['tools']])

    def test_budget_and_refusal(self):
        c = self.ctx(per=2)
        self.assertTrue(ai_tools.call_tool('web_search', {'query': 'CVE-2026-1'}, c)['ok'])
        r = ai_tools.call_tool('web_search', {'query': 'see 172.31.255.5'}, c)
        self.assertFalse(r['ok'])
        self.assertIn('nothing was sent', r['error'])
        self.assertTrue(ai_tools.call_tool('web_search', {'query': 'CVE-2026-2'}, c)['ok'])
        self.assertIn('budget', ai_tools.call_tool('web_search', {'query': 'CVE-2026-3'}, c)['error'])
        self.assertEqual([x[0] for x in FakeSearxng.calls].count('tools/call'), 2)   # the refused one never left

    def test_the_record_keeps_titles_and_addresses_only(self):
        res = ai_tools.call_tool('web_search', {'query': 'CVE-2026-1'}, self.ctx())
        rec = ai_chat.call_record('web_search', {'query': 'CVE-2026-1'}, res, 12)
        self.assertEqual(rec['query'], 'CVE-2026-1')
        self.assertEqual(rec['pages'][2], {'title': 'Advisory', 'url': 'https://advisory.example.org/cve',
                                           'host': 'advisory.example.org'})
        self.assertNotIn('fix is 1.2.3', json.dumps(rec))
        self.assertIn('fix is 1.2.3', res['result'])                               # the model does read it


class TestChatOffer(ServerCase):
    def run_chat(self, web):
        seen = {}

        def stream(server, messages, tools=None, **kw):
            seen['tools'] = [t['function']['name'] for t in tools or []]
            seen['system'] = messages[0]['content']
            return ai_chat.ai_llm.Reply(content='done', tokens=1, model='m')
        ctx = ai_tools.Ctx(api=None, user='alice', settings=dict(ai_store.load_settings(),
                           websearch=self.cfg(enabled=web)))
        with mock.patch.object(ai_chat.ai_llm, 'chat_stream', side_effect=stream), \
                mock.patch.object(ai_chat.ai_llm, 'profile', return_value={'context': 131072, 'known': True}):
            ai_chat.run_chat(ai_chat.ai_llm.LLMServer.from_dict(SPARK), ctx, [], 'what is CVE-2026-1?', 'en', lambda e: None)
        return seen

    def test_tool_and_rules_only_when_on(self):
        on = self.run_chat(True)
        self.assertIn('web_search', on['tools'])
        self.assertIn('Never describe a CVE or an advisory from memory', on['system'])
        off = self.run_chat(False)
        self.assertNotIn('web_search', off['tools'])
        self.assertNotIn('Web search (the web_search tool)', off['system'])


class TestRoutes(RouteBase):
    def test_test_route_and_save_probe(self):
        with mock.patch.object(ai_websearch, 'probe', return_value={'ok': False, 'error': 'the server does not offer web_search', 'tools': []}):
            r = self.post('/api/ai/websearch/test', {'url': 'http://192.0.2.31:8021/mcp'})
            self.assertFalse(r.get_json()['ok'])
            r = self.post('/api/ai/settings', {'websearch': {'enabled': True, 'url': 'http://192.0.2.31:8021/mcp'}})
            self.assertEqual(r.status_code, 400)
        self.assertEqual(self.post('/api/ai/websearch/test', {'url': 'ftp://x'}).status_code, 400)
        with mock.patch.object(ai_websearch, 'probe', return_value={'ok': True, 'error': '', 'tools': ['web_search'], 'elapsed_ms': 3}):
            r = self.post('/api/ai/settings', {'websearch': {'enabled': True, 'url': 'http://192.0.2.31:8021/mcp', 'max_results': 50}})
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
        self.assertEqual(ai_store.load_settings()['websearch']['max_results'], 10)
        self.assertIn('websearch_test', [a['action'] for a in ai_store.recent_audit(20)])


if __name__ == '__main__':
    unittest.main()
