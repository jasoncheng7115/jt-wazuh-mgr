"""The Claude API as an LLM server: translation both ways, streaming, replay of thinking blocks,
refused options, error texts, and the external-server rule. No request leaves the machine."""
import json
import os
import sys
import unittest
from unittest import mock

import requests

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from lib import ai_chat, ai_claude, ai_indexer, ai_llm, ai_tools  # noqa: E402
from test_ai import FIELDS, AIDirs  # noqa: E402

CLAUDE = {'name': 'claude', 'kind': 'anthropic', 'url': '', 'model': 'claude-opus-5-5', 'api_key': 'sk-ant-secret',
          'allow_external': True}
TOOLS = [{'type': 'function', 'function': {'name': 'count_alerts', 'description': 'Count',
                                           'parameters': {'type': 'object', 'properties': {'query': {'type': 'string'}}}}}]


class FakeResponse:
    def __init__(self, status=200, events=(), body=''):
        self.status_code = status
        self.text = body
        self.raw = mock.Mock(read=lambda n, decode_content=True: body.encode()[:n])
        self.events = events
        self.closed = False

    def iter_lines(self):
        for ev in self.events:
            yield b'event: ' + ev['type'].encode()
            yield b'data: ' + json.dumps(ev).encode()
            yield b''

    def json(self):
        return json.loads(self.text)

    def close(self):
        self.closed = True


def stream(*blocks, stop='end_turn', details=None):
    out = [{'type': 'message_start', 'message': {'model': 'claude-opus-5-5', 'usage': {
        'input_tokens': 10, 'cache_read_input_tokens': 90, 'output_tokens': 1}}}, {'type': 'ping'}]
    for i, (start, deltas) in enumerate(blocks):
        out.append({'type': 'content_block_start', 'index': i, 'content_block': start})
        out += [{'type': 'content_block_delta', 'index': i, 'delta': d} for d in deltas]
        out.append({'type': 'content_block_stop', 'index': i})
    delta = {'stop_reason': stop}
    if details:
        delta['stop_details'] = details
    return out + [{'type': 'message_delta', 'delta': delta, 'usage': {'output_tokens': 25}}, {'type': 'message_stop'}]


def text(*parts):
    return {'type': 'text', 'text': ''}, [{'type': 'text_delta', 'text': p} for p in parts]


def thinking(words, signature):
    return {'type': 'thinking', 'thinking': '', 'signature': ''}, [
        {'type': 'thinking_delta', 'thinking': words}, {'type': 'signature_delta', 'signature': signature}]


def tool(cid, name, *parts):
    return {'type': 'tool_use', 'id': cid, 'name': name, 'input': {}}, [
        {'type': 'input_json_delta', 'partial_json': p} for p in parts]


class Base(AIDirs):
    def setUp(self):
        super().setUp()
        for target, kw in ((ai_claude.time, {'attribute': 'sleep'}),):
            p = mock.patch.object(target, **kw)
            p.start()
            self.addCleanup(p.stop)
        p = mock.patch.object(ai_llm, 'check_url', return_value=None)
        self.check_url = p.start()
        self.addCleanup(p.stop)
        ai_claude._NO_THINKING.clear()
        ai_claude._NO_FALLBACK.clear()
        self.srv = ai_llm.LLMServer.from_dict(CLAUDE)

    def ask(self, *responses, **kw):
        self.sent = []

        def post(url, headers=None, json=None, **k):
            self.sent.append({'url': url, 'headers': headers, 'body': json})
            r = responses[len(self.sent) - 1]
            if isinstance(r, Exception):
                raise r
            return r
        with mock.patch.object(ai_claude.requests, 'post', side_effect=post):
            return ai_claude.chat(self.srv, kw.pop('messages', [{'role': 'user', 'content': 'hi'}]), **kw)


class TestSettings(unittest.TestCase):
    def test_the_url_defaults_to_the_api(self):
        self.assertEqual(ai_llm.LLMServer.from_dict(CLAUDE).url, 'https://api.anthropic.com')
        for u in ('https://api.anthropic.com/v1', 'https://api.anthropic.com/', 'https://api.anthropic.com/v1/'):
            self.assertEqual(ai_claude.base_url(ai_llm.LLMServer.from_dict(dict(CLAUDE, url=u))), 'https://api.anthropic.com')

    def test_validation(self):
        self.assertEqual(ai_llm.validate_server(dict(CLAUDE, kind='other')), 'Unknown LLM server type')
        self.assertIn('effort must be', ai_llm.validate_server(dict(CLAUDE, effort='huge')))
        for e in ai_claude.EFFORTS:
            self.assertIsNone(ai_llm.validate_server(dict(CLAUDE, effort=e)))

    def test_it_is_an_external_server(self):
        """Without the option nothing is sent, not even the model list."""
        srv = ai_llm.LLMServer.from_dict(dict(CLAUDE, allow_external=False))
        public = [(2, 1, 6, '', ('160.79.104.10', 443))]
        with mock.patch('socket.getaddrinfo', return_value=public), \
                mock.patch.object(ai_claude.requests, 'post') as post, mock.patch.object(ai_claude.requests, 'get') as get:
            for call in (lambda: ai_llm.chat_stream(srv, [{'role': 'user', 'content': 'x'}]),
                         lambda: ai_llm.chat(srv, [{'role': 'user', 'content': 'x'}]),
                         lambda: ai_llm.list_models(srv)):
                with self.assertRaises(ai_llm.LLMError):
                    call()
        post.assert_not_called()
        get.assert_not_called()


class TestTranslation(unittest.TestCase):
    def test_messages(self):
        system, msgs = ai_claude.convert_messages([
            {'role': 'system', 'content': 'A'}, {'role': 'system', 'content': 'B'},
            {'role': 'user', 'content': 'q'},
            {'role': 'assistant', 'content': None, 'tool_calls': [
                {'id': 't1', 'function': {'name': 'x', 'arguments': '{"a": 1}'}},
                {'id': 't2', 'function': {'name': 'y', 'arguments': 'not json'}}]},
            {'role': 'tool', 'tool_call_id': 't1', 'content': 'one'},
            {'role': 'tool', 'tool_call_id': 't2', 'content': '', '_is_error': True},
            {'role': 'assistant', 'content': 'done'}])
        self.assertEqual(system, 'A\n\nB')
        self.assertEqual([m['role'] for m in msgs], ['user', 'assistant', 'user', 'assistant'])
        self.assertEqual([b['input'] for b in msgs[1]['content']], [{'a': 1}, {}])
        self.assertEqual([b['tool_use_id'] for b in msgs[2]['content']], ['t1', 't2'], 'one user message for one round')
        self.assertTrue(msgs[2]['content'][1]['is_error'])
        self.assertTrue(msgs[2]['content'][1]['content'], 'an empty result is refused by the API')

    def test_blocks_are_replayed_unchanged(self):
        blocks = [{'type': 'thinking', 'thinking': 't', 'signature': 's'}, {'type': 'tool_use', 'id': 'a', 'name': 'x', 'input': {}}]
        _, msgs = ai_claude.convert_messages([{'role': 'user', 'content': 'q'},
                                              {'role': 'assistant', 'content': 'other', '_claude_content': blocks}])
        self.assertEqual(msgs[1]['content'], blocks)


class TestRequest(Base):
    def test_body_and_headers(self):
        self.srv.effort = 'high'
        self.ask(FakeResponse(events=stream(text('ok'))), tools=TOOLS, no_tools=True, max_tokens=500)
        one = self.sent[0]
        self.assertEqual(one['url'], 'https://api.anthropic.com/v1/messages')
        self.assertEqual(one['headers']['x-api-key'], 'sk-ant-secret')
        self.assertNotIn('Authorization', one['headers'])
        body = one['body']
        self.assertEqual(body['tool_choice'], {'type': 'none'})
        self.assertEqual(body['tools'][0]['name'], 'count_alerts')
        self.assertEqual(body['tools'][0]['input_schema']['type'], 'object')
        self.assertEqual(body['output_config'], {'effort': 'high'})
        self.assertGreaterEqual(body['max_tokens'], 16000, 'the thinking counts into it')
        self.assertNotIn('temperature', body)

    def test_refused_options_are_left_out(self):
        rep = self.ask(FakeResponse(400, body='{"error":{"message":"adaptive thinking is not supported"}}'),
                       FakeResponse(400, body='{"error":{"message":"fallbacks: unknown field"}}'),
                       FakeResponse(events=stream(text('ok'))))
        self.assertEqual(rep.content, 'ok')
        self.assertIn('thinking', self.sent[0]['body'])
        self.assertNotIn('thinking', self.sent[1]['body'])
        self.assertNotIn('fallbacks', self.sent[2]['body'])
        self.assertNotIn('anthropic-beta', self.sent[2]['headers'])

    def test_one_more_try_when_overloaded(self):
        self.assertEqual(self.ask(FakeResponse(529, body='{}'), FakeResponse(events=stream(text('ok')))).content, 'ok')
        with self.assertRaisesRegex(ai_llm.LLMError, 'HTTP 529'):
            self.ask(FakeResponse(529, body='{}'), FakeResponse(529, body='{}'))
        with self.assertRaisesRegex(ai_llm.LLMError, 'unreachable'):
            self.ask(requests.ConnectionError(), requests.ConnectionError())

    def test_error_texts_never_hold_the_key(self):
        for status, want in ((401, 'refused the API key'), (403, 'permission denied'), (404, "model 'claude-opus-5-5' not found"),
                             (429, 'rate limit'), (400, 'refused the request'), (418, 'HTTP 418')):
            with self.subTest(status), self.assertRaisesRegex(ai_llm.LLMError, want) as e:
                self.ask(FakeResponse(status, body='{"error":{"message":"bad key sk-ant-secret"}}'))
            self.assertNotIn('sk-ant-secret', str(e.exception))
        with self.assertRaisesRegex(ai_llm.LLMError, 'did not answer within'):
            self.ask(requests.Timeout())


class TestReply(Base):
    def test_text_thinking_and_usage(self):
        got, thought = [], []
        rep = self.ask(FakeResponse(events=stream(thinking('hmm', 'SIG'), text('Hel', 'lo'))),
                       on_text=got.append, on_reasoning=thought.append)
        self.assertEqual((rep.content, rep.reasoning, rep.finish), ('Hello', 'hmm', 'stop'))
        self.assertEqual(got, ['Hel', 'Hello'], 'the whole text so far, as the other servers give it')
        self.assertEqual(thought[-1], 'hmm')
        self.assertEqual((rep.prompt_tokens, rep.tokens), (100, 125))
        self.assertEqual(rep.raw[0], {'type': 'thinking', 'thinking': 'hmm', 'signature': 'SIG'})

    def test_tool_calls(self):
        rep = self.ask(FakeResponse(events=stream(tool('t1', 'count_alerts', '{"que', 'ry": "x"}'), tool('t2', 'count_alerts'),
                                                  tool('t3', 'count_alerts', '{"broken'), stop='tool_use')), tools=TOOLS)
        self.assertEqual(rep.tool_calls, [{'id': 't1', 'name': 'count_alerts', 'arguments': {'query': 'x'}},
                                          {'id': 't2', 'name': 'count_alerts', 'arguments': {}}])
        self.assertEqual([(b['id'], b['raw']) for b in rep.bad_calls], [('t3', '{"broken')])
        self.assertEqual(len(rep.raw), 3, 'every call must get a result, so every call is replayed')

    def test_an_unfinished_call_does_not_run(self):
        for stop in ('max_tokens', 'refusal'):
            rep = self.ask(FakeResponse(events=stream(tool('t1', 'count_alerts', '{}'), stop=stop, details={'category': 'cyber'})))
            self.assertEqual((rep.tool_calls, rep.raw), ([], []))
        self.assertEqual(rep.refusal, 'cyber')

    def test_error_event_and_stop(self):
        r = FakeResponse(events=[{'type': 'error', 'error': {'type': 'overloaded_error', 'message': 'Overloaded'}}])
        with self.assertRaisesRegex(ai_llm.LLMError, 'Overloaded'):
            self.ask(r)
        self.assertTrue(r.closed)
        r = FakeResponse(events=stream(text('x')))
        with self.assertRaises(ai_llm.LLMStopped):
            self.ask(r, should_stop=lambda: True)
        self.assertTrue(r.closed)


class TestModels(Base):
    def test_list_and_window(self):
        def get(url, **kw):
            self.assertFalse(kw['allow_redirects'])
            return FakeResponse(body=json.dumps({'data': [{'id': 'claude-opus-5-5'}, {'id': 'claude-sonnet-5'}]}
                                                if url.endswith('limit=100') else {'max_input_tokens': 1000000}))
        with mock.patch.object(ai_claude.requests, 'get', side_effect=get):
            self.assertEqual(ai_llm.list_models(self.srv), ['claude-opus-5-5', 'claude-sonnet-5'])
            facts = ai_llm.probe_facts(self.srv)
        self.assertEqual(facts['context'], 1000000)


class TestChatLoop(Base):
    def run_chat(self, *responses):
        self.sent = []

        def post(url, headers=None, json=None, **k):
            self.sent.append(globals()['json'].loads(globals()['json'].dumps(json)))
            return responses[len(self.sent) - 1]
        ctx = ai_tools.Ctx(user='tester', settings={'chat_max_rounds': 4})
        with mock.patch.object(ai_claude.requests, 'post', side_effect=post), \
                mock.patch.object(ai_tools, 'fields', return_value=FIELDS), \
                mock.patch.object(ai_llm, 'profile', return_value={'context': 200000, 'source': 'test', 'known': True}), \
                mock.patch.object(ai_indexer, 'request', return_value={'count': 7}):
            return ai_chat.run_chat(self.srv, ctx, [], 'how many?', 'en', lambda e: None)

    def test_tool_round_replays_the_thinking(self):
        res = self.run_chat(
            FakeResponse(events=stream(thinking('count first', 'SIG'), tool('t1', 'count_alerts', '{"query": "*"}'),
                                       tool('t2', 'count_alerts', '{"bad'), stop='tool_use')),
            FakeResponse(events=stream(text('There are 7 alerts.'))))
        self.assertIsNone(res['error'] or None)
        self.assertIn('7 alerts', res['answer'])
        msgs = self.sent[1]['messages']
        i = next(n for n, m in enumerate(msgs) if m['role'] == 'assistant')
        self.assertEqual(msgs[i]['content'][0], {'type': 'thinking', 'thinking': 'count first', 'signature': 'SIG'})
        results = {b['tool_use_id']: b for b in msgs[i + 1]['content'] if b['type'] == 'tool_result'}
        self.assertEqual(set(results), {'t1', 't2'})
        self.assertTrue(results['t2']['is_error'])

    def test_a_refusal_is_told(self):
        res = self.run_chat(FakeResponse(events=stream(stop='refusal', details={'category': 'cyber'})))
        self.assertIn('declined to answer (refusal category: cyber)', res['error'])


if __name__ == '__main__':
    unittest.main()
