# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Jason Cheng (Jason Tools)
"""Claude API (Anthropic) as an LLM server, over the Messages API.

Ported from the same author's Graylog archive tool and written with requests, so nothing new has to
be installed. The rest of the program keeps speaking the OpenAI shape: this module translates the
messages and tools on the way out and the streamed blocks on the way back.

* the API is outside the private network, so the entry needs "Allow an external LLM" like any other;
* an assistant turn is replayed with the blocks Claude sent (`_claude_content`): thinking blocks
  carry a signature and must come back unchanged while a tool is being used;
* there is no temperature; models think as they see fit and `effort` steers how much.
"""
from __future__ import annotations

import json
import time

import requests

from . import ai_llm

DEFAULT_URL = 'https://api.anthropic.com'
DEFAULT_MODEL = 'claude-opus-5-5'
VERSION = '2023-06-01'
EFFORTS = ('', 'low', 'medium', 'high', 'xhigh', 'max')
# models with server-side fallbacks: a declined request is answered by another Claude model
FALLBACK_MODELS = ('claude-opus-5-5', 'claude-opus-5', 'claude-fable-5-1', 'claude-fable-5', 'claude-sonnet-5-5')
FALLBACK_BETA = 'server-side-fallback-2026-07-01'
# max_tokens counts the thinking too, so a small limit would leave nothing for the answer
MIN_MAX_TOKENS = 16000
MAX_MAX_TOKENS = 64000
_NO_THINKING: set = set()       # models that refused adaptive thinking
_NO_FALLBACK: set = set()       # models that refused the fallback option
_FINISH = {'end_turn': 'stop', 'stop_sequence': 'stop', 'max_tokens': 'length', 'tool_use': 'tool_calls',
           'model_context_window_exceeded': 'length'}


def base_url(server) -> str:
    u = (server.url or DEFAULT_URL).rstrip('/')
    return u[:-3].rstrip('/') if u.endswith('/v1') else u


def _headers(server, beta: str = '') -> dict:
    h = {'x-api-key': server.api_key or '', 'anthropic-version': VERSION, 'content-type': 'application/json'}
    if beta:
        h['anthropic-beta'] = beta
    return h


def convert_tools(tools) -> list:
    out = []
    for t in tools or []:
        f = t.get('function') or {}
        out.append({'name': f.get('name'), 'description': str(f.get('description') or '')[:1024],
                    'input_schema': f.get('parameters') or {'type': 'object', 'properties': {}},
                    'eager_input_streaming': True})
    return out


def convert_messages(messages: list) -> tuple:
    """(system text, messages) in the shape of the Messages API. The results of one round of
    tool calls belong in one user message."""
    system, out, results = [], [], []

    def flush():
        if results:
            out.append({'role': 'user', 'content': list(results)})
            results.clear()

    for m in messages:
        role, text = m.get('role'), m.get('content')
        if role == 'system':
            if text:
                system.append(str(text))
            continue
        if role == 'tool':
            block = {'type': 'tool_result', 'tool_use_id': m.get('tool_call_id') or '', 'content': str(text or '-')}
            if m.get('_is_error'):
                block['is_error'] = True
            results.append(block)
            continue
        flush()
        if role != 'assistant':
            out.append({'role': 'user', 'content': str(text or '-')})
        elif m.get('_claude_content'):
            out.append({'role': 'assistant', 'content': m['_claude_content']})
        else:
            blocks = [{'type': 'text', 'text': str(text)}] if str(text or '').strip() else []
            for c in m.get('tool_calls') or []:
                f = c.get('function') or {}
                args = f.get('arguments')
                if isinstance(args, str):
                    try:
                        args = json.loads(args or '{}')
                    except ValueError:
                        args = {}
                blocks.append({'type': 'tool_use', 'id': c.get('id') or '', 'name': f.get('name') or '',
                               'input': args if isinstance(args, dict) else {}})
            out.append({'role': 'assistant', 'content': blocks or '-'})
    flush()
    return '\n\n'.join(system), out


def _params(server, messages, tools, max_tokens, response_format, no_tools) -> tuple:
    """(request body, beta header)."""
    system, msgs = convert_messages(messages)
    p = {'model': server.model, 'max_tokens': max(MIN_MAX_TOKENS, min(int(max_tokens), MAX_MAX_TOKENS)),
         'messages': msgs, 'stream': True, 'cache_control': {'type': 'ephemeral'}}
    if system:
        p['system'] = system
    if tools:
        p['tools'] = convert_tools(tools)
        if no_tools:       # the tools stay declared: earlier turns use them
            p['tool_choice'] = {'type': 'none'}
    if server.model not in _NO_THINKING:
        p['thinking'] = {'type': 'adaptive', 'display': 'summarized'}
    conf = {}
    if server.effort:
        conf['effort'] = server.effort
    if (response_format or {}).get('type') == 'json_schema':
        conf['format'] = {'type': 'json_schema', 'schema': response_format['json_schema']['schema']}
    if conf:
        p['output_config'] = conf
    beta = ''
    if base_url(server) == DEFAULT_URL and server.model in FALLBACK_MODELS and server.model not in _NO_FALLBACK:
        p['fallbacks'] = 'default'
        beta = FALLBACK_BETA
    return p, beta


def _message(text: str) -> str:
    try:
        return str((json.loads(text).get('error') or {}).get('message') or text)[:300]
    except (ValueError, AttributeError):
        return text[:300]


def _error(status: int, text: str, server) -> ai_llm.LLMError:
    msg = ai_llm._scrub(_message(text), server)
    if status == 401:
        return ai_llm.LLMError('Claude API refused the API key (HTTP 401)')
    if status == 403:
        return ai_llm.LLMError('Claude API: permission denied (%s)' % msg)
    if status == 404:
        return ai_llm.LLMError("Claude API: model '%s' not found" % server.model)
    if status == 429:
        return ai_llm.LLMError('Claude API rate limit reached; try again in a minute')
    if status == 400:
        return ai_llm.LLMRefused('Claude API refused the request: %s' % msg)
    return ai_llm.LLMError('Claude API answered HTTP %d: %s' % (status, msg))


def _get(server, path: str) -> dict:
    try:
        r = requests.get(base_url(server) + path, headers=_headers(server), timeout=15, allow_redirects=False)
    except requests.Timeout:
        raise ai_llm.LLMError('Claude API did not answer within 15 s')
    except requests.RequestException as e:
        raise ai_llm.LLMError('Claude API unreachable (%s)' % type(e).__name__)
    if r.status_code != 200:
        raise _error(r.status_code, r.text, server)
    try:
        d = r.json()
    except ValueError:
        d = None
    if not isinstance(d, dict):
        raise ai_llm.LLMError('Claude API answered HTTP 200: not JSON')
    return d


def list_models(server) -> list:
    d = _get(server, '/v1/models?limit=100')
    return [str(m['id']) for m in d.get('data') or [] if isinstance(m, dict) and m.get('id')]


def context_tokens(server) -> int | None:
    """The model's window as the API states it, or None."""
    try:
        return ai_llm._int(_get(server, '/v1/models/%s' % requests.utils.quote(server.model, safe='')).get('max_input_tokens'))
    except ai_llm.LLMError:
        return None


def _open(server, messages, tools, max_tokens, response_format, no_tools):
    """The streamed response. An option this model does not take is left out from then on;
    an overloaded or unreachable API gets one more try."""
    retried = False
    for _ in range(4):
        body, beta = _params(server, messages, tools, max_tokens, response_format, no_tools)
        try:
            r = requests.post(base_url(server) + '/v1/messages', headers=_headers(server, beta), json=body,
                              timeout=(10, float(server.timeout_seconds)), allow_redirects=False, stream=True)
        except requests.Timeout:
            raise ai_llm.LLMError('Claude API did not answer within %d s' % server.timeout_seconds)
        except requests.RequestException as e:
            if not retried:
                retried = True
                time.sleep(5)
                continue
            raise ai_llm.LLMError('Claude API unreachable (%s)' % type(e).__name__)
        if r.status_code == 200:
            return r
        text = r.raw.read(4000, decode_content=True).decode('utf-8', 'replace')
        r.close()
        if r.status_code in (500, 502, 503, 504, 529) and not retried:
            retried = True
            time.sleep(5)
            continue
        low = _message(text).lower()
        if r.status_code == 400 and 'thinking' in body and 'thinking' in low:
            _NO_THINKING.add(server.model)
            continue
        if r.status_code == 400 and beta and ('fallback' in low or 'beta' in low):
            _NO_FALLBACK.add(server.model)
            continue
        raise _error(r.status_code, text, server)
    raise ai_llm.LLMError('Claude API unreachable (%s)' % 'HTTP %d' % r.status_code)


def chat(server, messages: list, tools=None, max_tokens: int = 2048, on_text=None, on_reasoning=None,
         on_silent=None, should_stop=None, response_format: dict | None = None, no_tools: bool = False):
    """One reply. Always streamed: a long answer would otherwise run into the timeout."""
    started = time.monotonic()
    r = _open(server, messages, tools, max_tokens, response_format, no_tools)
    rep = ai_llm.Reply(model=server.model)
    blocks, buf, size, stop, usage = {}, {}, 0, '', {}
    state = {'text': '', 'think': '', 'think_at': 0.0, 'think_sent': '', 'tool': False, 'got': False, 'fired': False}

    def think(force=False):
        now = state['think']
        if on_reasoning and now and now != state['think_sent'] and \
                (force or time.monotonic() - state['think_at'] >= ai_llm.REASONING_EVERY_SEC):
            state['think_sent'], state['think_at'] = now, time.monotonic()
            on_reasoning(now)

    try:
        for line in ai_llm.stream_lines(r):
            if should_stop and should_stop():
                raise ai_llm.LLMStopped('Stopped')
            if on_silent and not state['got'] and not state['fired'] and time.monotonic() - started > ai_llm.SILENT_SEC:
                state['fired'] = True
                on_silent(True)
            size += len(line)
            if size > ai_llm.MAX_STREAM_WIRE_BYTES:
                raise ai_llm.LLMError('LLM response too large')
            if not line.startswith(b'data:'):
                continue
            try:
                ev = json.loads(line[5:].decode('utf-8', 'replace'))
            except ValueError:
                continue
            kind = ev.get('type')
            if kind == 'message_start':
                m = ev.get('message') or {}
                usage.update(m.get('usage') or {})
                rep.model = m.get('model') or rep.model
            elif kind == 'content_block_start':
                i, b = ev.get('index'), dict(ev.get('content_block') or {})
                blocks[i], buf[i] = b, ''
                state['tool'] = state['tool'] or b.get('type') == 'tool_use'
                if not state['got']:
                    state['got'] = True
                    if state['fired'] and on_silent:
                        on_silent(False)
            elif kind == 'content_block_delta':
                i, d = ev.get('index'), ev.get('delta') or {}
                b = blocks.setdefault(i, {'type': 'text', 'text': ''})
                what = d.get('type')
                if what == 'text_delta':
                    b['text'] = b.get('text', '') + d.get('text', '')
                    state['text'] += d.get('text', '')
                    think(True)
                    if on_text and not state['tool']:
                        on_text(state['text'])
                elif what == 'thinking_delta':
                    b['thinking'] = b.get('thinking', '') + d.get('thinking', '')
                    state['think'] += d.get('thinking', '')
                    think()
                elif what == 'signature_delta':
                    b['signature'] = b.get('signature', '') + d.get('signature', '')
                elif what == 'input_json_delta':
                    buf[i] = buf.get(i, '') + d.get('partial_json', '')
            elif kind == 'message_delta':
                d = ev.get('delta') or {}
                stop = d.get('stop_reason') or stop
                usage.update({k: v for k, v in (ev.get('usage') or {}).items() if v is not None})
                if stop == 'refusal':
                    rep.refusal = str((d.get('stop_details') or {}).get('category') or 'unspecified')
            elif kind == 'error':
                raise ai_llm.LLMError(ai_llm._scrub('Claude API answered HTTP 200: %s' % _message(json.dumps(ev)), server))
            elif kind == 'message_stop':
                break
    except requests.Timeout:
        raise ai_llm.LLMError('Claude API did not answer within %d s' % server.timeout_seconds)
    except requests.RequestException as e:
        raise ai_llm.LLMError('Claude API unreachable (%s)' % type(e).__name__)
    finally:
        r.close()
        if state['fired'] and not state['got'] and on_silent:
            on_silent(False)
    think(True)

    for i in sorted(blocks):
        b = blocks[i]
        if b.get('type') == 'tool_use':
            raw = buf.get(i) or json.dumps(b.get('input') or {})
            try:
                args = json.loads(raw)
            except ValueError:
                args = None
            if isinstance(args, dict):
                b['input'] = args
                rep.tool_calls.append({'id': b.get('id') or '', 'name': b.get('name') or '', 'arguments': args})
            else:
                b['input'] = {}
                rep.bad_calls.append({'id': b.get('id') or '', 'name': b.get('name') or '', 'raw': raw[:2000]})
        if b.get('type') != 'text' or b.get('text'):
            rep.raw.append(b)
    if stop in ('max_tokens', 'refusal'):      # an unfinished call must not run
        rep.tool_calls, rep.bad_calls, rep.raw = [], [], []
    rep.content = state['text'].strip()
    rep.reasoning = state['think']
    rep.finish = _FINISH.get(stop, stop or 'stop')
    rep.prompt_tokens = sum(int(usage.get(k) or 0) for k in
                            ('input_tokens', 'cache_read_input_tokens', 'cache_creation_input_tokens'))
    rep.tokens = rep.prompt_tokens + int(usage.get('output_tokens') or 0)
    rep.elapsed_ms = int((time.monotonic() - started) * 1000)
    return rep
