# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Jason Cheng (Jason Tools)
"""OpenAI-compatible LLM client for the AI features (analysis, chat).

Ported from the same author's Graylog archive tool, whose LLM client and model profile measured
these against llama.cpp, vLLM, LM Studio and Ollama; jt-wazuh-mgr is a Flask application,
so this port is synchronous (requests instead of httpx/asyncio). Kept from the original:

* the LLM server must resolve to private addresses unless `allow_external` is set
  (alert text leaving the network is a decision, not a default);
* redirects are never followed and a response is capped in size;
* reasoning models: <think> blocks are stripped; a tool call written as text
  (`<tool_call>{...}</tool_call>`, or the whole reply as a bare call) is accepted;
* one retry on a gateway error or a refused connection;
* the context window is asked of the server itself (llama.cpp /props, vLLM /v1/models,
  LM Studio, Ollama /api/ps and /api/show), so a request is sized to what the server
  really holds: Ollama silently drops the start of a longer request.
"""
from __future__ import annotations

import ipaddress
import json
import re
import socket
import time
from dataclasses import dataclass, field, asdict
from urllib.parse import urlparse

import requests

MAX_RESPONSE_BYTES = 4 * 1024 * 1024
MAX_PROBE_BYTES = 2 * 1024 * 1024
PROBE_TIMEOUT = 5.0
CACHE_SEC = 600
UNKNOWN_CONTEXT = 8192
MAX_OUTPUT_TOKENS = 131072
OLLAMA_DEFAULT_CONTEXT = 4096
MASK = '********'
_THINK = re.compile(r'<think>.*?</think>', re.S | re.I)
_TEXT_CALL = re.compile(r'<tool_call>\s*(\{.*?\})\s*</tool_call>', re.S)
_FENCE = re.compile(r'^```[a-z]*\s*|\s*```$', re.I)
_NAME = re.compile(r'^[A-Za-z0-9 ._-]{1,40}$')


class LLMError(Exception):
    pass


class LLMStopped(LLMError):
    """The person stopped the answer; the stream was closed."""


class LLMLoop(LLMError):
    """The model got stuck repeating itself (ai_loopguard): `kind` is reasoning or answer,
    `partial` the answer written so far."""

    def __init__(self, kind: str, why: str, partial: str = ''):
        super().__init__('The model kept repeating itself (%s): %s' % (kind, why))
        self.kind, self.why, self.partial = kind, why, partial


class LLMRefused(LLMError):
    """HTTP 400: the request itself was not accepted (for example a response_format the
    server does not support), so a caller may retry without it."""


@dataclass
class LLMServer:
    name: str = 'local'
    kind: str = 'openai'            # openai: llama.cpp, vLLM, LM Studio, Ollama /v1; anthropic: Claude API
    url: str = ''
    model: str = ''
    api_key: str = ''
    timeout_seconds: int = 300
    allow_external: bool = False
    temperature: float = 0.2
    context_tokens: int = 0         # 0 = ask the server
    max_output_tokens: int = 0      # max_tokens of every request; 0 = chosen per use (chat, analysis)
    daily_tokens: int = 0           # this server's own limits; 0 = none
    monthly_tokens: int = 0
    effort: str = ''                # Claude API: how much the model thinks; empty = its default

    @classmethod
    def from_dict(cls, d: dict) -> 'LLMServer':
        known = {f for f in cls.__dataclass_fields__}
        s = cls(**{k: v for k, v in (d or {}).items() if k in known})
        s.timeout_seconds = max(10, min(900, int(s.timeout_seconds or 300)))
        s.temperature = max(0.0, min(2.0, float(s.temperature if s.temperature is not None else 0.2)))
        s.context_tokens = max(0, int(s.context_tokens or 0))
        s.max_output_tokens = max(0, min(MAX_OUTPUT_TOKENS, int(s.max_output_tokens or 0)))
        s.daily_tokens = max(0, int(s.daily_tokens or 0))
        s.monthly_tokens = max(0, int(s.monthly_tokens or 0))
        s.allow_external = bool(s.allow_external)
        if is_claude(s) and not s.url:
            s.url = 'https://api.anthropic.com'
        s.effort = str(s.effort or '')
        return s

    def public(self) -> dict:
        d = asdict(self)
        d['api_key'] = MASK if self.api_key else ''
        return d


def is_claude(server) -> bool:
    return server.kind == 'anthropic'


def validate_server(d: dict) -> str | None:
    """Why this server entry cannot be saved, or None."""
    if not _NAME.match(str(d.get('name') or '')):
        return 'Server name: 1-40 letters, digits, spaces, dots, underscores or hyphens'
    kind = d.get('kind') or 'openai'
    if kind not in ('openai', 'anthropic'):
        return 'Unknown LLM server type'
    if (d.get('effort') or '') not in ('', 'low', 'medium', 'high', 'xhigh', 'max'):
        return 'effort must be low, medium, high, xhigh or max'
    u = urlparse(str(d.get('url') or ('https://api.anthropic.com' if kind == 'anthropic' else '')))
    if u.scheme not in ('http', 'https') or not u.hostname:
        return 'LLM URL must be http(s)://host[:port]/v1'
    if u.username or u.password or u.query or u.fragment:
        return 'LLM URL must not carry credentials, a query or a fragment'
    if not str(d.get('model') or '').strip():
        return 'Choose a model'
    return None


def _addresses(url: str) -> set:
    host = urlparse(url).hostname or ''
    if not host:
        return set()
    try:
        infos = socket.getaddrinfo(host, None)
    except OSError:
        return set()
    return {ipaddress.ip_address(i[4][0].split('%')[0]) for i in infos}


def _never(ip) -> bool:
    # cloud metadata services live on link-local addresses; nothing an LLM needs is there
    return ip.is_link_local or ip.is_multicast or ip.is_unspecified or ip.is_reserved


def host_is_private(url: str) -> bool | None:
    """True when every address the host resolves to is private/loopback, False when any
    is public, None when it cannot be resolved."""
    addrs = _addresses(url)
    if not addrs:
        return None
    return all((ip.is_private or ip.is_loopback) and not _never(ip) for ip in addrs)


def check_url(url: str, allow_external: bool) -> str | None:
    """Why this LLM URL is refused, or None. Link-local, multicast and unspecified
    addresses are refused even with an external LLM allowed, also when a name resolves
    to one."""
    u = urlparse(url or '')
    if u.scheme not in ('http', 'https') or not u.hostname:
        return 'LLM URL must be http(s)://host[:port]/v1'
    addrs = _addresses(url)
    if not addrs:
        return 'LLM host could not be resolved'
    if any(_never(ip) for ip in addrs):
        return 'LLM URL points at a link-local, multicast or unspecified address'
    if not all(ip.is_private or ip.is_loopback for ip in addrs) and not allow_external:
        return ('LLM server is outside the private network; alert data would leave it. '
                'Turn on "Allow an external LLM" to use it anyway')
    return None


@dataclass
class Reply:
    content: str = ''
    tool_calls: list = field(default_factory=list)   # [{id, name, arguments(dict|str)}]
    tokens: int = 0
    prompt_tokens: int = 0
    finish: str = ''
    model: str = ''
    elapsed_ms: int = 0
    reasoning: str = ''
    refusal: str = ''                                # the category, when the model declined
    bad_calls: list = field(default_factory=list)    # tool calls that are not JSON [{id, name, raw}]
    raw: list = field(default_factory=list)          # Claude: the blocks to send back with the results


def clean_text(text) -> str:
    return _THINK.sub('', text or '').strip()


def parse_reply(data: dict) -> Reply:
    ch = (data.get('choices') or [{}])[0]
    msg = ch.get('message') or {}
    usage = data.get('usage') or {}
    rep = Reply(content=clean_text(msg.get('content')), finish=ch.get('finish_reason') or '',
                tokens=int(usage.get('total_tokens') or 0), prompt_tokens=int(usage.get('prompt_tokens') or 0),
                model=data.get('model') or '')
    for tc in msg.get('tool_calls') or []:
        fn = tc.get('function') or {}
        rep.tool_calls.append({'id': tc.get('id') or 'call_%d' % len(rep.tool_calls),
                               'name': fn.get('name') or '', 'arguments': fn.get('arguments') or '{}'})
    raw = msg.get('content') or ''
    if not rep.tool_calls and '<tool_call>' in raw:
        # some local models write the call as text instead of using the field
        for i, m in enumerate(_TEXT_CALL.finditer(raw)):
            try:
                obj = json.loads(m.group(1))
            except ValueError:
                continue
            if isinstance(obj, dict) and obj.get('name'):
                rep.tool_calls.append({'id': 'text_call_%d' % i, 'name': obj['name'],
                                       'arguments': obj.get('arguments') or {}})
        if rep.tool_calls:
            rep.content = clean_text(_TEXT_CALL.sub('', raw))
    if not rep.tool_calls:
        bare = bare_call(rep.content)
        if bare:
            rep.tool_calls.append(bare)
            rep.content = ''
    return rep


def bare_call(text: str) -> dict | None:
    """A tool call written as the whole reply ({"name": ..., "arguments": {...}}, possibly in
    a code fence): qwen through Ollama does this when the template does not recognise the
    call. Only an object with exactly a name and its arguments: an answer is never just that."""
    t = _FENCE.sub('', (text or '').strip())
    if not (t.startswith('{') and t.endswith('}')) or '"name"' not in t:
        return None
    try:
        obj = json.loads(t)
    except ValueError:
        return None
    if not isinstance(obj, dict) or not isinstance(obj.get('name'), str) or not obj['name'].strip():
        return None
    keys = set(obj) - {'name'}
    if len(keys) != 1 or not keys <= {'arguments', 'parameters'}:
        return None
    args = obj.get('arguments', obj.get('parameters'))
    if not isinstance(args, (dict, str)):
        return None
    return {'id': 'text_call_0', 'name': obj['name'].strip(), 'arguments': args}


def flat_call(text: str, tool_defs) -> dict | None:
    """A tool call written as the whole reply with its arguments at the top level. Only when
    "name" is a tool offered in this request and every other key is one of its parameters."""
    t = _FENCE.sub('', (text or '').strip())
    if not (t.startswith('{') and t.endswith('}')) or '"name"' not in t:
        return None
    try:
        obj = json.loads(t)
    except ValueError:
        return None
    if not isinstance(obj, dict) or not isinstance(obj.get('name'), str):
        return None
    name = obj['name'].strip()
    spec = None
    for d in tool_defs or []:
        fn = d.get('function') or {}
        if fn.get('name') == name:
            spec = fn.get('parameters') or {}
            break
    if spec is None:
        return None
    args = {k: v for k, v in obj.items() if k != 'name'}
    if not set(args) <= set(spec.get('properties') or {}):
        return None
    return {'id': 'text_call_0', 'name': name, 'arguments': args}


def _headers(server: LLMServer) -> dict:
    h = {'Content-Type': 'application/json', 'Accept': 'application/json'}
    if server.api_key:
        h['Authorization'] = 'Bearer %s' % server.api_key
    return h


def _scrub(text: str, server: LLMServer) -> str:
    return text.replace(server.api_key, '***') if server.api_key else text


def chat(server: LLMServer, messages: list, tools=None, max_tokens: int = 2048,
         response_format: dict | None = None, session=None, no_tools: bool = False) -> Reply:
    """One chat completion. Raises LLMError (LLMRefused on HTTP 400). `no_tools`: the tools were
    used earlier in this conversation but may not be called now."""
    reason = check_url(server.url, server.allow_external)
    if reason:
        raise LLMError(reason)
    if is_claude(server):
        from . import ai_claude
        return ai_claude.chat(server, messages, tools, max_tokens, response_format=response_format, no_tools=no_tools)
    if no_tools:
        tools = None
    body = {'model': server.model, 'messages': [{k: v for k, v in m.items() if not k.startswith('_')}
                                                 for m in messages],
            'temperature': float(server.temperature), 'max_tokens': int(max_tokens), 'stream': False}
    if tools:
        body['tools'] = tools
    if response_format:
        body['response_format'] = response_format
    url = server.url.rstrip('/') + '/chat/completions'
    http = session or requests
    last = ''
    started = time.monotonic()
    for attempt in range(2):
        try:
            r = http.post(url, headers=_headers(server), json=body, timeout=float(server.timeout_seconds),
                          allow_redirects=False, stream=True)
            content = r.raw.read(MAX_RESPONSE_BYTES + 1, decode_content=True)
            r.close()
            if r.status_code in (502, 503, 504) and attempt == 0:
                last = 'HTTP %d' % r.status_code
                time.sleep(5)
                continue
            text = content.decode('utf-8', 'replace')
            if r.status_code == 400:
                raise LLMRefused(_scrub('LLM server answered HTTP 400: %s' % text[:300], server))
            if r.status_code >= 300:
                raise LLMError(_scrub('LLM server answered HTTP %d: %s' % (r.status_code, text[:300]), server))
            if len(content) > MAX_RESPONSE_BYTES:
                raise LLMError('LLM response too large')
            rep = parse_reply(json.loads(text))
            rep.elapsed_ms = int((time.monotonic() - started) * 1000)
            if not rep.tokens:
                rep.tokens = estimate_tokens(json.dumps(body['messages'], ensure_ascii=False)) + \
                    estimate_tokens(rep.content)
            return rep
        except (requests.ConnectionError,) as e:
            last = type(e).__name__
            if attempt == 0:
                time.sleep(5)
                continue
        except requests.Timeout:
            raise LLMError('LLM server did not answer within %d s' % server.timeout_seconds)
        except ValueError:
            raise LLMError('LLM server returned something that is not JSON')
    raise LLMError('LLM server unreachable (%s)' % last)


# ---- streaming (ported from the same author's Graylog archive tool, made synchronous) --------
def stream_lines(r):
    """The lines of a streamed reply as they come. requests reads 512 bytes at a time, which holds small
    events back when the server does not send chunks (it closes the connection at the end instead)."""
    if getattr(getattr(r, 'raw', None), 'chunked', True):
        return r.iter_lines()
    return r.iter_lines(chunk_size=1)


# The answer and the model's thinking show as they are written; a reasoning model can think for
# minutes before the first word. Tool-call deltas come by index, reasoning_content apart, usage in
# the last chunk with stream_options.include_usage (measured on llama.cpp and strata).

_NO_STREAM: set = set()            # servers that refused a streamed request get plain ones
MAX_STREAM_WIRE_BYTES = 64 * 1024 * 1024
REASONING_EVERY_SEC = 0.15
SILENT_SEC = 60                    # no chunk with content this long: the server is busy elsewhere


def live_text(text: str) -> str:
    """What of a reply being streamed can be shown yet: finished <think> blocks removed,
    nothing from an unfinished one or a text tool call on."""
    t = _THINK.sub('', text or '')
    for mark in ('<think>', '<tool_call>'):
        i = t.lower().find(mark)
        if i >= 0:
            t = t[:i]
    return t.lstrip()


def live_reasoning(text: str) -> str:
    """The reasoning in the last <think> block of a streamed reply, finished or not."""
    low = (text or '').lower()
    i = low.rfind('<think>')
    if i < 0:
        return ''
    j = low.find('</think>', i)
    return text[i + len('<think>'):j if j >= 0 else None].strip()


def _chunk_carries(obj) -> bool:
    """A chunk that shows the model has started (a queued request gets an empty chunk at once,
    then keep-alives, so any chunk is not proof)."""
    if not isinstance(obj, dict):
        return False
    if obj.get('usage') or obj.get('error'):
        return True
    for ch in obj.get('choices') or []:
        if not isinstance(ch, dict):
            continue
        d = ch.get('delta') or {}
        if ch.get('finish_reason') or d.get('tool_calls') or d.get('content') \
                or d.get('reasoning_content') or d.get('reasoning'):
            return True
    return False


def chat_stream(server: LLMServer, messages: list, tools=None, max_tokens: int = 2048,
                on_text=None, on_reasoning=None, on_silent=None, should_stop=None,
                response_format: dict | None = None, no_tools: bool = False) -> Reply:
    """chat() with the reply streamed: on_text(text so far), on_reasoning(thinking so far),
    on_silent(True/False) around a long wait before the first chunk. should_stop() is checked
    between chunks: True closes the stream (frees the server's slot) and raises LLMStopped."""
    reason = check_url(server.url, server.allow_external)
    if reason:
        raise LLMError(reason)
    if is_claude(server):
        from . import ai_claude
        return ai_claude.chat(server, messages, tools, max_tokens, on_text, on_reasoning, on_silent, should_stop,
                              response_format, no_tools)
    if no_tools:
        tools = None
    if on_text is None or server.url in _NO_STREAM:
        return chat(server, messages, tools, max_tokens=max_tokens, response_format=response_format)
    body = {'model': server.model, 'messages': [{k: v for k, v in m.items() if not k.startswith('_')}
                                                 for m in messages],
            'temperature': float(server.temperature), 'max_tokens': int(max_tokens), 'stream': True,
            'stream_options': {'include_usage': True}}
    if tools:
        body['tools'] = tools
    if response_format:
        body['response_format'] = response_format
    url = server.url.rstrip('/') + '/chat/completions'
    hdrs = dict(_headers(server), Accept='text/event-stream')
    started = time.monotonic()
    last = ''
    for attempt in range(2):
        content, calls, size, kept = '', {}, 0, 0
        rep = Reply()
        quiet = {'got': False, 'fired': False}
        try:
            r = requests.post(url, headers=hdrs, json=body, timeout=(10, float(server.timeout_seconds)),
                              allow_redirects=False, stream=True)
        except requests.ConnectionError as e:
            last = type(e).__name__
            if attempt == 0:
                time.sleep(5)
                continue
            break
        except requests.Timeout:
            raise LLMError('LLM server did not answer within %d s' % server.timeout_seconds)
        try:
            if r.status_code in (502, 503, 504) and attempt == 0:
                last = 'HTTP %d' % r.status_code
                time.sleep(5)
                continue
            if r.status_code == 400:
                text = r.raw.read(4000, decode_content=True).decode('utf-8', 'replace')
                if response_format:   # the format may be what was refused: the caller tries the next one
                    raise LLMRefused(_scrub('LLM server answered HTTP 400: %s' % text[:300], server))
                rep_plain = chat(server, messages, tools, max_tokens=max_tokens)
                _NO_STREAM.add(server.url)
                return rep_plain
            if r.status_code >= 400:
                text = r.raw.read(4000, decode_content=True).decode('utf-8', 'replace')
                raise LLMError(_scrub('LLM server answered HTTP %d: %s' % (r.status_code, text[:300]), server))
            if 'text/event-stream' not in r.headers.get('content-type', ''):
                raw = r.raw.read(MAX_RESPONSE_BYTES + 1, decode_content=True)
                if len(raw) > MAX_RESPONSE_BYTES:
                    raise LLMError('LLM response too large')
                out = parse_reply(json.loads(raw.decode('utf-8', 'replace')))
                out.elapsed_ms = int((time.monotonic() - started) * 1000)
                return out
            shown, reasoning, r_sent, r_at = '', '', '', 0.0

            def think(force=False):
                nonlocal r_sent, r_at
                now_r = reasoning + live_reasoning(content)
                if on_reasoning is None or now_r == r_sent or not now_r:
                    return
                if force or time.monotonic() - r_at >= REASONING_EVERY_SEC:
                    r_sent, r_at = now_r, time.monotonic()
                    on_reasoning(now_r)

            for raw_line in stream_lines(r):
                if should_stop and should_stop():
                    raise LLMStopped('Stopped')
                if on_silent and not quiet['got'] and not quiet['fired'] and time.monotonic() - started > SILENT_SEC:
                    quiet['fired'] = True
                    on_silent(True)
                if not raw_line:
                    continue
                size += len(raw_line)
                if size > MAX_STREAM_WIRE_BYTES or kept > MAX_RESPONSE_BYTES:
                    raise LLMError('LLM response too large')
                line = raw_line.decode('utf-8', 'replace')
                if not line.startswith('data:'):
                    continue
                data = line[5:].strip()
                if data == '[DONE]':
                    break
                try:
                    obj = json.loads(data)
                except ValueError:
                    continue
                if not quiet['got'] and _chunk_carries(obj):
                    quiet['got'] = True
                    if quiet['fired'] and on_silent:
                        on_silent(False)
                if obj.get('error'):
                    err = obj['error']
                    msg = err.get('message') if isinstance(err, dict) else err
                    raise LLMError(_scrub('LLM server error: %s' % str(msg)[:300], server))
                if obj.get('usage'):
                    rep.tokens = int(obj['usage'].get('total_tokens') or 0)
                    rep.prompt_tokens = int(obj['usage'].get('prompt_tokens') or 0)
                rep.model = obj.get('model') or rep.model
                for ch in obj.get('choices') or []:
                    d = ch.get('delta') or {}
                    if ch.get('finish_reason'):
                        rep.finish = ch['finish_reason']
                    for tc in d.get('tool_calls') or []:
                        k = tc.get('index')
                        if not isinstance(k, int):
                            k = len(calls) if (tc.get('id') or not calls) else max(calls)
                        cur = calls.setdefault(k, {'id': '', 'name': '', 'arguments': ''})
                        fn = tc.get('function') or {}
                        cur['id'] = tc.get('id') or cur['id']
                        name = fn.get('name') or ''
                        if name and name != cur['name']:
                            cur['name'] += name
                        cur['arguments'] += fn.get('arguments') or ''
                        kept += len(fn.get('arguments') or '')
                    piece = d.get('reasoning_content') or d.get('reasoning')
                    if isinstance(piece, str) and piece:
                        reasoning += piece
                        kept += len(piece)
                        think()
                    if d.get('content'):
                        content += d['content']
                        kept += len(d['content'])
                        think(force=bool(live_text(content)))
                        now = live_text(content)
                        if now != shown and not calls:
                            shown = now
                            on_text(now)
            think(force=True)
        except requests.Timeout:
            raise LLMError('LLM server did not answer within %d s' % server.timeout_seconds)
        except requests.RequestException as e:
            raise LLMError('LLM connection failed (%s)' % type(e).__name__)
        finally:
            r.close()
        msg = {'content': content, 'tool_calls': [
            {'id': v['id'] or 'call_%d' % k, 'function': {'name': v['name'], 'arguments': v['arguments'] or '{}'}}
            for k, v in sorted(calls.items())]}
        out = parse_reply({'choices': [{'message': msg, 'finish_reason': rep.finish}],
                           'usage': {'total_tokens': rep.tokens or (estimate_tokens(json.dumps(body['messages'], ensure_ascii=False)) + estimate_tokens(content)),
                                     'prompt_tokens': rep.prompt_tokens},
                           'model': rep.model})
        out.reasoning = reasoning or live_reasoning(content)
        out.elapsed_ms = int((time.monotonic() - started) * 1000)
        return out
    raise LLMError('LLM server unreachable (%s)' % last)


def _get_json(url: str, server: LLMServer, timeout: float = PROBE_TIMEOUT):
    try:
        r = requests.get(url, headers=_headers(server), timeout=timeout, allow_redirects=False, stream=True)
        content = r.raw.read(MAX_PROBE_BYTES + 1, decode_content=True)
        r.close()
    except requests.RequestException:
        return None
    if r.status_code != 200 or len(content) > MAX_PROBE_BYTES:
        return None
    try:
        d = json.loads(content.decode('utf-8', 'replace'))
    except ValueError:
        return None
    return d if isinstance(d, dict) else None


def list_models(server: LLMServer) -> list:
    """The model ids the server offers (GET /v1/models)."""
    reason = check_url(server.url, server.allow_external)
    if reason:
        raise LLMError(reason)
    if is_claude(server):
        from . import ai_claude
        return ai_claude.list_models(server)
    d = _get_json(server.url.rstrip('/') + '/models', server, timeout=15)
    if d is None:
        raise LLMError('The server did not list its models (GET /models)')
    return sorted({str(m.get('id')) for m in d.get('data') or [] if isinstance(m, dict) and m.get('id')})


def _root(url: str) -> str:
    u = (url or '').rstrip('/')
    return u[:-3] if u.endswith('/v1') else u


def _int(v):
    try:
        n = int(v)
    except (TypeError, ValueError):
        return None
    return n if n > 0 else None


def probe_facts(server: LLMServer) -> dict:
    """What the server says about the model's window (read-only GETs, one POST /api/show on
    Ollama): {server, context, source, loaded, model_max, slots, version}."""
    f = {'server': '', 'context': None, 'source': '', 'loaded': None, 'model_max': None,
         'slots': None, 'version': ''}
    if is_claude(server):
        from . import ai_claude
        f.update(server='claude', context=ai_claude.context_tokens(server), source='Claude API /v1/models', loaded=True)
        return f
    root = _root(server.url)
    props = _get_json(root + '/props', server)
    models = _get_json(server.url.rstrip('/') + '/models', server)
    mine = [m for m in (models or {}).get('data') or []
            if isinstance(m, dict) and (m.get('id') == server.model or not server.model)]
    if props:
        n = _int((props.get('default_generation_settings') or {}).get('n_ctx')) or _int(props.get('n_ctx'))
        if n:
            f.update(server='llamacpp', context=n, source='llama.cpp /props', loaded=True,
                     slots=_int(props.get('total_slots')), version=str(props.get('build_info') or '')[:60])
            for m in mine:
                f['model_max'] = _int((m.get('meta') or {}).get('n_ctx_train')) or f['model_max']
            return f
    for m in mine:
        n = _int(m.get('max_model_len')) or _int(m.get('context_length')) or _int(m.get('context_window'))
        if n:
            f.update(server='vllm' if m.get('owned_by') == 'vllm' else 'openai', context=n,
                     source='/v1/models', loaded=True)
            return f
    lms = _get_json('%s/api/v0/models/%s' % (root, server.model), server) if server.model else None
    if lms:
        n = _int(lms.get('loaded_context_length'))
        f.update(server='lmstudio', model_max=_int(lms.get('max_context_length')),
                 loaded=bool(n) or lms.get('state') == 'loaded')
        n = n or f['model_max']
        if n:
            f.update(context=n, source='LM Studio /api/v0/models')
            return f
    ps = _get_json(root + '/api/ps', server)
    if ps is not None and isinstance(ps.get('models'), list):
        f.update(server='ollama', loaded=False)
        ver = _get_json(root + '/api/version', server)
        f['version'] = str((ver or {}).get('version') or '')[:30]
        show = {}
        try:
            r = requests.post(root + '/api/show', headers=_headers(server), json={'model': server.model},
                              timeout=PROBE_TIMEOUT, allow_redirects=False)
            if r.status_code == 200 and len(r.content) < MAX_PROBE_BYTES:
                show = r.json()
        except (requests.RequestException, ValueError):
            show = {}
        info = show.get('model_info') if isinstance(show, dict) else None
        if isinstance(info, dict):
            for k, v in info.items():
                if str(k).endswith('.context_length'):
                    f['model_max'] = _int(v)
                    break
        for m in ps['models']:
            if isinstance(m, dict) and (m.get('name') == server.model or m.get('model') == server.model):
                n = _int(m.get('context_length'))
                if n:
                    f.update(context=n, source='Ollama /api/ps', loaded=True)
                    return f
        m = re.search(r'(?m)^num_ctx\s+(\d+)', str((show or {}).get('parameters') or ''))
        if m:
            f.update(context=int(m.group(1)), source='Ollama num_ctx')
            return f
        # not loaded and no num_ctx: the real size is OLLAMA_CONTEXT_LENGTH (or Ollama's own
        # default for this GPU), which no API shows until the model is loaded
        f.update(context=OLLAMA_DEFAULT_CONTEXT, source='Ollama default')
    return f


_profile_cache: dict = {}


def profile(server: LLMServer) -> dict:
    """{context, source, known} for one server entry: the set number, else the server's."""
    if server.context_tokens:
        return {'context': int(server.context_tokens), 'source': 'set', 'known': True}
    key = (server.url, server.model)
    hit = _profile_cache.get(key)
    if hit and time.time() - hit[0] < CACHE_SEC:
        return hit[1]
    f = {}
    try:
        if not check_url(server.url, server.allow_external):
            f = probe_facts(server)
    except Exception:   # a probe never stops a request
        f = {}
    out = ({'context': int(f['context']), 'source': f.get('source', ''), 'known': True}
           if f.get('context') else {'context': UNKNOWN_CONTEXT, 'source': 'unknown', 'known': False})
    _profile_cache[key] = (time.time(), out)
    return out


def estimate_tokens(text: str) -> int:
    """Rough tokens: ~4 ASCII characters a token, ~1 token a CJK character."""
    if not text:
        return 0
    ascii_n = sum(1 for ch in text if ord(ch) < 128)
    return ascii_n // 4 + (len(text) - ascii_n) + 1


def chars_for_tokens(tokens: int) -> int:
    """Characters of text that fit `tokens` (mostly ASCII, some CJK)."""
    return int(tokens * 3)


# What one AI request of this tool needs at the least (system rules, evidence, answer):
# an incident analysis sends about 3,000 tokens of evidence and asks for up to 1,500 back.
NEEDED_CONTEXT = 8192


def test_server(server: LLMServer) -> dict:
    """Everything the settings page shows for one server: reachable, its models, the
    context window and where it comes from, and one short round trip with its time."""
    out = {'ok': False, 'url_problem': check_url(server.url, server.allow_external), 'models': [],
           'model_listed': None, 'facts': {}, 'context_note': '', 'reply': '', 'elapsed_ms': 0, 'tokens': 0,
           'error': ''}
    if out['url_problem']:
        out['error'] = out['url_problem']
        return out
    try:
        out['models'] = list_models(server)
    except LLMError as e:
        out['error'] = str(e)
        return out
    out['model_listed'] = server.model in out['models']
    if not out['model_listed'] and not is_claude(server):   # the Claude API also takes names it does not list
        out['error'] = 'The server does not offer the model %s' % server.model
        return out
    out['facts'] = probe_facts(server)
    ctx = server.context_tokens or (out['facts'] or {}).get('context')
    if (out['facts'] or {}).get('source') == 'Ollama default':
        out['context_note'] = ('Ollama does not say the window until the model is loaded; the figure is '
                               "Ollama's default. Set OLLAMA_CONTEXT_LENGTH (or num_ctx) on the server, or "
                               'the context window here.')
    elif ctx and ctx < NEEDED_CONTEXT:
        out['context_note'] = ('The context window (%d tokens) is below the %d an analysis needs. '
                               'Raise it on the LLM server.' % (ctx, NEEDED_CONTEXT))
    try:
        rep = chat(server, [{'role': 'system', 'content': 'You are a connectivity check. Answer with the single word OK.'},
                            {'role': 'user', 'content': 'Say OK.'}], max_tokens=200)
        out.update(ok=True, reply=rep.content[:200], elapsed_ms=rep.elapsed_ms, tokens=rep.tokens,
                   model=rep.model or server.model)
    except LLMError as e:
        out['error'] = str(e)
    return out
