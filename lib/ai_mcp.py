# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Jason Cheng (Jason Tools)
"""MCP endpoint for external AI clients (Claude Desktop, Open WebUI, opencode...): the AI chat's
read-only tools over the Model Context Protocol. Ported from the same author's Graylog archive tool.

Stateless Streamable HTTP, JSON-RPC 2.0 by hand (no SDK): initialize / ping / tools/list / tools/call;
notifications are accepted and ignored. The tools are the SAME registry the built-in chat uses
(ai_tools), so an MCP client can do exactly what the chat can and nothing more.

Authentication is the caller's own Wazuh API account: `Authorization: Basic <user:password>` (checked
by signing in to the Wazuh API, cached for a few minutes) or `Authorization: Bearer <Wazuh API token>`.
Wazuh's own permissions apply to the Wazuh API tools; the indexer tools read with the AI's read-only
indexer account, as in the chat. Off by default (AI settings: mcp_enabled).
"""
from __future__ import annotations

import base64
import hashlib
import secrets
import threading
import time

from . import ai_store, ai_tools

PROTOCOLS = ('2025-06-18', '2025-03-26', '2024-11-05')
RATE_PER_MIN = 120
AUTH_TTL = 600               # a Wazuh API token lasts 900 s by default
AUTH_FAILS_PER_MIN = 10
MAX_BATCH = 20
MAX_BODY_BYTES = 1024 * 1024
_MAX_KEYS = 10_000

_auth: dict = {}
_rate: dict = {}
_lock = threading.Lock()


def credentials(headers) -> tuple:
    """('basic', user, password) / ('bearer', token, '') / (None, '', '')."""
    h = headers.get('Authorization') or ''
    if h.lower().startswith('bearer '):
        tok = h[7:].strip()
        return ('bearer', tok, '') if tok else (None, '', '')
    if h.lower().startswith('basic '):
        try:
            user, _, pw = base64.b64decode(h[6:].strip()).decode('utf-8').partition(':')
        except (ValueError, UnicodeDecodeError):
            return None, '', ''
        return ('basic', user, pw) if user and pw else (None, '', '')
    return None, '', ''


def rate_key(kind: str, value: str) -> str:
    return kind + ':' + hashlib.sha256(value.encode()).hexdigest()[:32]


def _prune(table: dict, now: float, keep: float) -> None:
    if len(table) <= _MAX_KEYS:
        return
    for k in [k for k, v in table.items() if not v or now - (v[-1] if isinstance(v, list) else v[0]) > keep]:
        table.pop(k, None)
    while len(table) > _MAX_KEYS:
        table.pop(next(iter(table)))


def rate_ok(key: str, now: float | None = None, limit: int = RATE_PER_MIN, cost: int = 1) -> bool:
    now = now or time.time()
    with _lock:
        _prune(_rate, now, 60)
        hits = [t for t in _rate.get(key, []) if now - t < 60]
        if len(hits) + cost > limit:
            _rate[key] = hits
            return False
        hits.extend([now] * cost)
        _rate[key] = hits
        return True


def auth_fail_blocked(ip: str, now: float | None = None) -> bool:
    now = now or time.time()
    with _lock:
        return len([t for t in _rate.get(rate_key('fail', ip), []) if now - t < 60]) >= AUTH_FAILS_PER_MIN


def note_auth_fail(ip: str) -> None:
    rate_ok(rate_key('fail', ip), limit=10 ** 9)


def authenticate(session_class, host: str, port: int, kind: str, a: str, b: str):
    """(api session, username, reason). Signs in (Basic) or checks the token (Bearer); cached."""
    key = hashlib.sha256(('%s\0%s\0%s\0%s\0%s' % (host, port, kind, a, b)).encode()).hexdigest()
    now = time.time()
    with _lock:
        hit = _auth.get(key)
        if hit and now - hit[0] < AUTH_TTL:
            return hit[1], hit[2], hit[3]
    api, user, reason = None, None, ''
    try:
        if kind == 'basic':
            api = session_class(host, port, a, b)
            if not api.authenticate() or not api.token:
                api, reason = None, 'the Wazuh API did not accept the user name and password'
            else:
                user = a
        else:
            api = session_class(host, port, '', '')
            api.token = a
            me = api.request('GET', '/security/users/me')
            items = ((me or {}).get('data') or {}).get('affected_items') or []
            user = items[0].get('username') if items else None
            if not user:
                api, reason = None, 'the Wazuh API did not accept the token'
    except Exception as e:  # a wrong password, an expired token, the API down
        api, user, reason = None, None, str(e)[:200] or 'sign-in failed'
    if api is None:
        return None, None, reason or 'sign-in failed'
    with _lock:
        _prune(_auth, now, AUTH_TTL)
        _auth[key] = (now, api, user, '')
    return api, user, ''


def _err(id_, code: int, msg: str) -> dict:
    return {'jsonrpc': '2.0', 'id': id_, 'error': {'code': code, 'message': msg}}


def _ok(id_, result) -> dict:
    return {'jsonrpc': '2.0', 'id': id_, 'result': result}


def handle(msg, ctx: ai_tools.Ctx, version: str) -> dict | None:
    """One JSON-RPC message -> response (None for a notification)."""
    if isinstance(msg, dict) and msg.get('jsonrpc') == '2.0' and 'method' not in msg and ('result' in msg or 'error' in msg):
        return None
    if not isinstance(msg, dict) or msg.get('jsonrpc') != '2.0' or not isinstance(msg.get('method'), str):
        return _err(msg.get('id') if isinstance(msg, dict) else None, -32600, 'Invalid Request')
    id_, method, params = msg.get('id'), msg['method'], msg.get('params') or {}
    if id_ is None:
        return None
    if not isinstance(params, dict):
        return _err(id_, -32602, 'Invalid params: an object is expected')
    if method == 'initialize':
        asked = params.get('protocolVersion')
        return _ok(id_, {
            'protocolVersion': asked if asked in PROTOCOLS else PROTOCOLS[1],
            'capabilities': {'tools': {'listChanged': False}},
            'serverInfo': {'name': 'jt-wazuh-mgr', 'version': version},
            'instructions': ('Read-only access to this site\'s Wazuh alerts (Lucene queries on the indexer), '
                             'vulnerabilities and inventory, and to the Wazuh API with your own account (agents, '
                             'groups, rules, decoders, cluster, SCA, file integrity, manager logs). Times are UTC. '
                             'Use count_alerts / top_values / aggregate for exact numbers.'),
        })
    if method == 'ping':
        return _ok(id_, {})
    if method == 'tools/list':
        return _ok(id_, {'tools': [{'name': t.name, 'description': t.description, 'inputSchema': t.schema}
                                   for t in ai_tools.TOOLS
                                   if ai_tools.available(t.name, ctx.server_major() if ctx.api is not None else 0)]})
    if method == 'tools/call':
        name, args = params.get('name') or '', params.get('arguments') or {}
        if not isinstance(name, str) or not isinstance(args, dict):
            return _err(id_, -32602, 'Invalid params: name must be a string and arguments an object')
        res = ai_tools.call_tool(name, args, ctx)
        try:
            ai_store.audit(ctx.user, 'mcp_tool', {'tool': name, 'args': str(args)[:400], 'ok': bool(res.get('ok'))})
        except Exception:
            pass
        text = res['result'] if res.get('ok') else 'Error: %s' % res.get('error')
        return _ok(id_, {'content': [{'type': 'text', 'text': text}], 'isError': not res.get('ok')})
    return _err(id_, -32601, 'Method not found: %s' % method)


def new_session_id() -> str:
    return secrets.token_hex(16)
