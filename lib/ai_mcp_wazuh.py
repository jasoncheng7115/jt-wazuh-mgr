# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Jason Cheng (Jason Tools)
"""The owner's mcp_wazuh, vendored unmodified in lib/vendor/, as tools of the AI chat and /mcp.

mcp_wazuh (MIT, jasoncheng7115/jasontools-mcp) is a stand-alone MCP server. jt-wazuh-mgr never runs
its server: it reads the tool list from the vendored file (the functions decorated with
`@mcp_server.tool()`, their signatures and docstrings: no import needed to list them) and, on the
first call, imports the module and calls those functions directly, in this process.

Embedding notes (worked around HERE, never by editing the vendored file; reported upstream):
  * it imports the `mcp` SDK (FastMCP) at module level -> a minimal stand-in for the names it uses,
    only when the real SDK is not installed, so jt-wazuh-mgr needs no new dependency;
  * at import it reads its settings from WAZUH_* variables and exits when they are missing, parses
    sys.argv when there are arguments, and calls logging.basicConfig() -> the import runs with
    placeholder variables, an empty argv and the root logger restored afterwards;
  * one module-level configuration, JWT and response cache -> set per call under a lock: the
    manager is reached with the caller's own Wazuh API token (Wazuh's permissions apply), the
    indexer with jt-wazuh-mgr's read-only indexer account, and the cache is emptied before every
    call so one user never gets another's answer;
  * no limits of ours on its arguments otherwise -> the time range is capped to the chat's
    longest range, page sizes to its own documented maximums.
"""
from __future__ import annotations

import ast
import importlib
import json
import logging
import os
import sys
import threading
import types as _pytypes
from datetime import datetime, timedelta
from urllib.parse import urlsplit

HERE = os.path.dirname(os.path.abspath(__file__))
FILE = os.path.join(HERE, 'vendor', 'mcp_wazuh.py')
MANIFEST = os.path.join(HERE, 'vendor', 'mcp_wazuh.json')

# Offered by default: everything read-only that answers a question. Left out: its in-process cache
# tools (they describe the vendored module's cache, which is emptied before every call here).
NEVER = ('clearCache', 'cacheStats')
PAGE_CAPS = {'alertSummary': 100}       # its own documented hard cap; others take their defaults' order
MAX_RESULTS = 500

_TYPES = {'int': 'integer', 'float': 'number', 'bool': 'boolean', 'str': 'string'}


def manifest() -> dict:
    try:
        with open(MANIFEST, encoding='utf-8') as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return {}


def _arg_docs(doc: str) -> dict:
    """{param: description} from the docstring's Args: section (an entry starts at the first
    entry's indentation, deeper lines continue it)."""
    out, cur, indent, inside = {}, None, None, False
    for line in (doc or '').splitlines():
        s = line.strip()
        if s == 'Args:':
            inside = True
            continue
        if not inside or not s:
            continue
        lead = len(line) - len(line.lstrip())
        if indent is not None and lead < indent:
            break                                   # the next section (Returns:, ...)
        name, sep, rest = s.partition(':')
        if sep and name.isidentifier() and (indent is None or lead == indent):
            indent, cur = lead, name
            out[cur] = rest.strip()
        elif cur:
            out[cur] += ' ' + s
    return out


def _summary(doc: str) -> str:
    """The docstring up to its Args:/Returns: section."""
    keep = []
    for line in (doc or '').splitlines():
        if line.strip() in ('Args:', 'Returns:'):
            break
        keep.append(line.strip())
    return ' '.join(x for x in keep if x).strip()


def _is_tool(fn: ast.FunctionDef) -> bool:
    for d in fn.decorator_list:
        call = d.func if isinstance(d, ast.Call) else d
        if isinstance(call, ast.Attribute) and call.attr == 'tool':
            return True
    return False


def specs() -> list:
    """[(name, description, properties, required)] read from the vendored file, without importing it."""
    try:
        with open(FILE, encoding='utf-8') as fh:
            tree = ast.parse(fh.read())
    except (OSError, SyntaxError, ValueError):
        return []
    out = []
    for node in tree.body:
        if not isinstance(node, ast.FunctionDef) or not _is_tool(node) or node.name in NEVER:
            continue
        doc = ast.get_docstring(node) or ''
        argdoc = _arg_docs(doc)
        args = node.args.args
        defaults = [None] * (len(args) - len(node.args.defaults)) + list(node.args.defaults)
        props, required = {}, []
        for a, d in zip(args, defaults):
            t = _TYPES.get(getattr(a.annotation, 'id', ''), 'string')
            p = {'type': t}
            if a.arg in argdoc:
                p['description'] = argdoc[a.arg][:300]
            if d is None:
                required.append(a.arg)
            elif isinstance(d, ast.Constant) and d.value not in ('', None):
                p['default'] = d.value
            props[a.arg] = p
        out.append((node.name, _summary(doc), props, required))
    return out


# ---- the module, imported once with its side effects contained ---------------------------

def _install_mcp_stand_in() -> None:
    """The names mcp_wazuh uses at import time, when the real SDK is absent."""
    import importlib.util
    if 'mcp' in sys.modules or importlib.util.find_spec('mcp') is not None:
        return

    class FastMCP:
        def __init__(self, name, *a, **kw):
            self.name = name

        def tool(self, *a, **kw):
            return lambda fn: fn

        def __getattr__(self, item):    # run(), sse_app(), ...: never used here
            raise RuntimeError('mcp SDK not installed: FastMCP.%s is unavailable in jt-wazuh-mgr' % item)

    class TransportSecuritySettings:
        def __init__(self, *a, **kw):
            self.__dict__.update(kw)

    mods = {n: _pytypes.ModuleType(n) for n in ('mcp', 'mcp.server', 'mcp.server.fastmcp',
                                               'mcp.server.transport_security')}
    mods['mcp.server.fastmcp'].FastMCP = FastMCP
    mods['mcp.server.transport_security'].TransportSecuritySettings = TransportSecuritySettings
    mods['mcp'].server = mods['mcp.server']
    mods['mcp.server'].fastmcp = mods['mcp.server.fastmcp']
    mods['mcp.server'].transport_security = mods['mcp.server.transport_security']
    sys.modules.update(mods)


_mod = None
_mod_error = None
_lock = threading.Lock()          # one call at a time: the module keeps one configuration
_PLACEHOLDER = {'WAZUH_API_HOST': 'localhost', 'WAZUH_API_USERNAME': 'unset', 'WAZUH_API_PASSWORD': 'unset',
                'WAZUH_INDEXER_HOST': 'localhost', 'WAZUH_INDEXER_USERNAME': 'unset', 'WAZUH_INDEXER_PASSWORD': 'unset'}


_load_lock = threading.Lock()


def module():
    with _load_lock:
        return _load()


def _load():
    global _mod, _mod_error
    if _mod is not None:
        return _mod
    if _mod_error is not None:
        raise RuntimeError(_mod_error)
    _install_mcp_stand_in()
    logging.getLogger('wazuh-mcp-server').setLevel(logging.WARNING)   # its import-time settings lines
    root = logging.getLogger()
    saved = (list(root.handlers), root.level)
    saved_env = {k: os.environ.get(k) for k in _PLACEHOLDER}
    saved_argv = sys.argv
    os.environ.update(_PLACEHOLDER)
    sys.argv = [saved_argv[0] if saved_argv else 'jt-wazuh-mgr']
    try:
        mod = importlib.import_module('%s.vendor.mcp_wazuh' % (__package__ or 'lib'))
    except BaseException as e:    # its configuration check calls sys.exit()
        _mod_error = 'mcp_wazuh could not be loaded: %s: %s' % (type(e).__name__, str(e)[:200])
        raise RuntimeError(_mod_error) from None
    finally:
        sys.argv = saved_argv
        for k, v in saved_env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        root.handlers[:] = saved[0]
        root.setLevel(saved[1])
        logging.getLogger('wazuh-mcp-server').setLevel(logging.WARNING)
    _mod = mod
    return mod


def status() -> dict:
    """For the settings page: the vendored version and whether it loads here."""
    man = manifest()
    try:
        module()
        return {'version': man.get('version', '?'), 'available': True, 'error': '', 'tools': len(specs())}
    except Exception as e:
        return {'version': man.get('version', '?'), 'available': False, 'error': str(e)[:300], 'tools': len(specs())}


def _indexer() -> dict:
    from . import ai_indexer
    c = ai_indexer.load_conn() or {}
    if not c:
        return {}
    u = urlsplit(c.get('url') or '')
    return {'scheme': u.scheme or 'https', 'host': u.hostname, 'port': u.port or 9200,
            'user': c.get('username'), 'password': c.get('password') or '', 'verify': c.get('ca') or True}


def call(name: str, args: dict, ctx) -> dict:
    """Runs one mcp_wazuh tool as the caller; returns a dict for the tool registry."""
    if name in NEVER:
        raise ValueError('%s is not offered here' % name)
    known = {s[0]: s for s in specs()}
    if name not in known:
        raise ValueError('mcp_wazuh has no tool %s' % name)
    props = known[name][2]
    kw = {}
    for k, v in (args or {}).items():
        if k not in props:
            continue
        t = props[k]['type']
        try:
            kw[k] = int(v) if t == 'integer' else float(v) if t == 'number' else \
                (v if isinstance(v, bool) else str(v).lower() in ('1', 'true', 'yes')) if t == 'boolean' else str(v)
        except (TypeError, ValueError):
            continue
    for k, v in list(kw.items()):       # numbers its own docs leave open: never more than 1000 (pages, offsets)
        if isinstance(v, (int, float)) and not isinstance(v, bool) and k not in ('time_range_hours', 'max_results'):
            kw[k] = max(0, min(v, 1000))
    max_hours = 24 * int((ctx.settings or {}).get('chat_max_range_days') or 90)
    if 'time_range_hours' in kw:
        kw['time_range_hours'] = max(1, min(kw['time_range_hours'], max_hours))
    if 'max_results' in kw:
        kw['max_results'] = max(1, min(kw['max_results'], PAGE_CAPS.get(name, MAX_RESULTS)))
    api = getattr(ctx, 'api', None)
    if api is None or not getattr(api, 'token', None):
        raise ValueError('no Wazuh API session')
    idx = _indexer()
    mod = module()
    with _lock:
        cfg = mod.wazuh_config
        cfg.protocol = 'https'
        cfg.manager_host, cfg.manager_port = api.host, int(api.port)
        cfg.manager_user = cfg.manager_pass = ''        # a refused token is not retried with a password
        cfg.indexer_host = idx.get('host') or 'localhost'
        cfg.indexer_port = int(idx.get('port') or 9200)
        mod.manager_jwt_token = api.token
        mod.manager_token_expiry = datetime.now() + timedelta(minutes=10)
        mod.manager_http_session.verify = getattr(api, '_verify', False)
        mod.indexer_http_session.auth = (idx.get('user') or '', idx.get('password') or '')
        mod.indexer_http_session.verify = idx.get('verify', True)
        mod.memory_cache.invalidate_all()
        try:
            text = getattr(mod, name)(**kw)
        finally:
            mod.manager_jwt_token = None
            mod.indexer_http_session.auth = None
            mod.memory_cache.invalidate_all()
    try:
        data = json.loads(text) if isinstance(text, str) else text
    except ValueError:
        data = text
    return {'source': 'mcp_wazuh %s' % manifest().get('version', '?'), 'tool': name, 'result': data}
