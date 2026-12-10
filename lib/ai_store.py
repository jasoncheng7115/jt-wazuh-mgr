# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Jason Cheng (Jason Tools)
"""AI settings, token usage and the AI audit trail.

Settings live in /etc/jt-wazuh-mgr/ai.json (root, 0600): they hold LLM API keys, so they are
kept out of the application directory, which an upgrade replaces, and out of config.yaml,
which the installer keeps but anyone may read. Usage and audit rows go to a small SQLite
database in /var/lib/jt-wazuh-mgr. Both directories can be moved for tests (JTWM_AI_DIR,
JTWM_AI_DATA).

Everything AI is OFF until someone turns it on here.
"""
from __future__ import annotations

import json
import os
import sqlite3
import tempfile
import threading
import time
from datetime import datetime, timezone

from . import ai_notify
from .ai_llm import LLMServer, MASK, validate_server

def ai_dir() -> str:
    return os.environ.get('JTWM_AI_DIR', '/etc/jt-wazuh-mgr')


def data_dir() -> str:
    return os.environ.get('JTWM_AI_DATA', '/var/lib/jt-wazuh-mgr')

DEFAULTS = {
    'enabled': False,             # the master switch: nothing AI runs while it is off
    'llm_servers': [],
    'default_llm': '',
    'daily_tokens': 0,            # whole site, every user and server; 0 = no limit (per UTC day)
    'monthly_tokens': 0,
    'user_daily_tokens': 0,       # per signed-in user
    'user_monthly_tokens': 0,
    'analysis_enabled': False,    # phase 1: AI analysis of incidents
    'analysis_min_level': 10,
    'chat_enabled': False,        # phase 3: AI chat
    'external_ack': False,        # someone confirmed an LLM outside the private network may be used
    'site_context': '',           # administrators' notes for the AI (own software, scanners, maintenance)
    'never_block': [],            # addresses / networks a proposal may never block (besides the built-in ones)
    'notify': {},                 # notification channels and events (ai_notify)
    'auto_analysis_per_hour': 6,  # automatic analyses of new incidents, at most this many an hour
    'auto_block': False,          # block automatically: malicious + high confidence, source address only
    'auto_block_per_hour': 5,
}
MAX_NEVER_BLOCK = 200
MAX_SITE_CONTEXT = 4000
_lock = threading.Lock()


def settings_path() -> str:
    return os.path.join(ai_dir(), 'ai.json')


def load_settings() -> dict:
    out = dict(DEFAULTS)
    try:
        with open(settings_path(), encoding='utf-8') as fh:
            data = json.load(fh)
        if isinstance(data, dict):
            out.update({k: v for k, v in data.items() if k in DEFAULTS})
    except (OSError, ValueError):
        pass
    out['llm_servers'] = [LLMServer.from_dict(s).__dict__ for s in out.get('llm_servers') or []
                          if isinstance(s, dict)]
    return out


def servers(settings: dict | None = None) -> list:
    return [LLMServer.from_dict(s) for s in (settings or load_settings())['llm_servers']]


def server_by_name(name: str, settings: dict | None = None):
    s = settings or load_settings()
    want = name or s.get('default_llm') or ''
    for srv in servers(s):
        if srv.name == want:
            return srv
    lst = servers(s)
    return lst[0] if lst and not name else None


def public_settings(settings: dict | None = None) -> dict:
    s = dict(settings or load_settings())
    s['llm_servers'] = [LLMServer.from_dict(x).public() for x in s['llm_servers']]
    s['notify'] = ai_notify.public_notify(s.get('notify'))
    return s


def _int(v, lo=0, hi=10 ** 12) -> int:
    try:
        n = int(v)
    except (TypeError, ValueError):
        return 0
    return max(lo, min(hi, n))


def clean_settings(new: dict, old: dict) -> tuple:
    """(settings to store, error). A masked API key keeps the stored one, but only for the
    same server URL: a key never follows a changed URL to another host."""
    if not isinstance(new, dict):
        return None, 'Bad request'
    out = dict(old)
    for k in ('auto_analysis_per_hour', 'auto_block_per_hour'):
        if k in new:
            out[k] = _int(new[k], 0, 60)
    for k in ('enabled', 'analysis_enabled', 'chat_enabled', 'external_ack', 'auto_block'):
        if k in new:
            out[k] = bool(new[k])
    for k in ('daily_tokens', 'monthly_tokens', 'user_daily_tokens', 'user_monthly_tokens'):
        if k in new:
            out[k] = _int(new[k])
    if 'site_context' in new:
        text = str(new['site_context'] or '')
        if len(text) > MAX_SITE_CONTEXT:
            return None, 'Site notes: at most %d characters' % MAX_SITE_CONTEXT
        out['site_context'] = text
    if 'notify' in new:
        n, err = ai_notify.clean_notify(new['notify'], old.get('notify'))
        if err:
            return None, err
        out['notify'] = n
    if 'never_block' in new:
        import ipaddress
        items = new['never_block']
        if isinstance(items, str):
            items = [x for x in items.replace(',', ' ').split() if x]
        if not isinstance(items, list) or len(items) > MAX_NEVER_BLOCK:
            return None, 'Never-block list: at most %d addresses or networks' % MAX_NEVER_BLOCK
        clean = []
        for x in items:
            try:
                clean.append(str(ipaddress.ip_network(str(x).strip(), strict=False)))
            except ValueError:
                return None, 'Never-block list: %s is not an address or network' % str(x)[:60]
        out['never_block'] = clean
    if 'analysis_min_level' in new:
        out['analysis_min_level'] = _int(new['analysis_min_level'], 3, 16) or 10
    if 'llm_servers' in new:
        if not isinstance(new['llm_servers'], list) or len(new['llm_servers']) > 10:
            return None, 'At most 10 LLM servers'
        old_by_name = {s['name']: s for s in old.get('llm_servers') or []}
        seen, lst = set(), []
        for raw in new['llm_servers']:
            if not isinstance(raw, dict):
                return None, 'Bad server entry'
            err = validate_server(raw)
            if err:
                return None, err
            if raw['name'] in seen:
                return None, 'Two servers are named %s' % raw['name']
            seen.add(raw['name'])
            srv = LLMServer.from_dict(raw)
            prev = old_by_name.get(raw.get('original_name') or raw['name'])
            if srv.api_key == MASK:
                srv.api_key = prev['api_key'] if prev and prev.get('url') == srv.url else ''
            if srv.allow_external and not out.get('external_ack') and not new.get('external_ack'):
                return None, 'Confirm that alert data may leave the private network before allowing an external LLM'
            lst.append(srv.__dict__)
        out['llm_servers'] = lst
    if 'default_llm' in new:
        out['default_llm'] = str(new['default_llm'] or '')
    names = [s['name'] for s in out['llm_servers']]
    if out.get('default_llm') not in names:
        out['default_llm'] = names[0] if names else ''
    if out.get('enabled') and not names:
        return None, 'Add an LLM server before turning AI on'
    return out, None


def save_settings(settings: dict) -> None:
    with _lock:
        os.makedirs(ai_dir(), mode=0o700, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=ai_dir(), prefix='.ai.', suffix='.json')
        try:
            with os.fdopen(fd, 'w', encoding='utf-8') as fh:
                json.dump(settings, fh, ensure_ascii=False, indent=1)
            os.chmod(tmp, 0o600)
            os.replace(tmp, settings_path())
        except BaseException:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise


# ---- usage and audit -------------------------------------------------------------------

def _db():
    os.makedirs(data_dir(), mode=0o700, exist_ok=True)
    path = os.path.join(data_dir(), 'ai.db')
    con = sqlite3.connect(path, timeout=10)
    con.execute('CREATE TABLE IF NOT EXISTS usage (ts REAL, day TEXT, month TEXT, user TEXT, server TEXT, '
                'model TEXT, purpose TEXT, tokens INTEGER)')
    con.execute('CREATE TABLE IF NOT EXISTS audit (ts REAL, user TEXT, action TEXT, detail TEXT)')
    con.execute('CREATE INDEX IF NOT EXISTS usage_day ON usage(day)')
    con.execute('CREATE TABLE IF NOT EXISTS analysis (id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, user TEXT, '
                'trigger TEXT, rule_id TEXT, agent_id TEXT, lang TEXT, server TEXT, model TEXT, status TEXT, '
                'verdict TEXT, confidence TEXT, result TEXT, evidence TEXT, unverified TEXT, tokens INTEGER, '
                'elapsed_ms INTEGER, error TEXT, finished REAL)')
    con.execute('CREATE INDEX IF NOT EXISTS analysis_target ON analysis(rule_id, agent_id)')
    con.execute('CREATE TABLE IF NOT EXISTS chat_conv (id INTEGER PRIMARY KEY AUTOINCREMENT, user TEXT, ts REAL, '
                'updated REAL, title TEXT)')
    con.execute('CREATE TABLE IF NOT EXISTS chat_msg (id INTEGER PRIMARY KEY AUTOINCREMENT, conv_id INTEGER, ts REAL, '
                'role TEXT, content TEXT, status TEXT, followups TEXT, tools TEXT, tokens INTEGER, server TEXT, '
                'model TEXT, elapsed_ms INTEGER, error TEXT)')
    con.execute('CREATE INDEX IF NOT EXISTS chat_msg_conv ON chat_msg(conv_id)')
    con.execute('CREATE TABLE IF NOT EXISTS proposal (id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, analysis_id INTEGER, '
                'rule_id TEXT, agent_id TEXT, action TEXT, params TEXT, reason TEXT, status TEXT, decided_by TEXT, '
                'decided_ts REAL, result TEXT)')
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    return con


def _day_month(ts=None):
    d = datetime.fromtimestamp(ts or time.time(), timezone.utc)
    return d.strftime('%Y-%m-%d'), d.strftime('%Y-%m')


def record_usage(user: str, server: str, model: str, purpose: str, tokens: int) -> None:
    day, month = _day_month()
    with _lock:
        con = _db()
        try:
            con.execute('INSERT INTO usage VALUES (?,?,?,?,?,?,?,?)',
                        (time.time(), day, month, user or '', server or '', model or '', purpose or '',
                         int(tokens or 0)))
            con.commit()
        finally:
            con.close()


def audit(user: str, action: str, detail: dict | str = '') -> None:
    text = detail if isinstance(detail, str) else json.dumps(detail, ensure_ascii=False)
    with _lock:
        con = _db()
        try:
            con.execute('INSERT INTO audit VALUES (?,?,?,?)', (time.time(), user or '', action, text[:4000]))
            con.commit()
        finally:
            con.close()


def recent_audit(limit: int = 100) -> list:
    con = _db()
    try:
        rows = con.execute('SELECT ts,user,action,detail FROM audit ORDER BY ts DESC LIMIT ?',
                           (int(limit),)).fetchall()
    finally:
        con.close()
    return [{'ts': r[0], 'user': r[1], 'action': r[2], 'detail': r[3]} for r in rows]


def _sum(con, where: str, args: tuple) -> int:
    return int(con.execute('SELECT COALESCE(SUM(tokens),0) FROM usage WHERE ' + where, args).fetchone()[0])


def usage_summary() -> dict:
    day, month = _day_month()
    con = _db()
    try:
        out = {'day': day, 'month': month, 'today': _sum(con, 'day=?', (day,)),
               'this_month': _sum(con, 'month=?', (month,)), 'by_server': {}, 'by_purpose': {}}
        for srv, t in con.execute('SELECT server, SUM(tokens) FROM usage WHERE month=? GROUP BY server', (month,)):
            out['by_server'][srv] = int(t or 0)
        for p, t in con.execute('SELECT purpose, SUM(tokens) FROM usage WHERE month=? GROUP BY purpose', (month,)):
            out['by_purpose'][p] = int(t or 0)
    finally:
        con.close()
    return out


def budget_left(settings: dict, server: LLMServer, user: str) -> str | None:
    """Why another request is refused by a token limit, or None."""
    day, month = _day_month()
    con = _db()
    try:
        checks = [
            (settings.get('daily_tokens'), 'day=?', (day,), 'the site\'s daily'),
            (settings.get('monthly_tokens'), 'month=?', (month,), 'the site\'s monthly'),
            (settings.get('user_daily_tokens'), 'day=? AND user=?', (day, user), 'your daily'),
            (settings.get('user_monthly_tokens'), 'month=? AND user=?', (month, user), 'your monthly'),
            (server.daily_tokens, 'day=? AND server=?', (day, server.name), 'this server\'s daily'),
            (server.monthly_tokens, 'month=? AND server=?', (month, server.name), 'this server\'s monthly'),
        ]
        for limit, where, args, what in checks:
            if limit and _sum(con, where, args) >= int(limit):
                return 'The token limit is used up (%s limit of %d tokens)' % (what, int(limit))
    finally:
        con.close()
    return None


# ---- analyses ----------------------------------------------------------------------------

STALE_SECONDS = 1800   # a "running" row older than this lost its thread (the service restarted)
_A_COLS = ('id', 'ts', 'user', 'trigger', 'rule_id', 'agent_id', 'lang', 'server', 'model', 'status', 'verdict',
           'confidence', 'result', 'evidence', 'unverified', 'tokens', 'elapsed_ms', 'error', 'finished')


def add_analysis(row: dict) -> int:
    with _lock:
        con = _db()
        try:
            cur = con.execute('INSERT INTO analysis (ts, user, trigger, rule_id, agent_id, lang, server, model, status, '
                              'tokens, elapsed_ms, error) VALUES (?,?,?,?,?,?,?,?,?,0,0,?)',
                              (time.time(), row.get('user') or '', row.get('trigger') or 'manual', row['rule_id'],
                               row['agent_id'], row.get('lang') or 'en', row.get('server') or '', row.get('model') or '',
                               row.get('status') or 'running', ''))
            con.commit()
            return int(cur.lastrowid)
        finally:
            con.close()


def finish_analysis(aid: int, row: dict) -> None:
    j = lambda v: None if v is None else json.dumps(v, ensure_ascii=False, default=str)  # noqa: E731
    with _lock:
        con = _db()
        try:
            con.execute('UPDATE analysis SET status=?, verdict=?, confidence=?, result=?, evidence=?, unverified=?, '
                        'tokens=?, elapsed_ms=?, error=?, model=COALESCE(?, model), finished=? WHERE id=?',
                        (row.get('status') or 'done', row.get('verdict'), row.get('confidence'), j(row.get('result')),
                         j(row.get('evidence')), j(row.get('unverified') or []), int(row.get('tokens') or 0),
                         int(row.get('elapsed_ms') or 0), row.get('error') or '', row.get('model'), time.time(),
                         int(aid)))
            con.commit()
        finally:
            con.close()


def _a_row(r, full: bool) -> dict:
    d = dict(zip(_A_COLS, r))
    if d['status'] == 'running' and time.time() - (d['ts'] or 0) > STALE_SECONDS:
        d['status'], d['error'] = 'error', 'Interrupted (the service restarted or the thread died)'
    for k in ('result', 'unverified') + (('evidence',) if full else ()):
        try:
            d[k] = json.loads(d[k]) if d.get(k) else None
        except ValueError:
            d[k] = None
    if not full:
        d.pop('evidence', None)
    return d


def get_analysis(aid: int) -> dict | None:
    con = _db()
    try:
        r = con.execute('SELECT %s FROM analysis WHERE id=?' % ','.join(_A_COLS), (int(aid),)).fetchone()
    finally:
        con.close()
    return _a_row(r, True) if r else None


def list_analyses(limit: int = 50, rule_id: str = '', agent_id: str = '') -> list:
    where, args = [], []
    if rule_id:
        where.append('rule_id=?')
        args.append(rule_id)
    if agent_id:
        where.append('agent_id=?')
        args.append(agent_id)
    sql = 'SELECT %s FROM analysis %s ORDER BY id DESC LIMIT ?' % (','.join(_A_COLS),
                                                                  ('WHERE ' + ' AND '.join(where)) if where else '')
    con = _db()
    try:
        rows = con.execute(sql, (*args, int(limit))).fetchall()
    finally:
        con.close()
    return [_a_row(r, False) for r in rows]


# ---- chat --------------------------------------------------------------------------------

_M_COLS = ('id', 'conv_id', 'ts', 'role', 'content', 'status', 'followups', 'tools', 'tokens', 'server', 'model',
           'elapsed_ms', 'error')


def _write(sql: str, args: tuple):
    with _lock:
        con = _db()
        try:
            cur = con.execute(sql, args)
            con.commit()
            return cur.lastrowid
        finally:
            con.close()


def chat_new_conv(user: str, title: str) -> int:
    now = time.time()
    return int(_write('INSERT INTO chat_conv (user, ts, updated, title) VALUES (?,?,?,?)', (user, now, now, title)))


def chat_get_conv(conv_id: int) -> dict | None:
    con = _db()
    try:
        r = con.execute('SELECT id, user, ts, updated, title FROM chat_conv WHERE id=?', (int(conv_id),)).fetchone()
    finally:
        con.close()
    return dict(zip(('id', 'user', 'ts', 'updated', 'title'), r)) if r else None


def chat_list_convs(user: str, limit: int = 50) -> list:
    con = _db()
    try:
        rows = con.execute('SELECT id, ts, updated, title FROM chat_conv WHERE user=? ORDER BY updated DESC LIMIT ?',
                           (user, int(limit))).fetchall()
    finally:
        con.close()
    return [dict(zip(('id', 'ts', 'updated', 'title'), r)) for r in rows]


def chat_delete_conv(conv_id: int, user: str) -> bool:
    with _lock:
        con = _db()
        try:
            n = con.execute('DELETE FROM chat_conv WHERE id=? AND user=?', (int(conv_id), user)).rowcount
            if n:
                con.execute('DELETE FROM chat_msg WHERE conv_id=?', (int(conv_id),))
            con.commit()
            return bool(n)
        finally:
            con.close()


def _m_row(r) -> dict:
    d = dict(zip(_M_COLS, r))
    if d['status'] == 'running' and time.time() - (d['ts'] or 0) > STALE_SECONDS:
        d['status'], d['error'] = 'error', 'Interrupted (the service restarted or the thread died)'
    for k in ('followups', 'tools'):
        try:
            d[k] = json.loads(d[k]) if d.get(k) else []
        except ValueError:
            d[k] = []
    return d


def chat_messages(conv_id: int) -> list:
    con = _db()
    try:
        rows = con.execute('SELECT %s FROM chat_msg WHERE conv_id=? ORDER BY id' % ','.join(_M_COLS),
                           (int(conv_id),)).fetchall()
    finally:
        con.close()
    return [_m_row(r) for r in rows]


def chat_get_msg(mid: int) -> dict | None:
    con = _db()
    try:
        r = con.execute('SELECT %s FROM chat_msg WHERE id=?' % ','.join(_M_COLS), (int(mid),)).fetchone()
    finally:
        con.close()
    return _m_row(r) if r else None


def chat_add_msg(conv_id: int, role: str, content: str, status: str = 'done', server: str = '', model: str = '') -> int:
    mid = _write('INSERT INTO chat_msg (conv_id, ts, role, content, status, followups, tools, tokens, server, model, '
                 'elapsed_ms, error) VALUES (?,?,?,?,?,?,?,0,?,?,0,?)',
                 (int(conv_id), time.time(), role, content, status, '[]', '[]', server, model, ''))
    _write('UPDATE chat_conv SET updated=? WHERE id=?', (time.time(), int(conv_id)))
    return int(mid)


def chat_progress(mid: int, tools: list) -> None:
    _write('UPDATE chat_msg SET tools=? WHERE id=?', (json.dumps(tools, ensure_ascii=False, default=str)[:60000], int(mid)))


def chat_finish(mid: int, status: str, content: str = '', followups=None, tools=None, tokens: int = 0,
                model: str | None = None, elapsed_ms: int = 0, error: str = '') -> None:
    if tools is None:
        cur = chat_get_msg(mid)
        tools = (cur or {}).get('tools') or []
    _write('UPDATE chat_msg SET status=?, content=?, followups=?, tools=?, tokens=?, model=COALESCE(?, model), '
           'elapsed_ms=?, error=? WHERE id=?',
           (status, content, json.dumps(followups or [], ensure_ascii=False),
            json.dumps(tools, ensure_ascii=False, default=str)[:60000], int(tokens or 0), model, int(elapsed_ms),
            error, int(mid)))


# ---- proposed responses ------------------------------------------------------------------

_P_COLS = ('id', 'ts', 'analysis_id', 'rule_id', 'agent_id', 'action', 'params', 'reason', 'status', 'decided_by',
           'decided_ts', 'result')
PROPOSAL_SECONDS = 24 * 3600


def add_proposal(analysis_id: int, rule_id: str, agent_id: str, action: str, params: dict, reason: str) -> int:
    return int(_write('INSERT INTO proposal (ts, analysis_id, rule_id, agent_id, action, params, reason, status, '
                      'decided_by, decided_ts, result) VALUES (?,?,?,?,?,?,?,?,?,?,?)',
                      (time.time(), int(analysis_id), rule_id, agent_id, action, json.dumps(params, ensure_ascii=False),
                       (reason or '')[:1500], 'proposed', '', None, '')))


def _p_row(r) -> dict:
    d = dict(zip(_P_COLS, r))
    if d['status'] == 'proposed' and time.time() - (d['ts'] or 0) > PROPOSAL_SECONDS:
        d['status'] = 'expired'
    for k in ('params', 'result'):
        try:
            d[k] = json.loads(d[k]) if d.get(k) else ({} if k == 'params' else None)
        except ValueError:
            d[k] = None
    return d


def get_proposal(pid: int) -> dict | None:
    con = _db()
    try:
        r = con.execute('SELECT %s FROM proposal WHERE id=?' % ','.join(_P_COLS), (int(pid),)).fetchone()
    finally:
        con.close()
    return _p_row(r) if r else None


def list_proposals(limit: int = 50, analysis_id: int | None = None) -> list:
    con = _db()
    try:
        if analysis_id is None:
            rows = con.execute('SELECT %s FROM proposal ORDER BY id DESC LIMIT ?' % ','.join(_P_COLS), (int(limit),)).fetchall()
        else:
            rows = con.execute('SELECT %s FROM proposal WHERE analysis_id=? ORDER BY id' % ','.join(_P_COLS),
                               (int(analysis_id),)).fetchall()
    finally:
        con.close()
    return [_p_row(r) for r in rows]


def decide_proposal(pid: int, status: str, user: str, result=None, only_if: str = 'proposed') -> bool:
    """Set the outcome; with only_if, only when the proposal is still in that state (one decision wins)."""
    with _lock:
        con = _db()
        try:
            n = con.execute('UPDATE proposal SET status=?, decided_by=?, decided_ts=?, result=? WHERE id=? AND status=?'
                            ' AND ts>?', (status, user, time.time(), json.dumps(result, ensure_ascii=False, default=str)
                                          if result is not None else '', int(pid), only_if,
                                          time.time() - PROPOSAL_SECONDS if only_if == 'proposed' else 0)).rowcount
            con.commit()
            return bool(n)
        finally:
            con.close()
