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
import re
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
    'attackers_per_hour': 4,      # groups of attackers the model reads by itself in an hour (ai_attackers; 0 = only when asked)
    'attackers_auto_block': False,  # block attackers without a person: attack + high confidence, addresses seen lately (ai_attackers.auto_block)
    'attackers_block_per_hour': 10,
    'auto_block': False,          # block automatically: malicious + high confidence, source address only
    'auto_block_per_hour': 5,
    'compact_history': False,     # long chats: the model summarises the earlier part (ai_compact)
    'chat_max_rounds': 8,         # model turns of one answer that may call tools
    'chat_max_range_days': 90,    # the longest time range one chat search reads
    'chat_retention_days': 180,   # conversations not touched this long go (0 = keep); pinned ones stay
    'dashboard_url': '',          # the Wazuh dashboard, for "open in the dashboard" (empty: this host on 443)
    'mcp_enabled': False,         # the AI chat's tools for external MCP clients (POST /mcp)
    'auto_close': False,          # an analysis saying benign with high confidence on complete evidence closes the incident
    'auto_close_days': 7,         # how long a closed incident stays closed (then it is looked at again)
    'websearch': None,            # the AI chat's web search through mcp_searxng (ai_websearch.DEFAULTS; off)
    'ipam': None,                 # jt-ipam, for the blast radius (ai_blast.DEFAULTS; off)
    'intel': None,                # MISP and Cortex lookups (ai_intel.DEFAULTS; off)
    'cve_lookup': None,           # NVD, CISA KEV and Microsoft records of CVE ids (ai_cve.DEFAULTS; off)
    'investigation_max_rounds': 8,  # model turns of one investigation that may call tools
    'escalation_llm': '',         # second model tier for automatic analyses ('' = off; ai_auto)
    'escalate_min_level': 12,     # incidents at or above go straight to the second tier (0 = only doubtful ones)
    'known_benign': [],           # accepted activity: rule x agent, optional condition, reason (ai_known)
    'own_addresses': [],          # the site's own public networks, treated as internal (ai_known)
    'patch_exposed': [],          # agent names or groups facing the internet: their patches come first (ai_patch)
    'patch_sla': {},              # days to patch per priority 1-4 (ai_patch.DEFAULT_SLA when empty)
    'risk_importance': {},        # "agent:name" / "account:name" -> low, high or critical (ai_risk)
    'customers': [],              # name, agent groups, agent patterns (ai_customers)
    'case_sla': {},               # minutes to take and to close a case per priority 1-4 (ai_casework.DEFAULT_SLA when empty)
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
    from . import ai_websearch
    try:
        out['websearch'] = ai_websearch.clean(out.get('websearch') or {})
    except ValueError:
        out['websearch'] = dict(ai_websearch.DEFAULTS)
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
    from . import ai_blast, ai_cve, ai_intel
    s['intel'] = ai_intel.public(s.get('intel'))
    s['ipam'] = ai_blast.public(s.get('ipam'))
    s['cve_lookup'] = ai_cve.public(s.get('cve_lookup'))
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
    for k in ('auto_analysis_per_hour', 'auto_block_per_hour', 'attackers_per_hour', 'attackers_block_per_hour'):
        if k in new:
            out[k] = _int(new[k], 0, 60)
    if 'websearch' in new:
        from . import ai_websearch
        merged = dict(old.get('websearch') or ai_websearch.DEFAULTS)
        merged.update(new['websearch'] if isinstance(new['websearch'], dict) else {})
        try:
            out['websearch'] = ai_websearch.clean(merged)
        except ValueError as e:
            return None, str(e)
    if 'auto_close_days' in new:
        out['auto_close_days'] = _int(new['auto_close_days'], 1, 90) or 7
    for k, lo, hi in (('chat_max_rounds', 1, 15), ('chat_max_range_days', 1, 3650), ('chat_retention_days', 0, 3650)):
        if k in new:
            out[k] = _int(new[k], lo, hi) or (DEFAULTS[k] if lo else 0)
    if 'dashboard_url' in new:
        url = str(new['dashboard_url'] or '').strip().rstrip('/')
        if url and not re.match(r'^https?://[A-Za-z0-9.\[\]:-]+(/[^\s]*)?$', url):
            return None, 'The dashboard address must start with https:// (or http://)'
        out['dashboard_url'] = url[:300]
    for k in ('enabled', 'analysis_enabled', 'chat_enabled', 'external_ack', 'auto_block', 'attackers_auto_block', 'mcp_enabled', 'auto_close', 'compact_history'):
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
    if 'intel' in new:
        from . import ai_intel
        try:
            out['intel'] = ai_intel.clean(new['intel'] if isinstance(new['intel'], dict) else {}, old.get('intel'))
        except ValueError as e:
            return None, str(e)
    if 'ipam' in new:
        from . import ai_blast
        try:
            out['ipam'] = ai_blast.clean(new['ipam'] if isinstance(new['ipam'], dict) else {}, old.get('ipam'))
        except ValueError as e:
            return None, str(e)
    if 'cve_lookup' in new:
        from . import ai_cve
        try:
            out['cve_lookup'] = ai_cve.clean(new['cve_lookup'] if isinstance(new['cve_lookup'], dict) else {},
                                             old.get('cve_lookup'))
        except ValueError as e:
            return None, str(e)
    if 'known_benign' in new or 'own_addresses' in new:
        from . import ai_known
        if 'known_benign' in new:
            rules, err = ai_known.clean_rules(new['known_benign'], old.get('known_benign'))
            if err:
                return None, err
            out['known_benign'] = rules
        if 'own_addresses' in new:
            nets, err = ai_known.clean_addresses(new['own_addresses'])
            if err:
                return None, err
            out['own_addresses'] = nets
    if 'investigation_max_rounds' in new:
        out['investigation_max_rounds'] = _int(new['investigation_max_rounds'], 1, 20) or 8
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
    if 'escalate_min_level' in new:
        out['escalate_min_level'] = _int(new['escalate_min_level'], 0, 16)
    if 'escalation_llm' in new:
        want = str(new['escalation_llm'] or '')
        if want and want not in names:
            return None, 'Second tier: there is no LLM server named %s' % want[:60]
        out['escalation_llm'] = want
    if out.get('escalation_llm') and out['escalation_llm'] not in names:
        out['escalation_llm'] = ''      # its server was removed: tiers off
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
    con.execute('CREATE TABLE IF NOT EXISTS ai_case (id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, updated REAL, '
                'status TEXT, title TEXT, members TEXT, entities TEXT, first TEXT, last TEXT, level INTEGER, by TEXT, '
                'reason TEXT)')
    con.execute('CREATE TABLE IF NOT EXISTS investigation (id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, user TEXT, '
                'case_id INTEGER, rule_id TEXT, agent_id TEXT, status TEXT, report TEXT, verdict TEXT, confidence TEXT, '
                'result TEXT, calls TEXT, tokens INTEGER, model TEXT, elapsed_ms INTEGER, error TEXT, checks TEXT)')
    con.execute('CREATE TABLE IF NOT EXISTS intel_cache (kind TEXT, value TEXT, ts REAL, result TEXT, '
                'PRIMARY KEY (kind, value))')
    con.execute('CREATE TABLE IF NOT EXISTS incident_state (rule_id TEXT, agent_id TEXT, status TEXT, reason TEXT, '
                'analysis_id INTEGER, by TEXT, ts REAL, until REAL, PRIMARY KEY (rule_id, agent_id))')
    con.execute('CREATE TABLE IF NOT EXISTS chat_schedule (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT, username TEXT, '
                'llm TEXT, lang TEXT, question TEXT, cron TEXT, recipients TEXT, notify INTEGER, enabled INTEGER, '
                'created REAL, last_status TEXT, last_error TEXT, last_conversation_id INTEGER, last_run REAL)')
    con.execute('CREATE TABLE IF NOT EXISTS case_item (id INTEGER PRIMARY KEY AUTOINCREMENT, case_id INTEGER, kind TEXT, '
                'ts REAL, by TEXT, text TEXT, owner TEXT, required INTEGER, done REAL, done_by TEXT)')
    con.execute('CREATE INDEX IF NOT EXISTS case_item_case ON case_item(case_id)')
    # every closing by a person, kept when the case is opened again (ai_past)
    con.execute('CREATE TABLE IF NOT EXISTS case_decision (id INTEGER PRIMARY KEY AUTOINCREMENT, case_id INTEGER, ts REAL, '
                'by TEXT, resolution TEXT, reason TEXT, title TEXT, members TEXT, entities TEXT)')
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    _migrate(con, path)
    return con


# ---- incidents closed as false positives -------------------------------------------------
# An incident (rule x agent) can be closed: by the AI when an analysis says benign with high
# confidence (auto_close), or by a person. A closed incident is hidden from the default list and
# skipped by automatic analysis until `until`; after that it is open again (a new look).

def close_incident(rule_id: str, agent_id: str, by: str, reason: str = '', analysis_id: int | None = None,
                   days: int | None = None, basis: dict | None = None) -> dict:
    """`basis`: what the incident looked like when it was closed (its source addresses, accounts and
    highest level, ai_analysis.fingerprint); a later alert with a new source or account, or a higher
    level, opens it again. Without a basis only the expiry opens it."""
    days = int(days if days is not None else (load_settings().get('auto_close_days') or 7))
    now = time.time()
    row = (str(rule_id), str(agent_id), 'closed', str(reason or '')[:500], analysis_id, str(by)[:64], now,
           now + max(1, days) * 86400, json.dumps(basis, ensure_ascii=False)[:20000] if basis else '')
    _write('INSERT OR REPLACE INTO incident_state (rule_id, agent_id, status, reason, analysis_id, by, ts, until, basis) '
           'VALUES (?,?,?,?,?,?,?,?,?)', row)
    return {'rule_id': row[0], 'agent_id': row[1], 'status': 'closed', 'reason': row[3], 'analysis_id': analysis_id,
            'by': row[5], 'ts': now, 'until': row[7], 'basis': basis or None}


def reopen_incident(rule_id: str, agent_id: str) -> bool:
    was = is_closed(rule_id, agent_id)
    _write('DELETE FROM incident_state WHERE rule_id=? AND agent_id=?', (str(rule_id), str(agent_id)))
    return was


def incident_states() -> dict:
    """{(rule_id, agent_id): state} of the incidents closed now (expired closures are dropped)."""
    now = time.time()
    con = _db()
    try:
        con.execute('DELETE FROM incident_state WHERE until < ?', (now,))
        con.commit()
        rows = con.execute('SELECT rule_id, agent_id, status, reason, analysis_id, by, ts, until, basis '
                           'FROM incident_state').fetchall()
    finally:
        con.close()
    keys = ('rule_id', 'agent_id', 'status', 'reason', 'analysis_id', 'by', 'ts', 'until')
    out = {}
    for r in rows:
        st = dict(zip(keys, r[:8]))
        try:
            st['basis'] = json.loads(r[8]) if r[8] else None
        except ValueError:
            st['basis'] = None
        out[(r[0], r[1])] = st
    return out


def is_closed(rule_id: str, agent_id: str) -> bool:
    return (str(rule_id), str(agent_id)) in incident_states()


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


# Values that never belong in the audit trail, whoever writes them: every signed-in person can read it.
_SECRET_NAMES = 'api_key|nvd_api_key|password|bot_token|access_token|token|secret|webhook_url'
_SECRET_FIELD = re.compile(r'("(?:%s)": ")((?:[^"\\]|\\.)*)("|\\?$)' % _SECRET_NAMES)


def _no_secrets(text: str) -> str:
    return _SECRET_FIELD.sub(lambda m: m.group(1) + (MASK if m.group(2) else '') + m.group(3), text)


def scrub_audit() -> int:
    """Up to v1.71 a saved change of the settings was written to the audit trail with its keys and passwords.
    Masks them where they are, and leaves no copy in the freed pages of the file. Runs at every start."""
    if not os.path.exists(os.path.join(data_dir(), 'ai.db')):
        return 0
    with _lock:
        con = _db()
        try:
            rows = [(new, rid) for rid, text in con.execute("SELECT rowid, detail FROM audit WHERE action='settings'").fetchall()
                    for new in (_no_secrets(text or ''),) if new != text]
            if rows:
                con.execute('PRAGMA secure_delete=ON')
                con.executemany('UPDATE audit SET detail=? WHERE rowid=?', rows)
                con.commit()
                con.execute('VACUUM')
            return len(rows)
        finally:
            con.close()


def audit(user: str, action: str, detail: dict | str = '') -> None:
    text = detail if isinstance(detail, str) else _no_secrets(json.dumps(detail, ensure_ascii=False))
    with _lock:
        con = _db()
        try:
            con.execute('INSERT INTO audit VALUES (?,?,?,?)', (time.time(), user or '', action, text[:4000]))
            con.commit()
        finally:
            con.close()


def audited_since(action: str, since: float) -> bool:
    """True when the audit log has this action after that time."""
    return bool(_read('SELECT 1 FROM audit WHERE ts>=? AND action=? LIMIT 1', (since, action)))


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


DAILY_DAYS = 30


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
        out['by_user'] = {}
        for u, t in con.execute('SELECT user, SUM(tokens) FROM usage WHERE month=? GROUP BY user', (month,)):
            out['by_user'][u] = int(t or 0)
        # the last DAILY_DAYS days (UTC), oldest first, every day present: the chart draws one bar a day
        now = time.time()
        days = [_day_month(now - i * 86400)[0] for i in range(DAILY_DAYS - 1, -1, -1)]
        per = {d: {} for d in days}
        for d, p, t in con.execute('SELECT day, purpose, SUM(tokens) FROM usage WHERE day>=? GROUP BY day, purpose',
                                   (days[0],)):
            if d in per:
                per[d][p or ''] = int(t or 0)
        out['daily'] = [{'day': d, 'by_purpose': per[d], 'total': sum(per[d].values())} for d in days]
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
# One row a conversation (its owner, title, pin) and one a message. A question is stored when it
# is asked, its answer when it is done (an answer that never came leaves the question alone, and
# the page offers to answer it again). Rows of the first chat version (2026-12, v1.46) are read
# too: their answers kept tool records in `tools`, and an answer that failed was a row with no text.

MAX_PINNED = 5
_CONV_EXTRA = (('pinned_at', 'REAL'), ('server', 'TEXT'), ('compact', 'TEXT'), ('compact_upto', 'INTEGER'))
_MSG_EXTRA = (('calls', 'TEXT'), ('chart_ideas', 'TEXT'), ('truncated', 'INTEGER'), ('stopped_at', 'REAL'),
              ('llm', 'TEXT'), ('notes', 'TEXT'))
_STATE_EXTRA = (('basis', 'TEXT'),)
_PROP_EXTRA = (('verify', 'TEXT'),)
_CASE_EXTRA = (('note', 'TEXT'), ('source', 'TEXT'),        # a case made from a conversation
               # case work (ai_casework): who, how urgent, since when, how it ended
               ('owner', 'TEXT'), ('priority', 'INTEGER'), ('stage', 'TEXT'), ('opened', 'REAL'), ('acked', 'REAL'),
               ('closed', 'REAL'), ('resolution', 'TEXT'), ('warned', 'TEXT'))
_migrated = set()
_migrate_lock = threading.Lock()


def _migrate(con, path: str) -> None:
    """Once per database file: `path` is the file that `con` opened, and a file made anew counts as another."""
    try:
        st = os.stat(path)
        key = (path, st.st_dev, st.st_ino)
    except OSError:
        key = None
    if key in _migrated:
        return
    with _migrate_lock:         # the scheduler and the first request may both be first
        if key not in _migrated:
            _add_columns(con)
            if key:
                _migrated.add(key)


def _add_columns(con) -> None:
    for table, cols in (('chat_conv', _CONV_EXTRA), ('chat_msg', _MSG_EXTRA), ('incident_state', _STATE_EXTRA),
                        ('proposal', _PROP_EXTRA), ('ai_case', _CASE_EXTRA), ('investigation', (('question', 'TEXT'),))):
        have = {r[1] for r in con.execute('PRAGMA table_info(%s)' % table)}
        for name, typ in cols:
            if name not in have:
                con.execute('ALTER TABLE %s ADD COLUMN %s %s' % (table, name, typ))
                if (table, name) == ('ai_case', 'opened'):      # cases from before deadlines: they start counting now
                    con.execute("UPDATE ai_case SET opened=? WHERE status='open'", (time.time(),))
    con.commit()


def _iso(ts) -> str:
    if not ts:
        return ''
    return datetime.fromtimestamp(float(ts), timezone.utc).strftime('%Y-%m-%dT%H:%M:%S.%fZ')[:-4] + 'Z'


def _write(sql: str, args: tuple):
    with _lock:
        con = _db()
        try:
            cur = con.execute(sql, args)
            con.commit()
            return cur.lastrowid if cur.lastrowid else cur.rowcount
        finally:
            con.close()


def ensure(*statements) -> None:
    """CREATE ... IF NOT EXISTS statements of a module that keeps its own tables."""
    with _lock:
        con = _db()
        try:
            for sql in statements:
                con.execute(sql)
            con.commit()
        finally:
            con.close()


def _read(sql: str, args: tuple) -> list:
    con = _db()
    try:
        return con.execute(sql, args).fetchall()
    finally:
        con.close()


def chat_new_conv(user: str, title: str, server: str = '') -> int:
    now = time.time()
    return int(_write('INSERT INTO chat_conv (user, ts, updated, title, server) VALUES (?,?,?,?,?)',
                      (user, now, now, title, server)))


def chat_get_conv(conv_id: int) -> dict | None:
    rows = _read('SELECT id, user, ts, updated, title, pinned_at, server, compact, compact_upto FROM chat_conv WHERE id=?', (int(conv_id),))
    if not rows:
        return None
    return dict(zip(('id', 'user', 'ts', 'updated', 'title', 'pinned_at', 'server', 'compact', 'compact_upto'), rows[0]))


def chat_set_compact(conv_id: int, text: str, upto: int) -> None:
    """The summary of the earlier part of a conversation and the last message it covers."""
    _write('UPDATE chat_conv SET compact=?, compact_upto=? WHERE id=?', (text, int(upto), int(conv_id)))


def chat_list(user: str, limit: int = 50, q: str = '') -> list:
    """The conversations of `user`: pinned ones first, then the newest; `q` matches the title
    or any question in it."""
    args = [user]
    where = 'user=?'
    if q:
        like = '%' + q.replace('\\', '\\\\').replace('%', '\\%').replace('_', '\\_') + '%'
        where += (" AND (title LIKE ? ESCAPE '\\' OR id IN (SELECT conv_id FROM chat_msg WHERE role='user' "
                  "AND content LIKE ? ESCAPE '\\'))")
        args += [like, like]
    rows = _read('SELECT id, title, updated, pinned_at FROM chat_conv WHERE %s '
                 'ORDER BY (pinned_at IS NULL), pinned_at DESC, updated DESC LIMIT ?' % where, tuple(args + [int(limit)]))
    return [{'id': r[0], 'title': r[1] or '', 'updated_at': _iso(r[2]), 'pinned_at': _iso(r[3]) if r[3] else None}
            for r in rows]


def chat_rename(conv_id: int, user: str, title: str) -> bool:
    return bool(_write('UPDATE chat_conv SET title=? WHERE id=? AND user=?', (title, int(conv_id), user)))


def chat_pin(conv_id: int, user: str, pinned: bool) -> str:
    """'ok', 'not_found' or 'full' (MAX_PINNED already pinned)."""
    conv = chat_get_conv(conv_id)
    if not conv or conv['user'] != user:
        return 'not_found'
    if pinned and not conv.get('pinned_at'):
        n = _read('SELECT COUNT(*) FROM chat_conv WHERE user=? AND pinned_at IS NOT NULL', (user,))[0][0]
        if n >= MAX_PINNED:
            return 'full'
    _write('UPDATE chat_conv SET pinned_at=? WHERE id=?', (time.time() if pinned else None, int(conv_id)))
    return 'ok'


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


_M_COLS = ('id', 'conv_id', 'ts', 'role', 'content', 'status', 'followups', 'tools', 'tokens', 'server', 'model',
           'elapsed_ms', 'error', 'calls', 'chart_ideas', 'truncated', 'stopped_at', 'llm', 'notes')


def _json_list(v) -> list:
    try:
        x = json.loads(v) if v else []
    except ValueError:
        return []
    return x if isinstance(x, list) else []


def _m_row(r) -> dict:
    d = dict(zip(_M_COLS, r))
    tools, calls = _json_list(d['tools']), _json_list(d['calls'])
    if tools and isinstance(tools[0], dict):          # the first chat version kept its records here
        calls = calls or [{'name': x.get('name'), 'ok': bool(x.get('ok')), 'ms': x.get('ms'), 'args': x.get('args') or {},
                           **({'error': x['error']} if x.get('error') else {})} for x in tools if isinstance(x, dict)]
        tools = [x.get('name') for x in tools if isinstance(x, dict)]
    return {'id': d['id'], 'conv_id': d['conv_id'], 'role': d['role'], 'content': d['content'] or '',
            'created_at': _iso(d['ts']), 'model': d['model'] or '', 'tokens': int(d['tokens'] or 0),
            'elapsed_ms': int(d['elapsed_ms'] or 0), 'tools': tools, 'calls': calls,
            'followups': _json_list(d['followups']), 'chart_ideas': _json_list(d['chart_ideas']),
            'truncated': bool(d['truncated']), 'stopped_at': _iso(d['stopped_at']) if d['stopped_at'] else None,
            'llm': d['llm'] or d['server'] or '', 'notes': _json_list(d['notes'])}


def chat_messages(conv_id: int) -> list:
    rows = _read('SELECT %s FROM chat_msg WHERE conv_id=? ORDER BY id' % ','.join(_M_COLS), (int(conv_id),))
    # an answer of the first version that failed or never finished has no text: the question stands alone
    return [_m_row(r) for r in rows if r[3] == 'user' or (r[4] or '').strip()]


def chat_get(conv_id: int, user: str) -> dict | None:
    conv = chat_get_conv(conv_id)
    if not conv or conv['user'] != user:
        return None
    return {'id': conv['id'], 'title': conv['title'] or '', 'server': conv.get('server') or '',
            'created_at': _iso(conv['ts']), 'updated_at': _iso(conv['updated']),
            'pinned_at': _iso(conv['pinned_at']) if conv.get('pinned_at') else None,
            **({'compact': {'text': conv['compact'], 'upto': int(conv.get('compact_upto') or 0)}} if conv.get('compact') else {}),
            'messages': chat_messages(conv['id'])}


def chat_get_msg(mid: int) -> dict | None:
    rows = _read('SELECT %s FROM chat_msg WHERE id=?' % ','.join(_M_COLS), (int(mid),))
    return _m_row(rows[0]) if rows else None


def chat_add(conv_id: int, role: str, content: str, *, model: str = '', llm: str = '', tokens: int = 0,
             elapsed_ms: int = 0, tools=None, calls=None, followups=None, chart_ideas=None, truncated: bool = False,
             notes=None) -> int:
    dump = lambda v, n: json.dumps(v or [], ensure_ascii=False, default=str)[:n]
    mid = _write('INSERT INTO chat_msg (conv_id, ts, role, content, status, followups, tools, tokens, server, model, '
                 'elapsed_ms, error, calls, chart_ideas, truncated, llm, notes) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)',
                 (int(conv_id), time.time(), role, content, 'done', dump(followups, 4000), dump(tools, 4000),
                  int(tokens or 0), llm, model, int(elapsed_ms or 0), '', dump(calls, 200000), dump(chart_ideas, 4000),
                  1 if truncated else 0, llm, dump(notes, 8000)))
    _write('UPDATE chat_conv SET updated=? WHERE id=?', (time.time(), int(conv_id)))
    return int(mid)


def chat_mark_stopped(mid: int) -> None:
    _write('UPDATE chat_msg SET stopped_at=? WHERE id=?', (time.time(), int(mid)))


def chat_prune(days: int) -> int:
    """Conversations not touched for `days` days go (0 = keep them all); pinned ones stay."""
    if not days or int(days) <= 0:
        return 0
    cut = time.time() - int(days) * 86400
    with _lock:
        con = _db()
        try:
            ids = [r[0] for r in con.execute('SELECT id FROM chat_conv WHERE updated < ? AND pinned_at IS NULL', (cut,))]
            for cid in ids:
                con.execute('DELETE FROM chat_msg WHERE conv_id=?', (cid,))
                con.execute('DELETE FROM chat_conv WHERE id=?', (cid,))
            con.commit()
            return len(ids)
        finally:
            con.close()


def usage_of(user: str) -> dict:
    day, month = _day_month()
    con = _db()
    try:
        return {'day': _sum(con, 'day=? AND user=?', (day, user)), 'month': _sum(con, 'month=? AND user=?', (month, user))}
    finally:
        con.close()


# ---- proposed responses ------------------------------------------------------------------

_P_COLS = ('id', 'ts', 'analysis_id', 'rule_id', 'agent_id', 'action', 'params', 'reason', 'status', 'decided_by',
           'decided_ts', 'result', 'verify')
PROPOSAL_SECONDS = 24 * 3600


def add_proposal(analysis_id: int, rule_id: str, agent_id: str, action: str, params: dict, reason: str) -> int:
    return int(_write('INSERT INTO proposal (ts, analysis_id, rule_id, agent_id, action, params, reason, status, '
                      'decided_by, decided_ts, result) VALUES (?,?,?,?,?,?,?,?,?,?,?)',
                      (time.time(), int(analysis_id), rule_id, agent_id, action, json.dumps(params, ensure_ascii=False),
                       (reason or '')[:1500], 'proposed', '', None, '')))


def open_proposal_like(action: str, params: dict) -> dict | None:
    """A proposal still waiting for a decision with the same action and parameters (any incident)."""
    con = _db()
    try:
        rows = con.execute('SELECT %s FROM proposal WHERE status=? AND action=? AND ts>? ORDER BY id DESC LIMIT 50'
                           % ','.join(_P_COLS), ('proposed', action, time.time() - PROPOSAL_SECONDS)).fetchall()
    finally:
        con.close()
    for r in rows:
        d = _p_row(r)
        if d['status'] == 'proposed' and d.get('params') == params:
            return d
    return None


def adopt_proposal(pid: int, analysis_id: int, reason: str) -> bool:
    """A newer analysis proposing the same thing takes the waiting proposal over (one proposal per
    action, shown with the latest analysis and its reason); its age, and so its expiry, stay."""
    with _lock:
        con = _db()
        try:
            n = con.execute('UPDATE proposal SET analysis_id=?, reason=? WHERE id=? AND status=?',
                            (int(analysis_id), (reason or '')[:1500], int(pid), 'proposed')).rowcount
            con.commit()
            return bool(n)
        finally:
            con.close()


def _p_row(r) -> dict:
    d = dict(zip(_P_COLS, r))
    if d['status'] == 'proposed' and time.time() - (d['ts'] or 0) > PROPOSAL_SECONDS:
        d['status'] = 'expired'
    for k in ('params', 'result', 'verify'):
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


def block_proposals(since: float) -> list:
    """The blocks of an address that wait or were decided after that time, newest first: no row limit, a count must be right."""
    return [_p_row(r) for r in _read("SELECT %s FROM proposal WHERE action='block_ip' AND (status='proposed' OR decided_ts>=?) ORDER BY id DESC"
                                     % ','.join(_P_COLS), (since,))]


def auto_blocks(since: float, by: str = '') -> int:
    """Blocks sent without a person since then, by attackers (the Attackers view) or '' (the analysis of incidents): each has its own limit."""
    return sum(1 for p in block_proposals(since) if p['decided_by'] == 'auto' and p['status'] in ('running', 'done')
               and (p['decided_ts'] or 0) >= since and ((p['result'] or {}).get('by') or '') == by)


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


def set_verification(pid: int, verify: dict) -> None:
    """What was seen on the agent after a response was sent (ai_verify)."""
    _write('UPDATE proposal SET verify=? WHERE id=?', (json.dumps(verify, ensure_ascii=False, default=str)[:4000], int(pid)))
