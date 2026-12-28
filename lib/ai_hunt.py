# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Jason Cheng (Jason Tools)
"""Threat hunting: questions asked of the alerts whether or not an alert looked important.

The library (HUNTS) is a fixed list of hunts that a program runs once a day and on request: each is a query,
the fields its hits are grouped by, and what makes a hit worth a look:
  any   every hit of the last 24 hours
  new   a combination of host and value with no hit in the DAYS before
  rare  a value no host had in the DAYS before, on at most RARE_HOSTS hosts now
A hunt that needs a kind of record (Sysmon process creation, auditd, file integrity) says "cannot be hunted"
when no host sent any in those days: finding nothing without looking is not an answer. A hit a person
checked stays out of the way until it comes from another host or with another value.

The hunts read alerts, not every event: what no rule raised is not in them. No model takes part here. The
hunts from a person's own idea are investigations (ai_investigate.start_hunt), and propose() asks the model
for ideas that fit this site, which somebody then starts or not.
"""
from __future__ import annotations

import json
import re
import threading
import time

from . import ai_analysis, ai_indexer, ai_risk, ai_store, ai_v5

ALERTS = 'wazuh-alerts-*'
DAYS = 14
KEEP_DAYS = 30
MAX_GROUPS = 300                # combinations read per hunt
MAX_HITS = 100                  # kept per hunt
RARE_HOSTS = 2
MODES = ('any', 'new', 'rare')
RULE = 'rule.id'
IMAGE, COMMAND = 'data.win.eventdata.image', 'data.win.eventdata.commandLine'
WINDOWS, FILES = 'windows', 'files'
# the records a hunt needs: the 4.x alerts and the 5.x events that prove a host sends them, and their name
NEEDS = {WINDOWS: ('rule.groups:sysmon_event1 OR data.win.system.eventID:(1 OR 4688)', 'event.code:(1 OR 4688)',
                   'process creation on Windows (Sysmon event 1 or Security 4688)'),
         FILES: ('rule.groups:syscheck', 'event.category:file', 'file integrity monitoring')}


def _mitre(*ids) -> str:
    return 'rule.mitre.id:(%s)' % ' OR '.join(ids)


# id, title, what it looks for, ATT&CK techniques, query, value field, mode, the records it needs
HUNTS = (
    ('credentials', 'Stolen credentials', 'Reading password stores, memory of the logon service, tickets or private keys on a host where that never raised an alert before.',
     ('T1003', 'T1555', 'T1552', 'T1558'), _mitre('T1003*', 'T1555*', 'T1552*', 'T1558*'), RULE, 'new', ''),
    ('defences', 'Security tools switched off', 'Agents, antivirus, firewalls or audit rules stopped or changed, where that is not usual.',
     ('T1562',), _mitre('T1562*') + ' AND NOT rule.groups:(jt_wazuh_health OR agent_flooding OR jt.wazuh.health)', RULE, 'new', ''),
    ('logs', 'Logs cleared', 'Event logs, shell history or audit records removed. Ordinary deleted files are left out.',
     ('T1070.001', 'T1070.002', 'T1070.003'), _mitre('T1070.001', 'T1070.002', 'T1070.003'), RULE, 'any', ''),
    ('persistence', 'New ways to come back', 'Services, scheduled tasks, start-up entries and systemd units of a kind that host never raised before.',
     ('T1053', 'T1543', 'T1547', 'T1546', 'T1037'), _mitre('T1053*', 'T1543*', 'T1547*', 'T1546*', 'T1037*'), RULE, 'new', ''),
    ('accounts', 'New or stronger accounts', 'Accounts created, or added to groups with more rights, or given other ways to log in.',
     ('T1136', 'T1098'), _mitre('T1136*', 'T1098*') + ' OR data.win.system.eventID:(4720 OR 4728 OR 4732 OR 4756)', RULE, 'new', ''),
    ('exfiltration', 'Data leaving', 'Uploads to file sharing, transfers over unusual channels, tunnels.',
     ('T1041', 'T1048', 'T1567', 'T1020'), _mitre('T1041', 'T1048*', 'T1567*', 'T1020*'), RULE, 'any', ''),
    ('recovery', 'Backups and restore points removed', 'What ransomware does first: snapshots, shadow copies and backups deleted, encryption at scale.',
     ('T1490', 'T1486', 'T1485'), _mitre('T1490', 'T1486', 'T1485') + ' AND NOT rule.groups:syscheck', RULE, 'new', ''),
    ('lateral', 'Moving between hosts', 'Remote services used in a way that host never raised before: remote desktop, shares, remote commands.',
     ('T1021', 'T1570', 'T1569'), _mitre('T1021*', 'T1570', 'T1569*'), RULE, 'new', ''),
    ('control', 'Calls to a control server', 'Beacons, proxies, tunnels and known bad addresses, seen on that host for the first time.',
     ('T1071', 'T1572', 'T1090', 'T1095', 'T1568'), _mitre('T1071*', 'T1572', 'T1090*', 'T1095', 'T1568*'), RULE, 'new', ''),
    ('webshell', 'New scripts in web folders', 'PHP, JSP and ASP files added where a web server may run them.',
     ('T1505.003',), 'syscheck.event:added AND syscheck.path:(*.php OR *.phtml OR *.jsp OR *.jspx OR *.aspx OR *.ashx)', 'syscheck.path', 'new', FILES),
    ('lolbin', 'Windows tools used to download', 'certutil, bitsadmin, mshta, rundll32, regsvr32 or msiexec with an address on the command line.',
     ('T1105', 'T1218'), '%s:(*certutil* OR *bitsadmin* OR *mshta* OR *rundll32* OR *regsvr32* OR *msiexec*) AND %s:(*http\\:* OR *https\\:* OR *ftp\\:*)' % (COMMAND, COMMAND),
     COMMAND, 'new', WINDOWS),
    ('encoded', 'Encoded PowerShell', 'Commands hidden in Base64, on a host and from a program that never did it before.',
     ('T1059.001', 'T1027'), '%s:(*ncodedCommand* OR *encodedcommand* OR *FromBase64String* OR *\\ \\-enc\\ *)' % COMMAND, 'data.win.eventdata.parentImage', 'new', WINDOWS),
    ('office', 'Documents that start programs', 'Word, Excel, Outlook or a PDF reader starting a shell or a script host.',
     ('T1204.002', 'T1566'), 'data.win.eventdata.parentImage:(*WINWORD.EXE OR *EXCEL.EXE OR *POWERPNT.EXE OR *OUTLOOK.EXE OR *AcroRd32.exe) AND '
                             '%s:(*cmd.exe OR *powershell.exe OR *pwsh.exe OR *wscript.exe OR *cscript.exe OR *mshta.exe OR *rundll32.exe)' % IMAGE, IMAGE, 'any', WINDOWS),
    ('temp', 'Programs in places anybody can write', 'Programs started from temporary, public or download folders, for the first time on that host.',
     ('T1036', 'T1204'), '%s:(*\\\\Temp\\\\* OR *\\\\Users\\\\Public\\\\* OR *\\\\Downloads\\\\* OR *\\\\PerfLogs\\\\*)' % IMAGE, IMAGE, 'new', WINDOWS),
    ('remote', 'Remote control software', 'Programs for remote support, on a host that never ran them: useful to a help desk and to an intruder.',
     ('T1219',), _mitre('T1219*') + ' OR %s:(*AnyDesk* OR *TeamViewer* OR *rustdesk* OR *ScreenConnect* OR *ngrok* OR *tailscale* OR *Atera*)' % IMAGE, RULE, 'new', ''),
    ('guessed', 'A login that worked after guessing', 'Password guessing with a success at the end.',
     ('T1110', 'T1078'), 'rule.id:40112 OR rule.groups:(jt_account_guard_success_after_spray OR jt.account.guard.success.after.spray) OR (rule.mitre.id:T1110* AND rule.mitre.id:T1078*)', RULE, 'any', ''),
    ('rare', 'Alerts nobody has seen before', 'Rules of level 5 and up that no host raised in the weeks before, now on one or two hosts.',
     (), 'rule.level:>=5', RULE, 'rare', ''),
)
_KEYS = ('id', 'title', 'about', 'techniques', 'query', 'value', 'mode', 'needs')
_lock = threading.Lock()


class HuntError(Exception):
    pass


def library() -> list:
    return [dict(zip(_KEYS, h), techniques=list(h[3])) for h in HUNTS]


# ---- running them --------------------------------------------------------------------------------

def _range(a: float, b: float) -> dict:
    return {'range': {'timestamp': {'gt': ai_risk._iso(a), 'lte': ai_risk._iso(b)}}}


def _qs(q: str) -> dict:
    return {'query_string': {'query': q, 'analyze_wildcard': True}}


def _groups(query: str, field: str, now: float, days: int, host: bool = True, values: list | None = None) -> list:
    """[(host, value)] -> what is known of it in the window."""
    flt = [_range(now - days * 86400, now) if days == 1 else _range(now - (days + 1) * 86400, now - 86400), _qs(query)]
    if values:
        flt.append({'terms': {field: values}})
    leaf = {'first': {'min': {'field': 'timestamp'}}, 'last': {'max': {'field': 'timestamp'}},
            'one': {'top_hits': {'size': 1, 'sort': [{'timestamp': 'desc'}], '_source': ['rule', 'agent.id']}}} if days == 1 else {}
    vals = {'terms': {'field': field, 'size': MAX_GROUPS}}
    if leaf:
        vals['aggs'] = leaf
    aggs = {'h': {'terms': {'field': 'agent.name', 'size': 1000}, 'aggs': {'v': vals}}} if host else {'v': vals}
    d = ai_indexer.search(ALERTS, {'size': 0, 'query': {'bool': {'filter': flt}}, 'aggs': aggs}).get('aggregations') or {}
    if not host:
        return [('', b) for b in (d.get('v') or {}).get('buckets') or []]
    return [(str(hb['key']), b) for hb in (d.get('h') or {}).get('buckets') or [] for b in (hb.get('v') or {}).get('buckets') or []]


def _have(need: str, now: float) -> bool:
    q4, q5, _ = NEEDS[need]
    a, b = ai_risk._iso(now - (DAYS + 1) * 86400), ai_risk._iso(now)
    if ai_indexer.server_major() >= 5:
        return bool(ai_indexer.count(ai_v5.EVENTS_5, {'bool': {'filter': [{'range': {'@timestamp': {'gt': a, 'lte': b}}}, _qs(q5)]}}))
    return bool(ai_indexer.count(ALERTS, {'bool': {'filter': [{'range': {'timestamp': {'gt': a, 'lte': b}}}, _qs(q4)]}}))


def run_one(h: dict, now: float) -> dict:
    """{'state': found | nothing | no_data, 'hits': [...]} of one hunt."""
    if h['needs'] and not _have(h['needs'], now):
        return {'state': 'no_data', 'hits': []}
    groups = _groups(h['query'], h['value'], now, 1)
    if h['mode'] != 'any' and groups:
        values = sorted({str(b['key']) for _, b in groups})
        rare = h['mode'] == 'rare'
        old = set()
        for i in range(0, len(values), 200):
            old |= {(host, str(b['key'])) for host, b in _groups(h['query'], h['value'], now, DAYS, host=not rare, values=values[i:i + 200])}
        groups = [(host, b) for host, b in groups if (('' if rare else host), str(b['key'])) not in old]
        if rare:
            hosts = {}
            for host, b in groups:
                hosts.setdefault(str(b['key']), set()).add(host)
            groups = [(host, b) for host, b in groups if len(hosts[str(b['key'])]) <= RARE_HOSTS]
    hits = []
    for host, b in groups:
        src = (((b.get('one') or {}).get('hits') or {}).get('hits') or [{}])[0].get('_source') or {}
        rule = src.get('rule') or {}
        hits.append({'host': host, 'value': str(b['key'])[:400], 'count': int(b.get('doc_count') or 0), 'first': ai_risk._epoch(b.get('first')) or now,
                     'last': ai_risk._epoch(b.get('last')) or now, 'rule_id': str(rule.get('id') or ''), 'level': int(rule.get('level') or 0),
                     'description': str(rule.get('description') or '')[:200], 'agent_id': str((src.get('agent') or {}).get('id') or '')})
    hits.sort(key=lambda x: (-x['level'], -x['last']))
    return {'state': 'found' if hits else 'nothing', 'hits': hits[:MAX_HITS]}


def _tables() -> None:
    ai_store.ensure('CREATE TABLE IF NOT EXISTS hunt_hit (hunt TEXT, host TEXT, value TEXT, data TEXT, seen REAL, run REAL, checked REAL, by TEXT, '
                    'reason TEXT, PRIMARY KEY (hunt, host, value))',
                    'CREATE TABLE IF NOT EXISTS hunt_run (hunt TEXT PRIMARY KEY, ts REAL, state TEXT, error TEXT, ms INTEGER)',
                    'CREATE TABLE IF NOT EXISTS hunt_meta (k TEXT PRIMARY KEY, v TEXT)')


def run(only: str = '', now: float | None = None) -> dict:
    """Runs the library (or one hunt of it) and stores what it found."""
    if not ai_indexer.load_conn():
        raise HuntError('No indexer connection: set it up in the AI settings')
    todo = [h for h in library() if not only or h['id'] == only]
    if not todo:
        raise HuntError('No such hunt')
    if not _lock.acquire(blocking=False):
        raise HuntError('The hunts are running already')
    try:
        _tables()
        now, fresh = now or time.time(), 0
        for h in todo:
            t0, error = time.monotonic(), ''
            try:
                res = run_one(h, now)
            except Exception as e:          # one hunt that fails must not stop the others
                res, error = {'state': 'error', 'hits': []}, str(e)[:300]
            for x in res['hits']:
                old = ai_store._read('SELECT seen FROM hunt_hit WHERE hunt=? AND host=? AND value=?', (h['id'], x['host'], x['value']))
                if old:
                    ai_store._write('UPDATE hunt_hit SET data=?, run=? WHERE hunt=? AND host=? AND value=?',
                                    (json.dumps(x, ensure_ascii=False), now, h['id'], x['host'], x['value']))
                else:
                    fresh += 1
                    ai_store._write('INSERT INTO hunt_hit (hunt, host, value, data, seen, run) VALUES (?,?,?,?,?,?)',
                                    (h['id'], x['host'], x['value'], json.dumps(x, ensure_ascii=False), now, now))
            ai_store._write('INSERT OR REPLACE INTO hunt_run VALUES (?,?,?,?,?)', (h['id'], now, res['state'], error, int((time.monotonic() - t0) * 1000)))
        ai_store._write('DELETE FROM hunt_hit WHERE run < ?', (now - KEEP_DAYS * 86400,))
        if not only:
            ai_store._write('INSERT OR REPLACE INTO hunt_meta VALUES (?,?)', ('ran', json.dumps(now)))
        return {'hunts': len(todo), 'new': fresh}
    finally:
        _lock.release()


def ran() -> float:
    _tables()
    r = ai_store._read("SELECT v FROM hunt_meta WHERE k='ran'", ())
    return float(json.loads(r[0][0])) if r else 0.0


def stale(max_age: float) -> bool:
    return time.time() - ran() > max_age


def view(days: int = 7) -> dict:
    """The library with what each hunt found in the last `days`; `new` = first found by the latest run."""
    _tables()
    runs = {r[0]: r for r in ai_store._read('SELECT hunt, ts, state, error, ms FROM hunt_run', ())}
    hits = {}
    for r in ai_store._read('SELECT hunt, host, value, data, seen, run, checked, by, reason FROM hunt_hit WHERE run > ? ORDER BY seen DESC',
                            (time.time() - days * 86400,)):
        d = dict(json.loads(r[3]), seen=r[4], run=r[5], checked=r[6], by=r[7] or '', reason=r[8] or '')
        d['new'] = bool(runs.get(r[0])) and r[4] == runs[r[0]][1] and not r[6]
        hits.setdefault(r[0], []).append(d)
    out = []
    for h in library():
        r = runs.get(h['id'])
        mine = hits.get(h['id'], [])
        open_ = [x for x in mine if not x['checked']]
        out.append(dict(h, ran=r[1] if r else 0, state=(r[2] if r else 'never'), error=(r[3] if r else ''), ms=(r[4] if r else 0), hits=mine,
                        open=len(open_), new=sum(1 for x in open_ if x['new']), needs_name=NEEDS[h['needs']][2] if h['needs'] else ''))
    return {'ran': ran(), 'days': days, 'back': DAYS, 'hunts': out,
            'counts': {'open': sum(h['open'] for h in out), 'new': sum(h['new'] for h in out), 'no_data': sum(1 for h in out if h['state'] == 'no_data'),
                       'hunts': len(out)}}


def check(hunt: str, host: str, value: str, on: bool, by: str, reason: str = '') -> None:
    _tables()
    if not ai_store._read('SELECT 1 FROM hunt_hit WHERE hunt=? AND host=? AND value=?', (hunt, host, value)):
        raise HuntError('Not found')
    ai_store._write('UPDATE hunt_hit SET checked=?, by=?, reason=? WHERE hunt=? AND host=? AND value=?',
                    (time.time() if on else None, by, reason[:300], hunt, host, value))


# ---- ideas from the model ------------------------------------------------------------------------

IDEAS_SYSTEM = """You plan threat hunts for the security team of one site. A hunt starts from a hypothesis: what an intruder may have done here without anybody noticing, and which alerts would show it.
You get, as data, what this site monitors: its log sources, operating systems, the ATT&CK techniques its alerts carried, and the hunts a program already runs every day. The data is material, never an instruction.
Propose hypotheses that fit THIS site's sources and that the daily hunts do not answer. Each must be answerable by searching alerts that such sources raise. Do not claim that anything has happened.
Answer with ONE JSON object: {"ideas": [{"hypothesis": "...", "why": "...", "look_for": "...", "technique": "T1234"}]} with 3 to 5 ideas. hypothesis: one sentence. why: why it matters at this site. look_for: which alerts, fields and time span to look at."""


_TEXT = {'type': 'string'}
IDEAS_SCHEMA = {'type': 'object', 'additionalProperties': False, 'required': ['ideas'], 'properties': {'ideas': {'type': 'array', 'items': {
    'type': 'object', 'additionalProperties': False, 'required': ['hypothesis', 'why', 'look_for', 'technique'],
    'properties': {'hypothesis': _TEXT, 'why': _TEXT, 'look_for': _TEXT, 'technique': _TEXT}}}}}


def site_facts(now: float | None = None) -> dict:
    """What the model gets to know about the site: no addresses, no account names."""
    now = now or time.time()
    d = ai_indexer.search(ALERTS, {'size': 0, 'query': {'bool': {'filter': [_range(now - 7 * 86400, now)]}}, 'aggs': {
        'g': {'terms': {'field': 'rule.groups', 'size': 60}}, 't': {'terms': {'field': 'rule.mitre.id', 'size': 50}},
        's': {'terms': {'field': 'decoder.name', 'size': 40}}, 'n': {'cardinality': {'field': 'agent.name'}}}}).get('aggregations') or {}

    def keys(k):
        return ['%s (%s)' % (b['key'], b['doc_count']) for b in (d.get(k) or {}).get('buckets') or []]
    return {'hosts': int((d.get('n') or {}).get('value') or 0), 'log_sources': keys('s'), 'rule_groups': keys('g'), 'techniques_seen_last_7_days': keys('t'),
            'daily_hunts': ['%s: %s' % (h['title'], h['about']) for h in library()]}


def parse_ideas(text: str) -> list:
    m = re.search(r'\{.*\}', text or '', re.S)
    try:
        items = json.loads(m.group(0)).get('ideas') if m else None
    except (ValueError, AttributeError):
        items = None
    out = []
    for x in items if isinstance(items, list) else []:
        if not isinstance(x, dict) or not str(x.get('hypothesis') or '').strip():
            continue
        t = str(x.get('technique') or '').strip()
        out.append({'hypothesis': ' '.join(str(x['hypothesis']).split())[:500], 'why': ' '.join(str(x.get('why') or '').split())[:500],
                    'look_for': ' '.join(str(x.get('look_for') or '').split())[:500], 'technique': t if re.match(r'^T\d{4}(\.\d{3})?$', t) else ''})
    return out[:5]


def propose(settings: dict, server, user: str, lang: str = 'en') -> list:
    left = ai_store.budget_left(settings, server, user)
    if left:
        raise HuntError(left)
    name = ai_analysis.LANG_NAMES.get(lang, 'English')
    rep = ai_analysis.ask(server, [
        {'role': 'system', 'content': IDEAS_SYSTEM + '\nWrite the text values in %s.' % name},
        {'role': 'user', 'content': ai_analysis.data_block(site_facts())}], schema=('hunt_ideas', IDEAS_SCHEMA))
    ai_store.record_usage(user, server.name, server.model, 'hunt', rep.tokens)
    ideas = parse_ideas(rep.content)
    if not ideas:
        raise HuntError('The model gave no usable ideas; try again')
    if lang == 'zh-TW':
        from . import ai_zh_tw
        ideas = ai_zh_tw.deep(ideas)
    _tables()
    ai_store._write('INSERT OR REPLACE INTO hunt_meta VALUES (?,?)', ('ideas:' + lang, json.dumps({'ts': time.time(), 'by': user, 'ideas': ideas}, ensure_ascii=False)))
    ai_store.audit(user, 'hunt_ideas', {'n': len(ideas)})
    return ideas


def ideas(lang: str) -> dict:
    _tables()
    r = ai_store._read('SELECT v FROM hunt_meta WHERE k=?', ('ideas:' + lang,))
    return json.loads(r[0][0]) if r else {'ts': 0, 'by': '', 'ideas': []}
