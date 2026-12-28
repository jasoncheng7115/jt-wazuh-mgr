# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Jason Cheng (Jason Tools)
"""Rule tuning: which rules take the most attention without telling anything, and an exception for each that a
person can review. No model takes part and nothing is written to the ruleset.

The last DAYS days of alerts are read per rule. A rule is looked at when it fires on MIN_DAYS different days and
often enough for its level (LEAST). For each one the "shape" of its alerts is worked out: does one host, one
internal source, one account or one program, file or query explain at least SHARE of them? At most one condition
of each kind (DIMS), each only when it holds within what the conditions before it leave.

What the shape says, and what a person or the AI already said about the rule, decides the state:

    ready      an exception that fits: it names a certain program, file or query, or one account from one source
    broad      only the host or a source, or something as general as a shell or /etc, explains it: an exception would also
               hide what matters there. Shown with a warning, and not offered for a sensitive rule
    no_shape   nothing explains it: the level of the rule is the question, not an exception
    public     most sources are outside addresses. They change, and an exception for them would help an attacker
    blocked    a case about it is open, or an analysis of the last 30 days called it malicious or suspicious
    volume     below level 7: records for later. They fill the disk but ask for nobody's attention; no exception

A rule is sensitive from level 12, or with an ATT&CK tactic late in an attack. Vulnerabilities are left out: they
belong to the patch plan.

For Wazuh 4.x the exception is a child rule (if_sid); for 5.x (beta), where rules do not depend on each other, it
is a filter for the detection section of the Sigma rule. How the alerts were counted is shown with it: how many
of them the exception takes and how many stay."""
from __future__ import annotations

import json
import re
import time

from . import ai_cases, ai_indexer, ai_logins, ai_risk, ai_store, ai_v5

ALERTS = 'wazuh-alerts-*'
DAYS = 7
MIN_DAYS = 3
SHARE = 0.8
MAX_VALUES = 3                  # values of one condition
MAX_RULES = 40                  # rules whose alerts are looked into
LEAST = ((12, 5), (10, 15), (7, 40), (0, 500))          # from this level: alerts in DAYS days that are worth a look
EFFORT = ((12, 3.0), (10, 1.0), (7, 0.3), (4, 0.01), (0, 0.004))    # what one alert of a level costs a reader
JUDGED_DAYS = 30
LATE = ('Credential Access', 'Lateral Movement', 'Collection', 'Command and Control', 'Exfiltration', 'Impact')
STATES = ('ready', 'broad', 'no_shape', 'public', 'blocked', 'volume')
ASKS = 7                        # the level from which an alert asks for attention
VOLUME = 0.05                   # a lower rule is listed when it makes this share of all alerts
SAMPLE = 400                    # alerts read to find the common folder of many different paths
# what a condition can be about -> the alert fields that hold it, most telling first
DIMS = (('host', ('agent.name',)),
        ('source', ('data.srcip', 'data.src_ip', 'data.win.eventdata.ipAddress')),
        ('account', ('data.dstuser', 'data.srcuser', 'data.win.eventdata.targetUserName', 'data.win.eventdata.user')),
        ('what', ('syscheck.path', 'data.command', 'data.audit.file.name', 'data.audit.exe', 'data.win.eventdata.commandLine',
                  'data.win.eventdata.image', 'data.url', 'data.dns.query', 'data.alert.signature', 'data.sca.check.title')))
PATHS = ('syscheck.path', 'data.audit.file.name')
# a program that runs anything, and folders anything may be in, explain nothing
SHELLS = re.compile(r'(?i)(?:^|[/\\])(?:ba|da|z|k|c|a)?sh$|(?:^|[/\\])(?:python|perl|ruby|php|node|busybox|env|sudo)[\d.]*(?:\.exe)?$|'
                    r'(?:^|[/\\])(?:cmd|powershell|powershell_ise|pwsh|wscript|cscript|mshta|rundll32|regsvr32|svchost|conhost|explorer|msiexec|wmiprvse)\.exe$')
GENERAL = re.compile(r'^/(?:etc|usr|bin|sbin|lib\d*|boot|root|proc|sys|run|tmp|var/tmp|dev/shm|dev|var/spool|home/[^/]+)(?:/|$)')
# fields the 4.x engine keeps outside the dynamic ones, and the element that tests them
ELEMENT = {'data.srcip': 'srcip', 'data.dstuser': 'user', 'data.srcuser': 'user', 'data.url': 'url'}
FIRST_ID, LAST_ID = 119000, 119999


class TuningError(Exception):
    pass


# ---- the shape (no I/O) --------------------------------------------------------------------------

def of_level(table, level: int):
    return next(v for lo, v in table if level >= lo)


def common_folder(paths: dict, total: int) -> tuple:
    """(folder ending in '/', alerts under it): the deepest folder, at least two deep, with SHARE of the alerts."""
    best, n = '', 0
    counts = {}
    for p, c in paths.items():
        parts = str(p).split('/')
        if len(parts) < 3 or parts[0]:
            continue                        # not an absolute path of a Unix system
        for k in range(3, len(parts)):
            f = '/'.join(parts[:k]) + '/'
            counts[f] = counts.get(f, 0) + c
    for f, c in counts.items():
        if c >= SHARE * total and (f.count('/') > best.count('/')):
            best, n = f, c
    return best, n


def few_values(buckets: dict, total: int) -> tuple:
    """(values, alerts): the fewest values, at most MAX_VALUES, that hold SHARE of the alerts."""
    vals, n = [], 0
    for v, c in sorted(buckets.items(), key=lambda x: (-x[1], x[0])):
        if len(vals) == MAX_VALUES or n >= SHARE * total:
            break
        vals.append(v)
        n += c
    return (vals, n) if total and n >= SHARE * total else ([], 0)


def general(c: dict) -> bool:
    """Does this condition say next to nothing about what happened?"""
    if c['dim'] != 'what':
        return True
    if c.get('folder'):
        return bool(GENERAL.match(c['values'][0]))
    return any(SHELLS.search(v) for v in c['values'])


def certain(shape: list) -> bool:
    """A certain program, file or query, or one account from one source: enough for an exception."""
    return any(not general(c) for c in shape) or {'source', 'account'} <= {c['dim'] for c in shape}


def state_of(shape: list, public: bool, blocked: str, level: int = ASKS, hosts: int = 2) -> str:
    if level < ASKS:
        return 'volume'
    if blocked:
        return 'blocked'
    if not certain(shape):
        if public:
            return 'public'
        # the hosts of a rule explain nothing when they are all that ever raise it
        return 'broad' if [c for c in shape if c['dim'] != 'host' or hosts > len(c['values'])] else 'no_shape'
    return 'ready'


# ---- the exception as text -----------------------------------------------------------------------

def _pcre(v: str) -> str:
    """A value as a literal inside a pcre2 pattern in a rule file. Entities are not decoded there, so the
    characters XML reserves are written as codes."""
    out = re.sub(r'([\\.^$*+?()\[\]{}|])', r'\\\1', str(v))
    for ch, code in (('&', r'\x26'), ('<', r'\x3c'), ('>', r'\x3e'), ('\t', r'\x09'), ('\n', r'\x0a'), ('\r', r'\x0d')):
        out = out.replace(ch, code)
    return out


def _alt(c: dict) -> str:
    if c.get('folder'):
        return '^' + _pcre(c['values'][0])
    vals = [_pcre(v) for v in c['values']]
    return '^%s$' % (vals[0] if len(vals) == 1 else '(?:%s)' % '|'.join(vals))


def rule_xml(rule: dict, shape: list, level: int, new_id: int, managers=()) -> str:
    """The child rule for Wazuh 4.x. `managers`: the names of agent 000 (one per node), whose events carry no agent name."""
    lines = []
    for c in shape:
        f = c['field']
        if c['dim'] == 'host':
            names = [v for v in c['values'] if v not in managers]
            if names:           # "(name) address->file" is the location of an agent's event
                own = '|[^(]' if len(names) < len(c['values']) else ''
                lines.append('<location type="pcre2">^(?:\\((?:%s)\\) %s)</location>' % ('|'.join(_pcre(v) for v in names), own))
            else:
                lines.append('<location type="pcre2">^[^(]</location>')
        elif ELEMENT.get(f) == 'srcip':
            lines += ['<%s>%s</%s>' % (ELEMENT[f], v, ELEMENT[f]) for v in c['values']]
        elif f in ELEMENT:
            lines.append('<%s type="pcre2">%s</%s>' % (ELEMENT[f], _alt(c), ELEMENT[f]))
        else:
            name = 'file' if f == 'syscheck.path' else f[5:] if f.startswith('data.') else f
            lines.append('<field name="%s" type="pcre2">%s</field>' % (name, _alt(c)))
    # a comment ends at the first "--"
    title = re.sub(r'\s+', ' ', re.sub(r'[<>&$]', ' ', rule['description'])).replace('--', '- ').strip()[:120]
    return '\n'.join(['<group name="local,tuning,">',
                      '  <!-- %s of the %s alerts of rule %s in %d days -->' % (rule['covered'], rule['count'], rule['rule_id'], DAYS),
                      '  <rule id="%d" level="%d">' % (new_id, level), '    <if_sid>%s</if_sid>' % rule['rule_id']] +
                     ['    ' + x for x in lines] +
                     ['    <description>Known activity: %s</description>' % title, '  </rule>', '</group>'])


def _yaml(v: str) -> str:
    """A Sigma value taken literally: * and ? are wildcards there."""
    return "'%s'" % re.sub(r'([*?])', r'\\\1', str(v).replace('\\', '\\\\')).replace("'", "''")


def sigma_filter(shape: list) -> str:
    """The addition to the detection section of a 5.x rule."""
    out = ['detection:', '  filter_known:']
    for c in shape:
        f = ai_v5.field(c['field'])
        if c.get('folder'):
            out.append("    %s|startswith: %s" % (f, _yaml(c['values'][0])))
        elif len(c['values']) == 1:
            out.append('    %s: %s' % (f, _yaml(c['values'][0])))
        else:
            out += ['    %s:' % f] + ['      - %s' % _yaml(v) for v in c['values']]
    return '\n'.join(out + ['  condition: (the condition the rule has now) and not filter_known'])


def query_of(rule_id: str, shape: list) -> str:
    """The alerts an exception takes, as a query for the records."""
    out = ['rule.id:%s' % ai_logins.quoted(rule_id)]
    for c in shape:
        if c.get('folder'):
            out.append('%s:%s*' % (c['field'], re.sub(r'([^A-Za-z0-9_])', r'\\\1', c['values'][0])))
        else:
            out.append('%s:%s' % (c['field'], ai_logins.any_of(c['values'])))
    return ' AND '.join(out)


def clause_of(c: dict) -> dict:
    return {'prefix': {c['field']: c['values'][0]}} if c.get('folder') else {'terms': {c['field']: c['values']}}


# ---- reading the alerts --------------------------------------------------------------------------

def _range(a: float, b: float) -> dict:
    return {'range': {'timestamp': {'gt': ai_risk._iso(a), 'lte': ai_risk._iso(b)}}}


def _rules(now: float) -> tuple:
    """([rule rows], alerts of the window, names of the managers themselves)."""
    d = ai_indexer.search(ALERTS, {
        'size': 0, 'track_total_hits': True, 'query': {'bool': {'filter': [_range(now - DAYS * 86400, now)],
                                                                  'must_not': [{'terms': {'rule.groups': ['vulnerability-detector', 'vulnerability-detection']}}]}},
        'aggs': {'own': {'filter': {'term': {'agent.id': '000'}}, 'aggs': {'n': {'terms': {'field': 'agent.name', 'size': 50}}}},
                 'r': {'terms': {'field': 'rule.id', 'size': 1000}, 'aggs': {
            'lvl': {'max': {'field': 'rule.level'}}, 'hosts': {'cardinality': {'field': 'agent.name'}},
            'day': {'filters': {'filters': {'d%d' % k: _range(now - (k + 1) * 86400, now - k * 86400) for k in range(DAYS)}}},
            'one': {'top_hits': {'size': 1, 'sort': [{'timestamp': 'desc'}], '_source': ['rule.description', 'rule.mitre.tactic']}}}}}})
    out = []
    for b in ((d.get('aggregations') or {}).get('r') or {}).get('buckets') or []:
        src = (((b.get('one') or {}).get('hits') or {}).get('hits') or [{}])[0].get('_source') or {}
        rule = src.get('rule') or {}
        tactic = (rule.get('mitre') or {}).get('tactic') or []
        days = (b.get('day') or {}).get('buckets') or {}
        level = int((b.get('lvl') or {}).get('value') or 0)
        n = int(b.get('doc_count') or 0)
        out.append({'rule_id': str(b['key']), 'count': n, 'level': level, 'hosts': int((b.get('hosts') or {}).get('value') or 0),
                    'days': [int((days.get('d%d' % k) or {}).get('doc_count') or 0) for k in range(DAYS)],
                    'description': str(rule.get('description') or '')[:200], 'tactics': [tactic] if isinstance(tactic, str) else list(tactic)[:6],
                    'effort': round(n * of_level(EFFORT, level), 1)})
    total = ((d.get('hits') or {}).get('total') or {}).get('value')
    own = [str(b['key']) for b in (((d.get('aggregations') or {}).get('own') or {}).get('n') or {}).get('buckets') or []]
    return out, int(total or sum(r['count'] for r in out)), own


def worth(r: dict, total: int = 0) -> bool:
    if r['level'] < ASKS and r['count'] < VOLUME * total:
        return False
    return sum(1 for d in r['days'] if d) >= MIN_DAYS and r['count'] >= of_level(LEAST, r['level'])


def _folder(field: str, filters: list, vals: dict, total: int) -> tuple:
    """The common folder. When the paths are too many to be listed, a random sample tells which one, and the
    alerts under it are counted."""
    if sum(vals.values()) >= 0.98 * total:
        return common_folder(vals, total)
    d = ai_indexer.search(ALERTS, {'size': SAMPLE, '_source': [field], 'query': {'function_score': {
        'query': {'bool': {'filter': filters + [{'exists': {'field': field}}]}}, 'random_score': {}}}})
    got = {}
    for h in (d.get('hits') or {}).get('hits') or []:
        v = h.get('_source') or {}
        for part in field.split('.'):
            v = v.get(part) if isinstance(v, dict) else None
        if v:
            got[str(v)] = got.get(str(v), 0) + 1
    folder, _n = common_folder(got, sum(got.values()))
    if not folder:
        return '', 0
    return folder, ai_indexer.count(ALERTS, {'bool': {'filter': filters + [{'prefix': {field: folder}}]}})


def _values(filters: list, fields) -> dict:
    """({field: {value: alerts}}, {field: alerts with any value})."""
    aggs = {'f%d' % i: {'terms': {'field': f, 'size': 300 if f in PATHS else 20}} for i, f in enumerate(fields)}
    d = ai_indexer.search(ALERTS, {'size': 0, 'query': {'bool': {'filter': filters}}, 'aggs': aggs}).get('aggregations') or {}
    got = {f: {str(b['key']): int(b['doc_count']) for b in (d.get('f%d' % i) or {}).get('buckets') or []
               if str(b.get('key') or '').strip() not in ('', '-')} for i, f in enumerate(fields)}
    return got, {f: sum(got[f].values()) + int((d.get('f%d' % i) or {}).get('sum_other_doc_count') or 0) for i, f in enumerate(fields)}


def shape_of(r: dict, now: float, settings: dict) -> tuple:
    """(conditions, alerts they take together, are most sources public?)."""
    filters = [_range(now - DAYS * 86400, now), {'term': {'rule.id': r['rule_id']}}]
    total, shape, public = r['count'], [], False
    for dim, fields in DIMS:
        got, have = _values(filters, fields)
        for f in fields:
            vals = got[f]
            if f == 'data.srcuser' and got['data.dstuser']:
                continue                    # <user> tests the target account first, the acting one only without it
            if dim == 'source':
                out = sum(c for v, c in vals.items() if ai_logins.is_public(v, settings))
                # the listed ones stand for the many that are not listed
                public = public or (out > 0.5 * sum(vals.values()) and have[f] > 0.5 * total)
                vals = {v: c for v, c in vals.items() if ai_logins.is_internal(v, settings)}
            pick, n = few_values(vals, total)
            c = {'dim': dim, 'field': f, 'values': pick}
            if not pick and f in PATHS and vals:
                folder, n = _folder(f, filters, vals, total)
                if folder:
                    c = {'dim': dim, 'field': f, 'values': [folder], 'folder': True}
            if not c['values'] or any(len(v) > 300 for v in c['values']):
                continue
            # SHARE of all alerts of the rule, not only of what the earlier conditions left
            if n < SHARE * r['count'] or (dim == 'what' and not c.get('folder') and general(c)):
                continue
            shape.append(c)
            filters.append(clause_of(c))
            total = n
            break
    if not shape:
        return [], 0, public
    return shape, ai_indexer.count(ALERTS, {'bool': {'filter': filters}}), public


def _judged(now: float) -> dict:
    """{rule: {'harmless': n, 'bad': n, 'case': open case or 0}} of what people and the AI said about it."""
    out = {}

    def add(rule, key, n=1):
        d = out.setdefault(str(rule), {'harmless': 0, 'bad': 0, 'case': 0})
        d[key] = n if key == 'case' else d[key] + n
    since = now - JUDGED_DAYS * 86400
    for a in ai_store.list_analyses(1000):
        if (a.get('ts') or 0) < since or a.get('status') != 'done':
            continue
        if a.get('verdict') in ('malicious', 'suspicious'):
            add(a.get('rule_id'), 'bad')
        elif a.get('verdict') == 'benign' and a.get('confidence') == 'high':
            add(a.get('rule_id'), 'harmless')
    for rule, _agent in ai_store.incident_states():
        add(rule, 'harmless')
    for c in ai_cases.list_cases('all', 1000):
        rules = {str(m.get('rule_id')) for m in c['members'] if isinstance(m, dict) and m.get('rule_id')}
        for rule in rules:
            if c['status'] == 'open':
                add(rule, 'case', c['id'])
            elif (c.get('closed') or 0) > since and c.get('resolution') in ('false_positive', 'authorised'):
                add(rule, 'harmless')
            elif (c.get('closed') or 0) > since and c.get('resolution') == 'true_positive':
                add(rule, 'bad')
    return out


def compute(settings: dict | None = None, now: float | None = None) -> dict:
    settings = settings or ai_store.load_settings()
    now = now or time.time()
    rules, total, own = _rules(now)
    effort = sum(r['effort'] for r in rules) or 1.0
    judged = _judged(now)
    rows = []
    for r in sorted((x for x in rules if worth(x, total)), key=lambda x: (-x['effort'], x['rule_id']))[:MAX_RULES]:
        j = judged.get(r['rule_id'], {'harmless': 0, 'bad': 0, 'case': 0})
        blocked = 'case' if j['case'] else 'bad' if j['bad'] else ''
        if r['level'] < ASKS:
            shape, covered, public = [], 0, False
        else:
            shape, covered, public = shape_of(r, now, settings)
        rows.append(dict(r, shape=shape, covered=covered, share=round(100.0 * r['effort'] / effort, 1), harmless=j['harmless'], bad=j['bad'],
                         case=j['case'], blocked=blocked, state=state_of(shape, public, blocked, r['level'], r['hosts']),
                         sensitive=r['level'] >= 12 or any(t in LATE for t in r['tactics']), query=query_of(r['rule_id'], shape)))
    return {'rows': rows, 'alerts': total, 'rules': len(rules), 'managers': own}


# ---- keeping it ----------------------------------------------------------------------------------

def _tables() -> None:
    ai_store.ensure('CREATE TABLE IF NOT EXISTS tuning (rule_id TEXT PRIMARY KEY, ts REAL, effort REAL, data TEXT)',
                    'CREATE TABLE IF NOT EXISTS tuning_keep (rule_id TEXT PRIMARY KEY, until REAL, by TEXT, reason TEXT, ts REAL)',
                    'CREATE TABLE IF NOT EXISTS tuning_meta (k TEXT PRIMARY KEY, v TEXT)')


def refresh(settings: dict | None = None, now: float | None = None) -> dict:
    if not ai_indexer.load_conn():
        raise TuningError('No indexer connection: set it up in the AI settings')
    now = now or time.time()
    r = compute(settings, now)
    _tables()
    with ai_store._lock:
        con = ai_store._db()
        try:
            con.execute('DELETE FROM tuning')
            con.executemany('INSERT INTO tuning VALUES (?,?,?,?)', [(x['rule_id'], now, x['effort'], json.dumps(x, ensure_ascii=False)) for x in r['rows']])
            con.execute('DELETE FROM tuning_keep WHERE until < ?', (now,))
            for k, v in (('refreshed', now), ('alerts', r['alerts']), ('rules', r['rules']), ('managers', r['managers'])):
                con.execute('INSERT OR REPLACE INTO tuning_meta VALUES (?,?)', (k, json.dumps(v)))
            con.commit()
        finally:
            con.close()
    return {'rules': len(r['rows'])}


def _meta(k: str, default):
    _tables()
    r = ai_store._read('SELECT v FROM tuning_meta WHERE k=?', (k,))
    return json.loads(r[0][0]) if r else default


def refreshed() -> float:
    return float(_meta('refreshed', 0.0))


def stale(max_age: float) -> bool:
    return time.time() - refreshed() > max_age


def view() -> dict:
    at = refreshed()
    keep = {r[0]: {'until': r[1], 'by': r[2], 'reason': r[3]}
            for r in ai_store._read('SELECT rule_id, until, by, reason FROM tuning_keep WHERE until > ?', (time.time(),))}
    rows = [dict(json.loads(d), keep=keep.get(rid)) for rid, d in ai_store._read('SELECT rule_id, data FROM tuning ORDER BY effort DESC, rule_id', ())]
    for r in rows:
        r['offered'] = offered(r)
    active = [r for r in rows if not r['keep']]
    return {'refreshed': at, 'rows': rows, 'days': DAYS, 'alerts': _meta('alerts', 0), 'rules': _meta('rules', 0), 'major': ai_indexer.server_major(),
            'counts': {'rows': len(active), 'ready': sum(1 for r in active if r['state'] == 'ready'), 'blocked': sum(1 for r in active if r['state'] == 'blocked'),
                       'saves': round(sum(r['share'] * r['covered'] / max(1, r['count']) for r in active if r['state'] == 'ready'), 1)}}


def row(rule_id: str) -> dict | None:
    _tables()
    r = ai_store._read('SELECT data FROM tuning WHERE rule_id=?', (str(rule_id),))
    return json.loads(r[0][0]) if r else None


def offered(r: dict) -> bool:
    return r['state'] == 'ready' or (r['state'] == 'broad' and not r['sensitive'])


def exception(rule_id: str, level: int, used=()) -> dict:
    """The text of the exception for one rule. `used`: the rule IDs this manager already has."""
    r = row(rule_id)
    if not r:
        raise TuningError('Not found')
    if not offered(r):
        raise TuningError('No exception is offered for this rule')
    if ai_indexer.server_major() >= 5:
        return {'text': sigma_filter(r['shape']), 'kind': 'sigma', 'level': None}
    if level not in (0, 3) or level >= r['level']:
        level = 3 if r['level'] > 3 else 0
    used = {str(u) for u in used}
    new_id = next((i for i in range(FIRST_ID, LAST_ID + 1) if str(i) not in used), None)
    if new_id is None:
        raise TuningError('No free rule ID between %d and %d' % (FIRST_ID, LAST_ID))
    return {'text': rule_xml(r, r['shape'], level, new_id, _meta('managers', [])), 'kind': 'xml', 'level': level, 'id': new_id}


def set_keep(rule_id: str, days: int, by: str, reason: str) -> None:
    """The rule is right as it is: not listed for `days` days; 0 takes the mark away."""
    if not row(rule_id):
        raise TuningError('Not found')
    if days <= 0:
        ai_store._write('DELETE FROM tuning_keep WHERE rule_id=?', (str(rule_id),))
        return
    now = time.time()
    ai_store._write('INSERT OR REPLACE INTO tuning_keep VALUES (?,?,?,?,?)', (str(rule_id), now + days * 86400, str(by)[:64], str(reason or '')[:300], now))
