# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Jason Cheng (Jason Tools)
"""Attack paths: what may be one intrusion moving through several hosts, put in order by a program.

No model takes part, and nothing here says that an attack took place: it says which unusual alerts follow
one another in time and are connected by a login or by a shared source.

1. Steps. An alert rule on a host is a step when its level is at least MIN_LEVEL, it has an ATT&CK tactic,
   and it is not routine: a rule that fired there on SEEN_DAYS of the days before, in its usual amount, is no
   step, and neither is one that fired on a quarter of all hosts in the window (an update, a scan). Closed
   incidents and known benign activity are none. Steps below STRONG are shown, but they carry no path alone.
2. Links. Host A leads to host B when somebody logged in to B from an address of A on a way nobody used in
   the days before, or B raised a strong step whose source is an address of A. Ways used before link nothing:
   without this every host an administrator works from would connect everything.
   An outside address that raised steps of level 10 and up on several hosts links them as well, unless it was
   seen on a large part of all hosts (scanners).
3. Paths. From the host with the earliest step, forward in time only: the way out has to come after the first
   step there, and only what begins on a host after it was reached belongs to the path.
4. A path is kept when two or more hosts have a strong step of their own, or an unusual login from outside is
   followed by a strong step, or one host has strong steps of three stages.

The score (0-100) uses the points of the risk score, raised by the number of stages and hosts and by a login
from outside. trace() follows one address, account or host in the same data, routine routes included.
"""
from __future__ import annotations

import json
import time

from . import ai_cases, ai_indexer, ai_known, ai_logins, ai_risk, ai_store

ALERTS = 'wazuh-alerts-*'
HOURS = 48
DAYS = 14                       # days before the window that say what is routine
MIN_LEVEL = 7
STRONG = 10                     # the level from which a step counts
ROUTE_DAYS = 1                  # a way used on this many of the days before is a usual one
SEEN_DAYS = 3
PART = 0.5                      # how much of a step's points counts in a path
EARLY = 900                     # a step may be written down a little before the login that explains it
MAX_HOSTS = 20                  # in one path
MAX_STEPS = 60
MAX_AGENTS = 20000
CHUNK = 20
KEEP_DAYS = 30
# about the monitoring itself, not about an intruder
NOT_STEPS = ['jt_wazuh_health', 'agent_flooding', 'yara_inventory', 'jt.pack.jt-wazuh-health']
STAGES = ('Reconnaissance', 'Resource Development', 'Initial Access', 'Execution', 'Persistence', 'Privilege Escalation',
          'Defense Evasion', 'Credential Access', 'Discovery', 'Lateral Movement', 'Collection', 'Command and Control',
          'Exfiltration', 'Impact')
# a rule often names several tactics (valid accounts: four); the most telling one stands for it
TELLING = ('Exfiltration', 'Lateral Movement', 'Credential Access', 'Command and Control', 'Collection', 'Execution', 'Initial Access',
           'Discovery', 'Persistence', 'Privilege Escalation', 'Impact', 'Defense Evasion', 'Reconnaissance', 'Resource Development')
SOURCES = ('data.srcip', 'data.win.eventdata.ipAddress')
ACCOUNTS = ('data.dstuser', 'data.win.eventdata.targetUserName', 'data.srcuser')


class ChainError(Exception):
    pass


# ---- the calculation (no I/O) --------------------------------------------------------------------

def stage_of(tactics: list) -> str:
    return next((t for t in TELLING if t in tactics), '')


def routine(count: int, days: list, known_days: int, span_days: float) -> bool:
    """Does this rule fire here as it always does? `days` = the counts of the days before, newest first."""
    past = [c for c in days[:known_days] if c]
    if known_days < ai_risk.MIN_BASELINE or len(past) < SEEN_DAYS:
        return False
    return count <= max(3 * max(past), max(past) + 5) * max(1.0, span_days)


def strong(s: dict) -> bool:
    return s['level'] >= STRONG


def score(steps: list, hosts: int, outside: bool) -> float:
    """The best step of each stage once: ten alerts of one kind are not ten reasons."""
    best = {}
    for s in steps:
        p = ai_risk.POINTS.get(min(16, s['level']), 0) / 100.0 * (1.2 if s['new'] else 0.8)
        best[s['stage']] = max(best.get(s['stage'], 0.0), min(0.6, p))
    odds = 1.3 ** (min(hosts, 5) - 1) * (2.0 if outside else 1.0)
    left = 1.0
    for p in best.values():
        left *= 1.0 - p * PART
    v = 1.0 - left
    return round(100.0 * odds * v / ((1.0 - v) + odds * v), 1) if v > 0 else 0.0


def links_of(data: dict) -> list:
    """What leads from host to host: [{from, to, ts, last, how, account, source, routine, count, rule_id}]."""
    at, out = data['addresses'], []
    for r in data['logins']:
        a = at.get(r['source'])
        if a and a != r['host']:
            out.append({'from': a, 'to': r['host'], 'ts': r['first'], 'last': r['last'], 'how': 'login', 'account': r['account'],
                        'source': r['source'], 'routine': r['routine'], 'count': r['count'], 'rule_id': ''})
    for s in data['steps']:
        for ip in s['sources'] if strong(s) else ():
            a = at.get(ip)
            if a and a != s['host']:
                out.append({'from': a, 'to': s['host'], 'ts': s['first'], 'last': s['last'], 'how': 'alert', 'account': (s['accounts'] or [''])[0],
                            'source': ip, 'routine': False, 'count': s['count'], 'rule_id': s['rule_id']})
    seen = {}
    for s in data['steps']:
        if strong(s):
            for ip in s['sources']:
                if ip not in at and ai_logins.is_public(ip, data.get('settings')):
                    h = seen.setdefault(ip, {}).setdefault(s['host'], s)
                    if s['first'] < h['first']:
                        seen[ip][s['host']] = s
    busy = max(4, len(data['hosts']) // 4)
    for ip, per in seen.items():
        if 2 <= len(per) <= busy:
            order = sorted(per.values(), key=lambda s: s['first'])
            for x, y in zip(order, order[1:]):
                out.append({'from': x['host'], 'to': y['host'], 'ts': y['first'], 'last': y['last'], 'how': 'source', 'account': '',
                            'source': ip, 'routine': False, 'count': y['count'], 'rule_id': y['rule_id']})
    out.sort(key=lambda k: (k['ts'], k['how'], k['to']))
    return out


def walk(root: str, start: float, links: list, with_routine: bool = False) -> tuple:
    """({host: when it was reached}, the links that reached them), forward in time from `root`."""
    reached, used, queue = {root: start}, [], [root]
    while queue and len(reached) < MAX_HOSTS:
        a = min(queue, key=lambda h: reached[h])
        queue.remove(a)
        for k in links:
            if k['from'] != a or (k['routine'] and not with_routine) or (k['last'] if with_routine else k['ts']) < reached[a] - EARLY:
                continue
            ts = max(k['ts'], reached[a])
            if k['to'] not in reached and len(reached) < MAX_HOSTS:
                reached[k['to']] = ts
                used.append(dict(k, ts=ts))
                queue.append(k['to'])
            elif k['to'] in reached and k['to'] != root and not any(u['from'] == a and u['to'] == k['to'] and u['how'] == k['how'] for u in used):
                used.append(dict(k, ts=ts))        # another way in: shown, but it does not move the time
    return reached, used


def assemble(root: str, reached: dict, used: list, data: dict) -> dict:
    """One path: its steps in time order, with the logins that connect them."""
    steps = [s for s in data['steps'] if s['host'] in reached and s['first'] >= reached[s['host']] - EARLY]
    entries = [r for r in data['logins'] if r['host'] in reached and r['odd'] and r['first'] >= reached[r['host']] - 4 * EARLY
               and ai_logins.is_public(r['source'], data.get('settings'))]
    own = {s['host'] for s in steps if strong(s)}
    # a host at the end of a way that has no step of its own says nothing
    ends = set(own) | {k['from'] for k in used if k['to'] in own} | {e['host'] for e in entries}
    grow = True
    while grow:
        grow = False
        for k in used:
            if k['to'] in ends and k['from'] not in ends:
                ends.add(k['from'])
                grow = True
    used = [k for k in used if k['to'] in ends and k['from'] in ends]
    hosts = sorted(ends, key=lambda h: (reached[h], h))
    rows = [dict(s, kind='alert', ts=s['first']) for s in steps if s['host'] in ends]
    rows += [{'kind': 'link', 'ts': k['ts'], 'last': k['last'], 'host': k['to'], 'from': k['from'], 'how': k['how'], 'account': k['account'],
              'source': k['source'], 'count': k['count'], 'routine': k['routine'], 'rule_id': k['rule_id'],
              'stage': 'Lateral Movement' if k['how'] != 'source' else ''} for k in used]
    rows += [{'kind': 'entry', 'ts': e['first'], 'last': e['last'], 'host': e['host'], 'account': e['account'], 'source': e['source'],
              'count': e['count'], 'stage': 'Initial Access'} for e in entries]
    rows.sort(key=lambda r: (r['ts'], {'entry': 0, 'link': 1, 'alert': 2}[r['kind']], r['host']))
    stages = [t for t in STAGES if any(r.get('stage') == t for r in rows)]
    return {'root': root, 'hosts': [{'name': h, 'reached': reached[h], 'steps': sum(1 for s in steps if s['host'] == h)} for h in hosts],
            'steps': rows[:MAX_STEPS], 'more': max(0, len(rows) - MAX_STEPS), 'stages': stages, 'outside': bool(entries),
            'first': min((r['ts'] for r in rows), default=0), 'last': max((r['last'] for r in rows), default=0),
            'level': max((s['level'] for s in steps), default=0), 'accounts': sorted({r['account'] for r in rows if r.get('account')})[:10],
            'score': score([s for s in steps if s['host'] in ends], len(own), bool(entries)), 'own': len(own)}


def keep(p: dict) -> bool:
    alerts = [s for s in p['steps'] if s['kind'] == 'alert' and strong(s)]
    if p['own'] >= 2:
        return True
    if p['outside']:
        return any(s['ts'] >= e['ts'] - EARLY for e in p['steps'] if e['kind'] == 'entry' for s in alerts if s['host'] == e['host'])
    return len({s['stage'] for s in alerts}) >= 3


def paths(data: dict) -> list:
    """The paths worth keeping, highest score first. A host that a path reached starts none of its own unless
    it had steps before it was reached."""
    links, out, covered = links_of(data), [], set()
    begins = {}
    for s in filter(strong, data['steps']):
        begins[s['host']] = min(begins.get(s['host'], s['first']), s['first'])
    for host, start in sorted(begins.items(), key=lambda x: (x[1], x[0])):
        if host in covered:
            continue
        reached, used = walk(host, start, links)
        p = assemble(host, reached, used, data)
        if keep(p):
            covered |= {h['name'] for h in p['hosts']}
            out.append(p)
    out.sort(key=lambda p: (-p['score'], p['first']))
    return out


# ---- reading the alerts --------------------------------------------------------------------------

def _range(field: str, a: float, b: float) -> dict:
    return {'range': {field: {'gt': ai_risk._iso(a), 'lte': ai_risk._iso(b)}}}


def _keys(agg) -> list:
    return [str(b['key']) for b in (agg or {}).get('buckets') or [] if str(b.get('key') or '').strip()]


def _steps(now: float, hours: int, settings: dict, known: int) -> tuple:
    """(steps, hosts with any alert at that level)."""
    t0 = now - hours * 3600
    window = _range('timestamp', t0, now)
    high = {'bool': {'filter': [{'range': {'rule.level': {'gte': MIN_LEVEL}}}], 'must_not': [{'terms': {'rule.groups': NOT_STEPS}}]}}
    names = _keys((ai_indexer.search(ALERTS, {'size': 0, 'query': {'bool': {'filter': [window, high]}}, 'aggs': {'n': {
        'terms': {'field': 'agent.name', 'size': MAX_AGENTS}}}}).get('aggregations') or {}).get('n'))
    sub = {'now': {'filter': window, 'aggs': dict(
        {'first': {'min': {'field': 'timestamp'}}, 'last': {'max': {'field': 'timestamp'}},
         'one': {'top_hits': {'size': 1, 'sort': [{'timestamp': 'desc'}], '_source': ['rule.description', 'rule.mitre.tactic', 'agent.id']}}},
        **{'s%d' % i: {'terms': {'field': f, 'size': 5}} for i, f in enumerate(SOURCES)},
        **{'a%d' % i: {'terms': {'field': f, 'size': 5}} for i, f in enumerate(ACCOUNTS)})},
        'lvl': {'max': {'field': 'rule.level'}},
        'day': {'filters': {'filters': {'d%d' % k: _range('timestamp', t0 - (k + 1) * 86400, t0 - k * 86400) for k in range(DAYS)}}}}
    out = []
    for i in range(0, len(names), CHUNK):
        part = names[i:i + CHUNK]
        d = ai_indexer.search(ALERTS, {
            'size': 0, 'query': {'bool': {'filter': [_range('timestamp', t0 - DAYS * 86400, now), high, {'terms': {'agent.name': part}}]}},
            'aggs': {'e': {'terms': {'field': 'agent.name', 'size': len(part)}, 'aggs': {'r': {'terms': {'field': 'rule.id', 'size': 150}, 'aggs': sub}}}}})
        for eb in ((d.get('aggregations') or {}).get('e') or {}).get('buckets') or []:
            for rb in (eb.get('r') or {}).get('buckets') or []:
                nw = rb.get('now') or {}
                n = int(nw.get('doc_count') or 0)
                if not n:
                    continue
                days = (rb.get('day') or {}).get('buckets') or {}
                counts = [int((days.get('d%d' % k) or {}).get('doc_count') or 0) for k in range(DAYS)]
                if routine(n, counts, known, hours / 24.0):
                    continue
                src = (((nw.get('one') or {}).get('hits') or {}).get('hits') or [{}])[0].get('_source') or {}
                rule = src.get('rule') or {}
                tactic = (rule.get('mitre') or {}).get('tactic') or []
                tactic = [tactic] if isinstance(tactic, str) else list(tactic)
                level = int((rb.get('lvl') or {}).get('value') or 0)
                if not stage_of(tactic):
                    continue
                accounts = list(dict.fromkeys(a for a in (ai_cases._norm_account(k) for j in range(len(ACCOUNTS)) for k in _keys(nw.get('a%d' % j))) if a))
                out.append({'host': str(eb['key']), 'agent_id': str((src.get('agent') or {}).get('id') or ''), 'rule_id': str(rb['key']),
                            'description': str(rule.get('description') or '')[:200], 'level': level, 'stage': stage_of(tactic), 'tactics': tactic[:6],
                            'first': ai_risk._epoch(nw.get('first')) or t0, 'last': ai_risk._epoch(nw.get('last')) or now, 'count': n,
                            'sources': list(dict.fromkeys(k for j in range(len(SOURCES)) for k in _keys(nw.get('s%d' % j)) if k not in ai_logins.LOCAL)),
                            'accounts': accounts, 'new': known >= ai_risk.MIN_BASELINE and not any(counts[:known])})
    wide = {}
    for s in out:
        wide.setdefault(s['rule_id'], set()).add(s['host'])
    out = [s for s in out if len(wide[s['rule_id']]) < max(4, len(names) // 4)]
    closed = ai_store.incident_states()
    out = [s for s in out if (s['rule_id'], s['agent_id']) not in closed]
    ai_known.apply(settings, out, [window, high], lambda q: ai_indexer.count(ALERTS, q))
    return [s for s in out if not s.pop('suppressed', None)], names


def _logins(now: float, hours: int) -> list:
    """Every way somebody logged in during the window: host, source, account, and whether it is a usual one."""
    lay, t0, out = ai_logins.layout(), now - hours * 3600, {}
    window = _range(lay.time, t0, now)
    for user, ip in lay.accounts:
        some = ai_logins.from_somewhere(lay, ip)
        names = _keys((ai_indexer.search(lay.index, {'size': 0, 'query': {'bool': {'filter': [window, some]}}, 'aggs': {'n': {
            'terms': {'field': lay.host, 'size': MAX_AGENTS}}}}).get('aggregations') or {}).get('n'))
        leaf = {'now': {'filter': window, 'aggs': {'c': {'terms': {'field': lay.country, 'size': 1}}, 'first': {'min': {'field': lay.time}}, 'last': {'max': {'field': lay.time}}}},
                'old': {'filter': _range(lay.time, t0 - DAYS * 86400, t0), 'aggs': {'d': {'date_histogram': {
                    'field': lay.time, 'fixed_interval': '1d', 'min_doc_count': 1}}}}}
        for i in range(0, len(names), CHUNK):
            part = names[i:i + CHUNK]
            d = ai_indexer.search(lay.index, {
                'size': 0, 'query': {'bool': {'filter': [_range(lay.time, t0 - DAYS * 86400, now), some, {'terms': {lay.host: part}}]}},
                'aggs': {'h': {'terms': {'field': lay.host, 'size': len(part)}, 'aggs': {'s': {'terms': {'field': ip, 'size': 60}, 'aggs': {
                    'u': {'terms': {'field': user, 'size': 10}, 'aggs': leaf}}}}}}})
            for hb in ((d.get('aggregations') or {}).get('h') or {}).get('buckets') or []:
                for sb in (hb.get('s') or {}).get('buckets') or []:
                    for ub in (sb.get('u') or {}).get('buckets') or []:
                        nw, who = ub.get('now') or {}, ai_cases._norm_account(ub.get('key'))
                        if not nw.get('doc_count') or not who:
                            continue
                        used = len(((ub.get('old') or {}).get('d') or {}).get('buckets') or [])
                        row = {'host': str(hb['key']), 'source': str(sb['key']).replace('::ffff:', ''), 'account': who, 'count': int(nw['doc_count']),
                               'first': ai_risk._epoch(nw.get('first')) or t0, 'last': ai_risk._epoch(nw.get('last')) or now, 'days': used,
                               'country': (_keys(nw.get('c')) or [''])[0], 'routine': used >= ROUTE_DAYS}
                        key = (row['host'], row['source'], who)
                        if key not in out or out[key]['count'] < row['count']:
                            out[key] = row
    rows = list(out.values())
    for r in rows:
        r['odd'] = False
    return rows


def _odd(logins: list, now: float, hours: int) -> None:
    """Marks the logins from outside that are unusual for the account: from a country it was never seen in, or
    the first one from outside at all. A new address alone is none: phones change theirs every day."""
    lay, t0 = ai_logins.layout(), now - hours * 3600
    outside = [r for r in logins if ai_logins.is_public(r['source']) and not r['routine']]
    if not outside:
        return
    for user, ip in lay.accounts:
        d = ai_indexer.search(lay.index, {
            'size': 0, 'query': {'bool': {'filter': [_range(lay.time, t0 - DAYS * 86400, t0), ai_logins.from_somewhere(lay, ip)]}},
            'aggs': {'u': {'terms': {'field': user, 'size': 2000}, 'aggs': {'c': {'terms': {'field': lay.country, 'size': 50}},
                                                                            's': {'terms': {'field': ip, 'size': 50}}}}}})
        for b in ((d.get('aggregations') or {}).get('u') or {}).get('buckets') or []:
            who = ai_cases._norm_account(b.get('key'))
            for r in outside:
                if r['account'] == who:
                    r.setdefault('seen', set()).update(_keys(b.get('c')) if r['country'] else [])
                    r['before'] = r.get('before') or any(ai_logins.is_public(x) for x in _keys(b.get('s')))
    for r in outside:
        seen, before = r.pop('seen', set()), r.pop('before', False)
        r['odd'] = not before or bool(r['country'] and seen and r['country'] not in seen)


def collect(settings: dict | None = None, now: float | None = None, hours: int = HOURS) -> dict:
    settings, now = settings or ai_store.load_settings(), now or time.time()
    first = ai_indexer._when(ai_indexer.oldest_alert())
    known = 0 if not first else max(0, min(DAYS, int((now - hours * 3600 - first.timestamp()) // 86400)))
    steps, hosts = _steps(now, hours, settings, known)
    logins = _logins(now, hours)
    if known < ai_risk.MIN_BASELINE:        # nothing is known to be usual yet: no way is called unusual
        for r in logins:
            r['routine'] = True
    else:
        _odd(logins, now, hours)
    return {'steps': steps, 'logins': logins, 'addresses': ai_logins.host_addresses(), 'hosts': hosts, 'settings': settings,
            'known_days': known, 'now': now, 'hours': hours}


def trace(kind: str, value: str, hours: int = HOURS, settings: dict | None = None, now: float | None = None) -> dict:
    """Where an address, an account or a host went in the window: every login from there on, usual or not, and
    the unusual alerts on the hosts it reached."""
    value = str(value or '').strip()
    if kind not in ('address', 'account', 'host') or not value or len(value) > 200:
        raise ChainError('Give an address, an account or a host')
    if hours not in (24, 48, 72, 168):
        raise ChainError('Hours: 24, 48, 72 or 168')
    data = collect(settings, now, hours)
    links = links_of(data)
    t0 = data['now'] - hours * 3600
    if kind == 'address' and value in data['addresses']:
        kind, value = 'host', data['addresses'][value]
    if kind == 'host':
        name = next((h for h in set(data['addresses'].values()) | set(data['hosts']) | {r['host'] for r in data['logins']} if h.lower() == value.lower()), None)
        if not name:
            raise ChainError('No agent of that name had a login or an alert in this time')
        seeds = [(name, t0)]
    else:
        want = ai_cases._norm_account(value) if kind == 'account' else value
        rows = [r for r in data['logins'] if r['account' if kind == 'account' else 'source'] == want]
        rows += [{'host': s['host'], 'first': s['first']} for s in data['steps'] if want in s['accounts' if kind == 'account' else 'sources']]
        if kind == 'account':
            links = [k for k in links if k['account'] in ('', want)]
        begin = {}
        for r in rows:
            begin[r['host']] = min(begin.get(r['host'], r['first']), r['first'])
        seeds = sorted(begin.items(), key=lambda x: x[1])[:MAX_HOSTS]
    out = []
    covered = set()
    for host, start in seeds:
        if host in covered:
            continue
        reached, used = walk(host, start, links, with_routine=True)
        p = assemble(host, reached, used, data)
        names = {h['name'] for h in p['hosts']}
        for k in used:                          # a trace also shows where it went without leaving an alert
            for h in (k['from'], k['to']):
                if h not in names:
                    names.add(h)
                    p['hosts'].append({'name': h, 'reached': reached[h], 'steps': 0})
        shown = {(s['from'], s['host'], s['how']) for s in p['steps'] if s['kind'] == 'link'}
        p['steps'] += [{'kind': 'link', 'ts': k['ts'], 'last': k['last'], 'host': k['to'], 'from': k['from'], 'how': k['how'], 'account': k['account'],
                        'source': k['source'], 'count': k['count'], 'routine': k['routine'], 'rule_id': k['rule_id'], 'stage': ''}
                       for k in used if (k['from'], k['to'], k['how']) not in shown]
        have = {(s['host'], s.get('source'), s.get('account')) for s in p['steps'] if s['kind'] in ('entry', 'link')}
        p['steps'] += [{'kind': 'entry', 'ts': r['first'], 'last': r['last'], 'host': r['host'], 'account': r['account'], 'source': r['source'],
                        'count': r['count'], 'routine': r['routine'], 'stage': ''}
                       for r in data['logins'] if kind != 'host' and r['host'] in names and (r['host'], r['source'], r['account']) not in have
                       and r['account' if kind == 'account' else 'source'] == want]
        p['steps'] = sorted(p['steps'], key=lambda s: s['ts'])[:MAX_STEPS * 2]
        if not p['hosts']:
            p['hosts'] = [{'name': host, 'reached': start, 'steps': 0}]
        p['hosts'].sort(key=lambda h: (h['reached'], h['name']))
        p['first'] = min((s['ts'] for s in p['steps']), default=start)
        p['last'] = max((s['last'] for s in p['steps']), default=start)
        covered |= {h['name'] for h in p['hosts']}
        out.append(p)
    return {'kind': kind, 'value': value, 'hours': hours, 'paths': [p for p in out if p['steps']], 'known_days': data['known_days']}


# ---- keeping it ----------------------------------------------------------------------------------

def _tables() -> None:
    ai_store.ensure('CREATE TABLE IF NOT EXISTS chain (id INTEGER PRIMARY KEY AUTOINCREMENT, created REAL, updated REAL, root TEXT, first REAL, '
                    'last REAL, score REAL, data TEXT, dismissed REAL, by TEXT, reason TEXT)',
                    'CREATE TABLE IF NOT EXISTS chain_meta (k TEXT PRIMARY KEY, v TEXT)')


def _same(p: dict, old: dict) -> bool:
    """Is it the path stored before, seen again? The same first host or half of the hosts, overlapping in time."""
    if p['first'] > old['last'] + EARLY or p['last'] < old['first'] - EARLY:
        return False
    a, b = {h['name'] for h in p['hosts']}, {h['name'] for h in old['data']['hosts']}
    return p['root'] == old['root'] or len(a & b) * 2 >= max(len(a), len(b))


def refresh(settings: dict | None = None, now: float | None = None) -> dict:
    """Computes the paths and stores them; one seen before keeps its number. A path somebody set aside comes
    back when it grew by a host or a stage after that."""
    if not ai_indexer.load_conn():
        raise ChainError('No indexer connection: set it up in the AI settings')
    now = now or time.time()
    data = collect(settings, now)
    found = paths(data)
    _tables()
    stored, new_ids = _stored(), []
    with ai_store._lock:
        con = ai_store._db()
        try:
            for p in found:
                old = next((o for o in stored if _same(p, o)), None)
                text = json.dumps(p, ensure_ascii=False)
                if old:
                    stored.remove(old)
                    grew = len(p['hosts']) > len(old['data']['hosts']) or len(p['stages']) > len(old['data']['stages'])
                    con.execute('UPDATE chain SET updated=?, root=?, first=?, last=?, score=?, data=? WHERE id=?',
                                (now, p['root'], min(p['first'], old['first']), p['last'], p['score'], text, old['id']))
                    if old['dismissed'] and grew:
                        con.execute('UPDATE chain SET dismissed=NULL WHERE id=?', (old['id'],))
                        new_ids.append(old['id'])
                else:
                    cur = con.execute('INSERT INTO chain (created, updated, root, first, last, score, data) VALUES (?,?,?,?,?,?,?)',
                                      (now, now, p['root'], p['first'], p['last'], p['score'], text))
                    new_ids.append(cur.lastrowid)
            con.execute('DELETE FROM chain WHERE updated < ?', (now - KEEP_DAYS * 86400,))
            for k, v in (('refreshed', now), ('known_days', data['known_days'])):
                con.execute('INSERT OR REPLACE INTO chain_meta VALUES (?,?)', (k, json.dumps(v)))
            con.commit()
        finally:
            con.close()
    return {'paths': len(found), 'new_ids': new_ids}


def _stored() -> list:
    _tables()
    keys = ('id', 'created', 'updated', 'root', 'first', 'last', 'score', 'data', 'dismissed', 'by', 'reason')
    out = [dict(zip(keys, r)) for r in ai_store._read('SELECT %s FROM chain ORDER BY score DESC, id DESC' % ', '.join(keys), ())]
    for r in out:
        r['data'] = json.loads(r['data'])
    return out


def _meta(k: str, default):
    _tables()
    r = ai_store._read('SELECT v FROM chain_meta WHERE k=?', (k,))
    return json.loads(r[0][0]) if r else default


def refreshed() -> float:
    return float(_meta('refreshed', 0.0))


def stale(max_age: float) -> bool:
    return time.time() - refreshed() > max_age


def view() -> dict:
    at = refreshed()
    rows = [dict(r['data'], id=r['id'], created=r['created'], score=r['score'], band=ai_risk.band(r['score']), current=r['updated'] == at,
                 first=r['first'], dismissed=r['dismissed'], by=r['by'] or '', reason=r['reason'] or '') for r in _stored()]
    known = _meta('known_days', None)
    live = [r for r in rows if r['current'] and not r['dismissed']]
    return {'refreshed': at, 'rows': rows, 'hours': HOURS, 'known_days': known, 'learning': known is not None and known < ai_risk.MIN_BASELINE,
            'counts': {'now': len(live), 'high': sum(1 for r in live if r['score'] >= 60), 'hosts': len({h['name'] for r in live for h in r['hosts']}),
                       'outside': sum(1 for r in live if r['outside'])}}


def get(cid: int) -> dict | None:
    return next((r for r in view()['rows'] if r['id'] == int(cid)), None)


def dismiss(cid: int, on: bool, by: str, reason: str = '') -> None:
    if not get(cid):
        raise ChainError('Not found')
    ai_store._write('UPDATE chain SET dismissed=?, by=?, reason=? WHERE id=?', (time.time() if on else None, by, reason[:300], int(cid)))


def text_of(p: dict) -> str:
    """The path in words: the first note of a case, or what the model gets to read."""
    when = lambda t: time.strftime('%m-%d %H:%M', time.localtime(t))     # noqa: E731
    lines = ['Hosts, in the order they were reached: %s' % ' -> '.join(h['name'] for h in p['hosts'])]
    for s in p['steps'][:40]:
        if s['kind'] == 'alert':
            lines.append('%s %s: rule %s L%s x%s [%s] %s' % (when(s['ts']), s['host'], s['rule_id'], s['level'], s['count'], s['stage'] or '-', s['description'][:140]))
        elif s['kind'] == 'entry':
            lines.append('%s %s: login of %s from outside (%s)' % (when(s['ts']), s['host'], s['account'], s['source']))
        else:
            lines.append('%s %s -> %s: %s%s (%s)' % (when(s['ts']), s['from'], s['host'], {'login': 'login of ', 'alert': 'alert caused from there, account ',
                                                     'source': 'same outside source'}[s['how']], s['account'] or ('' if s['how'] == 'source' else '-'), s['source']))
    if len(p['steps']) > 40 or p.get('more'):
        lines.append('... and %d more' % (len(p['steps']) - 40 + p.get('more', 0)))
    return '\n'.join(lines)
