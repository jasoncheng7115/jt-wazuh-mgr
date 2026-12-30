# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Jason Cheng (Jason Tools)
"""Unusual behaviour (UEBA): accounts and internal addresses that do something they did not do before.

No model takes part. The last 24 hours are compared with the DAYS before them, for each account and for
each internal address people log in from:

    accounts    new_country, new_network, new_source (an address inside the site), new_host, many_hosts,
                odd_hour, returned (no login in all the days before), many_failures, new_program (sudo),
                many_files (confidential files read over a week, a few at a time)
    addresses   new_account (an account never used from there), many_hosts

What counts as a login is in ai_logins (alerts on Wazuh 4.x, decoded events on 5.x). Every finding carries what was seen now, what is usual, when,
and a query that shows its alerts. Each one has a chance p of mattering (WEIGHT); the score of an account is
1 - (1-p1)(1-p2)..., moved by the importance an administrator gave it. The findings of one entity are
different observations, so unlike the risk score they add up in full: a new country at an unusual hour on a
new host says more than each alone.

Nothing is claimed that the data cannot carry: with fewer than MIN_DAYS of earlier alerts nothing is
"new", an account needs ACTIVE_DAYS days of logins before its hours or hosts mean anything, and a value is
only new when the indexer was asked for exactly that value (term lists of busy accounts are cut).

A person may mark a finding as normal for some days (a monthly job is new every month).
"""
from __future__ import annotations

import ipaddress
import json
import time

from . import ai_cases, ai_indexer, ai_logins, ai_risk, ai_store, ai_v5
from .ai_logins import any_of, is_internal, is_public, quoted

DAYS = 14                       # days before the last 24 hours that habits are learnt from
MIN_DAYS = 5                    # fewer days with alerts than this: nothing is called new
ACTIVE_DAYS = 5                 # an account needs logins on so many earlier days before its hours mean anything
NEAR = 2                        # hours next to a usual hour are usual too
MAX_ACCOUNTS = 400
MAX_ADDRESSES = 300
CHUNK = 20
VALUES = 400                    # earlier values read per entity; a longer list is asked for value by value
KEEP_DAYS = 30
SHOWN = 12                      # values named in one finding
WEIGHT = {'new_country': 0.55, 'many_hosts': 0.45, 'many_files': 0.40, 'many_failures': 0.30, 'returned': 0.30, 'odd_hour': 0.25,
          'new_source': 0.25, 'new_account': 0.25, 'new_host': 0.20, 'new_network': 0.12, 'new_program': 0.12}
CODES = tuple(WEIGHT)
ONE = ('many_hosts', 'many_failures', 'many_files', 'odd_hour', 'returned')      # one observation, however many values it names
MORE = 0.10                     # each further value of the same finding adds this share, up to twice the weight


# Copying a folder slowly stays under the rules of jt-file-access, which count reads within two minutes. Here the
# different files of a week count: many, on several days, and far more than in the week before.
FILES_WEEK = 60                 # fewer different files in seven days are never a finding
FILES_FACTOR = 3.0
FILES_DAYS = 3                  # days of the week with reads
READ_RULES = ('133800', '133803', '133804', '133805', '133806', '133814', '133820', '133824', '133825', '133826', '133827', '133828')
READS = {4: ('wazuh-alerts-*', 'rule.id', '', (('data.audit.auid', 'data.audit.file.name'), ('data.win.eventdata.subjectUserName', 'data.win.eventdata.objectName'))),
         5: (ai_v5.FINDINGS_5, 'wazuh.rule.tags', 'jt.rule.', (('user.name', 'file.path'),))}
NOBODY = ('', '-', '-1', '4294967295', 'unset')     # what auditd writes for a program nobody logged in to start


class BehaviorError(Exception):
    pass


# ---- the comparisons (no I/O) --------------------------------------------------------------------

def network_of(ip: str) -> str:
    """What stands for a public address: mobile phones and home lines change theirs every day."""
    try:
        a = ipaddress.ip_address(str(ip).strip())
    except ValueError:
        return ''
    return str(ipaddress.ip_network((a, 16 if a.version == 4 else 32), strict=False))


def program_of(command: str) -> str:
    """The program a sudo command runs: the name without its path and arguments."""
    words = str(command or '').split()
    while words and (words[0].startswith('-') or '=' in words[0].split('/')[0] or words[0] in ('env', '/usr/bin/env', 'nice', 'ionice', 'nohup')):
        words = words[1:]
    return words[0].rstrip(';').rsplit('/', 1)[-1][:80] if words else ''


def odd_hours(now_hours: dict, before_hours: dict, active_days: int) -> list:
    """The hours (0-23, local time) with logins now that no earlier day had, not even NEAR hours away. Accounts
    that are active round the clock, or on few days, have no usual hours."""
    if active_days < ACTIVE_DAYS or len(before_hours) > 14 or not before_hours:
        return []
    return sorted(h for h in now_hours if not any((h + d) % 24 in before_hours for d in range(-NEAR, NEAR + 1)))


def too_many(today: int, days: list, least: int, factor: float = 1.0) -> bool:
    """Is today's number out of the range of the days before? `days` = the earlier days that had any."""
    top = max(days, default=0)
    return today >= least and today > top * factor and today - top >= max(2, least // 2)


def weight_of(code: str, count: int) -> float:
    if code in ONE:
        return WEIGHT[code]
    return min(WEIGHT[code] * (1 + MORE * max(0, count - 1)), WEIGHT[code] * 2, 0.9)


def score(findings: list, odds: float = 1.0) -> float:
    left = 1.0
    for f in findings:
        left *= 1.0 - weight_of(f['code'], f['count'])
    s = 1.0 - left
    return round(100.0 * odds * s / ((1.0 - s) + odds * s), 1) if s > 0 else 0.0


def finding(code: str, values: list, first, last, usual='', query: str = '') -> dict:
    vals = [str(v)[:200] for v in values]
    return {'code': code, 'values': vals[:SHOWN], 'count': len(vals), 'usual': usual, 'first': first, 'last': last, 'query': query}


# ---- reading the alerts --------------------------------------------------------------------------

def _range(a: float, b: float) -> dict:
    return {'range': {ai_logins.layout().time: {'gt': ai_risk._iso(a), 'lte': ai_risk._iso(b)}}}


def _window(now: float) -> dict:
    return _range(now - (DAYS + 1) * 86400, now)


def _times() -> dict:
    t = ai_logins.layout().time
    return {'first': {'min': {'field': t}}, 'last': {'max': {'field': t}}}


def _names(field: str, clause: dict, now: float, size: int) -> list:
    """Who did it in the last 24 hours, most alerts first."""
    d = ai_indexer.search(ai_logins.layout().index, {'size': 0, 'query': {'bool': {'filter': [_range(now - 86400, now), clause]}},
                                   'aggs': {'n': {'terms': {'field': field, 'size': size}}}})
    return [str(b['key']) for b in ((d.get('aggregations') or {}).get('n') or {}).get('buckets') or [] if str(b.get('key') or '').strip()]


def _read(field: str, clause: dict, names: list, dims: dict, now: float, hours: bool = False, per_day: str = '') -> dict:
    """{name: {'now': {dim: {value: {n, first, last}}}, 'before': {dim: {value: n}}, 'cut': {dims whose earlier
    values are not all listed}, 'days': [alerts per earlier day], 'wide': [distinct per_day per earlier day],
    'hours_now', 'hours_before', 'total', 'first', 'last'}} for these names."""
    recent, before = _range(now - 86400, now), _range(now - (DAYS + 1) * 86400, now - 86400)
    out = {}
    aggs = {'now': {'filter': recent, 'aggs': dict({'d_' + d: {'terms': {'field': f, 'size': 100}, 'aggs': _times()} for d, f in dims.items()}, **_times())},
            'before': {'filter': before, 'aggs': {'d_' + d: {'terms': {'field': f, 'size': VALUES}} for d, f in dims.items()}},
            'day': {'filters': {'filters': {'d%d' % k: _range(now - (k + 1) * 86400, now - k * 86400) for k in range(DAYS + 1)}}}}
    if per_day:
        aggs['day']['aggs'] = {'w': {'cardinality': {'field': per_day}}}
    if hours:
        aggs['h'] = {'date_histogram': {'field': ai_logins.layout().time, 'fixed_interval': '1h', 'min_doc_count': 1}}
    for i in range(0, len(names), CHUNK):
        part = names[i:i + CHUNK]
        d = ai_indexer.search(ai_logins.layout().index, {
            'size': 0, 'query': {'bool': {'filter': [_window(now), clause, {'terms': {field: part}}]}},
            'aggs': {'e': {'terms': {'field': field, 'size': len(part)}, 'aggs': aggs}}})
        for b in ((d.get('aggregations') or {}).get('e') or {}).get('buckets') or []:
            nw, bf = b.get('now') or {}, b.get('before') or {}
            e = {'now': {}, 'before': {}, 'cut': set(), 'total': int(nw.get('doc_count') or 0), 'earlier': int(bf.get('doc_count') or 0),
                 'first': ai_risk._epoch(nw.get('first')), 'last': ai_risk._epoch(nw.get('last')), 'hours_now': {}, 'hours_before': {}}
            for dim in dims:
                e['now'][dim] = {str(x['key']): {'n': int(x['doc_count']), 'first': ai_risk._epoch(x.get('first')), 'last': ai_risk._epoch(x.get('last'))}
                                 for x in (nw.get('d_' + dim) or {}).get('buckets') or []}
                a = bf.get('d_' + dim) or {}
                e['before'][dim] = {str(x['key']): int(x['doc_count']) for x in a.get('buckets') or []}
                if a.get('sum_other_doc_count'):
                    e['cut'].add(dim)
            days = (b.get('day') or {}).get('buckets') or {}
            cells = [days.get('d%d' % k) or {} for k in range(DAYS + 1)]
            e['days'] = [int(c.get('doc_count') or 0) for c in cells]
            e['wide'] = [int((c.get('w') or {}).get('value') or 0) for c in cells]
            edge = now - 86400
            for x in (b.get('h') or {}).get('buckets') or []:
                t = float(x['key']) / 1000.0
                hour = time.localtime(t).tm_hour
                if t + 3600 > edge:
                    e['hours_now'].setdefault(hour, []).append(t)
                if t < edge - 3600:
                    e['hours_before'][hour] = e['hours_before'].get(hour, 0) + 1
            out[str(b['key'])] = e
    return out


def _unseen(e: dict, dim: str, field: str, clause: dict, who: dict, now: float) -> list:
    """The values of `dim` seen now and never before. When the list of earlier values was cut, the indexer
    is asked which of these it knows: one question, however many values (a busy account on a large site has
    hundreds, and one question each took minutes)."""
    fresh = [v for v in e['now'][dim] if v not in e['before'][dim]]
    if dim not in e['cut'] or not fresh:
        return fresh
    before = _range(now - (DAYS + 1) * 86400, now - 86400)
    d = ai_indexer.search(ai_logins.layout().index, {'size': 0, 'query': {'bool': {'filter': [before, clause, who, {'terms': {field: fresh}}]}},
                                                     'aggs': {'v': {'terms': {'field': field, 'size': len(fresh), 'include': fresh}}}})
    known = {str(b['key']) for b in ((d.get('aggregations') or {}).get('v') or {}).get('buckets') or []}
    return [v for v in fresh if v not in known]


def _span(e: dict, dim: str, values: list) -> tuple:
    rows = [e['now'][dim][v] for v in values if v in e['now'][dim]]
    return (min((r['first'] for r in rows if r['first']), default=e['first']),
            max((r['last'] for r in rows if r['last']), default=e['last']))


def _account_findings(raw: str, field: str, ip_field: str, e: dict, now: float, settings: dict) -> list:
    lay = ai_logins.layout()
    out, who, login = [], {'term': {field: raw}}, ai_logins.from_somewhere(lay, ip_field)
    base = '%s AND _exists_:%s AND %s:%s' % (lay.success_q, ip_field, field, quoted(raw))
    active = sum(1 for c in e['days'][1:] if c)
    if not active:          # everything it did is new: one finding says so
        return [finding('returned', sorted(e['now']['host']), e['first'], e['last'], '', base)]

    def add(code, dim, dim_field, values, usual=''):
        if values:
            a, b = _span(e, dim, values)
            out.append(finding(code, values, a, b, usual, '%s AND %s:%s' % (base, dim_field, any_of(values[:SHOWN]))))

    add('new_country', 'country', lay.country, _unseen(e, 'country', lay.country, login, who, now), ', '.join(sorted(e['before']['country'])[:4]))
    fresh = _unseen(e, 'src', ip_field, login, who, now)
    add('new_source', 'src', ip_field, [v for v in fresh if is_internal(v, settings)],
        ', '.join([k for k in e['before']['src'] if is_internal(k, settings)][:4]))
    nets = {network_of(k) for k in e['before']['src'] if is_public(k, settings)}
    # addresses of a network already used say nothing; without a country the network is all there is
    if not any(f['code'] == 'new_country' for f in out) and 'src' not in e['cut']:
        add('new_network', 'src', ip_field, [v for v in fresh if is_public(v, settings) and network_of(v) not in nets], ', '.join(sorted(nets)[:4]))
    if active >= 2:
        wide = [w for w in e['wide'][1:] if w]
        if too_many(e['wide'][0], wide, 5, 1.5):
            add('many_hosts', 'host', lay.host, sorted(e['now']['host']), str(max(wide)))
        else:
            add('new_host', 'host', lay.host, _unseen(e, 'host', lay.host, login, who, now), ', '.join(list(e['before']['host'])[:4]))
    odd = odd_hours(e['hours_now'], e['hours_before'], active)
    if odd:
        ts = [t for h in odd for t in e['hours_now'][h]]
        out.append(finding('odd_hour', ['%02d:00' % h for h in odd], min(ts), max(ts) + 3599, hour_ranges(e['hours_before']), base))
    return out


def hour_ranges(hours) -> str:
    """{8, 9, 10, 14} -> '08:00-10:59, 14:00-14:59': the hours of the day, runs drawn together (also over midnight)."""
    have = sorted(set(hours))
    if len(have) == 24:
        return '00:00-23:59'
    runs = []
    for h in have:
        if runs and runs[-1][1] == h - 1:
            runs[-1][1] = h
        else:
            runs.append([h, h])
    if len(runs) > 1 and runs[0][0] == 0 and runs[-1][1] == 23:
        runs[0][0] = runs.pop()[0]
    return ', '.join('%02d:00-%02d:59' % (a, b) for a, b in runs)


def _logins(now: float, settings: dict, out: dict) -> None:
    lay = ai_logins.layout()
    for field, ip_field in lay.accounts:
        login = ai_logins.from_somewhere(lay, ip_field)
        dims = {'host': lay.host, 'src': ip_field, 'country': lay.country}
        names = [n for n in _names(field, login, now, MAX_ACCOUNTS) if ai_cases._norm_account(n)]
        for raw, e in _read(field, login, names, dims, now, hours=True, per_day=lay.host).items():
            _put(out, 'account', ai_cases._norm_account(raw), _account_findings(raw, field, ip_field, e, now, settings))


def _failures(now: float, out: dict) -> None:
    lay = ai_logins.layout()
    for field, ip_field in lay.accounts:
        names = [n for n in _names(field, lay.failure, now, MAX_ACCOUNTS) if ai_cases._norm_account(n)]
        for raw, e in _read(field, lay.failure, names, {'src': ip_field}, now).items():
            if too_many(e['days'][0], [c for c in e['days'][1:] if c], 10, 3.0):
                f = finding('many_failures', [str(e['days'][0])], e['first'], e['last'], str(max(e['days'][1:], default=0)),
                            '%s AND %s:%s' % (lay.failure_q, field, quoted(raw)))
                _put(out, 'account', ai_cases._norm_account(raw), [f])


def _programs(now: float, out: dict) -> None:
    lay = ai_logins.layout()
    names = [n for n in _names(lay.sudo_user, lay.sudo, now, MAX_ACCOUNTS) if ai_cases._norm_account(n)]
    for raw, e in _read(lay.sudo_user, lay.sudo, names, {'cmd': lay.command}, now).items():
        if sum(1 for c in e['days'][1:] if c) < ACTIVE_DAYS or 'cmd' in e['cut']:
            continue            # too few days, or too many different commands to know which are new
        known = {program_of(c) for c in e['before']['cmd']} - {''}
        fresh = {}
        for c in e['now']['cmd']:
            if program_of(c) and program_of(c) not in known:
                fresh.setdefault(program_of(c), []).append(c)
        if fresh:
            cmds = [c for v in fresh.values() for c in v]
            a, b = _span(e, 'cmd', cmds)
            _put(out, 'account', ai_cases._norm_account(raw), [finding(
                'new_program', sorted(fresh), a, b, ', '.join(sorted(known)[:4]),
                '%s AND %s:%s AND %s:%s' % (lay.sudo_q, lay.sudo_user, quoted(raw), lay.command, any_of(cmds[:SHOWN])))])


def _addresses(now: float, settings: dict, out: dict) -> None:
    """Internal addresses that people log in from: an account never used there, or far more hosts than usual."""
    lay = ai_logins.layout()
    for user_field, field in lay.accounts:
        login = ai_logins.from_somewhere(lay, field)
        names = [n for n in _names(field, login, now, MAX_ADDRESSES) if is_internal(n, settings)]
        for ip, e in _read(field, login, names, {'account': user_field, 'host': lay.host}, now, per_day=lay.host).items():
            if sum(1 for c in e['days'][1:] if c) < ACTIVE_DAYS:
                continue        # an address nobody used before is what new_source says about the account
            base, found = '%s AND %s:%s' % (lay.success_q, field, quoted(ip)), []
            new = [a for a in _unseen(e, 'account', user_field, login, {'term': {field: ip}}, now) if ai_cases._norm_account(a)]
            if new:
                a, b = _span(e, 'account', new)
                found.append(finding('new_account', new, a, b, ', '.join(list(e['before']['account'])[:4]),
                                     '%s AND %s:%s' % (base, user_field, any_of(new[:SHOWN]))))
            wide = [w for w in e['wide'][1:] if w]
            if too_many(e['wide'][0], wide, 5, 1.5):
                found.append(finding('many_hosts', sorted(e['now']['host']), e['first'], e['last'], str(max(wide)), base))
            _put(out, 'address', ip, found)


def _files(now: float, out: dict) -> None:
    """Accounts that read far more different confidential files in seven days than in the seven before."""
    lay = ai_logins.layout()
    index, rule, prefix, fields = READS[lay.major]
    ids = [prefix + i for i in READ_RULES]
    clause, week = {'terms': {rule: ids}}, _range(now - 7 * 86400, now)
    for user, path in fields:
        seen = {'files': {'cardinality': {'field': path}}}
        d = ai_indexer.search(index, {
            'size': 0, 'query': {'bool': {'filter': [_range(now - 14 * 86400, now), clause, {'exists': {'field': path}}]}},
            'aggs': {'h': {'terms': {'field': lay.host, 'size': 200}, 'aggs': {'u': {'terms': {'field': user, 'size': MAX_ACCOUNTS}, 'aggs': {
                'day': {'filter': _range(now - 86400, now)}, 'week': {'filter': week, 'aggs': dict(seen, **_times())},
                'before': {'filter': _range(now - 14 * 86400, now - 7 * 86400), 'aggs': seen},
                'days': {'filters': {'filters': {'d%d' % k: _range(now - (k + 1) * 86400, now - k * 86400) for k in range(7)}}}}}}}}})
        for h in ((d.get('aggregations') or {}).get('h') or {}).get('buckets') or []:
            for u in (h.get('u') or {}).get('buckets') or []:
                name, w = str(u['key']).strip(), u.get('week') or {}
                n, before = (int(((x or {}).get('files') or {}).get('value') or 0) for x in (w, u.get('before')))
                days = sum(1 for b in ((u.get('days') or {}).get('buckets') or {}).values() if b.get('doc_count'))
                if name.lower() in NOBODY or not (u.get('day') or {}).get('doc_count') or days < FILES_DAYS or n < FILES_WEEK or n <= before * FILES_FACTOR:
                    continue
                # a bare login uid (4.x on Linux) means something on its own host only
                who = 'uid %s (%s)' % (name, h['key']) if name.isdigit() else ai_cases._norm_account(name)
                _put(out, 'account', who, [finding('many_files', [str(n)], ai_risk._epoch(w.get('first')), ai_risk._epoch(w.get('last')), str(before),
                                                   '%s:%s AND %s:%s AND %s:%s' % (rule, any_of(ids), user, quoted(name), lay.host, quoted(h['key'])))])


def _put(out: dict, kind: str, name: str, findings: list) -> None:
    """One finding per code; a second one (the account under another spelling or field) is merged."""
    if not name:
        return
    have = out.setdefault((kind, name), {})
    for f in findings:
        old = have.get(f['code'])
        if old and f['code'] == 'many_failures':
            f = dict(f, values=[str(int(old['values'][0]) + int(f['values'][0]))])
        elif old and f['code'] == 'many_files':          # the same account on two hosts: the larger one, both in the query
            a, b = sorted((old, f), key=lambda x: -int(x['values'][0]))
            f = dict(a, query='(%s) OR (%s)' % (old['query'], f['query']))
        elif old:
            vals = list(dict.fromkeys(old['values'] + f['values']))
            f = dict(f, values=vals[:SHOWN], count=max(len(vals), old['count'], f['count']),
                     first=min(old['first'] or f['first'], f['first'] or old['first']), last=max(old['last'] or 0, f['last'] or 0),
                     query='(%s) OR (%s)' % (old['query'], f['query']))
        have[f['code']] = f


def compute(settings: dict | None = None, now: float | None = None) -> dict:
    """{'rows': entities with findings, highest score first, 'learning': bool}."""
    settings = settings or ai_store.load_settings()
    now = now or time.time()
    first = ai_indexer._when(ai_indexer.oldest_alert())
    if not first or now - first.timestamp() < (MIN_DAYS + 1) * 86400:
        return {'rows': [], 'learning': True}
    found = {}
    _logins(now, settings, found)
    _failures(now, found)
    _programs(now, found)
    _addresses(now, settings, found)
    if now - first.timestamp() >= 14 * 86400:       # the week before must be there to compare with
        _files(now, found)
    normal, rows = _normal(now), []
    for (kind, name), fs in found.items():
        keep, marked = [], []
        for f in fs.values():
            left = [v for v in f['values'] if not any(k in normal for k in ((kind, name, f['code'], v), (kind, name, f['code'], '')))]
            hidden = len(f['values']) - len(left)
            if f['code'] in ONE:
                left, hidden = (f['values'], 0) if (kind, name, f['code'], '') not in normal else ([], len(f['values']))
            if left:
                keep.append(dict(f, values=left, count=max(1, f['count'] - hidden)))
            else:
                marked.append(f['code'])
        if not keep:
            continue
        keep.sort(key=lambda f: -weight_of(f['code'], f['count']))
        s = score(keep, ai_risk.IMPORTANCE[ai_risk.importance_of(settings, 'account' if kind == 'account' else 'agent', name)])
        rows.append({'kind': kind, 'name': name, 'score': s, 'findings': keep, 'marked': marked,
                     'first': min(f['first'] for f in keep), 'last': max(f['last'] for f in keep)})
    rows.sort(key=lambda r: (-r['score'], r['kind'], r['name']))
    return {'rows': rows, 'learning': False}


# ---- keeping it ----------------------------------------------------------------------------------

def _tables() -> None:
    ai_store.ensure('CREATE TABLE IF NOT EXISTS behavior (kind TEXT, name TEXT, day TEXT, ts REAL, score REAL, data TEXT, '
                    'PRIMARY KEY (kind, name, day))',
                    'CREATE TABLE IF NOT EXISTS behavior_normal (kind TEXT, name TEXT, code TEXT, value TEXT, until REAL, by TEXT, '
                    'reason TEXT, ts REAL, PRIMARY KEY (kind, name, code, value))',
                    'CREATE TABLE IF NOT EXISTS behavior_meta (k TEXT PRIMARY KEY, v TEXT)')


def _normal(now: float) -> dict:
    _tables()
    return {(r[0], r[1], r[2], r[3]): {'until': r[4], 'by': r[5], 'reason': r[6]}
            for r in ai_store._read('SELECT kind, name, code, value, until, by, reason FROM behavior_normal WHERE until > ?', (now,))}


def refresh(settings: dict | None = None, now: float | None = None) -> dict:
    """Computes and stores. A row is kept per entity and day (the day of its last alert), so what was unusual
    last week can still be read; the current ones replace those of the same day."""
    if not ai_indexer.load_conn():
        raise BehaviorError('No indexer connection: set it up in the AI settings')
    now = now or time.time()
    r = compute(settings, now)
    _tables()
    with ai_store._lock:
        con = ai_store._db()
        try:
            con.executemany('INSERT OR REPLACE INTO behavior VALUES (?,?,?,?,?,?)',
                            [(x['kind'], x['name'], time.strftime('%Y-%m-%d', time.localtime(x['last'] or now)), now, x['score'],
                              json.dumps(x, ensure_ascii=False)) for x in r['rows']])
            con.execute('DELETE FROM behavior WHERE ts < ?', (now - KEEP_DAYS * 86400,))
            con.execute('DELETE FROM behavior_normal WHERE until < ?', (now - 86400,))
            for k, v in (('refreshed', now), ('learning', r['learning'])):
                con.execute('INSERT OR REPLACE INTO behavior_meta VALUES (?,?)', (k, json.dumps(v)))
            con.commit()
        finally:
            con.close()
    return {'entities': len(r['rows']), 'learning': r['learning']}


def _meta(k: str, default):
    _tables()
    r = ai_store._read('SELECT v FROM behavior_meta WHERE k=?', (k,))
    return json.loads(r[0][0]) if r else default


def refreshed() -> float:
    return float(_meta('refreshed', 0.0))


def stale(max_age: float) -> bool:
    return time.time() - refreshed() > max_age


def view(days: int = 1) -> dict:
    """The stored rows: those of the newest computation, and with `days` > 1 the ones of earlier days too."""
    at = refreshed()
    sql, args = 'SELECT ts, day, data FROM behavior WHERE ts = ?', (at,)
    if days > 1:
        sql, args = 'SELECT ts, day, data FROM behavior WHERE ts >= ?', (time.time() - days * 86400,)
    rows = []
    for ts, day, data in ai_store._read(sql + ' ORDER BY score DESC, kind, name', args):
        r = json.loads(data)
        rows.append(dict(r, band=ai_risk.band(r['score']), day=day, current=ts == at))
    now = time.time()
    return {'refreshed': at, 'learning': bool(_meta('learning', False)), 'rows': rows, 'days': days, 'min_days': MIN_DAYS,
            'normal': [dict(v, kind=k[0], name=k[1], code=k[2], value=k[3]) for k, v in sorted(_normal(now).items())],
            'counts': {b: sum(1 for r in rows if r['current'] and r['band'] == b) for _lo, b in ai_risk.BANDS}}


def scores() -> dict:
    """{(kind, name): score} of the newest computation, for the risk score; empty when it is old."""
    if stale(2 * 3600):
        return {}
    return {(r[0], r[1]): r[2] for r in ai_store._read('SELECT kind, name, score FROM behavior WHERE ts = ?', (refreshed(),))}


def set_normal(kind: str, name: str, code: str, value: str, days: int, by: str, reason: str) -> None:
    """Marks a finding (or one of its values) as normal for `days`; 0 takes the mark away."""
    if kind not in ('account', 'address') or code not in CODES or not name or len(name) > 300 or len(value) > 200:
        raise BehaviorError('Not a finding')
    _tables()
    if days <= 0:
        ai_store._write('DELETE FROM behavior_normal WHERE kind=? AND name=? AND code=? AND value=?', (kind, name, code, value))
        return
    ai_store._write('INSERT OR REPLACE INTO behavior_normal VALUES (?,?,?,?,?,?,?,?)',
                    (kind, name, code, value, time.time() + days * 86400, by, reason[:300], time.time()))
