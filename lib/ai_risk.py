# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Jason Cheng (Jason Tools)
"""Risk scores (0-100) of hosts and accounts: which one needs attention first.

A program computes the score from the alerts, by fixed rules; no model takes part, so the same alerts
always give the same score and every point can be explained. The AI chat may read and explain it.

One input is one rule on one host (or for one account). Its chance p of being a real problem:

    p = BASE x points of the highest level / 100
          x 0.5 per HALF_LIFE hours since the last alert
          x habit: a rule that fires there on most days, in its usual amount, says little (0.25; 0.5
            from level 12); one that never fired there in the days before says more (1.3); one far above
            its usual amount too (1.2)
          x what an analysis said (malicious with high confidence 1.4, benign with high confidence 0.3)

Closed incidents and known benign activity give no input. The inputs, strongest first, are combined as
1 - (1-p1)(1-p2/2)(1-p3/3)...: many weak ones do not add up to a strong one. The context then moves the
odds (never past 100): importance set by an administrator, internet-facing, a CISA KEV vulnerability that
can be patched, several ATT&CK tactics at once, an account seen on several hosts.

The same calculation as of 24 hours ago, from the same alerts, gives the change.
"""
from __future__ import annotations

import json
import time
from datetime import datetime, timezone

from . import ai_cases, ai_indexer, ai_store

ALERTS = 'wazuh-alerts-*'
DAYS = 15                       # today and the 14 days its habits are learnt from
ACTIVE_DAYS = 3                 # an alert older than this adds nothing (three half-lives and more)
MIN_BASELINE = 5                # fewer days of alerts than this: no habit is assumed
HALF_LIFE = 24.0
BASE = 0.75
MIN_LEVEL = {'agent': 7, 'account': 5}
POINTS = {5: 6, 6: 8, 7: 12, 8: 18, 9: 25, 10: 40, 11: 50, 12: 65, 13: 78, 14: 90, 15: 100, 16: 100}
IMPORTANCE = {'low': 0.6, 'normal': 1.0, 'high': 1.5, 'critical': 2.0}
MAX_ENTITIES = {'agent': 20000, 'account': 400}
CHUNK = 20                      # entities per query, so a query stays far below the bucket limit
RULES = {'agent': 100, 'account': 40}
KEEP_DAYS = 30
INPUTS_KEPT = 12
ACCOUNT_FIELDS = ('data.dstuser', 'data.win.eventdata.targetUserName')
BANDS = ((80, 'critical'), (60, 'high'), (35, 'medium'), (0, 'low'))


class RiskError(Exception):
    pass


def band(score: float) -> str:
    return next(name for lo, name in BANDS if score >= lo)


# ---- the calculation (no I/O) --------------------------------------------------------------------

def _median(v: list) -> float:
    v = sorted(v)
    n = len(v)
    return 0.0 if not n else float(v[n // 2]) if n % 2 else (v[n // 2 - 1] + v[n // 2]) / 2.0


def habit(today: int, before: list, known_days: int, level: int) -> tuple:
    """(factor, name) of today's count against the counts of the days before (newest first);
    known_days = how many of those days the indexer has alerts of at all."""
    if known_days < MIN_BASELINE:
        return 1.0, 'learning'
    past = [c for c in before[:known_days] if c]
    if not past:
        return 1.3, 'new'
    mid = _median(past)
    if today > 5 * mid and today >= 20:
        return 1.2, 'more'
    if len(past) * 2 >= known_days and today <= max(3 * mid, mid + 5):
        return (0.5 if level >= 12 else 0.25), 'usual'
    return 1.0, 'some'


def inputs(rows: list, shift: int, now: float, known_days: int) -> list:
    """The inputs as of `shift` days ago, strongest first. A row: rule_id, description, level, days
    (counts, today first), last (epoch of the last alert of each day), verdict (factor or 1)."""
    at, out = now - shift * 86400, []
    for r in rows:
        days, last = r['days'][shift:], r['last'][shift:]
        t = next((x for x in last[:ACTIVE_DAYS] if x), None)
        if t is None:
            continue
        k = next(i for i, x in enumerate(last[:ACTIVE_DAYS]) if x)
        hours = max(0.0, (at - t) / 3600.0)
        fac, name = habit(days[k], days[k + 1:], max(0, known_days - shift - k), r['level'])
        p = BASE * POINTS.get(min(16, r['level']), 0) / 100.0 * 0.5 ** (hours / HALF_LIFE) * fac * r.get('verdict', 1.0)
        if p <= 0:
            continue
        out.append({'rule_id': r['rule_id'], 'description': r.get('description', ''), 'level': r['level'],
                    'count': days[k], 'last': t, 'habit': name, 'verdict': r.get('verdict_name', ''), 'p': min(0.95, p)})
    out.sort(key=lambda x: (-x['p'], x['rule_id']))
    return out


def score(items: list, odds: float = 1.0) -> float:
    """0-100 of the inputs (strongest first), with the odds moved by the context."""
    left = 1.0
    for i, x in enumerate(items):
        left *= 1.0 - x['p'] / (i + 1)
    s = 1.0 - left
    return round(100.0 * odds * s / ((1.0 - s) + odds * s), 1) if s > 0 else 0.0


def shares(items: list) -> list:
    """How much of the score each input makes up, in percent of all inputs."""
    w = [x['p'] / (i + 1) for i, x in enumerate(items)]
    total = sum(w) or 1.0
    return [round(100.0 * x / total) for x in w]


# ---- reading the alerts --------------------------------------------------------------------------

def _iso(t: float) -> str:
    return datetime.fromtimestamp(t, timezone.utc).strftime('%Y-%m-%dT%H:%M:%S.000Z')


def _day_filters(now: float) -> dict:
    out = {}
    for k in range(DAYS):
        out['d%d' % k] = {'range': {'timestamp': {'gt': _iso(now - (k + 1) * 86400), 'lte': _iso(now - k * 86400)}}}
    return out


def _epoch(agg) -> float | None:
    v = (agg or {}).get('value')
    return float(v) / 1000.0 if isinstance(v, (int, float)) else None


def _window(now: float, days: int, level: int) -> list:
    return [{'range': {'timestamp': {'gt': _iso(now - days * 86400), 'lte': _iso(now)}}},
            {'range': {'rule.level': {'gte': level}}}]


def _names(field: str, kind: str, now: float) -> list:
    """Who had alerts in the days that can still count (as of now, and as of a day ago)."""
    d = ai_indexer.search(ALERTS, {
        'size': 0, 'query': {'bool': {'filter': _window(now, ACTIVE_DAYS + 1, MIN_LEVEL[kind])}},
        'aggs': {'n': {'terms': {'field': field, 'size': MAX_ENTITIES[kind]}}}})
    agg = (d.get('aggregations') or {}).get('n') or {}
    return [str(b['key']) for b in agg.get('buckets') or [] if str(b.get('key') or '').strip()]


def _read(field: str, kind: str, names: list, now: float) -> dict:
    """{name: {'rows': {rule: row}, 'id', 'hosts'}} for these names."""
    out = {}
    per_rule = {'d': {'filters': {'filters': _day_filters(now)}, 'aggs': {'t': {'max': {'field': 'timestamp'}}}},
                'lvl': {'max': {'field': 'rule.level'}},
                'one': {'top_hits': {'size': 1, 'sort': [{'timestamp': 'desc'}],
                                     '_source': ['rule.description', 'rule.mitre.tactic', 'agent.id']}}}
    if kind == 'account':
        per_rule['h'] = {'terms': {'field': 'agent.name', 'size': 20}}
    for i in range(0, len(names), CHUNK):
        part = names[i:i + CHUNK]
        d = ai_indexer.search(ALERTS, {
            'size': 0,
            'query': {'bool': {'filter': _window(now, DAYS, MIN_LEVEL[kind]) + [{'terms': {field: part}}]}},
            'aggs': {'e': {'terms': {'field': field, 'size': len(part)},
                           'aggs': {'r': {'terms': {'field': 'rule.id', 'size': RULES[kind]}, 'aggs': per_rule}}}}})
        for eb in ((d.get('aggregations') or {}).get('e') or {}).get('buckets') or []:
            ent = out.setdefault(str(eb['key']), {'rows': {}, 'id': '', 'hosts': set()})
            for rb in (eb.get('r') or {}).get('buckets') or []:
                days = (rb.get('d') or {}).get('buckets') or {}
                src = (((rb.get('one') or {}).get('hits') or {}).get('hits') or [{}])[0].get('_source') or {}
                rule = src.get('rule') or {}
                tactic = (rule.get('mitre') or {}).get('tactic') or []
                ent['id'] = ent['id'] or str((src.get('agent') or {}).get('id') or '')
                cells = [days.get('d%d' % k) or {} for k in range(DAYS)]
                ent['rows'][str(rb['key'])] = {
                    'rule_id': str(rb['key']), 'description': str(rule.get('description') or '')[:200],
                    'level': int((rb.get('lvl') or {}).get('value') or 0),
                    'tactics': [tactic] if isinstance(tactic, str) else list(tactic),
                    'days': [int(c.get('doc_count') or 0) for c in cells],
                    'last': [_epoch(c.get('t')) if c.get('doc_count') else None for c in cells],
                    'hosts': [str(b['key']) for b in (rb.get('h') or {}).get('buckets') or []]}
    return out


def _merge(a: dict, b: dict) -> dict:
    """Two rows of one rule (an account written as DOMAIN\\Name and name, or in two fields)."""
    return dict(a, level=max(a['level'], b['level']), days=[x + y for x, y in zip(a['days'], b['days'])],
                last=[max((t for t in (x, y) if t), default=None) for x, y in zip(a['last'], b['last'])],
                tactics=sorted(set(a['tactics']) | set(b['tactics'])), hosts=sorted(set(a['hosts']) | set(b['hosts'])))


def _verdicts() -> dict:
    """{(rule, agent): (factor, name)} from closed incidents and the newest analyses of three days."""
    out, since = {}, time.time() - ACTIVE_DAYS * 86400
    for a in ai_store.list_analyses(500):
        key = (str(a.get('rule_id')), str(a.get('agent_id')))
        if key in out or (a.get('ts') or 0) < since or a.get('status') != 'done' or a.get('confidence') != 'high':
            continue
        if a.get('verdict') == 'malicious':
            out[key] = (1.4, 'malicious')
        elif a.get('verdict') == 'benign':
            out[key] = (0.3, 'benign')
    for key in ai_store.incident_states():
        out[key] = (0.0, 'closed')
    return out


def _known_days(now: float) -> int:
    """How many of the days before today the indexer has alerts of."""
    first = ai_indexer._when(ai_indexer.oldest_alert())
    if not first:
        return 0
    return max(0, min(DAYS - 1, int((now - first.timestamp()) // 86400)))


def _kev_agents() -> dict:
    from . import ai_patch
    out = {}
    try:
        if not ai_patch.meta().get('refreshed'):
            return out
        for i in ai_patch.select(kev=True)[1]:
            if i.get('kev'):
                out.setdefault(str(i['agent_id']), set()).update(i['kev'])
    except Exception:       # no patch plan: the score goes without it
        return {}
    return out


def importance_of(settings: dict, kind: str, name: str) -> str:
    v = (settings.get('risk_importance') or {}).get('%s:%s' % (kind, name.lower()))
    return v if v in IMPORTANCE else 'normal'


def _unusual() -> dict:
    """{(kind, name): score} of the unusual behaviour found lately; the scores do without it when it fails."""
    from . import ai_behavior, ai_logins
    try:
        found = ai_behavior.scores()
        at = ai_logins.host_addresses() if any(k == 'address' for k, _n in found) else {}
        out = {}
        for (kind, name), s in found.items():
            key = ('agent', at[name].lower()) if kind == 'address' and name in at else (kind, name.lower())
            out[key] = max(s, out.get(key, 0.0))
        return out
    except Exception:
        return {}


def _context(settings: dict, kind: str, name: str, ent: dict, rows: list, kev: dict, unusual: dict | None = None) -> tuple:
    """(odds, [what moved them])."""
    odds, why = 1.0, []
    imp = importance_of(settings, kind, name)
    if imp != 'normal':
        odds *= IMPORTANCE[imp]
        why.append({'code': 'importance_' + imp})
    if kind == 'agent':
        exposed = {str(x).lower() for x in settings.get('patch_exposed') or []}
        if name.lower() in exposed or ent['id'] in exposed:
            odds *= 1.2
            why.append({'code': 'exposed'})
        if kev.get(ent['id']):
            odds *= 1.2
            why.append({'code': 'kev', 'value': ', '.join(sorted(kev[ent['id']])[:3])})
    odd = (unusual or {}).get((kind, name.lower()))
    if odd and odd >= 25:
        odds *= 1.3 if odd < 45 else 1.6
        why.append({'code': 'unusual', 'value': '%d' % round(odd)})
    recent = [r for r in rows if any(r['last'][:1])]
    tactics = sorted({t for r in recent for t in r['tactics']})
    if len(tactics) >= 3:
        odds *= 1.3
        why.append({'code': 'tactics', 'value': ', '.join(tactics[:5])})
    if kind == 'account':
        hosts = sorted({h for r in recent for h in r['hosts']})
        if len(hosts) >= 3:
            odds *= 1.3
            why.append({'code': 'hosts', 'value': ', '.join(hosts[:5]) + (' +%d' % (len(hosts) - 5) if len(hosts) > 5 else '')})
    return odds, why


def compute(settings: dict | None = None, now: float | None = None) -> list:
    """Every host and account with a score above 0, highest first."""
    settings = settings or ai_store.load_settings()
    now = now or time.time()
    known, verdicts, kev, out = _known_days(now), _verdicts(), _kev_agents(), []
    unusual = _unusual()

    agents = _read('agent.name', 'agent', _names('agent.name', 'agent', now), now)
    from . import ai_known
    flat = [dict(rule_id=r['rule_id'], agent_id=e['id'], count=sum(r['days'][:ACTIVE_DAYS]), _r=r)
            for e in agents.values() for r in e['rows'].values() if any(r['last'][:ACTIVE_DAYS + 1])]
    ai_known.apply(settings, flat, _window(now, ACTIVE_DAYS, MIN_LEVEL['agent']), lambda q: ai_indexer.count(ALERTS, q))
    for f in flat:
        fac, name = verdicts.get((f['rule_id'], f['agent_id']), (1.0, ''))
        if f.get('suppressed'):
            fac, name = 0.0, 'known'
        f['_r'].update(verdict=fac, verdict_name=name)

    accounts = {}
    for field in ACCOUNT_FIELDS:
        for raw, ent in _read(field, 'account', _names(field, 'account', now), now).items():
            name = ai_cases._norm_account(raw)
            if not name:
                continue
            have = accounts.setdefault(name, {'rows': {}, 'id': '', 'hosts': set()})
            for rid, r in ent['rows'].items():
                have['rows'][rid] = _merge(have['rows'][rid], r) if rid in have['rows'] else r

    for kind, ents in (('agent', agents), ('account', accounts)):
        for name, ent in ents.items():
            rows = list(ent['rows'].values())
            odds, why = _context(settings, kind, name, ent, rows, kev, unusual)
            today = inputs(rows, 0, now, known)
            s, before = score(today, odds), score(inputs(rows, 1, now, known), odds)
            if s < 1 and before < 1:
                continue
            pct = shares(today)
            out.append({'kind': kind, 'name': name, 'agent_id': ent['id'] if kind == 'agent' else '', 'score': s,
                        'before': before, 'context': why, 'rules': len(today), 'learning': known < MIN_BASELINE,
                        'inputs': [dict({k: v for k, v in x.items() if k != 'p'}, share=pct[i])
                                   for i, x in enumerate(today[:INPUTS_KEPT])]})
    out.sort(key=lambda e: (-e['score'], e['kind'], e['name']))
    return out


# ---- keeping it ----------------------------------------------------------------------------------

def _tables() -> None:
    ai_store.ensure('CREATE TABLE IF NOT EXISTS risk_score (kind TEXT, name TEXT, ts REAL, score REAL, data TEXT, '
                    'PRIMARY KEY (kind, name))',
                    'CREATE TABLE IF NOT EXISTS risk_history (ts REAL, kind TEXT, name TEXT, score REAL)',
                    'CREATE INDEX IF NOT EXISTS risk_history_name ON risk_history(kind, name, ts)')


def refresh(settings: dict | None = None, now: float | None = None) -> dict:
    """Computes the scores and stores them; the history gets one point per refresh."""
    if not ai_indexer.load_conn():
        raise RiskError('No indexer connection: set it up in the AI settings')
    now = now or time.time()
    rows = compute(settings, now)
    _tables()
    with ai_store._lock:
        con = ai_store._db()
        try:
            con.execute('DELETE FROM risk_score')
            con.executemany('INSERT INTO risk_score VALUES (?,?,?,?,?)',
                            [(r['kind'], r['name'], now, r['score'], json.dumps(r, ensure_ascii=False)) for r in rows])
            con.executemany('INSERT INTO risk_history VALUES (?,?,?,?)', [(now, r['kind'], r['name'], r['score']) for r in rows])
            con.execute('INSERT OR REPLACE INTO risk_score VALUES (?,?,?,?,?)', ('meta', '', now, 0, '{}'))
            con.execute('DELETE FROM risk_history WHERE ts < ?', (now - KEEP_DAYS * 86400,))
            con.commit()
        finally:
            con.close()
    return {'entities': len(rows)}


def refreshed() -> float:
    _tables()
    r = ai_store._read("SELECT ts FROM risk_score WHERE kind='meta'", ())
    return float(r[0][0]) if r else 0.0


def stale(max_age: float) -> bool:
    return time.time() - refreshed() > max_age


def view(settings: dict | None = None) -> dict:
    settings = settings or ai_store.load_settings()
    ts = refreshed()
    rows = []
    for (data,) in ai_store._read("SELECT data FROM risk_score WHERE kind<>'meta' ORDER BY score DESC, kind, name", ()):
        r = json.loads(data)
        r['band'] = band(r['score'])
        r['importance'] = importance_of(settings, r['kind'], r['name'])
        rows.append(r)
    counts = {k: {b: 0 for _lo, b in BANDS} for k in ('agent', 'account')}
    for r in rows:
        counts[r['kind']][r['band']] += 1
    return {'refreshed': ts, 'rows': rows, 'counts': counts, 'learning': any(r.get('learning') for r in rows)}


def history(kind: str, name: str) -> list:
    _tables()
    return [[r[0], r[1]] for r in ai_store._read('SELECT ts, score FROM risk_history WHERE kind=? AND name=? ORDER BY ts',
                                                 (kind, name))]


def set_importance(kind: str, name: str, value: str) -> dict:
    """Stores how important a host or account is; returns the new settings. The caller refreshes."""
    if kind not in ('agent', 'account') or value not in IMPORTANCE or not name or len(name) > 200:
        raise RiskError('Not a host or account, or not an importance')
    s = ai_store.load_settings()
    have = dict(s.get('risk_importance') or {})
    key = '%s:%s' % (kind, name.lower())
    have.pop(key, None)
    if value != 'normal':
        if len(have) >= 2000:
            raise RiskError('At most 2000 hosts and accounts can have an importance')
        have[key] = value
    s['risk_importance'] = have
    ai_store.save_settings(s)
    return s
