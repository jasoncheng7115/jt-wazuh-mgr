# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Jason Cheng (Jason Tools)
"""The same queries over an earlier period of the same length: what is more, fewer, new or gone.

No model takes part: both periods are asked of the indexer with the answer's own recorded query, and the
figures are compared here. A value counts as new only when the earlier list was read to its end;
otherwise it is "not among the earlier top N", which is what is actually known.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from . import ai_charts as C
from . import ai_indexer, ai_tools

DAYS = (1, 7, 28)
ROWS = 100            # values of a list compared
ROWS_BEFORE = 1000    # values read of the earlier period, so "new" can be told from "further down"
SHOWN = 30


def _iso(v: str) -> datetime:
    d = datetime.fromisoformat(str(v).replace('Z', '+00:00'))
    return d if d.tzinfo else d.replace(tzinfo=timezone.utc)


def shifted(rng: dict, days: int) -> dict:
    def f(d):
        return d.astimezone(timezone.utc).strftime('%Y-%m-%dT%H:%M:%S.%f')[:-3] + 'Z'
    return {k: f(_iso(rng[k]) - timedelta(days=days)) for k in ('from', 'to')}


def change(now: float, before: float) -> float | None:
    """Percent, None when there was nothing before."""
    return None if not before else round((now - before) * 100.0 / before, 1)


def rows_of(now: dict, before: dict, before_complete: bool, now_complete: bool) -> list:
    out = [{'key': list(k), 'now': v, 'before': before.get(k), 'pct': change(v, before[k]) if k in before else None,
            'state': 'both' if k in before else ('new' if before_complete else 'not_listed')} for k, v in now.items()]
    if now_complete:
        out += [{'key': list(k), 'now': None, 'before': v, 'pct': None, 'state': 'gone'}
                for k, v in before.items() if k not in now]
    order = {'new': 0, 'not_listed': 0, 'both': 1, 'gone': 1}
    out.sort(key=lambda r: (order[r['state']], -abs((r['now'] or 0) - (r['before'] or 0))))
    return out


def run(spec: dict, days: int) -> dict:
    """One chart of an answer, now and `days` earlier. {'ok': False, 'error'} when the indexer refused."""
    if days not in DAYS:
        return {'ok': False, 'error': 'Unknown period'}
    r_now, r_before = spec['range'], shifted(spec['range'], days)
    fields = list(spec.get('group_by') or [])
    q = spec.get('query') or '*'

    def total(query, r):
        return ai_tools._indexer_call(ai_indexer.count, ai_tools.ALERTS, ai_tools.build_query(query, _iso(r['from']), _iso(r['to'])))
    try:
        a, b = total(q, r_now), total(q, r_before)
        out = {'ok': True, 'id': spec['id'], 'query': q, 'range': r_now, 'before_range': r_before, 'now': a, 'before': b,
               'pct': change(a, b), 'fields': fields, 'metric': '', 'rows': [], 'more': 0, 'before_empty': False,
               'before_complete': True}
        if not b:
            # nothing matched then: did the indexer hold anything at all for that time (retention, an outage)?
            out['before_empty'] = not total('*', r_before)
    except (ai_tools.ToolError, ai_indexer.IndexerError) as e:
        return {'ok': False, 'error': str(e)[:300]}
    if not fields:
        return out
    metric = (spec.get('metrics') or ['count'])[0]
    out['metric'] = metric
    try:
        da = C.group_rows(spec, r_now, ROWS, [metric])
        db = C.group_rows(spec, r_before, ROWS_BEFORE, [metric])
    except (ai_tools.ToolError, ai_indexer.IndexerError) as e:
        return dict(out, rows_error=str(e)[:300])

    def keys(d):
        return {tuple(str(r.get(f)) for f in fields): C.num(r.get(metric)) for r in d['rows']}
    out['before_complete'] = db['complete']
    rows = rows_of(keys(da), keys(db), db['complete'], da['complete'])
    out['rows'], out['more'] = rows[:SHOWN], max(0, len(rows) - SHOWN)
    return out
