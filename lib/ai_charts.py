# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Jason Cheng (Jason Tools)
"""An answer's recorded tool calls -> chart specs -> data.

A dashboard, an alert, a summary and a comparison made from an answer all read the SAME specs, so they
agree. A spec is what one call asked the indexer (query, groupings, metrics, the absolute range it ran
with); the rows are never stored with the answer, so `run_spec` asks again through the same code the
chat tool used. The model writes no query here: only calls it already made and that succeeded become
charts.
"""

from __future__ import annotations

import ast
import re
from datetime import datetime, timezone

from . import ai_indexer, ai_tools

CHARTABLE = ('aggregate', 'top_values', 'alerts_over_time', 'count_alerts', 'sample_alerts', 'summarize_alerts')
MESSAGE_LIST_MAX = 20          # records one list shows (what the tool can return)
MAX_SPECS = 12                 # charts per answer
BAR_ROWS_MAX = 20
TABLE_ROWS_MAX = 50
GROUPS_MAX = 3
_FIELD = re.compile(r'[A-Za-z0-9_.@-]{1,100}')
_METRIC_NAME = {'distinct': 'card', 'cardinality': 'card', 'unique': 'card'}
# how a metric of a recorded call reads -> the name used everywhere here: count, card(x), max(x), first_seen...
_METRIC = re.compile(r'(count|distinct|cardinality|unique|min|max|avg|sum|first_seen|last_seen)(?:[:( ]\s*([\w.@-]+)\)?)?', re.I)


def as_list(v) -> list:
    """A list argument as recorded: a real list, or its str()."""
    if isinstance(v, (list, tuple)):
        items = v
    elif isinstance(v, str):
        s = v.strip()
        if s.startswith('['):
            try:
                items = ast.literal_eval(s)
            except (ValueError, SyntaxError, MemoryError, RecursionError):
                return []    # cut at its length limit, or not a list: no chart from it
            if not isinstance(items, list):
                return []
        else:
            items = [x for x in re.split(r'[,\s]+', s) if x]
    else:
        return []
    return [str(x).strip() for x in items if isinstance(x, (str, int, float)) and str(x).strip()][:10]


def field_of(name, index: str = ai_tools.ALERTS) -> str:
    """The real field behind what the model wrote (srcip -> data.srcip), or '' when there is none."""
    name = str(name or '').strip()
    if not _FIELD.fullmatch(name):
        return ''
    try:
        return ai_tools.field_name(name, index, [], need_agg=True)
    except (ai_tools.ToolError, ai_indexer.IndexerError):
        return ''


def _metric(m: str) -> str | None:
    """'distinct:data.srcip' -> 'card(data.srcip)'; None when it is not one."""
    mm = _METRIC.fullmatch(str(m).strip())
    if not mm:
        return None
    kind = mm.group(1).lower()
    if kind in ('count', 'first_seen', 'last_seen'):
        return kind
    fld = field_of(mm.group(2)) if mm.group(2) else ''
    return '%s(%s)' % (_METRIC_NAME.get(kind, kind), fld) if fld else None


def metric_parts(m: str) -> tuple:
    """'card(data.srcip)' -> ('card', 'data.srcip'); 'count' -> ('count', '')."""
    mm = re.fullmatch(r'(\w+)\((.+)\)', m)
    if mm:
        return mm.group(1), mm.group(2)
    if m in ('first_seen', 'last_seen'):
        return ('min' if m == 'first_seen' else 'max'), 'timestamp'
    return 'count', ''


def _limit(v, default: int, top: int) -> int:
    try:
        return max(1, min(int(v or default), top))
    except (TypeError, ValueError):
        return default


def spec_from_call(call: dict, index: int) -> dict | None:
    """One recorded call -> a chart spec, or None when it cannot be one."""
    if not isinstance(call, dict) or not call.get('ok') or call.get('name') not in CHARTABLE:
        return None
    rng = call.get('range') or {}
    if not (isinstance(rng.get('from'), str) and isinstance(rng.get('to'), str)):
        return None
    args = call.get('args') if isinstance(call.get('args'), dict) else {}
    query = call.get('query') if isinstance(call.get('query'), str) else str(args.get('query') or '*')
    name = call['name']
    spec = {'id': 'c%d' % index, 'call': index, 'tool': name, 'query': query or '*',
            'range': {'from': rng['from'], 'to': rng['to']}, 'group_by': [], 'metrics': ['count'], 'limit': 10}
    if name == 'count_alerts':
        spec['kind'] = 'number'
    elif name == 'sample_alerts':
        fields = [f for f in as_list(args.get('fields')) if _FIELD.fullmatch(f) and f not in ('timestamp', 'full_log')]
        spec.update(kind='messages', fields=fields, limit=_limit(args.get('limit'), 5, MESSAGE_LIST_MAX), metrics=[])
    elif name == 'summarize_alerts':
        spec.update(kind='table', group_by=['rule.id', 'rule.description'],
                    metrics=['count', 'max(rule.level)', 'card(agent.id)', 'first_seen', 'last_seen'], limit=30)
    elif name == 'alerts_over_time':
        split = field_of(args.get('split_by')) if args.get('split_by') else ''
        spec.update(kind='timeseries', group_by=[split] if split else [], interval=str(args.get('interval') or '')[:20], limit=5)
    elif name == 'top_values':
        fld = field_of(args.get('field'))
        if not fld:
            return None
        then = field_of(args.get('then_by')) if args.get('then_by') else ''
        spec.update(kind='table' if then else 'bar', group_by=[fld] + ([then] if then else []),
                    limit=_limit(args.get('limit'), 10, 50))
    else:
        groups = [field_of(g) for g in as_list(args.get('group_by') or args.get('fields') or args.get('field'))[:GROUPS_MAX]]
        if not groups or not all(groups):
            return None
        asked = as_list(args.get('metrics'))
        metrics = [m for m in (_metric(x) for x in asked) if m and m != 'count'] if asked else ['first_seen', 'last_seen']
        spec.update(group_by=groups, metrics=['count'] + metrics[:5], limit=_limit(args.get('limit'), 25, 200),
                    kind='bar' if len(groups) == 1 and not metrics else 'table')
    # the step found nothing: a dashboard tile of it would be empty or 0
    if call.get('count') == 0 or call.get('rows') == 0:
        spec['empty'] = True
    spec['title'] = local_title(spec)
    return spec


def specs_from_calls(calls) -> list:
    """Every call of an answer that can be a chart, in the order they ran; the same query asked twice
    with the same shape is kept once (the later one)."""
    out: dict = {}
    for i, c in enumerate(calls or []):
        s = spec_from_call(c, i)
        if s is None:
            continue
        key = (s['kind'], s['query'], tuple(s['group_by']), tuple(s['metrics']), tuple(s.get('fields') or []))
        out.pop(key, None)
        out[key] = s
    return list(out.values())[:MAX_SPECS]


# ---- spec -> data --------------------------------------------------------------------------

def _dt(v) -> datetime:
    d = datetime.fromisoformat(str(v).replace('Z', '+00:00'))
    return d if d.tzinfo else d.replace(tzinfo=timezone.utc)


def group_rows(spec: dict, rng: dict, size: int, metrics: list) -> dict:
    """The groups of a spec over a time range: {'rows': [{field: value, metric: value}], 'complete':
    every group is there, 'count': matching alerts}. Raises ToolError / IndexerError."""
    frm, to = _dt(rng['from']), _dt(rng['to'])
    groups = spec['group_by']
    size = max(1, min(int(size), 1000))
    if len(groups) == 1:
        agg = {'terms': {'field': groups[0], 'size': size}}
    else:
        agg = {'multi_terms': {'terms': [{'field': g} for g in groups], 'size': size}}
    subs = {}
    for i, m in enumerate(metrics):
        fn, fld = metric_parts(m)
        if fn != 'count':
            subs['m%d' % i] = {'cardinality' if fn == 'card' else fn: {'field': fld}}
    if subs:
        agg['aggs'] = subs
    d = ai_tools._indexer_call(ai_indexer.search, ai_tools.ALERTS, {
        'size': 0, 'track_total_hits': True, 'query': ai_tools.build_query(spec.get('query') or '*', frm, to), 'aggs': {'g': agg}})
    a = (d.get('aggregations') or {}).get('g') or {}
    rows = []
    for b in a.get('buckets') or []:
        key = b.get('key')
        vals = key if isinstance(key, list) else [b.get('key_as_string', key)]
        row = dict(zip(groups, vals))
        for i, m in enumerate(metrics):
            v = b.get('m%d' % i) or {}
            row[m] = b.get('doc_count') if m == 'count' else (v.get('value_as_string') or v.get('value'))
        rows.append(row)
    return {'rows': rows, 'complete': len(rows) < size and not a.get('sum_other_doc_count'), 'count': ai_tools._total(d)}


def run_spec(spec: dict, ctx, rng: dict | None = None) -> dict:
    """Ask the indexer again for one spec: {'ok', 'rows', 'group_by', 'metrics', 'count', 'timerange',
    'notes'} or {'ok': False, 'error'}. Raises nothing: a chart that cannot be drawn says why."""
    r = rng or spec['range']
    base = {'query': spec.get('query') or '*', 'range_from': r['from'], 'range_to': r['to']}
    out = {'ok': True, 'timerange': dict(r), 'group_by': list(spec.get('group_by') or []),
           'metrics': list(spec.get('metrics') or []), 'rows': [], 'notes': []}
    kind = spec['kind']
    if kind in ('bar', 'table'):
        try:
            got = group_rows(spec, r, spec.get('limit') or 25, spec['metrics'])
        except (ai_tools.ToolError, ai_indexer.IndexerError) as e:
            return {'ok': False, 'error': str(e)[:300]}
        except (KeyError, TypeError, ValueError) as e:
            return {'ok': False, 'error': '%s: %s' % (type(e).__name__, str(e)[:200])}
        return dict(out, **got)
    if kind == 'number':
        res = ai_tools.call_tool('count_alerts', base, ctx)
    elif kind == 'messages':
        res = ai_tools.call_tool('sample_alerts', dict(base, limit=spec.get('limit') or 5,
                                                       **({'fields': spec['fields'] + ['full_log']} if spec.get('fields') else {})), ctx)
    else:
        args = dict(base, interval=spec.get('interval') or '')
        if spec.get('group_by'):
            args['split_by'] = spec['group_by'][0]
        res = ai_tools.call_tool('alerts_over_time', args, ctx)
    if not res['ok']:
        return {'ok': False, 'error': str(res.get('error') or '')[:300]}
    d = res['data']
    out.update(count=d.get('count'), notes=res.get('notes') or d.get('notes') or [])
    if kind == 'messages':
        out['messages'] = d.get('rows') or []
        out['fields'] = list(spec.get('fields') or [])
    elif kind == 'timeseries':
        split = out['group_by'][0] if out['group_by'] else ''
        lines = d.get('series') if split else [{'rows': d.get('rows') or [], 'count': d.get('count')}]
        out['interval'] = d.get('interval') or ''
        out['series'] = [{'label': str(s.get(split)) if split else '', 'total': s.get('count') or 0,
                          'points': [[x.get('time'), x.get('count') or 0] for x in s.get('rows') or []]} for s in lines or []]
        out['rows'] = [1] if any(p[1] for s in out['series'] for p in s['points']) else []
    return out


# ---- words ---------------------------------------------------------------------------------

_WORDS = {
    'count': {'en': 'Count', 'zh-TW': '筆數', 'ja': '件数'},
    'card': {'en': 'Distinct {f}', 'zh-TW': '{f} 相異數', 'ja': '{f} の種類数'},
    'first': {'en': 'First seen', 'zh-TW': '首次出現', 'ja': '初回'},
    'last': {'en': 'Last seen', 'zh-TW': '最後出現', 'ja': '最終'},
    'time': {'en': 'Time', 'zh-TW': '時間', 'ja': '時刻'},
    'trend': {'en': '{m} over time', 'zh-TW': '{m}趨勢', 'ja': '{m}の推移'},
    'records': {'en': 'Alerts', 'zh-TW': '告警明細', 'ja': 'アラート明細'},
    'split': {'en': ' by {g}', 'zh-TW': '（依 {g}）', 'ja': '（{g} 別）'},
    'top': {'en': 'Top {g} ({m})', 'zh-TW': '{g} 排行（{m}）', 'ja': '{g} の上位（{m}）'},
    'by': {'en': '{m} by {g}', 'zh-TW': '{m}（依 {g}）', 'ja': '{m}（{g} 別）'},
    'more': {'en': '{m} and {n} more', 'zh-TW': '{m}等 {n} 項', 'ja': '{m}ほか {n} 項目'},
}
TITLE_METRICS = 2             # a title names at most this many metrics; the rest are the table's own columns


def _w(key: str, lang: str) -> str:
    return _WORDS[key].get(lang) or _WORDS[key]['en']


def column_label(name: str, lang: str = 'en') -> str:
    """A result column for people: count -> 筆數, card(x) -> x 相異數, first_seen -> 首次出現; a
    grouping keeps its field name."""
    if name == 'count':
        return _w('count', lang)
    if name == 'timestamp':
        return _w('time', lang)
    if name in ('first_seen', 'last_seen'):
        return _w('first' if name == 'first_seen' else 'last', lang)
    fn, fld = metric_parts(name)
    return _w('card', lang).replace('{f}', fld) if fn == 'card' else name


def short_query(q: str, n: int = 40) -> str:
    q = re.sub(r'\s+', ' ', (q or '').strip())
    if q in ('', '*', '*:*'):
        return ''
    return q if len(q) <= n else q[:n - 1] + '…'


def local_title(spec: dict, lang: str = 'en') -> str:
    """The same default title the page's dialog shows (ai_export.js aixChartTitle)."""
    sep = ', ' if lang == 'en' else '、'
    names = [column_label(m, lang) for m in spec.get('metrics') or ['count']]
    ms = sep.join(names) if len(names) <= TITLE_METRICS else \
        _w('more', lang).replace('{m}', names[0]).replace('{n}', str(len(names) if lang == 'zh-TW' else len(names) - 1))
    gs = list(spec.get('group_by') or [])
    if spec['kind'] in ('messages', 'number'):
        # a bare count label says nothing when several tiles carry it: name what it counts
        word = _w('records', lang) if spec['kind'] == 'messages' else ms
        q = short_query(spec.get('query') or '')
        return ('%s（%s）' if lang != 'en' else '%s (%s)') % (word, q) if q else word
    if spec['kind'] == 'timeseries':
        return _w('trend', lang).replace('{m}', ms) + (_w('split', lang).replace('{g}', sep.join(gs)) if gs else '')
    if spec['kind'] == 'bar':
        return _w('top', lang).replace('{g}', sep.join(gs)).replace('{m}', ms)
    return _w('by', lang).replace('{m}', ms).replace('{g}', sep.join(gs))


_ISO = re.compile(r'\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})')


def local_time(v) -> str:
    """An ISO time in this host's time zone."""
    try:
        return _dt(re.sub(r'([+-]\d{2})(\d{2})$', r'\1:\2', str(v))).astimezone().strftime('%Y-%m-%d %H:%M:%S')
    except (TypeError, ValueError):
        return str(v or '')


def num(v) -> float:
    try:
        return float(v)
    except (TypeError, ValueError):
        return 0.0


def fmt_number(v) -> str:
    """A cell for people: 12,345 / 1.50 / an ISO time in this host's local time."""
    if v is None:
        return ''
    if isinstance(v, bool):
        return str(v)
    if isinstance(v, (int, float)):
        return '{:,}'.format(int(v)) if float(v).is_integer() else '{:,.2f}'.format(v)
    if isinstance(v, str) and _ISO.fullmatch(v):
        return local_time(v)
    if isinstance(v, (list, tuple)):
        return ', '.join(fmt_number(x) for x in v)
    return str(v)


def table_of(data: dict, max_rows: int = TABLE_ROWS_MAX, lang: str = 'en') -> dict:
    cols = list(data['group_by']) + list(data['metrics'])
    return {'columns': [column_label(c, lang) for c in cols],
            'rows': [[fmt_number(r.get(c)) for c in cols] for r in data['rows'][:max_rows]],
            'total': len(data['rows']), 'complete': bool(data.get('complete', True)), 'numeric_from': len(data['group_by'])}
