"""Create an OpenSearch Dashboards dashboard from an answer's charts, and a saved search from its queries.

THIS code builds the saved objects from the specs (ai_charts), never the model. It creates only: every
object gets a new id, nothing is overwritten or deleted, and it runs with the Dashboards sign-in of the
person who asked, so Dashboards' own permissions decide. On Wazuh 5.x the queries and fields are
translated and the objects use the findings index pattern.
"""
from __future__ import annotations

import json
import re
import uuid
from datetime import datetime, timezone

from . import ai_charts, ai_v5

VIS = ('line', 'area', 'bar', 'pie', 'table', 'numeric')
DEFAULT_VIS = {'timeseries': 'line', 'bar': 'bar', 'table': 'table', 'number': 'numeric', 'messages': 'list'}
ALLOWED_VIS = {'timeseries': ('line', 'area', 'bar', 'table'),
               'bar': ('bar', 'pie', 'table'),
               'table': ('table',),
               'number': ('numeric',),
               'messages': ('list',)}
RANGES = {'8h': 'now-8h', '1d': 'now-24h', '7d': 'now-7d', '30d': 'now-30d'}
MAX_WIDGETS = ai_charts.MAX_SPECS
TITLE_MAX = 120
PATTERNS = {4: 'wazuh-alerts-*', 5: 'wazuh-findings-v5*'}      # the index patterns the Wazuh app creates
TIME_FIELDS = {4: 'timestamp', 5: '@timestamp'}
INDEX_REF = 'kibanaSavedObjectMeta.searchSourceJSON.index'
TABLE_PARAMS = {'percentageCol': '', 'perPage': 10, 'showMetricsAtAllLevels': False,
                'showPartialRows': False, 'showTotal': False, 'totalFunc': 'sum'}
AGG_NAME = {'card': 'cardinality', 'min': 'min', 'max': 'max', 'avg': 'avg', 'sum': 'sum'}


def _dumps(value) -> str:
    return json.dumps(value, ensure_ascii=False, separators=(',', ':'))


def _uid() -> str:
    return str(uuid.uuid4())


def _generation(major) -> int:
    return 5 if int(major or 4) >= 5 else 4


def pattern(major) -> str:
    return PATTERNS[_generation(major)]


def _query(q: str, major: int) -> str:
    q = '' if (q or '').strip() in ('*', '*:*') else (q or '').strip()
    return ai_v5.translate_query_string(q) if q and _generation(major) == 5 else q


def _field(name: str, major: int) -> str:
    return ai_v5.field(name) if _generation(major) == 5 else name


def _iso(v: str) -> datetime | None:
    try:
        d = datetime.fromisoformat(str(v).strip().replace('Z', '+00:00'))
    except ValueError:
        return None
    return d if d.tzinfo else d.replace(tzinfo=timezone.utc)


def timerange_for(choice: str, abs_from: str = '', abs_to: str = '') -> dict:
    """{'from', 'to'} as Dashboards takes it: relative 8h/1d/7d/30d, or absolute (UTC ISO)."""
    if choice in RANGES:
        return {'from': RANGES[choice], 'to': 'now'}
    if choice == 'custom':
        a, b = _iso(abs_from), _iso(abs_to)
        if a is None or b is None or b <= a:
            raise ValueError('custom range: a start before the end (ISO-8601)')
        return {k: d.astimezone(timezone.utc).strftime('%Y-%m-%dT%H:%M:%S.000Z') for k, d in (('from', a), ('to', b))}
    raise ValueError('range: one of 8h, 1d, 7d, 30d, custom')


# ---- one chart -> one saved object -----------------------------------------------------------

def _source(query: str) -> str:
    return _dumps({'filter': [], 'indexRefName': INDEX_REF, 'query': {'language': 'lucene', 'query': query}})


def _refs(major: int) -> list:
    return [{'id': pattern(major), 'name': INDEX_REF, 'type': 'index-pattern'}]


def _metric_aggs(metrics: list, major: int, lang: str) -> tuple:
    """(aggs, notes). Dashboards needs at least one; the count comes first because the terms order by it."""
    out, notes = [{'enabled': True, 'id': '1', 'params': {'customLabel': ai_charts.column_label('count', lang)},
                   'schema': 'metric', 'type': 'count'}], []
    for m in metrics:
        fn, fld = ai_charts.metric_parts(m)
        if fn == 'count':
            continue
        if _generation(major) == 5 and fld == 'rule.level' and fn != 'card':
            notes.append('level_word')           # 5.x findings carry a severity word: nothing to calculate
            continue
        out.append({'enabled': True, 'id': str(len(out) + 1), 'schema': 'metric', 'type': AGG_NAME[fn],
                    'params': {'field': _field(fld, major), 'customLabel': ai_charts.column_label(m, lang)}})
    return out, notes


def _terms(agg_id: str, name: str, size: int, schema: str, major: int, lang: str) -> dict:
    return {'enabled': True, 'id': agg_id, 'schema': schema, 'type': 'terms',
            'params': {'field': _field(name, major), 'missingBucket': False, 'missingBucketLabel': 'Missing',
                       'order': 'desc', 'orderBy': '1', 'otherBucket': False, 'otherBucketLabel': 'Other', 'size': size,
                       'customLabel': ai_charts.column_label(name, lang)}}


def _histogram(agg_id: str, schema: str, major: int, lang: str) -> dict:
    return {'enabled': True, 'id': agg_id, 'schema': schema, 'type': 'date_histogram',
            'params': {'drop_partials': False, 'extended_bounds': {}, 'field': TIME_FIELDS[_generation(major)],
                       'interval': 'auto', 'min_doc_count': 1, 'scaleMetricValues': False,
                       'useNormalizedOpenSearchInterval': True, 'customLabel': ai_charts.column_label('timestamp', lang)}}


def _xy(mode: str, horizontal: bool, label: str, stacked: bool) -> dict:
    """The params of a line, area, vertical or horizontal bar chart."""
    kind = 'histogram' if mode == 'bar' else mode
    return {
        'addLegend': True, 'addTimeMarker': False, 'addTooltip': True, 'legendPosition': 'right', 'times': [],
        'type': 'histogram' if mode == 'bar' else mode, 'grid': {'categoryLines': False}, 'labels': {'show': False},
        'categoryAxes': [{'id': 'CategoryAxis-1', 'type': 'category', 'position': 'left' if horizontal else 'bottom',
                          'scale': {'type': 'linear'}, 'show': True, 'style': {}, 'title': {},
                          'labels': {'filter': not horizontal, 'rotate': 0, 'show': True, 'truncate': 200 if horizontal else 100}}],
        'seriesParams': [{'data': {'id': '1', 'label': label}, 'drawLinesBetweenPoints': True, 'lineWidth': 2,
                          'interpolate': 'linear', 'mode': 'stacked' if stacked else 'normal', 'show': True,
                          'showCircles': True, 'type': kind, 'valueAxis': 'ValueAxis-1'}],
        'thresholdLine': {'color': '#E7664C', 'show': False, 'style': 'full', 'value': 10, 'width': 1},
        'valueAxes': [{'id': 'ValueAxis-1', 'name': 'LeftAxis-1' if not horizontal else 'BottomAxis-1', 'type': 'value',
                       'position': 'bottom' if horizontal else 'left', 'scale': {'mode': 'normal', 'type': 'linear'},
                       'show': True, 'style': {}, 'title': {'text': label},
                       'labels': {'filter': horizontal, 'rotate': 0, 'show': True, 'truncate': 100}}]}


def visualization(spec: dict, vis: str, title: str, major: int = 4, lang: str = 'en') -> tuple:
    """One spec -> (saved object, layout item, notes on what Dashboards shows differently)."""
    allowed = ALLOWED_VIS.get(spec['kind'], ('table',))
    if vis not in allowed:
        vis = DEFAULT_VIS.get(spec['kind'], 'table')
    if vis == 'list':
        fields = list(spec.get('fields') or [])
        return saved_search(spec.get('query') or '*', title, fields, major), {'role': 'wide', 'height': H_TABLE_LONG}, []
    aggs, notes = _metric_aggs(spec.get('metrics') or ['count'], major, lang)
    label = ai_charts.column_label('count', lang)
    groups = [g for g in spec.get('group_by') or []]
    first = len(aggs) + 1
    if spec['kind'] == 'timeseries':
        notes.append('time_auto')
        aggs = aggs[:1]
        aggs.append(_histogram('2', 'bucket' if vis == 'table' else 'segment', major, lang))
        if groups:
            aggs.append(_terms('3', groups[0], 5, 'bucket' if vis == 'table' else 'group', major, lang))
        item = {'role': 'half' if vis == 'table' else 'wide', 'height': H_CHART}
    elif vis == 'numeric':
        aggs = aggs[:1]
        item = {'role': 'kpi', 'height': H_NUMBER}
    else:
        size = max(1, min(int(spec.get('limit') or 10), 200))
        for i, g in enumerate(groups):
            # a rule and its description, a user and their addresses: the inner groups need fewer rows
            aggs.append(_terms(str(first + i), g, size if i == 0 else max(1, min(size, 5)),
                               'bucket' if vis == 'table' else 'segment', major, lang))
        wide = vis == 'table' and len(aggs) >= WIDE_TABLE_COLUMNS
        item = {'role': 'wide' if wide else 'half', 'height': H_TABLE_LONG if vis == 'table' and size > 10 else H_TABLE}
    if vis == 'table':
        kind, params = 'table', dict(TABLE_PARAMS)
    elif vis == 'numeric':
        kind = 'metric'
        params = {'addLegend': False, 'addTooltip': True, 'type': 'metric',
                  'metric': {'colorSchema': 'Green to Red', 'colorsRange': [{'from': 0, 'to': 10000}], 'invertColors': False,
                             'labels': {'show': True}, 'metricColorMode': 'None', 'percentageMode': False,
                             'style': {'bgColor': False, 'bgFill': '#000', 'fontSize': 40, 'labelColor': False, 'subText': ''},
                             'useRanges': False}}
    elif vis == 'pie':
        kind = 'pie'
        params = {'addLegend': True, 'addTooltip': True, 'isDonut': True, 'legendPosition': 'right', 'type': 'pie',
                  'labels': {'last_level': True, 'show': False, 'truncate': 100, 'values': True}}
    elif spec['kind'] == 'timeseries':
        kind = 'histogram' if vis == 'bar' else vis
        params = _xy(vis, False, label, bool(groups) and vis != 'line')
    else:
        kind, params = 'horizontal_bar', _xy('bar', True, label, False)
    obj = {'attributes': {'description': '', 'title': title, 'uiStateJSON': '{}', 'version': 1,
                          'visState': _dumps({'title': title, 'type': kind, 'aggs': aggs, 'params': params}),
                          'kibanaSavedObjectMeta': {'searchSourceJSON': _source(_query(spec.get('query') or '*', major))}},
           'id': _uid(), 'migrationVersion': {'visualization': '7.10.0'}, 'references': _refs(major), 'type': 'visualization'}
    return obj, item, notes


def saved_search(query: str, title: str, fields: list | None = None, major: int = 4) -> dict:
    """A Discover search of one query: the answer's fields first, then what every alert has."""
    if _generation(major) == 5:
        base = ['wazuh.rule.level', 'wazuh.rule.title', 'wazuh.agent.name']
    else:
        base = ['rule.level', 'rule.id', 'rule.description', 'agent.name']
    skip = {'timestamp', '@timestamp', 'full_log', '_source'}
    columns = list(dict.fromkeys(base + [_field(f, major) for f in fields or [] if f and f not in skip]))[:12]
    return {'attributes': {'columns': columns, 'description': '', 'hits': 0, 'title': title, 'version': 1,
                           'sort': [[TIME_FIELDS[_generation(major)], 'desc']],
                           'kibanaSavedObjectMeta': {'searchSourceJSON': _source(_query(query, major))}},
            'id': _uid(), 'migrationVersion': {'search': '7.9.3'}, 'references': _refs(major), 'type': 'search'}


# ---- the dashboard ---------------------------------------------------------------------------

# Dashboards' grid: 48 columns; a grid row is 20 px.
GRID = 48
H_NUMBER, H_CHART, H_TABLE, H_TABLE_LONG = 7, 14, 14, 18
KPI_PER_ROW = 4
WIDE_TABLE_COLUMNS = 4


def positions(items: list) -> dict:
    """A tidy grid: the single numbers first, side by side in one row (up to four, sharing the
    width, short so the figure is not blown up); then the rest in the picked order, two per row
    with both of a row given the taller height (a half-width widget is paired with the next
    half-width one, even past a wide one), while a time chart or a table with many columns takes
    the whole width. A half-width widget left without a partner takes the whole width, so no row
    ends in an empty gap."""
    pos, row = {}, 0
    kpis = [w for w, it in items if it['role'] == 'kpi']
    for i in range(0, len(kpis), KPI_PER_ROW):
        chunk = kpis[i:i + KPI_PER_ROW]
        # a last row of 1-3 shares the width too: no gap at its end
        widths = [GRID // len(chunk)] * len(chunk)
        widths[-1] += GRID - sum(widths)
        col = 0
        for w, wd in zip(chunk, widths):
            pos[w] = {'x': col, 'y': row, 'h': H_NUMBER, 'w': wd}
            col += wd
        row += H_NUMBER
    rest = [(w, it) for w, it in items if it['role'] != 'kpi']
    while rest:
        w, it = rest.pop(0)
        # a half-width widget is paired with the next half-width one, even past a wide one
        mate = next((k for k, (_, o) in enumerate(rest) if o['role'] == 'half'), None) \
            if it['role'] == 'half' else None
        if mate is not None:
            w2, it2 = rest.pop(mate)
            h = max(it['height'], it2['height'])
            pos[w] = {'x': 0, 'y': row, 'h': h, 'w': GRID // 2}
            pos[w2] = {'x': GRID // 2, 'y': row, 'h': h, 'w': GRID // 2}
            row += h
            continue
        pos[w] = {'x': 0, 'y': row, 'h': it['height'], 'w': GRID}
        row += it['height']
    return pos


def clean_title(s: str) -> str:
    s = re.sub(r'[\x00-\x1f\x7f]', ' ', str(s or '')).strip()
    return s[:TITLE_MAX]


def build(specs: list, picks: list, title: str, timerange: dict, description: str = '',
          major: int = 4, lang: str = 'en') -> tuple:
    """picks: [{'id': spec id, 'vis': ..., 'title': ...}] in display order.
    Returns (saved objects with the dashboard last, per-chart notes)."""
    by_id = {s['id']: s for s in specs}
    objects, items, notes = [], [], []
    for p in picks[:MAX_WIDGETS]:
        s = by_id.get(str(p.get('id')))
        if not s:
            continue
        name = clean_title(p.get('title') or s.get('title')) or s['id']
        obj, item, n = visualization(s, str(p.get('vis') or ''), name, major, lang)
        objects.append(obj)
        items.append((obj['id'], item))
        notes.append({'id': s['id'], 'notes': n})
    if not objects:
        raise ValueError('no chart picked')
    where = positions(items)
    panels, refs = [], []
    for i, obj in enumerate(objects):
        panels.append({'embeddableConfig': {'title': obj['attributes']['title']}, 'panelIndex': str(i + 1),
                       'gridData': dict(where[obj['id']], i=str(i + 1)), 'panelRefName': 'panel_%d' % i, 'version': '7.10.0'})
        refs.append({'id': obj['id'], 'name': 'panel_%d' % i, 'type': obj['type']})
    title = clean_title(title)
    dash = {'attributes': {'title': title, 'description': clean_title(description), 'hits': 0, 'version': 1,
                           'kibanaSavedObjectMeta': {'searchSourceJSON': _dumps(
                               {'filter': [], 'query': {'language': 'lucene', 'query': ''}})},
                           'optionsJSON': _dumps({'hidePanelTitles': False, 'useMargins': True}),
                           'panelsJSON': _dumps(panels), 'refreshInterval': {'pause': True, 'value': 0},
                           'timeRestore': True, 'timeFrom': timerange['from'], 'timeTo': timerange['to']},
            'id': _uid(), 'migrationVersion': {'dashboard': '7.9.3'}, 'references': refs, 'type': 'dashboard'}
    return objects + [dash], notes


def ndjson(objects: list) -> str:
    return '\n'.join(_dumps(o) for o in objects) + '\n'


def create(sess, base: str, objects: list) -> str:
    """Import the objects through a signed-in Dashboards session; the id of the last one.
    Without overwrite=true an existing id would be a conflict, never a replacement."""
    r = sess.post(base + '/api/saved_objects/_import', timeout=60,
                  files={'file': ('jt-wazuh-mgr-ai.ndjson', ndjson(objects).encode('utf-8'), 'application/ndjson')})
    try:
        d = r.json()
    except ValueError:
        d = {}
    if r.status_code >= 400 or not d.get('success'):
        errs = '; '.join('%s: %s' % (e.get('type'), (e.get('error') or {}).get('type') or e.get('error'))
                         for e in d.get('errors') or [])
        raise RuntimeError('Dashboards refused the objects (HTTP %d): %s' % (r.status_code, (errs or d.get('message') or r.text)[:300]))
    return objects[-1]['id']
