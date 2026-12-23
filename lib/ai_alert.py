"""A search an AI answer ran -> an Alerting monitor of the indexer.

Create only, with the indexer sign-in of the person who asked: nothing is changed or deleted, and the
password is used for the request and not stored. OpenSearch Alerting is part of both the Wazuh 4.x and
the 5.x indexer; on 5.x the query and the field are translated and the findings are searched.
"""
from __future__ import annotations

import re

from . import ai_tools, ai_v5

OPS = ('>', '>=')
WINDOW_MIN = (1, 1440)           # minutes searched each run (1 minute .. 1 day)
EVERY_MIN = (1, 1440)            # minutes between runs
THRESHOLD = (0, 10_000_000)
MAX_TITLE = 200
MAX_NOTIFICATIONS = 10
ALERTING = '/_plugins/_alerting'
CHANNELS = '/_plugins/_notifications/configs'
PREFIX = '[jt-wazuh-mgr AI] '
_ID = re.compile(r'[A-Za-z0-9_\-]{1,64}')
_FIELD = re.compile(r'[A-Za-z0-9_@.\-]{1,100}')
_SEVERITY = {1: '4', 2: '3', 3: '1'}          # low, normal, high -> Alerting's 5 (lowest) .. 1 (highest)


class AlertError(ValueError):
    """A value the monitor cannot be made from (the message says which)."""


def clean_title(s) -> str:
    return re.sub(r'\s+', ' ', str(s or '')).strip()[:MAX_TITLE]


def _int(value) -> int:
    if isinstance(value, bool) or (isinstance(value, float) and value != int(value)):
        raise ValueError
    return int(value)


def definition(*, title: str, query: str, op: str, threshold, window_min, every_min, group_by: str = '',
               notifications: list | None = None, priority: int = 2, description: str = '',
               enable: bool = False, major: int = 4) -> dict:
    """The monitor: count the query's alerts over the last window_min minutes, every every_min minutes;
    it triggers when the count (per group_by value, when given) is op threshold."""
    title = clean_title(title)
    if not title:
        raise AlertError('Give the alert a title')
    if op not in OPS:
        raise AlertError('The condition must be > or >=')
    try:
        threshold, window_min, every_min = _int(threshold), _int(window_min), _int(every_min)
    except (TypeError, ValueError, OverflowError):
        raise AlertError('The threshold, the time range and the interval must be whole numbers') from None
    if not THRESHOLD[0] <= threshold <= THRESHOLD[1]:
        raise AlertError('The threshold must be between %d and %d' % THRESHOLD)
    if not WINDOW_MIN[0] <= window_min <= WINDOW_MIN[1]:
        raise AlertError('The time range must be between %d and %d minutes' % WINDOW_MIN)
    if not EVERY_MIN[0] <= every_min <= EVERY_MIN[1]:
        raise AlertError('The interval must be between %d and %d minutes' % EVERY_MIN)
    group_by = str(group_by or '').strip()
    if group_by and not _FIELD.fullmatch(group_by):
        raise AlertError('The field to group by is not a field name')
    five = int(major or 4) >= 5
    q = str(query or '').strip()
    q = '*' if q in ('', '*', '*:*') else q
    index, time_field = ai_tools.ALERTS, 'timestamp'
    if five:
        index, time_field = ai_v5.FINDINGS_5, '@timestamp'
        q = q if q == '*' else ai_v5.translate_query_string(q)
        group_by = ai_v5.field(group_by) if group_by else ''
    search = {'size': 0, 'query': {'bool': {
        'must': [ai_tools._qs(q)],
        'filter': [{'range': {time_field: {'gte': '{{period_end}}||-%dm' % window_min, 'lte': '{{period_end}}',
                                           'format': 'epoch_millis'}}}]}}}
    what = '%s %d within %d min' % (op, threshold, window_min)
    severity = _SEVERITY.get(priority, _SEVERITY[2])
    ids = [n for n in dict.fromkeys(notifications or []) if isinstance(n, str) and _ID.fullmatch(n)][:MAX_NOTIFICATIONS]
    note = [str(description or '')[:1000].strip()] if str(description or '').strip() else []
    lines = ['{{ctx.monitor.name}}', 'Condition: %s%s' % (what, (' for one value of ' + group_by) if group_by else '')]
    if group_by:
        lines.append('{{#ctx.newAlerts}}\n%s: {{bucket_keys}}\n{{/ctx.newAlerts}}' % group_by)
    else:
        lines.append('Matching alerts: {{ctx.results.0.hits.total.value}}')
    lines.append('Period: {{ctx.periodStart}} - {{ctx.periodEnd}}')
    actions = [{'name': 'notify %d' % (i + 1), 'destination_id': n,
                'subject_template': {'source': '{{ctx.monitor.name}}', 'lang': 'mustache'},
                'message_template': {'source': '\n'.join(lines + note), 'lang': 'mustache'},
                'throttle_enabled': not group_by}
               for i, n in enumerate(ids)]
    for a in actions:
        if group_by:       # one message for the new values, none for the ones that still match
            a['action_execution_policy'] = {'action_execution_scope': {'per_execution': {}}}
        else:
            a['throttle'] = {'value': every_min, 'unit': 'MINUTES'}
    monitor = {'type': 'monitor', 'enabled': bool(enable), 'name': PREFIX + title,
               'schedule': {'period': {'interval': every_min, 'unit': 'MINUTES'}},
               'inputs': [{'search': {'indices': [index], 'query': search}}]}
    if group_by:
        monitor['monitor_type'] = 'bucket_level_monitor'
        search['aggregations'] = {'groups': {'composite': {
            'size': 1000, 'sources': [{group_by.replace('.', '_'): {'terms': {'field': group_by}}}]}}}
        monitor['triggers'] = [{'bucket_level_trigger': {
            'name': what, 'severity': severity, 'actions': actions,
            'condition': {'buckets_path': {'count': '_count'}, 'parent_bucket_path': 'groups',
                          'script': {'source': 'params.count %s %d' % (op, threshold), 'lang': 'painless'}}}}]
    else:
        monitor['monitor_type'] = 'query_level_monitor'
        search['track_total_hits'] = True
        monitor['triggers'] = [{'query_level_trigger': {
            'name': what, 'severity': severity, 'actions': actions,
            'condition': {'script': {'source': 'ctx.results[0].hits.total.value %s %d' % (op, threshold),
                                     'lang': 'painless'}}}}]
    return monitor


def create(ix, monitor: dict) -> str:
    """POST the monitor; returns its id. ix is a pack5.Indexer signed in by the person who asked."""
    d = ix.call('POST', ALERTING + '/monitors', monitor)
    mid = d.get('_id') if isinstance(d, dict) else None
    if not isinstance(mid, str) or not _ID.fullmatch(mid):
        raise RuntimeError('The indexer did not return a monitor id')
    return mid


def notifications(ix) -> list:
    """The notification channels that may be attached: id, title, type (never their settings).
    An active response channel is left out: an alert made from an answer only informs."""
    d = ix.call('GET', CHANNELS + '?max_items=500', ok=(200, 404))
    out = []
    for c in d.get('config_list') or []:
        cfg = c.get('config') or {}
        kind = str(cfg.get('config_type') or '')
        if kind in ('active_response', 'smtp_account', 'ses_account', 'email_group') or not _ID.fullmatch(str(c.get('config_id') or '')):
            continue
        out.append({'id': c['config_id'], 'title': str(cfg.get('name') or '')[:200], 'type': kind[:60],
                    'enabled': bool(cfg.get('is_enabled', True))})
    return sorted(out, key=lambda c: c['title'].lower())
