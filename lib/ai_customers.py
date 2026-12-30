# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Jason Cheng (Jason Tools)
"""Several customers (or departments, sites) on one Wazuh: whose agents are whose, how each one stands,
and a report for one of them.

A customer is a name with agent groups and agent name patterns; an agent belongs to every customer that
names it. This only sorts what is shown. It is NOT access control: everyone who signs in to jt-wazuh-mgr
sees the AI pages of every customer. The page says so where customers are set up.
"""
from __future__ import annotations

import fnmatch
import json
import time

from . import ai_indexer, ai_store

ALERTS = 'wazuh-alerts-*'
MAX_CUSTOMERS, MAX_ENTRIES = 200, 200
DAYS = (7, 30, 90)
TOP = 15


class CustomerError(Exception):
    pass


def _entries(v, what: str) -> list:
    if not isinstance(v, (list, tuple, type(None))):
        raise CustomerError('%s: a list, one per line' % what)
    out = list(dict.fromkeys(str(x).strip() for x in v or [] if str(x).strip()))
    if len(out) > MAX_ENTRIES or any(len(x) > 128 or any(ord(c) < 32 for c in x) for x in out):
        raise CustomerError('%s: at most %d entries of 128 characters' % (what, MAX_ENTRIES))
    return out


def clean(raw) -> list:
    """The list of customers to store. The whole list is saved at once; the caller compares what it was based on."""
    if not isinstance(raw, list) or len(raw) > MAX_CUSTOMERS:
        raise CustomerError('At most %d customers' % MAX_CUSTOMERS)
    out, seen = [], set()
    for c in raw:
        c = c if isinstance(c, dict) else {}
        name = str(c.get('name') or '').strip()
        if not name or len(name) > 100 or any(ord(x) < 32 for x in name):
            raise CustomerError('Give every customer a name of at most 100 characters')
        if name.lower() in seen:
            raise CustomerError('There are two customers with the name %s' % name)
        seen.add(name.lower())
        groups, agents = _entries(c.get('groups'), 'Groups'), _entries(c.get('agents'), 'Agents')
        if not groups and not agents:
            raise CustomerError('%s: name at least one agent group or agent' % name)
        out.append({'name': name, 'groups': groups, 'agents': agents})
    return sorted(out, key=lambda c: c['name'].lower())


def groups_of(agent: dict) -> list:
    g = agent.get('group')
    return [x.strip() for x in (g.split(',') if isinstance(g, str) else g or []) if str(x).strip()]


def belongs(customer: dict, agent: dict) -> bool:
    if str(agent.get('id')) == '000':
        return False
    name = str(agent.get('name') or '').lower()
    return bool(set(groups_of(agent)) & set(customer['groups'])) or any(fnmatch.fnmatchcase(name, p.lower()) for p in customer['agents'])


def names(customer: str, settings: dict, agents: list) -> set:
    """The names of one customer's agents; nobody when there is no such customer."""
    c = next((x for x in settings.get('customers') or [] if x['name'] == customer), None)
    return {a.get('name') for a in agents if belongs(c, a)} if c else set()


def _rows(fn) -> list:
    """The stored rows of another page, or none when it was not computed yet."""
    try:
        return fn()
    except Exception:  # noqa: BLE001
        return []


def _mine(names: set, cases: list) -> list:
    return [c for c in cases if any(m.get('agent_name') in names for m in c.get('members') or [])]


def _stored(settings: dict) -> dict:
    from . import ai_cases, ai_casework, ai_health, ai_patch, ai_risk
    limits = ai_casework.sla(settings)
    return {'risk': _rows(lambda: [r for r in ai_risk.view(settings)['rows'] if r['kind'] == 'agent']),
            'gaps': _rows(lambda: [r for r in ai_health.view()['rows'] if not r['expected']]),
            'urgent': _rows(lambda: ai_patch.urgent_agents()),
            'cases': _rows(lambda: [ai_casework.decorate(c, limits) for c in ai_cases.list_cases('open', 500)])}


def overview(settings: dict, agents: list) -> dict:
    """One row per customer, from what the other pages stored, and the agents that belong to nobody."""
    customers, stored, rows, owned = settings.get('customers') or [], _stored(settings), [], set()
    for c in customers:
        mine = [a for a in agents if belongs(c, a)]
        names = {a.get('name') for a in mine}
        owned |= {a.get('id') for a in mine}
        risk = [r for r in stored['risk'] if r['name'] in names]
        cases = _mine(names, stored['cases'])
        rows.append(dict(c, agents_list=sorted(names), count=len(mine), away=sum(1 for a in mine if a.get('status') != 'active'),
                         risk=round(risk[0]['score']) if risk else 0, band=risk[0]['band'] if risk else 'low', riskiest=risk[0]['name'] if risk else '',
                         cases=len(cases), late=sum(1 for x in cases if x['ack_overdue'] or x['close_overdue']), gaps=sum(1 for r in stored['gaps'] if r['agent'] in names and r['severity'] == 'high'),
                         patches=sum(1 for x in stored['urgent'] if x in names)))
    left = sorted(a.get('name') or '' for a in agents if str(a.get('id')) != '000' and a.get('id') not in owned)
    return {'rows': rows, 'customers': customers, 'nobody': left[:500], 'nobody_count': len(left)}


def _alerts(names: list, days: int) -> dict:
    """What the alerts of these agents say. Counted by the indexer, not from a sample."""
    base = [{'range': {'timestamp': {'gte': 'now-%dd' % days}}}, {'terms': {'agent.name': names[:20000]}}]
    d = ai_indexer.search(ALERTS, {'size': 0, 'track_total_hits': True, 'query': {'bool': {'filter': base}}, 'aggs': {
        'high': {'filter': {'range': {'rule.level': {'gte': 12}}}, 'aggs': {
            'rules': {'terms': {'field': 'rule.id', 'size': TOP}, 'aggs': {'one': {'top_hits': {'size': 1, 'sort': [{'timestamp': 'desc'}], '_source': ['rule.description', 'rule.level']}},
                                                                           'agents': {'terms': {'field': 'agent.name', 'size': 5}}}}}},
        'medium': {'filter': {'range': {'rule.level': {'gte': 7, 'lt': 12}}}},
        'agents': {'terms': {'field': 'agent.name', 'size': TOP}}}})
    a = d.get('aggregations') or {}
    rules = []
    for b in ((a.get('high') or {}).get('rules') or {}).get('buckets') or []:
        r = ((((b.get('one') or {}).get('hits') or {}).get('hits') or [{}])[0].get('_source') or {}).get('rule') or {}
        rules.append({'rule_id': str(b['key']), 'count': b['doc_count'], 'level': r.get('level'), 'description': str(r.get('description') or '')[:200],
                      'agents': [str(x['key']) for x in (b.get('agents') or {}).get('buckets') or []]})
    return {'total': int(((d.get('hits') or {}).get('total') or {}).get('value') or 0), 'high': int((a.get('high') or {}).get('doc_count') or 0),
            'medium': int((a.get('medium') or {}).get('doc_count') or 0), 'rules': rules,
            'agents': [{'agent': str(b['key']), 'count': b['doc_count']} for b in (a.get('agents') or {}).get('buckets') or []]}


def report(name: str, days: int, settings: dict, agents: list, now: float | None = None) -> dict:
    """Everything the report of one customer says. Only this customer's agents are named: a case shared with
    another customer lists the incidents on this customer's agents and says that there are others."""
    from . import ai_cases, ai_patch
    c = next((x for x in settings.get('customers') or [] if x['name'] == name), None)
    if not c:
        raise CustomerError('Not found')
    if days not in DAYS:
        raise CustomerError('7, 30 or 90 days')
    now = now or time.time()
    mine = [a for a in agents if belongs(c, a)]
    names = {a.get('name') for a in mine}
    if not mine:
        raise CustomerError('No agent belongs to this customer')
    stored, cases = _stored(settings), []
    for x in _mine(names, ai_cases.list_cases('all', 2000)):
        if (x.get('opened') or x.get('ts') or 0) < now - days * 86400 and not (x['status'] == 'open' or (x.get('closed') or 0) >= now - days * 86400):
            continue
        own = [m for m in x['members'] if m.get('agent_name') in names]
        top = max(own, key=lambda m: m.get('level') or 0)
        cases.append({'id': x['id'], 'title': top.get('description') or 'rule %s' % top.get('rule_id'), 'agents': sorted({m['agent_name'] for m in own}), 'level': max(m.get('level') or 0 for m in own),
                      'opened': x.get('opened') or x.get('ts'), 'closed': x.get('closed'), 'status': x['status'], 'resolution': x.get('resolution') or '',
                      'elsewhere': len(own) < len(x['members'])})
    err, alerts = '', None
    try:
        alerts = _alerts(sorted(names), days)
    except ai_indexer.IndexerError as e:
        err = str(e)[:300]
    risk = [{'agent': r['name'], 'score': round(r['score']), 'band': r['band'], 'why': [i.get('description') or i.get('rule_id') for i in r['inputs'][:3]]} for r in stored['risk'] if r['name'] in names]
    updates = lambda limit=0, **want: ai_patch.select(settings, now, limit, names, **want)      # noqa: E731
    count, first = updates(TOP)
    return {'name': name, 'days': days, 'created': now, 'alerts': alerts, 'alerts_error': err,
            'agents': {'count': len(mine), 'away': sorted(a.get('name') for a in mine if a.get('status') != 'active')},
            'cases': sorted(cases, key=lambda x: -(x['opened'] or 0)), 'risk': risk[:TOP],
            'gaps': [{k: r.get(k) for k in ('code', 'agent', 'source', 'severity', 'first')} for r in stored['gaps'] if r['agent'] in names][:50],
            'patches': {'open': count, 'urgent': updates(priorities=(1,))[0], 'overdue': updates(overdue=True)[0],
                        'top': [{'agent': i['agent'], 'package': i['package'], 'cves': i.get('cves') or 0, 'priority': i['priority'], 'due': i['due']} for i in first]}}


def same(a, b) -> bool:
    return json.dumps(a or [], sort_keys=True) == json.dumps(b or [], sort_keys=True)
