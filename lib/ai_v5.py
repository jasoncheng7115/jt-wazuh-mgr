# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Jason Cheng (Jason Tools)
"""Wazuh 5.x (beta): read findings as if they were 4.x alerts.

4.x writes every alert to wazuh-alerts-*. 5.0 writes decoded events to wazuh-events-v5-* and what a
Sigma detector matched to wazuh-findings-v5-* (checked on a 5.0.0 GA manager, 2026-12-18), with other
field names (ECS / Wazuh Common Schema) and a severity word instead of a level number. Everything in
jt-wazuh-mgr that reads alerts (AI response, AI chat, cases, the Active Response tab) asks for
wazuh-alerts-* with 4.x field names; ai_indexer passes those requests through here on a 5.x manager:

* translate_body(): the index becomes wazuh-findings-v5-*, 4.x field names become 5.x ones in every
  clause, aggregation, sort and query string, and level numbers become severity words.
* translate_response(): each finding comes back shaped like a 4.x alert (rule.id, rule.level,
  rule.description, agent, data.srcip, ...), aggregation keys of levels and rules as 4.x would give.

4.x never goes through this module. Field names the map does not know pass unchanged, so a 5.x field
name asked for directly works too.
"""
from __future__ import annotations

import copy
import re

from . import ai_query

ALERTS_4 = 'wazuh-alerts-*'
FINDINGS_5 = 'wazuh-findings-v5-*'
EVENTS_5 = 'wazuh-events-v5-*'

# 4.x alert field -> 5.x finding field
FIELD_MAP = {
    'timestamp': '@timestamp',
    'rule.id': 'wazuh.rule.sigma_id',
    'rule.level': 'wazuh.rule.level',
    'rule.description': 'wazuh.rule.title',
    'rule.groups': 'wazuh.rule.tags',
    'rule.mitre.id': 'wazuh.rule.mitre.technique.id',
    'rule.mitre.technique': 'wazuh.rule.mitre.technique.name',
    'rule.mitre.tactic': 'wazuh.rule.mitre.tactic.name',
    'agent.id': 'wazuh.agent.id',
    'agent.name': 'wazuh.agent.name',
    'manager.name': 'wazuh.cluster.node',
    'cluster.node': 'wazuh.cluster.node',
    'cluster.name': 'wazuh.cluster.name',
    'decoder.name': 'wazuh.integration.name',
    'location': 'wazuh.protocol.location',
    'full_log': 'event.original',
    'id': 'event.doc_id',
    'data.srcip': 'source.ip',
    'data.src_ip': 'source.ip',
    'data.dstip': 'destination.ip',
    'data.dest_ip': 'destination.ip',
    'data.srcport': 'source.port',
    'data.dstport': 'destination.port',
    'data.srcuser': 'source.user.name',
    'data.dstuser': 'user.name',
    'data.url': 'url.original',
    'data.protocol': 'network.protocol',
    'data.status': 'event.outcome',
    'data.command': 'process.command_line',
    'data.audit.command': 'process.command_line',
    'data.audit.exe': 'process.executable',
    'data.win.eventdata.image': 'process.executable',
    'data.vulnerability.cve': 'vulnerability.id',
    'syscheck.path': 'file.path',
}
# more 4.x names a query may use; an alert carries one of them only when no name above shows its value
ALSO = {
    'predecoder.hostname': 'host.hostname',
    'predecoder.program_name': 'process.name',
    'data.id': 'http.response.status_code',
    'data.action': 'event.action',
    'data.win.system.eventID': 'event.code',
    'data.win.eventdata.commandLine': 'process.command_line',
    'data.win.eventdata.originalFileName': 'process.pe.original_file_name',
    'data.win.eventdata.parentImage': 'process.parent.executable',
    'data.win.eventdata.parentCommandLine': 'process.parent.command_line',
    'data.win.eventdata.user': 'user.name',
    'data.win.eventdata.targetUserName': 'user.target.name',
    'data.win.eventdata.targetFilename': 'file.path',
    'data.win.eventdata.ipAddress': 'source.ip',
    'data.win.eventdata.sourceIp': 'source.ip',
    'data.win.eventdata.destinationIp': 'destination.ip',
    'data.win.eventdata.destinationPort': 'destination.port',
    'data.win.eventdata.queryName': 'dns.question.name',
    'data.vulnerability.severity': 'vulnerability.severity',
    'syscheck.md5_after': 'file.hash.md5',
    'syscheck.sha1_after': 'file.hash.sha1',
    'syscheck.sha256_after': 'file.hash.sha256',
    'rule.pci_dss': 'wazuh.rule.compliance.pci_dss',
    'rule.gdpr': 'wazuh.rule.compliance.gdpr',
    'rule.hipaa': 'wazuh.rule.compliance.hipaa',
    'rule.nist_800_53': 'wazuh.rule.compliance.nist_800_53',
    'rule.tsc': 'wazuh.rule.compliance.tsc',
}
SEARCH_LOG = 'message'      # event.original is stored but not searchable
REVERSE = {}
for _k, _v in FIELD_MAP.items():
    REVERSE.setdefault(_v, _k)

# 4.x level ranges of each Sigma severity, as the packs were ported (3 informational, 4-6 low,
# 7-9 medium, 10-12 high, 13-15 critical). A severity reads back as the top of its range, so
# "level 12 or more" still means high and critical.
LEVELS = (('informational', 0, 3), ('low', 4, 6), ('medium', 7, 9), ('high', 10, 12), ('critical', 13, 16))


def level_number(sev) -> int:
    for name, _lo, hi in LEVELS:
        if str(sev).lower() == name:
            return min(hi, 15)
    try:
        return int(sev)
    except (TypeError, ValueError):
        return 0


def severities(lo=None, hi=None, lo_strict=False, hi_strict=False):
    """The severity words whose level range meets lo..hi (inclusive unless strict)."""
    out = []
    for name, a, b in LEVELS:
        if lo is not None and (b <= lo if lo_strict else b < lo):
            continue
        if hi is not None and (a >= hi if hi_strict else a > hi):
            continue
        out.append(name)
    return out


def rule_number(sigma_id, tags=None) -> str:
    """The 4.x rule ID of a finding: our packs tag jt.rule.<id>; their Sigma ids end in -<id>."""
    for t in tags or []:
        m = re.match(r'^jt\.rule\.(\d+)$', str(t))
        if m:
            return m.group(1)
    m = re.search(r'-(\d{3,7})$', str(sigma_id or ''))
    return m.group(1) if m else str(sigma_id or '')


def field(name):
    return FIELD_MAP.get(name) or ALSO.get(name, name)


def search_field(name):
    """The field a clause has to look in: the log line itself is only searchable as `message`."""
    return SEARCH_LOG if name in ('full_log', 'event.original') else field(name)


def _num(v):
    try:
        return float(v)
    except (TypeError, ValueError):
        return None


def _level_clause(kind, value):
    """A clause on rule.level as one on the severity word."""
    if kind == 'range':
        lo = hi = None
        lo_s = hi_s = False
        for op, v in (value or {}).items():
            n = _num(v)
            if n is None:
                continue
            if op in ('gte', 'gt'):
                lo, lo_s = n, op == 'gt'
            elif op in ('lte', 'lt'):
                hi, hi_s = n, op == 'lt'
        sev = severities(lo, hi, lo_s, hi_s)
    else:
        vals = value if isinstance(value, list) else [value]
        sev = []
        for v in vals:
            v = v.get('value') if isinstance(v, dict) else v
            n = _num(v)
            if n is None:
                sev.append(str(v).lower())
            else:
                sev += severities(n, n)
    return {'terms': {'wazuh.rule.level': sorted(set(sev)) or ['none']}}


def _rule_id_clause(value):
    vals = value if isinstance(value, list) else [value]
    should = []
    for v in vals:
        v = v.get('value') if isinstance(v, dict) else v
        v = str(v)
        if re.match(r'^\d{1,7}$', v):
            should.append({'term': {'wazuh.rule.tags': 'jt.rule.' + v}})
            should.append({'wildcard': {'wazuh.rule.sigma_id': '*-' + v}})
        should.append({'term': {'wazuh.rule.sigma_id': v}})
        should.append({'term': {'wazuh.rule.id': v}})
    return {'bool': {'should': should, 'minimum_should_match': 1}}


FIELD_CLAUSES = ('term', 'terms', 'match', 'match_phrase', 'match_phrase_prefix', 'prefix', 'wildcard',
                 'regexp', 'fuzzy', 'range')


def _query(q):
    if isinstance(q, list):
        return [_query(x) for x in q]
    if not isinstance(q, dict):
        return q
    out = {}
    for k, v in q.items():
        if k in FIELD_CLAUSES and isinstance(v, dict) and v:
            fname = next(iter(v))
            extra = {kk: vv for kk, vv in v.items() if kk != fname}
            if fname == 'rule.level':
                return _level_clause('range' if k == 'range' else 'terms', v[fname])
            if fname == 'rule.id' and k in ('term', 'terms', 'match', 'match_phrase'):
                return _rule_id_clause(v[fname])
            out[k] = {search_field(fname): v[fname], **extra}
        elif k == 'exists' and isinstance(v, dict):
            out[k] = {**v, 'field': search_field(v.get('field'))}
        elif k in ('query_string', 'simple_query_string') and isinstance(v, dict):
            nv = dict(v)
            nv['query'] = translate_query_string(v.get('query', ''))
            if 'fields' in v:
                nv['fields'] = [search_field(f) for f in v['fields']]
            if 'default_field' in v:
                nv['default_field'] = search_field(v['default_field'])
            out[k] = nv
        else:
            out[k] = _query(v)
    return out


_QS_LEVEL = re.compile(r'\brule\.level\s*:\s*(?:(>=|<=|>|<)\s*(\d+)|\[\s*(\d+|\*)\s+TO\s+(\d+|\*)\s*\]|(\d+))')
_QS_RULEID = re.compile(r'\brule\.id\s*:\s*"?(\d{1,7})"?')
_QS_FIELD = re.compile(r'(?<![\w.@])(' + '|'.join(re.escape(k) for k in sorted({**ALSO, **FIELD_MAP}, key=len, reverse=True)) + r')(?=\s*:)')


def _level_leaf(kind, value):
    """The severity words of one clause on rule.level, or None when it is not a level."""
    lo = hi = None
    lo_s = hi_s = False
    if kind == 'cmp':
        op, n = value[0], _num(str(value[1]).strip('"'))
        if n is None:
            return None
        if op[0] == '>':
            lo, lo_s = n, op == '>'
        else:
            hi, hi_s = n, op == '<'
    elif kind in ('range', 'raw'):
        m = re.match(r'^([\[{])\s*"?([\d.]+|\*)"?\s+TO\s+"?([\d.]+|\*)"?\s*([\]}])$', str(value))
        if not m:
            return None
        lo, hi = (None if x == '*' else _num(x) for x in (m.group(2), m.group(3)))
        lo_s, hi_s = m.group(1) == '{', m.group(4) == '}'
    elif kind in ('bare', 'quoted'):
        if value == '*':
            return [x[0] for x in LEVELS]
        lo = hi = _num(value)
        if lo is None:
            return [value.lower()] if value.lower() in [x[0] for x in LEVELS] else None
    else:
        return None
    return severities(lo, hi, lo_s, hi_s)


def _rule_id_leaf(kind, value):
    if kind in ('bare', 'quoted') and re.match(r'^\d{1,7}$', value):
        return '(wazuh.rule.tags:"jt.rule.%s" OR wazuh.rule.sigma_id:*-%s)' % (value, value)
    if kind == 'bare' and re.match(r'^[\d*?]*\d[\d*?]*$', value):
        return '(wazuh.rule.tags:jt.rule.%s OR wazuh.rule.sigma_id:*-%s)' % (value, value)
    if kind == 'regex' and re.match(r'^[\d<>|()\[\]{}.*+?-]+$', value[0]):
        return 'wazuh.rule.tags:/jt\\.rule\\.(%s)/' % value[0]
    if kind in ('range', 'raw'):
        m = re.match(r'^\[\s*"?(\d+)"?\s+TO\s+"?(\d+)"?\s*\]$', str(value))
        if m:
            return 'wazuh.rule.tags:/jt\\.rule\\.<%s-%s>/' % m.groups()
    return None


def _clause_5(name, kind, value, text):
    """One clause of a query string for findings."""
    if name is None:
        return text
    if name == '_exists_':
        return '_exists_:%s' % search_field(str(value).strip('"'))
    if name == 'rule.level':
        sev = _level_leaf(kind, value)
        if sev is not None:
            return 'wazuh.rule.level:(%s)' % (' OR '.join(sev) or 'none')
    if name == 'rule.id':
        got = _rule_id_leaf(kind, value)
        if got:
            return got
    new = search_field(name)
    return text if new == name else new + text[len(name):]


def translate_query_string(qs: str) -> str:
    """A Lucene query string with 4.x field names, for 5.x findings."""
    qs = qs or ''
    try:
        return ai_query.translate(qs, _clause_5)
    except (ai_query.Unparsed, ai_query.QueryProblem):
        return _translate_plain(qs)


def _translate_plain(qs: str) -> str:
    """The same for a text the parser cannot read: names and levels are replaced where they stand."""
    def lvl(m):
        if m.group(1):
            n = float(m.group(2))
            op = m.group(1)
            sev = severities(n if op.startswith('>') else None, n if op.startswith('<') else None,
                             op == '>', op == '<')
        elif m.group(5):
            n = float(m.group(5))
            sev = severities(n, n)
        else:
            lo = None if m.group(3) == '*' else float(m.group(3))
            hi = None if m.group(4) == '*' else float(m.group(4))
            sev = severities(lo, hi)
        return 'wazuh.rule.level:(' + (' OR '.join(sev) or 'none') + ')'
    qs = _QS_LEVEL.sub(lvl, qs or '')
    qs = _QS_RULEID.sub(lambda m: '(wazuh.rule.tags:"jt.rule.%s" OR wazuh.rule.sigma_id:*-%s)' % (m.group(1), m.group(1)), qs)
    return _QS_FIELD.sub(lambda m: search_field(m.group(1)), qs)


def _aggs(aggs, notes):
    out = {}
    for name, spec in (aggs or {}).items():
        if not isinstance(spec, dict):
            out[name] = spec
            continue
        ns = {}
        for kind, body in spec.items():
            if kind in ('aggs', 'aggregations'):
                ns[kind] = _aggs(body, notes)
            elif kind == 'filter':
                ns[kind] = _query(body)
            elif kind == 'filters' and isinstance(body, dict):
                nb = dict(body)
                if isinstance(body.get('filters'), dict):
                    nb['filters'] = {k: _query(v) for k, v in body['filters'].items()}
                elif isinstance(body.get('filters'), list):
                    nb['filters'] = [_query(v) for v in body['filters']]
                ns[kind] = nb
            elif kind in ('max', 'min', 'avg', 'sum') and isinstance(body, dict) and body.get('field') == 'rule.level':
                # a severity word cannot be calculated with: ask for the words and calculate here
                ns['terms'] = {'field': field('rule.level'), 'size': 10}
                notes.setdefault('__levels__', {})[name] = kind
            elif isinstance(body, dict) and 'field' in body:
                nb = dict(body)
                nb['field'] = field(body['field'])
                if body['field'] in ('rule.level', 'rule.id'):
                    notes[name] = body['field']
                if kind in ('date_histogram',) and body['field'] == 'timestamp':
                    nb['field'] = '@timestamp'
                ns[kind] = nb
            elif kind == 'multi_terms' and isinstance(body, dict):
                nb = dict(body)
                nb['terms'] = [{**t, 'field': field(t.get('field'))} for t in body.get('terms') or []]
                notes[name] = [t.get('field') for t in body.get('terms') or []]
                ns[kind] = nb
            elif kind == 'top_hits' and isinstance(body, dict):
                nb = dict(body)
                if isinstance(body.get('_source'), list):
                    nb['_source'] = _source_list(body['_source'])
                if 'sort' in body:
                    nb['sort'] = _sort(body['sort'])
                ns[kind] = nb
                notes.setdefault('__top_hits__', set()).add(name)
            else:
                ns[kind] = body
        out[name] = ns
    return out


def _sort(sort):
    if isinstance(sort, list):
        return [_sort(s) for s in sort]
    if isinstance(sort, dict):
        return {field(k): v for k, v in sort.items()}
    if isinstance(sort, str):
        return field(sort)
    return sort


def _source_list(fields):
    out = set()
    for f in fields:
        out.add(field(f))
        out.add(f)
    # what to_alert() needs to rebuild a 4.x shaped document
    out.update(('@timestamp', 'wazuh.rule.*', 'wazuh.agent.id', 'wazuh.agent.name', 'event.doc_id'))
    return sorted(out)


def translate_body(body: dict) -> tuple:
    """(5.x body, notes for translate_response)."""
    b = copy.deepcopy(body or {})
    notes = {}
    if 'query' in b:
        b['query'] = _query(b['query'])
    for key in ('aggs', 'aggregations'):
        if key in b:
            b[key] = _aggs(b[key], notes)
    if 'sort' in b:
        b['sort'] = _sort(b['sort'])
    if isinstance(b.get('_source'), list):
        b['_source'] = _source_list(b['_source'])
    elif isinstance(b.get('_source'), dict):
        src = dict(b['_source'])
        for k in ('includes', 'excludes'):
            if isinstance(src.get(k), list):
                src[k] = _source_list(src[k]) if k == 'includes' else [field(f) for f in src[k]]
        b['_source'] = src
    if isinstance(b.get('fields'), list):
        b['fields'] = [field(f) if isinstance(f, str) else f for f in b['fields']]
    return b, notes


def _get(d, path):
    for p in path.split('.'):
        if not isinstance(d, dict):
            return None
        d = d.get(p)
    return d


def _set(d, path, v):
    parts = path.split('.')
    for p in parts[:-1]:
        d = d.setdefault(p, {})
        if not isinstance(d, dict):
            return
    d[parts[-1]] = v


def to_alert(src: dict) -> dict:
    """A 5.x finding shaped like a 4.x alert (the finding itself stays under 'v5')."""
    src = src or {}
    rule = _get(src, 'wazuh.rule') or {}
    tags = rule.get('tags') or []
    mitre = rule.get('mitre') or {}
    out = {
        'timestamp': src.get('@timestamp'),
        'rule': {'id': rule_number(rule.get('sigma_id'), tags), 'level': level_number(rule.get('level')),
                 'description': rule.get('title') or '', 'groups': tags, 'sigma_id': rule.get('sigma_id'),
                 'uuid': rule.get('id'),
                 'mitre': {'id': _get(mitre, 'technique.id') or [], 'technique': _get(mitre, 'technique.name') or [],
                           'tactic': _get(mitre, 'tactic.name') or []}},
        'agent': {'id': _get(src, 'wazuh.agent.id') or '000', 'name': _get(src, 'wazuh.agent.name') or ''},
        'manager': {'name': _get(src, 'wazuh.cluster.node') or ''},
        'decoder': {'name': _get(src, 'wazuh.integration.name') or ''},
        'location': _get(src, 'wazuh.protocol.location') or '',
        'full_log': _get(src, 'event.original') or _get(src, 'message') or '',
        'id': _get(src, 'event.doc_id') or '',
        'v5': src,
    }
    for k4, k5 in FIELD_MAP.items():
        if k4.startswith(('data.', 'syscheck.')):
            v = _get(src, k5)
            if v not in (None, '', []):
                _set(out, k4, v)
    shown = {v5 for k4, v5 in FIELD_MAP.items() if k4.startswith(('data.', 'syscheck.'))}
    for k4, k5 in ALSO.items():
        if k5 not in shown and not k4.startswith('rule.'):
            v = _get(src, k5)
            if v not in (None, '', []):
                _set(out, k4, v)
    return out


def _bucket_key(kind, key):
    if kind == 'rule.level':
        return level_number(key)
    if kind == 'rule.id':
        return rule_number(key)
    return key


def _level_metric(kind, buckets) -> dict:
    pairs = [(level_number(b.get('key')), b.get('doc_count') or 0) for b in buckets]
    if not pairs:
        return {'value': None}
    if kind in ('max', 'min'):
        return {'value': float((max if kind == 'max' else min)(p[0] for p in pairs))}
    total = float(sum(n * c for n, c in pairs))
    return {'value': total if kind == 'sum' else total / (sum(c for _, c in pairs) or 1)}


def _fix_aggs(aggs, notes):
    if not isinstance(aggs, dict):
        return aggs
    for name, a in list(aggs.items()):
        if not isinstance(a, dict):
            continue
        kind = notes.get(name)
        if name in notes.get('__levels__', {}) and isinstance(a.get('buckets'), list):
            aggs[name] = _level_metric(notes['__levels__'][name], a['buckets'])
            continue
        if isinstance(a.get('buckets'), list):
            for bkt in a['buckets']:
                if isinstance(kind, str):
                    bkt['key'] = _bucket_key(kind, bkt.get('key'))
                    if 'key_as_string' in bkt:
                        bkt['key_as_string'] = str(bkt['key'])
                elif isinstance(kind, list) and isinstance(bkt.get('key'), list):
                    bkt['key'] = [_bucket_key(k, v) for k, v in zip(kind, bkt['key'])]
                    bkt['key_as_string'] = '|'.join(str(x) for x in bkt['key'])
                _fix_aggs(bkt, notes)
            if kind == 'rule.level':       # several severities can read as one level: merge them
                merged = {}
                for bkt in a['buckets']:
                    m = merged.setdefault(bkt['key'], bkt)
                    if m is not bkt:
                        m['doc_count'] = m.get('doc_count', 0) + bkt.get('doc_count', 0)
                a['buckets'] = sorted(merged.values(), key=lambda x: -x.get('doc_count', 0))
        if name in notes.get('__top_hits__', ()) and isinstance(a.get('hits'), dict):
            for h in a['hits'].get('hits') or []:
                h['_source'] = to_alert(h.get('_source'))
        elif isinstance(a, dict):
            _fix_aggs({k: v for k, v in a.items() if isinstance(v, dict) and k != 'hits'}, notes)
    return aggs


def translate_response(d: dict, notes: dict) -> dict:
    if not isinstance(d, dict):
        return d
    hits = (d.get('hits') or {}).get('hits')
    if isinstance(hits, list):
        for h in hits:
            h['_source'] = to_alert(h.get('_source'))
            h['_index'] = h.get('_index', '')
    if isinstance(d.get('aggregations'), dict):
        _fix_aggs(d['aggregations'], notes)
    return d


def translate_index(index: str) -> str:
    """wazuh-alerts-* (alone or in a list) becomes the findings index; anything else is unchanged."""
    parts = []
    for p in (index or '').split(','):
        parts.append(FINDINGS_5 if p.startswith('wazuh-alerts') else p)
    return ','.join(dict.fromkeys(parts))


# ---- the inventory and vulnerability states ----------------------------------------------------------
# wazuh-states-* have the same names in both generations except for the agent: 4.x agent.id, 5.x
# wazuh.agent.id (read from the mappings of a 5.0.0 manager, 2026-12-30). Code and people ask for agent.*;
# both spellings work on 5.x, and a document comes back with both.

_STATE_AGENT = re.compile(r'(?<![\w.])agent\.(?=(?:id|name|version|groups|host|type)\b)')
_NAMES_FIELD = ('field', '_source', 'includes', 'excludes', 'fields', 'docvalue_fields', 'sort', 'exists')


def states_body(body):
    """The same request with agent.* named as 5.x names it. Values a person searches for are left alone."""
    def names(v):
        if isinstance(v, str):
            return _STATE_AGENT.sub('wazuh.agent.', v) if v.startswith('agent.') else v
        return [names(x) for x in v] if isinstance(v, list) else walk(v)

    def walk(v):
        if isinstance(v, list):
            return [walk(x) for x in v]
        if not isinstance(v, dict):
            return v
        out = {}
        for k, x in v.items():
            if k in ('query_string', 'simple_query_string') and isinstance(x, dict):
                out[k] = dict(x, query=_QUOTED.sub(lambda m: m.group(0) if m.group(1) else _STATE_AGENT.sub('wazuh.agent.', m.group(0)), str(x.get('query') or '')))
            else:
                out[names(k)] = names(x) if k in _NAMES_FIELD else walk(x)
        return out
    return walk(body) if body else body


_QUOTED = re.compile(r'("(?:[^"\\]|\\.)*")|[^"]+')


def states_response(d) -> None:
    """Every document in the answer, also those inside aggregations, gets `agent` as 4.x has it."""
    if isinstance(d, list):
        for x in d:
            states_response(x)
    elif isinstance(d, dict):
        src = d.get('_source')
        if isinstance(src, dict):
            w = src.get('wazuh')
            if isinstance(w, dict) and isinstance(w.get('agent'), dict):
                src.setdefault('agent', w['agent'])
            return
        for x in d.values():
            states_response(x)
