# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Jason Cheng (Jason Tools)
"""Cases: incidents (rule x agent) that belong to one event, grouped by program.

The model does not decide what belongs together. Two incidents are linked when, within GAP of each
other, they share entities of two kinds (a source address AND an account), or a file hash seen at
level HASH_MIN_LEVEL or above; an entity seen in a large part of all incidents (a monitoring
system, a common account) links nothing. Shared addresses alone are not enough, however many:
busy internet scanners touch everything. Hashes of routine file changes (a package upgrade
changes the same file on every host) do not link. The linked
incidents form a case; a case is kept (status, who closed it, its investigation), and later
incidents that link to it join it while it is open.

The case timeline puts the alerts of its incidents, the AI analyses, the proposed and run
responses with what the agents reported, closings and investigations in one time order.
"""
from __future__ import annotations

import json
import re
import threading
import time
from datetime import datetime, timedelta, timezone

from . import ai_indexer, ai_store

ALERTS = 'wazuh-alerts-*'
SOURCE_FIELDS = ('data.srcip', 'data.win.eventdata.ipAddress')
ACCOUNT_FIELDS = ('data.dstuser', 'data.win.eventdata.targetUserName', 'data.srcuser')
HASH_FIELDS = ('syscheck.sha256_after',)
GENERIC_ACCOUNTS = {'', '-', 'system', 'local service', 'network service', 'anonymous logon', 'n/a', 'unknown',
                    'nobody', 'dwm-1', 'umfd-0', 'umfd-1'}
GAP = timedelta(hours=2)
HASH_MIN_LEVEL = 10        # file hashes link only incidents at this level or above (not routine file changes)
COMMON_SHARE = 0.25        # an entity in more than this share of the incidents (and 5 or more) links nothing
TIMELINE_ALERTS = 300
RULE_AGENTS = 50           # agents of one rule in the first answer; the rest is read in parts
PART = 200                  # agents per part, on average: the answer stays below the bucket limit
MAX_PARTS = 100
_lock = threading.Lock()


def _ts(v) -> datetime | None:
    # the indexer writes "2026-12-13T13:05:07.123+0800"; Python 3.10 (Ubuntu 22.04 managers)
    # only reads offsets with a colon
    t = re.sub(r'([+-]\d\d)(\d\d)$', r'\1:\2', str(v or '').strip().replace('Z', '+00:00'))
    try:
        d = datetime.fromisoformat(t)
    except (TypeError, ValueError):
        return None
    return (d if d.tzinfo else d.replace(tzinfo=timezone.utc)).astimezone(timezone.utc)


def _iso(d: datetime) -> str:
    return d.astimezone(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')


def _norm_account(v: str) -> str:
    v = str(v or '').strip().lower()
    if '\\' in v:
        v = v.split('\\')[-1]
    return '' if v in GENERIC_ACCOUNTS or v.endswith('$') else v


def _file_name(path) -> str:
    """The base name, without the random number a build tool's temporary copy carries
    (jt-zbr-ai.jar10404145223386861949.jar -> jt-zbr-ai.jar)."""
    name = str(path).replace('\\', '/').rsplit('/', 1)[-1]
    name = re.sub(r'(\.[A-Za-z0-9]+)\d{6,}\1$', r'\1', name)
    return re.sub(r'\d{8,}', '...', name)


def incidents_with_entities(hours: int = 24, min_level: int = 7) -> list:
    """Incidents of the last `hours` at or above `min_level` with their entities, in one query."""
    sub = {f: {'terms': {'field': f, 'size': 20}} for f in SOURCE_FIELDS + ACCOUNT_FIELDS + HASH_FIELDS}
    sub['paths'] = {'terms': {'field': 'syscheck.path', 'size': 5}}     # names a case linked by file content
    base = [{'range': {'timestamp': {'gte': 'now-%dh' % max(1, min(int(hours), 168))}}},
            {'range': {'rule.level': {'gte': max(0, min(int(min_level), 16))}}}]
    sub.update({'first': {'min': {'field': 'timestamp'}}, 'last': {'max': {'field': 'timestamp'}},
                'lvl': {'max': {'field': 'rule.level'}},
                'one': {'top_hits': {'size': 1, 'sort': [{'timestamp': 'desc'}],
                                     '_source': ['rule.description', 'agent.name']}}})
    aggs = {'agents': {'terms': {'field': 'agent.id', 'size': RULE_AGENTS}, 'aggs': sub}}
    d = ai_indexer.search(ALERTS, {
        'size': 0,
        'query': {'bool': {'filter': base}},
        'aggs': {'rules': {'terms': {'field': 'rule.id', 'size': 300}, 'aggs': dict(aggs, n={'cardinality': {'field': 'agent.id'}})}}})
    rules = ((d.get('aggregations') or {}).get('rules') or {}).get('buckets') or []
    # a rule that fired on more agents than one answer lists: an outbreak, exactly when none may be missing
    for rb in rules:
        n = int((rb.get('n') or {}).get('value') or 0)
        if len((rb.get('agents') or {}).get('buckets') or []) < RULE_AGENTS or n <= RULE_AGENTS:
            continue
        parts = min(n // PART + 1, MAX_PARTS)
        found = []
        for p in range(parts):
            more = ai_indexer.search(ALERTS, {
                'size': 0, 'query': {'bool': {'filter': base + [{'term': {'rule.id': rb['key']}}]}},
                'aggs': {'agents': {'terms': {'field': 'agent.id', 'size': PART * 3, 'include': {'partition': p, 'num_partitions': parts}},
                                    'aggs': sub}}})
            found += ((more.get('aggregations') or {}).get('agents') or {}).get('buckets') or []
        rb['agents'] = {'buckets': found}
    out = []
    for rb in rules:
        for ab in (rb.get('agents') or {}).get('buckets') or []:
            hit = (((ab.get('one') or {}).get('hits') or {}).get('hits') or [{}])[0].get('_source') or {}
            ents = set()
            for f in SOURCE_FIELDS:
                ents |= {'source:' + str(b['key']) for b in (ab.get(f) or {}).get('buckets') or [] if b.get('key')}
            for f in ACCOUNT_FIELDS:
                ents |= {'account:' + a for a in (_norm_account(b.get('key')) for b in (ab.get(f) or {}).get('buckets') or []) if a}
            if int((ab.get('lvl') or {}).get('value') or 0) >= HASH_MIN_LEVEL:
                for f in HASH_FIELDS:
                    ents |= {'hash:' + str(b['key']).lower() for b in (ab.get(f) or {}).get('buckets') or [] if b.get('key')}
            files = sorted({_file_name(b['key']) for b in (ab.get('paths') or {}).get('buckets') or [] if b.get('key')})
            out.append({'rule_id': str(rb.get('key')), 'agent_id': str(ab.get('key')), 'count': ab.get('doc_count'), 'files': files[:5],
                        'level': int((ab.get('lvl') or {}).get('value') or 0),
                        'description': ((hit.get('rule') or {}).get('description') or '')[:200],
                        'agent_name': (hit.get('agent') or {}).get('name') or '',
                        'first': (ab.get('first') or {}).get('value_as_string') or '',
                        'last': (ab.get('last') or {}).get('value_as_string') or '', 'entities': sorted(ents)})
    # known benign activity (ai_known) makes no case: an incident with nothing left is left out, and the
    # site's own public addresses link nothing
    from . import ai_known, ai_store
    settings = ai_store.load_settings()
    ai_known.apply(settings, out, base, lambda q: ai_indexer.count(ALERTS, q))
    out = [r for r in out if not r.get('suppressed')]
    for r in out:
        r['entities'] = [e for e in r['entities'] if not (e.startswith('source:') and ai_known.is_own(e[7:], settings))]
    return out


def _outside(entity: str) -> bool:
    """A public source address. The site's own ones were taken out before."""
    from .ai_analysis import is_private
    return entity.startswith('source:') and is_private(entity[7:]) is False


def group(incidents: list) -> list:
    """Connected groups (lists of incidents) of two or more linked incidents: they share a source and an
    account, or a file, at about the same time. Works through the shared values, not through every pair:
    an outbreak on a large site gives thousands of incidents."""
    n = len(incidents)
    seen = {}
    for inc in incidents:
        for e in inc['entities']:
            seen[e] = seen.get(e, 0) + 1
    # what a quarter of all incidents have in common is a scanner or a monitor of the site itself and links
    # nothing. An address from outside in so many incidents is an attack on the whole site: it does.
    common = {e for e, c in seen.items() if c >= 5 and c > COMMON_SHARE * n and not _outside(e)}
    ents = []
    for inc in incidents:
        e = set(inc['entities'])
        ents.append({x for x in e if x not in common or (x.startswith('account:') and any(_outside(y) for y in e))})
    parent = list(range(n))

    def find(x):
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x
    same = {}
    for i, e in enumerate(ents):
        sources = [x for x in e if x.startswith('source:')]
        for x in e:
            if x.startswith('hash:'):
                same.setdefault(x, []).append(i)
            elif x.startswith('account:'):
                for y in sources:
                    if x not in common or _outside(y):
                        same.setdefault((y, x), []).append(i)
    for idx in same.values():
        spans = sorted((a, b, i) for a, b, i in ((_ts(incidents[i]['first']), _ts(incidents[i]['last']), i) for i in idx) if a and b)
        end = None
        for a, b, i in spans:                       # by their start: one joins those before it that have not ended long ago
            if end is not None and a <= end + GAP:
                parent[find(i)] = find(prev)
                end = max(end, b)
            else:
                end = b
            prev = i
    comps = {}
    for i in range(n):
        comps.setdefault(find(i), []).append(i)
    out = []
    for idx in comps.values():
        if len(idx) < 2:
            continue
        times = {}
        for i in idx:
            for e in ents[i]:
                times[e] = times.get(e, 0) + 1
        out.append({'members': [incidents[i] for i in idx], 'entities': sorted(e for e, c in times.items() if c > 1),
                    'shared_by_all': sorted(e for e, c in times.items() if c == len(idx))})
    return out


def _title(g: dict) -> str:
    """What a person reads first: the most serious rule, the agents, and what links them (names of
    files when they share file content, never the hashes themselves)."""
    members = g['members']
    top = max(members, key=lambda m: (m.get('level') or 0, m.get('count') or 0))
    desc = re.sub(r'^\[[A-Z]+\]\s*', '', str(top.get('description') or 'rule %s' % top.get('rule_id')))
    desc = desc if len(desc) <= 80 else desc[:77].rstrip() + '...'
    agents = []
    for m in members:
        name = m.get('agent_name') or m.get('agent_id')
        if name not in agents:
            agents.append(name)
    where = ', '.join(agents[:3]) + (' +%d' % (len(agents) - 3) if len(agents) > 3 else '')
    ents = g.get('entities') or []
    hashes = [e for e in ents if e.startswith('hash:')]
    shown = [e.split(':', 1)[1] for e in ents if not e.startswith('hash:')][:3]
    if hashes:
        files = sorted({f for m in members for f in (m.get('files') or [])})
        shown.append('same files: ' + ', '.join(files[:3]) if files else '%d identical files' % len(hashes))
    rules = len({m['rule_id'] for m in members})
    more = ' (+%d rules)' % (rules - 1) if rules > 1 else ''
    return '%s%s on %s; shared: %s' % (desc, more, where, '; '.join(shown))


def _row(r) -> dict:
    keys = ('id', 'ts', 'updated', 'status', 'title', 'members', 'entities', 'first', 'last', 'level', 'by', 'reason',
            'note', 'source', 'owner', 'priority', 'stage', 'opened', 'acked', 'closed', 'resolution')
    d = dict(zip(keys, r))
    for k in ('members', 'entities'):
        try:
            d[k] = json.loads(d[k]) if d[k] else []
        except ValueError:
            d[k] = []
    return d


_COLS = 'id, ts, updated, status, title, members, entities, first, last, level, by, reason, note, source, '\
        'owner, priority, stage, opened, acked, closed, resolution'


def list_cases(status: str = 'open', limit: int = 100) -> list:
    q = 'SELECT %s FROM ai_case %s ORDER BY updated DESC LIMIT ?' % (_COLS, 'WHERE status=?' if status != 'all' else '')
    args = (status, int(limit)) if status != 'all' else (int(limit),)
    return [_row(r) for r in ai_store._read(q, args)]


def get_case(cid: int) -> dict | None:
    rows = ai_store._read('SELECT %s FROM ai_case WHERE id=?' % _COLS, (int(cid),))
    return _row(rows[0]) if rows else None


def create(title: str, level: int, user: str, note: str, source: str) -> int:
    """A case a person made (from an AI chat): no incidents, the note is what it holds."""
    now = time.time()
    iso = datetime.fromtimestamp(now, timezone.utc).strftime('%Y-%m-%dT%H:%M:%S.000Z')
    return ai_store._write('INSERT INTO ai_case (ts, updated, status, title, members, entities, first, last, level, by, reason, note, source, opened) '
                           'VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)',
                           (now, now, 'open', title, '[]', '[]', iso, iso, int(level), user, '', note, source, now))


def from_chat(conv_id) -> int | None:
    """The newest case saved from this conversation."""
    r = ai_store._read('SELECT id FROM ai_case WHERE source=? ORDER BY id DESC LIMIT 1', ('chat:%s' % conv_id,))
    return int(r[0][0]) if r else None


def refresh(hours: int = 24, min_level: int = 7) -> dict:
    """Groups the recent incidents and stores the cases: a group that shares an incident with an
    open case joins it; a new group becomes a new case. Returns {new, updated, cases}."""
    with _lock:
        groups = group(incidents_with_entities(hours, min_level))
        open_cases = list_cases('open', 500)
        closed_cases = list_cases('closed', 500)
        new = updated = reopened = 0
        new_ids, reopened_ids = [], []
        now = time.time()
        for g in groups:
            keys = {(m['rule_id'], m['agent_id']) for m in g['members']}
            first = min(m['first'] for m in g['members'] if m['first'])
            last = max(m['last'] for m in g['members'] if m['last'])
            level = max(m['level'] for m in g['members'])
            members = [{k: m.get(k) for k in ('rule_id', 'agent_id', 'agent_name', 'description', 'level', 'count', 'first',
                                               'last', 'files')} for m in g['members']]
            match = next((c for c in open_cases if keys & {(m['rule_id'], m['agent_id']) for m in c['members']}), None)
            if not match:
                # a closed case stays closed for the alerts it was closed on; alerts after its closing open it again
                shut = next((c for c in closed_cases if keys & {(m['rule_id'], m['agent_id']) for m in c['members']}), None)
                if shut:
                    closed_at = datetime.fromtimestamp(float(shut['updated'] or 0), timezone.utc)
                    newer = _ts(last)
                    if not newer or newer <= closed_at:
                        continue
                    ai_store._write('UPDATE ai_case SET status=?, by=?, reason=?, opened=?, acked=NULL, closed=NULL, '
                                    'resolution=NULL, stage=NULL, warned=NULL WHERE id=?',
                                    ('open', 'auto', 'new alerts after it was closed', now, shut['id']))
                    from . import ai_casework
                    ai_casework.log(shut['id'], 'auto', 'reopened')
                    ai_store.audit('auto', 'case_reopen', {'case': shut['id'], 'last_alert': last})
                    match = dict(shut, status='open')
                    reopened += 1
                    reopened_ids.append(shut['id'])
            if match:
                old = {(m['rule_id'], m['agent_id']): m for m in match['members']}
                for m in members:
                    old[(m['rule_id'], m['agent_id'])] = m
                ents = sorted(set(match['entities']) | set(g['entities']))
                allm = list(old.values())
                ai_store._write('UPDATE ai_case SET updated=?, title=?, members=?, entities=?, first=?, last=?, level=? WHERE id=?',
                                (now, _title({'members': allm, 'entities': ents}), json.dumps(allm, ensure_ascii=False),
                                 json.dumps(ents, ensure_ascii=False), min(first, match['first'] or first),
                                 max(last, match['last'] or last), max(level, match['level'] or 0), match['id']))
                updated += 1
            else:
                cid = ai_store._write('INSERT INTO ai_case (ts, updated, status, title, members, entities, first, last, level, by, reason, opened) '
                                      'VALUES (?,?,?,?,?,?,?,?,?,?,?,?)',
                                      (now, now, 'open', _title(g), json.dumps(members, ensure_ascii=False),
                                       json.dumps(g['entities'], ensure_ascii=False), first, last, level, '', '', now))
                new += 1
                new_ids.append(int(cid))
        return {'new': new, 'updated': updated, 'reopened': reopened, 'new_ids': new_ids, 'reopened_ids': reopened_ids,
                'cases': list_cases('open', 100)}


def set_state(cid: int, status: str, user: str, reason: str = '', resolution: str = '') -> bool:
    if status not in ('open', 'closed'):
        return False
    now = time.time()
    if status == 'closed':
        from . import ai_past
        ai_past.remember(int(cid), str(user)[:64], str(resolution or ''), str(reason or '')[:500], now)
        return bool(ai_store._write('UPDATE ai_case SET status=?, by=?, reason=?, updated=?, closed=?, resolution=?, '
                                    'acked=COALESCE(acked, ?) WHERE id=?',
                                    (status, str(user)[:64], str(reason or '')[:500], now, now, str(resolution or ''), now, int(cid))))
    return bool(ai_store._write('UPDATE ai_case SET status=?, by=?, reason=?, updated=?, opened=?, acked=NULL, closed=NULL, '
                                'resolution=NULL, stage=NULL, warned=NULL WHERE id=?',
                                (status, str(user)[:64], str(reason or '')[:500], now, now, int(cid))))


def hash_names(case: dict) -> dict:
    """{sha256: [file names]} for the hash entities of a case, so the page can name the file
    instead of showing 64 hex digits. One search; on any failure an empty map."""
    hashes = [e.split(':', 1)[1] for e in case.get('entities') or [] if str(e).startswith('hash:')][:50]
    if not hashes:
        return {}
    first, last = _ts(case.get('first')), _ts(case.get('last'))
    now = datetime.now(timezone.utc)
    try:
        d = ai_indexer.search(ALERTS, {
            'size': 0,
            'query': {'bool': {'filter': [
                {'terms': {'syscheck.sha256_after': hashes}},
                {'range': {'timestamp': {'gte': _iso((first or now) - timedelta(days=1)),
                                         'lte': _iso((last or now) + timedelta(days=1))}}}]}},
            'aggs': {'h': {'terms': {'field': 'syscheck.sha256_after', 'size': len(hashes)},
                           'aggs': {'p': {'terms': {'field': 'syscheck.path', 'size': 3}}}}}})
    except Exception:  # noqa: BLE001 - names are a convenience
        return {}
    out = {}
    for b in ((d.get('aggregations') or {}).get('h') or {}).get('buckets') or []:
        names = sorted({_file_name(x['key']) for x in (b.get('p') or {}).get('buckets') or [] if x.get('key')})
        if names:
            out[b['key']] = names
    return out


def _response_text(p: dict) -> str:
    """A response in words: what, on what, and where it stands."""
    a = p.get('params') or {}
    what = {'block_ip': 'Block %s' % a.get('ip', ''), 'quarantine_file': 'Quarantine %s' % a.get('file', '')}.get(
        p.get('action'), str(p.get('action') or ''))
    state = {'proposed': 'waiting for approval', 'running': 'running', 'done': 'sent to the agent', 'failed': 'failed',
             'rejected': 'rejected', 'expired': 'expired'}.get(p.get('status'), str(p.get('status') or ''))
    v = (p.get('verify') or {}).get('state')
    return '%s: %s%s' % (what.strip(), state, (' / ' + v) if v else '')


def timeline(case: dict) -> list:
    """Everything that happened in this case, oldest first."""
    members = case.get('members') or []
    if not members:
        return []
    first, last = _ts(case.get('first')), _ts(case.get('last'))
    out = []
    pairs = [{'bool': {'filter': [{'term': {'rule.id': m['rule_id']}}, {'term': {'agent.id': m['agent_id']}}]}}
             for m in members[:60]]
    d = ai_indexer.search(ALERTS, {
        'size': TIMELINE_ALERTS, 'sort': [{'timestamp': 'asc'}],
        'query': {'bool': {'should': pairs, 'minimum_should_match': 1,
                           'filter': [{'range': {'timestamp': {'gte': _iso((first or datetime.now(timezone.utc)) - timedelta(minutes=5)),
                                                               'lte': _iso((last or datetime.now(timezone.utc)) + timedelta(minutes=5))}}}]}},
        '_source': ['timestamp', 'rule.id', 'rule.level', 'rule.description', 'agent.id', 'agent.name',
                    'data.srcip', 'data.dstuser', 'data.srcuser', 'data.win.eventdata.ipAddress',
                    'data.win.eventdata.targetUserName', 'syscheck.path']})
    hits = (d.get('hits') or {}).get('hits') or []
    for h in hits:
        s = h.get('_source') or {}
        r, a, dd = s.get('rule') or {}, s.get('agent') or {}, s.get('data') or {}
        win = (dd.get('win') or {}).get('eventdata') or {}
        out.append({'ts': s.get('timestamp'), 'kind': 'alert', 'rule_id': r.get('id'), 'level': r.get('level'),
                    'text': (r.get('description') or '')[:200], 'agent': a.get('name') or a.get('id'),
                    'source': dd.get('srcip') or win.get('ipAddress') or '',
                    'account': dd.get('dstuser') or dd.get('srcuser') or win.get('targetUserName') or '',
                    'path': (s.get('syscheck') or {}).get('path') or ''})
    total = int(((d.get('hits') or {}).get('total') or {}).get('value') or 0)
    keys = {(m['rule_id'], m['agent_id']) for m in members}
    names = {str(m['agent_id']): m.get('agent_name') or str(m['agent_id']) for m in members}
    for an in ai_store.list_analyses(500):
        if (str(an.get('rule_id')), str(an.get('agent_id'))) in keys:
            out.append({'ts': datetime.fromtimestamp(an.get('ts') or 0, timezone.utc).isoformat(), 'kind': 'analysis',
                        'id': an.get('id'), 'rule_id': an.get('rule_id'), 'agent': names.get(str(an.get('agent_id')), an.get('agent_id')),
                        'text': '%s / %s' % (an.get('verdict') or an.get('status'), an.get('confidence') or '')})
    for p in ai_store.list_proposals(500):
        if (str(p.get('rule_id')), str(p.get('agent_id'))) in keys:
            out.append({'ts': datetime.fromtimestamp(p.get('decided_ts') or p.get('ts') or 0, timezone.utc).isoformat(),
                        'kind': 'response', 'id': p.get('id'), 'rule_id': p.get('rule_id'),
                        'agent': names.get(str(p.get('agent_id')), p.get('agent_id')), 'text': _response_text(p)})
    # by the moment, not the string: alerts carry +0800, the rest UTC
    epoch = datetime.fromtimestamp(0, timezone.utc)
    out.sort(key=lambda e: _ts(e.get('ts')) or epoch)
    if total > len(hits):
        out.append({'ts': '', 'kind': 'note', 'text': 'Only the first %d of %d alerts are shown' % (len(hits), total)})
    return out
