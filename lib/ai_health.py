# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Jason Cheng (Jason Tools)
"""Monitoring gaps: where nothing would be seen if something happened.

"No alerts" can mean a quiet host or a log that no longer arrives. So this looks at what is collected,
not only at what alerted. Sources, all read-only:

* 4.x: every agent's own collector statistics (Wazuh API /agents/{id}/stats/logcollector): events read
  per log file and events it could not send. Read once an hour with the AI service account (agent:read)
  or by the signed-in person; the difference between two readings is what came in between.
* 5.x (beta): the decoded events in wazuh-events-v5-*, per agent and log.
* the agent list: agents that are disconnected or never connected;
* the alerts: a log that is still collected but no longer alerts as it did at this time of day (a decoder
  or rule that no longer fits), agents reporting a full queue, manager nodes that stopped writing;
* files and records on this manager: threat lists that no longer update, AI analyses that fail,
  responses the agents did not carry out, alert mails that could not be delivered.

"Quiet" is always relative to the same hours of the previous days: a host that sleeps at night, or an
office PC at the weekend, is not a gap. A finding says which kind of evidence it rests on, keeps the time it
was first seen, and can be marked as expected for some days.
"""
from __future__ import annotations

import glob
import json
import os
import threading
import time
from datetime import datetime, timezone

from . import ai_indexer, ai_store, upgrades

ALERTS = 'wazuh-alerts-*'
EVENTS_5 = 'wazuh-events-v5-*'
KEEP_DAYS = 8
WINDOW = 6                       # hours compared with the same hours of earlier days
MIN_DAYS = 3                     # earlier days needed before "quiet" means anything
SHARE = 0.8                      # of those days, this many must have had events in the same hours
MIN_EVENTS = 5                   # in those hours, on the median day
STEADY_HOURS = 24                # a log with events in every one of so many hours is reported after QUICK hours
QUICK = 3
AGENT_LIMIT = 20000
ANSWER_SECONDS = 10              # how long one agent may take to answer
READ_SECONDS = 20                # and one round over all of them (plus 0.2 s per agent)
CHUNK = 25
OWN_LOCATIONS = ('logcollector',)
SEVERITIES = ('high', 'medium', 'low')
LIST_DIR = '/var/ossec/etc/lists'
_one_at_a_time = threading.Lock()       # two readings at once would count the same events twice
HOME_5 = '/var/wazuh-manager'            # 5.x: the job behind the "first time seen" rules leaves its state here
LISTS = (('jason_tools_threat_ip*', 3), ('malware_hash', 7))      # lists the packs update daily, and the days that is too old


class HealthError(Exception):
    pass


# ---- sampling the collectors (4.x) ---------------------------------------------------------------

def _tables() -> None:
    ai_store.ensure('CREATE TABLE IF NOT EXISTS cov_last (agent_id TEXT, location TEXT, start TEXT, events INTEGER, drops INTEGER, '
                    'ts REAL, PRIMARY KEY (agent_id, location))',
                    'CREATE TABLE IF NOT EXISTS cov_delta (ts REAL, agent_id TEXT, location TEXT, events INTEGER, drops INTEGER)',
                    'CREATE INDEX IF NOT EXISTS cov_delta_key ON cov_delta(agent_id, location, ts)',
                    'CREATE TABLE IF NOT EXISTS cov_sample (ts REAL, agent_id TEXT)',
                    'CREATE INDEX IF NOT EXISTS cov_sample_key ON cov_sample(agent_id, ts)',
                    'CREATE TABLE IF NOT EXISTS cov_finding (code TEXT, agent_id TEXT, source TEXT, first REAL, data TEXT, '
                    'PRIMARY KEY (code, agent_id, source))',
                    'CREATE TABLE IF NOT EXISTS cov_expected (code TEXT, agent_id TEXT, source TEXT, until REAL, by TEXT, reason TEXT, '
                    'PRIMARY KEY (code, agent_id, source))',
                    'CREATE TABLE IF NOT EXISTS cov_meta (k TEXT PRIMARY KEY, v TEXT)')


def _meta(k: str, default=None):
    r = ai_store._read('SELECT v FROM cov_meta WHERE k=?', (k,))
    try:
        return json.loads(r[0][0]) if r else default
    except ValueError:
        return default


def _set_meta(k: str, v) -> None:
    ai_store._write('INSERT OR REPLACE INTO cov_meta VALUES (?,?)', (k, json.dumps(v)))


def agents_of(api) -> list:
    """Every agent but the manager itself, with the time it was last heard."""
    out = []
    while len(out) < 100000:
        d = api.request('GET', '/agents', params={'limit': 500, 'offset': len(out), 'sort': 'id',
                                                  'select': 'id,name,status,version,lastKeepAlive,os.platform,dateAdd'})
        if (d or {}).get('error') not in (0, None, 2) or 'data' not in (d or {}):
            raise HealthError('Could not read the agent list: %s' % str((d or {}).get('detail') or (d or {}).get('message') or '')[:200])
        items = (d.get('data') or {}).get('affected_items') or []
        out += items
        if len(items) < 500:
            break
    return [a for a in out if str(a.get('id')) != '000']


def _delta(prev, start: str, events: int, drops: int) -> tuple:
    """What came in since the previous reading. The counters start again when the agent restarts."""
    if prev is None:
        return None, None
    if prev[0] != start or events < prev[1]:
        return events, drops
    return events - prev[1], max(0, drops - prev[2])


def _ask(api, ids: list) -> dict:
    """{agent id: its collector counters since it started}, of those that answered.

    One at a time: the Wazuh API waits for an agent that does not answer, and everybody else's requests
    wait with it. So the wait is short, the round ends at the first agent that does not answer in time,
    and that agent is asked last from then on (until it answers again)."""
    slow = [i for i in _meta('slow', []) if i in set(ids)]
    out, until = {}, time.time() + READ_SECONDS + len(ids) / 5.0
    before = getattr(api, 'timeout', None)
    api.timeout = ANSWER_SECONDS
    try:
        for aid in [i for i in ids if i not in slow] + slow:
            t = time.time()
            if t > until:
                break
            try:
                d = api.request('GET', '/agents/%s/stats/logcollector' % aid) or {}
            except Exception as e:
                if type(e).__name__ == 'SessionExpiredException':
                    raise
                d = {}
            if 'data' not in d and time.time() - t >= ANSWER_SECONDS - 1:
                slow = [i for i in slow if i != aid] + [aid]
                break
            out[aid] = (((d.get('data') or {}).get('affected_items') or [None])[0] or {}).get('global') or {}
            if aid in slow:
                slow.remove(aid)
    finally:
        api.timeout = before
        _set_meta('slow', slow)
    return out


def sample(api, agents: list, now: float | None = None) -> dict:
    """One reading of every connected agent's collector statistics."""
    _tables()
    now = now or time.time()
    last = {(r[0], r[1]): (r[2], r[3], r[4]) for r in
            ai_store._read('SELECT agent_id, location, start, events, drops FROM cov_last', ())}
    read, failed, cur, delta, seen = 0, [], [], [], []
    todo = [a for a in agents if a.get('status') == 'active'][:AGENT_LIMIT]
    answers = _ask(api, [str(a['id']) for a in todo])
    for a in todo:
        aid = str(a['id'])
        g = answers.get(aid) or {}
        if not g.get('files'):
            failed.append(a.get('name') or aid)
            continue
        read += 1
        seen.append((now, aid))
        total = {}
        for f in g['files']:                    # one log may be listed twice; its counters are added
            loc = str(f.get('location') or '')[:300]
            if not loc or loc in OWN_LOCATIONS:
                continue
            t = total.setdefault(loc, [0, 0])
            t[0] += int(f.get('events') or 0)
            t[1] += sum(int(x.get('drops') or 0) for x in f.get('targets') or [])
        start = str(g.get('start') or '')
        for loc, (ev, dr) in total.items():
            cur.append((aid, loc, start, ev, dr, now))
            e, dd = _delta(last.get((aid, loc)), start, ev, dr)
            if e or dd:
                delta.append((now, aid, loc, e, dd))
    with ai_store._lock:
        con = ai_store._db()
        try:
            con.executemany('INSERT OR REPLACE INTO cov_last VALUES (?,?,?,?,?,?)', cur)
            con.executemany('INSERT INTO cov_delta VALUES (?,?,?,?,?)', delta)
            con.executemany('INSERT INTO cov_sample VALUES (?,?)', seen)
            for t in ('cov_delta', 'cov_sample', 'cov_last'):
                con.execute('DELETE FROM %s WHERE ts < ?' % t, (now - KEEP_DAYS * 86400,))
            con.commit()
        finally:
            con.close()
    return {'read': read, 'failed': failed, 'of': len(todo)}


# ---- judging one log -----------------------------------------------------------------------------

def judge(now_count: int, earlier: list, steady: bool = False) -> str | None:
    """'silent', 'low' or None. earlier = counts of the same hours on earlier days, None where nothing is
    known about that day; steady = it had events in each of the STEADY_HOURS hours before it stopped, QUICK hours ago or more."""
    known = [c for c in earlier if c is not None]
    if steady:
        return 'silent'
    if len(known) < MIN_DAYS:
        return None
    busy = [c for c in known if c > 0]
    mid = sorted(known)[len(known) // 2]
    if len(busy) < SHARE * len(known) or mid < MIN_EVENTS:
        return None
    if now_count == 0:
        return 'silent'
    if mid >= 200 and now_count < 0.05 * mid:
        return 'low'
    return None


def collected(now: float) -> dict:
    """{(agent_id, location): {'now', 'earlier', 'last', 'steady', 'drops'}} from the stored readings."""
    samples = {}
    for ts, aid in ai_store._read('SELECT ts, agent_id FROM cov_sample', ()):
        samples.setdefault(aid, []).append(ts)
    data = {}
    for ts, aid, loc, ev, dr in ai_store._read('SELECT ts, agent_id, location, events, drops FROM cov_delta', ()):
        data.setdefault((aid, loc), []).append((ts, ev or 0, dr or 0))
    span, out = WINDOW * 3600, {}
    for (aid, loc), rows in data.items():
        times = sorted(samples.get(aid) or [])
        if not times or times[-1] < now - 3 * 3600:         # not read lately: nothing can be said
            continue

        def window(k):
            hi = now - k * 86400
            have = [t for t in times if hi - span < t <= hi]
            if len(have) < WINDOW / 2:
                return None
            return sum(e for t, e, _d in rows if hi - span < t <= hi)
        got = sorted(t for t, e, _d in rows if e)
        last = got[-1] if got else None
        steady = False
        if last and now - last >= QUICK * 3600 and sum(1 for t in times if t > last) >= QUICK:
            before = [t for t in times if last - STEADY_HOURS * 3600 <= t <= last]
            steady = len(before) >= STEADY_HOURS - 2 and len([t for t in got if t >= last - STEADY_HOURS * 3600]) == len(before)
        out[(aid, loc)] = {'now': window(0), 'earlier': [window(k) for k in range(1, 8)], 'last': last, 'steady': steady,
                           'drops': sum(d for t, _e, d in rows if t > now - 86400)}
    return out


def _windows(now: float) -> dict:
    iso = lambda t: datetime.fromtimestamp(t, timezone.utc).strftime('%Y-%m-%dT%H:%M:%S.000Z')      # noqa: E731
    return {'w%d' % k: (iso(now - k * 86400 - WINDOW * 3600), iso(now - k * 86400)) for k in range(8)}


def by_index(index: str, now: float, time_field: str, agent: str, location: str) -> dict:
    """The same picture from an index: per agent and log, the current hours and those of seven earlier days."""
    win = _windows(now)
    ranges = {k: {'range': {time_field: {'gt': a, 'lte': b}}} for k, (a, b) in win.items()}
    d = ai_indexer.search(index, {'size': 0, 'query': {'range': {time_field: {'gt': win['w7'][0]}}},
                                  'aggs': {'a': {'terms': {'field': agent, 'size': AGENT_LIMIT}}}})
    names = [b['key'] for b in ((d.get('aggregations') or {}).get('a') or {}).get('buckets') or []]
    out = {}
    for i in range(0, len(names), CHUNK):
        d = ai_indexer.search(index, {
            'size': 0, 'query': {'bool': {'filter': [{'terms': {agent: names[i:i + CHUNK]}}],
                                          'should': list(ranges.values()), 'minimum_should_match': 1}},
            'aggs': {'a': {'terms': {'field': agent, 'size': CHUNK}, 'aggs': {
                'l': {'terms': {'field': location, 'size': 60}, 'aggs': {
                    'w': {'filters': {'filters': ranges}}, 't': {'max': {'field': time_field}}}}}}}})
        for ab in ((d.get('aggregations') or {}).get('a') or {}).get('buckets') or []:
            for lb in (ab.get('l') or {}).get('buckets') or []:
                w = (lb.get('w') or {}).get('buckets') or {}
                n = [int((w.get('w%d' % k) or {}).get('doc_count') or 0) for k in range(8)]
                t = (lb.get('t') or {}).get('value')
                out[(str(ab['key']), str(lb['key']))] = {'now': n[0], 'earlier': n[1:], 'steady': False, 'drops': 0,
                                                         'last': float(t) / 1000.0 if t else None}
    return out


# ---- the checks ----------------------------------------------------------------------------------
# Each gives rows {code, severity, agent_id, agent, source, evidence, data}. The page has the words.

def _f(code, severity, evidence, agent_id='', agent='', source='', **data):
    return {'code': code, 'severity': severity, 'evidence': evidence, 'agent_id': str(agent_id), 'agent': str(agent),
            'source': str(source)[:300], 'data': data}


def _logs(rows: dict, names: dict, evidence: str) -> list:
    out = []
    for (aid, loc), r in rows.items():
        if aid not in names:                    # not connected: that is a finding of its own
            continue
        if r['now'] is not None or r['steady']:
            j = judge(r['now'] or 0, r['earlier'], r['steady'])
            if j:
                usual = sorted(c for c in r['earlier'] if c is not None)
                out.append(_f('log_silent' if j == 'silent' else 'log_low', 'high' if j == 'silent' else 'medium', evidence, aid,
                              names[aid], loc, last=r['last'], now=r['now'] or 0, usual=usual[len(usual) // 2] if usual else None,
                              hours=WINDOW))
        if r['drops']:
            out.append(_f('log_drops', 'medium', evidence, aid, names[aid], loc, count=r['drops']))
    return out


def check_agents(agents: list, now: float, server: str = '') -> list:
    out, lost = [], upgrades.lost(server, agents, now)
    for a in agents:
        st = a.get('status')
        if st == 'disconnected':
            seen = ai_indexer._when(a.get('lastKeepAlive'))
            age = now - seen.timestamp() if seen else None
            if age is None or age > 3600:
                out.append(_f('agent_offline', 'low' if age and age > 30 * 86400 else 'high', 'agents', a['id'], a.get('name', ''),
                              last=seen.timestamp() if seen else None,
                              **({'upgrade': lost[str(a['id'])]} if str(a['id']) in lost else {})))
        elif st in ('never_connected', 'pending'):
            added = ai_indexer._when(a.get('dateAdd'))
            if not added or now - added.timestamp() > 3600:
                out.append(_f('agent_never', 'medium', 'agents', a['id'], a.get('name', ''),
                              last=added.timestamp() if added else None))
    return out


def check_alerts(now: float, names: dict, logs: dict) -> list:
    """From the alerts: logs that stopped alerting although they still arrive (4.x), full agent queues,
    nodes that no longer write, mails that were not delivered."""
    out = []
    by_name = {n: a for a, n in names.items()}
    if ai_indexer.server_major() < 5:
        for (name, loc), r in by_index(ALERTS, now, 'timestamp', 'agent.name', 'location').items():
            aid = by_name.get(name)
            if not aid or judge(r['now'], r['earlier']) != 'silent':
                continue
            c = logs.get((aid, loc))
            if c and c['now'] and judge(c['now'], c['earlier'], c['steady']) is None:
                usual = sorted(r['earlier'])
                out.append(_f('no_alerts', 'medium', 'both', aid, name, loc, last=r['last'], now=c['now'],
                              usual=usual[len(usual) // 2], hours=WINDOW))
    d = ai_indexer.search(ALERTS, {
        'size': 0, 'query': {'range': {'timestamp': {'gte': 'now-7d'}}},
        'aggs': {'nodes': {'terms': {'field': 'manager.name', 'size': 50}, 'aggs': {'t': {'max': {'field': 'timestamp'}}}},
                 'day': {'filter': {'range': {'timestamp': {'gte': 'now-24h'}}}, 'aggs': {
                     'full': {'filter': {'terms': {'rule.id': ['203', '204']}},
                              'aggs': {'a': {'terms': {'field': 'agent.id', 'size': 500},
                                             'aggs': {'n': {'terms': {'field': 'agent.name', 'size': 1}}}}}},
                     'mail': {'filter': {'term': {'rule.id': '131100'}}, 'aggs': {'t': {'max': {'field': 'timestamp'}}}}}}}})
    agg = d.get('aggregations') or {}
    for b in (agg.get('nodes') or {}).get('buckets') or []:
        t = float((b.get('t') or {}).get('value') or 0) / 1000.0
        between = 7 * 86400.0 / max(1, int(b.get('doc_count') or 0))       # a small site has quiet hours
        if t and now - t > max(1800, 20 * between):
            out.append(_f('node_silent', 'high', 'alerts', source=b['key'], last=t))
    day = agg.get('day') or {}
    for b in ((day.get('full') or {}).get('a') or {}).get('buckets') or []:
        n = int(b.get('doc_count') or 0)
        nm = ((b.get('n') or {}).get('buckets') or [{}])[0].get('key') or ''
        out.append(_f('queue_full', 'high' if n >= 20 else 'medium', 'alerts', b['key'], nm, count=n))
    m = day.get('mail') or {}
    if int(m.get('doc_count') or 0):
        out.append(_f('mail_failed', 'high', 'alerts', count=int(m['doc_count']),
                      last=float((m.get('t') or {}).get('value') or 0) / 1000.0 or None))
    return out


def check_first_seen(now: float) -> list:
    """5.x: packs5-base/scripts/jt-first-seen.py runs every five minutes on the master. A rule it has not
    got through for an hour finds nothing new, and nothing else would say so."""
    late, last = 0, now
    try:
        with open(os.path.join(HOME_5, 'var', 'jt-first-seen.json'), encoding='utf-8') as fh:
            until = json.load(fh)['until']
    except (OSError, ValueError, KeyError, TypeError):
        until = {}
    for path in glob.glob(os.path.join(HOME_5, 'etc', 'jt-packs', 'first-seen', '*.json')):
        try:
            with open(path, encoding='utf-8') as fh:
                doc = json.load(fh)
            for r in doc['rules']:
                t = until.get('%s/%s' % (doc['pack'], r['id'])) or os.path.getmtime(path)
                if now - t > 3600:
                    late, last = late + 1, min(last, t)
        except (OSError, ValueError, KeyError, TypeError):
            continue
    return [_f('first_seen_late', 'medium', 'files', source='jt-first-seen', count=late, last=last)] if late else []


def check_local(now: float) -> list:
    out = check_first_seen(now)
    for pattern, days in LISTS:
        files = [f for f in glob.glob(os.path.join(LIST_DIR, pattern)) if not f.endswith('.cdb')]
        for f in sorted(files):
            try:
                st = os.stat(f)
            except OSError:
                continue
            if st.st_size and now - st.st_mtime > days * 86400:
                out.append(_f('list_old', 'medium', 'files', source=os.path.basename(f), last=st.st_mtime))
    settings = ai_store.load_settings()
    if settings.get('enabled'):
        recent = [a for a in ai_store.list_analyses(500) if (a.get('ts') or 0) > now - 86400 and a.get('status') in ('done', 'error')]
        bad = [a for a in recent if a['status'] == 'error']
        if len(bad) >= 3 and len(bad) * 2 > len(recent):
            out.append(_f('ai_failing', 'medium', 'records', count=len(bad), of=len(recent)))
    bad = [p for p in ai_store.list_proposals(500) if (p.get('decided_ts') or 0) > now - 86400
           and (p.get('status') == 'failed' or (p.get('verify') or {}).get('state') in ('not_seen', 'not_seen_final', 'not_lifted', 'refused'))]
    if bad:
        out.append(_f('response_failed', 'high', 'records', count=len(bad)))
    return out


def refresh(api=None, now: float | None = None) -> dict:
    """Runs every check it can and stores the findings. A check that could not run is named in `skipped`
    (with the reason): the page shows it, so an incomplete picture is not read as "no gaps"."""
    with _one_at_a_time:
        return _refresh(api, now)


def _refresh(api, now) -> dict:
    if not ai_indexer.load_conn():
        raise HealthError('No indexer connection: set it up in the AI settings')
    _tables()
    now = now or time.time()
    skipped, found, names, logs, info = [], [], {}, {}, {}
    five = ai_indexer.server_major() >= 5
    agents = None
    if api is None:
        skipped.append({'check': 'agents', 'why': 'no_account'})
    else:
        agents = agents_of(api)
        names = {str(a['id']): a.get('name') or '' for a in agents if a.get('status') == 'active'}
        found += check_agents(agents, now, upgrades.manager(getattr(api, 'host', ''), getattr(api, 'port', '')))
        if not five:
            info = sample(api, agents, now)
            if info['failed']:
                skipped.append({'check': 'collectors', 'why': 'no_answer', 'count': len(info['failed']), 'of': info['of'],
                                'agents': info['failed'][:20]})
    try:
        if five:
            rows = by_index(EVENTS_5, now, '@timestamp', 'wazuh.agent.name', 'wazuh.protocol.location')
            ids = {n: a for a, n in names.items()}
            logs = {(ids[n], loc): r for (n, loc), r in rows.items() if n in ids}
        else:
            logs = collected(now)
        found += _logs(logs, names, 'events')
    except ai_indexer.IndexerError as e:
        skipped.append({'check': 'logs', 'why': 'error', 'error': str(e)[:200]})
    try:
        found += check_alerts(now, names, logs)
    except ai_indexer.IndexerError as e:
        skipped.append({'check': 'alerts', 'why': 'error', 'error': str(e)[:200]})
    found += check_local(now)
    ran = {s['check'] for s in skipped if s['why'] != 'no_answer'}
    needs = {'agents': ('agent_offline', 'agent_never', 'log_silent', 'log_low', 'log_drops', 'no_alerts'),
             'logs': ('log_silent', 'log_low', 'log_drops', 'no_alerts'),
             'alerts': ('no_alerts', 'node_silent', 'queue_full', 'mail_failed')}
    keep = {c for k in ran for c in needs.get(k, ())}      # not checked this time: the earlier finding stands
    have = {(r[0], r[1], r[2]): r[3] for r in ai_store._read('SELECT code, agent_id, source, first FROM cov_finding', ())}
    with ai_store._lock:
        con = ai_store._db()
        try:
            for key in have:
                if key[0] not in keep:
                    con.execute('DELETE FROM cov_finding WHERE code=? AND agent_id=? AND source=?', key)
            for f in found:
                key = (f['code'], f['agent_id'], f['source'])
                con.execute('INSERT OR REPLACE INTO cov_finding VALUES (?,?,?,?,?)', key + (have.get(key) or now, json.dumps(f, ensure_ascii=False)))
            con.commit()
        finally:
            con.close()
    _set_meta('refreshed', now)
    _set_meta('skipped', skipped)
    return {'findings': len(found), 'skipped': len(skipped)}


def refreshed() -> float:
    _tables()
    return float(_meta('refreshed', 0) or 0)


def stale(max_age: float) -> bool:
    return time.time() - refreshed() > max_age


def history_days() -> float:
    """How long the collectors have been read (4.x): quiet logs are judged after MIN_DAYS days."""
    r = ai_store._read('SELECT MIN(ts), MAX(ts) FROM cov_sample', ())
    return round((r[0][1] - r[0][0]) / 86400.0, 1) if r and r[0][0] else 0.0


def view() -> dict:
    ts = refreshed()
    now = time.time()
    ai_store._write('DELETE FROM cov_expected WHERE until < ?', (now,))
    expected = {(r[0], r[1], r[2]): {'until': r[3], 'by': r[4], 'reason': r[5]} for r in
                ai_store._read('SELECT code, agent_id, source, until, by, reason FROM cov_expected', ())}
    rows = []
    for first, data in ai_store._read('SELECT first, data FROM cov_finding', ()):
        f = json.loads(data)
        f['first'] = first
        f['expected'] = expected.get((f['code'], f['agent_id'], f['source']))
        rows.append(f)
    rows.sort(key=lambda f: (SEVERITIES.index(f['severity']), -(f['first'] or 0), f['agent'], f['source']))
    counts = {s: sum(1 for f in rows if f['severity'] == s and not f['expected']) for s in SEVERITIES}
    five = ai_indexer.server_major() >= 5
    return {'refreshed': ts, 'rows': rows, 'counts': counts, 'skipped': _meta('skipped', []), 'major': 5 if five else 4,
            'history_days': None if five else history_days(), 'min_days': MIN_DAYS}


def expect(code: str, agent_id: str, source: str, days: int, by: str, reason: str) -> None:
    """Marks one finding as expected for some days (0 = no longer)."""
    _tables()
    key = (str(code), str(agent_id), str(source))
    if not ai_store._read('SELECT 1 FROM cov_finding WHERE code=? AND agent_id=? AND source=?', key):
        raise HealthError('This finding is no longer there')
    if days <= 0:
        ai_store._write('DELETE FROM cov_expected WHERE code=? AND agent_id=? AND source=?', key)
        return
    ai_store._write('INSERT OR REPLACE INTO cov_expected VALUES (?,?,?,?,?,?)',
                    key + (time.time() + min(days, 365) * 86400, str(by)[:64], str(reason or '')[:300]))
