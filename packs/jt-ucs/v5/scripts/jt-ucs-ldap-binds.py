#!/usr/bin/env python3
"""Who failed an OpenLDAP bind on a UCS domain controller, and from where (Wazuh 5.x, beta).

slapd writes one bind on three lines: ACCEPT has the client address, BIND the account and RESULT the
outcome. Wazuh 4.x carried the first two over to the third; the 5.0 engine keeps nothing between
events. This script does it on the manager, every minute, from the events the pack's decoder stored:

  1. Every refused bind since the last run is joined with the BIND and ACCEPT lines of its connection
     and handed back to the engine as one event (location jt-ucs-ldap): rules 131401 and 131402, and
     the monitor 131465 (several accounts from one address).
  2. For an address with three or more refused binds in ten minutes it looks for a bind that was
     accepted afterwards: rule 131409.

Runs on the master node only. State: <home>/var/jt-ucs-ldap-binds.json. Standard library only.
"""

import argparse
import fcntl
import json
import os
import sys
import time

LOCATION = 'jt-ucs-ldap'
INDEX = 'wazuh-events-v5-access-management*'
OVERLAP = 300            # seconds read again: an event is indexed some time after its @timestamp
FIRST = 600              # the first run looks back this far
CONNECTION = 86400       # a connection may have been opened long before the bind
MEMORY = 600             # refused binds count this long for "accepted after refused"
FAILURES = 3
QUIET = 300              # one report per address in this time
MAX_PER_RUN = 2000
SOURCE = ['@timestamp', 'event.action', 'event.id', 'event.sequence', 'host.hostname', 'source.ip', 'user.id',
          'user.name', 'tags', 'wazuh.agent.name']


def log(text):
    print('%s %s' % (time.strftime('%Y-%m-%d %H:%M:%S'), text), flush=True)


def get(doc, path):
    for p in path.split('.'):
        doc = doc.get(p) if isinstance(doc, dict) else None
    if isinstance(doc, list) and path != 'tags':
        doc = doc[0] if doc else None
    return doc


def events(ix, actions, since, until, more=(), limit=MAX_PER_RUN):
    """[(milliseconds, event)] oldest first"""
    query = {'bool': {'filter': [
        {'term': {'event.dataset': 'ucs.slapd'}}, {'terms': {'event.action': actions}},
        {'range': {'@timestamp': {'gte': int(since * 1000), 'lt': int(until * 1000), 'format': 'epoch_millis'}}}]
        + list(more)}}
    hits = ix.scan(INDEX, query=query, source=SOURCE, sort=[{'@timestamp': 'asc'}, {'_id': 'asc'}], limit=limit)
    # @timestamp is a date_nanos field: its sort value is nanoseconds
    return [(int(h['sort'][0]) // (1000000 if h['sort'][0] > 10 ** 15 else 1), h.get('_source') or {}) for h in hits]


def connection(src):
    return '%s|%s' % (get(src, 'host.hostname') or get(src, 'wazuh.agent.name') or '', get(src, 'event.id') or '')


def lines_of(ix, found, now):
    """{connection: [(ms, event)]}: the ACCEPT and BIND lines of the connections of these results"""
    out, ids = {}, sorted({str(get(s, 'event.id')) for _, s in found if get(s, 'event.id')})
    oldest = min([t for t, _ in found] or [0]) / 1000.0
    for i in range(0, len(ids), 500):
        for t, s in events(ix, ['ldap-connection', 'ldap-bind'], oldest - CONNECTION, now,
                           [{'terms': {'event.id': ids[i:i + 500]}}], limit=50000):
            out.setdefault(connection(s), []).append((t, s))
    return out


def joined(t, result, lines):
    """-> {address, account, dn, machine} of a bind result. Connection numbers start again when slapd
    does, so the latest line before the result counts; BIND and RESULT share the operation number."""
    address = bind = None
    for at, s in lines:
        if at > t + 1000:
            continue
        if get(s, 'event.action') == 'ldap-connection':
            address = s
        elif get(s, 'event.sequence') == get(result, 'event.sequence'):
            bind = s
    return {'address': get(address or {}, 'source.ip') or '', 'account': get(bind or {}, 'user.name') or '',
            'dn': get(bind or {}, 'user.id') or '', 'machine': 'ucs.bind-machine' in (get(bind or {}, 'tags') or [])}


def message(result, who, t, src, failures=0):
    out = {'result': result, 'at': get(src, '@timestamp') or '', 'connection': str(get(src, 'event.id') or ''),
           'host': str(get(src, 'host.hostname') or get(src, 'wazuh.agent.name') or '')[:255]}
    for name in ('address', 'account', 'dn'):
        if who[name]:
            out[name] = str(who[name])[:400]
    if who['machine']:
        out['machine'] = 'yes'
    if failures:
        out['failures'] = failures
    return json.dumps({'jt_ucs_ldap': out}, ensure_ascii=False, separators=(',', ':'))


def run(ix, state, now, emit):
    """One run. Raises on an indexer or engine problem with the state unchanged: the next run reads the
    same period again."""
    since = (state.get('until') or now - FIRST) - OVERLAP
    done = dict(state.get('done') or {})
    out = []

    found = [(t, s) for t, s in events(ix, ['ldap-bind-failed'], since, now)
             if '%s|%s|%d' % (connection(s), get(s, 'event.sequence'), t) not in done]
    lines = lines_of(ix, found, now) if found else {}
    failed = [f for f in state.get('failed') or [] if f[0] >= (now - MEMORY - OVERLAP) * 1000]
    for t, s in found:
        who = joined(t, s, lines.get(connection(s), []))
        out.append(message('refused', who, t, s))
        done['%s|%s|%d' % (connection(s), get(s, 'event.sequence'), t)] = int(now)
        if who['address']:
            failed.append([t, who['address']])

    reported = {a: at for a, at in (state.get('reported') or {}).items() if at >= now - QUIET}
    for address in sorted({a for _, a in failed} - set(reported)):
        times = sorted(t for t, a in failed if a == address)
        if len(times) < FAILURES:
            continue
        opened = events(ix, ['ldap-connection'], times[0] / 1000.0 - MEMORY, now, [{'term': {'source.ip': address}}])
        ids = sorted({str(get(s, 'event.id')) for _, s in opened if get(s, 'event.id')})
        mine = {connection(s) for _, s in opened}
        for i in range(0, len(ids), 500):
            ok = [(t, s) for t, s in events(ix, ['ldap-bind-succeeded'], times[FAILURES - 1] / 1000.0, now,
                                            [{'terms': {'event.id': ids[i:i + 500]}}])
                  if connection(s) in mine and sum(1 for f in times if t - MEMORY * 1000 <= f < t) >= FAILURES]
            if ok:
                t, s = ok[0]
                who = joined(t, s, lines_of(ix, [ok[0]], now).get(connection(s), []))
                who['address'] = address
                out.append(message('accepted-after-refused', who, t, s,
                                   sum(1 for f in times if t - MEMORY * 1000 <= f < t)))
                reported[address] = int(now)
                break
    if out:
        emit(out)
    state.update(until=int(now), failed=failed, reported=reported,
                 done={k: at for k, at in done.items() if at >= now - 2 * OVERLAP - FIRST})
    return len(found), len(out) - len(found)


def load(path):
    try:
        with open(path, encoding='utf-8') as fh:
            state = json.load(fh)
        return state if isinstance(state, dict) else {}
    except (OSError, ValueError):
        return {}


def save(path, state):
    fd = os.open(path + '.new', os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, 'w', encoding='utf-8') as fh:
        json.dump(state, fh, separators=(',', ':'))
    os.replace(path + '.new', path)


def main(argv=None):
    ap = argparse.ArgumentParser(description='Account and address of refused OpenLDAP binds on UCS (Wazuh 5.x, beta)')
    ap.add_argument('--wazuh-path', default='/var/wazuh-manager')
    ap.add_argument('--dry-run', action='store_true', help='print the events; send and remember nothing')
    a = ap.parse_args(argv)
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import jt5
    if not jt5.is_5x(a.wazuh_path):
        log('no Wazuh 5.x manager in %s' % a.wazuh_path)
        return 1
    if not jt5.is_master():
        return 0                      # the master reads the indexer for the whole cluster
    path = os.path.join(a.wazuh_path, 'var', 'jt-ucs-ldap-binds.json')

    def emit(messages):
        if a.dry_run:
            print('\n'.join(messages))
            return
        ok, detail = jt5.emit_many(LOCATION, messages)
        if not ok:
            raise RuntimeError(detail)

    with open(path + '.lock', 'w') as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            return 0                  # the previous run is still busy
        state = load(path)
        try:
            refused, after = run(jt5.Indexer(), state, time.time(), emit)
        except Exception as e:
            log('ERROR %s: %s' % (type(e).__name__, str(e)[:300]))
            return 1
        if refused or after:
            log('%d refused binds, %d accepted after refused ones' % (refused, after))
        if not a.dry_run:
            save(path, state)
    return 0


if __name__ == '__main__':
    sys.exit(main())
