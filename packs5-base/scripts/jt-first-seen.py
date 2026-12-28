#!/usr/bin/env python3
"""First-time-seen findings on Wazuh 5.x (beta).

Wazuh 4.x can fire a rule only the first time a pair (for example account and address) is seen
(<fts> / <if_fts>). The 5.0 engine and its detectors have nothing like that, and a monitor cannot
say "never before" over an unbounded history. This script does it on the manager:

  1. It reads the definitions the installed packs put in <home>/etc/jt-packs/first-seen/<pack>.json.
     Each one names the events to look at (fields and values as the pack's decoders write them) and
     the fields that form the key.
  2. Every run it asks the indexer for the different keys in the events since the last run.
  3. A key it has not seen before goes back into the engine as one JSON event (location
     jt-first-seen), which the pack's own decoder and rule turn into a finding.

The first run of a definition learns silently from the events the indexer still has (30 days), so
installing it on a manager with history does not report every known account. Without history the
first key of each kind is reported, as 4.x does. A key not seen for 180 days is forgotten.
A definition with "repeat_days" reports a key again that many days after its last report, and does
not learn first: jt-ioc uses it to have the logins of every pack looked up in its threat lists.

Runs on the master node only, from /etc/cron.d/jt-first-seen every five minutes. State (hashes of
the keys, no names): <home>/var/jt-first-seen.json. Standard library only.
"""

import argparse
import fcntl
import hashlib
import json
import os
import re
import sys
import time

LOCATION = 'jt-first-seen'
OVERLAP = 180                 # seconds read again: an event is indexed a moment after its @timestamp
LEARN_DAYS = 30
FORGET_DAYS = 180
MAX_PER_RUN = 200             # new keys reported per definition and run; the rest waits for the next run
PAGE = 1000
FIELD = re.compile(r'^[a-z0-9_]+(\.[a-z0-9_]+)*$')
INDEX = re.compile(r'^wazuh-events-v5-[a-z-]*$')


def log(text):
    print('%s %s' % (time.strftime('%Y-%m-%d %H:%M:%S'), text), flush=True)


# ---- definitions -------------------------------------------------------------------------------

def check(doc):
    """Raise ValueError unless this is a definition file this script can run."""
    if not re.match(r'^jt-[a-z0-9-]+$', str(doc.get('pack'))) or not INDEX.match(str(doc.get('index'))):
        raise ValueError('pack or index missing')
    for r in doc.get('rules') or []:
        if not re.match(r'^\d{5,6}$', str(r.get('id'))) or not r.get('match') or not r.get('key'):
            raise ValueError('rule %r: id, match and key are required' % r.get('id'))
        names = list(r['key']) + list(r.get('keep') or []) + list(r['match']) + list(r.get('exclude') or {})
        for f in names:
            if not FIELD.match(f):
                raise ValueError('rule %s: field name %r' % (r['id'], f))
    return doc


def definitions(directory):
    """-> (documents, problems)"""
    docs, bad = [], []
    for name in sorted(os.listdir(directory)) if os.path.isdir(directory) else []:
        if not name.endswith('.json'):
            continue
        try:
            with open(os.path.join(directory, name), encoding='utf-8') as fh:
                docs.append(check(json.load(fh)))
        except (OSError, ValueError, TypeError, AttributeError) as e:
            bad.append('%s: %s' % (name, e))
    return docs, bad


def clause(field, value):
    """value: one value, a list (any of them) or {"like": [wildcard patterns, any case]}"""
    if isinstance(value, dict):
        return {'bool': {'minimum_should_match': 1, 'should': [
            {'wildcard': {field: {'value': p, 'case_insensitive': True}}} for p in value['like']]}}
    return {'terms': {field: value}} if isinstance(value, list) else {'term': {field: value}}


def query(rule, since, until):
    flt = [clause(f, v) for f, v in rule['match'].items()]
    flt.append({'exists': {'field': rule['key'][0]}})
    flt.append({'range': {'@timestamp': {'gte': int(since * 1000), 'lt': int(until * 1000),
                                         'format': 'epoch_millis'}}})
    return {'bool': {'filter': flt, 'must_not': [clause(f, v) for f, v in (rule.get('exclude') or {}).items()]}}


def get(doc, path):
    for p in path.split('.'):
        doc = doc.get(p) if isinstance(doc, dict) else None
    if isinstance(doc, list):
        doc = doc[0] if doc else None
    return doc


def keys(ix, index, rule, since, until, sample):
    """Every different key in the events of the period, with the oldest event of each when sample."""
    sources = [{'k%d' % i: {'terms': {'field': f, 'missing_bucket': True}}} for i, f in enumerate(rule['key'])]
    wanted = sorted(set(rule['key']) | set(rule.get('keep') or []) |
                    {'@timestamp', 'host.hostname', 'wazuh.agent.id', 'wazuh.agent.name'})
    after = None
    while True:
        comp = {'size': PAGE, 'sources': sources}
        if after:
            comp['after'] = after
        groups = {'composite': comp}
        if sample:
            groups['aggs'] = {'first': {'top_hits': {'size': 1, 'sort': [{'@timestamp': 'asc'}], '_source': wanted}}}
        res = ix.search(index + '*', {'size': 0, 'track_total_hits': False, 'query': query(rule, since, until),
                                      'aggs': {'g': groups}})
        agg = (res.get('aggregations') or {}).get('g') or {}
        for b in agg.get('buckets') or []:
            hits = b['first']['hits']['hits'] if sample else []
            yield [b['key'].get('k%d' % i) for i in range(len(rule['key']))], (hits[0]['_source'] if hits else {})
        after = agg.get('after_key')
        if not after or not agg.get('buckets'):
            return


def digest(values):
    return hashlib.sha256('\x1f'.join('' if v is None else str(v) for v in values).encode()).hexdigest()[:24]


def message(pack, rule, src):
    """The event for the engine. Field names keep their WCS spelling with "_" for "."; the decoder maps
    the ones it knows."""
    out = {'pack': pack, 'rule': str(rule['id']), 'first_at': src.get('@timestamp') or ''}
    for f in list(rule['key']) + list(rule.get('keep') or []):
        v = get(src, f)
        if v not in (None, ''):
            out[f.replace('.', '_')] = str(v)[:400]
    host = get(src, 'host.hostname') or get(src, 'wazuh.agent.name')
    if host:
        out['host_hostname'] = str(host)[:255]
    return json.dumps({'jt_first_seen': out}, ensure_ascii=False, separators=(',', ':'))


# ---- state -------------------------------------------------------------------------------------

def load_state(path):
    try:
        with open(path, encoding='utf-8') as fh:
            state = json.load(fh)
        return state if isinstance(state.get('sets'), dict) and isinstance(state.get('until'), dict) else None
    except (OSError, ValueError, AttributeError):
        return None


def save_state(path, state):
    tmp = path + '.new'
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, 'w', encoding='utf-8') as fh:
        json.dump(state, fh, separators=(',', ':'))
    os.replace(tmp, path)


# ---- one run -----------------------------------------------------------------------------------

def run_rule(ix, doc, rule, state, now, emit, dry=False):
    """-> (new keys reported, keys learned). Raises on an indexer or engine problem; the rule then
    reads the same period again on the next run."""
    name = '%s/%s' % (doc['pack'], rule['id'])
    seen = state['sets'].setdefault('%s/%s' % (doc['pack'], rule.get('set') or rule['id']), {})
    until = state['until'].get(name)
    day, repeat = int(now // 86400), int(rule.get('repeat_days') or 0)
    if until is None and repeat:
        state['until'][name] = int(now)
        return 0, 0
    if until is None:
        n = 0
        for values, _src in keys(ix, doc['index'], rule, now - LEARN_DAYS * 86400, now, False):
            seen[digest(values)] = day
            n += 1
        state['until'][name] = int(now)
        return 0, n
    fresh, full = {}, False
    for values, src in keys(ix, doc['index'], rule, until - OVERLAP, now, True):
        k = digest(values)
        if k in seen and (not repeat or day - seen[k] < repeat):
            if not repeat:
                seen[k] = day
        elif len(fresh) < MAX_PER_RUN:
            fresh[k] = message(doc['pack'], rule, src)
        else:
            full = True
            break
    if fresh and not dry:
        emit(list(fresh.values()))
    for k in fresh:
        seen[k] = day
    if not full:
        state['until'][name] = int(now)
    return len(fresh), 0


def run(ix, docs, state, now, emit, dry=False):
    """-> number of problems"""
    problems = 0
    for doc in docs:
        for rule in doc.get('rules') or []:
            try:
                new, learned = run_rule(ix, doc, rule, state, now, emit, dry)
            except Exception as e:      # one pack's trouble must not stop the others
                problems += 1
                log('ERROR %s %s: %s: %s' % (doc['pack'], rule['id'], type(e).__name__, str(e)[:300]))
                continue
            if learned:
                log('%s %s: learned %d known keys' % (doc['pack'], rule['id'], learned))
            if new:
                log('%s %s: %d first seen' % (doc['pack'], rule['id'], new))
    return problems


def tidy(state, docs, now, complete=True):
    """Forget keys not seen for FORGET_DAYS, and everything of a pack that is no longer installed."""
    oldest = int(now // 86400) - FORGET_DAYS
    rules = {'%s/%s' % (d['pack'], r['id']) for d in docs for r in d.get('rules') or []}
    sets = {'%s/%s' % (d['pack'], r.get('set') or r['id']) for d in docs for r in d.get('rules') or []}
    if complete:
        state['until'] = {k: v for k, v in state['until'].items() if k in rules}
        state['sets'] = {k: v for k, v in state['sets'].items() if k in sets}
    for name, seen in state['sets'].items():
        state['sets'][name] = {k: d for k, d in seen.items() if d >= oldest}


def main(argv=None):
    ap = argparse.ArgumentParser(description='First-time-seen findings on Wazuh 5.x (beta)')
    ap.add_argument('--wazuh-path', default='/var/wazuh-manager')
    ap.add_argument('--dry-run', action='store_true', help='print what is new; change and send nothing')
    a = ap.parse_args(argv)
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import jt5
    if not jt5.is_5x(a.wazuh_path):
        log('no Wazuh 5.x manager in %s' % a.wazuh_path)
        return 1
    if not jt5.is_master():
        return 0                      # the master reads the indexer for the whole cluster
    docs, bad = definitions(os.path.join(a.wazuh_path, 'etc', 'jt-packs', 'first-seen'))
    for b in bad:
        log('ERROR definition %s' % b)
    path = os.path.join(a.wazuh_path, 'var', 'jt-first-seen.json')
    with open(path + '.lock', 'w') as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            log('the previous run is still busy')
            return 0
        state = load_state(path)
        if state is None:
            if os.path.exists(path):
                log('ERROR the state file is unreadable: learning again')
            state = {'sets': {}, 'until': {}}

        def emit(messages):
            if a.dry_run:
                return
            ok, detail = jt5.emit_many(LOCATION, messages)
            if not ok:
                raise RuntimeError(detail)

        problems = len(bad) + run(jt5.Indexer(), docs, state, time.time(), emit, a.dry_run)
        if not a.dry_run:
            tidy(state, docs, time.time(), complete=not bad)
            save_state(path, state)
    return 1 if problems else 0


if __name__ == '__main__':
    sys.exit(main())
