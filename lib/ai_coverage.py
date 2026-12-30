# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Jason Cheng (Jason Tools)
"""ATT&CK coverage: which techniques would be noticed here. A program works it out; no model takes part.

A rule that names a technique is not yet coverage: the logs it reads must arrive. So every technique of the
platforms in use gets one of four states:

    seen     a rule for it raised an alert in the last DAYS days
    quiet    a rule for it is loaded and other rules of the same source did alert: its logs arrive, nothing happened
    unsure   rules for it are loaded, but no rule of their source has alerted. The logs they read may not arrive
    none     no loaded rule names it

"Source" is the rule file on 4.x (one file is written for one product or log) and logsource.product on 5.x (beta).
It is an indication, not a proof: a rule sees one way of doing something, and a technique has many. The number is
therefore never shown as a percentage of security, only as a list of what to look at next.

Techniques that happen outside the site (Reconnaissance, Resource Development) are left out, as are those of
platforms nobody has here."""
from __future__ import annotations

import functools
import glob
import json
import os
import re
import time

from . import ai_indexer, ai_store, ai_v5

ALERTS = 'wazuh-alerts-*'
SYSTEMS = 'wazuh-states-inventory-system-*'
RULES_4X = ('/var/ossec/ruleset/rules', '/var/ossec/etc/rules')
CONF_4X = '/var/ossec/etc/ossec.conf'
PACKS = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'packs')
PLATFORMS = {'windows': 'Windows', 'darwin': 'macOS'}   # host.os.platform; everything else is a Linux or a BSD
DAYS = 30
MIN_LEVEL = 3                   # below it a 4.x rule raises no alert
STATES = ('seen', 'quiet', 'unsure', 'none')
OUTSIDE = ('Reconnaissance', 'Resource Development')
TECH = re.compile(r'^T\d{4}(?:\.\d{3})?$')
_TAG = re.compile(r'^attack\.(t\d{4}(?:\.\d{3})?)$', re.I)
_COMMENT = re.compile(r'<!--.*?-->', re.S)
_RULE = re.compile(r'<rule\s([^>]*)>(.*?)</rule>', re.S)
_ID = re.compile(r'<id>\s*(T\d{4}(?:\.\d{3})?)\s*</id>')


@functools.lru_cache(maxsize=1)
def catalogue() -> dict:
    """{id: (name, tactics, platforms)}"""
    with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'attack_techniques.json'), encoding='utf-8') as fh:
        return {k: tuple(v) for k, v in json.load(fh)['techniques'].items()}


# ---- the rules -----------------------------------------------------------------------------------

def _attr(text: str, name: str) -> str:
    m = re.search(r'\b%s\s*=\s*["\']([^"\']*)["\']' % name, text)
    return m[1] if m else ''


def excluded_4x(conf: str) -> set:
    """The rule files ossec.conf leaves out (<rule_exclude>)."""
    try:
        with open(conf, encoding='utf-8', errors='replace') as fh:
            text = _COMMENT.sub('', fh.read())
    except OSError:
        return set()
    return {os.path.basename(m.strip()) for m in re.findall(r'<rule_exclude>([^<]*)</rule_exclude>', text)}


def rules_4x(folders, without=()) -> dict:
    """{rule id: (level, [techniques], source)} of the rule files in `folders`. A later definition of an ID wins,
    as in the engine with overwrite="yes"; techniques it does not repeat are gone there, too."""
    out = {}
    for folder in folders:
        for path in sorted(glob.glob(os.path.join(folder, '*.xml'))):
            if os.path.basename(path) in without:
                continue
            try:
                with open(path, encoding='utf-8', errors='replace') as fh:
                    text = _COMMENT.sub('', fh.read())
            except OSError:
                continue
            for head, body in _RULE.findall(text):
                rid, level = _attr(head, 'id'), _attr(head, 'level')
                if rid.isdigit():
                    out[rid] = (int(level) if level.isdigit() else 0, sorted(set(_ID.findall(body))), os.path.basename(path))
    return out


def rules_5x(documents) -> dict:
    """The same from the rule documents of the Content Manager. A disabled rule is no rule."""
    out = {}
    for d in documents:
        rid = (d.get('sigma_id') or d.get('id')) if isinstance(d, dict) else ''
        if not rid or d.get('enabled') is False:
            continue
        ids = ((d.get('mitre') or {}).get('technique') or {}).get('id') or []
        found = {str(i).upper() for i in ([ids] if isinstance(ids, str) else ids)}
        found |= {m[1].upper() for m in (_TAG.match(str(t)) for t in d.get('tags') or []) if m}
        out[ai_v5.rule_number(rid)] = (MIN_LEVEL, sorted(i for i in found if TECH.match(i)), str((d.get('logsource') or {}).get('product') or ''))
    return out


# ---- the judgement (no I/O) ----------------------------------------------------------------------

def relevant(platforms) -> dict:
    have = set(platforms)
    return {k: v for k, v in catalogue().items() if have & set(v[2]) and any(t not in OUTSIDE for t in v[1])}


def judge(rules: dict, fired: dict, active, platforms) -> list:
    """One row per technique. `rules` as above; `fired` {technique: (alerts, hosts)}; `active` the sources of which
    a rule alerted. A technique counts what its sub-techniques have, because a rule for one of them notices it;
    the other way round nothing is claimed."""
    active, by = set(active), {}
    for rid, (level, techniques, source) in rules.items():
        if level >= MIN_LEVEL:
            for t in techniques:
                by.setdefault(t, []).append((rid, source))
    rows = []
    known = relevant(platforms)
    for tid, (name, tactics, _p) in known.items():
        kin = [tid] if '.' in tid else [tid] + [k for k in known if k.startswith(tid + '.')]
        mine = [r for k in kin for r in by.get(k, ())]
        sources = {s for _, s in mine}
        alerts = sum(fired.get(k, (0, 0))[0] for k in kin)
        state = 'seen' if alerts else 'none' if not mine else 'quiet' if sources & active else 'unsure'
        rows.append({'id': tid, 'name': name, 'tactics': [t for t in tactics if t not in OUTSIDE], 'state': state,
                     'rules': len({r for r, _ in mine}), 'alerts': alerts, 'hosts': max((fired.get(k, (0, 0))[1] for k in kin), default=0),
                     'rule_ids': sorted({r for r, _ in mine}, key=lambda r: (len(r), r))[:40],
                     'sources': sorted(sources & active)[:5], 'silent': sorted(sources - active)[:5]})
    return rows


def summary(rows: list) -> dict:
    """Per tactic and in all, how many techniques (without sub-techniques) are in each state."""
    top = [r for r in rows if '.' not in r['id']]
    out = {'all': {s: sum(r['state'] == s for r in top) for s in STATES}, 'tactics': {}}
    for r in top:
        for t in r['tactics']:
            out['tactics'].setdefault(t, dict.fromkeys(STATES, 0))[r['state']] += 1
    return out


# ---- what this site has --------------------------------------------------------------------------

class CoverageError(Exception):
    pass


def _aggs(d: dict, name: str) -> list:
    return ((d.get('aggregations') or {}).get(name) or {}).get('buckets') or []


def fired(now: float) -> tuple:
    """({technique: (alerts, hosts)}, {rule ids that alerted}) of the last DAYS days."""
    d = ai_indexer.search(ALERTS, {'size': 0, 'query': {'bool': {'filter': [{'range': {'timestamp': {'gt': _iso(now - DAYS * 86400), 'lte': _iso(now)}}}]}}, 'aggs': {
        't': {'terms': {'field': 'rule.mitre.id', 'size': 1000}, 'aggs': {'hosts': {'cardinality': {'field': 'agent.name'}}}},
        'r': {'terms': {'field': 'rule.id', 'size': 5000}}}})
    return ({str(b['key']): (int(b.get('doc_count') or 0), int((b.get('hosts') or {}).get('value') or 0)) for b in _aggs(d, 't')},
            {ai_v5.rule_number(b['key']) for b in _aggs(d, 'r')})


def _iso(t: float) -> str:
    return time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(t))


def platforms() -> list:
    """The systems the agents run. Without an inventory all three are assumed: too long a list is better than a gap nobody sees."""
    try:
        d = ai_indexer.search(SYSTEMS, {'size': 0, 'aggs': {'p': {'terms': {'field': 'host.os.platform', 'size': 50}}}})
    except ai_indexer.IndexerError:
        d = {}
    return sorted({PLATFORMS.get(str(b['key']).lower(), 'Linux') for b in _aggs(d, 'p')}) or ['Linux', 'Windows', 'macOS']


def from_packs(have, major: int, folder: str = '') -> dict:
    """{technique: [packs that have a rule for it and none of whose rules is loaded]}"""
    out, folder = {}, folder or PACKS
    for pack in sorted(os.listdir(folder)) if os.path.isdir(folder) else ():
        base = os.path.join(folder, pack)
        if major >= 5:
            from . import pack5
            rules = rules_5x(pack5._docs(os.path.join(base, 'v5', 'rules'))) if os.path.isdir(os.path.join(base, 'v5', 'rules')) else {}
        else:
            rules = rules_4x([os.path.join(base, 'rules')])
        if not rules or set(rules) & set(have):
            continue
        for t in {t for level, ts, _ in rules.values() if level >= MIN_LEVEL for t in ts}:
            out.setdefault(t, []).append(pack)
    return out


# ---- keeping it ----------------------------------------------------------------------------------

def _tables() -> None:
    ai_store.ensure('CREATE TABLE IF NOT EXISTS attack_row (tid TEXT PRIMARY KEY, data TEXT)',
                    'CREATE TABLE IF NOT EXISTS attack_meta (k TEXT PRIMARY KEY, v TEXT)')


def _meta(k: str, default):
    _tables()
    r = ai_store._read('SELECT v FROM attack_meta WHERE k=?', (k,))
    return json.loads(r[0][0]) if r else default


def refreshed() -> float:
    return float(_meta('refreshed', 0.0))


def stale(max_age: float) -> bool:
    return time.time() - refreshed() > max_age


def set_rules(documents) -> int:
    """Keeps what the page needs of the 5.x rules. Reading them takes an administrator, which this tool never stores;
    the list of rules is no secret, so it is kept until a person reads it again."""
    rules = rules_5x(documents)
    if not rules:
        raise CoverageError('The indexer returned no rules')
    _tables()
    ai_store._write('INSERT OR REPLACE INTO attack_meta VALUES (?,?)', ('rules5', json.dumps({'at': time.time(), 'rules': rules})))
    return len(rules)


def refresh(now: float | None = None) -> dict:
    if not ai_indexer.load_conn():
        raise CoverageError('No indexer connection: set it up in the AI settings')
    now, major = now or time.time(), ai_indexer.server_major()
    if major >= 5:
        kept = _meta('rules5', {'at': 0, 'rules': {}})
        rules, read = {k: tuple(v) for k, v in kept['rules'].items()}, kept['at']
    else:
        rules, read = rules_4x(RULES_4X, excluded_4x(CONF_4X)), now
        if not rules:
            raise CoverageError('No rule files in %s' % ' or '.join(RULES_4X))
    hits, ran = fired(now)
    where = platforms()
    rows = judge(rules, hits, {rules[r][2] for r in ran if r in rules}, where)
    packs = from_packs(rules, major) if rules else {}
    for r in rows:
        r['packs'] = sorted({p for t, ps in packs.items() if t == r['id'] or t.startswith(r['id'] + '.') for p in ps})
    _tables()
    with ai_store._lock:
        con = ai_store._db()
        try:
            con.execute('DELETE FROM attack_row')
            con.executemany('INSERT INTO attack_row VALUES (?,?)', [(r['id'], json.dumps(r)) for r in rows])
            for k, v in (('refreshed', now), ('rules', len(rules)), ('rules_at', read), ('platforms', where), ('summary', summary(rows))):
                con.execute('INSERT OR REPLACE INTO attack_meta VALUES (?,?)', (k, json.dumps(v)))
            con.commit()
        finally:
            con.close()
    return {'techniques': len(rows)}


def view() -> dict:
    at = refreshed()
    rows = [json.loads(d) for (d,) in ai_store._read('SELECT data FROM attack_row ORDER BY tid', ())]
    return {'refreshed': at, 'days': DAYS, 'rows': rows, 'rules': _meta('rules', 0), 'rules_at': _meta('rules_at', 0), 'platforms': _meta('platforms', []),
            'summary': _meta('summary', {'all': dict.fromkeys(STATES, 0), 'tactics': {}}), 'major': ai_indexer.server_major()}
