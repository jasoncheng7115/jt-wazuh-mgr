# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Jason Cheng (Jason Tools)
"""Have these been here? Searches past records for the addresses, domains and file hashes of an advisory.

A person pastes any text: a report, a mail, a list. A program takes the indicators out of it (also when they are
written as hxxp://example[.]com), searches the records the indexer keeps, and says for each one how often, when,
on which hosts and in which direction. The search runs in the background. A list can be kept: what came in since is
then searched once a day, and what is found for the first time is marked and reported.

4.x  the alerts (wazuh-alerts-*): what no rule reported is not in there.
5.x  (beta) every decoded event (wazuh-events-v5-*).

No model is involved, nothing is sent to anybody but the site's own indexer."""
from __future__ import annotations

import ipaddress
import json
import re
import threading
import time

from . import ai_indexer, ai_intel, ai_logins, ai_risk, ai_store

MAX_TEXT = 200_000
MAX_ITEMS = 500
MAX_LISTS = 50
CHUNK = 25
DETAILS = 100                   # found ones whose hosts and rules are looked up
WIDEST = 256                    # addresses of a network that are searched one by one
KEEP_LAST = 20                  # searches that are not kept
PATTERN = 800                   # characters of names in one pattern; the indexer refuses more than 1,000
HOSTS = 50
_lock = threading.Lock()
_progress: dict = {}            # the running search -> how much of it is done

# what looks like a domain and is a file name or a version of something
_FILES = set('exe dll sys js jse vbs vbe wsf hta php php3 php5 phtml asp aspx ashx jsp jspx bat cmd ps1 psm1 txt doc docx docm xls xlsx xlsm ppt pptx pdf '
             'png jpg jpeg gif svg ico bmp htm html xhtml json xml yml yaml log conf cfg ini tmp dat bin jar war ear class msi msp lnk iso img vhd rar gz '
             'bz2 xz tar tgz 7z cab deb rpm apk dmg pkg so elf csv sql db bak py pyc rb rs go cs cpp java md rst yar yara eml key pem crt cer pfx local lan '
             'internal localdomain home arpa'.split())
# the hashes of an empty file: reports list them, and every host has such a file
EMPTY = {'d41d8cd98f00b204e9800998ecf8427e', 'da39a3ee5e6b4b0d3255bfef95601890afd80709', 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'}
_TOKEN = re.compile(r"[^\s,;|<>\"'`(){}　-〿＀-￯]+")


_MAIL = re.compile(r'^(?:mailto:)?([a-z0-9][a-z0-9._%+-]{0,63}@(?:[a-z0-9-]{1,63}\.)+[a-z]{2,63})$', re.I)


class IocError(Exception):
    """A reason for the user, without internals."""


# ---- reading the text ----------------------------------------------------------------------------

def refang(t: str) -> str:
    """example[.]com, hxxp://, name[at]example(dot)com as they were before somebody made them harmless."""
    t = re.sub(r'\bh(?:xx|\*\*|tt)p(s?)\s*(?:\[:\]|:)\s*(?://|\[//\])', r'http\1://', t, flags=re.I)
    t = re.sub(r'\s?[\[({]\s?(?:\.|dot|punkt)\s?[\])}]\s?', '.', t, flags=re.I)
    t = re.sub(r'\s?[\[({]\s?(?:@|at)\s?[\])}]\s?', '@', t, flags=re.I)
    return re.sub(r'[\[({]:[\])}]', ':', t)


def _host(token: str) -> str:
    """The host in a token: of an address with a port, a URL, an e-mail address."""
    v = token.strip('.,:;!?*=\\')
    m = re.match(r'^[a-z][a-z0-9+.-]{1,9}://(.*)$', v, re.I)
    if m:
        v = re.split(r'[/?#\\]', m.group(1), maxsplit=1)[0]
    v = v.rsplit('@', 1)[-1]
    if v.startswith('['):
        return v[1:].split(']')[0]
    if v.count(':') == 1:
        v = v.split(':')[0]
    if not re.match(r'^[0-9a-f:.]+/\d{1,3}$', v, re.I):
        v = v.split('/')[0]
    return v.strip('.').lstrip('*').lstrip('.')


def parse(text: str) -> dict:
    """{'items': [{kind, value}], 'skipped': {reason: [examples]}, 'more': indicators beyond the limit}."""
    items, skipped, more = {}, {}, 0

    def skip(why, v):
        e = skipped.setdefault(why, [])
        if v not in e and len(e) < 20:
            e.append(v[:120])

    def add(kind, v):
        nonlocal more
        if (kind, v) in items:
            return
        if len(items) >= MAX_ITEMS:
            more += 1
        else:
            items[(kind, v)] = True

    for token in _TOKEN.findall(refang(str(text or '')[:MAX_TEXT])):
        token = token.split('=')[-1] if re.match(r'^(?:md5|sha1|sha256|sha-1|sha-256)=', token, re.I) else token
        mail = _MAIL.match(token.strip('.,:;!?*=\\'))
        if mail:                    # the address, not its domain: that may be a big mail provider
            add('mail', mail.group(1).lower())
            continue
        v = _host(token)
        if not v:
            continue
        if '/' in v:
            try:
                net = ipaddress.ip_network(v, strict=False)
            except ValueError:
                continue
            if net.num_addresses > WIDEST:
                skip('wide', v)
            else:
                for ip in net:
                    add('ip', str(ip))
            continue
        kind = ai_intel.kind_of(v)
        if kind == 'ip':
            ip = ipaddress.ip_address(v)
            if ip.is_loopback or ip.is_unspecified or ip.is_multicast or ip.is_link_local:
                skip('local', v)
            else:
                add('ip', str(ip))
        elif kind == 'hash':
            if v.lower() in EMPTY:
                skip('empty', v)
            else:
                add('hash', v.lower())
        elif kind == 'domain':
            tld = v.rsplit('.', 1)[-1].lower()
            if tld in _FILES and '://' not in token:
                skip('file', v)
            else:
                add('domain', v.lower())
    return {'items': [{'kind': k, 'value': v} for k, v in items], 'skipped': skipped, 'more': more}


# ---- searching -----------------------------------------------------------------------------------

F4 = {'src': ('data.srcip', 'data.src_ip', 'data.win.eventdata.ipAddress', 'data.win.eventdata.sourceIp'),
      'dst': ('data.dstip', 'data.dest_ip', 'data.win.eventdata.destinationIp'),
      'domain': ('data.dns.query', 'data.dns.queries.rrname', 'data.QH', 'data.http.hostname', 'data.tls.sni', 'data.hostname',
                 'data.win.eventdata.queryName', 'data.win.eventdata.destinationHostname'),
      'url': 'data.url', 'text': 'full_log',
      'hash': ('syscheck.md5_after', 'syscheck.sha1_after', 'syscheck.sha256_after', 'data.md5', 'data.sha1', 'data.sha256', 'data.virustotal.source.md5',
               'data.virustotal.source.sha1'),
      'mail': ('data.srcuser', 'data.dstuser'), 'hashes': 'data.win.eventdata.hashes', 'by': 'rule.id', 'say': 'rule.description', 'level': 'rule.level'}
F5 = {'src': ('source.ip',), 'dst': ('destination.ip',),
      'domain': ('dns.question.name', 'url.domain', 'destination.domain', 'tls.client.server_name'), 'url': 'url.original', 'text': 'message',
      'hash': ('file.hash.md5', 'file.hash.sha1', 'file.hash.sha256', 'process.hash.md5', 'process.hash.sha1', 'process.hash.sha256'),
      'mail': ('user.name', 'email.from.address', 'email.to.address'), 'hashes': '', 'by': 'wazuh.integration.name', 'say': '', 'level': ''}


def _fields():
    return F5 if ai_indexer.server_major() >= 5 else F4


def _any(clauses: list) -> dict:
    return {'bool': {'should': clauses, 'minimum_should_match': 1}}


def clauses(item: dict, f: dict, inside: bool = True) -> list:
    """The places one indicator may stand in a record. `inside` = also as a part of a value, which is slow to look for."""
    k, v = item['kind'], item['value']
    text = [{'match_phrase': {f['text']: v}}]
    if k == 'ip':
        return [{'term': {x: v}} for x in f['src'] + f['dst']] + text
    if k == 'mail':
        return [{'term': {x: v}} for x in f['mail']] + text
    if k == 'hash':
        out = [{'terms': {x: [v, v.upper()]}} for x in f['hash']] + text
        return out + ([{'wildcard': {f['hashes']: '*=%s*' % v.upper()}}] if inside and f['hashes'] else [])
    out = [{'terms': {x: [v, v + '.']}} for x in f['domain']] + text
    if inside:                      # everything below the name, and the name in a URL
        out += [{'wildcard': {x: '*.%s' % v}} for x in f['domain']] + [{'wildcard': {f['url']: w % v}} for w in ('*//%s*', '*.%s/*')]
    return out


def _together(items: list, f: dict) -> list:
    """[(the items, clauses that match when any of them is a part of a value)]. A pattern that starts with anything makes
    the indexer read every value of a field, so one pattern asks for many names at once."""
    out = []
    for kind in ('domain', 'hash'):
        group = []
        for x in [x for x in items if x['kind'] == kind] + [None]:
            if group and (x is None or sum(len(g['value']) + 3 for g in group) + len(x['value']) > PATTERN):
                names = '|'.join(re.sub(r'([^a-z0-9])', r'\\\1', g['value'] if kind == 'domain' else g['value'].upper(), flags=re.I) for g in group)
                if kind == 'domain':
                    c = [{'regexp': {n: {'value': '.*\\.(%s)' % names, 'flags': 'NONE'}}} for n in f['domain']]
                    c.append({'regexp': {f['url']: {'value': '.*[/.](%s)([/:?].*)?' % names, 'flags': 'NONE'}}})
                else:
                    c = [{'regexp': {f['hashes']: {'value': '.*=(%s)(,.*)?' % names, 'flags': 'NONE'}}}] if f['hashes'] else []
                if c:
                    out.append((group, c))
                group = []
            if x is not None:
                group.append(x)
    return out


def _ask(lay, body: dict) -> dict:
    """One search that leaves the indexer room for its real work: a few shards at a time."""
    return ai_indexer.request(lay.index, '_search', dict(body, size=0), {'max_concurrent_shard_requests': 2}).get('aggregations') or {}


def search(items: list, frm: float, to: float, tell=lambda share: None) -> list:
    """What was found between two times, the most recent first: [{kind, value, count, first, last, hosts, by, to}].

    First only counted, some at a time; the details follow for each one that is there. Asking for everything at
    once needs more memory than a small indexer has."""
    lay, f = ai_logins.layout(), _fields()
    window = {'range': {lay.time: dict({'lte': ai_risk._iso(to)}, **({'gt': ai_risk._iso(frm)} if frm else {}))}}

    def counts(each: dict) -> dict:
        d = _ask(lay, {'query': {'bool': {'filter': [window, _any(list(each.values()))]}}, 'aggs': {'x': {'filters': {'filters': each}}}})
        return {k: int(b.get('doc_count') or 0) for k, b in ((d.get('x') or {}).get('buckets') or {}).items()}

    groups = _together(items, f)
    steps, done, inside, there = len(groups) + (len(items) + CHUNK - 1) // CHUNK, 0, set(), []
    for group, c in groups:
        if counts({'g': _any(c)}).get('g'):
            inside |= {x['value'] for x in group}
        done += 1
        tell(0.7 * done / steps)
    for i in range(0, len(items), CHUNK):
        part = items[i:i + CHUNK]
        got = counts({'i%d' % n: _any(clauses(x, f, x['value'] in inside)) for n, x in enumerate(part)})
        there += [(x, got['i%d' % n]) for n, x in enumerate(part) if got.get('i%d' % n)]
        done += 1
        tell(0.7 * done / steps)
    by = {'terms': {'field': f['by'], 'size': 5}}
    if f['say']:
        by['aggs'] = {'say': {'terms': {'field': f['say'], 'size': 1}}, 'lv': {'max': {'field': f['level']}}}
    out = []
    for k, (item, n) in enumerate(there):
        r = {'kind': item['kind'], 'value': item['value'], 'count': n, 'first': 0, 'last': 0, 'hosts': [], 'to': 0, 'by': []}
        if k < DETAILS:
            aggs = {'first': {'min': {'field': lay.time}}, 'last': {'max': {'field': lay.time}}, 'hosts': {'terms': {'field': lay.host, 'size': HOSTS}}, 'by': by}
            if item['kind'] == 'ip':
                aggs['to'] = {'filter': _any([{'term': {x: item['value']}} for x in f['dst']])}
            d = _ask(lay, {'query': {'bool': {'filter': [window, _any(clauses(item, f, item['value'] in inside))]}}, 'aggs': aggs})
            r.update(first=ai_risk._epoch(d.get('first')) or 0, last=ai_risk._epoch(d.get('last')) or 0,
                     hosts=[[str(x['key']), int(x['doc_count'])] for x in (d.get('hosts') or {}).get('buckets') or []],
                     to=int((d.get('to') or {}).get('doc_count') or 0),
                     by=[{'id': str(x['key']), 'count': int(x['doc_count']), 'level': int((x.get('lv') or {}).get('value') or 0),
                          'text': str((((x.get('say') or {}).get('buckets') or [{}])[0]).get('key') or '')[:200]} for x in (d.get('by') or {}).get('buckets') or []])
            tell(0.7 + 0.3 * (k + 1) / min(len(there), DETAILS))
        out.append(r)
    out.sort(key=lambda r: -r['last'])
    return out


def link_query(item: dict) -> str:
    """The same search as a Lucene query for the dashboard."""
    f, q = _fields(), ai_logins.quoted(item['value'])
    if item['kind'] == 'ip':
        names = f['src'] + f['dst'] + (f['text'],)
    elif item['kind'] in ('hash', 'mail'):
        names = f[item['kind']] + (f['text'],)
    else:
        names = f['domain'] + (f['text'],)
    return ' OR '.join('%s:%s' % (n, q) for n in names)


# ---- the searches ------------------------------------------------------------------------------------

def _tables() -> None:
    ai_store.ensure('CREATE TABLE IF NOT EXISTS ioc_list (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT, items TEXT, skipped TEXT, by TEXT, ts REAL, days INTEGER, '
                    'until REAL, ran REAL, status TEXT, error TEXT)',
                    'CREATE TABLE IF NOT EXISTS ioc_hit (list INTEGER, value TEXT, data TEXT, seen REAL, checked REAL, by TEXT, PRIMARY KEY (list, value))')


def _merge(old: dict, new: dict) -> dict:
    """What a list knew and what came in since."""
    def add(a, b, key):
        out = {key(x): x for x in json.loads(json.dumps(a))}
        for x in b:
            have = out.get(key(x))
            if have is None:
                out[key(x)] = x
            elif isinstance(x, dict):
                have['count'] += x['count']
            else:
                have[1] += x[1]
        return sorted(out.values(), key=lambda x: -(x['count'] if isinstance(x, dict) else x[1]))
    return dict(new, count=old['count'] + new['count'], first=min(x for x in (old['first'], new['first'], time.time()) if x), last=max(old['last'], new['last']),
                to=old['to'] + new['to'], hosts=add(old['hosts'], new['hosts'], lambda x: x[0])[:HOSTS], by=add(old['by'], new['by'], lambda x: x['id'])[:5])


def _store(lid: int, hits: list, now: float) -> list:
    """Adds what was found; returns what is new: never found before, or found again after somebody had checked it."""
    fresh = []
    for r in hits:
        old = ai_store._read('SELECT data, checked FROM ioc_hit WHERE list=? AND value=?', (lid, r['value']))
        if not old:
            fresh.append(r)
            ai_store._write('INSERT INTO ioc_hit (list, value, data, seen) VALUES (?,?,?,?)', (lid, r['value'], json.dumps(r, ensure_ascii=False), now))
            continue
        data = json.dumps(_merge(json.loads(old[0][0]), r), ensure_ascii=False)
        if old[0][1]:
            fresh.append(r)
            ai_store._write('UPDATE ioc_hit SET data=?, seen=?, checked=NULL WHERE list=? AND value=?', (data, now, lid, r['value']))
        else:
            ai_store._write('UPDATE ioc_hit SET data=? WHERE list=? AND value=?', (data, lid, r['value']))
    return fresh


def _name(name, items: list) -> str:
    name = ' '.join(str(name or '').split())[:120]
    return name or (items[0]['value'] + (' +%d' % (len(items) - 1) if len(items) > 1 else ''))


def start(text: str, name: str, days: int, keep_days: int, by: str) -> int:
    """Reads the text and searches in the background; the number of the search."""
    if not ai_indexer.load_conn():
        raise IocError('No indexer connection: set it up in the AI settings')
    p = parse(text)
    if not p['items']:
        raise IocError('No address, domain, file hash or e-mail address was found in the text')
    _tables()
    now = time.time()
    if keep_days and _kept(now) >= MAX_LISTS:
        raise IocError('%d lists are kept already: stop one first' % MAX_LISTS)
    if not _lock.acquire(blocking=False):
        raise IocError('A search is running already; try again when it has finished')
    try:
        skipped = dict(p['skipped'], **({'more': [str(p['more'])]} if p['more'] else {}))
        lid = ai_store._write('INSERT INTO ioc_list (name, items, skipped, by, ts, days, until, ran, status, error) VALUES (?,?,?,?,?,?,?,?,?,?)',
                              (_name(name, p['items']), json.dumps(p['items']), json.dumps(skipped, ensure_ascii=False), by, now, days,
                               now + keep_days * 86400 if keep_days else 0, 0, 'running', ''))
        _progress.clear()
        _progress[lid] = 0.0
        threading.Thread(target=_first, args=(lid, p['items'], days, now), daemon=True).start()
        return lid
    except BaseException:
        _progress.clear()
        _lock.release()
        raise


def _first(lid: int, items: list, days: int, now: float) -> None:
    status, error = 'done', ''
    try:
        _store(lid, search(items, now - days * 86400 if days else 0, now, lambda share: _progress.update({lid: share})), now)
    except Exception as e:
        status, error = 'error', str(e)[:300]
    finally:
        try:
            ai_store._write('UPDATE ioc_list SET status=?, error=?, ran=? WHERE id=?', (status, error, now, lid))
            old = ai_store._read('SELECT id FROM ioc_list WHERE until < ? AND id <> ? ORDER BY id DESC', (time.time(), lid))
            for (x,) in old[KEEP_LAST - 1:]:
                drop(x)
        finally:
            _progress.clear()
            _lock.release()


def _kept(now: float) -> int:
    return ai_store._read('SELECT COUNT(*) FROM ioc_list WHERE until > ?', (now,))[0][0]


def _row(lid: int):
    _tables()
    r = ai_store._read('SELECT id, name, items, skipped, by, ts, days, until, ran, status, error FROM ioc_list WHERE id=?', (lid,))
    if not r:
        raise IocError('Not found')
    return r[0]


def keep(lid: int, days: int) -> None:
    """Search it again every day for so many days; 0 stops it."""
    row, now = _row(lid), time.time()
    if row[9] != 'done':
        raise IocError('Only a finished search can be kept')
    if days and not row[7] > now and _kept(now) >= MAX_LISTS:
        raise IocError('%d lists are kept already: stop one first' % MAX_LISTS)
    ai_store._write('UPDATE ioc_list SET until=? WHERE id=?', (now + days * 86400 if days else 0, lid))


def drop(lid: int) -> None:
    if _row(lid)[9] == 'running' and lid in _progress:
        raise IocError('This search is still running')
    ai_store._write('DELETE FROM ioc_hit WHERE list=?', (lid,))
    ai_store._write('DELETE FROM ioc_list WHERE id=?', (lid,))


def check(lid: int, value: str, on: bool, by: str) -> None:
    _tables()
    if not ai_store._read('SELECT 1 FROM ioc_hit WHERE list=? AND value=?', (lid, value)):
        raise IocError('Not found')
    ai_store._write('UPDATE ioc_hit SET checked=?, by=? WHERE list=? AND value=?', (time.time() if on else None, by, lid, value))


def run(now: float | None = None) -> int:
    """Searches the kept lists for what came in since the last time; returns how many findings are new."""
    _tables()
    now = now or time.time()
    if not _lock.acquire(blocking=False):
        return 0
    try:
        new = []
        for lid, name, items, ran in ai_store._read("SELECT id, name, items, ran FROM ioc_list WHERE until > ? AND status='done'", (now,)):
            try:
                fresh = _store(lid, search(json.loads(items), ran, now), now)
                ai_store._write('UPDATE ioc_list SET ran=?, error=? WHERE id=?', (now, '', lid))
                if fresh:
                    new.append((name, fresh))
            except Exception as e:          # one list that fails must not stop the others; its window stays open
                ai_store._write('UPDATE ioc_list SET error=? WHERE id=?', (str(e)[:300], lid))
        if new:
            from . import ai_notify
            ai_notify.notify_indicators(ai_store.load_settings(), new)
        return sum(len(f) for _, f in new)
    finally:
        _lock.release()


def stale(max_age: float) -> bool:
    _tables()
    return bool(ai_store._read("SELECT 1 FROM ioc_list WHERE until > ? AND status='done' AND ran < ? LIMIT 1", (time.time(), time.time() - max_age)))


def view() -> list:
    """Every search with what it found, the latest first."""
    _tables()
    hits = {}
    for lid, data, seen, checked, by in ai_store._read('SELECT list, data, seen, checked, by FROM ioc_hit', ()):
        hits.setdefault(lid, []).append(dict(json.loads(data), seen=seen, checked=checked, checked_by=by or ''))
    out, now = [], time.time()
    for lid, name, items, skipped, by, ts, days, until, ran, status, error in ai_store._read(
            'SELECT id, name, items, skipped, by, ts, days, until, ran, status, error FROM ioc_list ORDER BY id DESC', ()):
        if status == 'running' and lid not in _progress:
            status, error = 'error', 'Interrupted: the service was restarted'
        mine = sorted(hits.get(lid, []), key=lambda r: -r['last'])
        out.append({'id': lid, 'name': name, 'items': len(json.loads(items)), 'skipped': json.loads(skipped), 'by': by, 'ts': ts, 'days': days, 'until': until if until > now else 0,
                    'ran': ran, 'status': status, 'error': error or '', 'share': round(_progress.get(lid, 0), 2), 'hits': mine,
                    'open': sum(1 for r in mine if not r['checked']), 'new': sum(1 for r in mine if not r['checked'] and r['seen'] > ts)})
    return out
