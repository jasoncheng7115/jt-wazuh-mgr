"""Patch plan: which agents have vulnerable packages that already have a fix, in what order to update them,
and whether they were updated.

Read only. Wazuh's vulnerability state (wazuh-states-vulnerabilities-*) says, per CVE and package, the
condition its scanner matched: "Package less than X" means a fixed version X exists; "Package default
status" means the distribution has no fix yet (nothing to install, so not in the plan, only counted).
One item is one agent x package: the version to reach is the highest X over its fixable CVEs.

Priority (the order to work in, with the days to do it in, settings patch_sla):
  1  a CVE on CISA's Known Exploited Vulnerabilities list (the jt-kev list of the jt-runtime-vuln pack,
     else the AI's CVE lookup), or Critical on an exposed agent or in a program that listens
  2  Critical, or High on an exposed agent or in a program that listens
  3  High
  4  the rest
Exposed agents are the ones the site names (settings patch_exposed: agent names or agent groups), for
example the reverse proxy and the mail servers.
A program listens when the inventory shows a process of the package (PROGRAMS: the usual servers) on an
address other hosts can reach. Libraries are not matched: which servers load them is not known here.

Tracking (ai.db patch_item): every refresh writes what is open; an item that is no longer there is
fixed (its agent still reports vulnerabilities) or gone (the agent reports nothing any more: removed,
or the index was cleaned). The suggested commands are text for a person to run; nothing here runs them.
"""

import json
import os
import re
import time

from . import ai_indexer, ai_store

INDEX = 'wazuh-states-vulnerabilities-*'
SEVERITIES = ('Critical', 'High', 'Medium', 'Low')
SEV_RANK = {'Critical': 4, 'High': 3, 'Medium': 2, 'Low': 1}
DEFAULT_SLA = {'1': 7, '2': 14, '3': 30, '4': 90}
KEV_PATHS = ('/var/ossec/etc/lists/jt-kev',)
PAGE = 500
MAX_PAGES = 40                       # 20,000 agent x package pairs
MAX_CVES = 30                        # CVE ids kept per item (the count is exact)
FRESH_SECONDS = 2 * 3600             # the chat tool refreshes a plan older than this
KERNEL = re.compile(r'^(linux-(image|modules|headers|objects|signatures)|proxmox-kernel|pve-kernel|kernel(-core|-modules)?$)')
_FIX = re.compile(r'^Package less than (or equal to )?(.+)$')


PORTS = 'wazuh-states-inventory-ports*'
# listening process -> the package it comes from
PROGRAMS = {
    'sshd': r'openssh-server', 'nginx': r'nginx', 'apache2': r'apache2', 'httpd': r'httpd', 'named': r'bind9?', 'smbd': r'samba',
    'nmbd': r'samba', 'postgres': r'postgresql(-\d+)?(-server)?', 'mariadbd': r'mariadb-server(-core)?', 'mysqld': r'(mysql|mariadb)(-community)?-server(-core)?',
    'redis-server': r'redis(-server)?', 'valkey-server': r'valkey(-server)?', 'memcached': r'memcached', 'slapd': r'slapd|openldap-servers', 'dovecot': r'dovecot(-core)?',
    'dnsmasq': r'dnsmasq(-base)?', 'cupsd': r'cups(-daemon)?', 'master': r'postfix', 'exim4': r'exim4', 'lighttpd': r'lighttpd', 'turnserver': r'coturn',
    'haproxy': r'haproxy', 'squid': r'squid', 'vsftpd': r'vsftpd', 'proftpd': r'proftpd', 'unbound': r'unbound', 'snmpd': r'snmpd|net-snmp',
    'rpcbind': r'rpcbind', 'openvpn': r'openvpn', 'dockerd': r'docker-ce|docker\.io|moby-engine', 'chronyd': r'chrony', 'xrdp': r'xrdp', 'rsyslogd': r'rsyslog',
    'fail2ban-server': r'fail2ban', 'asterisk': r'asterisk', 'mosquitto': r'mosquitto', 'mongod': r'mongodb(-org)?-server'}
_PROGRAMS = {k: re.compile(r'(?:%s)(?:[-.:]?\d[\w.]*)?' % v) for k, v in PROGRAMS.items()}


class PatchError(Exception):
    pass


# ---- versions ------------------------------------------------------------------------------------

def _vkey(v: str) -> list:
    """A sort key for package versions (epoch, then numbers as numbers, the rest as text)."""
    v = str(v or '')
    m = re.match(r'^(\d+):(.*)$', v)
    epoch, rest = (int(m.group(1)), m.group(2)) if m else (0, v)
    parts = [(1, epoch, '')]
    for tok in re.findall(r'\d+|[A-Za-z]+|~|[^\dA-Za-z~]', rest):
        if tok.isdigit():
            parts.append((1, int(tok), ''))
        elif tok == '~':                         # Debian: ~ sorts before everything, even the end
            parts.append((-1, 0, ''))
        else:
            parts.append((0, 0, tok))
    parts.append((0, 0, ''))                     # the end: after ~, before any further part
    return parts


def show_version(v: str) -> str:
    return re.sub(r'^0:', '', str(v or ''))


def target_of(conditions) -> tuple:
    """The version to reach from the scanner conditions: (version, inclusive). inclusive means the
    condition was "less than or equal to": anything newer than that version."""
    best, incl = '', False
    for c in conditions or ():
        m = _FIX.match(str(c or ''))
        if not m:
            continue
        v = m.group(2).strip()
        if not best or _vkey(v) > _vkey(best) or (_vkey(v) == _vkey(best) and m.group(1)):
            best, incl = v, bool(m.group(1))
    return best, incl


# ---- what to run ---------------------------------------------------------------------------------

def esm_only(target: str) -> bool:
    """Ubuntu's fixes for releases past standard support carry +esmN or ~esmN: only Ubuntu Pro has them."""
    return bool(re.search(r'[+~]esm\d', str(target or '')))


def command(ptype: str, name: str, target: str, platform: str = '', inclusive: bool = False) -> str:
    """A suggested way to update, for a person to read and run. Not executed anywhere."""
    ptype = (ptype or '').lower()
    name = str(name or '').strip()
    tv = show_version(target)
    after = ('newer than %s' % tv) if inclusive else ('%s or newer' % tv)
    q = "'" + name.replace("'", '') + "'"
    if ptype == 'deb' and esm_only(target):
        return ('apt-get update && apt-get install --only-upgrade %s  # the fix (%s) is published only in Ubuntu Pro '
                '(ESM): attach the host to Ubuntu Pro first (pro attach), or upgrade the release' % (q, after))
    if ptype == 'deb':
        if KERNEL.match(name):
            return ('apt-get update && apt-get install --only-upgrade %s  # kernel: then reboot into the new '
                    'kernel and remove old ones (apt-get autoremove); needs %s' % (q, after))
        return 'apt-get update && apt-get install --only-upgrade %s  # needs %s' % (q, after)
    if ptype == 'rpm':
        return 'dnf upgrade %s  # needs %s%s' % (q, after, '; kernel: reboot afterwards' if KERNEL.match(name) else '')
    if ptype == 'pypi':
        return ("python3 -m pip install --upgrade %s  # in the environment that has it (venv, user or system); "
                "needs %s" % (q, after))
    if ptype == 'npm':
        return 'npm install %s@latest  # in the project that has it; needs %s' % (q, after)
    if ptype == 'snap':
        return 'snap refresh %s  # needs %s' % (q, after)
    if ptype == 'windows':
        return 'Windows Update: install the latest cumulative update (build %s)' % after
    if ptype == 'macos' or (platform == 'darwin' and name.lower().startswith('macos')):
        return 'macOS Software Update to %s' % after
    if ptype == 'win':
        return 'Update the application to %s (vendor updater, or winget upgrade %s)' % (after, q)
    if ptype == 'pkg' and platform == 'darwin':
        return 'Update the application to %s (App Store, the app\'s own updater, or brew upgrade)' % after
    if ptype == 'pkg':
        return 'pkg upgrade %s  # needs %s' % (q, after)
    return 'Update %s to %s' % (name, after)


# ---- KEV and exposure ----------------------------------------------------------------------------

_kev_cache = {'path': '', 'mtime': 0.0, 'ids': frozenset()}


def kev_ids(settings: dict | None = None) -> tuple:
    """(set of CVE ids on CISA KEV, where from). The jt-kev list on this manager first (no network)."""
    for p in KEV_PATHS:
        try:
            st = os.stat(p)
        except OSError:
            continue
        if _kev_cache['path'] != p or _kev_cache['mtime'] != st.st_mtime:
            ids = set()
            try:
                with open(p, encoding='utf-8', errors='replace') as fh:
                    for line in fh:
                        k = line.split(':', 1)[0].strip().upper()
                        if k.startswith('CVE-'):
                            ids.add(k)
            except OSError:
                continue
            _kev_cache.update(path=p, mtime=st.st_mtime, ids=frozenset(ids))
        if _kev_cache['ids']:
            return _kev_cache['ids'], 'jt-kev'
    try:
        from . import ai_cve
        cfg = dict(ai_cve.DEFAULTS, **((settings or {}).get('cve_lookup') or {}))
        if ai_cve.ready(cfg) and cfg.get('kev'):
            by_id = ai_cve._kev_catalog(cfg)[0]
            if by_id:
                return frozenset(k.upper() for k in by_id), 'cisa'
    except Exception:            # no catalog: the plan goes on without the KEV mark
        pass
    return frozenset(), ''


def exposure(settings: dict) -> list:
    out = []
    for v in (settings or {}).get('patch_exposed') or []:
        v = str(v or '').strip()
        if v and v not in out:
            out.append(v[:120])
    return out[:200]


def sla(settings: dict) -> dict:
    s = dict(DEFAULT_SLA)
    for k, v in ((settings or {}).get('patch_sla') or {}).items():
        try:
            if str(k) in s and 1 <= int(v) <= 365:
                s[str(k)] = int(v)
        except (TypeError, ValueError):
            pass
    return s


def priority(severity: str, kev: bool, exposed: bool) -> int:
    if kev or (severity == 'Critical' and exposed):
        return 1
    if severity == 'Critical' or (severity == 'High' and exposed):
        return 2
    if severity == 'High':
        return 3
    return 4


# ---- reading the index ---------------------------------------------------------------------------

_FIXABLE = {'prefix': {'vulnerability.scanner.condition': 'Package less than'}}


def _local(ip: str) -> bool:
    ip = str(ip).strip().strip('[]').lower()
    return ip.startswith(('127.', '::ffff:127.')) or ip in ('::1', '')


def listening(search) -> dict:
    """{agent id: {process: [ports other hosts can reach]}}; empty when the inventory has no ports."""
    try:
        d = search(PORTS, {'size': 0, 'query': {'bool': {'filter': [{'terms': {'process.name': sorted(PROGRAMS)}}],
                                                         'should': [{'term': {'interface.state': 'listening'}}, {'term': {'network.transport': 'udp'}}],
                                                         'minimum_should_match': 1}},
                           'aggs': {'a': {'terms': {'field': 'agent.id', 'size': 5000}, 'aggs': {
                               'p': {'terms': {'field': 'process.name', 'size': len(PROGRAMS)}, 'aggs': {
                                   'i': {'terms': {'field': 'source.ip', 'size': 40}, 'aggs': {'n': {'terms': {'field': 'source.port', 'size': 10}}}}}}}}}})
    except ai_indexer.IndexerError:             # an account that may not read this index: the plan goes on without it
        return {}
    out = {}
    for a in ((d.get('aggregations') or {}).get('a') or {}).get('buckets') or []:
        for p in (a.get('p') or {}).get('buckets') or []:
            ports = {int(n['key']) for i in (p.get('i') or {}).get('buckets') or [] if not _local(i['key'])
                     for n in (i.get('n') or {}).get('buckets') or []}
            if ports:
                out.setdefault(str(a['key']), {})[p['key']] = sorted(ports)[:10]
    return out


def ports_of(package: str, programs: dict) -> list:
    """The ports a listening program of this package has open."""
    return sorted({n for proc, ports in (programs or {}).items() if proc in _PROGRAMS and _PROGRAMS[proc].fullmatch(package.split(':')[0]) for n in ports})[:10]


def _composite(search, query: dict, aggs: dict) -> list:
    out, after = [], None
    for _ in range(MAX_PAGES):
        comp = {'size': PAGE, 'sources': [{'a': {'terms': {'field': 'agent.id'}}},
                                          {'p': {'terms': {'field': 'package.name'}}}]}
        if after:
            comp['after'] = after
        d = search(INDEX, {'size': 0, 'query': query, 'aggs': {'g': {'composite': comp, 'aggs': aggs}}})
        g = (d.get('aggregations') or {}).get('g') or {}
        b = g.get('buckets') or []
        out.extend(b)
        after = g.get('after_key')
        if not b or not after or len(b) < PAGE:
            break
    return out


def collect(search=None, kev=frozenset(), exposed=(), groups_of=None) -> dict:
    """Read the index and build the plan. search(index, body) -> dict (ai_indexer.search by default);
    groups_of() -> {agent name: [groups]} when exposure is named by group (optional)."""
    search = search or ai_indexer.search
    fix_aggs = {
        'cond': {'terms': {'field': 'vulnerability.scanner.condition', 'size': 200}},
        'cves': {'terms': {'field': 'vulnerability.id', 'size': MAX_CVES, 'order': {'score': 'desc'}},
                 'aggs': {'score': {'max': {'field': 'vulnerability.score.base'}}}},
        'n': {'cardinality': {'field': 'vulnerability.id'}},
        'sev': {'terms': {'field': 'vulnerability.severity', 'size': 8}},
        'score': {'max': {'field': 'vulnerability.score.base'}},
        'first': {'min': {'field': 'vulnerability.detected_at'}},
        'top': {'top_hits': {'size': 1, '_source': ['agent.name', 'package.version', 'package.type',
                                                     'host.os.full', 'host.os.platform']}},
    }
    rows = _composite(search, {'bool': {'filter': [_FIXABLE]}}, fix_aggs)
    kev_hit = {}
    if kev:
        ids = sorted(kev)
        for i in range(0, len(ids), 4000):
            for b in _composite(search, {'bool': {'filter': [_FIXABLE, {'terms': {'vulnerability.id': ids[i:i + 4000]}}]}},
                                {'c': {'terms': {'field': 'vulnerability.id', 'size': 50}}}):
                k = (b['key']['a'], b['key']['p'])
                kev_hit.setdefault(k, set()).update(x['key'] for x in (b.get('c') or {}).get('buckets') or [])
    nofix = search(INDEX, {'size': 0, 'track_total_hits': True,
                           'query': {'bool': {'must_not': [_FIXABLE]}},
                           'aggs': {'n': {'cardinality': {'field': 'vulnerability.id'}},
                                    'a': {'cardinality': {'field': 'agent.id'}}}})
    reporting = search(INDEX, {'size': 0, 'aggs': {'a': {'terms': {'field': 'agent.id', 'size': 5000}}}})
    agents_reporting = sorted(b['key'] for b in ((reporting.get('aggregations') or {}).get('a') or {}).get('buckets') or [])

    exposed = [str(x) for x in exposed or ()]
    groups = {}
    if exposed and groups_of:
        try:
            groups = groups_of() or {}
        except Exception:
            groups = {}

    def is_exposed(agent_id, agent_name):
        if agent_name in exposed or agent_id in exposed:
            return True
        return any(g in exposed for g in groups.get(agent_name) or ())

    open_ports = listening(search) if rows else {}
    items = []
    for b in rows:
        aid, pkg = b['key']['a'], b['key']['p']
        hit = (((b.get('top') or {}).get('hits') or {}).get('hits') or [{}])[0].get('_source') or {}
        agent = (hit.get('agent') or {}).get('name') or aid
        p = hit.get('package') or {}
        os_ = (hit.get('host') or {}).get('os') or {}
        target, incl = target_of(x['key'] for x in (b.get('cond') or {}).get('buckets') or [])
        sevs = [x['key'] for x in (b.get('sev') or {}).get('buckets') or []]
        sev = max(sevs, key=lambda s: SEV_RANK.get(s, 0)) if sevs else ''
        kevs = sorted(kev_hit.get((aid, pkg)) or ())
        exp = is_exposed(aid, agent)
        ports = ports_of(pkg, open_ports.get(aid)) if p.get('type') not in ('pypi', 'npm') else []
        first = (b.get('first') or {}).get('value_as_string') or ''
        items.append({
            'key': '%s|%s' % (aid, pkg), 'agent_id': aid, 'agent': agent, 'package': pkg,
            'version': p.get('version') or '', 'type': p.get('type') or '', 'os': os_.get('full') or '',
            'platform': os_.get('platform') or '', 'target': show_version(target), 'inclusive': incl,
            'cves': int((b.get('n') or {}).get('value') or 0),
            'cve_ids': [x['key'] for x in (b.get('cves') or {}).get('buckets') or []],
            'kev': kevs, 'severity': sev if sev in SEV_RANK else (sev or 'Untriaged'),
            'score': (b.get('score') or {}).get('value'), 'exposed': exp, 'ports': ports, 'detected': first,
            'priority': priority(sev, bool(kevs), exp or bool(ports)), 'esm': esm_only(target),
            'command': command(p.get('type') or '', pkg, target, os_.get('platform') or '', incl),
        })
    items.sort(key=lambda i: (i['priority'], -(i['score'] or 0), -len(i['kev']), i['agent'], i['package']))
    na = nofix.get('aggregations') or {}
    return {'items': items, 'agents_reporting': agents_reporting,
            'nofix': {'rows': int(((nofix.get('hits') or {}).get('total') or {}).get('value') or 0),
                      'cves': int((na.get('n') or {}).get('value') or 0),
                      'agents': int((na.get('a') or {}).get('value') or 0)}}


# ---- tracking ------------------------------------------------------------------------------------

def _db():
    con = ai_store._db()
    con.execute('CREATE TABLE IF NOT EXISTS patch_item (key TEXT PRIMARY KEY, agent_id TEXT, agent TEXT, '
                'package TEXT, state TEXT, priority INTEGER, data TEXT, first_seen REAL, last_seen REAL, '
                'closed_at REAL)')
    con.execute('CREATE TABLE IF NOT EXISTS patch_meta (k TEXT PRIMARY KEY, v TEXT)')
    return con


def store(plan: dict, now: float | None = None, source: str = '') -> dict:
    """Write one collected plan: open items stay or are added, missing ones are fixed or gone."""
    now = now or time.time()
    reporting = set(plan.get('agents_reporting') or [])
    seen = {i['key']: i for i in plan.get('items') or []}
    added = fixed = gone = reopened = 0
    con = _db()
    try:
        rows = {r[0]: r for r in con.execute('SELECT key, agent_id, state, first_seen FROM patch_item')}
        for key, i in seen.items():
            r = rows.get(key)
            data = json.dumps(i, ensure_ascii=False)
            if r is None:
                con.execute('INSERT INTO patch_item VALUES (?,?,?,?,?,?,?,?,?,NULL)',
                            (key, i['agent_id'], i['agent'], i['package'], 'open', i['priority'], data, now, now))
                added += 1
            elif r[2] == 'open':
                con.execute('UPDATE patch_item SET agent=?, priority=?, data=?, last_seen=? WHERE key=?',
                            (i['agent'], i['priority'], data, now, key))
            else:                                   # fixed or gone earlier, vulnerable again: a new item
                con.execute('UPDATE patch_item SET agent=?, state=?, priority=?, data=?, first_seen=?, last_seen=?, '
                            'closed_at=NULL WHERE key=?', (i['agent'], 'open', i['priority'], data, now, now, key))
                reopened += 1
        for key, r in rows.items():
            if r[2] == 'open' and key not in seen:
                state = 'fixed' if r[1] in reporting else 'gone'
                con.execute('UPDATE patch_item SET state=?, closed_at=? WHERE key=?', (state, now, key))
                if state == 'fixed':
                    fixed += 1
                else:
                    gone += 1
        meta = {'refreshed': now, 'nofix': plan.get('nofix') or {}, 'source': source,
                'agents_reporting': len(reporting), 'kev_source': plan.get('kev_source') or ''}
        con.execute('INSERT OR REPLACE INTO patch_meta VALUES (?,?)', ('last', json.dumps(meta)))
        con.commit()
    finally:
        con.close()
    return {'added': added, 'fixed': fixed, 'gone': gone, 'reopened': reopened, 'open': len(seen)}


def refresh(settings: dict | None = None, groups_of=None, search=None, source: str = '') -> dict:
    settings = settings if settings is not None else ai_store.load_settings()
    if search is None and not ai_indexer.load_conn():
        raise PatchError('The patch plan reads the vulnerability state in the indexer: set up the AI read-only '
                         'indexer connection in AI response > Settings first')
    kev, kev_src = kev_ids(settings)
    plan = collect(search, kev, exposure(settings), groups_of)
    plan['kev_source'] = kev_src
    return store(plan, source=source)


def meta() -> dict:
    con = _db()
    try:
        r = con.execute("SELECT v FROM patch_meta WHERE k='last'").fetchone()
    finally:
        con.close()
    try:
        return json.loads(r[0]) if r else {}
    except ValueError:
        return {}


def items(states=('open',), closed_days: int = 30) -> list:
    since = time.time() - closed_days * 86400
    con = _db()
    try:
        rows = con.execute('SELECT key, state, data, first_seen, last_seen, closed_at FROM patch_item').fetchall()
    finally:
        con.close()
    out = []
    for key, state, data, first, last, closed in rows:
        if state not in states:
            continue
        if state != 'open' and (closed or 0) < since:
            continue
        try:
            d = json.loads(data)
        except ValueError:
            continue
        d.update(state=state, first_seen=first, last_seen=last, closed_at=closed)
        out.append(d)
    return out


def view(settings: dict | None = None, now: float | None = None) -> dict:
    """The plan as stored: open items with due dates, recently fixed ones, and the figures on top."""
    settings = settings if settings is not None else ai_store.load_settings()
    now = now or time.time()
    days = sla(settings)
    rows = items(('open',))
    for i in rows:
        due = (i.get('first_seen') or now) + days[str(i['priority'])] * 86400
        i['due'] = due
        i['overdue'] = now > due
    rows.sort(key=lambda i: (i['priority'], not i['overdue'], -(i.get('score') or 0), i['agent'], i['package']))
    closed = sorted(items(('fixed', 'gone')), key=lambda i: -(i.get('closed_at') or 0))
    by_p = {str(p): sum(1 for i in rows if i['priority'] == p) for p in (1, 2, 3, 4)}
    return {'meta': meta(), 'sla': days, 'exposed': exposure(settings),
            'summary': {'open': len(rows), 'by_priority': by_p, 'overdue': sum(1 for i in rows if i['overdue']),
                        'agents': len({i['agent_id'] for i in rows}), 'kev': sum(1 for i in rows if i['kev']),
                        'fixed_30d': sum(1 for i in closed if i['state'] == 'fixed')},
            'items': rows, 'closed': closed[:300]}


def stale(max_age: float = FRESH_SECONDS, now: float | None = None) -> bool:
    return (now or time.time()) - float(meta().get('refreshed') or 0) > max_age
