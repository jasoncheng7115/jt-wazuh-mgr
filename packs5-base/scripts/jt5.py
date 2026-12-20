#!/usr/bin/env python3
"""Manager-side I/O for jt-wazuh-mgr pack scripts on Wazuh 5.x (beta).

The 4.x scripts read the manager's own files and sockets: alerts.json, the wazuh-db agent and
syscollector tables, and they hand events to analysisd through queue/sockets/queue. A 5.0 manager has
none of these in the same place (verified on 5.0.0 GA):

- events go to the engine over HTTP on queue/sockets/engine-ingest-http.sock, POST /events/enriched,
  body application/x-ndjson: one header line `H {"wazuh":{"agent":{"id":"000","name":...}}}` then one
  `E <queue>:<location>:<message>` line per event (the 4.x queue line after the `E `);
- there is no alerts.json: detections are findings in the indexer (wazuh-findings-v5-*), every decoded
  event is in wazuh-events-v5-*;
- the system inventory (packages, processes, ports...) is only in the indexer
  (wazuh-states-inventory-<kind>*); wazuh-db keeps the agent table (no node_name column);
- the manager's own indexer account is in its keystore (wazuh-manager-keystore -f indexer -k
  username|password -g) and can read those indices; host and CA come from wazuh-manager.conf.

Standard library only (pack scripts run under /usr/bin/python3). Scripts import this module only when
they find a 5.x manager, so their 4.x behaviour does not depend on it.
"""
import base64
import json
import os
import re
import socket
import ssl
import struct
import subprocess
import urllib.request

HOME = '/var/wazuh-manager'
ETC = '/etc/wazuh-manager'
CONF = os.path.join(ETC, 'wazuh-manager.conf')
KEYSTORE = os.path.join(HOME, 'bin', 'wazuh-manager-keystore')
INGEST = os.path.join(HOME, 'queue', 'sockets', 'engine-ingest-http.sock')
WDB = os.path.join(HOME, 'queue', 'sockets', 'wdb.sock')
# Pack files keep their 4.x places under the manager home (scripts get --wazuh-path /var/wazuh-manager):
# <home>/etc/jt-packs/{bin/,<id>.conf} and state in <home>/var/, so only the manager I/O differs.
PACKS_DIR = os.path.join(HOME, 'etc', 'jt-packs')
STATE_DIR = os.path.join(HOME, 'var')

FINDINGS = 'wazuh-findings-v5-*'
EVENTS = 'wazuh-events-v5-*'


def is_5x(home=HOME):
    """A 5.x manager tree: the engine binary of the new layout is there."""
    return os.path.exists(os.path.join(home, 'bin', 'wazuh-manager-analysisd'))


def _conf_text(path=CONF):
    try:
        with open(path, encoding='utf-8', errors='replace') as fh:
            return fh.read()
    except OSError:
        return ''


def _tag(text, *names):
    """First <a><b>value</b></a> (by nested tag names) in a config text, or ''."""
    for name in names[:-1]:
        m = re.search(r'<%s\b[^>]*>(.*?)</%s>' % (name, name), text, re.S)
        if not m:
            return ''
        text = m.group(1)
    m = re.search(r'<%s\b[^>]*>\s*([^<]*?)\s*</%s>' % (names[-1], names[-1]), text, re.S)
    return m.group(1) if m else ''


def node_name(conf=CONF):
    return _tag(_conf_text(conf), 'cluster', 'node_name') or socket.gethostname()


def is_master(conf=CONF):
    """5.x always runs the cluster module; a node is a worker only when its config says so. The
    indexer inventory is cluster wide, so a script that reports on every agent from it runs on the
    master alone (on 4.x each node handled the agents connected to it)."""
    return (_tag(_conf_text(conf), 'cluster', 'node_type') or 'master').lower() == 'master'


# ---- events into the engine -------------------------------------------------------------------

def _unix_request(path, method, url, body, headers, timeout=10):
    """Minimal HTTP/1.1 over a unix socket (urllib has no unix-socket support)."""
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect(path)
        head = ['%s %s HTTP/1.1' % (method, url), 'Host: localhost', 'Connection: close',
                'Content-Length: %d' % len(body)]
        head += ['%s: %s' % kv for kv in headers.items()]
        s.sendall(('\r\n'.join(head) + '\r\n\r\n').encode() + body)
        data = b''
        while True:
            chunk = s.recv(65536)
            if not chunk:
                break
            data += chunk
    finally:
        s.close()
    status = int(data.split(b' ', 2)[1]) if data.startswith(b'HTTP/') else 0
    return status, data.split(b'\r\n\r\n', 1)[-1].decode('utf-8', 'replace')


def _clean(text):
    # one event per line in the NDJSON body
    return str(text).replace('\r', ' ').replace('\n', ' ')


def emit_many(location, messages, queue='1', agent_name=None, sock=INGEST):
    """Hand events to the engine as the manager's own (agent 000), like 4.x `1:<location>:<msg>`.
    Returns (ok, detail)."""
    messages = list(messages)
    if not messages:
        return True, ''
    header = {'wazuh': {'agent': {'id': '000', 'name': agent_name or node_name()}}}
    lines = ['H ' + json.dumps(header, separators=(',', ':'))]
    lines += ['E %s:%s:%s' % (queue, _clean(location), _clean(m)) for m in messages]
    body = ('\n'.join(lines) + '\n').encode('utf-8')
    try:
        status, text = _unix_request(sock, 'POST', '/events/enriched', body,
                                     {'Content-Type': 'application/x-ndjson'})
    except OSError as e:
        return False, 'engine ingest socket: %s' % e
    return status == 200, '' if status == 200 else 'engine answered %s: %s' % (status, text[:200])


def emit(location, message, **kw):
    return emit_many(location, [message], **kw)


# ---- the indexer, as the manager --------------------------------------------------------------

def _keystore(key, keystore=KEYSTORE):
    r = subprocess.run([keystore, '-f', 'indexer', '-k', key, '-g'], capture_output=True, text=True, timeout=20)
    if r.returncode != 0:
        raise RuntimeError('wazuh-manager-keystore has no indexer %s' % key)
    return r.stdout.strip()


class Indexer:
    """Read-only client for the indexer the manager writes to."""

    def __init__(self, url=None, user=None, password=None, ca=None, conf=CONF, timeout=60):
        text = _conf_text(conf)
        self.url = (url or _tag(text, 'indexer', 'hosts', 'host') or 'https://127.0.0.1:9200').rstrip('/')
        ca = ca if ca is not None else _tag(text, 'indexer', 'ssl', 'certificate_authorities', 'ca')
        self.ctx = ssl.create_default_context(cafile=ca) if ca and os.path.exists(ca) else ssl.create_default_context()
        user = user if user is not None else _keystore('username')
        password = password if password is not None else _keystore('password')
        self.auth = 'Basic ' + base64.b64encode(('%s:%s' % (user, password)).encode()).decode()
        self.timeout = timeout

    def call(self, method, path, body=None):
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(self.url + path, data=data, method=method,
                                     headers={'Authorization': self.auth, 'Content-Type': 'application/json'})
        with urllib.request.urlopen(req, context=self.ctx, timeout=self.timeout) as r:
            return json.loads(r.read().decode('utf-8'))

    def search(self, index, body):
        res = self.call('POST', '/%s/_search' % index, body)
        if res.get('timed_out') or (res.get('_shards') or {}).get('failed'):
            raise RuntimeError('partial indexer answer for %s' % index)
        return res

    def count(self, index, query=None):
        return int(self.call('POST', '/%s/_count' % index, {'query': query or {'match_all': {}}})['count'])

    def scan(self, index, query=None, source=None, sort=None, page=1000, limit=None):
        """Every hit of a query, paged with search_after (sort must end on a unique field)."""
        sort = sort or [{'_id': 'asc'}]
        after, n = None, 0
        while True:
            body = {'size': page, 'query': query or {'match_all': {}}, 'sort': sort}
            if source is not None:
                body['_source'] = source
            if after is not None:
                body['search_after'] = after
            hits = self.search(index, body)['hits']['hits']
            for h in hits:
                yield h
                n += 1
                if limit and n >= limit:
                    return
            if len(hits) < page:
                return
            after = hits[-1]['sort']


def inventory(ix, kind, query=None, source=None, limit=None):
    """Documents of wazuh-states-inventory-<kind> (packages, processes, ports, system...), each with
    wazuh.agent.{id,name}."""
    for h in ix.scan('wazuh-states-inventory-%s*' % kind, query=query, source=source, limit=limit):
        yield h.get('_source') or {}


# ---- wazuh-db (agent table) ---------------------------------------------------------------------

def wdb(command, sock=WDB, timeout=10):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect(sock)
        b = command.encode()
        s.sendall(struct.pack('<I', len(b)) + b)
        n = struct.unpack('<I', s.recv(4))[0]
        data = b''
        while len(data) < n:
            chunk = s.recv(n - len(data))
            if not chunk:
                break
            data += chunk
    finally:
        s.close()
    text = data.decode('utf-8', 'replace')
    if not text.startswith('ok'):
        raise RuntimeError('wazuh-db: %s' % text[:200])
    return json.loads(text[2:].strip() or '[]')


AGENT_COLUMNS = ('id', 'name', 'ip', 'os_name', 'os_version', 'os_platform', 'version', 'date_add',
                 'last_keepalive', 'connection_status', 'disconnection_time', '`group`')


def agents(sock=WDB):
    """Every agent row (5.x agent table: no node_name; id 0 is not listed on 5.x)."""
    out, last = [], -1
    while True:
        rows = wdb('global sql SELECT %s FROM agent WHERE id > %d ORDER BY id LIMIT 500'
                   % (','.join(AGENT_COLUMNS), last), sock=sock)
        out.extend(rows)
        if len(rows) < 500:
            return out
        last = rows[-1]['id']


# ---- findings as 4.x-shaped alerts ----------------------------------------------------------------
# Same mapping as jt-wazuh-mgr's lib/ai_v5.py: a Sigma severity reads back as the top of the 4.x level
# range the packs were ported with (3 informational, 4-6 low, 7-9 medium, 10-12 high, 13-15 critical).

LEVELS = (('informational', 3), ('low', 6), ('medium', 9), ('high', 12), ('critical', 15))


def level_number(sev):
    for name, top in LEVELS:
        if str(sev).lower() == name:
            return top
    try:
        return int(sev)
    except (TypeError, ValueError):
        return 0


def severities_from(level):
    """Severity words of findings at 4.x level `level` or above (for a query)."""
    lows = (('informational', 0), ('low', 4), ('medium', 7), ('high', 10), ('critical', 13))
    return [name for (name, top), (_n, lo) in zip(LEVELS, lows) if top >= level]


def rule_number(sigma_id, tags=None):
    """The 4.x rule ID of a finding: our packs tag jt.rule.<id>; their Sigma ids end in -<id>."""
    for t in tags or []:
        m = re.match(r'^jt\.rule\.(\d+)$', str(t))
        if m:
            return m.group(1)
    m = re.search(r'-(\d{3,7})$', str(sigma_id or ''))
    return m.group(1) if m else str(sigma_id or '')


def _get(d, path):
    for p in path.split('.'):
        if not isinstance(d, dict):
            return None
        d = d.get(p)
    return d


def finding_as_alert(src, doc_id=''):
    """A finding in the shape the 4.x scripts read from alerts.json (rule.id/level/description/groups,
    agent.id/name, location, full_log, timestamp); the finding itself stays under 'v5'."""
    rule = _get(src, 'wazuh.rule') or {}
    tags = rule.get('tags') or []
    return {
        'timestamp': src.get('@timestamp', ''),
        'rule': {'id': rule_number(rule.get('sigma_id'), tags), 'level': level_number(rule.get('level')),
                 'description': rule.get('title') or '', 'groups': list(tags), 'sigma_id': rule.get('sigma_id')},
        'agent': {'id': str(_get(src, 'wazuh.agent.id') or '000'), 'name': _get(src, 'wazuh.agent.name') or ''},
        'manager': {'name': _get(src, 'wazuh.cluster.node') or ''},
        'decoder': {'name': _get(src, 'wazuh.integration.name') or ''},
        'location': _get(src, 'wazuh.protocol.location') or '',
        'full_log': _get(src, 'event.original') or src.get('message') or '',
        'id': doc_id or _get(src, 'event.doc_id') or '',
        'v5': src,
    }
