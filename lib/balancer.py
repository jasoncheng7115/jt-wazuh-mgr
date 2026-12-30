"""Agent routing: which manager node each agent talks to, carried out by HAProxy.

The rules (a group or one agent -> a node, and what happens while that node is down) are kept here. This
module turns them into HAProxy's configuration, into a map "agent ID -> backend", and updates that map in a
running HAProxy through its runtime socket. No Flask here; the routes are in web_ui.py.

How HAProxy knows the agent:
  4.x  an agent registered with the address "any" starts each message with !<ID>! in clear text (TCP 1514)
  5.x  the ID is in the token of each HTTPS request (1517), so HAProxy has to open the TLS connection
An agent registered with a fixed address cannot be used behind any balancer: the manager would see the
balancer's address and refuse it.
"""
import ipaddress
import json
import logging
import os
import re
import shlex
import socket
import ssl
import subprocess
import tempfile
import threading
import time

from . import __version__, ai_store

log = logging.getLogger("jtwm.routing")
NODE = re.compile(r'^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,62}[A-Za-z0-9])?$')
AGENT = re.compile(r'^\d{3,10}$')
GROUP = re.compile(r'^[A-Za-z0-9._-]{1,128}$')
HOST = re.compile(r'^(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?$')
ELSE = ('other', 'none')          # while the node is down: another node, or no connection
DIR = '/etc/haproxy/jt-wazuh-mgr'
MAP = DIR + '/agents.map'
CHUNK = 200                       # map lines per command; HAProxy reads one command into a 16 KB buffer
MAX_RULES = 500
SOCKET = '/run/jt-agent-lb/control.sock'
_LOCK = threading.Lock()


class BalancerError(ValueError):
    """Something in the definition or the answer of HAProxy is not usable; the text is shown to the person."""


def _host(text, what):
    text = str(text or '').strip()
    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        # digits and dots only is a mistyped address, not a name
        if not HOST.match(text) or '..' in text or re.match(r'^[\d.]+$', text):
            raise BalancerError('%s: %s is not an address or a host name' % (what, text[:60] or 'empty'))
        return text


def _port(value, what):
    try:
        port = int(value)
    except (TypeError, ValueError):
        port = 0
    if isinstance(value, bool) or not 1 <= port <= 65535:
        raise BalancerError('%s: the port must be between 1 and 65535' % what)
    return port


def _addr(host, port):
    return '[%s]:%d' % (host, port) if ':' in host else '%s:%d' % (host, port)


def check(data):
    """The definition in its stored form. Raises BalancerError."""
    if not isinstance(data, dict):
        raise BalancerError('The definition is not readable')
    nodes, seen = [], set()
    for n in data.get('nodes') if isinstance(data.get('nodes'), list) else []:
        name = str((n or {}).get('name') or '') if isinstance(n, dict) else ''
        if not NODE.match(name) or '..' in name:
            raise BalancerError('Node name %s cannot be used' % (name[:60] or '(empty)'))
        if name in seen:
            raise BalancerError('Node %s is listed twice' % name)
        seen.add(name)
        nodes.append({'name': name, 'address': _host(n.get('address'), 'Node ' + name),
                      'tls_name': _host(n.get('tls_name') or name, 'Certificate name of ' + name)})
    if len(nodes) < 2:
        raise BalancerError('At least two nodes are needed')
    rules, had = [], set()
    given = data.get('rules') if isinstance(data.get('rules'), list) else []
    if len(given) > MAX_RULES:
        raise BalancerError('At most %d rules' % MAX_RULES)
    for r in given:
        r = r if isinstance(r, dict) else {}
        kind, target = r.get('kind'), str(r.get('target') or '')
        if kind not in ('agent', 'group') or not (AGENT if kind == 'agent' else GROUP).match(target) or target in ('.', '..', '000'):
            raise BalancerError('Rule %d: choose a group or an agent' % (len(rules) + 1))
        if r.get('node') not in seen:
            raise BalancerError('Rule %d: choose one of the nodes' % (len(rules) + 1))
        if r.get('else') not in ELSE:
            raise BalancerError('Rule %d: choose what happens while the node is down' % (len(rules) + 1))
        if (kind, target) in had:
            raise BalancerError('Rule %d: there is already a rule for this %s' % (len(rules) + 1, kind))
        had.add((kind, target))
        rules.append({'kind': kind, 'target': target, 'node': r['node'], 'else': r['else']})
    balancers = []
    for b in data.get('balancers') if isinstance(data.get('balancers'), list) else []:
        b = b if isinstance(b, dict) else {}
        balancers.append({'address': _host(b.get('address'), 'HAProxy'), 'port': _port(b.get('port') or 9914, 'HAProxy')})
    if len({(b['address'], b['port']) for b in balancers}) != len(balancers):
        raise BalancerError('The same HAProxy is listed twice')
    if len(balancers) > 8:
        raise BalancerError('At most 8 HAProxy servers')
    master = str(data.get('master') or nodes[0]['name'])
    if master not in seen:
        raise BalancerError('Choose the master among the nodes')
    return {'nodes': nodes, 'rules': rules, 'balancers': balancers, 'master': master}


# --- From rules to a map ---
def backend(node, otherwise):
    return 'jt_%s_%s' % (node, 'first' if otherwise == 'other' else 'only')


def decide(policy, agent):
    """The rule for one agent ({'id', 'groups'}): its own rule, else the first group rule that fits, else None."""
    groups = set(agent.get('groups') or ())
    own = [r for r in policy['rules'] if r['kind'] == 'agent' and r['target'] == agent['id']]
    return (own or [r for r in policy['rules'] if r['kind'] == 'group' and r['target'] in groups] or [None])[0]


def agent_map(policy, agents):
    """{agent ID: backend} of every agent that a rule concerns."""
    out = {}
    for a in agents:
        r = decide(policy, a)
        if r and a['id'] != '000':
            out[a['id']] = backend(r['node'], r['else'])
    return out


def map_text(entries):
    return ''.join('%s %s\n' % e for e in sorted(entries.items()))


# --- HAProxy's configuration ---
def config(policy, major=4):
    five = major >= 5
    port, mode = (1517, 'http') if five else (1514, 'tcp')
    out = ['# Written by jt-wazuh-mgr (agent routing). A separate HAProxy service uses this file; your own',
           '# haproxy.cfg is not touched. Which agent goes where is in agents.map and is updated while running.',
           'global', '    log stdout format raw daemon notice', '    maxconn 20000', '    user haproxy', '    group haproxy',
           '    # HAProxy accepts "ssl" on this line and ignores it, so the socket stays local; see jt_control.',
           '    stats socket %s user haproxy group haproxy mode 600 level admin' % SOCKET,
           '    stats timeout 30s', '', 'defaults', '    log global', '    mode ' + mode, '    option dontlognull', '    timeout connect 5s']
    if five:
        out += ['    timeout client 60s', '    timeout server 60s', '    http-reuse never', '    retries 3', '    option redispatch', '',
                'frontend jt_agents', '    # The certificate shown to the agents: its names must contain the address the agents use, and they must trust its CA.',
                '    bind :%d ssl crt %s/agents.pem ssl-min-ver TLSv1.2' % (port, DIR),
                '    http-request set-var(txn.agent) http_auth_bearer,jwt_header_query(\'$.kid\')',
                '    http-request set-header X-Real-IP %[src]']
        key = 'txn.agent'
    else:
        out += ['    timeout client 1h', '    timeout server 1h', '    option clitcpka', '    option srvtcpka', '',
                'frontend jt_agents', '    bind :%d' % port, '    tcp-request inspect-delay 5s',
                '    # 4 bytes of length, then !<agent ID>! in clear text; the rest is encrypted.',
                '    tcp-request content set-var(sess.agent) req.payload(5,8),field(1,!) if { req.payload(4,1) -m str ! }',
                '    tcp-request content accept if { req.len ge 13 }']
        key = 'sess.agent'
    out += ['    use_backend %%[var(%s),map_str(%s)] if { var(%s),map_str(%s) -m found }' % (key, MAP, key, MAP), '    default_backend jt_any', '']
    out += ['# The way in for jt-wazuh-mgr: only a client with the certificate made for it gets through to the socket.',
            'listen jt_control', '    mode tcp', '    timeout client 30s', '    timeout server 30s', '    no option redispatch' if five else '    maxconn 20',
            '    bind :%d ssl crt %s/control.pem ca-file %s/control-ca.pem verify required ssl-min-ver TLSv1.2'
            % (policy['balancers'][0]['port'] if policy['balancers'] else 9914, DIR, DIR),
            '    server socket unix@' + SOCKET, '']
    if not five:
        out += ['# New agents ask the master for their key.', 'listen jt_enrol', '    bind :1515',
                '    server %s %s check inter 5s' % (policy['master'], _addr(next(n['address'] for n in policy['nodes'] if n['name'] == policy['master']), 1515)), '']

    def server(n, *extra):
        words = ['server', n['name'], _addr(n['address'], port)]
        if five:
            # the name is given: HAProxy 3.3 and later would otherwise check the certificate against the Host header
            words += ['ssl', 'ssl-min-ver', 'TLSv1.3', 'verify', 'required', 'ca-file', DIR + '/manager-ca.pem',
                      'verifyhost', n['tls_name'], 'sni', 'str(%s)' % n['tls_name']]
        return '    ' + ' '.join(words + ['check', 'inter', '5s', 'fall', '3', 'rise', '2'] + list(extra))

    def section(name, lines, comment):
        head = ['# ' + comment, 'backend ' + name]
        if five:
            head += ['    option httpchk', '    http-check send meth GET uri /wazuh-manager/', '    http-check expect status 200']
        return head + lines + ['']
    out += section('jt_any', ['    balance leastconn'] + [server(n) for n in policy['nodes']], 'Agents without a rule: the node with the fewest connections.')
    for n in policy['nodes']:
        rest = [server(o, 'backup') for o in policy['nodes'] if o is not n]
        # tcp connections last for days, so they are closed when the node comes back or goes away
        first, only = ([], []) if five else (['on-marked-down', 'shutdown-sessions', 'on-marked-up', 'shutdown-backup-sessions'], ['on-marked-down', 'shutdown-sessions'])
        out += section(backend(n['name'], 'other'), ['    option allbackups', '    balance leastconn', server(n, *first)] + rest,
                       '%s; another node only while it is down.' % n['name'])
        out += section(backend(n['name'], 'none'), [server(n, *only)], '%s and nothing else.' % n['name'])
    return '\n'.join(out)


# --- A running HAProxy ---
class Runtime:
    """HAProxy's runtime socket, over TLS with a client certificate."""

    def __init__(self, address, port, files, timeout=8):
        self.at, self.timeout = (address, port), timeout
        self.ctx = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cafile=files['ca'])
        self.ctx.check_hostname = False          # the control CA is made for this one purpose and signs nothing else
        self.ctx.load_cert_chain(files['cert'], files['key'])

    def ask(self, command):
        try:
            with socket.create_connection(self.at, self.timeout) as raw, self.ctx.wrap_socket(raw) as s:
                s.sendall(command.encode() + b'\n')
                out = b''
                while True:
                    part = s.recv(65536)
                    if not part:
                        return out.decode('utf-8', 'replace').strip()
                    out += part
                    if len(out) > 32_000_000:
                        raise BalancerError('HAProxy %s sent too much' % self.at[0])
        except ssl.SSLError as e:
            raise BalancerError('HAProxy %s refused the certificate or does not use TLS here (%s)' % (self.at[0], e.reason or 'TLS error'))
        except OSError as e:
            raise BalancerError('HAProxy %s cannot be reached: %s' % (self.at[0], e.strerror or type(e).__name__))

    def read_map(self):
        text = self.ask('show map ' + MAP)
        if text.startswith('Unknown map'):
            raise BalancerError('HAProxy %s does not have the agent map; run the setup script there again' % self.at[0])
        return dict(line.split()[1:3] for line in text.splitlines() if len(line.split()) >= 3)

    def write_map(self, entries):
        """Replaces the whole map in one step: agents never see a half-written one."""
        m = re.search(r'New version created: (\d+)', self.ask('prepare map ' + MAP))
        if not m:
            raise BalancerError('HAProxy %s did not accept a new agent map' % self.at[0])
        lines = map_text(entries).splitlines()
        for i in range(0, len(lines), CHUNK):
            said = self.ask('add map @%s %s <<\n%s\n' % (m[1], MAP, '\n'.join(lines[i:i + CHUNK])))
            if said:
                raise BalancerError('HAProxy %s refused the agent map: %s' % (self.at[0], said[:200]))
        said = self.ask('commit map @%s %s' % (m[1], MAP))
        if said:
            raise BalancerError('HAProxy %s refused the agent map: %s' % (self.at[0], said[:200]))

    def servers(self):
        """[{backend, node, up, sessions}] of the agent backends."""
        rows = self.ask('show stat').splitlines()
        if not rows or not rows[0].startswith('# '):
            raise BalancerError('HAProxy %s gave no statistics' % self.at[0])
        head = rows[0][2:].split(',')
        out = []
        for line in rows[1:]:
            r = dict(zip(head, line.split(',')))
            if r.get('pxname', '').startswith('jt_') and r['pxname'] not in ('jt_control', 'jt_enrol') and r.get('svname') not in ('FRONTEND', 'BACKEND', None):
                out.append({'backend': r['pxname'], 'node': r['svname'], 'up': r.get('status', '').startswith('UP'), 'sessions': int(r.get('scur') or 0)})
        return out


# --- Kept on this host: the definition, the map that was last applied, and the control certificates ---
def _dir():
    return os.path.join(ai_store.ai_dir(), 'agent-routing')


def _file(name):
    return os.path.join(_dir(), name)


def _write(name, text, mode=0o600):
    os.makedirs(_dir(), mode=0o700, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=_dir(), prefix='.new')
    with os.fdopen(fd, 'w', encoding='utf-8') as fh:
        fh.write(text)
    os.chmod(tmp, mode)
    os.replace(tmp, _file(name))


def load():
    """{'policy', 'map', 'applied', 'major'} or None before the first save."""
    try:
        with open(_file('routing.json'), encoding='utf-8') as fh:
            return json.load(fh)
    except FileNotFoundError:
        return None


def save(data, major):
    policy = check(data)
    with _LOCK:
        state = load() or {'map': {}, 'applied': 0}
        state.update(policy=policy, major=5 if major >= 5 else 4, saved=int(time.time()))
        _write('routing.json', json.dumps(state, ensure_ascii=False, indent=1))
    return state


def remove():
    """Forgets the rules and the certificates. The HAProxy hosts keep working with their last map."""
    with _LOCK:
        for n in ('routing.json', 'control-ca.pem', 'control-ca.key', 'control.pem', 'client.crt', 'client.key'):
            try:
                os.unlink(_file(n))
            except FileNotFoundError:
                pass


def certificates():
    """The CA and the two certificates of the control connection; made once. {'ca', 'cert', 'key', 'server'}: paths."""
    paths = {'ca': _file('control-ca.pem'), 'cert': _file('client.crt'), 'key': _file('client.key'), 'server': _file('control.pem')}
    with _LOCK:
        if all(os.path.exists(p) for p in paths.values()):
            return paths
        os.makedirs(_dir(), mode=0o700, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=_dir()) as d:
            def run(*args):
                r = subprocess.run(['openssl'] + list(args), cwd=d, capture_output=True, text=True, timeout=60)
                if r.returncode:
                    raise BalancerError('openssl could not make the control certificate: ' + r.stderr.strip()[-200:])
            new = ['-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes']
            run('req', '-x509', *new, '-days', '3650', '-keyout', 'ca.key', '-out', 'ca.pem', '-subj', '/CN=jt-wazuh-mgr agent routing')
            for name, use in (('server', 'serverAuth'), ('client', 'clientAuth')):
                run('req', *new, '-keyout', name + '.key', '-out', name + '.csr', '-subj', '/CN=jt-agent-routing-' + name)
                with open(os.path.join(d, 'ext'), 'w') as fh:
                    fh.write('basicConstraints=CA:FALSE\nextendedKeyUsage=%s\n' % use)
                run('x509', '-req', '-in', name + '.csr', '-CA', 'ca.pem', '-CAkey', 'ca.key', '-CAcreateserial', '-days', '3650', '-extfile', 'ext', '-out', name + '.crt')

            def text(n):
                with open(os.path.join(d, n)) as fh:
                    return fh.read()
            for name, body in (('control-ca.pem', text('ca.pem')), ('client.crt', text('client.crt')), ('client.key', text('client.key')),
                               ('control.pem', text('server.crt') + text('server.key'))):     # the CA's key is not kept: nothing else is ever signed
                _write(name, body)
    return paths


# --- Sending the map ---
def _runtime(b):
    return Runtime(b['address'], b['port'], certificates())


def apply(agents):
    """Works the map out again and sends it. {'moved': [IDs whose place changed], 'balancers': [{address, port, ok, error}]}"""
    state = load()
    if not state:
        raise BalancerError('Save the rules first')
    new = agent_map(state['policy'], agents)
    out = [_send(b, new) for b in state['policy']['balancers']]
    # the old map is what the working balancers had until now, so an agent moves once and not at every click
    moved = sorted(i for i in set(new) | set(state['map']) if new.get(i) != state['map'].get(i)) if any(x['ok'] for x in out) else []
    with _LOCK:
        state = load() or state
        state.update(map=new, applied=int(time.time()))
        _write('routing.json', json.dumps(state, ensure_ascii=False, indent=1))
    return {'moved': moved, 'balancers': out}


def _send(b, entries, only_if_different=False):
    r = {'address': b['address'], 'port': b['port'], 'ok': True, 'error': '', 'sent': False}
    try:
        run = _runtime(b)
        if not only_if_different or run.read_map() != entries:
            run.write_map(entries)
            r['sent'] = True
    except BalancerError as e:
        r.update(ok=False, error=str(e))
    return r


def keep():
    """HAProxy forgets the map when it restarts: sends the last applied one again where it differs. No Wazuh API is needed."""
    state = load()
    if not state or not state.get('applied'):
        return []
    return [_send(b, state['map'], True) for b in state['policy']['balancers']]


def status(agents, state=None):
    """What each balancer does now, and each agent with a rule: where it should be and where it is.

    agents: [{'id', 'name', 'groups', 'node', 'status', 'fixed'}]; fixed: registered with an address of its own.
    """
    state = state or load()
    policy, now = state['policy'], {}
    want = agent_map(policy, agents)
    balancers = []
    for b in policy['balancers']:
        r = {'address': b['address'], 'port': b['port'], 'ok': True, 'error': '', 'servers': [], 'current': None}
        try:
            run = _runtime(b)
            r['servers'] = run.servers()
            r['current'] = run.read_map() == state['map']
        except BalancerError as e:
            r.update(ok=False, error=str(e))
        balancers.append(r)
    for r in balancers:
        for s in r['servers']:
            n = now.setdefault(s['node'], {'node': s['node'], 'up': False, 'sessions': 0})
            n['up'] = n['up'] or s['up']
            n['sessions'] += s['sessions']
    rows = []
    for a in agents:
        rule = decide(policy, a)
        if a['id'] == '000' or not rule:
            continue
        rows.append({'id': a['id'], 'name': a['name'], 'status': a['status'], 'by': rule['kind'], 'target': rule['target'], 'want': rule['node'],
                     'else': rule['else'], 'node': a.get('node') or '', 'fixed': bool(a.get('fixed'))})
    return {'balancers': balancers, 'nodes': list(now.values()), 'agents': rows, 'pending': want != state['map'],
            'fixed': [{'id': a['id'], 'name': a['name']} for a in agents if a.get('fixed') and a['id'] != '000']}


# --- The script for a HAProxy host ---
def script(state, manager_ca='', lang='en'):
    """Installs a HAProxy service of its own. It holds the private key of the control entrance."""
    from .balancer_text import TEXT
    files = certificates()
    major = state['major']

    def read(p):
        with open(p, encoding='utf-8') as fh:
            return fh.read().strip()
    if major >= 5 and '-----BEGIN CERTIFICATE-----' not in manager_ca:
        raise BalancerError('The CA certificate of the managers could not be read')
    with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'balancer_script.sh'), encoding='utf-8') as fh:
        text = fh.read()
    i = {'en': 0, 'zh-TW': 1, 'ja': 2}.get(lang, 0)
    values = {'VERSION': __version__, 'DATE': time.strftime('%Y-%m-%d %H:%M'), 'MAJOR': str(major), 'PORT': '1517' if major >= 5 else '1514',
              'CONTROL': str(state['policy']['balancers'][0]['port'] if state['policy']['balancers'] else 9914),
              'NODES': '\n'.join('%s|%s' % (n['name'], n['address']) for n in state['policy']['nodes']),
              'CONFIG': config(state['policy'], major), 'MAP': map_text(state['map']).rstrip('\n'), 'CONTROL_PEM': read(files['server']),
              'CONTROL_CA': read(files['ca']), 'MANAGER_CA': manager_ca.strip(),
              'MESSAGES': '\n'.join('M_%s=%s' % (k, shlex.quote(v[i])) for k, v in TEXT.items())}
    return re.sub(r'@([A-Z_]+)@', lambda m: values.get(m.group(1), m.group(0)), text)


def start(every=60):
    """A thread that puts the map back when a HAProxy restarted with an older one."""
    def loop():
        while True:
            time.sleep(every)
            try:
                for b in keep():
                    if b['sent']:
                        log.info('AGENT ROUTING: the rules were sent again to HAProxy %s', b['address'])
            except Exception as e:      # the next round tries again
                log.warning('AGENT ROUTING: %s', str(e)[:300])
    threading.Thread(target=loop, daemon=True, name='jtwm-routing').start()
