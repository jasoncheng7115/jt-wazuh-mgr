"""Agent routing (Nodes tab): a small HAProxy runtime socket over TLS, and the Wazuh permissions."""
import os
import socketserver
import ssl
import sys
import tempfile
import threading

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import packs_shared                                                                  # noqa: E402

os.environ.setdefault('JTWM_AI_DIR', tempfile.mkdtemp(prefix='jtwm-routing-'))
S = {'map': {}, 'next': {}, 'down': '', 'fail': '', 'deny': False, 'reconnected': [], 'reconnect_error': '', 'fixed': ''}


def install(mock, web_ui):
    from lib import balancer
    five = mock.SERVER_VERSION.startswith('5')

    def answer(command):
        word = command.split()
        if S['fail']:
            return S['fail']
        if command.startswith('show map'):
            return ''.join('0x1 %s %s\n' % e for e in S['map'].items())
        if command.startswith('prepare map'):
            S['next'] = {}
            return 'New version created: 1'
        if command.startswith('add map'):
            S['next'].update(line.split() for line in command.split('<<\n', 1)[1].splitlines() if line.strip())
            return ''
        if command.startswith('commit map'):
            S['map'] = S['next']
            return ''
        if word == ['show', 'stat']:
            rows = ['# pxname,svname,scur,status']
            for back in ('jt_any', 'jt_node-01_first'):
                rows += ['%s,%s,%d,%s' % (back, n['name'], 7 if back == 'jt_any' else 1, 'DOWN' if n['name'] == S['down'] else 'UP') for n in mock.NODES]
            return '\n'.join(rows + ['jt_control,socket,1,no check'])
        return 'Unknown command'

    class One(socketserver.BaseRequestHandler):
        def handle(self):
            try:
                with ctx.wrap_socket(self.request, server_side=True) as s:
                    data = s.recv(65536).decode()
                    while '<<\n' in data and not data.endswith('\n\n'):
                        data += s.recv(65536).decode()
                    s.sendall((answer(data.strip()) + '\n').encode())
            except (OSError, ssl.SSLError):
                pass

    files = balancer.certificates()
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(files['server'])
    ctx.load_verify_locations(files['ca'])
    ctx.verify_mode = ssl.CERT_REQUIRED
    server = socketserver.ThreadingTCPServer(('127.0.0.1', 0), One)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    saved = {k: open(p).read() for k, p in files.items()}

    if five:
        import builtins
        plain = builtins.open

        def opened(path, *a, **kw):
            return plain(files['ca'] if path == '/etc/wazuh-manager/certs/root-ca.pem' else path, *a, **kw)
        builtins.open = opened

    session = web_ui.WazuhAPISession
    before = session.request

    def request(self, method, endpoint, data=None, params=None, **kw):
        if endpoint == '/security/users/me/policies':
            rules = {'*:*:*': 'deny'} if S['deny'] else {'node:id:*': 'allow'}
            return {'data': {'rbac_mode': 'white', 'cluster:update_config': rules}}
        if endpoint == '/agents/reconnect' and method == 'PUT' and not five:
            if S['reconnect_error']:
                return {'data': {'affected_items': [], 'failed_items': [{'error': {'message': S['reconnect_error']}, 'id': ['001']}]}, 'error': 1}
            ids = str((params or {}).get('agents_list', '')).split(',')
            S['reconnected'] += ids
            return mock.items(ids)
        r = before(self, method, endpoint, data=data, params=params, **kw)
        if endpoint == '/agents' and S.get('fixed') and 'registerIP' in str((params or {}).get('select')):
            for a in r['data']['affected_items']:
                a['registerIP'] = '192.0.2.50' if a.get('id') == S['fixed'] else 'any'
        elif endpoint == '/agents' and 'registerIP' in str((params or {}).get('select')):
            for a in r['data']['affected_items']:
                a['registerIP'] = 'any'
        return r
    session.request = request

    def put_back(_v=None):
        """The certificates the running fake HAProxy knows, after the test deleted them."""
        for k, name in (('ca', 'control-ca.pem'), ('cert', 'client.crt'), ('key', 'client.key'), ('server', 'control.pem')):
            balancer._write(name, saved[k])

    def state(v):
        S.update(v or {})
        return {k: S[k] for k in ('map', 'reconnected')}
    sets = {'state': state, 'port': lambda v: server.server_address[1], 'certs': put_back}

    packs_shared.faults(web_ui, sets)
