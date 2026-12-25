"""Rule packs tab: a catalogue of its own (copies of a few packs and one written for the tests), a small
Wazuh dashboard that takes saved objects, two managers, and on 5.x an indexer. The tests make the states
they need: `record` changes an install record, `file` writes a file of the manager. No manager restarts."""
import hashlib
import http.server
import io
import json
import os
import re
import shutil
import sys
import tempfile
import threading
import time
from datetime import datetime, timezone

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import packs_shared                                                                  # noqa: E402

ODD = '<b>x</b>\'"&'
COPIED = ('jt-ai-agent', 'jt-docker', 'jt-oxidized', 'jt-pbs', 'jt-portable-detect', 'jt-syslog-relay')
LEFTOVER = '''  <!-- jt-wazuh-mgr active-response jt-e2e/gone begin -->
  <active-response>
    <command>firewall-drop</command>
    <location>local</location>
    <rules_id>190002</rules_id>
  </active-response>
  <!-- jt-wazuh-mgr active-response jt-e2e/gone end -->
'''
RULES = '''<group name="e2e,">
  <rule id="190000" level="3"><decoded_as>e2e</decoded_as><description>e2e</description></rule>
  <rule id="190001" level="10"><if_sid>190000</if_sid><match>bad</match><description>e2e bad</description></rule>
</group>
'''


def write(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with io.open(path, 'w', encoding='utf-8') as fh:
        fh.write(text)


def own_pack(home):
    """jt-e2e 2.0: everything a manifest can hold, with text that would be markup if it were not escaped."""
    d = os.path.join(home, 'jt-e2e')
    write(d + '/rules/zz-190000-e2e.xml', RULES)
    write(d + '/decoders/e2e_decoders.xml', '<decoder name="e2e">\n  <program_name>e2e</program_name>\n</decoder>\n')
    write(d + '/lists/e2e-list', '192.0.2.1:%s\n' % ODD)
    write(d + '/scripts/e2e.py', '#!/usr/bin/env python3\nprint("e2e")\n')
    write(d + '/agent/agent.conf', '<agent_config>\n  <!-- %s -->\n</agent_config>\n' % 'e2e')
    write(d + '/agent/e2e.sh', '#!/bin/sh\necho "%s"\n' % ODD.replace('"', ''))

    def dashboard(lang):
        return ''.join(json.dumps(o) + '\n' for o in (
            {'type': 'visualization', 'id': 'e2e-vis', 'attributes': {'title': lang}},
            {'type': 'dashboard', 'id': 'jt-pack-jt-e2e-dashboard', 'attributes': {'title': lang}}))
    write(d + '/dashboards/jt-e2e.ndjson', dashboard('en'))
    write(d + '/dashboards/jt-e2e.zh-TW.ndjson', dashboard('zh'))

    def entry(sub, name, kind, dest, **more):
        with io.open(os.path.join(d, sub, name), 'rb') as fh:
            return dict({'name': name, 'type': kind, 'dest': dest, 'sha256': hashlib.sha256(fh.read()).hexdigest()}, **more)
    response = {'command': 'firewall-drop', 'rules_id': ['190001'], 'location': 'local', 'timeout': 600}
    write(d + '/manifest.json', json.dumps({
        'id': 'jt-e2e', 'name': 'Test pack ' + ODD, 'name_zh': '測試套件 ' + ODD, 'version': '2.0',
        'summary': 'Summary ' + ODD, 'summary_zh': '摘要 ' + ODD, 'author': ODD, 'license': 'AGPL-3.0',
        'rule_id_range': '190000-190099', 'tested_with': ['4.14.10'], 'notes': ['Note ' + ODD], 'notes_zh': ['說明 ' + ODD],
        'files': [entry('rules', 'zz-190000-e2e.xml', 'rule', 'etc/rules/zz-190000-e2e.xml'),
                  entry('decoders', 'e2e_decoders.xml', 'decoder', 'etc/decoders/e2e_decoders.xml'),
                  entry('lists', 'e2e-list', 'list', 'etc/lists/e2e-list', keep=True, declare=True)],
        'scripts': [{'name': 'e2e.py', 'dest': 'etc/jt-packs/bin/e2e.py', 'cron': '5 * * * *', 'description': 'Runs ' + ODD}],
        'agent_group': {'name': 'e2e', 'config': 'agent.conf', 'files': ['e2e.sh']},
        'setup': [
            {'title': 'Manager step ' + ODD, 'title_zh': '管理端 ' + ODD, 'platform': 'manager', 'required': True,
             'body': 'Body ' + ODD, 'body_zh': '內容 ' + ODD, 'code': 'echo "%s" > /tmp/x\nsecond line' % ODD,
             'verify': 'Verify ' + ODD, 'verify_zh': '驗證 ' + ODD},
            {'title': 'Linux step', 'title_zh': 'Linux 步驟', 'platform': 'linux', 'required': False, 'since': '2.0',
             'body': 'Put the script there', 'body_zh': '放好腳本', 'file': 'agent/e2e.sh'}],
        'active_response': [
            dict(response, id='block-local', title='Block it ' + ODD, title_zh='封鎖 ' + ODD, body='Blocks ' + ODD, body_zh='封鎖 ' + ODD),
            dict(response, id='on-one', location='defined-agent', title='On one agent', title_zh='在一台', body='b', body_zh='b'),
            dict(response, id='no-command', command='e2e-missing', title='Without a command', title_zh='沒有命令', body='b', body_zh='b')],
    }, ensure_ascii=False, indent=2))


class Dashboard:
    """The saved objects API of a Wazuh dashboard, on a free port of this machine."""

    def __init__(self):
        self.calls, self.objects = [], {}
        self.how = {'password': 'dash-secret', 'pattern': True, 'refuse': '', 'delay': 0, 'drop': '', 'keep': False}
        mine = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def answer(self):
                body = self.rfile.read(int(self.headers.get('Content-Length') or 0)).decode('utf-8', 'replace')
                line = '%s %s' % (self.command, self.path.split('?')[0])
                mine.calls.append(line)
                if mine.how['delay'] and self.command == 'POST':
                    time.sleep(mine.how['delay'])
                if mine.how['drop'] and mine.how['drop'] in line:
                    self.close_connection = True
                    self.connection.close()
                    return
                import base64
                code, data = mine.route(line, body, base64.b64decode((self.headers.get('Authorization') or ' ').split(' ')[1]).decode())
                raw = json.dumps(data).encode()
                self.send_response(code)
                self.send_header('Content-Length', str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
            do_GET = do_POST = do_DELETE = answer

        server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        server.daemon_threads = True
        self.url = 'http://127.0.0.1:%d' % server.server_address[1]
        threading.Thread(target=server.serve_forever, daemon=True).start()

    def route(self, line, body, auth):
        if auth != 'admin:' + self.how['password']:
            return 401, {}
        if line.endswith('/api/v1/configuration/account'):
            return 200, {'data': {'user_requested_tenant': None}}
        if '/index-pattern/' in line and line.startswith('GET'):
            return (200, {}) if self.how['pattern'] else (404, {})
        found = [json.loads(x) for x in body.splitlines() if x.startswith('{"')]
        if line.endswith('/_import'):
            if self.how['refuse']:
                return 200, {'success': False, 'errors': [{'type': 'dashboard', 'id': self.how['refuse'], 'error': {'type': 'conflict'}}]}
            for o in found:
                if 'exportedCount' not in o:
                    self.objects['%s/%s' % (o['type'], o['id'])] = (o.get('attributes') or {}).get('title')
            return 200, {'success': True, 'successCount': len([o for o in found if 'exportedCount' not in o])}
        if line.startswith('DELETE'):
            if self.how['keep']:
                return 500, {}
            return (200, {}) if self.objects.pop('/'.join(line.split('/')[-2:]), None) else (404, {})
        return 404, {}


def install(mock, web_ui):
    from lib import pack5
    base, real_packs = mock.WORKDIR, web_ui.PACKS_DIR
    conf = os.path.join(base, 'etc/ossec.conf')
    catalogue = os.path.realpath(tempfile.mkdtemp(prefix='e2e-packs-'))
    for pid in COPIED:
        shutil.copytree(os.path.join(real_packs, pid), os.path.join(catalogue, pid), ignore=shutil.ignore_patterns('__pycache__'))
    own_pack(catalogue)
    os.remove(catalogue + '/jt-docker/v5/PORTING.md')
    web_ui.PACKS_DIR = catalogue
    dash = Dashboard()
    web_ui.DASHBOARD_CONF = os.path.join(base, 'opensearch_dashboards.yml')
    write(web_ui.DASHBOARD_CONF, 'server.port: 8443\nopensearch_security.multitenancy.enabled: true\n')
    web_ui.DASHBOARD_CA_FILES = ()

    started, peers = {}, {'down': False}

    def restarted(node):
        started[node] = datetime.now(timezone.utc).isoformat()
        return node
    for n in ('node-01', 'node-02'):
        restarted(n)
    with io.open(conf, encoding='utf-8') as fh:
        text = fh.read()
    mock.STATE['peer_conf']['node-02'] = text
    write(conf, text.replace('  <ruleset>', LEFTOVER + '  <ruleset>', 1))
    mock.Cfg.get_ssh_config_for_node = lambda self, *a, **kw: None

    real, real_raw = web_ui.WazuhAPISession.request, web_ui.WazuhAPISession.request_raw

    def request(self, method, endpoint, data=None, params=None):
        if '/daemons/stats' in endpoint and not mock.FIVE:
            node = 'node-01' if endpoint.startswith('/manager') else endpoint.split('/')[2]
            return {'error': 0, 'data': {'affected_items': [{'name': 'wazuh-analysisd', 'uptime': started[node]}], 'failed_items': []}}
        if endpoint == '/groups' and method == 'GET':       # for Wazuh a directory in etc/shared is a group
            shared = os.path.join(base, 'etc/shared')
            for name in os.listdir(shared) if os.path.isdir(shared) else ():
                if os.path.isdir(os.path.join(shared, name)):
                    mock.STATE['groups'].setdefault(name, 0)
        if re.match(r'/cluster/[^/]+/configuration/validation$', endpoint):
            return {'error': 1, 'message': '404: Not Found'}
        return real(self, method, endpoint, data=data, params=params)

    def request_raw(self, method, endpoint, *a, **kw):
        if peers['down'] and endpoint.startswith('/cluster/node-02/configuration'):
            return False, 'Wazuh API error: %s is not reachable' % ODD
        return real_raw(self, method, endpoint, *a, **kw)
    web_ui.WazuhAPISession.request, web_ui.WazuhAPISession.request_raw = request, request_raw

    def record(o):
        """Change the install record of a pack (None: take it away); -> the record."""
        path = os.path.join(base, 'etc/jt-packs/%s.json' % o['id'])
        if 'set' not in o:
            return json.load(io.open(path, encoding='utf-8')) if os.path.exists(path) else None
        if o['set'] is None:
            os.remove(path)
            return None
        doc = json.load(io.open(path, encoding='utf-8')) if os.path.exists(path) else {'id': o['id'], 'files': [], 'scripts': []}
        doc.update(o['set'])
        write(path, json.dumps(doc))
        return doc

    def file(o):
        """Write a file of the manager, take it away (text null), or read it."""
        path = os.path.realpath(os.path.join(o.get('in') == '5' and home or base, o['path']))
        assert path.startswith((os.path.realpath(base), os.path.realpath(home)))
        if o.get('text', '') is None:
            os.remove(path)
        elif 'text' in o:
            write(path, o['text'])
        return io.open(path, encoding='utf-8').read() if os.path.isfile(path) else None

    def peer(on):
        peers['down'] = not on

    def dashboard(how):
        dash.how.update(how or {})
        calls = list(dash.calls)
        del dash.calls[:]
        return {'url': dash.url, 'calls': calls, 'objects': dash.objects}

    home = tempfile.mkdtemp(prefix='e2e-home5-')
    sets = {'record': record, 'file': file, 'peer': peer, 'dash': dashboard, 'touch': lambda _: os.utime(conf)}
    if mock.FIVE:
        ix = packs_shared.Indexer5(pack5)
        web_ui.WAZUH_LAYOUTS[5] = dict(web_ui.WAZUH_LAYOUTS[5], home=home, etc=home + '/etc', shared=home + '/etc/shared')

        def refreshed(on):
            """The files an updater of jt-pbs left, one of them not a list of the pack."""
            kv = pack5.load(os.path.join(catalogue, 'jt-pbs', 'v5'))['kvdbs'][0]
            write(home + '/var/jt-pbs/kvdbs/good.json', json.dumps(dict(kv, content={'/mnt/a': 'x', '/mnt/b': 'y'})))
            write(home + '/var/jt-pbs/kvdbs/other.json', json.dumps({'metadata': {'title': ODD}, 'content': {}}))
        sets.update(refreshed=refreshed, fail=lambda v: ix.fail.update(v), down=lambda v: ix.down.update(v) if v else ix.down.clear(),
                    indexer=lambda _: {'custom': len(ix.spaces['custom']['integrations']), 'detectors': len(ix.detectors),
                                       'monitors': len(ix.monitors), 'kvdbs': [k.get('content') for k in ix.spaces['custom']['kvdbs'].values()]})
    packs_shared.faults(web_ui, sets)

    inner = web_ui.create_app

    def create_app(*a, **kw):
        app = inner(*a, **kw)
        from flask import jsonify, request as req

        @app.before_request
        def e2e_no_restart():
            m = re.match(r'/api/nodes/([^/]+)/restart$', req.path)
            if m and req.method == 'POST':
                return jsonify({'success': True, 'message': 'restarted', 'node': restarted(m.group(1))})
            return None
        return app
    web_ui.create_app = create_app
