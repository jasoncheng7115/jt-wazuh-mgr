"""What the control tests of the Nodes, Statistics and Logs tabs need on top of the mock.

* Two managers as directory trees below a temporary directory: the master, and the worker below
  <root>/worker. Every product path (/var/ossec, /etc/wazuh-manager, /var/wazuh-manager) is moved there.
* ssh, scp and systemctl are small programs of this file, first in PATH. The fake ssh runs the remote
  command on the worker's tree; nothing ever leaves this machine.
* GET /__nodes sets switches and reads back what happened, so that a test (which runs in a container and
  sees no file of this process) can build a state: ?ssh_fail=text, ?get=commands, ?file=worker/...
"""
import io
import json
import os
import re
import subprocess
import tempfile

ROOT = tempfile.mkdtemp(prefix='jt-nodes-')
SW = os.path.join(ROOT, 'sw')
BIN = os.path.join(ROOT, 'bin')
WORKER = os.path.join(ROOT, 'worker')
CALLS = os.path.join(ROOT, 'commands.log')
APPLOG = os.path.join(ROOT, 'wazuh_agent_mgr.log')
PRODUCT = re.compile(r'(?<![\w.-])(/var/ossec|/etc/wazuh-manager|/var/wazuh-manager)\b')

SSH = r'''#!/bin/sh
# the last argument is the remote command, the one before it user@host
for a in "$@"; do prev=$target; target=$last; last=$a; done
printf 'ssh %s %s\n' "$target" "$last" >> "$JT_ROOT/commands.log"
if [ -s "$JT_ROOT/sw/ssh_fail" ]; then cat "$JT_ROOT/sw/ssh_fail" >&2; exit 255; fi
cmd=$(printf '%s' "$last" | sed "s#$JT_ROOT/#$JT_ROOT/worker/#g")
if printf '%s' "$cmd" | sed "s#$JT_ROOT/worker/[^ ]*##g" | grep -Eq '(^|[^a-z0-9])/(var/ossec|etc/wazuh-manager|var/wazuh-manager)'; then
  echo "refused: a path outside the test tree" >&2; exit 99
fi
out=$(mktemp "$JT_ROOT/out.XXXXXX")
sh -c "$cmd" > "$out"; rc=$?
sed "s#$JT_ROOT/worker/#$JT_ROOT/#g" "$out"
rm -f "$out"
exit $rc
'''

SCP = r'''#!/bin/sh
for a in "$@"; do src=$dst; dst=$a; done
printf 'scp %s\n' "$dst" >> "$JT_ROOT/commands.log"
if [ -s "$JT_ROOT/sw/ssh_fail" ]; then cat "$JT_ROOT/sw/ssh_fail" >&2; exit 1; fi
path=${dst#*:}
case "$path" in "$JT_ROOT"/*) ;; *) echo "refused: $path" >&2; exit 99;; esac
cp "$src" "$JT_ROOT/worker/${path#$JT_ROOT/}"
'''

SYSTEMCTL = r'''#!/bin/sh
printf 'systemctl %s\n' "$*" >> "$JT_ROOT/commands.log"
if [ -s "$JT_ROOT/sw/systemctl_fail" ]; then cat "$JT_ROOT/sw/systemctl_fail" >&2; exit 1; fi
exit 0
'''

CONTROL = r'''#!/bin/sh
printf 'control %s\n' "$*" >> "$JT_ROOT/commands.log"
if [ -s "$JT_ROOT/sw/control_fail" ]; then cat "$JT_ROOT/sw/control_fail" >&2; exit 1; fi
exit 0
'''

CONF_4 = '''<ossec_config>
  <global>
    <jsonout_output>yes</jsonout_output>
    <email_notification>yes</email_notification>
    <smtp_server>192.0.2.25</smtp_server>
    <email_from>wazuh@example.com</email_from>
    <email_to>soc@example.com</email_to>
  </global>
  <alerts>
    <email_alert_level>12</email_alert_level>
  </alerts>
  <cluster>
    <name>wazuh</name>
    <node_name>%s</node_name>
    <key>0123456789abcdef0123456789abcdef</key>
    <disabled>no</disabled>
  </cluster>
  <!-- <b>marker</b> of %s -->
  <email_alerts>
    <email_to>noc@example.com</email_to>
    <rule_id>501, 502</rule_id>
    <format>sms</format>
    <do_not_delay/>
  </email_alerts>
</ossec_config>
'''

CONF_5 = '''<wazuh_config>
  <cluster>
    <name>wazuh</name>
    <node_name>%s</node_name>
    <key>0123456789abcdef0123456789abcdef</key>
    <disabled>no</disabled>
  </cluster>
  <!-- <b>marker</b> of %s -->
</wazuh_config>
'''


def write(path, text, mode=0o644):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with io.open(path, 'w', encoding='utf-8') as fh:
        fh.write(text)
    os.chmod(path, mode)


def switch(name, value=None):
    path = os.path.join(SW, name)
    if value is not None:
        write(path, value)
    try:
        with io.open(path, encoding='utf-8') as fh:
            return fh.read()
    except OSError:
        return ''


def log_lines(kind, n):
    rows = []
    for i in range(1, n + 1):
        if kind == 'json':
            rows.append(json.dumps({'timestamp': '2026-12-01T10:%02d:%02d' % (i // 60 % 60, i % 60),
                                    'rule': {'id': '5760', 'level': 5, 'mail': False, 'note': None},
                                    'full_log': "line %d <img src=x onerror=window.__xss=1> & \"q\" 'a'" % i}))
        else:
            rows.append("2026-12-01 10:%02d:%02d line %d <b>bold</b> & 'q'" % (i // 60 % 60, i % 60, i))
    if kind == 'json':
        rows.insert(max(0, len(rows) - 1), '{"broken": <b>no json</b>')
    return '\n'.join(rows) + '\n'


def build_node(base, lay, name, major):
    def at(path):
        return base + path[len(ROOT):]
    write(at(lay['conf']), (CONF_4 if major == 4 else CONF_5) % (name, name))
    write(at(lay['keys']), '001 web-01 10.0.1.21 aaaa\n')
    write(at(lay['control']), CONTROL, 0o755)
    os.makedirs(at(lay['upgrade']), exist_ok=True)
    os.makedirs(at(lay['backup']), exist_ok=True)
    write(at(lay['shared']) + '/default/agent.conf', '<agent_config/>\n')
    logs = at(lay['logs'])
    for cat in ('archives', 'alerts'):
        write('%s/%s/%s.log' % (logs, cat, cat), log_lines('log', 260))
        write('%s/%s/%s.json' % (logs, cat, cat), log_lines('json', 260))
    if major == 4:
        home = at(lay['home'])
        for sub in ('etc/rules', 'etc/decoders', 'etc/lists', 'ruleset/sca'):
            write('%s/%s/same.xml' % (home, sub), 'same on both\n')


def install(mock, web_ui):
    for d in (SW, BIN, WORKER):
        os.makedirs(d, exist_ok=True)
    os.environ['JT_ROOT'] = ROOT
    os.environ['PATH'] = BIN + os.pathsep + os.environ.get('PATH', '')
    for name, text in (('ssh', SSH), ('scp', SCP), ('systemctl', SYSTEMCTL)):
        write(os.path.join(BIN, name), text, 0o755)

    # --- the two managers
    for major, lay in web_ui.WAZUH_LAYOUTS.items():
        for key, value in list(lay.items()):
            if isinstance(value, str) and value.startswith('/'):
                lay[key] = ROOT + value
        build_node(ROOT, lay, 'node-01', major)
        build_node(WORKER, lay, 'node-02', major)
        shared = lay['shared'][len(ROOT):]
        write(ROOT + shared + '/default/agent.conf', '<agent_config os="linux"/>\n')
        write(ROOT + shared + '/linux/only-master <b>.conf', 'x\n')
        write(WORKER + shared + '/linux/only-worker.conf', 'x\n')
        up = lay['upgrade'][len(ROOT):]
        for base in (ROOT, WORKER):
            write(base + up + '/wazuh_agent_v4.14.10_linux_x86_64.deb.wpk', 'x' * 3000)
            write(base + up + '/wazuh_agent_v4.9.2_windows.wpk', 'x' * 100)
            write(base + up + '/odd.wpk', 'x' * 50000)
    write(ROOT + '/var/ossec/etc/lists/only-master', 'a:\n')
    write(WORKER + '/var/ossec/etc/decoders/same.xml', 'changed on the worker\n')

    # --- shell commands with a fixed product path run on the test tree, and answer with the real path
    real_run = subprocess.run

    def run(cmd, *args, **kw):
        moved = False

        def move(text):
            nonlocal moved
            new = PRODUCT.sub(lambda m: m.group(0) if text[:m.start()].endswith(ROOT) else ROOT + m.group(0), text)
            moved = moved or new != text
            return new
        cmd = move(cmd) if isinstance(cmd, str) else [move(str(c)) for c in cmd]
        res = real_run(cmd, *args, **kw)
        if moved and isinstance(res.stdout, str):
            res.stdout = res.stdout.replace(ROOT, '')
        return res

    subprocess.run = run

    # --- the optional SSH access to the worker
    import lib.config as config
    real_config = web_ui.get_config

    class Conf(object):
        def __init__(self, real):
            self._real = real

        def __getattr__(self, key):
            return getattr(self._real, key)

        def get_ssh_config_for_node(self, node):
            if switch('ssh') == 'on' and node == 'node-02':
                return {'host': '10.0.1.11', 'port': 22, 'user': 'root', 'key_file': '/root/.ssh/example'}
            return None

    web_ui.get_config = config.get_config = lambda *a, **k: Conf(real_config())

    # --- answers of the Wazuh API
    session = web_ui.WazuhAPISession
    before = session.request
    names = {n['name'] for n in mock.NODES}

    def request(self, method, endpoint, data=None, params=None, **kw):
        ep = endpoint.split('?')[0]
        status = re.match(r'/cluster/([^/]+)/status$', ep)
        if status and status.group(1) in names:
            left = int(switch('services_down') or 0)
            if left > 0:
                switch('services_down', str(left - 1))
                return mock.items([{'wazuh-analysisd': 'stopped', 'wazuh-remoted': 'stopped'}])
        if ep == '/agents/reconnect' and method == 'PUT':
            if switch('reconnect_fail'):
                raise Exception(switch('reconnect_fail'))
            if switch('reconnect_none'):
                return {'data': {'affected_items': [], 'failed_items': [
                    {'error': {'code': 1707, 'message': switch('reconnect_none')}, 'id': ['001']}]}, 'error': 1}
            ids = str((params or {}).get('agents_list', '')).split(',')
            return mock.items([i for i in ids if i])
        if 'configuration/validation' in ep and switch('validation_fail'):
            return {'data': {'affected_items': [], 'total_affected_items': 0, 'failed_items': [
                {'error': {'code': 1908, 'message': switch('validation_fail')}, 'id': ['node']}]}, 'error': 1}
        if ep.endswith('/analysisd/reload'):
            if switch('reload_fail'):
                return {'data': {'affected_items': [], 'failed_items': [
                    {'error': {'code': 1914, 'message': switch('reload_fail')}, 'id': ['node']}]}, 'error': 1}
            if switch('reload_warning'):
                return mock.items([{'name': (params or {}).get('nodes_list', 'node-01'), 'msg': switch('reload_warning')}])
        if ep == '/cluster/reload' and switch('reload_fail'):
            raise Exception(switch('reload_fail'))
        if ep.endswith('/daemons/stats') and switch('daemon_fail'):
            return {'data': {'affected_items': [], 'failed_items': [
                {'error': {'code': 1000, 'message': switch('daemon_fail')}, 'id': ['node']}]}, 'error': 1}
        return before(self, method, endpoint, data=data, params=params, **kw)

    session.request = request

    before_raw = session.request_raw

    def request_raw(self, method, endpoint, *args, **kw):
        if switch('raw_fail') and '/configuration' in endpoint:
            return False, switch('raw_fail')
        return before_raw(self, method, endpoint, *args, **kw)

    session.request_raw = request_raw

    def get_nodes(self):
        if switch('nodes_fail'):
            raise Exception(switch('nodes_fail'))
        mode = switch('nodes')
        if mode == 'none':
            return []
        rows = [dict(n) for n in mock.NODES]
        if mode == 'away':
            rows[1]['status'] = 'disconnected'
            rows.append({'name': 'node-03', 'type': 'worker', 'version': '', 'ip': '10.0.1.12',
                         'status': 'not_in_cluster', 'hostname': 'spare <b>03</b>'})
        return rows

    session.get_nodes = get_nodes

    # --- the log of this tool, read by the Logs tab: a file of the test, not the one of this machine
    write(APPLOG, ''.join('2026-12-01 10:00:00 INFO line %d <b>x</b>\n' % i for i in range(1, 301)))
    real_log = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(web_ui.__file__))), 'wazuh_agent_mgr.log')

    def applog(fn):
        def wrapped(path, *args, **kw):
            if isinstance(path, str) and path == real_log:
                path = APPLOG
            return fn(path, *args, **kw)
        return wrapped

    import builtins
    builtins.open = applog(builtins.open)
    os.path.exists = applog(os.path.exists)
    os.path.isfile = applog(os.path.isfile)
    os.path.getsize = applog(os.path.getsize)

    # --- the switchboard of the tests
    real_create = web_ui.create_app

    def create_app(*args, **kw):
        from flask import jsonify, request as rq
        app = real_create(*args, **kw)

        def board():
            out = {'root': ROOT}
            for key, value in rq.args.items():
                if key == 'get' and value == 'commands':
                    out['commands'] = io.open(CALLS, encoding='utf-8').read() if os.path.exists(CALLS) else ''
                    write(CALLS, '')
                elif key == 'layout':
                    out['layout'] = web_ui.WAZUH_LAYOUTS[int(value)]
                elif key == 'ls':
                    out['ls'] = sorted(os.listdir(os.path.join(ROOT, value)))
                elif key == 'file':
                    out['text'] = io.open(os.path.join(ROOT, value), encoding='utf-8').read()
                elif key == 'put':
                    write(os.path.join(ROOT, value), rq.args.get('text', ''))
                elif key == 'move':
                    os.rename(os.path.join(ROOT, value), os.path.join(ROOT, rq.args['to']))
                elif key == 'reset':
                    for name in os.listdir(SW):
                        os.remove(os.path.join(SW, name))
                elif key not in ('text', 'to'):
                    switch(key, value)
            return jsonify(out)
        app.add_url_rule('/__nodes', 'e2e_nodes_board', board)
        return app

    web_ui.create_app = create_app
    write(CALLS, '')
