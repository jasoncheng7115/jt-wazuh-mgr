"""What the control tests of the Agents tab need on top of the mock.

* Answers in the shape of a real manager (4.14.10 looked at on 2026-12-25): agents that are not active are
  refused one by one, a new agent comes back as {"data": {"id", "key"}}, a WPK file needs its full path.
* The queue databases and WPK files of two managers as directory trees below a temporary directory. ssh is a
  small program of this file, first in PATH, that works on the worker's tree; nothing leaves this machine.
* POST /__agents (JSON) builds a state and reads back what the server was asked: {"reset": true},
  {"set": {"answers": {"PUT /agents/restart": {...}}}}, {"calls": true}, {"files": true}.
"""
import copy
import io
import os
import re
import tempfile

ROOT = tempfile.mkdtemp(prefix='jt-agents-')
WORKER = os.path.join(ROOT, 'worker')
BIN = os.path.join(ROOT, 'bin')
ODD = '<b>x</b>\'"&'
SW = {}
CALLS = []

SSH = r'''#!/bin/sh
for a in "$@"; do last=$a; done
if [ -s "$JT_ROOT/ssh_fail" ]; then cat "$JT_ROOT/ssh_fail" >&2; exit 255; fi
cmd=$(printf '%s' "$last" | sed "s#$JT_ROOT/#$JT_ROOT/worker/#g")
if printf '%s' "$cmd" | sed "s#$JT_ROOT/worker/[^ ]*##g" | grep -Eq '(^|[^a-z0-9])/(var|etc|root|home)/'; then
  echo "refused: a path outside the test tree" >&2; exit 99
fi
sh -c "$cmd"
'''

NOT_ACTIVE = 'Cannot send request, agent is not active'
# a request without its own answer is refused for agents that are not active
ON_ACTIVE = ('/agents/restart', '/agents/reconnect', '/agents/upgrade', '/agents/upgrade_custom', '/agents/reload',
             '/agents/scan/vulnerability')


def write(path, data, mode=0o644):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with io.open(path, 'w', encoding='utf-8') as fh:
        fh.write(data)
    os.chmod(path, mode)


def outcome(done, failed, message='x'):
    """The answer of the Wazuh API about agents: failed is [(id, code, reason)]."""
    return {'data': {'affected_items': done, 'total_affected_items': len(done),
                     'failed_items': [{'error': {'code': c, 'message': m}, 'id': [i]} for i, c, m in failed],
                     'total_failed_items': len(failed)}, 'message': message,
            'error': (2 if done else 1) if failed else 0}


def install(mock, web_ui):
    os.environ['JT_ROOT'] = ROOT
    os.environ['PATH'] = BIN + os.pathsep + os.environ.get('PATH', '')
    write(os.path.join(BIN, 'ssh'), SSH, 0o755)
    layouts = web_ui.WAZUH_LAYOUTS
    for lay in layouts.values():
        for key, value in list(lay.items()):
            if isinstance(value, str) and value.startswith('/'):
                lay[key] = ROOT + value
    lay = layouts[5 if mock.FIVE else 4]
    queue = lay['home'] + '/queue/db'
    agents0, state0, items0 = copy.deepcopy(mock.AGENTS), copy.deepcopy(mock.STATE), mock.agent_item
    extra = []                                     # agents as dictionaries, for what the tuples cannot say

    def reset():
        SW.clear()
        CALLS[:] = []
        extra[:] = []
        from lib import ai_store, upgrades           # its data is in a throwaway directory: see mock_api.py
        upgrades.rows('local')
        ai_store._write('DELETE FROM agent_upgrade', ())
        mock.AGENTS[:] = copy.deepcopy(agents0)
        mock.STATE.clear()
        mock.STATE.update(copy.deepcopy(state0))
        for base in (ROOT, WORKER):
            folder = base + queue[len(ROOT):]
            os.makedirs(folder, exist_ok=True)
            for name in os.listdir(folder):
                os.remove(os.path.join(folder, name))
        write(queue + '/001.db', 'x' * 2048)
        write(queue + '/003.db', 'x' * 3072)
        write(WORKER + queue[len(ROOT):] + '/003.db', 'x' * 100)
        write(WORKER + queue[len(ROOT):] + '/004.db', 'x' * 2 * 1024 * 1024)
        for name in ('wazuh_agent_v4.14.8_linux_x86_64.deb.wpk', 'wazuh_agent_v4.14.8_windows.wpk'):
            write(lay['upgrade'] + '/' + name, 'x')
        write(ROOT + '/ssh_fail', '')

    reset()

    def add(**agent):
        extra.append(dict({'id': '%03d' % (100 + len(extra)), 'name': 'extra', 'ip': 'any', 'status': 'active'}, **agent))

    def odd():
        # an agent that was registered and never connected has no os, version and group
        add(name='new-box', status='never_connected', node_name='unknown', group_config_status='not synced',
            dateAdd='2026-12-25T12:06:13+00:00', registerIP='any')
        add(name='lab-' + ODD, status='pending', ip='10.0.10.9', version='Wazuh v4.15.0', group=['web', ODD],
            os={'name': ODD, 'platform': 'linux', 'version': '1'}, node_name='gone-' + ODD,
            group_config_status='not synced')

    def many(n):
        for i in range(n):
            add(id=str(1000 + i), name='bulk-%04d' % i, ip='10.%d.%d.%d' % (1 + i // 62500, i // 250 % 250, i % 250 + 1),
                version='Wazuh v4.14.8', os={'name': 'Debian', 'platform': 'debian', 'version': '12'}, group=['default'],
                node_name='node-01', group_config_status='synced')

    def known():
        return {a[0]: a[3] for a in mock.AGENTS if a[0] not in mock.STATE['deleted']} | {
            a['id']: a['status'] for a in extra if a['id'] not in mock.STATE['deleted']}

    session = web_ui.WazuhAPISession
    before = session.request

    def request(self, method, endpoint, data=None, params=None, **kw):
        ep, p = endpoint.split('?')[0], params or {}
        if method != 'GET':                         # reading is not an action
            CALLS.append([method, ep, dict(p), data])
        ids = [i for i in str(p.get('agents_list') or '').split(',') if i]
        answer = (SW.get('answers') or {}).get('%s %s' % (method, ep))
        if isinstance(answer, dict):
            if '$raise' in answer:
                raise Exception(answer['$raise'])
            if '$only' in answer:                   # the same call for one agent after the other: refuse these
                if ids and ids[0] in answer['$only']:
                    return outcome([], [(ids[0], 1810, answer['$only'][ids[0]])])
            else:
                return answer
        if mock.FIVE and any(ep.startswith(g) for g in mock.GONE_IN_5):
            return before(self, method, endpoint, data=data, params=params, **kw)
        if method == 'PUT' and ep in ON_ACTIVE and ids:
            if ep == '/agents/upgrade_custom' and not re.match(re.escape(lay['upgrade']) + r'/[^/]+\.wpk$', p.get('file_path', '')):
                return {'title': 'Bad Request', 'detail': "'%s' is not a 'wpk_path'" % p.get('file_path')}
            if ep == '/agents/upgrade' and not re.match(r'v?\d+\.\d+\.\d+$', p.get('upgrade_version', '1.1.1')):
                return {'title': 'Bad Request', 'detail': "'%s' is not a 'wazuh_version'" % p['upgrade_version']}
            state = known()
            failed = [(i, 1703, 'Action not available for Manager (agent 000)') if i == '000' else
                      (i, 1701, 'Agent does not exist') if i not in state else (i, 1707, NOT_ACTIVE)
                      for i in ids if i == '000' or state.get(i) != 'active']
            done = [i for i in ids if i not in {f[0] for f in failed}]
            if 'upgrade' in ep:
                done = [{'agent': i, 'task_id': 100 + n} for n, i in enumerate(done)]
            return outcome(done, failed, 'The command was sent')
        if method == 'DELETE' and ep == '/agents/group':
            done, failed = [], []
            for a in mock.AGENTS:
                if a[0] in ids:
                    if p.get('group_id') in a[7]:
                        a[7].remove(p['group_id'])
                        done.append(a[0])
                    else:
                        failed.append((a[0], 1734, 'Error removing agent from group'))
            return outcome(done, failed)
        if method == 'POST' and ep == '/agents/insert/quick':
            name = p.get('agent_name')
            if name in {a[1] for a in mock.AGENTS} | {a['name'] for a in extra}:
                return {'title': 'Bad Request', 'detail': 'There is an agent with the same name: ' + name, 'error': 1705}
            add(name=name, status='never_connected', node_name='unknown', group_config_status='not synced')
            return {'data': {'id': extra[-1]['id'], 'key': 'KEY-OF-' + name}, 'error': 0}
        if ep == '/agents/upgrade_result':
            rows = [r for r in SW.get('results') or [] if not ids or r['agent'] in ids]
            left = [i for i in ids if i not in {r['agent'] for r in rows}]
            return outcome(rows, [(i, 1813, 'No task in DB') for i in left])
        if re.match(r'/agents/\d+/config/', ep):
            component, section = ep.split('/')[4:6]
            if known().get(ep.split('/')[2]) != 'active':
                return {'title': 'Bad Request', 'detail': 'Action only available for active agents', 'error': 1740}
            return {'data': {} if section == 'labels' else {section: {'from': component, 'note': ODD}}, 'error': 0}
        if ep == '/agents/summary/status':
            count = {s: list(known().values()).count(s) for s in ('active', 'disconnected', 'pending', 'never_connected')}
            return {'data': {'connection': SW.get('summary') or dict(count, total=sum(count.values()))}, 'error': 0}
        res = before(self, method, endpoint, data=data, params=params, **kw)
        if ep == '/agents' and method == 'GET' and isinstance(res.get('data'), dict):
            wanted = p.get('agents_list') or (endpoint.split('agents_list=')[1] if 'agents_list=' in endpoint else '')
            rows = res['data']['affected_items'] + [
                dict(a) for a in extra if a['id'] not in mock.STATE['deleted'] and (not wanted or a['id'] in wanted.split(','))]
            if mock.FIVE:                           # 5.0 does not say which node an agent is on, nor its sync state
                rows = [{k: v for k, v in r.items() if k not in ('node_name', 'group_config_status', 'manager', 'configSum', 'mergedSum')} for r in rows]
            res = mock.items(rows)
        return res

    session.request = request
    nodes = session.get_nodes
    session.get_nodes = lambda self: [] if SW.get('no_nodes') else nodes(self)

    # --- the optional SSH access to the worker
    import lib.config as config
    real_config = web_ui.get_config

    class Conf(object):
        def __init__(self, real):
            self._real = real

        def __getattr__(self, key):
            return getattr(self._real, key)

        def get_ssh_config_for_node(self, node):
            if SW.get('ssh') and node == 'node-02':
                return {'host': '10.0.1.11', 'port': 22, 'user': 'root', 'key_file': '/root/.ssh/example'}
            return None

    web_ui.get_config = config.get_config = lambda *a, **k: Conf(real_config())

    real_create = web_ui.create_app

    def create_app(*args, **kw):
        from flask import jsonify, request as rq
        app = real_create(*args, **kw)

        def board():
            q = rq.get_json(silent=True) or {}
            if q.get('reset'):
                reset()
            SW.update(q.get('set') or {})
            if q.get('odd'):
                odd()
            if q.get('many'):
                many(q['many'])
            if q.get('change'):                     # {"001": {"status": "disconnected", "version": "v4.14.8"}}
                for n, a in enumerate(mock.AGENTS):
                    if a[0] in q['change']:
                        new = q['change'][a[0]]
                        mock.AGENTS[n] = a[:3] + (new.get('status', a[3]),) + a[4:6] + (new.get('version', a[6]),) + a[7:]
            if 'started_ago' in q:                  # the upgrades started here, so many minutes earlier
                from lib import ai_store, upgrades
                upgrades.rows('local')
                ai_store._write('UPDATE agent_upgrade SET ts=ts-?', (q['started_ago'] * 60,))
            mock.STATE['tokens'].extend(q.get('tokens') or [])
            if 'ssh_fail' in q:
                write(ROOT + '/ssh_fail', q['ssh_fail'])
            if 'remove' in q:                       # WPK files
                for name in os.listdir(lay['upgrade']):
                    os.remove(os.path.join(lay['upgrade'], name))
            out = {'root': ROOT, 'upgrade': lay['upgrade']}
            if q.get('calls'):
                out['calls'] = list(CALLS)
                CALLS[:] = []
            if q.get('files'):
                out['files'] = {'node-01': sorted(os.listdir(queue)), 'node-02': sorted(os.listdir(WORKER + queue[len(ROOT):]))}
            return jsonify(out)
        app.add_url_rule('/__agents', 'e2e_agents_board', board, methods=['POST'])
        return app

    web_ui.create_app = create_app
