"""What the control tests of the Groups tab need on top of the mock.

* Group directories below a temporary directory (WAZUH_LAYOUTS points there), created and removed with the
  group as a manager does, with agent.conf and other files.
* The group calls of the Wazuh API with their refusals: a name that exists, the default group, an agent that
  is in no other group.
* GET /__groups sets switches and reads back what happened: ?refuse=003:text (that agent cannot be changed),
  ?create_fail=text, ?delete_fail=text, ?groups_fail=text, ?files_fail=text, ?get=calls, ?file=web/agent.conf ...
"""
import copy
import os
import shutil
import tempfile

ROOT = tempfile.mkdtemp(prefix='jt-groups-')
SHARED = os.path.join(ROOT, 'shared')
BACKUP = os.path.join(ROOT, 'backup')
CONF = '<agent_config>\n  <!-- %s: <b>x</b>\'"& -->\n  <localfile>\n    <location>/var/log/%s.log</location>\n' \
       '    <log_format>syslog</log_format>\n  </localfile>\n</agent_config>\n'
EXTRA = ('empty-1', 'odd.name_x-2')


def write(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, 'w', encoding='utf-8') as fh:
        fh.write(text)


def refusal(code, text):
    return {'title': 'Bad Request', 'detail': text, 'error': code, 'dapi_errors': {}}


def install(mock, web_ui):
    first = [copy.deepcopy(a[7]) for a in mock.AGENTS]
    groups = {}          # the names; the counts come from the agents
    switches, calls = {}, []

    def reset():
        for a, g in zip(mock.AGENTS, first):
            a[7][:] = g
        groups.clear()
        groups.update((n, True) for n in ('default', 'web', 'db', 'mail', 'windows') + EXTRA)
        switches.clear()
        del calls[:]
        for d in (SHARED, BACKUP):
            shutil.rmtree(d, ignore_errors=True)
        os.makedirs(SHARED)
        for n in groups:
            if n != 'db':                                  # a directory somebody removed by hand
                os.makedirs(os.path.join(SHARED, n))
            if n not in ('db', 'mail', 'empty-1'):
                write(os.path.join(SHARED, n, 'agent.conf'), CONF % (n, n))
        write(os.path.join(SHARED, 'web', 'merged.mg'), '#web\n!10 agent.conf\n')
        write(os.path.join(SHARED, 'web', "it's <b>.txt"), 'odd name\n')
        write(os.path.join(SHARED, 'web', 'notes.txt'), 'first line\n<b>x</b>\'"&\n')

    for lay in web_ui.WAZUH_LAYOUTS.values():
        lay['shared'], lay['backup'] = SHARED, BACKUP
    reset()

    def files(name):
        d = os.path.join(SHARED, name)
        return sorted(os.listdir(d)) if os.path.isdir(d) else []

    def assign(method, name, ids):
        done, failed = [], []
        bad_id, _, why = switches.get('refuse', '').partition(':')
        for i in ids:
            a = next((x for x in mock.AGENTS if x[0] == i), None)
            if name not in groups:
                failed.append({'error': {'code': 1710, 'message': 'The group does not exist'}, 'id': [i]})
            elif bad_id in (i, '*') and switches.get('refuse_on', name) == name:
                failed.append({'error': {'code': 1707, 'message': why}, 'id': [i]})
            elif method == 'DELETE' and a[7] == ['default'] and name == 'default':
                failed.append({'error': {'code': 1745, 'message': "Agent only belongs to 'default' and it cannot be unassigned from this group."}, 'id': [i]})
            else:
                if method == 'PUT' and name not in a[7]:
                    a[7].append(name)
                if method == 'DELETE' and name in a[7]:
                    a[7].remove(name)
                    if not a[7]:
                        a[7].append('default')
                done.append(i)
        out = mock.items(done, failed)
        out['error'] = 0 if not failed else 2 if done else 1
        return out

    session = web_ui.WazuhAPISession
    before, before_raw = session.request, session.request_raw

    def request(self, method, endpoint, data=None, params=None, **kw):
        ep, p = endpoint.split('?')[0], params or {}
        if method != 'GET':
            calls.append('%s %s %s' % (method, ep, (data or {}).get('group_id') or '&'.join('%s=%s' % x for x in sorted(p.items()))))
        if ep == '/groups' and method == 'GET':
            if switches.get('groups_fail'):
                return refusal(3013, switches['groups_fail'])
            names = [] if switches.get('no_groups') else sorted(groups)
            return mock.items([{'name': n, 'count': sum(1 for a in mock.AGENTS if n in a[7])} for n in names])
        if ep == '/groups' and method == 'POST':
            name = (data or {}).get('group_id')
            if switches.get('create_fail'):
                return refusal(1005, switches['create_fail'])
            if name in groups:
                return refusal(1711, 'The group already exists: %s' % name)
            groups[name] = True
            write(os.path.join(SHARED, name, 'agent.conf'), '<agent_config>\n</agent_config>\n')
            return {'message': "Group '%s' created." % name, 'data': {}, 'error': 0}
        if ep == '/groups' and method == 'DELETE':
            name = p.get('groups_list')
            why = 'Default group is not deletable' if name == 'default' else switches.get('delete_fail')
            if why and switches.get('delete_only', name) == name:
                return dict(mock.items([], [{'error': {'code': 1712, 'message': why}, 'id': [name]}]), error=1)
            groups.pop(name, None)
            shutil.rmtree(os.path.join(SHARED, name), ignore_errors=True)
            for a in mock.AGENTS:
                if name in a[7]:
                    a[7].remove(name)
                    if not a[7]:
                        a[7].append('default')
            return mock.items([name])
        if ep == '/agents/group':
            return assign(method, p.get('group_id'), [i for i in str(p.get('agents_list') or '').split(',') if i])
        if ep.startswith('/groups/') and ep.endswith('/files'):
            if switches.get('files_fail'):
                return refusal(1710, switches['files_fail'])
            return mock.items([{'filename': n, 'hash': '%032x' % (len(n) * 7919)} for n in files(ep.split('/')[2])])
        return before(self, method, endpoint, data=data, params=params, **kw)

    def request_raw(self, method, endpoint, *args, **kw):
        if endpoint.startswith('/groups/') and '/files/' in endpoint:
            _, _, name, _, fn = endpoint.split('/', 4)
            if switches.get('files_fail'):
                return False, switches['files_fail']
            with open(os.path.join(SHARED, name, fn), encoding='utf-8') as fh:
                return True, fh.read()
        return before_raw(self, method, endpoint, *args, **kw)

    session.request, session.request_raw = request, request_raw

    real_create = web_ui.create_app

    def create_app(*args, **kw):
        from flask import jsonify, request as rq
        app = real_create(*args, **kw)

        def board():
            out = {}
            for key, value in rq.args.items():
                if key == 'reset':
                    reset()
                elif key == 'get' and value == 'calls':
                    out['calls'], calls[:] = list(calls), []
                elif key == 'get' and value == 'groups':
                    out['groups'] = {n: [a[0] for a in mock.AGENTS if n in a[7]] for n in sorted(groups)}
                elif key == 'get' and value == 'backups':
                    out['backups'] = {n: open(os.path.join(BACKUP, n), encoding='utf-8').read()
                                      for n in (os.listdir(BACKUP) if os.path.isdir(BACKUP) else [])}
                elif key == 'ls':
                    out['ls'] = files(value)
                elif key == 'file':
                    path = os.path.join(SHARED, value)
                    out['text'] = open(path, encoding='utf-8').read() if os.path.isfile(path) else None
                elif key == 'break':                       # agent.conf of this group can no longer be read or written
                    path = os.path.join(SHARED, value, 'agent.conf')
                    if os.path.isfile(path):
                        os.remove(path)
                    os.makedirs(path)
                else:
                    switches[key] = value
            return jsonify(out)
        app.add_url_rule('/__groups', 'e2e_groups_board', board)
        return app

    web_ui.create_app = create_app
