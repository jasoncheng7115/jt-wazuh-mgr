"""A Wazuh API for the control tests of the login page, the page header and the API Users tab.

The common mock replaces WazuhAPISession.authenticate and .request whole. Here the product's own two methods
run again, on top of a stand-in for the `requests` module, so that a refused password, a dead connection or a
token that is no longer accepted takes the same way as with a real server. Nothing leaves this machine.

GET /__login sets switches and reads back what happened: ?auth=timeout, ?revoke=1, ?get=calls ...
"""
import base64
import importlib.util
import json
import re
import sys
import time
import types

ODD = '<b>x</b>\'"&'
SW = {}
CALLS = []
TOKENS = {}


class Answer:
    def __init__(self, status, body, text=None):
        self.status_code, self._body = status, body
        self.text = text if text is not None else json.dumps(body)
        self.headers = {'Content-Type': 'application/json'}

    def json(self):
        if self._body is None:
            raise ValueError('Expecting value: line 1 column 1 (char 0)')
        return self._body


def refused(code, text, ident):
    return {'data': {'affected_items': [], 'total_affected_items': 0, 'total_failed_items': 1, 'failed_items': [
        {'error': {'code': code, 'message': text}, 'id': [ident]}]}, 'message': 'Nothing was done', 'error': 1}


class Transport:
    """What web_ui knows as `http_requests`."""

    def __init__(self, mock, real):
        self.mock, self.real, self.exceptions = mock, real, real.exceptions

    def __getattr__(self, name):
        return getattr(self.real, name)

    def post(self, url, auth=None, **kw):
        if not url.endswith('/security/user/authenticate'):
            return self.real.post(url, auth=auth, **kw)
        CALLS.append(['AUTH', url, auth[0]])
        if url.startswith('https://127.0.0.1:') or url.startswith('https://:'):
            return self.real.post(url, auth=auth, **dict(kw, timeout=3))       # a closed port, an address without a host
        if not url.startswith('https://localhost:55000/'):
            raise self.exceptions.ConnectionError('no such host')
        how = SW.get('auth', '')
        if how == 'timeout':
            raise self.exceptions.ReadTimeout('read timed out')
        if how == 'connect_timeout':
            raise self.exceptions.ConnectTimeout('connect timed out')
        if how == 'ssl':
            raise self.exceptions.SSLError('certificate verify failed: %s' % ODD)
        if how == 'empty':
            return Answer(200, {'data': {}, 'error': 0})
        if how:
            return Answer(int(how), {'title': 'refused', 'detail': 'refused'})
        if auth[1] != 'demo-password':
            return Answer(401, {'title': 'Unauthorized', 'detail': 'Invalid credentials'})
        now = int(time.time())
        payload = {'iat': now, 'exp': now + int(SW.get('ttl') or 900), 'n': len(TOKENS)}
        token = 'eyJhbGciOiJIUzI1NiJ9.%s.demo' % base64.urlsafe_b64encode(json.dumps(payload).encode()).rstrip(b'=').decode()
        TOKENS[token] = auth[0]
        return Answer(200, {'data': {'token': token}, 'error': 0})

    def request(self, method, url, headers=None, json=None, params=None, **kw):
        ep = '/' + url.split('/', 3)[3]
        if (headers or {}).get('Authorization', '')[7:] not in TOKENS or SW.get('refuse_all'):
            return Answer(401, {'title': 'Unauthorized', 'detail': 'Invalid token'})
        if ep.startswith('/security/') and method != 'GET':
            CALLS.append([method, ep, json, params])
        fault = SW.get('fault')
        if fault and re.search(fault['match'], method + ' ' + ep):
            if fault.get('raise'):
                raise self.exceptions.ConnectionError(fault['raise'])
            return Answer(fault.get('status', 200), fault.get('body'))
        out = self.security(method, ep, json or {}, params or {})
        return Answer(200, out if out is not None else self.mock.fake_request(None, method, ep, json, params))

    def security(self, method, ep, data, params):
        users = self.mock.STATE['users']
        if ep == '/security/users' and method == 'POST' and any(u['username'] == data['username'] for u in users):
            return refused(5000, 'User already exists', data['username'])
        if ep == '/security/users' and method == 'DELETE':
            gone = [u for u in users if str(u['id']) == params.get('user_ids')]
            if not gone:
                return refused(5001, 'User does not exist', params.get('user_ids'))
            users.remove(gone[0])
            return self.mock.items(gone)
        found = re.match(r'/security/users/(\d+)/roles$', ep)
        if found:
            user = next(u for u in users if u['id'] == int(found.group(1)))
            role = int(params['role_ids'])
            if method == 'POST':
                user['roles'].append(role)
            else:
                user['roles'].remove(role)
            return self.mock.items([user])
        return None


def install(mock, web_ui):
    spec = importlib.util.spec_from_file_location('lib.web_ui_unchanged', web_ui.__file__)
    unchanged = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = unchanged
    spec.loader.exec_module(unchanged)
    for name in ('authenticate', 'request'):
        f = getattr(unchanged.WazuhAPISession, name)
        setattr(web_ui.WazuhAPISession, name, types.FunctionType(f.__code__, web_ui.__dict__, name, f.__defaults__))
    web_ui.http_requests = Transport(mock, unchanged.http_requests)

    start = json.dumps([mock.STATE['users'], mock.STATE['next_user_id'], mock.ROLES])
    inner = web_ui.create_app

    def create_app(*a, **kw):
        app = inner(*a, **kw)
        from flask import jsonify, request, session

        def lockout():
            """The login route's own table of failed attempts."""
            def cell(fn, name):
                return fn.__closure__[fn.__code__.co_freevars.index(name)].cell_contents
            return cell(cell(app.view_functions['login'], 'is_ip_locked'), 'ip_lockout')

        def board():
            out, args = {}, dict(request.args)
            if args.pop('reset', None):
                SW.clear()
                del CALLS[:]
                mock.STATE['users'], mock.STATE['next_user_id'], mock.ROLES[:] = json.loads(start)
            if args.pop('revoke', None):                    # as Wazuh does when the roles of a user change
                TOKENS.clear()
            if 'session_in' in args:                        # the web session ends in so many seconds
                sess = dict(session['api_session'])
                sess['session_exp'] = int(time.time()) + int(args.pop('session_in'))
                session['api_session'] = sess
            if args.pop('lock_over', None):                 # the time of the lockout has passed
                for entry in lockout().values():
                    entry['locked_until'] = entry['locked_until'].replace(year=2020)
            if args.get('get') == 'calls':
                out['calls'] = list(CALLS)
                del CALLS[:]
            args.pop('get', None)
            if 'add_role' in args:
                mock.ROLES.append({'id': 50 + len(mock.ROLES), 'name': args.pop('add_role')})
            if 'add_user' in args:
                mock.STATE['users'].append({'id': 200 + len(mock.STATE['users']), 'username': args.pop('add_user'),
                                            'allow_run_as': False, 'roles': []})
            if 'fault' in args:
                SW['fault'] = json.loads(args.pop('fault'))
            SW.update(args)
            out['users'] = mock.STATE['users']
            return jsonify(out)
        app.add_url_rule('/__login', 'e2e_login_board', board)
        return app

    web_ui.create_app = create_app
