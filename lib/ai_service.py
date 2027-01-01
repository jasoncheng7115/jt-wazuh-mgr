# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Jason Cheng (Jason Tools)
"""The restricted Wazuh API account the automatic response runs with.

An automatic block happens when nobody is signed in, so it cannot use a person's session. An
administrator creates this account from the AI settings (with their own session): a Wazuh API
user whose only role allows `active-response:command` and `agent:read` on agents. It can block an
address on an agent through active response and read the agent list (platform, addresses) the
policy guard needs; it cannot change rules, groups, users or the manager. The password is random,
kept in /etc/jt-wazuh-mgr/ai-service.json (root, 0600) and never shown.
"""
from __future__ import annotations

import json
import os
import secrets
import string
import tempfile

from .ai_store import ai_dir

USERNAME = 'jtwm-ai-response'
ROLE = 'jtwm_ai_response'
POLICY = 'jtwm_ai_response'
POLICY_BODY = {'actions': ['active-response:command', 'agent:read'], 'resources': ['agent:id:*'], 'effect': 'allow'}


class ServiceError(Exception):
    pass


def path() -> str:
    return os.path.join(ai_dir(), 'ai-service.json')


def load() -> dict | None:
    try:
        with open(path(), encoding='utf-8') as fh:
            d = json.load(fh)
    except (OSError, ValueError):
        return None
    return d if isinstance(d, dict) and d.get('username') and d.get('password') else None


def _save(d: dict) -> None:
    os.makedirs(ai_dir(), mode=0o700, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=ai_dir(), prefix='.svc.', suffix='.json')
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as fh:
            json.dump(d, fh)
        os.chmod(tmp, 0o600)
        os.replace(tmp, path())
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def new_password() -> str:
    """Wazuh's policy: 8-64 characters with upper and lower case, a digit and a symbol."""
    alphabet = string.ascii_letters + string.digits + '._-+='
    while True:
        p = ''.join(secrets.choice(alphabet) for _ in range(32))
        if (any(c.islower() for c in p) and any(c.isupper() for c in p) and any(c.isdigit() for c in p)
                and any(c in '._-+=' for c in p)):
            return p


def _items(res):
    if (res or {}).get('error') not in (0, None):
        raise ServiceError(str((res or {}).get('message') or (res or {}).get('detail') or res)[:300])
    return (res or {}).get('data', {}).get('affected_items') or []


def _find(api, kind: str, name: str):
    field = 'username' if kind == 'users' else 'name'
    for it in _items(api.request('GET', '/security/%s' % kind, params={'limit': 500})):
        if it.get(field) == name:
            return it
    return None


def create(api, host: str, port: int) -> dict:
    """Creates (or repairs) the account with the administrator's session `api`; stores it."""
    password = new_password()
    user = _find(api, 'users', USERNAME)
    if user:
        _items(api.request('PUT', '/security/users/%s' % user['id'], data={'password': password}))
    else:
        user = (_items(api.request('POST', '/security/users', data={'username': USERNAME, 'password': password}))
                or [None])[0]
        if not user:
            raise ServiceError('Wazuh did not create the user')
    policy = _find(api, 'policies', POLICY) or (_items(api.request('POST', '/security/policies',
                                                                     data={'name': POLICY, 'policy': POLICY_BODY})) or [None])[0]
    role = _find(api, 'roles', ROLE) or (_items(api.request('POST', '/security/roles', data={'name': ROLE})) or [None])[0]
    if not policy or not role:
        raise ServiceError('Wazuh did not create the role or policy')
    if policy.get('policy') and policy['policy'] != POLICY_BODY:
        _items(api.request('PUT', '/security/policies/%s' % policy['id'], data={'policy': POLICY_BODY}))
    if policy['id'] not in (role.get('policies') or []):
        _items(api.request('POST', '/security/roles/%s/policies' % role['id'], params={'policy_ids': policy['id']}))
    if role['id'] not in (user.get('roles') or []):
        _items(api.request('POST', '/security/users/%s/roles' % user['id'], params={'role_ids': role['id']}))
    d = {'host': host, 'port': int(port), 'username': USERNAME, 'password': password}
    _save(d)
    return {'username': USERNAME, 'user_id': user['id'], 'role_id': role['id'], 'policy_id': policy['id']}


def remove(api) -> list:
    """Deletes the user, role and policy with the administrator's session; forgets the account."""
    done = []
    for kind, name, param in (('users', USERNAME, 'user_ids'), ('roles', ROLE, 'role_ids'),
                              ('policies', POLICY, 'policy_ids')):
        it = _find(api, kind, name)
        if it:
            _items(api.request('DELETE', '/security/%s' % kind, params={param: it['id']}))
            done.append(kind)
    try:
        os.unlink(path())
    except OSError:
        pass
    return done


def session(session_class):
    """An authenticated API session for the service account, or raises ServiceError."""
    d = load()
    if not d:
        raise ServiceError('No service account: create it in the AI settings')
    api = session_class(d['host'], int(d['port']), d['username'], d['password'])
    try:
        signed_in = api.authenticate()
    except Exception as e:
        raise ServiceError('The service account cannot sign in: %s' % str(e)[:200])
    if not signed_in:
        raise ServiceError('The service account cannot sign in: the answer has no token')
    return api


def status(session_class) -> dict:
    d = load()
    if not d:
        return {'configured': False}
    try:
        api = session(session_class)
        api.request('GET', '/agents', params={'limit': 1, 'select': 'id'})
        return {'configured': True, 'username': d['username'], 'ok': True}
    except Exception as e:
        return {'configured': True, 'username': d['username'], 'ok': False, 'error': str(e)[:300]}
