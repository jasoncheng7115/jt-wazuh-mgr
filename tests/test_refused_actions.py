"""What the page is told when the Wazuh API refuses an action, or does only part of it.

Every route here used to answer 200 with "Restarted 0/1 agents" or "Group created" and the page
showed that as a success. The fake keeps groups and users, so the tests also see what was changed.
"""
import os
import tempfile
import unittest
from unittest import mock

from tests.test_web_ui import WebUITestCase, web_ui


def ok(ids, failed=None):
    """The Wazuh API's answer on agents: ids done, failed as [(id, message)]."""
    return {'data': {'affected_items': list(ids), 'total_affected_items': len(ids),
                     'failed_items': [{'error': {'code': 1701, 'message': m}, 'id': [i]} for i, m in failed or []],
                     'total_failed_items': len(failed or [])},
            'message': 'x', 'error': 0 if not failed else (2 if ids else 1)}


class FakeWazuh:
    """Groups, agents and users; `refuse` maps 'METHOD /path' to an answer given instead."""

    def __init__(self):
        self.groups = {'default': {'001', '002', '003'}, 'web': {'001', '002'}, 'db': {'003'}}
        self.users = {100: {'username': 'analyst', 'roles': [2]}, 1: {'username': 'wazuh', 'roles': [1]}}
        self.roles = {1: 'administrator', 2: 'readonly', 3: 'agents_admin'}
        self.refuse = {}
        self.calls = []

    def request(self, method, path, data=None, params=None):
        params = params or {}
        self.calls.append((method, path, dict(params), data))
        for key, answer in self.refuse.items():
            if key == '%s %s' % (method, path):
                return answer(params) if callable(answer) else answer
        ids = [i for i in str(params.get('agents_list') or '').split(',') if i]
        if (method, path) == ('GET', '/agents'):
            wanted = params.get('group')
            return {'error': 0, 'data': {'affected_items': [
                {'id': i, 'name': 'host-' + i, 'ip': '192.0.2.' + i.lstrip('0'), 'status': 'active',
                 'version': 'Wazuh v4.14.8', 'group': sorted(g for g, m in self.groups.items() if i in m)}
                for i in ('001', '002', '003') if not wanted or i in self.groups.get(wanted, ())]}}
        if (method, path) == ('GET', '/groups'):
            return {'error': 0, 'data': {'affected_items': [{'name': g, 'count': len(m)} for g, m in self.groups.items()]}}
        if (method, path) == ('POST', '/groups'):
            self.groups[data['group_id']] = set()
            return ok([data['group_id']])
        if (method, path) == ('DELETE', '/groups'):
            self.groups.pop(params['groups_list'], None)
            return ok([params['groups_list']])
        if (method, path) == ('PUT', '/agents/group'):
            self.groups[params['group_id']].update(ids)
            return ok(ids)
        if (method, path) == ('DELETE', '/agents/group'):
            self.groups[params['group_id']].difference_update(ids)
            return ok(ids)
        if (method, path) == ('GET', '/security/users'):
            return {'error': 0, 'data': {'affected_items': [
                {'id': i, 'username': u['username'], 'roles': u['roles']} for i, u in self.users.items()]}}
        if (method, path) == ('GET', '/security/roles'):
            return {'error': 0, 'data': {'affected_items': [{'id': i, 'name': n} for i, n in self.roles.items()]}}
        if (method, path) == ('POST', '/security/users'):
            self.users[101] = {'username': data['username'], 'roles': []}
            return ok([101])
        if path.startswith('/security/users/') and path.endswith('/roles'):
            roles, role = self.users[int(path.split('/')[3])]['roles'], int(params['role_ids'])
            (roles.append if method == 'POST' else roles.remove)(role)
            return ok([100])
        return ok(ids)


REFUSED = {'title': 'Permission Denied', 'detail': 'Permission denied: Resource type: agent:id', 'error': 4000}


class RefusedCase(WebUITestCase):

    def setUp(self):
        super().setUp()
        self.wazuh = FakeWazuh()
        web_ui.WazuhAPISession.request = lambda _s, m, e, data=None, params=None: self.wazuh.request(m, e, data, params)

    def call(self, method, path, body=None):
        r = self.client.open(path, method=method, json=body if body is not None else {})
        return r.status_code, r.get_json()

    def writes(self):
        return [c[:2] for c in self.wazuh.calls if c[0] != 'GET']


class TestAgentActions(RefusedCase):
    ACTIONS = [('POST', '/api/agents/restart', 'PUT /agents/restart'),
               ('POST', '/api/agents/reconnect', 'PUT /agents/reconnect'),
               ('DELETE', '/api/agents', 'DELETE /agents')]

    def test_a_refusal_is_an_error(self):
        for method, path, key in self.ACTIONS:
            with self.subTest(path=path):
                self.wazuh.refuse = {key: REFUSED}
                status, body = self.call(method, path, {'agent_ids': ['001']})
                self.assertEqual(status, 400)
                self.assertIn('Permission denied', body['error'])

    def test_every_agent_failed_is_an_error_with_the_reason(self):
        for method, path, key in self.ACTIONS:
            with self.subTest(path=path):
                self.wazuh.refuse = {key: ok([], [('001', 'Agent does not exist')])}
                status, body = self.call(method, path, {'agent_ids': ['001']})
                self.assertEqual(status, 400)
                self.assertIn('Agent does not exist', body['error'])
                self.assertEqual(body['failed'], [{'id': '001', 'error': 'Agent does not exist'}])

    def test_a_partial_result_names_the_agents_that_failed(self):
        for method, path, key in self.ACTIONS:
            with self.subTest(path=path):
                self.wazuh.refuse = {key: ok(['001'], [('002', 'Agent is not active')])}
                status, body = self.call(method, path, {'agent_ids': ['001', '002']})
                self.assertEqual((status, body['affected']), (200, 1))
                self.assertIn('1/2', body['message'])
                self.assertIn('002: Agent is not active', body['message'])
                self.assertEqual([f['id'] for f in body['failed']], ['002'])

    def test_upgrade_reports_the_reason_and_not_the_error_number(self):
        self.wazuh.refuse = {'PUT /agents/upgrade': dict(REFUSED)}
        status, body = self.call('POST', '/api/agents/upgrade', {'agent_ids': ['001'], 'version': '4.14.8'})
        self.assertIn('Permission denied', str(body))
        self.assertNotIn('4000', str(body))

    def test_custom_upgrade_honours_dry_run_and_refusals(self):
        body = {'agent_ids': ['001'], 'file_path': 'wazuh_agent_v4.14.8_linux_x86_64.wpk', 'dry_run': True}
        status, answer = self.call('POST', '/api/agents/upgrade-custom', body)
        self.assertEqual(status, 200)
        self.assertTrue(answer['dry_run'])
        self.assertEqual(self.writes(), [])
        self.wazuh.refuse = {'PUT /agents/upgrade_custom': REFUSED}
        status, answer = self.call('POST', '/api/agents/upgrade-custom', dict(body, dry_run=False))
        self.assertEqual(status, 400)
        self.assertIn('Permission denied', answer['error'])


class TestGroupActions(RefusedCase):

    def test_create_and_delete_report_a_refusal(self):
        self.wazuh.refuse = {'POST /groups': {'title': 'Bad Request', 'detail': 'The group already exists', 'error': 1711},
                             'DELETE /groups': ok([], [('web', 'The group is assigned')])}
        status, body = self.call('POST', '/api/groups', {'name': 'web'})
        self.assertEqual(status, 400)
        self.assertIn('already exists', body['error'])
        status, body = self.call('DELETE', '/api/groups/web')
        self.assertEqual(status, 400)
        self.assertIn('The group is assigned', body['error'])

    def test_membership_reports_a_refusal_and_a_partial_result(self):
        for method, key in (('POST', 'PUT /agents/group'), ('DELETE', 'DELETE /agents/group')):
            with self.subTest(method=method):
                self.wazuh.refuse = {key: ok([], [('003', 'Agent does not belong to the group')])}
                status, body = self.call(method, '/api/groups/web/agents', {'agent_ids': ['003']})
                self.assertEqual(status, 400)
                self.assertIn('does not belong', body['error'])
                self.wazuh.refuse = {key: ok(['001'], [('003', 'no')])}
                status, body = self.call(method, '/api/groups/web/agents', {'agent_ids': ['001', '003']})
                self.assertEqual((status, [f['id'] for f in body['failed']]), (200, ['003']))

    def test_remove_all_exclusive_import_and_move_report_a_refusal(self):
        self.wazuh.refuse = {'PUT /agents/group': REFUSED, 'DELETE /agents/group': REFUSED}
        for method, path, body in (('DELETE', '/api/groups/web/agents/all', {}),
                                   ('POST', '/api/groups/web/exclusive', {}),
                                   ('POST', '/api/groups/web/move', {'target_group': 'db'}),
                                   ('POST', '/api/groups/db/import', {'agents': [{'id': '001'}]})):
            with self.subTest(path=path):
                status, answer = self.call(method, path, body)
                self.assertEqual(status, 400)
                self.assertIn('Permission denied', answer['error'])

    def test_move_keeps_an_agent_the_target_refused(self):
        self.wazuh.refuse = {'PUT /agents/group': ok(['001'], [('002', 'refused')])}
        status, body = self.call('POST', '/api/groups/web/move', {'target_group': 'db'})
        self.assertEqual(status, 200)
        self.assertEqual(self.wazuh.groups['web'], {'002'}, 'the agent that was not moved lost its group')
        self.assertEqual([f['id'] for f in body['failed']], ['002'])

    def test_move_to_the_same_group_is_refused(self):
        status, _ = self.call('POST', '/api/groups/web/move', {'target_group': 'web'})
        self.assertEqual((status, self.writes()), (400, []))

    def test_exclusive_leaves_only_this_group(self):
        status, body = self.call('POST', '/api/groups/web/exclusive')
        self.assertEqual((status, body['affected']), (200, 2))
        self.assertEqual(self.wazuh.groups['default'], {'003'})
        self.assertEqual(self.wazuh.groups['web'], {'001', '002'})

    def test_import_accepts_ids_without_leading_zeros_and_refuses_other_shapes(self):
        status, body = self.call('POST', '/api/groups/db/import', {'agents': [{'id': '1'}, {'id': 1}, {'name': 'HOST-002', 'primaryMatch': 'name'}, {'id': '99'}]})
        self.assertEqual(status, 200)
        self.assertEqual(self.wazuh.groups['db'], {'001', '002', '003'})
        self.assertEqual((len(body['added']), body['not_found']), (2, ['ID:99']))
        for bad in ('001', ['001'], [1], {'a': 1}):
            with self.subTest(agents=bad):
                self.assertEqual(self.call('POST', '/api/groups/db/import', {'agents': bad})[0], 400)


class TestGroupRename(RefusedCase):

    def setUp(self):
        super().setUp()
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.shared = tmp.name
        for group in ('web', 'db'):
            os.makedirs(os.path.join(self.shared, group))
            with open(os.path.join(self.shared, group, 'agent.conf'), 'w') as f:
                f.write('<!-- %s -->' % group)
        real = web_ui.wazuh_layout
        patch = mock.patch.object(web_ui, 'wazuh_layout', lambda v: dict(real(v), shared=self.shared))
        patch.start()
        self.addCleanup(patch.stop)

    def rename(self, old, new, **more):
        return self.call('POST', '/api/groups/rename', dict(more, old_name=old, new_name=new))

    def conf(self, group):
        with open(os.path.join(self.shared, group, 'agent.conf')) as f:
            return f.read()

    def test_rename_moves_agents_and_files(self):
        status, body = self.rename('web', 'www')
        self.assertEqual(status, 200, body)
        self.assertNotIn('web', self.wazuh.groups)
        self.assertEqual(self.wazuh.groups['www'], {'001', '002'})
        self.assertEqual(self.conf('www'), '<!-- web -->')

    def test_an_existing_name_is_refused_and_its_files_stay(self):
        status, body = self.rename('web', 'db')
        self.assertEqual((status, self.writes()), (409, []))
        self.assertIn('already exists', body['error'])
        self.assertEqual(self.conf('db'), '<!-- db -->')

    def test_unknown_and_default_groups_are_refused(self):
        self.assertEqual(self.rename('nope', 'www')[0], 404)
        self.assertEqual(self.rename('default', 'www')[0], 400)
        self.assertEqual(self.writes(), [])

    def test_a_refusal_leaves_the_old_group_as_it_was(self):
        for key, answer in (('POST /groups', REFUSED), ('PUT /agents/group', REFUSED),
                            ('PUT /agents/group', ok(['001'], [('002', 'refused')]))):
            with self.subTest(refused=key):
                self.wazuh.refuse = {key: answer}
                status, body = self.rename('web', 'www')
                self.assertEqual(status, 400)
                self.assertTrue(body['error'])
                self.assertEqual(self.wazuh.groups['web'], {'001', '002'})
                self.assertNotIn('www', self.wazuh.groups)

    def test_an_old_group_that_stays_is_reported(self):
        self.wazuh.refuse = {'DELETE /groups': REFUSED}
        status, body = self.rename('web', 'www')
        self.assertEqual(status, 400)
        self.assertIn("could not be deleted", body['error'])

    def test_dry_run_changes_nothing(self):
        status, body = self.rename('web', 'www', dry_run=True)
        self.assertEqual((status, body['dry_run'], self.writes()), (200, True, []))


class TestUserActions(RefusedCase):

    def test_a_role_that_cannot_be_assigned_is_reported(self):
        self.wazuh.refuse = {'POST /security/users/101/roles': REFUSED}
        status, body = self.call('POST', '/api/users', {'username': 'new', 'password': 'P4ss!word', 'role_names': ['readonly', 'nope']})
        self.assertEqual(status, 200)
        self.assertEqual([f['id'] for f in body['failed']], ['readonly', 'nope'])

    def test_a_name_the_other_routes_refuse_is_not_created(self):
        for name in ('a/b', '../x', 'a b', ['x'], 'x' * 65):
            with self.subTest(name=name):
                self.assertEqual(self.call('POST', '/api/users', {'username': name, 'password': 'P4ss!word'})[0], 400)
        self.assertEqual(self.writes(), [])

    def test_refused_new_role_keeps_the_old_ones(self):
        self.wazuh.refuse = {'POST /security/users/100/roles': REFUSED}
        status, _ = self.call('PUT', '/api/users/analyst/roles', {'role_ids': [3]})
        self.assertEqual(status, 400)
        self.assertEqual(self.wazuh.users[100]['roles'], [2])

    def test_roles_are_replaced(self):
        self.assertEqual(self.call('PUT', '/api/users/analyst/roles', {'role_ids': [1, '3']})[0], 200)
        self.assertEqual(sorted(self.wazuh.users[100]['roles']), [1, 3])

    def test_the_accounts_of_wazuh_itself_are_protected(self):
        self.assertEqual(self.call('PUT', '/api/users/wazuh/roles', {'role_ids': []})[0], 400)
        self.assertEqual(self.call('DELETE', '/api/users/wazuh')[0], 400)
        self.assertEqual(self.wazuh.users[1]['roles'], [1])


class TestReading(RefusedCase):
    """An unreadable list is an error on the page, not an empty list."""

    def test_lists_report_the_error(self):
        for path, key in (('/api/agents', 'GET /agents'), ('/api/groups', 'GET /groups'), ('/api/users', 'GET /security/users')):
            with self.subTest(path=path):
                self.wazuh.refuse = {key: {'error': 'Connection timeout - Wazuh API may be busy or unreachable'}}
                status, body = self.call('GET', path)
                self.assertGreaterEqual(status, 400)
                self.assertIn('Connection timeout', body['error'])

    def test_an_expired_session_is_401_even_when_the_route_catches_everything(self):
        def expired(_params):
            raise web_ui.SessionExpiredException('Session expired')
        self.wazuh.refuse = {'GET /groups': expired, 'PUT /agents/restart': expired}
        for method, path, body in (('GET', '/api/groups', None), ('POST', '/api/agents/restart', {'agent_ids': ['001']})):
            with self.subTest(path=path):
                status, answer = self.call(method, path, body)
                self.assertEqual((status, answer.get('session_expired')), (401, True))


if __name__ == '__main__':
    unittest.main()
