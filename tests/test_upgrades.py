"""What became of the upgrades started in the tool: 4.x and 5.x answer /agents the same way here."""
import os
import tempfile
import time
import unittest
from datetime import datetime, timezone
from unittest import mock

from tests.test_web_ui import WebUITestCase, web_ui  # noqa: F401
from lib import ai_health, ai_store, upgrades

OLD, NEW, T = 'Wazuh v4.14.8', 'Wazuh v4.14.10', 1_798_800_000.0
BEFORE_IT, AFTER_IT = '2027-01-01T10:00:00Z', '2027-06-01T10:00:00Z'


class Store(WebUITestCase):
    def setUp(self):
        super().setUp()
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        env = mock.patch.dict(os.environ, {'JTWM_AI_DATA': d.name})
        env.start()
        self.addCleanup(env.stop)


class TestState(unittest.TestCase):
    def state(self, minutes, version, status='active', seen=AFTER_IT, before=OLD, target='4.14.10'):
        row = {'ts': T, 'before': before, 'target': target}
        return upgrades.state(row, {'version': version, 'status': status, 'lastKeepAlive': seen}, T + minutes * 60)

    def test_states(self):
        for want, args, kw in (
                ('waiting', (5, OLD), {}), ('waiting', (5, OLD, 'disconnected', BEFORE_IT), {}), ('done', (2, NEW), {}),
                ('lost', (20, OLD, 'disconnected', BEFORE_IT), {}), ('unchanged', (20, OLD), {}),
                # it was there with the old version long after the upgrade, and is switched off now
                ('unchanged', (20, OLD, 'disconnected', AFTER_IT), {}),
                # it came back with the new version and was switched off later
                ('done', (9999, NEW, 'disconnected', BEFORE_IT), {}),
                # the same version asked for again, or nothing known from before: the version proves nothing
                ('waiting', (5, NEW), {'before': NEW}), ('unclear', (20, NEW), {'before': NEW}),
                ('waiting', (5, NEW), {'before': ''}), ('unclear', (20, NEW), {'before': ''}), ('unclear', (20, NEW), {'before': '', 'target': ''}),
                ('other', (20, NEW), {'target': '4.14.9'}), ('other', (20, 'Wazuh v4.14.9', 'disconnected', BEFORE_IT), {}), ('other', (20, 'Wazuh v4.14.9'), {}), ('waiting', (5, 'Wazuh v4.14.9'), {}),
                ('unchanged', (20, OLD), {'before': OLD, 'target': ''}), ('lost', (20, '', 'disconnected', BEFORE_IT), {'before': ''}),
                ('lost', (20, NEW, 'disconnected', BEFORE_IT), {'before': NEW}),
                # an older version asked for
                ('unchanged', (20, NEW), {'before': NEW, 'target': '4.14.8'}), ('done', (20, OLD), {'before': NEW, 'target': '4.14.8'}),
                # prereleases; an agent may say only 5.0.0
                ('done', (2, 'v5.0.0'), {'before': 'v5.0.0-rc2', 'target': '5.0.0'}), ('other', (20, 'v5.0.0-rc2'), {'target': '5.0.0'}),
                ('done', (2, 'v5.0.0-rc2'), {'target': '5.0.0-rc2'}), ('done', (2, 'v5.0.0'), {'target': '5.0.0-rc2'}),
                ('unclear', (20, 'v5.0.0'), {'before': 'v5.0.0', 'target': '5.0.0-rc2'}),
                # a file whose name has no version
                ('done', (20, NEW), {'target': ''}), ('unchanged', (20, OLD), {'target': ''}),
                # a manager that does not say when it was seen
                ('lost', (20, OLD, 'disconnected', ''), {}), ('unclear', (20, ''), {})):
            self.assertEqual(self.state(*args, **kw), want, (args, kw))

    def test_gone_since_the_upgrade(self):
        when = lambda m: datetime.fromtimestamp(T + m * 60, timezone.utc).isoformat()

        def lost(agent, seen, now, server='local:55000', version=OLD):
            return upgrades.lost(server, [{'id': agent, 'status': 'disconnected', 'version': version, 'lastKeepAlive': when(seen)}], T + now * 60)
        with tempfile.TemporaryDirectory() as d, mock.patch.dict(os.environ, {'JTWM_AI_DATA': d}):
            upgrades.started('local:55000', [{'id': '001', 'version': OLD}], '4.14.10', 'ann', now=T)
            for seen, now, want in ((1, 60, True), (-5, 60, True), (1, 10, False), (300, 600, False), (-600, 60, False), (1, 31 * 1440, False)):
                self.assertEqual(bool(lost('001', seen, now)), want, (seen, now))
            self.assertEqual(lost('002', 1, 60), {})
            self.assertEqual(lost('001', 1, 60, server='10.0.0.9:55000'), {}, 'another manager has an agent 001 too')
            self.assertEqual(lost('001', 8, 60, version=NEW), {}, 'it came back with the new version and went away later')
            agents = [{'id': i, 'name': 'n' + i, 'status': 'disconnected', 'lastKeepAlive': when(1)} for i in ('001', '002')]
            self.assertEqual([f['data'].get('upgrade') for f in ai_health.check_agents(agents, T + 7200, 'local:55000')],
                             [{'ts': T, 'target': '4.14.10', 'by': 'ann'}, None])

    def test_one_name_for_a_manager(self):
        for host in ('localhost', '127.0.0.1', '::1', '[::1]', 'LOCALHOST', '', None, '127.0.1.1'):
            self.assertEqual(upgrades.manager(host, 55000), 'local:55000', host)
        self.assertEqual(upgrades.manager('192.0.2.7', '55001'), '192.0.2.7:55001')
        self.assertEqual(upgrades.manager('[2001:0DB8:0:0::1]', 55000), upgrades.manager('2001:db8::1', 55000))
        self.assertEqual(upgrades.manager('no-such-host.invalid', None), 'no-such-host.invalid:55000')
        with mock.patch.object(upgrades.socket, 'getaddrinfo', lambda *a: [(0, 0, 0, '', ('2001:db8::1', 0)), (0, 0, 0, '', ('192.0.2.10', 0)), (0, 0, 0, '', ('192.0.2.9', 0))]):
            self.assertEqual(upgrades.manager('manager.example', 55000), '192.0.2.9:55000', 'the same one as by its address')

    def test_the_answer_of_an_older_upgrade_comes_last(self):
        with tempfile.TemporaryDirectory() as d, mock.patch.dict(os.environ, {'JTWM_AI_DATA': d}):
            now = time.time()
            for ts, target in ((now - 10, '4.14.10'), (now - 20, '4.14.9')):
                upgrades.started('local:55000', [{'id': '001', 'version': OLD}], target, 'ann', now=ts)
            self.assertEqual([r['target'] for r in upgrades.rows('local:55000')], ['4.14.10'])

    def test_numbers(self):
        self.assertEqual([upgrades.number(x) for x in ('Wazuh v4.14.10', '5.0.1', 'wazuh_agent_v4.14.8_linux_x86_64.rpm.wpk', 'Wazuh v5.0.0-rc2', '4.14.10-1', '', None, 'x')],
                         [(4, 14, 10), (5, 0, 1), (4, 14, 8), (5, 0, 0, 'rc2'), (4, 14, 10), (), (), ()])


class TestRoutes(Store):
    def setUp(self):
        super().setUp()
        self.agents = {i: {'id': i, 'name': 'host-' + i, 'version': OLD, 'status': 'active', 'lastKeepAlive': BEFORE_IT} for i in ('001', '002', '003')}
        self.refuse = {}
        self.calls = []

        def request(api, method, path, data=None, params=None):
            params = params or {}
            self.calls.append((method, path))
            if (method, path) in self.refuse:
                return self.refuse[(method, path)]
            ids = [i for i in str(params.get('agents_list') or '').split(',') if i]
            if (method, path) == ('GET', '/agents'):
                return {'error': 0, 'data': {'affected_items': [dict(self.agents[i]) for i in ids if i in self.agents]}}
            failed = [{'error': {'code': 1707, 'message': 'agent is not active'}, 'id': ['003']}] if '003' in ids else []
            return {'error': 0, 'data': {'affected_items': [{'agent': i, 'task_id': 1} for i in ids if i != '003'], 'failed_items': failed}}
        for name, value in (('request', request), ('get_agent_info', lambda api, i: self.agents.get(i, {}))):
            p = mock.patch.object(web_ui.WazuhAPISession, name, value)
            p.start()
            self.addCleanup(p.stop)

    def started(self):
        r = self.client.get('/api/agents/upgrades')
        return r.status_code, r.get_json()

    def rows(self):       # the page shows v4.14.8, not "Wazuh v4.14.8"
        return [(u['agent_id'], u['state'], u['before'], u['target'], u['version']) for u in self.started()[1]['upgrades']]

    def test_nothing_started(self):
        self.assertEqual(self.started(), (200, {'upgrades': []}))
        self.assertEqual(self.calls, [])

    def test_followed_from_the_start_to_the_end(self):
        r = self.client.post('/api/agents/upgrade', json={'agent_ids': ['001', '002', '003'], 'version': '4.14.10'})
        self.assertEqual(r.get_json()['success_count'], 2)
        self.assertEqual(sorted(self.rows()), [('001', 'waiting', 'v4.14.8', '4.14.10', 'v4.14.8'), ('002', 'waiting', 'v4.14.8', '4.14.10', 'v4.14.8')])
        self.agents['001'].update(version=NEW)
        self.agents['002'].update(status='disconnected')
        ai_store._write('UPDATE agent_upgrade SET ts=ts-?', (upgrades.WAIT + 60,))
        self.assertEqual(self.rows(), [('002', 'lost', 'v4.14.8', '4.14.10', 'v4.14.8'), ('001', 'done', 'v4.14.8', '4.14.10', 'v4.14.10')])

    def test_from_a_file(self):
        self.client.post('/api/agents/upgrade-custom', json={'agent_ids': ['001', '003'], 'file_path': 'wazuh_agent_v4.14.10_linux_x86_64.deb.wpk'})
        u = self.started()[1]['upgrades']
        self.assertEqual([(x['agent_id'], x['target'], x['file'], x['state']) for x in u], [('001', '4.14.10', 'wazuh_agent_v4.14.10_linux_x86_64.deb.wpk', 'waiting')])

    def test_a_file_without_a_version_in_its_name(self):
        def finished_at_once(api, method, path, data=None, params=None, real=web_ui.WazuhAPISession.request):
            answer = real(api, method, path, data, params)
            if method == 'PUT':
                self.agents['001'].update(version=NEW)
            return answer
        with mock.patch.object(web_ui.WazuhAPISession, 'request', finished_at_once):
            self.client.post('/api/agents/upgrade-custom', json={'agent_ids': ['001'], 'file_path': 'own.wpk'})
        self.assertEqual(self.rows(), [('001', 'done', 'v4.14.8', '', 'v4.14.10')])

    def test_the_manager_leaves_an_agent_out(self):
        real = web_ui.WazuhAPISession.request

        def one_task(api, method, *a, **kw):
            real(api, method, *a, **kw)
            return {'data': {'affected_items': [{'agent': '001', 'task_id': 1}], 'failed_items': []}, 'error': 0} if method == 'PUT' else real(api, method, *a, **kw)
        with mock.patch.object(web_ui.WazuhAPISession, 'request', one_task):
            self.client.post('/api/agents/upgrade-custom', json={'agent_ids': ['001', '002'], 'file_path': 'a_v4.14.10.wpk'})
        self.assertEqual([r[0] for r in self.rows()], ['001'])

    def test_a_prerelease_is_remembered_as_one(self):
        self.client.post('/api/agents/upgrade', json={'agent_ids': ['001'], 'version': '5.0.0-rc2'})
        self.assertEqual([r['target'] for r in upgrades.rows('local:55000')], ['5.0.0-rc2'])

    def test_versions_before_cannot_be_read(self):
        self.refuse[('GET', '/agents')] = {'title': 'Error', 'detail': 'x', 'error': 1}
        for path, body in (('upgrade', {'version': '4.14.10'}), ('upgrade-custom', {'file_path': 'a_v4.14.10.wpk'})):
            self.client.post('/api/agents/' + path, json=dict(body, agent_ids=['001']))
            self.refuse_reading, self.refuse = self.refuse, {}
            # the program looks at each agent again before it asks for a version, but not for a file
            self.assertEqual(self.rows(), [('001', 'waiting', 'v4.14.8' if path == 'upgrade' else '', '4.14.10', 'v4.14.8')], path)
            self.refuse = self.refuse_reading

    def test_each_agent_has_the_time_it_was_asked(self):
        real = web_ui.WazuhAPISession.request

        def slow(api, method, *a, **kw):
            time.sleep(0.2 if method == 'PUT' else 0)
            return real(api, method, *a, **kw)
        with mock.patch.object(web_ui.WazuhAPISession, 'request', slow):
            self.client.post('/api/agents/upgrade', json={'agent_ids': ['001', '002'], 'version': '4.14.10'})
        ts = dict(ai_store._read('SELECT agent_id, ts FROM agent_upgrade', ()))
        self.assertLess(ts['001'] + 0.19, ts['002'])

    def test_dry_run_and_refusals_leave_nothing(self):
        for path, body in (('upgrade', {'version': '4.14.10'}), ('upgrade-custom', {'file_path': 'a_v4.14.10.wpk'})):
            self.client.post('/api/agents/' + path, json=dict(body, agent_ids=['001'], dry_run=True))
            self.client.post('/api/agents/' + path, json=dict(body, agent_ids=['003']))
        self.assertEqual(self.rows(), [])

    def test_the_latest_upgrade_of_an_agent_counts(self):
        for v in ('4.14.9', '4.14.10'):
            self.client.post('/api/agents/upgrade', json={'agent_ids': ['001'], 'version': v})
        self.assertEqual([r[3] for r in self.rows()], ['4.14.10'])

    def test_an_upgrade_does_not_depend_on_the_record(self):
        with mock.patch.object(upgrades, 'started', side_effect=OSError('disk full')):
            r = self.client.post('/api/agents/upgrade', json={'agent_ids': ['001'], 'version': '4.14.10'})
        self.assertEqual((r.status_code, r.get_json()['success_count']), (200, 1))

    def test_agents_the_user_may_not_see_and_old_ones_are_left_out(self):
        self.client.post('/api/agents/upgrade', json={'agent_ids': ['001', '002'], 'version': '4.14.10'})
        del self.agents['002']
        self.assertEqual([r[0] for r in self.rows()], ['001'])
        ai_store._write('UPDATE agent_upgrade SET ts=ts-?', (31 * 86400,))
        self.assertEqual(self.rows(), [])

    def test_a_refusal_is_an_error_not_an_empty_list(self):
        self.client.post('/api/agents/upgrade', json={'agent_ids': ['001'], 'version': '4.14.10'})
        self.refuse[('GET', '/agents')] = {'title': 'Permission Denied', 'detail': 'Permission denied: agent:read', 'error': 4000}
        status, body = self.started()
        self.assertEqual(status, 500)
        self.assertIn('Permission denied', body['error'])


if __name__ == '__main__':
    unittest.main()
