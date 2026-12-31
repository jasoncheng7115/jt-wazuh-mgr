"""jt-wazuh-health: the manager script's judgement (thresholds, reminders, which node judges
which agent, settings, never connected and duplicate names) without any Wazuh: wazuh-db and
the analysisd queue are replaced by functions."""

import contextlib
import importlib.util
import io
import json
import os
import re
import shutil
import tempfile
import unittest
import xml.etree.ElementTree as ET

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PACK = os.path.join(ROOT, 'packs', 'jt-wazuh-health')
_spec = importlib.util.spec_from_file_location('jt_wazuh_health', os.path.join(PACK, 'scripts', 'jt-wazuh-health.py'))
H = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(H)

NOW = 1796911800
HOUR = 3600


def agent(i, name, status='active', node='master-1', keepalive=None, disconnected=0, added=NOW - 30 * 86400,
          ip='192.0.2.10'):
    if keepalive is None:
        keepalive = NOW - 20 if status == 'active' else 0
    return {'id': '%03d' % i, 'name': name, 'ip': ip, 'node': node, 'status': status, 'keepalive': keepalive,
            'disconnected': disconnected, 'added': added, 'version': 'Wazuh v4.14.10'}


def down(i, name, seconds, node='master-1', **kw):
    return agent(i, name, 'disconnected', node, keepalive=NOW - seconds, disconnected=NOW - seconds + 600, **kw)


def conf(text=''):
    c, warnings = H.parse_conf(text)
    assert not warnings, warnings
    return c


def run(agents, text='', node=None, node_type=None, previous=None, now=NOW):
    c = conf(text)
    found, online = H.judge(agents, node, node_type, c, now)
    return H.evaluate(found, online, previous or {}, c, now)


def kinds(events):
    return sorted((e['event'], e.get('agent_name'), e['change']) for e in events)


class TestSettings(unittest.TestCase):
    def test_defaults(self):
        c = conf('')
        self.assertEqual((c['critical'], c['critical_minutes'], c['offline_hours'], c['remind_hours'],
                          c['ignore'], c['ignore_never_connected']), ([], 30, 24, 24, [], False))

    def test_the_template_parses_to_the_defaults(self):
        self.assertEqual(conf(H.CONF_TEMPLATE), conf(''))

    def test_lists_accumulate_and_comments_are_ignored(self):
        c = conf('critical = web1, mail* # the mail servers\ncritical = 012\nignore = old-mac\n'
                 'ignore_never_connected = yes\noffline_hours = 48\n')
        self.assertEqual(c['critical'], ['web1', 'mail*', '012'])
        self.assertEqual(c['ignore'], ['old-mac'])
        self.assertTrue(c['ignore_never_connected'])
        self.assertEqual(c['offline_hours'], 48)

    def test_bad_values_keep_the_default_and_say_so(self):
        c, warnings = H.parse_conf('critical_minutes = 1\noffline_hours = soon\nremind = 3\n'
                                   'ignore_never_connected = maybe\njust words\n')
        self.assertEqual((c['critical_minutes'], c['offline_hours'], c['ignore_never_connected']), (30, 24, False))
        self.assertEqual(len(warnings), 5)

    def test_names_wildcards_and_ids(self):
        a = agent(12, 'router-003')
        self.assertTrue(H.listed(a, ['router-*']))
        self.assertTrue(H.listed(a, ['12']))
        self.assertTrue(H.listed(a, ['012']))
        self.assertFalse(H.listed(a, ['router']))
        self.assertFalse(H.listed(a, ['ROUTER-003']))     # agent names are case sensitive
        self.assertFalse(H.listed(a, ['13']))

    def test_template_is_written_once_and_only_when_missing(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        H.read_conf(d)
        path = os.path.join(d, 'etc', 'jt-packs', H.CONF_NAME)
        self.assertEqual(open(path).read(), H.CONF_TEMPLATE)
        self.assertEqual(os.stat(path).st_mode & 0o777, 0o640)
        open(path, 'w').write('critical = x\n')
        c, _ = H.read_conf(d)
        self.assertEqual(c['critical'], ['x'])
        self.assertEqual(open(path).read(), 'critical = x\n')
        d2 = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d2)
        H.read_conf(d2, create=False)          # --dry-run writes nothing
        self.assertFalse(os.path.exists(os.path.join(d2, 'etc', 'jt-packs', H.CONF_NAME)))


class TestCluster(unittest.TestCase):
    def conf_dir(self, cluster):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        os.makedirs(os.path.join(d, 'etc'))
        with open(os.path.join(d, 'etc', 'ossec.conf'), 'w') as fh:
            fh.write('<ossec_config><global/></ossec_config>\n<ossec_config>%s</ossec_config>\n' % cluster)
        return d

    def test_cluster_info(self):
        self.assertEqual(H.cluster_info(self.conf_dir(
            '<cluster><name>c</name><node_name>w-1</node_name><node_type>worker</node_type>'
            '<disabled>no</disabled></cluster>')), ('w-1', 'worker'))
        self.assertEqual(H.cluster_info(self.conf_dir(
            '<cluster><node_name>m</node_name><node_type>master</node_type><disabled>yes</disabled></cluster>')),
            (None, None))
        self.assertEqual(H.cluster_info(self.conf_dir(
            '<!-- <cluster><node_name>x</node_name></cluster> -->')), (None, None))

    def setUp(self):
        self.agents = [
            down(1, 'm-agent', 2 * 86400, node='master-1'),
            down(2, 'w-agent', 2 * 86400, node='worker-1'),
            agent(3, 'w-live', node='worker-1'),
            agent(4, 'new', 'never_connected', node='unknown', keepalive=0),
            down(5, 'gone-node', 2 * 86400, node='node01'),
            agent(6, 'm-live', node='master-1'),
        ]

    def ids(self, node, node_type):
        return sorted(a['id'] for a in H.handled(self.agents, node, node_type, NOW))

    def test_standalone_judges_every_agent(self):
        self.assertEqual(self.ids(None, None), ['001', '002', '003', '004', '005', '006'])

    def test_worker_judges_only_its_own_agents(self):
        self.assertEqual(self.ids('worker-1', 'worker'), ['002', '003'])

    def test_master_takes_agents_nobody_else_judges(self):
        # its own, the never connected one (node "unknown") and the agents of a node with no
        # live agent; not those of a live worker
        self.assertEqual(self.ids('master-1', 'master'), ['001', '004', '005', '006'])

    def test_master_takes_a_dead_workers_agents(self):
        # the worker stopped: the table still says active, but no keepalive arrives
        self.agents[2] = agent(3, 'w-live', node='worker-1', keepalive=NOW - 2 * HOUR)
        self.assertEqual(self.ids('master-1', 'master'), ['001', '002', '003', '004', '005', '006'])
        found, _ = H.judge(self.agents, 'master-1', 'master', conf('critical = w-live'), NOW)
        self.assertEqual(found['003']['event'], 'critical_offline')
        self.assertEqual(found['003']['status'], 'no keepalive')

    def test_each_offline_agent_is_reported_by_one_node_only(self):
        c = conf('offline_hours = 24')
        seen = []
        for node, kind in (('master-1', 'master'), ('worker-1', 'worker')):
            found, _ = H.judge(self.agents, node, kind, c, NOW)
            seen += [k for k, f in found.items() if f['event'] == 'offline']
        self.assertEqual(sorted(seen), ['001', '002', '005'])

    def test_duplicate_names_only_on_the_master(self):
        agents = self.agents + [down(7, 'w-live', 9 * 86400, node='worker-1')]
        on_worker, _ = H.judge(agents, 'worker-1', 'worker', conf(), NOW)
        on_master, _ = H.judge(agents, 'master-1', 'master', conf(), NOW)
        self.assertNotIn('dup:w-live', on_worker)
        self.assertEqual(on_master['dup:w-live']['ids'], '003,007')
        self.assertEqual(on_master['dup:w-live']['statuses'], '003=active,007=disconnected')


class TestJudgement(unittest.TestCase):
    def test_critical_threshold(self):
        self.assertEqual(run([down(1, 'web1', 29 * 60)], 'critical = web1')[0], [])
        events, _ = run([down(1, 'web1', 31 * 60)], 'critical = web1')
        self.assertEqual(kinds(events), [('critical_offline', 'web1', 'new')])
        self.assertEqual(events[0]['minutes'], 31)
        self.assertEqual(events[0]['duration'], '31 minutes')

    def test_ordinary_threshold(self):
        self.assertEqual(run([down(1, 'pc1', 23 * HOUR)])[0], [])
        events, _ = run([down(1, 'pc1', 25 * HOUR)])
        self.assertEqual(kinds(events), [('offline', 'pc1', 'new')])
        self.assertEqual(events[0]['critical'], 'no')
        self.assertEqual(run([down(1, 'pc1', 25 * HOUR)], 'offline_hours = 48')[0], [])

    def test_offline_is_measured_from_the_last_keepalive(self):
        # disconnection_time comes later than the last contact (or at a manager start)
        a = agent(1, 'pc1', 'disconnected', keepalive=NOW - 30 * HOUR, disconnected=NOW - 2 * HOUR)
        self.assertEqual(H.offline_since(a, NOW), NOW - 30 * HOUR)
        a = agent(1, 'pc1', 'disconnected', keepalive=0, disconnected=NOW - 2 * HOUR)
        self.assertEqual(H.offline_since(a, NOW), NOW - 2 * HOUR)
        self.assertIsNone(H.offline_since(agent(2, 'x'), NOW))
        self.assertIsNone(H.offline_since(agent(2, 'x', 'pending', keepalive=0), NOW))

    def test_ignored_hosts_are_never_reported(self):
        agents = [down(1, 'old-mac', 90 * 86400), agent(2, 'lab', 'never_connected', node='unknown', keepalive=0),
                  down(3, 'web1', HOUR)]
        events, _ = run(agents, 'ignore = old-*, 2\nignore = web1\ncritical = web1')
        self.assertEqual(events, [])

    def test_never_connected(self):
        young = agent(1, 'lab', 'never_connected', node='unknown', keepalive=0, added=NOW - 20 * HOUR)
        old = agent(2, 'lab2', 'never_connected', node='unknown', keepalive=0, added=NOW - 3 * 86400)
        events, state = run([young, old])
        self.assertEqual(kinds(events), [('never_connected', 'lab2', 'new')])
        self.assertEqual(events[0]['duration'], '3 days')
        # once: no reminder, however long it stays
        later = NOW + 86400
        events, _ = run([young, old], previous=state, now=later)
        self.assertEqual(kinds(events), [('never_connected', 'lab', 'new')])   # old enough now
        self.assertEqual(run([young, old], previous=state, now=NOW + 30 * 86400)[0][1:], [])
        self.assertEqual(run([young, old], 'ignore_never_connected = yes')[0], [])

    def test_duration_text(self):
        self.assertEqual(H.duration(60), '1 minute')
        self.assertEqual(H.duration(HOUR), '1 hour')
        self.assertEqual(H.duration(47 * HOUR), '47 hours')
        self.assertEqual(H.duration(49 * HOUR), '2 days 1 hour')
        self.assertEqual(H.duration(72 * HOUR), '3 days')


class TestReminders(unittest.TestCase):
    def test_critical_reminds_every_remind_hours(self):
        text = 'critical = web1\nremind_hours = 6'
        # the agent's times are absolute: moving the clock is enough
        a = down(1, 'web1', HOUR)
        events, state = run([a], text)
        self.assertEqual(kinds(events), [('critical_offline', 'web1', 'new')])
        self.assertEqual(run([a], text, previous=state, now=NOW + 5 * HOUR)[0], [])
        events, state = run([a], text, previous=state, now=NOW + 6 * HOUR)
        self.assertEqual(kinds(events), [('critical_offline', 'web1', 'reminder')])
        self.assertEqual(events[0]['duration'], '7 hours')
        self.assertEqual(run([a], text, previous=state, now=NOW + 7 * HOUR)[0], [])

    def test_others_remind_daily(self):
        a = down(1, 'pc1', 25 * HOUR)
        events, state = run([a])
        self.assertEqual(run([a], previous=state, now=NOW + 23 * HOUR)[0], [])
        events, state = run([a], previous=state, now=NOW + 24 * HOUR)
        self.assertEqual(kinds(events), [('offline', 'pc1', 'reminder')])

    def test_back_after_a_reported_outage_only(self):
        events, state = run([down(1, 'pc1', 25 * HOUR), down(2, 'pc2', HOUR)])
        self.assertEqual(sorted(state), ['001'])
        back = [agent(1, 'pc1', keepalive=NOW + HOUR - 10), agent(2, 'pc2', keepalive=NOW + HOUR - 10)]
        events, state = run(back, previous=state, now=NOW + HOUR)
        self.assertEqual(kinds(events), [('back', 'pc1', 'connected')])
        self.assertEqual(events[0]['duration'], '26 hours')
        self.assertEqual(events[0]['was'], 'offline')
        self.assertEqual(state, {})

    def test_back_counts_an_agent_now_on_another_node(self):
        # reported by the worker, failed over to the master: the worker closes it
        _, state = run([down(1, 'pc1', 25 * HOUR, node='worker-1')], node='worker-1', node_type='worker')
        events, _ = run([agent(1, 'pc1', node='master-1')], node='worker-1', node_type='worker', previous=state)
        self.assertEqual(kinds(events), [('back', 'pc1', 'connected')])

    def test_removed_or_ignored_agents_are_dropped_silently(self):
        _, state = run([down(1, 'pc1', 25 * HOUR)])
        self.assertEqual(run([], previous=state, now=NOW + HOUR), ([], {}))
        self.assertEqual(run([down(1, 'pc1', 26 * HOUR)], 'ignore = pc1', previous=state, now=NOW + HOUR),
                         ([], {}))

    def test_a_new_outage_between_two_runs_closes_the_first(self):
        _, state = run([down(1, 'web1', HOUR)], 'critical = web1')
        # back and away again 40 minutes ago
        events, state = run([down(1, 'web1', 40 * 60)], 'critical = web1', previous=state, now=NOW + 2 * HOUR)
        self.assertEqual(kinds(events), [('back', 'web1', 'reconnected and disconnected again'),
                                         ('critical_offline', 'web1', 'new')])

    def test_promoted_to_critical_is_reported_at_once(self):
        a = down(1, 'pc1', 25 * HOUR)
        _, state = run([a])
        events, _ = run([a], 'critical = pc1', previous=state, now=NOW + HOUR)
        self.assertEqual(kinds(events), [('critical_offline', 'pc1', 'new')])

    def test_duplicates_daily(self):
        agents = [down(1, 'r1', 9 * 86400, ip='198.51.100.7'), agent(2, 'r1', ip='198.51.100.7', keepalive=0)]
        events, state = run(agents)
        self.assertIn(('duplicate', 'r1', 'new'), kinds(events))
        self.assertEqual(run(agents, previous=state, now=NOW + 23 * HOUR)[0], [])
        events, _ = run(agents, previous=state, now=NOW + 24 * HOUR)
        self.assertEqual([e['event'] for e in events], ['offline', 'duplicate'])


class TestCheckHealth(unittest.TestCase):
    def test_gap(self):
        self.assertEqual(H.run_checks({}, NOW), [])
        self.assertEqual(H.run_checks({'last_run': NOW - 15 * 60}, NOW), [])
        ev = H.run_checks({'last_run': NOW - 5 * HOUR}, NOW)
        self.assertEqual((ev[0]['event'], ev[0]['hours']), ('gap', 5))

    def test_errors_first_and_every_six_hours(self):
        state = {}
        self.assertEqual(H.error_events(state, 'x', NOW)[0]['change'], 'new')
        self.assertEqual(H.error_events(state, 'x', NOW + HOUR), [])
        ev = H.error_events(state, 'x', NOW + 6 * HOUR)
        self.assertEqual((ev[0]['change'], ev[0]['hours']), ('reminder', 6))

    def test_only_select_reaches_wazuh_db(self):
        self.assertTrue(H.AGENT_QUERY.startswith('global sql SELECT '))
        self.assertNotIn('internal_key', H.AGENT_QUERY)
        self.assertNotIn('*', H.AGENT_QUERY)
        with self.assertRaises(ValueError):
            H.wdb_query('/nonexistent', 'global sql DELETE FROM agent')
        with self.assertRaises(ValueError):
            H.wdb_query('/nonexistent', 'global delete-agent 1')


class DaemonTree:
    """A Wazuh tree and a /proc made of files."""

    def __init__(self, test, five=False):
        self.dir = tempfile.mkdtemp()
        test.addCleanup(shutil.rmtree, self.dir)
        self.wazuh, self.proc = os.path.join(self.dir, 'ossec'), os.path.join(self.dir, 'proc')
        self.prefix = 'wazuh-manager-' if five else 'wazuh-'
        self.pid = 100
        for sub in ('bin', 'etc', 'var/run'):
            os.makedirs(os.path.join(self.wazuh, sub))
        os.makedirs(self.proc)

    def install(self, *names):
        for n in names:
            open(os.path.join(self.wazuh, 'bin', self.prefix + n), 'w').close()

    def process(self, *argv):
        self.pid += 1
        os.makedirs(os.path.join(self.proc, str(self.pid)))
        with open(os.path.join(self.proc, str(self.pid), 'cmdline'), 'wb') as fh:
            fh.write(b''.join(a.encode() + b'\0' for a in argv))
        return self.pid

    def pidfile(self, name, pid):
        open(os.path.join(self.wazuh, 'var', 'run', '%s%s-%d.pid' % (self.prefix, name, pid)), 'w').close()

    def start(self, name):
        full = self.prefix + name
        if name in ('apid', 'clusterd'):
            pid = self.process(os.path.join(self.wazuh, 'framework/python/bin/python3'),
                               os.path.join(self.wazuh, 'api/scripts', full.replace('-', '_') + '.py'))
        else:
            pid = self.process(os.path.join(self.wazuh, 'bin', full))
        self.pidfile(name, pid)
        return pid

    def stopped(self, text='', five=False, clustered=True):
        return sorted(H.stopped_daemons(self.wazuh, H.expected_daemons(self.wazuh, conf(text), five, clustered),
                                        self.proc))


class TestDaemons(unittest.TestCase):
    ALL = ('remoted', 'db', 'modulesd', 'clusterd', 'execd', 'authd', 'apid', 'syscheckd', 'logcollector', 'monitord')

    def tree(self, five=False, but=()):
        t = DaemonTree(self, five)
        t.install('analysisd', 'maild', 'integratord', *self.ALL) if not five else t.install(
            'analysisd', 'remoted', 'db', 'modulesd', 'clusterd', 'authd', 'apid')
        for d in self.ALL:
            if d not in but and os.path.exists(os.path.join(t.wazuh, 'bin', t.prefix + d)):
                t.start(d)
        return t

    def test_all_running(self):
        self.assertEqual(self.tree().stopped(), [])
        self.assertEqual(self.tree(five=True).stopped(five=True), [])

    def test_a_missing_daemon(self):
        self.assertEqual(self.tree(but=('remoted', 'apid')).stopped(), ['apid', 'remoted'])
        self.assertEqual(self.tree(five=True, but=('db',)).stopped(five=True), ['db'])

    def test_a_dead_process_with_its_pid_file(self):
        t = self.tree(but=('modulesd',))
        t.pidfile('modulesd', 99999)
        self.assertEqual(t.stopped(), ['modulesd'])

    def test_a_pid_taken_by_another_program_does_not_count(self):
        t = self.tree(but=('db',))
        t.pidfile('db', t.process('/usr/sbin/cron', '-f'))
        self.assertEqual(t.stopped(), ['db'])

    def test_a_zombie_is_not_running(self):
        t = self.tree(but=('execd',))
        t.pidfile('execd', t.process())
        self.assertEqual(t.stopped(), ['execd'])

    def test_running_without_a_pid_file(self):
        t = self.tree(but=('authd', 'apid'))
        t.process(os.path.join(t.wazuh, 'bin', 'wazuh-authd'))
        t.process(os.path.join(t.wazuh, 'framework/python/bin/python3'), os.path.join(t.wazuh, 'api/scripts/wazuh_apid.py'))
        self.assertEqual(t.stopped(), [])

    def test_a_shell_that_names_the_daemon_is_not_the_daemon(self):
        t = self.tree(but=('remoted',))
        t.process('grep', os.path.join(t.wazuh, 'bin', 'wazuh-remoted'))
        self.assertEqual(t.stopped(), ['remoted'])

    def test_the_child_process_files_are_not_the_daemon(self):
        t = self.tree(but=('clusterd',))
        t.pidfile('clusterd_child_0', t.process('/x/wazuh_clusterd.py'))
        self.assertEqual(t.stopped(), ['clusterd'])

    def test_optional_daemons_only_when_they_died(self):
        t = self.tree()
        self.assertEqual(t.stopped(), [])                  # maild and integratord are switched off
        t.pidfile('integratord', 99999)
        self.assertEqual(t.stopped(), ['integratord'])

    def test_switched_off_on_purpose(self):
        self.assertEqual(self.tree(but=('clusterd',)).stopped(clustered=False), [])
        self.assertEqual(self.tree(but=('apid',)).stopped('ignore_daemons = wazuh-apid, execd'), [])
        t = self.tree(but=('authd',))
        with open(os.path.join(t.wazuh, 'etc', 'ossec.conf'), 'w') as fh:
            fh.write('<ossec_config><auth><disabled>no</disabled></auth>'
                     '<vulnerability-detection><disabled>yes</disabled></vulnerability-detection></ossec_config>')
        self.assertEqual(t.stopped(), ['authd'])
        with open(os.path.join(t.wazuh, 'etc', 'ossec.conf'), 'w') as fh:
            fh.write('<ossec_config><!-- <auth><disabled>no</disabled></auth> --><auth>\n<disabled>yes</disabled>'
                     '</auth></ossec_config>')
        self.assertEqual(t.stopped(), [])

    def test_unknown_name_in_ignore_daemons(self):
        c, warnings = H.parse_conf('ignore_daemons = wazuh-manager-apid, sshd')
        self.assertEqual((c['ignore_daemons'], len(warnings)), (['apid'], 1))
        self.assertIn('sshd', warnings[0])

    def test_analysisd_is_left_to_the_digest(self):
        self.assertNotIn('analysisd', H.expected_daemons(self.tree().wazuh, conf(''), False, True))

    def test_unreadable_processes_never_cry_wolf(self):
        t = self.tree(but=('remoted',))
        shutil.rmtree(t.proc)
        self.assertEqual(t.stopped(), [])

    def test_a_restart_is_not_reported(self):
        t = self.tree(but=('remoted',))
        expected = H.expected_daemons(t.wazuh, conf(''), False, True)
        naps = []
        orig = H.time.sleep
        self.addCleanup(lambda: setattr(H.time, 'sleep', orig))

        def nap(seconds):
            naps.append(seconds)
            if len(naps) == 3:
                t.start('remoted')
        H.time.sleep = nap
        self.assertEqual(H.confirmed_stopped(t.wazuh, expected, proc=t.proc), {})
        self.assertEqual(len(naps), 3)

    def test_a_stopped_daemon_is_confirmed_once(self):
        t = self.tree(but=('remoted',))
        expected = H.expected_daemons(t.wazuh, conf(''), False, True)
        naps = []
        orig = H.time.sleep
        self.addCleanup(lambda: setattr(H.time, 'sleep', orig))
        H.time.sleep = naps.append
        self.assertEqual(H.confirmed_stopped(t.wazuh, expected, proc=t.proc), {'remoted': 'wazuh-remoted'})
        self.assertEqual(sum(naps), H.RECHECK_FOR)
        naps.clear()                                       # known since the last run: no more waiting
        self.assertEqual(list(H.confirmed_stopped(t.wazuh, expected, known={'remoted': {}}, proc=t.proc)), ['remoted'])
        self.assertEqual(naps, [])

    def test_new_reminder_and_back(self):
        c, expected = conf(''), {'remoted': ('wazuh-remoted', False)}
        events, state = H.daemon_events({'remoted': 'wazuh-remoted'}, expected, {}, c, NOW)
        self.assertEqual([(e['event'], e['change'], e['daemon']) for e in events],
                         [('daemon_stopped', 'new', 'wazuh-remoted')])
        self.assertIn('agents', events[0]['impact'])
        events, state = H.daemon_events({'remoted': 'wazuh-remoted'}, expected, state, c, NOW + 900)
        self.assertEqual(events, [])
        events, state = H.daemon_events({'remoted': 'wazuh-remoted'}, expected, state, c, NOW + 24 * HOUR)
        self.assertEqual([(e['change'], e['duration']) for e in events], [('reminder', '24 hours')])
        events, state = H.daemon_events({}, expected, state, c, NOW + 25 * HOUR)
        self.assertEqual([(e['event'], e['duration']) for e in events], [('daemon_back', '25 hours')])
        self.assertEqual(state, {})

    def test_put_on_the_ignore_line_while_down(self):
        events, state = H.daemon_events({}, {}, {'apid': {'since': NOW, 'reported': NOW}}, conf(''), NOW + 900)
        self.assertEqual((events, state), ([], {}))


class TestMain(unittest.TestCase):
    """main() end to end with wazuh-db and the queue replaced."""

    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir)
        for sub in ('etc', 'var'):
            os.makedirs(os.path.join(self.dir, sub))
        with open(os.path.join(self.dir, 'etc', 'ossec.conf'), 'w') as fh:
            fh.write('<ossec_config><cluster><node_name>worker-1</node_name><node_type>worker</node_type>'
                     '<disabled>no</disabled></cluster></ossec_config>\n')
        self.sent, self.queries = [], []
        self.rows = [
            {'id': 0, 'name': 'manager', 'node_name': 'master-1', 'connection_status': 'active',
             'last_keepalive': 253402300799},
            {'id': 2, 'name': 'win1', 'ip': '192.0.2.20', 'register_ip': 'any', 'node_name': 'worker-1',
             'connection_status': 'disconnected', 'last_keepalive': NOW - 40 * HOUR,
             'disconnection_time': NOW - 40 * HOUR + 900, 'date_add': NOW - 100 * 86400},
            {'id': 3, 'name': 'web1', 'ip': '192.0.2.21', 'node_name': 'master-1',
             'connection_status': 'disconnected', 'last_keepalive': NOW - 40 * HOUR},
        ]

        def fake_query(path, query):
            self.queries.append((path, query))
            if self.rows is None:
                raise OSError('wazuh-db: cannot connect')
            return self.rows
        orig_q, orig_s, orig_t = H.wdb_query, H.send, H.time.time
        H.wdb_query = fake_query
        H.send = lambda queue, ev, dry=False: self.sent.append((queue, ev))
        H.time.time = lambda: NOW

        def restore():
            H.wdb_query, H.send, H.time.time = orig_q, orig_s, orig_t
        self.addCleanup(restore)

    def test_worker_run(self):
        self.assertEqual(H.main(['--wazuh-path', self.dir]), 0)
        self.assertEqual(len(self.queries), 1)
        self.assertEqual(self.queries[0][0], os.path.join(self.dir, 'queue', 'db', 'wdb'))
        self.assertEqual([(q, e['event'], e['agent_name'], e['reporter']) for q, e in self.sent],
                         [(os.path.join(self.dir, 'queue', 'sockets', 'queue'), 'offline', 'win1', 'worker-1')])
        self.assertEqual(self.sent[0][1]['agent_id'], '002')
        self.assertEqual(self.sent[0][1]['offline_since'], H.stamp(NOW - 40 * HOUR))
        state = json.load(open(os.path.join(self.dir, 'var', H.STATE_NAME)))
        self.assertEqual((state['last_run'], sorted(state['findings'])), (NOW, ['002']))
        self.assertTrue(os.path.isfile(os.path.join(self.dir, 'etc', 'jt-packs', H.CONF_NAME)))
        # the next run, 15 minutes later: nothing new
        self.sent.clear()
        H.time.time = lambda: NOW + 900
        self.assertEqual(H.main(['--wazuh-path', self.dir]), 0)
        self.assertEqual(self.sent, [])

    def test_wazuh_db_failure_is_reported_and_the_run_counted(self):
        self.rows = None
        self.assertEqual(H.main(['--wazuh-path', self.dir]), 2)
        self.assertEqual([e['event'] for _, e in self.sent], ['error'])
        state = json.load(open(os.path.join(self.dir, 'var', H.STATE_NAME)))
        self.assertEqual(state['last_run'], NOW)
        self.sent.clear()
        H.time.time = lambda: NOW + 900
        H.main(['--wazuh-path', self.dir])
        self.assertEqual(self.sent, [])          # not every 15 minutes

    def test_a_stopped_daemon_is_sent_even_when_wazuh_db_is_the_one(self):
        os.makedirs(os.path.join(self.dir, 'bin'))
        open(os.path.join(self.dir, 'bin', 'wazuh-db'), 'w').close()
        os.makedirs(os.path.join(self.dir, 'var', 'run'))
        orig = H.time.sleep
        self.addCleanup(lambda: setattr(H.time, 'sleep', orig))
        H.time.sleep = lambda seconds: None
        self.rows = None
        self.assertEqual(H.main(['--wazuh-path', self.dir]), 2)
        self.assertEqual([(e['event'], e.get('daemon'), e['reporter']) for _, e in self.sent],
                         [('daemon_stopped', 'wazuh-db', 'worker-1'), ('error', None, 'worker-1')])
        state = json.load(open(os.path.join(self.dir, 'var', H.STATE_NAME)))
        self.assertEqual(list(state['daemons']), ['db'])

    def test_list_and_dry_run_keep_no_state(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            H.main(['--wazuh-path', self.dir, '--dry-run'])
        self.assertFalse(os.path.exists(os.path.join(self.dir, 'etc', 'jt-packs', H.CONF_NAME)))
        with contextlib.redirect_stdout(out):
            H.main(['--wazuh-path', self.dir, '--list'])
        self.assertIn('win1', out.getvalue())
        self.assertEqual(self.sent and [e['event'] for _, e in self.sent], ['offline'])
        self.assertFalse(os.path.exists(os.path.join(self.dir, 'var', H.STATE_NAME)))
        # --list is the first setup step: it leaves the commented settings file to edit and copy
        self.assertTrue(os.path.exists(os.path.join(self.dir, 'etc', 'jt-packs', H.CONF_NAME)))


class TestRulesMatchTheScript(unittest.TestCase):
    def setUp(self):
        with open(os.path.join(PACK, 'rules', 'zz-134100-jt_wazuh_health_rules.xml'), encoding='utf-8') as fh:
            self.rules = ET.fromstring('<r>' + fh.read() + '</r>')

    def test_every_event_has_a_rule(self):
        src = open(os.path.join(PACK, 'scripts', 'jt-wazuh-health.py'), encoding='utf-8').read()
        emitted = set(re.findall(r"event='(\w+)'", src)) | set(re.findall(r"'event': '(\w+)'", src))
        matched = set()
        for rule in self.rules.iter('rule'):
            for f in rule.iter('field'):
                if f.get('name') == 'jt_wazuh_health.event':
                    m = re.fullmatch(r'\^(\w+)\$', f.text)
                    if m:
                        matched.add(m.group(1))
        self.assertEqual(emitted, matched)

    def test_agent_descriptions_start_with_the_agent_name(self):
        for rule in self.rules.iter('rule'):
            rid = int(rule.get('id'))
            desc = rule.find('description').text
            if 134101 <= rid <= 134107:
                self.assertTrue(desc.startswith('$(jt_wazuh_health.agent_name): '), rid)
            for var in re.findall(r'\$\(jt_wazuh_health\.(\w+)\)', desc):
                self.assertIn(var, {'daemon', 'impact', 'noticed', 'agent_name', 'agent_id', 'duration', 'offline_since', 'status', 'node',
                                    'registered', 'count', 'statuses', 'reporter', 'detail', 'last_run'}, rid)

    def test_critical_rules_are_mailed(self):
        mailed = {r.get('id') for r in self.rules.iter('rule')
                  if any(o.text == 'alert_by_email' for o in r.iter('options'))}
        self.assertEqual(mailed, {'134101', '134102', '134112', '134113'})


if __name__ == '__main__':
    unittest.main()
