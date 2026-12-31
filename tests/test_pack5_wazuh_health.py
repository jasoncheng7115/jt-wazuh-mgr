"""jt-wazuh-health on Wazuh 5.x (beta): the script's 5.x branch without any Wazuh. jt5 (wazuh-db's
agent table and the engine ingest socket) is replaced by a fake built from the rows a 5.0.0 GA
manager returns (no node_name, no register_ip, id 0 not listed)."""

import contextlib
import importlib.util
import io
import json
import os
import re
import shutil
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PACK = os.path.join(ROOT, 'packs', 'jt-wazuh-health')
_spec = importlib.util.spec_from_file_location('jt_wazuh_health_v5', os.path.join(PACK, 'scripts', 'jt-wazuh-health.py'))
H = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(H)

NOW = 1797760000
HOUR = 3600


def row(i, name, status='active', keepalive=None, disconnected=0, added=NOW - 30 * 86400, ip='192.0.2.10'):
    """One row of jt5.agents() as 5.0.0 GA answers (AGENT_COLUMNS of jt5.py)."""
    if keepalive is None:
        keepalive = NOW - 20 if status == 'active' else 0
    return {'id': i, 'name': name, 'ip': ip, 'os_name': 'Amazon Linux', 'os_version': '2023',
            'os_platform': 'amzn', 'version': 'v5.0.0', 'date_add': added, 'last_keepalive': keepalive,
            'connection_status': status, 'disconnection_time': disconnected, 'group': 'default'}


class FakeJt5:
    def __init__(self, rows, master=True, node='manager', emit_ok=True):
        self.rows, self.master, self.node, self.emit_ok = rows, master, node, emit_ok
        self.emitted, self.agent_calls = [], 0

    def is_master(self):
        return self.master

    def node_name(self):
        return self.node

    def agents(self):
        self.agent_calls += 1
        if self.rows is None:
            raise RuntimeError('wazuh-db: cannot connect')
        return self.rows

    def emit_many(self, location, messages, **kw):
        messages = list(messages)
        if not self.emit_ok:
            return False, 'engine answered 503: busy'
        self.emitted.append((location, messages))
        return True, ''


class Base(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir)
        for sub in ('bin', 'etc', 'var'):
            os.makedirs(os.path.join(self.dir, sub))
        open(os.path.join(self.dir, 'bin', 'wazuh-manager-analysisd'), 'w').close()
        self.fake = FakeJt5([
            row(1, 'jt-ga-agent1'),
            row(2, 'win1', 'disconnected', keepalive=NOW - 40 * HOUR, disconnected=NOW - 40 * HOUR + 900,
                ip='192.0.2.20'),
            row(3, 'web1', 'disconnected', keepalive=NOW - 2 * HOUR, disconnected=NOW - 2 * HOUR + 900),
            row(4, 'lab1', 'never_connected', ip='any', added=NOW - 50 * HOUR),
            row(5, 'router1', 'active'),
            row(6, 'router1', 'disconnected', keepalive=NOW - 3 * HOUR, disconnected=NOW - 3 * HOUR + 600),
        ])
        orig_l, orig_t, orig_s, orig_q = H.load_jt5, H.time.time, H.send, H.wdb_query
        H.load_jt5 = lambda: self.fake
        H.time.time = lambda: NOW

        def no_4x(*a, **k):
            raise AssertionError('the 4.x queue or wazuh-db was used on a 5.x tree')
        H.send, H.wdb_query = no_4x, no_4x

        def restore():
            H.load_jt5, H.time.time, H.send, H.wdb_query = orig_l, orig_t, orig_s, orig_q
        self.addCleanup(restore)

    def conf(self, text):
        os.makedirs(os.path.join(self.dir, 'etc', 'jt-packs'), exist_ok=True)
        with open(os.path.join(self.dir, 'etc', 'jt-packs', H.CONF_NAME), 'w') as fh:
            fh.write(text)

    def bodies(self):
        return [json.loads(m)['jt_wazuh_health'] for _, msgs in self.fake.emitted for m in msgs]


class TestDetect(unittest.TestCase):
    def test_5x_tree_is_found_by_the_engine_binary(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        self.assertFalse(H.is_5x(d))
        os.makedirs(os.path.join(d, 'bin'))
        open(os.path.join(d, 'bin', 'wazuh-manager-analysisd'), 'w').close()
        self.assertTrue(H.is_5x(d))

    def test_jt5_is_found_in_the_source_tree(self):
        jt5 = H.load_jt5()
        for name in ('agents', 'emit_many', 'is_master', 'node_name'):
            self.assertTrue(callable(getattr(jt5, name)), name)

    def test_5x_rows_take_the_4x_shape(self):
        a = H.agent_rows([row(7, 'db1', 'disconnected', keepalive=NOW - 100, disconnected=NOW - 50, ip='')])[0]
        self.assertEqual(a, {'id': '007', 'name': 'db1', 'ip': '', 'node': '', 'status': 'disconnected',
                             'keepalive': NOW - 100, 'disconnected': NOW - 50, 'added': NOW - 30 * 86400,
                             'version': 'v5.0.0'})

    def test_a_4x_tree_never_loads_jt5(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        os.makedirs(os.path.join(d, 'var'))
        orig = (H.load_jt5, H.wdb_query, H.send)

        def boom():
            raise AssertionError('jt5 loaded on 4.x')
        H.load_jt5, H.wdb_query = boom, lambda path, q: []
        H.send = lambda *a, **k: None
        try:
            self.assertEqual(H.main(['--wazuh-path', d]), 0)
        finally:
            H.load_jt5, H.wdb_query, H.send = orig


class TestMaster(Base):
    def test_master_judges_every_agent_and_emits_once(self):
        self.conf('critical = web1\n')
        self.assertEqual(H.main(['--wazuh-path', self.dir]), 0)
        self.assertEqual(len(self.fake.emitted), 1)                 # one request per run
        self.assertEqual(self.fake.emitted[0][0], 'jt-wazuh-health')
        got = sorted((b['event'], b.get('agent_name'), b['change']) for b in self.bodies())
        self.assertEqual(got, [('critical_offline', 'web1', 'new'), ('duplicate', 'router1', 'new'),
                               ('never_connected', 'lab1', 'new'), ('offline', 'win1', 'new')])
        for b in self.bodies():
            self.assertEqual(b['reporter'], 'manager')
            if 'node' in b:
                self.assertEqual(b['node'], '-')                    # 5.x has no node column
        win1 = [b for b in self.bodies() if b.get('agent_name') == 'win1'][0]
        self.assertEqual((win1['agent_id'], win1['agent_ip'], win1['status']), ('002', '192.0.2.20', 'disconnected'))
        lab1 = [b for b in self.bodies() if b.get('agent_name') == 'lab1'][0]
        self.assertEqual(lab1['agent_ip'], 'any')       # sent as the table has it; the decoder keeps addresses only
        state = json.load(open(os.path.join(self.dir, 'var', H.STATE_NAME)))
        self.assertEqual(state['last_run'], NOW)
        self.assertEqual(sorted(state['findings']), ['002', '003', '004', 'dup:router1'])
        # 15 minutes later: nothing new, and an empty run sends nothing
        self.fake.emitted.clear()
        H.time.time = lambda: NOW + 900
        self.assertEqual(H.main(['--wazuh-path', self.dir]), 0)
        self.assertEqual(self.bodies(), [])

    def test_back_after_an_outage(self):
        self.conf('critical = web1\n')
        H.main(['--wazuh-path', self.dir])
        self.fake.rows[2] = row(3, 'web1', 'active', keepalive=NOW + 3000)
        self.fake.emitted.clear()
        H.time.time = lambda: NOW + 3600
        H.main(['--wazuh-path', self.dir])
        back = [b for b in self.bodies() if b['event'] == 'back']
        self.assertEqual([(b['agent_name'], b['change'], b['was']) for b in back],
                         [('web1', 'connected', 'critical_offline')])

    def test_every_emitted_line_is_one_ndjson_event(self):
        self.conf('critical = web1\n')
        H.main(['--wazuh-path', self.dir])
        for m in self.fake.emitted[0][1]:
            self.assertNotIn('\n', m)
            self.assertTrue(m.startswith('{"jt_wazuh_health":{'))


class TestWorkerAndFailures(Base):
    def test_worker_judges_no_agent(self):
        self.fake.master = False
        self.assertEqual(H.main(['--wazuh-path', self.dir]), 0)
        self.assertEqual((self.fake.agent_calls, [m for _, m in self.fake.emitted if m]), (0, []))

    def test_worker_reports_its_own_daemons(self):
        self.fake.master, self.fake.node = False, 'worker-1'
        open(os.path.join(self.dir, 'bin', 'wazuh-manager-remoted'), 'w').close()
        os.makedirs(os.path.join(self.dir, 'var', 'run'))
        orig = H.time.sleep
        self.addCleanup(lambda: setattr(H.time, 'sleep', orig))
        H.time.sleep = lambda seconds: None
        self.assertEqual(H.main(['--wazuh-path', self.dir]), 0)
        sent = [json.loads(m)['jt_wazuh_health'] for _, ms in self.fake.emitted for m in ms]
        self.assertEqual([(e['event'], e['daemon'], e['reporter']) for e in sent],
                         [('daemon_stopped', 'wazuh-manager-remoted', 'worker-1')])
        self.assertEqual(self.fake.agent_calls, 0)

    def test_engine_refusal_keeps_the_state_so_the_next_run_sends_again(self):
        self.fake.emit_ok = False
        self.assertEqual(H.main(['--wazuh-path', self.dir]), 2)
        self.assertFalse(os.path.exists(os.path.join(self.dir, 'var', H.STATE_NAME)))
        self.fake.emit_ok = True
        self.assertEqual(H.main(['--wazuh-path', self.dir]), 0)
        self.assertTrue(self.bodies())

    def test_wazuh_db_failure_is_reported(self):
        self.fake.rows = None
        self.assertEqual(H.main(['--wazuh-path', self.dir]), 2)
        self.assertEqual([(b['event'], b['reporter']) for b in self.bodies()], [('error', 'manager')])
        self.assertIn('wazuh-db: cannot connect', self.bodies()[0]['detail'])

    def test_dry_run_prints_and_list_names_the_5x_master(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(H.main(['--wazuh-path', self.dir, '--dry-run']), 0)
        lines = [l for l in out.getvalue().splitlines() if l]
        self.assertTrue(lines and all(l.startswith('1:jt-wazuh-health:{"jt_wazuh_health":') for l in lines))
        self.assertEqual(self.fake.emitted, [])
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(H.main(['--wazuh-path', self.dir, '--list']), 0)
        self.assertIn('node manager (5.x master) judges 6 of 6 agents', out.getvalue())
        self.assertFalse(os.path.exists(os.path.join(self.dir, 'var', H.STATE_NAME)))


class TestV5Content(unittest.TestCase):
    """The 5.x decoder knows every event the script sends; every case line is a 5.x script line."""

    def test_decoder_maps_every_event(self):
        src = open(os.path.join(PACK, 'scripts', 'jt-wazuh-health.py'), encoding='utf-8').read()
        emitted = set(re.findall(r"event='(\w+)'", src)) | set(re.findall(r"'event': '(\w+)'", src))
        dec = open(os.path.join(PACK, 'v5', 'decoders', '10-jt-wazuh-health.yml'), encoding='utf-8').read()
        mapped = set(re.findall(r"\$_wh\.e == '(\w+)'\"\n", dec))
        self.assertEqual(emitted, mapped)

    def test_manager_yml_lists_the_script(self):
        text = open(os.path.join(PACK, 'v5', 'manager.yml'), encoding='utf-8').read()
        self.assertIn('- jt-wazuh-health.py', text)

    def test_cases_cover_every_rule(self):
        cases = json.load(open(os.path.join(PACK, 'v5', 'cases.json'), encoding='utf-8'))
        rules = open(os.path.join(PACK, 'v5', 'rules', 'jt-wazuh-health.yml'), encoding='utf-8').read()
        ported = set(re.findall(r'jt\.rule\.(\d+),', rules))
        tested = {r for c in cases for r in c.get('rules', [])}
        self.assertEqual(ported, tested)
        for c in cases:
            if c.get('location') == 'jt-wazuh-health' and c.get('from5x'):
                self.assertIn('"reporter":"manager"', c['event'])
