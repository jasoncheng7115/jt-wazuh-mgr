"""jt-zimbra on Wazuh 5.x (beta): the 5.x branch of jt-zimbra-baseline-check.py, offline.

On a 5.x manager the script reads the Zimbra packages from the indexer inventory (cluster wide,
master only), addresses and states from the wazuh-db agent table, and hands its events to the engine
through jt5.py; the list, the comparison, the state file and the events stay those of 4.x
(tests/test_zimbra_baseline.py). jt5 is replaced by a fake built from the shapes seen on the 5.0.0 GA
test machine (wazuh-states-inventory-packages documents, the wazuh-db agent table).
"""

import importlib.util
import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stdout, redirect_stderr

sys.dont_write_bytecode = True      # no __pycache__ inside the shipped pack

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PACK = os.path.join(ROOT, 'packs', 'jt-zimbra')
SCRIPT = os.path.join(PACK, 'scripts', 'jt-zimbra-baseline-check.py')

_spec = importlib.util.spec_from_file_location('jt_zimbra_baseline_v5', SCRIPT)
zb = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(zb)


def package_doc(aid, agent, name, version, typ='deb'):
    """A wazuh-states-inventory-packages document as the 5.0 GA indexer stores it."""
    return {'package': {'installed': '2026-12-11T00:35:10.000Z', 'description': '', 'source': None, 'priority': None,
                        'type': typ, 'version': version, 'path': None, 'size': 1, 'vendor': 'Synacor', 'name': name,
                        'multiarch': None, 'category': 'Unspecified', 'architecture': 'amd64'},
            'checksum': {'hash': {'sha1': '0' * 40}},
            'wazuh': {'cluster': {'name': 'wazuh'},
                      'agent': {'host': {'hostname': agent, 'os': {'name': 'Ubuntu', 'type': 'linux', 'version': '22.04',
                                                                    'platform': 'ubuntu'}, 'architecture': 'x86_64'},
                                'name': agent, 'groups': ['default'], 'id': aid, 'version': 'v5.0.0'}},
            'state': {'document_version': 1, 'modified_at': '2026-12-16T17:13:24.086Z'}}


AGENT_ROWS = [
    {'id': 17, 'name': 'zcs1', 'ip': '192.0.2.17', 'connection_status': 'active'},
    {'id': 18, 'name': 'zcs2', 'ip': '192.0.2.18', 'connection_status': 'disconnected'},
    {'id': 19, 'name': 'zcs3', 'ip': 'any', 'connection_status': 'never_connected'},
]

DOCS = [
    package_doc('017', 'zcs1', 'zimbra-core', '10.1.20.GA.10120.UBUNTU22.64'),
    package_doc('017', 'zcs1', 'zimbra-store', '10.1.20.GA.10120.UBUNTU22.64'),
    package_doc('017', 'zcs1', 'zimbra-jetty-distribution', '9.4.57.1-1.u22'),     # third party: ignored
    package_doc('018', 'zcs2', 'zimbra-core', '10.1.20.GA.10120.UBUNTU22.64'),
    package_doc('018', 'zcs2', 'zimbra-mbox-webclient-war', '10.1.21.1789476131-1.u22'),
    package_doc('019', 'zcs3', 'zimbra-core', '10.1.21.GA.10121.UBUNTU22.64'),     # never connected
    package_doc('020', 'gone1', 'zimbra-core', '9.0.0.GA.4178.UBUNTU20.64'),       # not in the table any more
]

LIST = ['jt-zimbra-release/10.1.20:legit',
        '/opt/zimbra/jetty_base/webapps/zimbra/WEB-INF/lib/zm-taglib-10.1.20.1789476131.jar:legit',
        '/opt/zimbra/jetty_base/webapps/zimbra/public/login.jsp:legit']


class FakeJt5:
    """jt5.py's surface the script uses."""

    def __init__(self, master=True, docs=DOCS, rows=AGENT_ROWS, indexer_error=None, agents_error=None, emit_ok=True):
        self.master, self.docs, self.rows = master, docs, rows
        self.indexer_error, self.agents_error, self.emit_ok = indexer_error, agents_error, emit_ok
        self.emitted, self.queries = [], []

    def is_master(self):
        return self.master

    def agents(self):
        if self.agents_error:
            raise RuntimeError(self.agents_error)
        return list(self.rows)

    def Indexer(self):
        if self.indexer_error:
            raise RuntimeError(self.indexer_error)
        return object()

    def inventory(self, ix, kind, query=None, source=None, limit=None):
        self.queries.append((kind, query, source))
        for d in self.docs:
            yield d

    def emit_many(self, location, messages, queue='1', agent_name=None, sock=None):
        messages = list(messages)
        if self.emit_ok:
            self.emitted.append((location, messages))
            return True, ''
        return False, 'engine answered 503: busy'

    def events(self):
        return [json.loads(m)['jt_zimbra_baseline'] for _loc, ms in self.emitted for m in ms]


class Tree:
    """A temporary 5.x manager tree (the engine binary marks it) with the list and a state file."""

    def __init__(self, lines=LIST, state=None):
        self.dir = tempfile.TemporaryDirectory()
        for d in ('bin', 'var', os.path.join('etc', 'lists')):
            os.makedirs(os.path.join(self.dir.name, d))
        open(os.path.join(self.dir.name, 'bin', 'wazuh-manager-analysisd'), 'w').close()
        if lines is not None:
            self.write_list(lines)
        if state is not None:
            with open(self.state_path, 'w') as fh:
                json.dump(state, fh)

    def write_list(self, lines):
        with open(os.path.join(self.dir.name, 'etc', 'lists', 'zimbra-webfiles'), 'w') as fh:
            fh.write('\n'.join(lines) + '\n')

    @property
    def path(self):
        return self.dir.name

    @property
    def state_path(self):
        return os.path.join(self.dir.name, 'var', 'jt-zimbra-baseline.state')

    def state(self):
        with open(self.state_path) as fh:
            return json.load(fh)

    def close(self):
        self.dir.cleanup()


def run(fake, tree, *extra):
    """main() on a 5.x tree with the fake jt5; returns (rc, stdout)."""
    orig = zb.load_jt5
    zb.load_jt5 = lambda: fake
    out = io.StringIO()
    try:
        with redirect_stdout(out), redirect_stderr(io.StringIO()):
            rc = zb.main(['--wazuh-path', tree.path] + list(extra))
    finally:
        zb.load_jt5 = orig
    return rc, out.getvalue()


class Detection(unittest.TestCase):
    def test_5x_tree_is_recognised(self):
        t = Tree()
        try:
            self.assertTrue(zb.is_5x(t.path))
        finally:
            t.close()
        with tempfile.TemporaryDirectory() as d:
            self.assertFalse(zb.is_5x(d))      # a 4.x tree (/var/ossec) has no wazuh-manager-analysisd

    def test_4x_tree_never_loads_jt5(self):
        called = []
        orig_load, orig_inv = zb.load_jt5, zb.inventory
        zb.load_jt5 = lambda: called.append('jt5')
        zb.inventory = lambda wdb, node: (_ for _ in ()).throw(OSError('no wazuh-db here'))
        try:
            with tempfile.TemporaryDirectory() as d, redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                rc = zb.main(['--wazuh-path', d, '--dry-run'])
        finally:
            zb.load_jt5, zb.inventory = orig_load, orig_inv
        self.assertEqual(rc, 2)
        self.assertEqual(called, [])

    def test_the_shared_helper_is_found_in_the_repository(self):
        jt5 = zb.load_jt5()
        for name in ('is_master', 'agents', 'Indexer', 'inventory', 'emit_many'):
            self.assertTrue(callable(getattr(jt5, name)), name)

    def test_the_5x_script_is_declared(self):
        with open(os.path.join(PACK, 'v5', 'manager.yml'), encoding='utf-8') as fh:
            text = fh.read()
        self.assertIn('- jt-zimbra-baseline-check.py', text)


class Inventory(unittest.TestCase):
    def test_documents_become_the_4x_inventory_shape(self):
        fake = FakeJt5()
        inv = zb.inventory5(fake, object())
        self.assertEqual(sorted(inv), ['017', '018', '020'])     # 019 never connected
        z1 = inv['017']
        self.assertEqual((z1['name'], z1['ip'], z1['status']), ('zcs1', '192.0.2.17', 'active'))
        self.assertEqual(len(z1['packages']), 3)
        self.assertEqual((inv['020']['name'], inv['020']['ip']), ('gone1', 'any'))
        kind, query, source = fake.queries[0]
        self.assertEqual(kind, 'packages')
        self.assertEqual(query, {'prefix': {'package.name': 'zimbra-'}})
        self.assertIn('wazuh.agent.id', source)

    def test_releases_from_the_5x_inventory(self):
        inv = zb.inventory5(FakeJt5(), object())
        self.assertEqual(zb.server_release(inv['017']['packages'])[0], (10, 1, 20))
        release, pkgs = zb.server_release(inv['018']['packages'])
        self.assertEqual(release, (10, 1, 21))                # the patched web package wins
        self.assertEqual(pkgs, ['zimbra-mbox-webclient-war 10.1.21.1789476131-1.u22'])

    def test_agent_table_unreadable_still_reports(self):
        inv = zb.inventory5(FakeJt5(agents_error='wazuh-db: err'), object())
        self.assertIn('019', inv)              # no table: connection state unknown, the inventory counts
        self.assertEqual(inv['017']['ip'], 'any')

    def test_documents_without_an_agent_id_are_skipped(self):
        doc = package_doc('017', 'zcs1', 'zimbra-core', '10.1.20.GA')
        doc['wazuh']['agent'].pop('id')
        self.assertEqual(zb.inventory5(FakeJt5(docs=[doc]), object()), {})


class Run(unittest.TestCase):
    def setUp(self):
        self.tree = Tree()

    def tearDown(self):
        self.tree.close()

    def test_worker_exits_quietly(self):
        fake = FakeJt5(master=False)
        rc, _ = run(fake, self.tree)
        self.assertEqual((rc, fake.emitted, fake.queries), (0, [], []))
        self.assertFalse(os.path.exists(self.tree.state_path))

    def test_events_go_to_the_engine_as_the_4x_queue_lines(self):
        fake = FakeJt5()
        rc, _ = run(fake, self.tree)
        self.assertEqual(rc, 0)
        self.assertEqual(len(fake.emitted), 1)       # one run, one request
        location, messages = fake.emitted[0]
        self.assertEqual(location, 'jt-zimbra-baseline')
        events = [json.loads(m)['jt_zimbra_baseline'] for m in messages]
        by = {e['agent_id']: e for e in events}
        self.assertEqual(sorted(by), ['017', '018', '020'])
        self.assertEqual((by['020']['status'], by['020']['release'], by['020']['agent_ip']), ('stale', '9.0.0', 'any'))
        self.assertEqual((by['017']['status'], by['017']['change']), ('covered', 'new'))
        self.assertEqual((by['018']['status'], by['018']['release'], by['018']['agent_ip']),
                         ('stale', '10.1.21', '192.0.2.18'))
        self.assertEqual(by['018']['covered'], '10.1.20')
        self.assertEqual(by['018']['covered_from'], 'markers')
        for m, e in zip(messages, events):
            self.assertEqual(m, json.dumps({'jt_zimbra_baseline': e}, sort_keys=True, separators=(',', ':')))
        self.assertEqual(sorted(self.tree.state()['servers']), ['017', '018', '020'])

    def test_second_run_is_quiet(self):
        run(FakeJt5(), self.tree)
        fake = FakeJt5()
        rc, _ = run(fake, self.tree)
        self.assertEqual(rc, 0)
        self.assertEqual(fake.emitted, [])       # nothing changed: nothing is sent

    def test_regenerating_the_list_reports_fixed(self):
        run(FakeJt5(), self.tree)
        self.tree.write_list(LIST + ['jt-zimbra-release/10.1.21:legit'])
        fake = FakeJt5()
        run(fake, self.tree)
        events = fake.events()
        self.assertEqual([(e['agent_id'], e['status'], e['change']) for e in events], [('018', 'covered', 'fixed')])

    def test_dry_run_prints_and_saves_nothing(self):
        fake = FakeJt5()
        rc, out = run(fake, self.tree, '--dry-run')
        self.assertEqual(rc, 0)
        self.assertEqual(fake.emitted, [])
        self.assertTrue(out.startswith('1:jt-zimbra-baseline:{"jt_zimbra_baseline":'))
        self.assertFalse(os.path.exists(self.tree.state_path))

    def test_list(self):
        fake = FakeJt5()
        rc, out = run(fake, self.tree, '--list')
        self.assertEqual(rc, 0)
        self.assertIn('covers 10.1.20 (from markers)', out)
        self.assertIn('zcs2', out)
        self.assertIn('10.1.21', out)
        self.assertEqual(fake.emitted, [])

    def test_indexer_unreadable_is_reported_as_the_4x_inventory_failure(self):
        fake = FakeJt5(indexer_error='HTTP Error 401: Unauthorized')
        rc, _ = run(fake, self.tree)
        self.assertEqual(rc, 2)
        ev = fake.events()[0]
        self.assertEqual((ev['event'], ev['state']), ('status', 'wdb_error'))
        self.assertTrue(ev['detail'].startswith('indexer: '))
        self.assertIn('401', ev['detail'])

    def test_missing_list_is_reported_once_a_day(self):
        tree = Tree(lines=None)
        try:
            fake = FakeJt5()
            rc, _ = run(fake, tree)
            self.assertEqual(rc, 1)
            ev = fake.events()[0]
            self.assertEqual((ev['state'], ev['servers']), ('list_error', 'gone1,zcs1,zcs2'))
            self.assertIn('FileNotFoundError', ev['detail'])
            fake = FakeJt5()
            run(fake, tree)
            self.assertEqual(fake.emitted, [])                       # the same day: quiet
            tree.write_list(LIST)
            fake = FakeJt5()
            run(fake, tree)
            self.assertEqual(fake.events()[0]['state'], 'list_ok')
        finally:
            tree.close()

    def test_engine_refusing_keeps_the_old_state(self):
        fake = FakeJt5(emit_ok=False)
        rc, _ = run(fake, self.tree)
        self.assertEqual(rc, 2)
        self.assertFalse(os.path.exists(self.tree.state_path))     # next run reports the same servers again
        fake = FakeJt5()
        run(fake, self.tree)
        self.assertEqual(len(fake.events()), 3)

    def test_no_zimbra_anywhere(self):
        fake = FakeJt5(docs=[])
        rc, _ = run(fake, self.tree)
        self.assertEqual((rc, fake.emitted), (0, []))


class Cases(unittest.TestCase):
    """cases.json replays lines exactly as the 5.x script writes them (taken from a run on the GA box)."""

    def test_5x_lines_are_in_the_case_file(self):
        with open(os.path.join(PACK, 'v5', 'cases.json'), encoding='utf-8') as fh:
            cases = json.load(fh)
        five = [c for c in cases if '5.x script' in (c.get('note') or '')]
        self.assertGreaterEqual(len(five), 3)
        for c in five:
            self.assertEqual(c['location'], 'jt-zimbra-baseline')
            ev = json.loads(c['event'])['jt_zimbra_baseline']
            # the exact body the script builds
            self.assertEqual(c['event'], zb.body(ev))


if __name__ == '__main__':
    unittest.main()
