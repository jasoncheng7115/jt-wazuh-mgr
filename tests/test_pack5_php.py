"""jt-php on Wazuh 5.x (beta): the 5.x branch of jt-php-versions.py, offline.

On a 5.x manager the script reads the package inventory from the indexer (cluster wide, master only),
the agent table from wazuh-db and hands its events to the engine through jt5.py; the comparison with
php.net, the state file and the events stay those of 4.x (tests/test_php_pack.py). jt5 is replaced by
a fake built from the shapes seen on the 5.0.0 GA test machine (wazuh-states-inventory-packages
documents, the wazuh-db agent table).
"""

import importlib.util
import io
import json
import os
import sys
import tempfile
import time
import unittest
from contextlib import redirect_stdout, redirect_stderr

sys.dont_write_bytecode = True      # no __pycache__ inside the shipped pack

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(ROOT, 'packs', 'jt-php', 'scripts', 'jt-php-versions.py')

_spec = importlib.util.spec_from_file_location('jt_php_versions_v5', SCRIPT)
jp = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(jp)


def package_doc(aid, agent, name, version, typ='deb', platform='ubuntu'):
    """A wazuh-states-inventory-packages document as the 5.0 GA indexer stores it."""
    return {'package': {'installed': '2026-12-11T00:35:10.000Z', 'description': '', 'source': None, 'priority': None,
                        'type': typ, 'version': version, 'path': None, 'size': 1, 'vendor': 'x', 'name': name,
                        'multiarch': None, 'category': 'Unspecified', 'architecture': 'x86_64'},
            'checksum': {'hash': {'sha1': '0' * 40}},
            'wazuh': {'cluster': {'name': 'wazuh'},
                      'agent': {'host': {'hostname': agent, 'os': {'name': 'x', 'type': 'linux', 'version': '1',
                                                                    'platform': platform}, 'architecture': 'x86_64'},
                                'name': agent, 'groups': ['default'], 'id': aid, 'version': 'v5.0.0'}},
            'state': {'document_version': 1, 'modified_at': '2026-12-16T17:13:24.086Z'}}


AGENT_ROWS = [
    {'id': 5, 'name': 'web1', 'ip': '192.0.2.5', 'os_platform': 'ubuntu', 'connection_status': 'active'},
    {'id': 6, 'name': 'mac1', 'ip': '192.0.2.6', 'os_platform': 'darwin', 'connection_status': 'disconnected'},
    {'id': 9, 'name': 'new1', 'ip': 'any', 'os_platform': '', 'connection_status': 'never_connected'},
]

DOCS = [
    package_doc('005', 'web1', 'php8.2-fpm', '8.2.29-1+0~20250703.1+debian12~1.gbp1'),
    package_doc('005', 'web1', 'php8.2-mysql', '8.2.29-1+0~20250703.1+debian12~1.gbp1'),     # an extension
    package_doc('005', 'web1', 'libapache2-mod-php8.2', '8.2.29-1+0~20250703.1+debian12~1.gbp1'),
    package_doc('006', 'mac1', 'php', '8.2.29', typ='brew', platform='darwin'),
    package_doc('009', 'new1', 'php-cli', '8.3.1', typ='rpm', platform='rhel'),
    package_doc('007', 'gone1', 'php', '8.1.2-1ubuntu2.20'),     # not in the agent table any more
]

NOW = int(time.time())
RELEASES = {
    'active': {'8.2': '8.2.35', '8.3': '8.3.36', '8.4': '8.4.27'},
    'branches': {'8.2': {'8.2.35': ['security'], '8.2.34': ['security'], '8.2.29': ['security']},
                 '8.1': {'8.1.34': ['security']}, '8.3': {'8.3.36': ['security']}, '8.4': {'8.4.27': ['security']}},
    'fetched': NOW,
}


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


class Tree:
    """A temporary 5.x manager tree (the engine binary marks it) with a state file."""

    def __init__(self, state=None):
        self.dir = tempfile.TemporaryDirectory()
        os.makedirs(os.path.join(self.dir.name, 'bin'))
        os.makedirs(os.path.join(self.dir.name, 'var'))
        open(os.path.join(self.dir.name, 'bin', 'wazuh-manager-analysisd'), 'w').close()
        if state is not None:
            with open(self.state_path, 'w') as fh:
                json.dump(state, fh)

    @property
    def path(self):
        return self.dir.name

    @property
    def state_path(self):
        return os.path.join(self.dir.name, 'var', 'jt-php.state')

    def state(self):
        with open(self.state_path) as fh:
            return json.load(fh)

    def close(self):
        self.dir.cleanup()


def run(fake, tree, *extra):
    """main() on a 5.x tree with the fake jt5; returns (rc, stdout)."""
    orig = jp.load_jt5
    jp.load_jt5 = lambda: fake
    out = io.StringIO()
    try:
        with redirect_stdout(out), redirect_stderr(io.StringIO()):
            rc = jp.main(['--wazuh-path', tree.path] + list(extra))
    finally:
        jp.load_jt5 = orig
    return rc, out.getvalue()


class Detection(unittest.TestCase):
    def test_5x_tree_is_recognised(self):
        t = Tree()
        try:
            self.assertTrue(jp.is_5x(t.path))
        finally:
            t.close()
        with tempfile.TemporaryDirectory() as d:
            self.assertFalse(jp.is_5x(d))      # a 4.x tree (/var/ossec) has no wazuh-manager-analysisd

    def test_4x_tree_never_loads_jt5(self):
        called = []
        orig_load, orig_inv = jp.load_jt5, jp.inventory
        jp.load_jt5 = lambda: called.append('jt5')
        jp.inventory = lambda wdb, node: (_ for _ in ()).throw(OSError('no wazuh-db here'))
        try:
            with tempfile.TemporaryDirectory() as d, redirect_stderr(io.StringIO()):
                rc = jp.main(['--wazuh-path', d, '--dry-run'])
        finally:
            jp.load_jt5, jp.inventory = orig_load, orig_inv
        self.assertEqual(rc, 2)
        self.assertEqual(called, [])

    def test_the_shared_helper_is_found_in_the_repository(self):
        jt5 = jp.load_jt5()
        for name in ('is_master', 'agents', 'Indexer', 'inventory', 'emit_many'):
            self.assertTrue(callable(getattr(jt5, name)), name)


class Inventory(unittest.TestCase):
    def test_documents_become_the_4x_inventory_shape(self):
        fake = FakeJt5()
        inv = jp.inventory5(fake, object())
        self.assertEqual(sorted(inv), ['005', '006', '007'])     # 009 never connected
        web = inv['005']
        self.assertEqual((web['name'], web['ip'], web['status'], web['platform']), ('web1', '192.0.2.5', 'active', 'ubuntu'))
        self.assertEqual(sorted(p['name'] for p in web['packages']), ['libapache2-mod-php8.2', 'php8.2-fpm'])
        self.assertEqual(web['packages'][0]['format'], 'deb')
        self.assertEqual(inv['006']['platform'], 'darwin')
        self.assertEqual((inv['007']['name'], inv['007']['ip']), ('gone1', 'any'))
        kind, query, source = fake.queries[0]
        self.assertEqual(kind, 'packages')
        self.assertIn('package.name', json.dumps(query))
        self.assertIn('wazuh.agent.id', source)

    def test_findings_from_the_5x_inventory(self):
        found = jp.findings(jp.inventory5(FakeJt5(), object()))
        web = found['005|8.2|upstream']
        self.assertEqual((web['sapi'], web['packager'], web['installed']), ('web', 'deb.sury.org', '8.2.29'))
        self.assertEqual(found['006|8.2|upstream']['sapi'], 'desktop')       # macOS: platform darwin
        self.assertEqual(found['007|8.1|distro']['kind'], 'distro')

    def test_agent_table_unreadable_still_reports(self):
        inv = jp.inventory5(FakeJt5(agents_error='wazuh-db: err'), object())
        self.assertIn('009', inv)              # no table: connection state unknown, the inventory counts
        self.assertEqual(inv['005']['ip'], 'any')


class Run(unittest.TestCase):
    def setUp(self):
        self.tree = Tree({'releases': RELEASES})

    def tearDown(self):
        self.tree.close()

    def test_worker_exits_quietly(self):
        fake = FakeJt5(master=False)
        rc, _ = run(fake, self.tree)
        self.assertEqual((rc, fake.emitted, fake.queries), (0, [], []))

    def test_events_go_to_the_engine_as_the_4x_queue_lines(self):
        fake = FakeJt5()
        rc, _ = run(fake, self.tree)
        self.assertEqual(rc, 0)
        self.assertEqual(len(fake.emitted), 1)
        location, messages = fake.emitted[0]
        self.assertEqual(location, 'jt-php')
        events = [json.loads(m)['jt_php'] for m in messages]
        by = {(e.get('agent_id'), e.get('branch')): e for e in events}
        web = by[('005', '8.2')]
        self.assertEqual((web['status'], web['change'], web['sapi'], web['security_releases']),
                         ('behind_security', 'new', 'web', 2))
        self.assertEqual(by[('006', '8.2')]['sapi'], 'desktop')
        self.assertEqual(by[('007', '8.1')]['status'], 'distro_eol')
        # the message is the body 4.x wrote after "1:jt-php:"
        for m, e in zip(messages, events):
            self.assertEqual(m, json.dumps({'jt_php': e}, sort_keys=True, separators=(',', ':')))
        self.assertEqual(sorted(self.tree.state()['findings']), sorted(jp.findings(jp.inventory5(FakeJt5(), None))))

    def test_second_run_is_quiet(self):
        run(FakeJt5(), self.tree)
        fake = FakeJt5()
        rc, _ = run(fake, self.tree)
        self.assertEqual(rc, 0)
        self.assertEqual(fake.emitted, [])       # nothing changed: nothing is sent

    def test_dry_run_prints_and_saves_nothing(self):
        fake = FakeJt5()
        rc, out = run(fake, self.tree, '--dry-run')
        self.assertEqual(rc, 0)
        self.assertEqual(fake.emitted, [])
        self.assertTrue(out.startswith('1:jt-php:{"jt_php":'))
        self.assertNotIn('findings', self.tree.state())

    def test_list(self):
        rc, out = run(FakeJt5(), self.tree, '--list')
        self.assertEqual(rc, 0)
        self.assertIn('php8.2-fpm', out)
        self.assertNotIn('php8.2-mysql', out)

    def test_indexer_unreadable_is_reported(self):
        fake = FakeJt5(indexer_error='HTTP Error 401: Unauthorized')
        rc, _ = run(fake, self.tree)
        self.assertEqual(rc, 2)
        ev = json.loads(fake.emitted[0][1][0])['jt_php']
        self.assertEqual((ev['event'], ev['state']), ('status', 'inventory_error'))
        self.assertIn('401', ev['detail'])

    def test_engine_refusing_keeps_the_old_state(self):
        fake = FakeJt5(emit_ok=False)
        rc, _ = run(fake, self.tree)
        self.assertEqual(rc, 2)
        self.assertNotIn('findings', self.tree.state())     # next run reports the same findings again

    def test_php_net_unreachable_without_cached_data(self):
        tree = Tree({})
        orig = jp.fetch_releases
        jp.fetch_releases = lambda base, branches: (_ for _ in ()).throw(OSError('timed out'))
        try:
            fake = FakeJt5()
            rc, _ = run(fake, tree)
        finally:
            jp.fetch_releases = orig
            state = tree.state()
            tree.close()
        self.assertEqual(rc, 1)
        ev = json.loads(fake.emitted[0][1][0])['jt_php']
        self.assertEqual((ev['event'], ev['state']), ('status', 'failing'))
        self.assertTrue(state['health']['failing_since'])


if __name__ == '__main__':
    unittest.main()
