"""jt-runtime-vuln on Wazuh 5.x (beta): the 5.x branch of both manager scripts, offline.

jt5 (packs5-base/scripts/jt5.py) is replaced by a fake: its agent table, the indexer's package inventory
and vulnerability state (documents in the shapes a 5.0.0 GA indexer returns, see
packs/jt-runtime-vuln/v5/PORTING.md) and the engine's ingest socket. What is pinned down: a 5.x tree is
detected and never touches the 4.x sockets; only the master works; the inventory documents become the
rows the 4.x checks expect; the events are the 4.x JSON bodies, location jt-runtime; the KEV check reports
a summary first, then each new agent / CVE / package once, forgets what disappears, and says when the
vulnerability state cannot be read.
"""

import importlib.util
import json
import os
import sys
import tempfile
import types
import unittest
from unittest import mock

sys.dont_write_bytecode = True

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPTS = os.path.join(ROOT, 'packs', 'jt-runtime-vuln', 'scripts')


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


rv = load('jt_runtime_versions_5', os.path.join(SCRIPTS, 'jt-runtime-versions.py'))
kev = load('jt_kev_update_5', os.path.join(SCRIPTS, 'jt-kev-update.py'))


def agent_row(aid, name, platform='ubuntu', os_name='Ubuntu', status='active'):
    # the wazuh-db agent table as jt5.agents() returns it on 5.0.0 GA (no node_name)
    return {'id': aid, 'name': name, 'ip': '192.0.2.%d' % aid, 'os_name': os_name, 'os_version': '24.04',
            'os_platform': platform, 'version': 'v5.0.0', 'connection_status': status, '`group`': 'default'}


def package_doc(aid, name, version, ptype='deb', path=None):
    # wazuh-states-inventory-packages-* _source (5.0.0 GA)
    return {'package': {'name': name, 'version': version, 'type': ptype, 'path': path, 'architecture': 'x86_64',
                        'vendor': None, 'installed': '2026-12-11T00:35:10.000Z'},
            'wazuh': {'agent': {'id': '%03d' % aid, 'name': 'host%d' % aid, 'version': 'v5.0.0',
                                'host': {'os': {'platform': 'ubuntu'}}}, 'cluster': {'name': 'wazuh'}}}


def vuln_doc(aid, cve, pkg='php8.3', severity='High', score=8.1):
    # wazuh-states-vulnerabilities-* _source (fields of the 5.0.0 GA mapping)
    v = {'id': cve, 'enumeration': 'CVE', 'detected_at': '2026-12-20T00:00:00.000Z',
         'scanner': {'vendor': 'Wazuh', 'source': 'Canonical Security Tracker',
                     'condition': 'Package less than 8.3.6-0ubuntu0.24.04.13'},
         'score': {'base': score, 'version': '3.1'}}
    if severity is not None:
        v['severity'] = severity
    return {'_id': '%03d_%s_%s' % (aid, pkg, cve), '_source': {
        'vulnerability': v, 'package': {'name': pkg, 'version': '8.3.6-0ubuntu0.24.04.12', 'type': 'deb'},
        'wazuh': {'agent': {'id': '%03d' % aid, 'name': 'host%d' % aid}}}}


class FakeIndexer:
    def __init__(self, packages=(), vulns=(), fail=None):
        self.packages, self.vulns, self.fail, self.queries = list(packages), list(vulns), fail, []

    def scan(self, index, query=None, source=None, sort=None, page=1000, limit=None):
        if self.fail:
            raise self.fail
        self.queries.append((index, query))
        if index.startswith('wazuh-states-vulnerabilities'):
            ids = set(query['bool']['filter'][0]['terms']['vulnerability.id'])
            return iter([h for h in self.vulns if h['_source']['vulnerability']['id'] in ids])
        return iter([{'_source': d} for d in self.packages])


def fake_jt5(agents=(), indexer=None, master=True, emit_ok=True):
    sent = []
    m = types.SimpleNamespace(sent=sent)
    m.is_master = lambda: master
    m.agents = lambda: list(agents)
    m.Indexer = lambda: indexer if not isinstance(indexer, Exception) else (_ for _ in ()).throw(indexer)

    def inventory(ix, kind, query=None, source=None, limit=None):
        assert kind == 'packages'
        for h in ix.scan('wazuh-states-inventory-%s*' % kind, query=query, source=source):
            yield h.get('_source') or {}
    m.inventory = inventory

    def emit_many(location, messages, **kw):
        sent.extend((location, json.loads(x)) for x in messages)
        return (True, '') if emit_ok else (False, 'engine answered 503')
    m.emit_many = emit_many
    return m


def tree5(d):
    os.makedirs(os.path.join(d, 'bin'))
    open(os.path.join(d, 'bin', 'wazuh-manager-analysisd'), 'w').close()
    return d


NODE_INDEX = [{'version': 'v22.23.4', 'security': True}, {'version': 'v22.23.3', 'security': False},
              {'version': 'v22.22.0', 'security': True}, {'version': 'v24.22.1', 'security': True}]
NODE_SCHEDULE = {'v22': {'start': '2024-04-24', 'end': '2027-04-30'}, 'v24': {'start': '2025-05-06', 'end': '2028-04-30'}}
PY_CYCLE = {'3.12': {'status': 'security'}, '3.13': {'status': 'bugfix'}}
PY_RELEASES = [{'name': 'Python 3.12.15'}, {'name': 'Python 3.12.13'}, {'name': 'Python 3.13.17'}]


class Detection(unittest.TestCase):

    def test_a_5x_tree_goes_to_main5_and_a_4x_tree_does_not(self):
        with tempfile.TemporaryDirectory() as d:
            tree5(d)
            for mod in (rv, kev):
                with mock.patch.object(mod, 'main5', return_value=7) as m5:
                    self.assertEqual(mod.main(['--wazuh-path', d]), 7)
                    self.assertTrue(m5.called)
        with tempfile.TemporaryDirectory() as d:          # 4.x: no engine binary, main5 never runs
            os.makedirs(os.path.join(d, 'etc', 'lists'))
            os.makedirs(os.path.join(d, 'var'))
            with mock.patch.object(kev, 'main5') as m5, mock.patch.object(kev, 'fetch', side_effect=OSError('x')), \
                    mock.patch.object(kev, 'send'):
                kev.main(['--wazuh-path', d])
                self.assertFalse(m5.called)

    def test_jt5_is_found_in_the_repository(self):
        mod = rv.load_jt5()
        self.assertTrue(hasattr(mod, 'emit_many') and hasattr(mod, 'Indexer'))

    def test_a_worker_exits_quietly(self):
        j = fake_jt5(master=False)
        with tempfile.TemporaryDirectory() as d:
            tree5(d)
            self.assertEqual(rv.main5(rv_args(d), jt5=j), 0)
            self.assertEqual(kev.main5(kev_args(d), jt5=j), 0)
            self.assertEqual(j.sent, [])
            self.assertFalse(os.path.exists(os.path.join(d, 'var')))


def rv_args(d, *extra):
    ap_args = ['--wazuh-path', d] + list(extra)
    with mock.patch.object(rv, 'main5', side_effect=lambda a: a):
        return rv.main(ap_args)


def kev_args(d, *extra):
    with mock.patch.object(kev, 'main5', side_effect=lambda a: a):
        return kev.main(['--wazuh-path', d] + list(extra))


class Inventory(unittest.TestCase):

    def test_documents_become_the_4x_rows(self):
        agents = [agent_row(5, 'web1'), agent_row(6, 'mac1', platform='darwin', os_name='macOS'),
                  agent_row(7, 'new1', status='never_connected'), agent_row(8, 'win1', platform='windows',
                                                                         os_name='Microsoft Windows 11 Pro')]
        docs = [package_doc(5, 'nodejs', '22.20.0-1nodesource1'), package_doc(5, 'python3', '3.12.3-0ubuntu2'),
                package_doc(5, 'certifi', '2024.8.30', 'pypi', '/usr/local/lib/python3.12/dist-packages/certifi'),
                package_doc(5, 'nodemon', '3.1.0', 'npm'),
                package_doc(6, 'node', '20.4.0', 'pkg'), package_doc(7, 'nodejs', '22.20.0', 'deb'),
                package_doc(8, 'Python 3.12.10 (64-bit)', '3.12.10150.0', 'win'),
                package_doc(9, 'nodejs', '22.20.0', 'deb')]                   # agent 9 is not in the table
        inv = rv.inventory5(fake_jt5(agents), FakeIndexer(docs))
        self.assertEqual(sorted(inv), ['005', '006', '008'])
        self.assertEqual(inv['005']['kind'], 'server')
        self.assertEqual(inv['006']['kind'], 'desktop')
        self.assertEqual(inv['008']['kind'], 'desktop')
        self.assertEqual(inv['005']['ip'], '192.0.2.5')
        names = {(p['name'], p['runtime'], p['format']) for p in inv['005']['packages']}
        self.assertEqual(names, {('nodejs', 'node', 'deb'), ('python3', 'python', 'deb'),
                                 ('certifi', 'package', 'pypi')})
        cert = [p for p in inv['005']['packages'] if p['name'] == 'certifi'][0]
        self.assertEqual(cert['location'], '/usr/local/lib/python3.12/dist-packages/certifi')
        # the same findings as 4.x get from these rows
        found = rv.findings(inv)
        self.assertIn('005|node|22|upstream', found)              # NodeSource: project versions
        self.assertNotIn('005|python|3.12|distro', found)          # Debian metapackage python3 is skipped
        self.assertIn('005|package|certifi|/usr/local/lib/python3.12/dist-packages', found)
        self.assertIn('008|python|3.12|upstream', found)

    def test_query_matches_the_4x_like_clauses_case_insensitively(self):
        q = rv.inventory_query()['bool']['should']
        prefixes = {c['prefix']['package.name']['value'] for c in q if 'prefix' in c}
        self.assertEqual(prefixes, {'node', 'python3', 'python@3', 'python 3', 'openvpn'})
        self.assertTrue(all(c['prefix']['package.name']['case_insensitive'] for c in q if 'prefix' in c))
        pairs = {(c['bool']['filter'][0]['term']['package.type'], c['bool']['filter'][1]['term']['package.name'])
                 for c in q if 'bool' in c}
        self.assertEqual(pairs, set(rv.MINIMUMS))


class Versions(unittest.TestCase):

    def run5(self, d, j, *extra):
        return rv.main5(rv_args(d, *extra), jt5=j)

    def seed(self, d, **state):
        os.makedirs(os.path.join(d, 'var'), exist_ok=True)
        rel = {'node': rv.node_releases(NODE_INDEX, NODE_SCHEDULE, '2026-12-20'),
               'python': rv.python_releases(PY_CYCLE, PY_RELEASES),
               'openvpn': {'active': {}, 'branches': {}, 'cves': {}, 'support': {}},
               'fetched': int(__import__('time').time())}
        with open(os.path.join(d, 'var', 'jt-runtime.state'), 'w') as fh:
            json.dump(dict({'releases': rel}, **state), fh)

    def test_events_are_the_4x_bodies_at_location_jt_runtime(self):
        j = fake_jt5([agent_row(5, 'web1')], FakeIndexer([package_doc(5, 'nodejs', '22.20.0-1nodesource1')]))
        with tempfile.TemporaryDirectory() as d:
            tree5(d)
            self.seed(d)
            self.assertEqual(self.run5(d, j), 0)
            self.assertEqual(len(j.sent), 1)
            loc, body = j.sent[0]
            self.assertEqual(loc, 'jt-runtime')
            ev = body['jt_runtime']
            self.assertEqual((ev['event'], ev['status'], ev['change'], ev['host'], ev['runtime'], ev['installed'],
                              ev['latest'], ev['agent_name'], ev['agent_id']),
                             ('version', 'behind_security', 'new', 'server', 'node', '22.20.0', '22.23.4', 'web1', '005'))
            # quiet on the next run (the state was saved), as on 4.x
            j.sent.clear()
            self.assertEqual(self.run5(d, j), 0)
            self.assertEqual(j.sent, [])

    def test_dry_run_prints_and_saves_nothing(self):
        j = fake_jt5([agent_row(5, 'web1')], FakeIndexer([package_doc(5, 'nodejs', '22.20.0-1nodesource1')]))
        with tempfile.TemporaryDirectory() as d:
            tree5(d)
            self.seed(d)
            with open(os.path.join(d, 'var', 'jt-runtime.state')) as fh:
                before = fh.read()
            with mock.patch('builtins.print') as p:
                self.assertEqual(self.run5(d, j, '--dry-run'), 0)
            self.assertEqual(j.sent, [])
            self.assertIn('"behind_security"', p.call_args_list[0][0][0])
            with open(os.path.join(d, 'var', 'jt-runtime.state')) as fh:
                self.assertEqual(fh.read(), before)

    def test_an_unreadable_inventory_is_a_wdb_error_event(self):
        j = fake_jt5([agent_row(5, 'web1')], FakeIndexer(fail=OSError('connection refused')))
        with tempfile.TemporaryDirectory() as d:
            tree5(d)
            self.assertEqual(self.run5(d, j), 2)
            self.assertEqual(j.sent[0][1]['jt_runtime']['state'], 'wdb_error')
            self.assertIn('indexer: OSError', j.sent[0][1]['jt_runtime']['detail'])

    def test_release_data_failure_is_reported_like_4x(self):
        j = fake_jt5([agent_row(5, 'web1')], FakeIndexer([]))
        with tempfile.TemporaryDirectory() as d:
            tree5(d)
            with mock.patch.object(rv, 'fetch_json', side_effect=OSError('timed out')):
                self.assertEqual(self.run5(d, j), 1)
            ev = j.sent[0][1]['jt_runtime']
            self.assertEqual((ev['event'], ev['state']), ('status', 'failing'))
            self.assertTrue(os.path.isfile(os.path.join(d, 'var', 'jt-runtime.state')))

    def test_engine_refusal_keeps_the_state(self):
        j = fake_jt5([agent_row(5, 'web1')], FakeIndexer([package_doc(5, 'nodejs', '22.20.0-1nodesource1')]),
                     emit_ok=False)
        with tempfile.TemporaryDirectory() as d:
            tree5(d)
            self.seed(d)
            self.assertEqual(self.run5(d, j), 2)
            with open(os.path.join(d, 'var', 'jt-runtime.state')) as fh:
                self.assertNotIn('findings', json.load(fh))      # reported again next time


CATALOGUE = {'catalogVersion': '2026.12.19', 'vulnerabilities': [
    {'cveID': 'CVE-2024-%04d' % i, 'vendorProject': 'v', 'product': 'p', 'dateAdded': '2024-01-01'}
    for i in range(4000, 4200)] + [
    {'cveID': 'CVE-2024-4577', 'vendorProject': 'PHP Group', 'product': 'PHP', 'dateAdded': '2024-06-12'},
    {'cveID': 'CVE-2019-11043', 'vendorProject': 'PHP', 'product': 'FPM', 'dateAdded': '2022-03-25'}]}


class Kev(unittest.TestCase):

    def run5(self, d, j, *extra):
        with mock.patch.object(kev, 'reload_ruleset') as reload, \
                mock.patch.object(kev, 'send', side_effect=AssertionError('4.x queue used on 5.x')):
            rc = kev.main5(kev_args(d, *extra), jt5=j)
        self.assertFalse(reload.called)
        return rc

    def events(self, j):
        return [b['jt_runtime'] for _, b in j.sent]

    def test_first_run_summarises_then_new_matches_one_by_one(self):
        ix = FakeIndexer(vulns=[vuln_doc(5, 'CVE-2024-4577'), vuln_doc(6, 'CVE-2024-4577'),
                                vuln_doc(5, 'CVE-2026-99999')])              # not in KEV
        j = fake_jt5(indexer=ix)
        with tempfile.TemporaryDirectory() as d:
            tree5(d)
            with mock.patch.object(kev, 'fetch', return_value=(CATALOGUE, 'u', 'Sat')):
                self.assertEqual(self.run5(d, j), 0)
            with open(os.path.join(d, 'etc', 'lists', 'jt-kev')) as fh:
                self.assertEqual(len(fh.read().splitlines()), 202)
            evs = self.events(j)
            self.assertEqual([e['state'] for e in evs], ['baseline'])
            self.assertEqual((evs[0]['count'], evs[0]['agents'], evs[0]['cves']), (2, 2, 'CVE-2024-4577'))
            self.assertTrue(evs[0]['summary'].startswith('2 known exploited vulnerabilities'))
            # a new detection, and a CVE that is Critical: both reported (133200 leaves Critical to the
            # standard critical finding)
            ix.vulns += [vuln_doc(7, 'CVE-2024-4577', severity=None, score=None),
                         vuln_doc(5, 'CVE-2019-11043', pkg='php8.3-fpm', severity='Critical', score=9.8)]
            j.sent.clear()
            with mock.patch.object(kev, 'fetch', side_effect=AssertionError('fetched within 20 hours')):
                self.assertEqual(self.run5(d, j), 0)
            evs = sorted(self.events(j), key=lambda e: e['agent_id'])
            self.assertEqual([(e['event'], e['agent_id'], e['cve']) for e in evs],
                             [('kev_match', '005', 'CVE-2019-11043'), ('kev_match', '007', 'CVE-2024-4577')])
            crit, unscored = evs
            self.assertEqual((crit['severity'], crit['score'], crit['package'], crit['kev']),
                             ('Critical', 9.8, 'php8.3-fpm', 'PHP FPM (added 2022-03-25)'))
            self.assertEqual(unscored['severity'], '')
            self.assertNotIn('score', unscored)
            self.assertEqual(unscored['condition'], 'Package less than 8.3.6-0ubuntu0.24.04.13')
            self.assertEqual(j.sent[0][0], 'jt-runtime')
            # nothing new: quiet
            j.sent.clear()
            self.assertEqual(self.run5(d, j), 0)
            self.assertEqual(j.sent, [])
            # gone, then back: reported again
            ix.vulns = [v for v in ix.vulns if v['_source']['wazuh']['agent']['id'] != '007']
            self.assertEqual(self.run5(d, j), 0)
            self.assertEqual(j.sent, [])
            ix.vulns.append(vuln_doc(7, 'CVE-2024-4577'))
            self.assertEqual(self.run5(d, j), 0)
            self.assertEqual([(e['agent_id'], e['cve']) for e in self.events(j)], [('007', 'CVE-2024-4577')])

    def test_first_run_with_nothing_found_sends_nothing(self):
        j = fake_jt5(indexer=FakeIndexer())
        with tempfile.TemporaryDirectory() as d:
            tree5(d)
            with mock.patch.object(kev, 'fetch', return_value=(CATALOGUE, 'u', 'Sat')):
                self.assertEqual(self.run5(d, j), 0)
            self.assertEqual(j.sent, [])
            with open(os.path.join(d, 'var', 'jt-kev.state')) as fh:
                self.assertEqual(json.load(fh)['kev_seen'], {})

    def test_unreadable_vulnerability_state_is_reported_once(self):
        j = fake_jt5(indexer=FakeIndexer(fail=RuntimeError('wazuh-manager-keystore has no indexer password')))
        with tempfile.TemporaryDirectory() as d:
            tree5(d)
            with mock.patch.object(kev, 'fetch', return_value=(CATALOGUE, 'u', 'Sat')):
                self.assertEqual(self.run5(d, j), 0)
            self.assertEqual([e['state'] for e in self.events(j)], ['index_error'])
            j.sent.clear()
            self.assertEqual(self.run5(d, j), 0)
            self.assertEqual(j.sent, [])                                   # not every run

    def test_download_failure_is_the_4x_failing_event_and_the_check_still_runs(self):
        ix = FakeIndexer(vulns=[vuln_doc(5, 'CVE-2024-4577')])
        j = fake_jt5(indexer=ix)
        with tempfile.TemporaryDirectory() as d:
            tree5(d)
            os.makedirs(os.path.join(d, 'etc', 'lists'))
            with open(os.path.join(d, 'etc', 'lists', 'jt-kev'), 'w') as fh:
                fh.write('CVE-2024-4577:PHP Group PHP (added 2024-06-12)\n')
            with mock.patch.object(kev, 'fetch', side_effect=OSError('HTTP 503')):
                self.assertEqual(self.run5(d, j, '--force'), 1)
            self.assertEqual([(e['event'], e['state']) for e in self.events(j)],
                             [('kev', 'failing'), ('kev', 'baseline')])
            self.assertEqual(json.loads(json.dumps(j.sent[0][1]))['jt_runtime']['detail'], 'HTTP 503')

    def test_check_mode_writes_and_sends_nothing(self):
        j = fake_jt5(indexer=FakeIndexer(vulns=[vuln_doc(5, 'CVE-2024-4577')]))
        with tempfile.TemporaryDirectory() as d:
            tree5(d)
            with mock.patch.object(kev, 'fetch', return_value=(CATALOGUE, 'u', 'Sat')), mock.patch('builtins.print'):
                self.assertEqual(self.run5(d, j, '--check'), 0)
            self.assertEqual(j.sent, [])
            self.assertFalse(os.path.exists(os.path.join(d, 'etc', 'lists', 'jt-kev')))
            self.assertFalse(os.path.exists(os.path.join(d, 'var', 'jt-kev.state')))

    def test_reload_if_changed_does_nothing(self):
        j = fake_jt5(indexer=FakeIndexer())
        with tempfile.TemporaryDirectory() as d:
            tree5(d)
            self.assertEqual(self.run5(d, j, '--reload-if-changed'), 0)
            self.assertEqual(j.sent, [])


class Cases(unittest.TestCase):
    """The v5 cases hold the exact bodies the 5.x scripts emit."""

    def test_emitted_shapes_have_cases(self):
        with open(os.path.join(ROOT, 'packs', 'jt-runtime-vuln', 'v5', 'cases.json')) as fh:
            cases = json.load(fh)
        bodies = [json.loads(c['event'])['jt_runtime'] for c in cases
                  if c.get('location') == 'jt-runtime' and c['event'].startswith('{"jt_runtime"')]
        kinds = {(b['event'], b.get('state') or b.get('status')) for b in bodies}
        for want in (('kev_match', None), ('kev', 'baseline'), ('kev', 'index_error'), ('kev', 'failing'),
                     ('status', 'wdb_error'), ('status', 'failing'), ('version', 'behind_security')):
            self.assertIn(want, kinds)
        # sorted keys, compact separators: what message5() writes
        for c in cases:
            if c.get('location') == 'jt-runtime' and c['event'].startswith('{"jt_runtime"'):
                self.assertEqual(c['event'], json.dumps(json.loads(c['event']), sort_keys=True, separators=(',', ':')))


if __name__ == '__main__':
    unittest.main()
