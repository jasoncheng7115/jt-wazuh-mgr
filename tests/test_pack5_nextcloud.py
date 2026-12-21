"""jt-nextcloud on Wazuh 5.x (beta): the 5.x branch of jt-nextcloud-names.py, offline.

On a 5.x manager the script asks Nextcloud and writes the names map exactly as on 4.x
(tests/test_nextcloud_names.py, whose stand-in OCS server is reused here); only its status events go
another way, to the engine through jt5.py as the manager's own, and a 5.x worker does nothing because
jt-alert-digest runs on the 5.x master only. jt5 is replaced by a fake.
"""

import json
import os
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True      # no __pycache__ inside the shipped pack
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import test_nextcloud_names as base      # noqa: E402  (only the module: its tests are not collected twice)

PACK = os.path.join(base.ROOT, 'packs', 'jt-nextcloud')


class FakeJt5:
    """jt5.py's surface the script uses."""

    def __init__(self, master=True, emit_ok=True):
        self.master, self.emit_ok = master, emit_ok
        self.emitted = []

    def is_master(self):
        return self.master

    def emit(self, location, message, **kw):
        self.emitted.append((location, message))
        return (True, '') if self.emit_ok else (False, 'engine answered 503: busy')

    def events(self):
        return [json.loads(m)['jt_nextcloud_names'] for _loc, m in self.emitted]


class Names5(base.NamesScript):
    """NamesScript on a 5.x manager tree; the 4.x send() is still captured (into self.events) so a
    test can show it is never used."""

    def setUp(self):
        super().setUp()
        os.makedirs(self.path('bin'))
        open(self.path('bin/wazuh-manager-analysisd'), 'w').close()
        self.jt5 = FakeJt5()
        self.addCleanup(setattr, self.mod, 'load_jt5', self.mod.load_jt5)
        self.mod.load_jt5 = lambda: self.jt5


class TestDetection(unittest.TestCase):

    def test_5x_tree_is_recognised_and_the_helper_found(self):
        mod = base.load(base.SCRIPT, 'jt_nextcloud_names_v5_detect')
        with tempfile.TemporaryDirectory() as d:
            self.assertFalse(mod.is_5x(d))
            os.makedirs(os.path.join(d, 'bin'))
            open(os.path.join(d, 'bin', 'wazuh-manager-analysisd'), 'w').close()
            self.assertTrue(mod.is_5x(d))
        jt5 = mod.load_jt5()
        for name in ('is_master', 'emit'):
            self.assertTrue(callable(getattr(jt5, name)), name)

    def test_the_5x_script_is_declared(self):
        with open(os.path.join(PACK, 'v5', 'manager.yml'), encoding='utf-8') as fh:
            self.assertIn('- jt-nextcloud-names.py', fh.read())


class TestFourStaysFour(base.NamesScript):

    def test_a_4x_tree_never_loads_jt5(self):
        called = []
        self.addCleanup(setattr, self.mod, 'load_jt5', self.mod.load_jt5)
        self.mod.load_jt5 = lambda: called.append('jt5')
        self.configure()
        self.cloud.fail = (503, b'maintenance')
        self.assertEqual(self.run_script(), 1)
        self.assertEqual([e['event'] for e in self.events], ['failed'])    # through the 4.x queue
        self.assertEqual(called, [])


class TestRun5(Names5):

    def test_the_names_file_is_written_as_on_4x(self):
        self.configure()
        self.assertEqual(self.run_script(), 0)
        self.assertIn('3094106c-645c-103a-832e-5343dab4befe: 王小明 (alice@example.com)', self.names())
        self.assertEqual(self.state()['entries'], len(self.names()))
        self.assertEqual((self.events, self.jt5.emitted), ([], []))

    def test_a_failure_goes_to_the_engine_not_the_4x_queue(self):
        self.configure()
        self.run_script()
        self.cloud.fail = (503, b'maintenance')
        self.mod.NOW = base.T0 + 86400
        self.assertEqual(self.run_script(), 1)
        self.assertEqual(self.events, [])
        location, message = self.jt5.emitted[0]
        self.assertEqual(location, 'jt-nextcloud-names')
        ev = json.loads(message)['jt_nextcloud_names']
        self.assertEqual(message, json.dumps({'jt_nextcloud_names': ev}, sort_keys=True, separators=(',', ':')))
        self.assertEqual((ev['event'], ev['age_days']), ('failed', 1))
        self.assertIn('HTTP 503', ev['detail'])
        self.assertEqual(ev['file'], self.names_path)
        self.mod.NOW = base.T0 + 3 * 86400 + 60
        self.run_script()
        self.assertEqual(self.jt5.events()[-1]['event'], 'stale')

    def test_a_bad_settings_file_is_reported(self):
        with open(self.path('etc/jt-packs/jt-nextcloud.conf'), 'w') as fh:
            fh.write('url = http://cloud.example.com\nuser = admin\n')
        self.assertEqual(self.run_script(), 1)
        ev = self.jt5.events()[0]
        self.assertEqual(ev['event'], 'failed')
        self.assertIn('url must be the https://', ev['detail'])
        self.assertEqual(self.cloud.requests, [])

    def test_the_engine_refusing_is_logged_and_the_failure_kept(self):
        self.jt5.emit_ok = False
        self.configure()
        self.cloud.fail = (503, b'maintenance')
        self.assertEqual(self.run_script(), 1)
        self.assertIn('cannot write to the engine: engine answered 503', self.output)
        self.assertTrue(self.state()['first_failure'])

    def test_not_configured_does_nothing(self):
        self.assertEqual(self.run_script(), 0)
        self.assertEqual((self.jt5.emitted, self.cloud.requests), ([], []))

    def test_a_worker_does_nothing(self):
        self.jt5.master = False
        self.configure()
        self.assertEqual(self.run_script(), 0)
        self.assertIn('worker node', self.output)
        self.assertEqual((self.jt5.emitted, self.cloud.requests), ([], []))
        self.assertFalse(os.path.exists(self.names_path))

    def test_check_works_on_a_worker(self):
        self.jt5.master = False
        self.configure()
        self.assertEqual(self.run_script('--check'), 0)
        self.assertIn('Nextcloud accepted the login', self.output)
        self.assertEqual(self.jt5.emitted, [])


class TestCases(unittest.TestCase):

    def test_5x_lines_are_in_the_case_file(self):
        mod = base.load(base.SCRIPT, 'jt_nextcloud_names_v5_cases')
        with open(os.path.join(PACK, 'v5', 'cases.json'), encoding='utf-8') as fh:
            cases = json.load(fh)
        five = [c for c in cases if '5.x script' in (c.get('note') or '')]
        self.assertGreaterEqual(len(five), 2)
        for c in five:
            self.assertEqual(c['location'], 'jt-nextcloud-names')
            ev = json.loads(c['event'])[mod.FIELD]
            self.assertTrue(ev['file'].startswith('/var/wazuh-manager/etc/jt-packs/'))
            self.assertEqual(c['event'], json.dumps({mod.FIELD: ev}, sort_keys=True, separators=(',', ':')))


if __name__ == '__main__':
    unittest.main()
