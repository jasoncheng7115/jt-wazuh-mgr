"""jt-ucs on Wazuh 5.x: jt-ucs-ldap-binds.py joins the three slapd lines of a bind."""
import importlib.util
import json
import os
import re
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
V5 = os.path.join(ROOT, 'packs', 'jt-ucs', 'v5')
spec = importlib.util.spec_from_file_location('jt_ucs_ldap_binds', os.path.join(V5, 'scripts', 'jt-ucs-ldap-binds.py'))
binds = importlib.util.module_from_spec(spec)
spec.loader.exec_module(binds)
NOW = 1798628400


class Indexer:
    """Answers the script's queries from a list of slapd events."""

    def __init__(self):
        self.docs, self.broken = [], False

    def add(self, at, action, conn, op=None, host='dc1', **more):
        src = {'@timestamp': '2026-12-30T19:00:00.000Z', 'event': {'action': action, 'id': str(conn)}, 'host': {'hostname': host}}
        if op is not None:
            src['event']['sequence'] = op
        if 'ip' in more:
            src['source'] = {'ip': [more['ip']]}
        if 'user' in more:
            src['user'] = {'name': more['user'], 'id': 'uid=%s,dc=example' % more['user']}
        if 'tags' in more:
            src['tags'] = more['tags']
        self.docs.append((int((NOW + at) * 1000), src))

    def bind(self, at, conn, ip, user, ok=False, op=1, **more):
        self.add(at, 'ldap-connection', conn, ip=ip, **more)
        self.add(at + .1, 'ldap-bind', conn, op, user=user, **more)
        self.add(at + .2, 'ldap-bind-succeeded' if ok else 'ldap-bind-failed', conn, op, **more)

    def scan(self, index, query=None, source=None, sort=None, limit=None):
        if self.broken:
            raise RuntimeError('no indexer')
        assert index.startswith('wazuh-events-v5-access-management') and limit
        for t, s in sorted(self.docs, key=lambda d: d[0]):
            fits = True
            for f in query['bool']['filter']:
                (kind, spec), = f.items()
                (field, want), = spec.items()
                if kind == 'range':
                    fits = fits and want['gte'] <= t < want['lt']
                elif field != 'event.dataset':
                    got = binds.get(s, field)
                    fits = fits and (got in want if kind == 'terms' else got == want)
            if fits:
                yield {'_source': s, 'sort': [t * 1000000, 'id']}     # nanoseconds, as the 5.0 indexer answers


class TestJoin(unittest.TestCase):
    def setUp(self):
        self.ix, self.state, self.sent = Indexer(), {}, []

    def go(self, now=NOW):
        self.sent.clear()
        binds.run(self.ix, self.state, now, self.sent.extend)
        return [json.loads(m)['jt_ucs_ldap'] for m in self.sent]

    def test_account_and_address(self):
        self.ix.bind(-30, 7, '192.0.2.10', 'alice')
        got = self.go()
        self.assertEqual([(g['result'], g['account'], g['address'], g['connection'], g['host']) for g in got],
                         [('refused', 'alice', '192.0.2.10', '7', 'dc1')])
        self.assertEqual(self.go(NOW + 60), [])                      # read again, reported once

    def test_the_right_lines(self):
        self.ix.bind(-3000, 7, '192.0.2.99', 'old')                  # slapd restarted: number 7 again
        self.ix.bind(-30, 7, '192.0.2.99', 'other', host='dc2')      # the same number on another server
        self.ix.add(-200, 'ldap-connection', 7, ip='192.0.2.10')
        self.ix.add(-190, 'ldap-bind', 7, 1, user='first')
        self.ix.add(-20, 'ldap-bind', 7, 5, user='second')
        self.ix.add(-19, 'ldap-bind-failed', 7, 5)
        got = {g['host']: (g['account'], g['address']) for g in self.go()}
        self.assertEqual(got, {'dc1': ('second', '192.0.2.10'), 'dc2': ('other', '192.0.2.99')})

    def test_lines_missing(self):
        self.ix.add(-20, 'ldap-bind-failed', 9, 1)
        got = self.go()
        self.assertEqual((got[0]['result'], 'account' in got[0], 'address' in got[0]), ('refused', False, False))

    def test_machine_account(self):
        self.ix.bind(-20, 9, '10.0.0.9', 'pc-01', tags=['ucs.bind-machine'])
        self.assertEqual(self.go()[0]['machine'], 'yes')

    def test_accepted_after_three(self):
        for i in range(3):
            self.ix.bind(-300 + i * 20, 10 + i, '192.0.2.10', 'user%d' % i)
        self.ix.bind(-100, 20, '192.0.2.10', 'alice', ok=True)
        self.ix.bind(-90, 21, '192.0.2.11', 'bob', ok=True)
        got = [g for g in self.go() if g['result'] != 'refused']
        self.assertEqual([(g['account'], g['address'], g['failures']) for g in got], [('alice', '192.0.2.10', 3)])
        self.ix.bind(30, 22, '192.0.2.10', 'alice', ok=True)
        self.assertEqual(self.go(NOW + 60), [])                      # quiet for five minutes

    def test_not_after_two_and_not_before(self):
        self.ix.bind(-300, 9, '192.0.2.10', 'alice', ok=True)
        for i in range(2):
            self.ix.bind(-200 + i, 10 + i, '192.0.2.10', 'alice')
        self.ix.bind(-150, 19, '192.0.2.10', 'alice', ok=True)
        self.ix.bind(-100, 20, '192.0.2.10', 'alice')
        self.assertEqual({g['result'] for g in self.go()}, {'refused'})

    def test_failures_and_success_in_different_runs(self):
        for i in range(3):
            self.ix.bind(-30 + i, 10 + i, '192.0.2.10', 'alice')
        self.assertEqual(len(self.go()), 3)
        self.ix.bind(200, 20, '192.0.2.10', 'alice', ok=True)
        self.assertEqual([g['result'] for g in self.go(NOW + 240)], ['accepted-after-refused'])
        self.assertEqual(self.go(NOW + 2000), [])

    def test_trouble_keeps_the_state(self):
        self.ix.bind(-30, 7, '192.0.2.10', 'alice')
        self.ix.broken = True
        self.assertRaises(RuntimeError, self.go)
        self.assertEqual(self.state, {})
        self.ix.broken = False

        def refuse(_):
            raise RuntimeError('engine')
        self.assertRaises(RuntimeError, binds.run, self.ix, self.state, NOW, refuse)
        self.assertEqual(self.state, {})
        self.assertEqual(len(self.go(NOW + 60)), 1)


class TestContent(unittest.TestCase):
    def test_script_is_declared_and_only_for_5x(self):
        text = open(os.path.join(V5, 'manager.yml')).read()
        self.assertIn('- name: jt-ucs-ldap-binds.py', text)
        self.assertNotIn('jt-ucs-ldap-binds', open(os.path.join(ROOT, 'packs', 'jt-ucs', 'manifest.json')).read())

    def test_names_agree(self):
        dec = open(os.path.join(V5, 'decoders', '15-jt-ucs-ldap-binds.yml')).read()
        self.assertIn("location == '%s'" % binds.LOCATION, dec)
        for r in ('refused', 'accepted-after-refused'):
            self.assertIn("result == '%s'" % r, dec)
        used = set(re.findall(r'ldap-account-bind-[a-z-]+', open(os.path.join(V5, 'rules', '10-jt-ucs-directory.yml')).read()))
        self.assertEqual(used, set(re.findall(r'event.action: (ldap-account-bind-[a-z-]+)', dec)))


if __name__ == '__main__':
    unittest.main()
