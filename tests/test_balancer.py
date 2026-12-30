"""Agent routing: the definition, the map, HAProxy's configuration, the control connection and the routes."""
import os
import re
import shutil
import ssl
import subprocess
import tempfile
import threading
import unittest
from unittest import mock

from lib import balancer as b

NODES = [{'name': 'n1', 'address': '10.0.0.11'}, {'name': 'n2', 'address': '10.0.0.12'}]


def definition(**kw):
    return dict({'nodes': NODES, 'rules': [], 'balancers': [{'address': '192.0.2.5', 'port': 9914}]}, **kw)


def rule(kind, target, node='n1', other='other'):
    return {'kind': kind, 'target': target, 'node': node, 'else': other}


class TestDefinition(unittest.TestCase):
    def test_wrong_values_are_named(self):
        for bad, words in (({'nodes': NODES[:1]}, 'At least two'), ({'nodes': NODES + NODES[:1]}, 'twice'),
                           ({'nodes': [{'name': 'a b', 'address': '10.0.0.1'}, NODES[0]]}, 'Node name'),
                           ({'nodes': [{'name': 'x', 'address': '10.0.0.300'}, NODES[0]]}, 'not an address'),
                           ({'nodes': [{'name': 'x', 'address': 'h\n    server evil'}, NODES[0]]}, 'not an address'),
                           ({'nodes': [dict(NODES[0], tls_name='a b'), NODES[1]]}, 'Certificate name'),
                           ({'rules': [rule('agent', '000')]}, 'choose a group'), ({'rules': [rule('group', '..')]}, 'choose a group'),
                           ({'rules': [rule('group', 'a b')]}, 'choose a group'), ({'rules': [rule('group', 'x', 'n9')]}, 'one of the nodes'),
                           ({'rules': [rule('group', 'x', 'n1', 'maybe')]}, 'while the node is down'),
                           ({'rules': [rule('group', 'x'), rule('group', 'x', 'n2')]}, 'already a rule'),
                           ({'balancers': [{'address': 'h', 'port': 70000}]}, 'between 1 and 65535'),
                           ({'balancers': [{'address': 'h', 'port': 1}] * 2}, 'twice'), ({'master': 'n9'}, 'master')):
            with self.subTest(bad=bad), self.assertRaisesRegex(b.BalancerError, words):
                b.check(definition(**bad))
        for junk in (None, [], 'x', {'nodes': 'x'}, {'nodes': [1, 2]}):
            with self.subTest(junk=junk), self.assertRaises(b.BalancerError):
                b.check(junk)

    def test_own_rule_then_the_first_group_in_the_list(self):
        p = b.check(definition(rules=[rule('group', 'web', 'n2'), rule('group', 'db', 'n1', 'none'), rule('agent', '003', 'n1', 'none')]))
        agents = [{'id': '000', 'groups': ['web']}, {'id': '001', 'groups': ['db', 'web']}, {'id': '002', 'groups': ['db']},
                  {'id': '003', 'groups': ['web']}, {'id': '004', 'groups': ['x']}]
        self.assertEqual(b.agent_map(p, agents), {'001': 'jt_n2_first', '002': 'jt_n1_only', '003': 'jt_n1_only'})


class TestConfiguration(unittest.TestCase):
    def test_the_control_entrance_always_asks_for_a_certificate(self):
        """HAProxy accepts "ssl ... verify required" on a stats socket line and ignores it: whoever reaches the port
        would then rule HAProxy without a password. The socket stays local behind an entrance of its own."""
        for major in (4, 5):
            c = b.config(b.check(definition()), major)
            sockets = re.findall(r'^\s*stats socket (.*)$', c, re.M)
            self.assertEqual(len(sockets), 1)
            self.assertTrue(sockets[0].startswith('/run/') and 'ssl' not in sockets[0] and 'mode 600' in sockets[0])
            entrance = c[c.index('listen jt_control'):].split('\n\n')[0]
            self.assertRegex(entrance, r'bind :9914 ssl crt \S+ ca-file \S+ verify required')

    def test_each_generation(self):
        p = b.check(definition(nodes=[dict(NODES[0], tls_name='m1.example.com'), NODES[1]]))
        four, five = b.config(p, 4), b.config(p, 5)
        self.assertIn('req.payload(5,8),field(1,!)', four)
        self.assertIn('server n1 10.0.0.11:1514 check', four)
        self.assertIn('listen jt_enrol', four)
        self.assertNotIn('listen jt_enrol', five)
        self.assertIn("jwt_header_query('$.kid')", five)
        servers = [x for x in five.splitlines() if x.startswith('    server n')]
        self.assertTrue(servers and all('verify required' in x and 'verifyhost' in x and 'ssl-min-ver TLSv1.3' in x for x in servers))
        self.assertIn('verifyhost m1.example.com sni str(m1.example.com)', five)
        self.assertNotIn('send-proxy', four + five)          # the managers do not understand it
        self.assertIn('http-reuse never', five)

    def test_only_means_only(self):
        c = b.config(b.check(definition()), 4)
        only = c[c.index('backend jt_n1_only'):].split('\n\n')[0]
        first = c[c.index('backend jt_n1_first'):].split('\n\n')[0]
        self.assertNotIn('10.0.0.12', only)
        self.assertRegex(first, r'server n2 \S+ .*backup')
        self.assertRegex(first, r'server n1 .*on-marked-up shutdown-backup-sessions')


class Store(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        patch = mock.patch.dict(os.environ, {'JTWM_AI_DIR': self.dir})
        patch.start()
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.addCleanup(patch.stop)


@unittest.skipUnless(shutil.which('openssl'), 'needs openssl')
class TestControlConnection(Store):
    def fake(self, answers):
        """A runtime socket that knows its map; returns the port."""
        import socketserver
        files, state = b.certificates(), {'map': {}, 'new': {}}
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(files['server'])
        ctx.load_verify_locations(files['ca'])
        ctx.verify_mode = ssl.CERT_REQUIRED

        class One(socketserver.BaseRequestHandler):
            def handle(self):
                try:
                    with ctx.wrap_socket(self.request, server_side=True) as s:
                        data = s.recv(65536).decode()
                        while '<<\n' in data and not data.endswith('\n\n'):
                            data += s.recv(65536).decode()
                        answers.append(data.split('\n')[0])
                        out = ''
                        if data.startswith('prepare'):
                            state['new'], out = {}, 'New version created: 3'
                        elif data.startswith('add map @3'):
                            state['new'].update(x.split() for x in data.split('<<\n')[1].splitlines() if x)
                        elif data.startswith('commit map @3'):
                            state['map'] = state['new']
                        elif data.startswith('show map'):
                            out = '\n'.join('0x1 %s %s' % e for e in state['map'].items())
                        s.sendall(out.encode() + b'\n')
                except OSError:
                    pass
        server = socketserver.ThreadingTCPServer(('127.0.0.1', 0), One)
        server.daemon_threads = True
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return server.server_address[1], state

    def test_apply_and_put_back(self):
        port, there = self.fake([])
        b.save(definition(balancers=[{'address': '127.0.0.1', 'port': port}], rules=[rule('group', 'web')]), 4)
        self.assertEqual(b.keep(), [])                       # nothing was applied yet: nothing is sent
        agents = [{'id': '%03d' % i, 'name': 'a', 'groups': ['web'], 'status': 'active'} for i in range(1, 451)]
        self.assertEqual(len(b.apply(agents)['moved']), 450)
        self.assertEqual(len(there['map']), 450)
        self.assertEqual(b.apply(agents)['moved'], [])
        there['map'] = {}                                     # HAProxy restarted
        self.assertEqual([x['sent'] for x in b.keep() + b.keep()], [True, False])
        self.assertEqual(len(there['map']), 450)

    def test_nobody_gets_in_without_the_certificate(self):
        port, _ = self.fake([])
        other = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, other, True)
        with mock.patch.dict(os.environ, {'JTWM_AI_DIR': other}):
            strange = b.certificates()
        with self.assertRaises(b.BalancerError):
            b.Runtime('127.0.0.1', port, strange).ask('show map x')

    def test_an_unreachable_server_moves_nobody(self):
        b.save(definition(balancers=[{'address': '127.0.0.1', 'port': 1}], rules=[rule('agent', '001')]), 4)
        r = b.apply([{'id': '001', 'name': 'a', 'groups': [], 'status': 'active'}])
        self.assertEqual((r['moved'], r['balancers'][0]['ok']), ([], False))
        self.assertIn('cannot be reached', r['balancers'][0]['error'])

    def test_keys_are_private_and_the_ca_key_is_not_kept(self):
        files = b.certificates()
        for p in files.values():
            self.assertEqual(os.stat(p).st_mode & 0o777, 0o600)
        self.assertEqual(sorted(os.listdir(os.path.dirname(files['ca']))), ['client.crt', 'client.key', 'control-ca.pem', 'control.pem'])
        self.assertEqual(b.certificates(), files)

    def test_script(self):
        for major in (4, 5):
            state = b.save(definition(rules=[rule('group', 'web')]), major)
            for lang in ('en', 'zh-TW', 'ja', 'xx'):
                text = b.script(state, '-----BEGIN CERTIFICATE-----\nx\n-----END CERTIFICATE-----', lang)
                self.assertFalse(re.findall(r'^@[A-Z_]+@$|=@[A-Z_]+@', text, re.M))
                self.assertEqual(subprocess.run(['bash', '-n'], input=text, text=True, capture_output=True).stderr, '')
        with self.assertRaisesRegex(b.BalancerError, 'CA certificate'):
            b.script(state, '')

    def test_remove(self):
        b.save(definition(), 4)
        b.certificates()
        b.remove()
        self.assertIsNone(b.load())
        self.assertEqual(b.keep(), [])


if __name__ == '__main__':
    unittest.main()
