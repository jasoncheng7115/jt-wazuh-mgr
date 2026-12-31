"""packs5-base/scripts/jt5.py: the manager I/O of pack scripts on Wazuh 5.x (beta), and the 5.x install
of a pack's manager scripts (web_ui _pack5_scripts). Offline: unix sockets are local test servers."""
import json
import os
import socket
import struct
import sys
import tempfile
import threading
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, 'packs5-base', 'scripts'))
import jt5  # noqa: E402

CONF = """<wazuh_config>
  <indexer><hosts><host>https://indexer.example:9200</host></hosts>
    <ssl><certificate_authorities><ca>/nonexistent/ca.pem</ca></certificate_authorities></ssl></indexer>
  <cluster><name>wazuh</name><node_name>node-a</node_name><node_type>worker</node_type></cluster>
</wazuh_config>"""


def _serve_once(path, handler):
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(path)
    srv.listen(1)

    def run():
        c, _ = srv.accept()
        try:
            handler(c)
        finally:
            c.close()
            srv.close()
    t = threading.Thread(target=run, daemon=True)
    t.start()
    return t


class TestConfig(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.conf = os.path.join(self.tmp, 'wazuh-manager.conf')
        with open(self.conf, 'w') as fh:
            fh.write(CONF)

    def test_node_and_role(self):
        self.assertEqual(jt5.node_name(self.conf), 'node-a')
        self.assertFalse(jt5.is_master(self.conf))

    def test_no_cluster_section_is_master(self):
        with open(self.conf, 'w') as fh:
            fh.write('<wazuh_config></wazuh_config>')
        self.assertTrue(jt5.is_master(self.conf))

    def test_is_5x_needs_the_engine_binary(self):
        self.assertFalse(jt5.is_5x(self.tmp))
        os.makedirs(os.path.join(self.tmp, 'bin'))
        open(os.path.join(self.tmp, 'bin', 'wazuh-manager-analysisd'), 'w').close()
        self.assertTrue(jt5.is_5x(self.tmp))

    def test_indexer_from_config(self):
        ix = jt5.Indexer(user='u', password='p', conf=self.conf)
        self.assertEqual(ix.url, 'https://indexer.example:9200')


class TestEmit(unittest.TestCase):
    def test_ndjson_body(self):
        path = os.path.join(tempfile.mkdtemp(), 'ingest.sock')
        got = {}

        def handler(c):
            data = b''
            while b'\r\n\r\n' not in data:
                data += c.recv(4096)
            head, body = data.split(b'\r\n\r\n', 1)
            n = int([h for h in head.split(b'\r\n') if h.lower().startswith(b'content-length')][0].split(b':')[1])
            while len(body) < n:
                body += c.recv(4096)
            got['head'], got['body'] = head.decode(), body.decode()
            c.sendall(b'HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n')
        t = _serve_once(path, handler)
        ok, detail = jt5.emit_many('jt-php', ['{"a":1}', 'two\nlines'], agent_name='node-a', sock=path)
        t.join(5)
        self.assertTrue(ok, detail)
        self.assertIn('POST /events/enriched HTTP/1.1', got['head'])
        self.assertIn('application/x-ndjson', got['head'])
        lines = got['body'].split('\n')
        self.assertEqual(json.loads(lines[0][2:]), {'wazuh': {'agent': {'id': '000', 'name': 'node-a'}}})
        self.assertTrue(lines[0].startswith('H '))
        self.assertEqual(lines[1], 'E 1:jt-php:{"a":1}')
        self.assertEqual(lines[2], 'E 1:jt-php:two lines')      # one event per line
        self.assertEqual(lines[3], '')

    def test_refused(self):
        path = os.path.join(tempfile.mkdtemp(), 'ingest.sock')

        def handler(c):
            c.recv(65536)
            c.sendall(b'HTTP/1.1 400 Bad Request\r\nContent-Length: 5\r\n\r\nnope!')
        t = _serve_once(path, handler)
        ok, detail = jt5.emit('x', 'y', sock=path)
        t.join(5)
        self.assertFalse(ok)
        self.assertIn('400', detail)

    def test_no_socket(self):
        ok, detail = jt5.emit('x', 'y', sock='/nonexistent/sock')
        self.assertFalse(ok)
        self.assertIn('engine ingest socket', detail)

    def test_nothing_to_send(self):
        self.assertEqual(jt5.emit_many('x', [], sock='/nonexistent/sock'), (True, ''))


class TestWdb(unittest.TestCase):
    def test_agents_pages(self):
        path = os.path.join(tempfile.mkdtemp(), 'wdb.sock')
        rows = [{'id': i, 'name': 'a%d' % i} for i in range(1, 503)]
        seen = []
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(path)
        srv.listen(5)

        def run():
            for _ in range(2):
                c, _ = srv.accept()
                n = struct.unpack('<I', c.recv(4))[0]
                cmd = c.recv(n).decode()
                seen.append(cmd)
                last = int(cmd.split('id > ')[1].split()[0])
                out = ('ok ' + json.dumps([r for r in rows if r['id'] > last][:500])).encode()
                c.sendall(struct.pack('<I', len(out)) + out)
                c.close()
            srv.close()
        t = threading.Thread(target=run, daemon=True)
        t.start()
        got = jt5.agents(sock=path)
        t.join(5)
        self.assertEqual(len(got), 502)
        self.assertTrue(seen[0].startswith('global sql SELECT id,name'))
        self.assertIn('id > 500', seen[1])
        self.assertNotIn('node_name', seen[0])


class TestIndexerScan(unittest.TestCase):
    def test_search_after_paging_and_partial_answers(self):
        ix = jt5.Indexer(user='u', password='p', conf='/nonexistent')
        pages = [{'hits': {'hits': [{'_id': str(i), 'sort': [i]} for i in range(3)]}},
                 {'hits': {'hits': [{'_id': '3', 'sort': [3]}]}}]
        bodies = []

        def call(method, path, body=None):
            bodies.append(body)
            return pages[len(bodies) - 1]
        ix.call = call
        got = [h['_id'] for h in ix.scan('i', page=3)]
        self.assertEqual(got, ['0', '1', '2', '3'])
        self.assertNotIn('search_after', bodies[0])
        self.assertEqual(bodies[1]['search_after'], [2])
        ix.call = lambda *a, **k: {'_shards': {'failed': 1}, 'hits': {'hits': []}}
        with self.assertRaises(RuntimeError):
            ix.search('i', {})


class TestFindings(unittest.TestCase):
    def test_finding_as_alert(self):
        src = {'@timestamp': '2026-12-20T09:30:46Z', 'event': {'original': 'raw line'},
               'wazuh': {'rule': {'sigma_id': 'jt-fail2ban-131001', 'level': 'high', 'title': 'banned',
                                  'tags': ['high', 'jt.rule.131001']},
                         'agent': {'id': '000', 'name': 'manager'}, 'cluster': {'node': 'manager'},
                         'protocol': {'location': '/var/log/fail2ban.log'}, 'integration': {'name': 'jt-fail2ban'}}}
        a = jt5.finding_as_alert(src, 'abc')
        self.assertEqual(a['rule']['id'], '131001')
        self.assertEqual(a['rule']['level'], 12)
        self.assertEqual(a['rule']['description'], 'banned')
        self.assertEqual(a['location'], '/var/log/fail2ban.log')
        self.assertEqual(a['full_log'], 'raw line')
        self.assertEqual(a['id'], 'abc')
        self.assertEqual(jt5.rule_number('jt-x-906100'), '906100')

    def test_levels(self):
        self.assertEqual(jt5.severities_from(12), ['high', 'critical'])
        self.assertEqual(jt5.severities_from(0), ['informational', 'low', 'medium', 'high', 'critical'])
        self.assertEqual(jt5.level_number('critical'), 15)
        self.assertEqual(jt5.level_number('nonsense'), 0)


class TestPack5ScriptInstall(unittest.TestCase):
    """The 5.x install of a pack's manager scripts: only those named in v5/manager.yml, with jt5.py,
    scheduled with --wazuh-path pointing at the 5.x home."""

    def setUp(self):
        sys.path.insert(0, os.path.join(ROOT, '.vendor'))
        from lib import web_ui
        self.web_ui = web_ui
        self.tmp = tempfile.mkdtemp()
        self.home = os.path.join(self.tmp, 'var-wazuh-manager')
        self.cron = os.path.join(self.tmp, 'cron.d')
        os.makedirs(self.cron)
        self.packs = os.path.join(self.tmp, 'packs')
        pd = os.path.join(self.packs, 'jt-demo')
        os.makedirs(os.path.join(pd, 'scripts'))
        os.makedirs(os.path.join(pd, 'v5'))
        for n in ('a.py', 'b.py'):
            with open(os.path.join(pd, 'scripts', n), 'w') as fh:
                fh.write('print(1)\n')
        with open(os.path.join(pd, 'manifest.json'), 'w') as fh:
            json.dump({'id': 'jt-demo', 'version': '1.0', 'scripts': [
                {'name': 'a.py', 'dest': 'etc/jt-packs/bin/a.py', 'cron': '5 * * * *', 'args': '--wazuh-path {wazuh_path}'},
                {'name': 'b.py', 'dest': 'etc/jt-packs/bin/b.py', 'cron': '6 * * * *', 'args': ''}]}, fh)
        with open(os.path.join(pd, 'v5', 'manager.yml'), 'w') as fh:
            fh.write('scripts: [a.py]\nlists: [demo-list]\n')
        os.makedirs(os.path.join(pd, 'lists'))
        with open(os.path.join(pd, 'lists', 'demo-list'), 'w') as fh:
            fh.write('shipped:1\n')
        self.saved = (web_ui.PACK_CRON_DIR, web_ui.PACKS_DIR, dict(web_ui.WAZUH_LAYOUTS[5]))
        web_ui.PACK_CRON_DIR = self.cron
        web_ui.PACKS_DIR = self.packs
        web_ui.WAZUH_LAYOUTS[5]['home'] = self.home
        self.app = web_ui.create_app()

    def tearDown(self):
        self.web_ui.PACK_CRON_DIR, self.web_ui.PACKS_DIR, layout = self.saved
        self.web_ui.WAZUH_LAYOUTS[5].clear()
        self.web_ui.WAZUH_LAYOUTS[5].update(layout)

    def _fn(self):
        return self.app.jtwm__pack5_scripts

    def test_install_and_remove(self):
        fn = self._fn()
        steps = fn('jt-demo')
        self.assertIn('not running on the 5.x manager', steps[0])       # no 5.x home here yet
        os.makedirs(self.home)
        steps = fn('jt-demo')
        bindir = os.path.join(self.home, 'etc', 'jt-packs', 'bin')
        self.assertTrue(os.path.isfile(os.path.join(bindir, 'a.py')))
        self.assertTrue(os.path.isfile(os.path.join(bindir, 'jt5.py')))
        self.assertFalse(os.path.exists(os.path.join(bindir, 'b.py')))  # not 5.x ready
        with open(os.path.join(self.cron, 'jt-jt-demo')) as fh:
            cron = fh.read()
        self.assertIn('5 * * * * root', cron)
        self.assertIn('%s/etc/jt-packs/bin/a.py --wazuh-path %s' % (self.home, self.home), cron)
        self.assertNotIn('b.py', cron)
        self.assertTrue(any('master node only' in s for s in steps))
        lst = os.path.join(self.home, 'etc', 'lists', 'demo-list')
        with open(lst) as fh:
            self.assertEqual(fh.read(), 'shipped:1\n')
        with open(lst, 'w') as fh:
            fh.write('site:1\n')
        steps = fn('jt-demo')                                           # an update keeps the site's list
        with open(lst) as fh:
            self.assertEqual(fh.read(), 'site:1\n')
        self.assertTrue(any('kept the copy' in s for s in steps))
        fn('jt-demo', remove=True)
        self.assertFalse(os.path.exists(os.path.join(self.cron, 'jt-jt-demo')))
        self.assertFalse(os.path.exists(os.path.join(bindir, 'a.py')))
        self.assertTrue(os.path.exists(os.path.join(bindir, 'jt5.py')))  # shared with other packs

    def test_a_script_for_every_node(self):
        yml = os.path.join(self.packs, 'jt-demo', 'v5', 'manager.yml')
        with open(yml, 'a') as fh:
            fh.write('\nevery_node: true\n')
        self.assertIn('on every node and add', self._fn()('jt-demo')[0])
        os.makedirs(self.home)
        steps = self._fn()('jt-demo')
        self.assertFalse(any('master node only' in s for s in steps))
        self.assertTrue(any('every worker' in s and 'jt-jt-demo' in s for s in steps))

    def test_a_script_only_5x_has(self):
        pd = os.path.join(self.packs, 'jt-demo', 'v5')
        os.makedirs(os.path.join(pd, 'scripts'))
        with open(os.path.join(pd, 'scripts', 'own.py'), 'w') as fh:
            fh.write('print(5)\n')
        with open(os.path.join(pd, 'manager.yml'), 'w') as fh:
            fh.write('own:\n  - name: own.py\n    cron: "* * * * *"\n')
        os.makedirs(self.home)
        self._fn()('jt-demo')
        dest = os.path.join(self.home, 'etc', 'jt-packs', 'bin', 'own.py')
        self.assertTrue(os.path.isfile(dest))
        with open(os.path.join(self.cron, 'jt-jt-demo')) as fh:
            self.assertIn('* * * * * root', fh.read())
        self._fn()('jt-demo', remove=True)
        self.assertFalse(os.path.exists(dest))
        with open(os.path.join(pd, 'manager.yml'), 'w') as fh:
            fh.write('own:\n  - name: ../own.py\n')
        with self.assertRaises(ValueError):
            self._fn()('jt-demo')

    def test_pack_without_manager_yml(self):
        os.remove(os.path.join(self.packs, 'jt-demo', 'v5', 'manager.yml'))
        self.assertEqual(self._fn()('jt-demo'), [])


if __name__ == '__main__':
    unittest.main()
