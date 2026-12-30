"""ai_blast: what is in reach from one host, from the recorded logins and from jt-ipam."""
import os
import sys
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, 'tests'))
from lib import ai_blast, ai_indexer, ai_intel, ai_logins, ai_store  # noqa: E402
from test_ai import RouteBase  # noqa: E402

ADDRESSES = {'10.0.0.5': 'web', '10.0.0.6': 'db', '10.0.0.9': 'pc', '172.31.255.5': 'web'}
# (host, account, source, how often)
LOGINS = [('web', 'alice', '10.0.0.9', 5), ('web', 'root', '10.0.0.9', 2), ('web', 'WEB$', '10.0.0.9', 9), ('web', 'bob', '203.0.113.7', 1),
          ('db', 'svc', '10.0.0.5', 40), ('db', 'alice', '10.0.0.9', 3), ('mail', 'alice', '10.0.0.9', 1), ('mail', 'root', '10.0.0.9', 1),
          ('web', 'svc', '10.0.0.5', 7)]
IPAM = {'enabled': True, 'url': 'https://ipam.example', 'api_key': 'jt_x', 'fingerprint': '', 'verify_ssl': True}
DOSSIER = {'found': True, 'global_read': True, 'address': {'hostname': 'web', 'device': 'Web server', 'subnet': '10.0.0.0/24', 'subnet_description': 'DMZ', 'owner': None},
           'dns': [{'name': 'www.example.com', 'type': 'A'}, {'name': '5.0.0.10.in-addr.arpa', 'type': 'PTR'}], 'public_names': [{'name': 'shop.example.com'}],
           'nat': [{'name': 'https', 'port': 443, 'protocol': 'tcp', 'disabled': False}, {'name': 'ssh', 'port': 22, 'port_to': 23, 'src_ip': '198.51.100.4', 'disabled': False},
                   {'name': 'old', 'port': 21, 'disabled': True}],
           'virtualization': {'vm': 'web', 'node': 'node-1', 'cluster': 'main', 'vmid': 7}, 'firewall_refs': {'aliases': [{'name': 'servers'}], 'rules': [{}, {}]}}


class FakeIndexer:
    """Answers the terms-in-terms queries of ai_blast from LOGINS, reading the filters of the query."""

    def __init__(self, major):
        self.lay = ai_logins.L5 if major >= 5 else ai_logins.L4
        self.bodies = []

    def keep(self, f, row):
        lay, (host, account, source, _n) = self.lay, row
        acct, addr = lay.accounts[0]
        value = {lay.host: host, acct: account, addr: source}
        if 'term' in f:
            (k, v), = f['term'].items()
            return value.get(k) == v if k in value else True
        if 'terms' in f:
            (k, v), = f['terms'].items()
            return value[k] in v if k in value else k not in (lay.accounts[1][0], lay.accounts[1][1])
        if 'exists' in f:
            return f['exists']['field'] in value
        if 'bool' in f:
            return all(self.keep(x, row) for x in f['bool'].get('filter', [])) and not any(self.keep(x, row) for x in f['bool'].get('must_not', []))
        return True

    def search(self, index, body, *a, **kw):
        assert index == self.lay.index, index
        self.bodies.append(body)
        rows = [r for r in LOGINS if all(self.somewhere(f) if self.lay.success in ((f.get('bool') or {}).get('filter') or []) else self.keep(f, r)
                                         for f in body['query']['bool']['filter'])]
        acct, addr = self.lay.accounts[0]
        col = {self.lay.host: 0, acct: 1, addr: 2}
        (outer, spec), = body['aggs'].items()
        inner = next(k for k in spec['aggs'] if k != 'last')
        o, i = col.get(spec['terms']['field']), col.get(spec['aggs'][inner]['terms']['field'])
        if o is None or i is None:
            return {'aggregations': {outer: {'buckets': []}}}
        out = {}
        for r in rows:
            b = out.setdefault(r[o], {'key': r[o], 'doc_count': 0, inner: {'buckets': []}, 'last': {'value_as_string': '2026-12-01T00:00:00Z'}})
            b['doc_count'] += r[3]
            b[inner]['buckets'].append({'key': r[i], 'doc_count': r[3]})
        return {'aggregations': {outer: {'buckets': list(out.values())}}}

    def somewhere(self, f):                            # from_somewhere(): a login with a source address, in the first pair of fields
        return {'exists': {'field': self.lay.accounts[0][1]}} in f['bool']['filter']


class TestReach(unittest.TestCase):
    def run_on(self, host, major=4, settings=None):
        self.ix = FakeIndexer(major)
        with mock.patch.object(ai_indexer, 'server_major', return_value=major), mock.patch.object(ai_indexer, 'search', self.ix.search), \
                mock.patch.object(ai_logins, 'host_addresses', return_value=dict(ADDRESSES)):
            return ai_blast.compute(host, settings)

    def test_on_both_generations(self):
        for major in (4, 5):
            with self.subTest(major=major):
                d = self.run_on('web', major)
                self.assertEqual(d['addresses'], ['10.0.0.5', '172.31.255.5'])
                self.assertEqual([(a['account'], a['count'], a['hosts'], a['local_name']) for a in d['accounts']],
                                 [('svc', 7, ['db'], False), ('alice', 5, ['db', 'mail'], False), ('root', 2, [], True), ('bob', 1, [], False)])
                self.assertEqual(d['accounts'][1]['sources'], ['pc'])
                self.assertEqual(d['accounts'][3]['sources'], ['203.0.113.7'])
                self.assertEqual([(r['host'], r['accounts'], r['count']) for r in d['reached']], [('db', ['svc'], 40)])
                self.assertEqual((d['reach'], d['ipam']), (['db', 'mail'], None))

    def test_unknown_hosts(self):
        d = self.run_on('mail2')
        self.assertEqual((d['addresses'], d['accounts'], d['reached'], d['reach']), ([], [], [], []))
        for bad in ('', ' ', 'x' * 129, None):
            with self.assertRaises(ai_blast.BlastError):
                ai_blast.compute(bad)

    def test_with_jt_ipam(self):
        asked = []

        def call(cfg, method, path, **kw):
            asked.append((method, path, kw.get('bearer')))
            return {'dossier': DOSSIER if '10.0.0.5' in path else {'found': False}}
        with mock.patch.object(ai_intel, '_call', call):
            got = self.run_on('web', settings={'ipam': IPAM})['ipam']
        self.assertEqual(asked, [('GET', '/api/v1/investigate?ip=10.0.0.5', True), ('GET', '/api/v1/investigate?ip=172.31.255.5', True)])
        r = got['records'][0]
        self.assertEqual((r['names'], r['vm']['node'], r['rules'], r['aliases'], r['owner']), (['shop.example.com', 'www.example.com'], 'node-1', 2, ['servers'], ''))
        self.assertEqual([(o['port'], o['only_from']) for o in r['open']], [('443', ''), ('22-23', '198.51.100.4')])
        self.assertEqual(got['records'][1], {'address': '172.31.255.5', 'found': False})

    def test_a_jt_ipam_that_fails_leaves_the_logins(self):
        with mock.patch.object(ai_intel, '_call', side_effect=ai_intel.IntelError('the service refused the API key (HTTP 401)')) as call:
            d = self.run_on('web', settings={'ipam': IPAM})
        self.assertEqual((d['reach'], d['ipam']['records'], call.call_count), (['db', 'mail'], [], 1))
        self.assertIn('401', d['ipam']['error'])
        for odd in ([], {'x': 1}, {'dossier': None}, 'text'):
            with mock.patch.object(ai_intel, '_call', return_value=odd), self.assertRaises(ai_intel.IntelError):
                ai_blast.probe(IPAM)
        odd = {'found': True, 'address': 'x', 'nat': 'y', 'dns': [1, None], 'virtualization': [], 'firewall_refs': {'aliases': None}}
        with mock.patch.object(ai_intel, '_call', return_value={'dossier': odd}):
            self.assertEqual(ai_blast.dossier(IPAM, '10.0.0.5')['open'], [])


class TestSettings(RouteBase):
    def test_the_token_is_never_shown(self):
        r = self.post('/api/ai/settings', {'ipam': dict(IPAM, url='https://ipam.example/api/v1/')})
        self.assertEqual(r.status_code, 200, r.get_json())
        self.assertEqual(r.get_json()['settings']['ipam']['api_key'], ai_intel.MASK)
        self.assertEqual((ai_store.load_settings()['ipam']['url'], ai_store.load_settings()['ipam']['api_key']), ('https://ipam.example', 'jt_x'))
        self.post('/api/ai/settings', {'ipam': dict(IPAM, api_key=ai_intel.MASK, verify_ssl=False)})
        self.assertEqual(ai_store.load_settings()['ipam']['api_key'], 'jt_x', 'the mask keeps it')
        self.post('/api/ai/settings', {'ipam': dict(IPAM, enabled=False, url='https://elsewhere.example', api_key=ai_intel.MASK)})
        self.assertEqual(ai_store.load_settings()['ipam']['api_key'], '', 'but not for another address')
        for bad in ({'enabled': True}, dict(IPAM, url='ftp://x'), dict(IPAM, fingerprint='zz')):
            self.assertEqual(self.post('/api/ai/settings', {'ipam': bad}).status_code, 400, bad)

    def test_routes(self):
        self.assertEqual(self.client.get('/api/soc/blast?host=web').status_code, 409)               # no indexer connection
        self.assertEqual(self.post('/api/soc/blast/test', {}).status_code, 400)
        self.post('/api/ai/settings', {'ipam': IPAM})
        with mock.patch.object(ai_intel, '_call', return_value={'dossier': {'found': False}}):
            self.assertEqual(self.post('/api/soc/blast/test', {}).get_json(), {'ok': True})
        with mock.patch.object(ai_intel, '_call', side_effect=ai_intel.IntelError('no')):
            self.assertEqual(self.post('/api/soc/blast/test', {}).get_json(), {'ok': False, 'error': 'no'})
        with mock.patch.object(ai_indexer, 'load_conn', return_value={'url': 'x'}):
            self.assertEqual(self.client.get('/api/soc/blast').status_code, 400)
            with mock.patch.object(ai_blast, 'compute', side_effect=ai_indexer.IndexerError('down')):
                self.assertEqual(self.client.get('/api/soc/blast?host=web').status_code, 502)


if __name__ == '__main__':
    unittest.main()
