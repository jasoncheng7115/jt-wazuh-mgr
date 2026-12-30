"""ai_customers: whose agents are whose, the overview and the report of one customer."""
import os
import sys
import time
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, 'tests'))
from lib import ai_cases, ai_customers, ai_health, ai_indexer, ai_patch, ai_risk, ai_store, web_ui  # noqa: E402
from test_ai import RouteBase  # noqa: E402
from test_ai_flows import case, member  # noqa: E402

AGENTS = [{'id': '000', 'name': 'manager', 'status': 'active', 'group': 'acme'}, {'id': '001', 'name': 'web-01', 'status': 'active', 'group': 'default,acme'},
          {'id': '002', 'name': 'ACME-DB', 'status': 'disconnected', 'group': ['default']}, {'id': '003', 'name': 'beta-1', 'status': 'active', 'group': 'beta'}, {'id': '004', 'name': 'lost', 'status': 'active'}]
CUSTOMERS = [{'name': 'Acme', 'groups': ['acme'], 'agents': ['acme-*']}, {'name': 'Beta', 'groups': ['beta'], 'agents': []}]


class TestCustomers(RouteBase):
    def setUp(self):
        super().setUp()
        self.settings = dict(ai_store.load_settings(), customers=CUSTOMERS)
        ai_store.save_settings(self.settings)
        now = time.time()
        rows = {'rows': [{'kind': 'agent', 'name': 'beta-1', 'score': 90, 'band': 'critical', 'inputs': [{'description': 'secret of beta'}]}, {'kind': 'account', 'name': 'web-01', 'score': 80, 'band': 'high', 'inputs': []},
                         {'kind': 'agent', 'name': 'web-01', 'score': 41.6, 'band': 'medium', 'inputs': [{'description': 'why'}]}]}
        gap = lambda agent, **k: dict({'code': 'log_silent', 'agent': agent, 'source': '/x', 'severity': 'high', 'first': now, 'expected': None}, **k)    # noqa: E731
        item = lambda agent, p: {'key': agent + '|openssl', 'agent_id': agent, 'agent': agent, 'package': 'openssl', 'priority': p, 'cves': 3}    # noqa: E731
        ai_patch.store({'items': [item('web-01', 1), item('ACME-DB', 3), item('beta-1', 1)]}, now=now - 8 * 86400)
        for target, attr, value in ((ai_risk, 'view', rows), (ai_health, 'view', {'rows': [gap('web-01'), gap('web-01', expected={'by': 'x'}), gap('beta-1'), gap('ACME-DB', severity='low')]})):
            p = mock.patch.object(target, attr, return_value=value)
            p.start()
            self.addCleanup(p.stop)

    def test_what_a_customer_is(self):
        ok = ai_customers.clean([{'name': ' b ', 'groups': ['g', 'g', ' ']}, {'name': 'A', 'agents': ['x*']}])
        self.assertEqual(ok, [{'name': 'A', 'groups': [], 'agents': ['x*']}, {'name': 'b', 'groups': ['g'], 'agents': []}])
        for bad in ('x', [{}], [{'name': 'a'}], [{'name': 'a', 'groups': 'g'}], [{'name': 'a', 'groups': ['g']}, {'name': 'A', 'groups': ['g']}], [{'name': 'a\nb', 'groups': ['g']}], [{'name': 'a', 'agents': ['x' * 129]}], [None]):
            with self.assertRaises(ai_customers.CustomerError, msg=bad):
                ai_customers.clean(bad)
        self.assertFalse(ai_customers.belongs(CUSTOMERS[0], AGENTS[0]), 'the manager belongs to nobody')

    def test_overview(self):
        case([member(agent='web-01'), member(agent='beta-1')], opened=time.time() - 30 * 86400)
        d = ai_customers.overview(self.settings, AGENTS)
        a, b = d['rows']
        self.assertEqual((a['agents_list'], a['away'], a['risk'], a['band'], a['cases'], a['late'], a['gaps'], a['patches']), (['ACME-DB', 'web-01'], 1, 42, 'medium', 1, 1, 1, 1))
        self.assertEqual((b['count'], b['risk'], b['cases']), (1, 90, 1))
        self.assertEqual((d['nobody'], d['nobody_count']), (['lost'], 1))

    def alerts(self, index, body, *a, **k):
        self.asked = body['query']['bool']['filter']
        return {'hits': {'total': {'value': 500}}, 'aggregations': {'high': {'doc_count': 4, 'rules': {'buckets': [
            {'key': '100101', 'doc_count': 4, 'one': {'hits': {'hits': [{'_source': {'rule': {'level': 12, 'description': 'Web shell'}}}]}}, 'agents': {'buckets': [{'key': 'web-01'}]}}]}},
            'medium': {'doc_count': 30}, 'agents': {'buckets': [{'key': 'web-01', 'doc_count': 500}]}}}

    def test_the_report_names_nobody_else(self):
        now = time.time()
        shared = case([member(agent='web-01', text='on web'), member(agent='beta-1', level=15, text='secret of beta')], opened=now - 100)
        case([member(agent='beta-1')])
        old = case([member(agent='web-01')], opened=now - 40 * 86400, ts=now - 40 * 86400)
        ai_store._write("UPDATE ai_case SET status='closed', closed=? WHERE id=?", (now - 35 * 86400, old))
        with mock.patch.object(ai_indexer, 'search', self.alerts):
            d = ai_customers.report('Acme', 30, self.settings, AGENTS)
            self.assertEqual(len(ai_customers.report('Acme', 90, self.settings, AGENTS)['cases']), 2)
        self.assertEqual([(c['id'], c['title'], c['agents'], c['level'], c['elsewhere']) for c in d['cases']], [(shared, 'on web', ['web-01'], 12, True)])
        self.assertNotIn('beta', str(d))
        self.assertIn({'terms': {'agent.name': ['ACME-DB', 'web-01']}}, self.asked)
        self.assertEqual((d['alerts']['high'], d['agents'], d['patches']['urgent'], d['patches']['top'][0]['cves'], len(d['gaps'])), (4, {'count': 2, 'away': ['ACME-DB']}, 1, 3, 2))
        with mock.patch.object(ai_indexer, 'search', side_effect=ai_indexer.IndexerError('down')):
            d = ai_customers.report('Acme', 7, self.settings, AGENTS)
        self.assertEqual((d['alerts'], d['alerts_error']), (None, 'down'), 'missing alerts are not "no alerts"')
        for name, days in (('Nobody', 30), ('Acme', 31)):
            with self.assertRaises(ai_customers.CustomerError):
                ai_customers.report(name, days, self.settings, AGENTS)
        with self.assertRaises(ai_customers.CustomerError):
            ai_customers.report('Beta', 30, self.settings, AGENTS[:2])

    def test_routes(self):
        put = lambda b: self.client.put('/api/soc/customers', json=b)    # noqa: E731
        with mock.patch.object(web_ui.WazuhAPISession, 'get_agents', return_value=AGENTS):
            d = self.client.get('/api/soc/customers').get_json()
            self.assertEqual([r['count'] for r in d['rows']], [2, 1])
            self.assertEqual(self.client.get('/api/soc/customers/report?name=Acme').status_code, 409, 'no indexer connection')
            with mock.patch.object(ai_indexer, 'load_conn', return_value={'url': 'x'}), mock.patch.object(ai_indexer, 'search', self.alerts):
                self.assertEqual(self.client.get('/api/soc/customers/report?name=Acme&days=7').get_json()['name'], 'Acme')
                self.assertEqual(self.client.get('/api/soc/customers/report?name=Acme&days=x').status_code, 400)
                self.assertEqual(self.client.get('/api/soc/customers/report?name=No').status_code, 404)
        with mock.patch.object(web_ui.WazuhAPISession, 'get_agents', side_effect=RuntimeError('down')):
            self.assertEqual(self.client.get('/api/soc/customers').status_code, 502)
        self.assertEqual(put({'was': [], 'customers': []}).status_code, 409, 'someone else changed them')
        self.assertEqual(put({'was': CUSTOMERS, 'customers': [{}]}).status_code, 400)
        self.assertEqual(put({'was': CUSTOMERS, 'customers': CUSTOMERS[:1]}).status_code, 200)
        self.assertEqual([c['name'] for c in ai_store.load_settings()['customers']], ['Acme'])


if __name__ == '__main__':
    unittest.main()
