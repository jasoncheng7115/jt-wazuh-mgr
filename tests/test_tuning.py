"""Rule tuning (v1.70.0): which rules take attention without telling anything, what their alerts have in common, and
the exception a person can review. The queries run on the small search engine of the browser tests, on 4.x alerts and
on the 5.x findings they correspond to."""
import json
import re
import time
import unittest
import xml.etree.ElementTree as ET
from unittest import mock

import yaml

from test_soc import DAY, Index  # noqa: E402  (test_soc puts the paths in place)
from lib import ai_auto, ai_cases, ai_indexer, ai_store, ai_tools, ai_tuning  # noqa: E402
from test_ai import RouteBase  # noqa: E402

WEB, DB, MGR = ('001', 'web-01'), ('002', 'db-01'), ('000', 'mgr-01')


class TestShape(unittest.TestCase):
    def test_the_fewest_values_that_explain_the_alerts(self):
        self.assertEqual(ai_tuning.few_values({'a': 90, 'b': 5, 'c': 5}, 100), (['a'], 90))
        self.assertEqual(ai_tuning.few_values({'a': 45, 'b': 40, 'c': 15}, 100), (['a', 'b'], 85))
        self.assertEqual(ai_tuning.few_values({c: 20 for c in 'abcde'}, 100), ([], 0))
        self.assertEqual(ai_tuning.few_values({}, 0), ([], 0))

    def test_the_deepest_common_folder(self):
        paths = {'/srv/app/cache/a%d' % i: 10 for i in range(9)}
        self.assertEqual(ai_tuning.common_folder(dict(paths, **{'/etc/x': 10}), 100), ('/srv/app/cache/', 90))
        self.assertEqual(ai_tuning.common_folder({'/a': 50, '/b': 50}, 100), ('', 0))
        self.assertEqual(ai_tuning.common_folder({'/srv/a/x': 50, '/opt/b/x': 50}, 100), ('', 0))
        self.assertEqual(ai_tuning.common_folder({'c:\\windows\\x': 100}, 100), ('', 0))

    def test_a_shell_or_a_system_folder_explains_nothing(self):
        def what(v, **kw):
            return dict({'dim': 'what', 'field': 'x', 'values': [v]}, **kw)
        for v in ('/usr/bin/bash', 'sh', '/usr/bin/python3.12', 'C:\\\\Windows\\\\System32\\\\cmd.exe', 'C:\\x\\PowerShell.exe'):
            self.assertTrue(ai_tuning.general(what(v)), v)
        for v in ('/usr/sbin/tcpdump', 'C:\\\\Tools\\\\backup.exe', '/opt/bash/run', 'dns.example.com'):
            self.assertFalse(ai_tuning.general(what(v)), v)
        for v in ('/etc/', '/etc/systemd/system/', '/tmp/x/', '/dev/shm/', '/home/joe/', '/usr/lib/x/', '/lib64/x/'):
            self.assertTrue(ai_tuning.general(what(v, folder=True)), v)
        for v in ('/srv/app/', '/var/www/site/cache/', '/etcetera/x/'):
            self.assertFalse(ai_tuning.general(what(v, folder=True)), v)

    def test_states(self):
        host, src = {'dim': 'host', 'values': ['a']}, {'dim': 'source', 'values': ['10.0.0.5']}
        acc, what = {'dim': 'account', 'values': ['x']}, {'dim': 'what', 'values': ['/srv/x']}
        st = ai_tuning.state_of
        self.assertEqual(st([host, what], False, ''), 'ready')
        self.assertEqual(st([src, acc], False, ''), 'ready')
        self.assertEqual(st([host, src], False, ''), 'broad')
        self.assertEqual(st([host], False, ''), 'broad')
        self.assertEqual(st([host], False, '', 7, 1), 'no_shape')          # the only host that raises it
        self.assertEqual(st([host], True, ''), 'public')
        self.assertEqual(st([], False, ''), 'no_shape')
        self.assertEqual(st([], True, ''), 'public')
        self.assertEqual(st([host, what], False, 'case'), 'blocked')
        self.assertEqual(st([host, what], False, 'case', 5), 'volume')


class TestText(unittest.TestCase):
    RULE = {'rule_id': '550', 'count': 100, 'covered': 95, 'description': 'Odd <b> & "text" --> $(x)'}

    def xml(self, shape, level=3, managers=()):
        text = ai_tuning.rule_xml(self.RULE, shape, level, 119000, managers)
        return text, ET.fromstring(text).find('rule')

    def test_a_child_rule_with_literal_values(self):
        text, r = self.xml([{'dim': 'host', 'field': 'agent.name', 'values': ['web-01']},
                            {'dim': 'what', 'field': 'syscheck.path', 'values': ['/srv/a.b/'], 'folder': True}])
        self.assertEqual((r.get('id'), r.get('level'), r.find('if_sid').text), ('119000', '3', '550'))
        loc = r.find('location')
        self.assertEqual(loc.get('type'), 'pcre2')
        self.assertTrue(re.search(loc.text, '(web-01) any->syscheck'))
        self.assertFalse(re.search(loc.text, '(web-012) any->syscheck'))
        self.assertFalse(re.search(loc.text, 'syscheck'))
        f = r.find('field')
        self.assertEqual(f.get('name'), 'file')
        self.assertTrue(re.search(f.text, '/srv/a.b/c'))
        self.assertFalse(re.search(f.text, '/srv/aXb/c'))
        self.assertNotIn('$', r.find('description').text)

    def test_the_manager_itself_has_no_name_in_the_location(self):
        host = {'dim': 'host', 'field': 'agent.name', 'values': ['mgr-01']}
        loc = self.xml([host], managers=['mgr-01'])[1].find('location').text
        self.assertTrue(re.search(loc, '/var/log/auth.log'))
        self.assertFalse(re.search(loc, '(web-01) any->/var/log/auth.log'))
        loc = self.xml([dict(host, values=['mgr-01', 'web-01'])], managers=['mgr-01'])[1].find('location').text
        self.assertTrue(re.search(loc, '/var/log/auth.log') and re.search(loc, '(web-01) any->x'))
        self.assertFalse(re.search(loc, '(db-01) any->x'))

    def test_characters_xml_reserves_become_codes(self):
        v = 'C:\\\\a & b\\\\<x>.exe'
        text, r = self.xml([{'dim': 'what', 'field': 'data.win.eventdata.image', 'values': [v]}])
        f = r.find('field')
        self.assertEqual(f.get('name'), 'win.eventdata.image')
        self.assertNotIn('&amp;', text)
        self.assertTrue(re.search(f.text, v))

    def test_static_fields_have_their_own_elements(self):
        _t, r = self.xml([{'dim': 'source', 'field': 'data.srcip', 'values': ['10.0.0.5', '10.0.0.6']},
                          {'dim': 'account', 'field': 'data.dstuser', 'values': ['svc', 'bot']},
                          {'dim': 'what', 'field': 'data.url', 'values': ['/health?x=1']}])
        self.assertEqual([e.text for e in r.findall('srcip')], ['10.0.0.5', '10.0.0.6'])
        self.assertTrue(re.search(r.find('user').text, 'bot') and not re.search(r.find('user').text, 'robot'))
        self.assertTrue(re.search(r.find('url').text, '/health?x=1'))
        self.assertEqual(r.findall('field'), [])

    def test_a_filter_for_5x(self):
        text = ai_tuning.sigma_filter([{'dim': 'host', 'field': 'agent.name', 'values': ['web-01', "o'x*"]},
                                       {'dim': 'what', 'field': 'syscheck.path', 'values': ['/srv/app/'], 'folder': True}])
        d = yaml.safe_load(text.replace('(the condition the rule has now)', 'selection'))['detection']
        self.assertEqual(d['filter_known'], {'wazuh.agent.name': ['web-01', "o'x\\*"], 'file.path|startswith': '/srv/app/'})
        self.assertTrue(d['condition'].endswith('and not filter_known'))


class Tune(Index):
    def daily(self, rule, level, agent, per_day, days=range(0, 7), **kw):
        for d in days:
            self.add(rule, level, d * DAY + 60, agent, per_day, **kw)

    def rows(self):
        return {r['rule_id']: r for r in ai_tuning.compute({})['rows']}


class TestCompute(Tune):
    def test_one_program_on_one_host(self):
        self.daily(100300, 10, WEB, 5, data={'command': '/opt/backup/run', 'srcuser': 'svc'})
        self.add(100300, 10, 90, DB, 2, data={'command': '/bin/other', 'srcuser': 'joe'})
        r = self.rows()['100300']
        self.assertEqual((r['state'], r['count'], r['covered'], r['hosts']), ('ready', 37, 35, 2))
        self.assertEqual([(c['dim'], c['values']) for c in r['shape']],
                         [('host', ['web-01']), ('account', ['svc']), ('what', ['/opt/backup/run'])])
        self.assertEqual(ai_indexer.count('wazuh-alerts-*', {'query_string': {'query': r['query']}}), 35)

    def test_a_folder_of_ever_new_files(self):
        for i in range(400):
            self.add(550, 7, (i % 7) * DAY + 60 + i * 0.01, WEB, syscheck={'path': '/srv/app/cache/%d' % i})
        self.add(550, 7, 90, DB, 20, syscheck={'path': '/etc/passwd'})
        r = self.rows()['550']
        self.assertEqual((r['state'], r['covered']), ('ready', 400))
        self.assertEqual(r['shape'][-1], {'dim': 'what', 'field': 'syscheck.path', 'values': ['/srv/app/cache/'], 'folder': True})

    def test_what_is_rare_or_one_burst_is_left_alone(self):
        self.daily(1, 12, WEB, 1, days=range(0, 4))         # 4 alerts of level 12
        self.add(2, 10, 60, WEB, 500)                       # one day
        self.daily(3, 7, WEB, 5)                            # 35 of level 7
        self.assertEqual(self.rows(), {})

    def test_records_get_no_exception(self):
        self.daily(5501, 3, WEB, 75, data={'dstuser': 'root', 'srcip': '10.0.0.5'})
        r = self.rows()['5501']
        self.assertEqual((r['state'], r['shape']), ('volume', []))
        self.assertFalse(ai_tuning.offered(r))

    def test_outside_addresses_are_never_part_of_it(self):
        self.daily(5712, 10, WEB, 9, data={'srcip': '198.51.100.7', 'dstuser': 'root'})
        r = self.rows()['5712']
        self.assertEqual([c['dim'] for c in r['shape']], ['host', 'account'])
        self.assertEqual(r['state'], 'public')

    def test_many_different_outside_addresses(self):
        for i in range(90):
            self.add(31151, 10, (i % 7) * DAY + 60 + i, WEB, data={'srcip': '198.51.100.%d' % i})
        self.assertEqual(self.rows()['31151']['state'], 'public')

    def test_hosts_explain_nothing_when_they_are_all_there_are(self):
        self.daily(2904, 7, WEB, 5)
        self.daily(2904, 7, DB, 5)
        self.assertEqual(self.rows()['2904']['state'], 'no_shape')

    def test_vulnerabilities_belong_to_the_patch_plan(self):
        self.daily(23505, 10, WEB, 9, groups=('vulnerability-detector',))
        self.assertEqual(self.rows(), {})

    def test_what_people_and_the_ai_said(self):
        for rule in (100300, 100301, 100302):
            self.daily(rule, 10, WEB, 5, data={'command': '/opt/backup/run'})
        ai_store.close_incident('100300', '001', 'joe', 'backup')
        aid = ai_store.add_analysis({'rule_id': '100301', 'agent_id': '001', 'user': 'x', 'server': 's', 'model': 'm', 'lang': 'en'})
        ai_store.finish_analysis(aid, {'status': 'done', 'verdict': 'suspicious', 'confidence': 'low', 'result': {}, 'evidence': {}, 'unverified': [], 'tokens': 1, 'elapsed_ms': 1})
        cid = ai_cases.create('A case', 10, 'joe', '', 'test')
        ai_store._write('UPDATE ai_case SET members=? WHERE id=?', (json.dumps([{'rule_id': '100302', 'agent_id': '001'}]), cid))
        r = self.rows()
        self.assertEqual((r['100300']['state'], r['100300']['harmless']), ('ready', 1))
        self.assertEqual((r['100301']['state'], r['100301']['blocked']), ('blocked', 'bad'))
        self.assertEqual((r['100302']['state'], r['100302']['blocked'], r['100302']['case']), ('blocked', 'case', cid))

    def test_the_most_attention_first(self):
        self.daily(10, 7, WEB, 20)
        self.daily(11, 12, WEB, 20)
        self.assertEqual([r['rule_id'] for r in ai_tuning.compute({})['rows']], ['11', '10'])


class TestComputeOn5x(TestCompute):
    five = True

    def test_the_most_attention_first(self):
        self.daily(10, 7, WEB, 20)
        self.daily(11, 13, WEB, 20)
        self.assertEqual([r['rule_id'][-2:] for r in ai_tuning.compute({})['rows']], ['11', '10'])

    def test_what_is_rare_or_one_burst_is_left_alone(self):
        self.daily(1, 12, WEB, 1, days=range(0, 4))
        self.add(2, 10, 60, WEB, 500)
        self.daily(3, 7, WEB, 5)
        self.assertEqual(self.rows(), {})


class TestKept(Tune):
    def setUp(self):
        super().setUp()
        self.daily(100300, 10, WEB, 5, data={'command': '/opt/backup/run'})
        self.daily(100400, 12, WEB, 5)
        self.add(100400, 12, 90, DB, 2)
        self.daily(510, 7, MGR, 9)
        ai_tuning.refresh({})

    def test_the_text_takes_a_free_number(self):
        e = ai_tuning.exception('100300', 3, {'119000', 119001})
        self.assertEqual((e['id'], e['level'], e['kind']), (119002, 3, 'xml'))
        self.assertEqual(ai_tuning.exception('100300', 0)['level'], 0)
        self.assertEqual(ai_tuning.exception('100300', 9)['level'], 3)
        with self.assertRaises(ai_tuning.TuningError):
            ai_tuning.exception('100300', 3, {str(i) for i in range(ai_tuning.FIRST_ID, ai_tuning.LAST_ID + 1)})

    def test_none_for_a_serious_rule_that_only_a_host_explains(self):
        r = ai_tuning.row('100400')
        self.assertEqual((r['state'], r['sensitive']), ('broad', True))
        with self.assertRaises(ai_tuning.TuningError):
            ai_tuning.exception('100400', 3)
        with self.assertRaises(ai_tuning.TuningError):
            ai_tuning.exception('9', 3)

    def test_marked_as_right_until_the_days_are_over(self):
        ai_tuning.set_keep('100300', 5, 'joe', 'known')
        v = ai_tuning.view()
        self.assertEqual({r['rule_id']: bool(r['keep']) for r in v['rows']}['100300'], True)
        self.assertEqual(v['counts']['ready'], 0)
        ai_tuning.refresh({})                       # computing again does not forget it
        self.assertTrue(next(r for r in ai_tuning.view()['rows'] if r['rule_id'] == '100300')['keep'])
        with mock.patch('time.time', return_value=time.time() + 6 * 86400):
            self.assertIsNone(next(r for r in ai_tuning.view()['rows'] if r['rule_id'] == '100300')['keep'])
        ai_tuning.set_keep('100300', 0, 'joe', '')
        self.assertEqual(ai_tuning.view()['counts']['ready'], 1)

    def test_the_chat_tool(self):
        ctx = ai_tools.Ctx(None, 'joe') if hasattr(ai_tools, 'Ctx') else None
        d = ai_tools.t_tuning({}, ctx, [])
        self.assertIn('100300', [r['rule_id'] for r in d['rows']])
        self.assertEqual([r['rule_id'] for r in ai_tools.t_tuning({'rule': '100400'}, ctx, [])['rows']], ['100400'])
        json.dumps(d)

    def test_it_is_computed_once_a_day(self):
        self.assertFalse(ai_tuning.stale(ai_auto.HUNT_AGE))
        with mock.patch('time.time', return_value=time.time() + 86400):
            self.assertTrue(ai_tuning.stale(ai_auto.HUNT_AGE))


class TestRoutes(RouteBase):
    def call(self, method, path, body=None):
        r = self.client.open(path, method=method, data=json.dumps(body or {}), content_type='application/json', headers={'X-Requested-With': 'XMLHttpRequest'})
        return r.status_code, r.get_json()

    def test_without_an_indexer_they_say_so(self):
        with mock.patch.object(ai_indexer, 'load_conn', return_value=None):
            status, d = self.call('GET', '/api/soc/tuning')
            self.assertEqual((status, d['indexer'], d['rows']), (200, False, []))
            self.assertEqual(self.call('POST', '/api/soc/tuning/refresh')[0], 400)

    def test_input_is_checked(self):
        for days in (None, 'x', -1, 366, True):
            self.assertEqual(self.call('POST', '/api/soc/tuning/550/keep', {'days': days})[0], 400)
        self.assertEqual(self.call('POST', '/api/soc/tuning/550/keep', {'days': 3})[0], 404)
        self.assertEqual(self.call('GET', '/api/soc/tuning/550/exception')[0], 404)


if __name__ == '__main__':
    unittest.main()
