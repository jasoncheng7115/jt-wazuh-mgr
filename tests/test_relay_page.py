"""The syslog relay page: the routes behind it, and how the answers of a manager or an indexer are read.
Offline: the Wazuh API, the indexer and the alert file are replaced."""
import json
import os
import sys
import tempfile
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from lib import ai_indexer, ai_store, pack5, relay  # noqa: E402
from test_web_ui import WebUITestCase  # noqa: E402

LOG = '/var/log/jt-syslog-relay/'


def _stamp(age=0):
    return time.strftime('%Y-%m-%dT%H:%M:%S.000+0000', time.gmtime(time.time() - age))


def _alert(agent, file, data=None, age=0):
    return json.dumps({'timestamp': _stamp(age), 'agent': {'id': agent}, 'location': LOG + file, 'data': data or {}}) + '\n'


class TestIntegrationFor(unittest.TestCase):
    """Wazuh 5.x ships its device integrations switched off, so the page has to name the right one."""

    LINES = {
        '<166>%ASA-6-302013: Built outbound TCP connection 1': 'cisco-asa',
        '<189>45: Dec 22 10:00:00.123: %SYS-5-CONFIG_I: Configured from console': 'cisco-ios',
        '<189>date=2026-12-22 devname="FG" devid="FG1" logid="0000000013" type="traffic"': 'fortinet',
        '<30>device_name="SFW" log_type="Firewall" log_component="Firewall Rule" log_subtype="Denied"': 'sophos',
        '<134>id=firewall sn=0006B1 time="2026-12-22 10:00:00" fw=192.0.2.1 pri=6 c=262144': 'sonicwall-firewall',
        '<14>1 2026-12-22T10:00:00Z srx RT_FLOW - RT_FLOW_SESSION_DENY [junos]': 'juniper-srx',
        '<134>Dec 22 10:00:00 pf filterlog[311]: 4,,,1000000103,igb0,match,block,in,4': 'pfsense',
        '<4>kernel: [UFW BLOCK] IN=eth0 OUT= SRC=203.0.113.9 DST=192.0.2.1': 'iptables',
        '<38>Dec 22 10:00:00 host sshd[1]: Failed password for root': None,
        '{"event":"login"}': None,
    }

    def test_every_vendor(self):
        for line, want in self.LINES.items():
            with self.subTest(line=line):
                self.assertEqual(relay.integration_for(line), want)


class TestReadingAnswers(unittest.TestCase):
    def test_local_alerts(self):
        lines = [
            _alert('011', 'fw-hq.log', age=90000),                                 # older than a day
            _alert('011', 'fw-hq.log', age=60), _alert('011', 'fw-hq.log'),
            _alert('012', 'fw-hq.log'),                                             # another relay
            _alert('011', '_relay.log', {'relay': {'event': 'installed', 'devices': '3'}}, age=50),
            _alert('011', '_relay.log', {'relay': {'event': 'silent', 'device': 'sw', 'minutes': '60'}}),
            'not json ' + LOG + '\n', '{"location": "/var/log/syslog"}\n']
        got = relay.local_activity(lines, '011')
        self.assertEqual(list(got['files']), ['fw-hq'])
        self.assertEqual(got['files']['fw-hq']['count'], 2)
        self.assertEqual([(e['event'], e['device'], e['number']) for e in got['events']],
                         [('silent', 'sw', '60'), ('installed', '', '3')])          # newest first

    def test_local_test_record_of_any_agent(self):
        lines = [_alert('011', 'fw-hq.log', {'relay': {'test_id': '9LXVFUGD', 'device': 'fw-hq', 'proto': 'udp'}}),
                 _alert('011', 'fw-hq.log', {'text': '9LXVFUGD'})]                  # the ID only mentioned
        got = relay.local_activity(lines, '999', '9LXVFUGD')
        self.assertEqual([(e['event'], e['device'], e['proto']) for e in got['events']], [('test', 'fw-hq', 'udp')])

    def test_the_two_generations_give_the_same_event(self):
        four = {'timestamp': 't', 'agent': {'id': '011'}, 'data': {'relay': {'event': 'silent', 'device': 'sw', 'ip': '192.0.2.2', 'minutes': '60'}}}
        five = {'@timestamp': 't', 'wazuh': {'agent': {'id': '011'}}, 'event': {'action': 'silent', 'reason': '60'},
                'service': {'target': {'name': 'sw'}}, 'source': {'address': '192.0.2.2'}}
        self.assertEqual(relay.event(four, 4), relay.event(five, 5))

    def test_indexer_answer(self):
        got = relay.read_activity({'aggregations': {
            'files': {'buckets': [{'key': LOG + 'fw-hq.log', 'doc_count': 7, 'last': {'value_as_string': 'T'}},
                                  {'key': LOG + '_relay.log', 'doc_count': 1}]},
            'own': {'newest': {'hits': {'hits': [{'_source': {'event': {'action': 'unlisted'}, 'source': {'address': '192.0.2.9'}}}]}}}}}, 5)
        self.assertEqual(got['files'], {'fw-hq': {'count': 7, 'last': 'T'}})
        self.assertEqual((got['events'][0]['event'], got['events'][0]['ip']), ('unlisted', '192.0.2.9'))
        self.assertEqual(relay.read_activity({}, 5), {'files': {}, 'events': []})

    def test_queries_use_the_fields_of_the_generation(self):
        self.assertIn('wazuh.protocol.location', json.dumps(relay.activity_query('011', 5)))
        self.assertNotIn('wazuh.protocol.location', json.dumps(relay.activity_query('011', 4)))
        self.assertIn('data.relay.test_id', json.dumps(relay.test_query('9LXVFUGD', 4)))


class RelayRoutes(WebUITestCase):
    version = '4.14.9'

    def setUp(self):
        super().setUp()
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        for target, name, value in ((ai_store, 'ai_dir', lambda: self.tmp.name), (ai_indexer, 'load_conn', lambda: None)):
            p = mock.patch.object(target, name, value)
            p.start()
            self.addCleanup(p.stop)
        with self.client.session_transaction() as sess:
            sess['api_session'] = dict(sess['api_session'], server_version=self.version)

    def save(self, **kw):
        return self.client.post('/api/relays', json=dict({'agent_id': '001', 'devices': '192.0.2.1 fw-hq\n192.0.2.2 sw json 0'}, **kw))


class TestRelayRoutes(RelayRoutes):
    def test_save_list_script_delete(self):
        self.assertEqual(self.save(port=5514, lang='zh-TW').status_code, 200)
        listed = self.client.get('/api/relays').get_json()
        self.assertEqual(listed['relays']['001']['agent'], 'agent-1')
        self.assertEqual([a['id'] for a in listed['agents']], ['001'])
        resp = self.client.get('/api/relays/001/script?lang=ja')
        self.assertIn('attachment', resp.headers['Content-Disposition'])
        self.assertIn('中継', resp.get_data(as_text=True))
        self.assertIn('中繼', self.client.get('/api/relays/001/script').get_data(as_text=True))
        self.assertEqual(self.client.delete('/api/relays/001').status_code, 200)
        self.assertEqual(self.client.delete('/api/relays/001').status_code, 404)
        self.assertEqual(self.client.get('/api/relays/001/script').status_code, 404)

    def test_bad_input_is_refused(self):
        for body in ({'agent_id': '000'}, {'agent_id': '001;x'}, {'agent_id': ['001']}, {'devices': ''}, {'devices': 'x y'}, {'port': 0},
                     {'udp': False, 'tcp': False}):
            with self.subTest(body=body):
                self.assertEqual(self.save(**body).status_code, 400)
        self.assertEqual(self.save(agent_id='777').status_code, 404)
        self.assertEqual(self.client.get('/api/relays').get_json()['relays'], {})
        self.assertEqual(self.client.post('/api/relays/001/status', json={'test': 'a" OR 1'}).status_code, 400)
        for body in ({}, {'lines': 'x', 'format': 'x'}, {'lines': 'x', 'name': '../a'}, {'lines': '\n'.join('x' * 11)}):
            with self.subTest(body=body):
                self.assertEqual(self.client.post('/api/relays/diagnose', json=body).status_code, 400)

    def test_nothing_can_be_switched_on_in_4x(self):
        self.assertEqual(self.client.post('/api/relays/integration', json={'integration': 'fortinet'}).status_code, 501)
        self.assertEqual(self.client.post('/api/relays/integration', json={'integration': 'windows'}).status_code, 400)

    def test_diagnosis_closes_its_session_and_names_the_better_format(self):
        calls = []

        def request(_self, method, endpoint, data=None, params=None):
            calls.append((method, endpoint))
            known = method == 'PUT' and 'app: hello' in data['event']
            return {'error': 0, 'data': {'token': 'tok', 'output': dict(
                {'decoder': {'name': 'app'}, 'rule': {'id': '5', 'level': 3, 'description': 'd'}} if known else {})}}
        with mock.patch('lib.web_ui.WazuhAPISession.request', request):
            r = self.client.post('/api/relays/diagnose', json={'lines': '<14>Dec 22 10:00:00 h app: hello\n<14>nobody knows', 'name': 'fw'}).get_json()
        self.assertEqual([x['decoded'] for x in r['results']], [True, False])
        self.assertIn(' fw app: hello', r['results'][0]['text'])
        self.assertEqual(r['results'][1]['better'], '')
        self.assertIn(('DELETE', '/logtest/sessions/tok'), calls)


class TestRelayRoutesOn5x(RelayRoutes):
    version = '5.0.0'
    CONN = {'url': 'https://127.0.0.1:9200', 'username': 'admin', 'password': 'x'}

    def test_needs_the_indexer(self):
        self.save()
        for path, body in (('/api/relays/001/status', {}), ('/api/relays/diagnose', {'lines': 'x'})):
            r = self.client.post(path, json=body)
            self.assertEqual((r.status_code, r.get_json().get('needs_indexer')), (501, True))

    def test_the_script_follows_the_server(self):
        """Saved on 4.x, then the manager is upgraded: the next download has the 5.x line forms."""
        self.save()
        five = self.client.get('/api/relays/001/script').get_data(as_text=True)
        with self.client.session_transaction() as sess:
            sess['api_session'] = dict(sess['api_session'], server_version='4.14.9')
        self.assertNotEqual(five, self.client.get('/api/relays/001/script').get_data(as_text=True))

    def test_a_switched_off_integration_is_named_before_another_format(self):
        with mock.patch.object(pack5, 'decode_line', return_value=None), \
                mock.patch.object(pack5, 'standard_enabled', return_value=False) as enabled:
            r = self.client.post('/api/relays/diagnose', json=dict(self.CONN, lines='<166>%ASA-6-302013: Built', name='fw')).get_json()
        self.assertEqual((r['results'][0]['enable'], r['results'][0]['better'], r['results'][0]['decoded']), ('cisco-asa', '', False))
        self.assertEqual(enabled.call_args[0][1], 'cisco-asa')

    def test_decoded(self):
        answer = {'integration': 'jt-fail2ban', 'space': 'custom', 'output': {'event': {'action': 'ban'}, 'wazuh': {}},
                  'matches': [{'tags': ['jt.rule.131001'], 'level': 'low', 'title': 'Banned'}]}
        with mock.patch.object(pack5, 'decode_line', return_value=answer):
            r = self.client.post('/api/relays/diagnose', json=dict(self.CONN, lines='x')).get_json()['results'][0]
        self.assertEqual((r['decoder'], r['rules'][0]['id'], r['fields']), ('jt-fail2ban', '131001', {'event': {'action': 'ban'}}))

    def test_switching_an_integration_on(self):
        with mock.patch.object(pack5, 'enable_standard') as on:
            self.assertEqual(self.client.post('/api/relays/integration', json=dict(self.CONN, integration='fortinet')).status_code, 200)
            self.assertEqual(self.client.post('/api/relays/integration', json=dict(self.CONN, integration='x')).status_code, 400)
        self.assertEqual(on.call_count, 1)
        self.assertEqual(on.call_args[0][1], 'fortinet')


class TestDecodeLine(unittest.TestCase):
    def test_catch_all_integrations_do_not_count(self):
        for found, want in ((['jt-base', 'wazuh-core'], None), (['jt-base', 'cisco-asa'], 'standard'), (['jt-ioc', 'x'], 'custom')):
            answers = iter({'integration': i} for i in found)
            with mock.patch.object(pack5, 'logtest', lambda *a, **k: next(answers)):
                got = pack5.decode_line(None, 'x', LOG + 'a.log')
            self.assertEqual(got and got['space'], want)


if __name__ == '__main__':
    unittest.main()
