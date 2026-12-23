"""The Active response tab (v1.59.0).

A customer asked for automatic detection and response that one can see at a glance: what is
protected, what is blocked right now, what happened. The page reads the same ossec.conf blocks
and alerts as the overview; these tests pin down how it reads them.
"""
import io
import json
import os
import tempfile
import shutil
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

from test_web_ui import PackArFixture


def ts(minutes_ago):
    return (datetime.now(timezone.utc) - timedelta(minutes=minutes_ago)).strftime('%Y-%m-%dT%H:%M:%S.000+0000')


class ArFixture(PackArFixture):

    def setUp(self):
        super().setUp()
        d = tempfile.mkdtemp(prefix='jtwm-arx-ai-')
        self.addCleanup(shutil.rmtree, d, True)
        env = mock.patch.dict(os.environ, {'JTWM_AI_DIR': d, 'JTWM_AI_DATA': d})
        env.start()
        self.addCleanup(env.stop)       # no indexer connection: the page reads this node's alerts

    def alerts(self, *events):
        d = os.path.join(self.tmp, 'logs', 'alerts')
        os.makedirs(d, exist_ok=True)
        with io.open(os.path.join(d, 'alerts.json'), 'w', encoding='utf-8') as fh:
            for e in events:
                fh.write(json.dumps(e) + '\n')

    def ar(self, rule_id, command, ip, minutes_ago, program='active-response/bin/firewall-drop', trigger='990001'):
        return {'timestamp': ts(minutes_ago), 'rule': {'id': rule_id, 'level': 3, 'description': 'ar', 'groups': ['ossec', 'active_response']},
                'agent': {'id': '005', 'name': 'web1'},
                'data': {'command': command, 'parameters': {'program': program,
                         'alert': {'rule': {'id': trigger, 'description': 'brute force'}, 'data': {'srcip': ip}}}}}

    def waf(self, ip, minutes_ago, ttl, rule='134782'):
        return {'timestamp': ts(minutes_ago), 'rule': {'id': rule, 'level': 5, 'description': 'jt-waf-mgr: blocked', 'groups': ['jt_waf_mgr']},
                'agent': {'id': '027', 'name': 'proxy'},
                'data': {'jt_waf_mgr': {'ip': ip, 'ttl': str(ttl), 'reason': 'guessed 5 secret files', 'source': 'jt-waf-mgr/recon'}}}

    def quarantine(self, minutes_ago):
        return {'timestamp': ts(minutes_ago), 'rule': {'id': '133420', 'level': 10, 'description': 'YARA quarantine', 'groups': ['yara']},
                'agent': {'id': '009', 'name': 'web2'},
                'data': {'yara': {'message': 'moved /var/www/x.php to /var/ossec/quarantine/1-abc (Rule, sha256 0)'}}}

    def dashboard(self, days=7):
        r = self.client.get('/api/active-response/dashboard?days=%d' % days)
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
        return r.get_json()

class TestActiveResponseDashboard(ArFixture):

    def test_enabled_and_available_responses_are_listed_with_their_pack_titles(self):
        self.install()
        self.assertEqual(self.switch('block-brute', True).status_code, 200)
        data = self.dashboard()
        by = {p['key']: p for p in data['protections']}
        on = by['pack/jt-artest/block-brute']
        self.assertTrue(on['enabled'])
        self.assertEqual(on['title'], 'Block')
        self.assertEqual(on['nodes_on'], ['node01'])
        self.assertEqual(on['category'], 'login')
        off = by['pack/jt-artest/needs-cmd']
        self.assertFalse(off['enabled'])
        self.assertEqual(off['needs_command_on'], ['node01'], 'a command only in a comment is not defined')
        self.assertFalse(by['pack/jt-artest/one-agent']['enabled'])
        self.assertNotIn('pack/jt-artest/bad--id', by, 'malformed manifest entries are not offered')

    def test_a_site_response_gets_a_readable_title(self):
        self.install()
        with io.open(os.path.join(self.tmp, 'etc/ossec.conf'), 'a', encoding='utf-8') as fh:
            fh.write('<ossec_config>\n  <active-response>\n    <command>firewall-drop</command>\n    <location>local</location>\n'
                     '    <rules_id>906052,906039</rules_id>\n    <timeout>2400</timeout>\n  </active-response>\n</ossec_config>\n')
        data = self.dashboard()
        site = [p for p in data['protections'] if not p['managed_by']]
        self.assertEqual(len(site), 1)
        self.assertEqual(site[0]['category'], 'malware')
        self.assertIn('threat-feed', site[0]['title'])
        self.assertTrue(site[0]['title_zh'])

    def test_blocks_waf_blocks_and_quarantines_are_read_from_the_alerts(self):
        self.install()
        self.assertEqual(self.switch('block-brute', True).status_code, 200)
        self.alerts(self.ar('651', 'add', '198.51.100.7', 5),            # still blocked (600 s)
                    self.ar('651', 'add', '198.51.100.8', 8),
                    self.ar('652', 'delete', '198.51.100.8', 2),         # lifted
                    self.ar('651', 'add', '198.51.100.9', 30),           # expired
                    self.waf('203.0.113.5', 60, 86400),                  # jt-waf-mgr, a day
                    self.waf('203.0.113.6', 60, 600, '133590'),          # jt-waf-mgr, expired; rule ID up to jt-modsecurity 1.3
                    self.quarantine(10),
                    {'timestamp': ts(1), 'rule': {'id': '5710', 'groups': ['sshd']}})
        data = self.dashboard()
        self.assertEqual(data['events_source'], 'node')
        self.assertEqual(sorted(b['srcip'] for b in data['open_blocks']), ['198.51.100.7', '203.0.113.5'])
        waf = next(b for b in data['open_blocks'] if b['kind'] == 'waf_block')
        self.assertGreater(waf['seconds_left'], 80000)
        self.assertEqual(waf['duration'], 86400)
        t = data['totals']
        self.assertEqual((t['block'], t['unblock'], t['waf_block'], t['quarantine']), (3, 1, 2, 1))
        q = next(e for e in data['events'] if e['kind'] == 'quarantine')
        self.assertEqual(q['file'], '/var/www/x.php')
        on = next(p for p in data['protections'] if p['key'] == 'pack/jt-artest/block-brute')
        self.assertEqual(on['runs'], 3, 'each block it set off counts, the lifts do not')
        self.assertEqual(sum(d['block'] for d in data['daily']), 3)
        self.assertEqual(len(data['daily']), 7)

    def test_a_line_read_twice_is_one_action(self):
        w = self.waf('203.0.113.7', 30, 86400)
        self.alerts(w, dict(w))
        data = self.dashboard()
        self.assertEqual(data['totals']['waf_block'], 1)
        self.assertEqual(len([e for e in data['events'] if e['kind'] == 'waf_block']), 1)

    def test_ai_auto_block_without_a_service_account_is_reported(self):
        from lib import ai_store
        s = ai_store.load_settings()
        s.update({'enabled': True, 'auto_block': True})
        ai_store.save_settings(s)
        data = self.dashboard()
        self.assertTrue(data['ai']['auto_block'])
        self.assertFalse(data['ai']['service_account'])

    def test_the_period_is_clamped(self):
        self.assertEqual(self.dashboard(400)['days'], 30)
        self.assertEqual(len(self.dashboard(1)['daily']), 1)


if __name__ == '__main__':
    unittest.main()


class TestNeverBlocked(ArFixture):
    """v1.59.2: one place for exceptions (an internal vulnerability scanner): every node's
    white_list and the AI's never-block list, with a note."""

    def conf(self):
        return io.open(os.path.join(self.tmp, 'etc/ossec.conf'), encoding='utf-8').read()

    def post(self, **body):
        return self.client.post('/api/active-response/exceptions', json=body)

    def test_adding_writes_every_node_and_the_ai_list(self):
        self.two_nodes()
        r = self.post(action='add', value='192.0.2.50', note='internal scanner')
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
        self.assertEqual(sorted(r.get_json()['changed_nodes']), ['node01', 'node02'])
        self.assertTrue(r.get_json()['restart_required'])
        self.assertIn('<white_list>192.0.2.50</white_list>', self.conf())
        self.assertIn('<white_list>192.0.2.50</white_list>', self.peer_conf['node02'])
        self.assertLess(self.conf().index('192.0.2.50'), self.conf().index('</global>'), 'it goes inside <global>')
        from lib import ai_store
        self.assertIn('192.0.2.50/32', ai_store.load_settings()['never_block'])
        got = self.client.get('/api/active-response/exceptions').get_json()
        e = next(x for x in got['entries'] if x['value'] == '192.0.2.50')
        self.assertEqual((e['note'], e['ai'], sorted(e['nodes'])), ('internal scanner', True, ['node01', 'node02']))
        self.assertEqual(sorted(got['restart_pending']), ['node01', 'node02'])
        # adding again changes nothing
        self.assertEqual(self.post(action='add', value='192.0.2.50').get_json()['changed_nodes'], [])

    def test_removing_takes_it_out_everywhere(self):
        self.two_nodes()
        self.post(action='add', value='192.168.10.0/24', note='scan net')
        r = self.post(action='remove', value='192.168.10.0/24')
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
        self.assertNotIn('192.168.10.0/24', self.conf())
        self.assertNotIn('192.168.10.0/24', self.peer_conf['node02'])
        from lib import ai_store
        self.assertNotIn('192.168.10.0/24', ai_store.load_settings().get('never_block') or [])

    def test_bad_or_too_wide_values_are_refused(self):
        for v in ('not-an-ip', '10.0.0.0/8', '0.0.0.0/0', ''):
            self.assertEqual(self.post(action='add', value=v).status_code, 400, v)
        self.assertEqual(self.post(action='remove', value='127.0.0.1').status_code, 400)
        self.assertEqual(self.post(action='drop', value='192.0.2.1').status_code, 400)

    def test_a_node_that_rejects_it_puts_every_node_back(self):
        self.two_nodes()
        before = self.conf()
        self.peer_valid = False
        r = self.post(action='add', value='192.0.2.51')
        self.assertEqual(r.status_code, 422, r.get_data(as_text=True))
        self.assertEqual(self.conf(), before)
        self.assertNotIn('192.0.2.51', self.peer_conf.get('node02', self.CONF))
        from lib import ai_store
        self.assertNotIn('192.0.2.51/32', ai_store.load_settings().get('never_block') or [])
