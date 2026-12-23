"""The network graph and the process tree of the AI chat: what is drawn from which records, on both generations."""
import json
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

from lib import ai_chat, ai_charts, ai_followup, ai_graphs as G, ai_indexer, ai_tools  # noqa: E402

T = '2026-12-22T10:00:%02d.000Z'
RANGE = {'from': '2026-12-22T00:00:00Z', 'to': '2026-12-23T00:00:00Z'}


class Api:
    def request(self, *a, **k):
        return {'data': {'affected_items': []}}


def ctx(major=4):
    c = ai_tools.Ctx(Api(), 'soc', {'own_networks': []}, None)
    c.server_major = lambda: major
    return c


def ev(pid, ppid, image, cmd, sec, **kw):
    return dict({'timestamp': T % sec, 'source': 'win-01', '_id': 'x%d' % pid, 'image': image, 'parent_image': '', 'cmd': cmd, 'user': 'a',
                 'pid': str(pid), 'ppid': str(ppid), 'guid': '', 'parent_guid': '', 'parent_cmd': '', 'hashes': ''}, **kw)


class TestTree(unittest.TestCase):
    def tree(self, *events, focus=''):
        return G.build_tree(list(events), G.CANON, focus)

    def test_children_join_their_parent_by_process_id(self):
        t = self.tree(ev(10, 1, r'C:\w\cmd.exe', 'cmd', 1), ev(11, 10, r'C:\w\whoami.exe', 'whoami /all', 2))
        names = {n['id']: n['label'] for n in t['nodes']}
        self.assertIn(('cmd.exe', 'whoami.exe'), [(names[a], names[b]) for a, b in t['edges']])
        self.assertTrue(G.drawable(t))
        self.assertEqual([n['flags'] for n in t['nodes'] if n['label'] == 'whoami.exe'], [['discovery']])

    def test_a_reused_process_id_belongs_to_the_newest_process(self):
        t = self.tree(ev(10, 1, 'old', 'old', 1), ev(10, 1, 'new', 'new', 2), ev(11, 10, 'child', 'child', 3))
        names = {n['id']: n['label'] for n in t['nodes']}
        self.assertIn(('new', 'child'), [(names[a], names[b]) for a, b in t['edges']])
        self.assertNotIn(('old', 'child'), [(names[a], names[b]) for a, b in t['edges']])

    def test_a_parent_from_before_the_range_is_drawn_as_outside(self):
        t = self.tree(ev(11, 10, 'child', 'child', 3, parent_image='/usr/sbin/sshd'))
        out = [n for n in t['nodes'] if n.get('outside')]
        self.assertEqual([n['label'] for n in out], ['sshd'])

    def test_the_same_command_many_times_is_one_box(self):
        t = self.tree(ev(1, 0, 'bash', 'bash', 0), *[ev(20 + i, 1, 'ping', 'ping host', 1 + i) for i in range(5)])
        pings = [n for n in t['nodes'] if n['label'] == 'ping']
        self.assertEqual([(n['count']) for n in pings], [5])

    def test_focus_keeps_only_the_line_of_that_process(self):
        t = self.tree(ev(1, 0, 'a', 'a', 0), ev(2, 1, 'b', 'b', 1), ev(3, 2, 'c', 'c', 2), ev(4, 1, 'other', 'other', 3), focus='b')
        self.assertEqual({n['label'] for n in t['nodes'] if not n.get('outside')}, {'a', 'b', 'c'})

    def test_one_process_alone_is_not_a_drawing(self):
        self.assertFalse(G.drawable(self.tree(ev(1, 0, 'a', 'a', 0))))


class TestNetwork(unittest.TestCase):
    ROWS = [['9.9.9.10', '10.0.0.1', 60, 3, T % 1, T % 5], ['10.0.0.1', '10.0.0.2', 4, 1, T % 9, T % 9]]

    def test_totals_come_from_the_pair_not_from_its_top_ports(self):
        g = G.build_network([['a', 'b', 1200, 900, T % 1, T % 2]], {}, ports=[['a', 'b', '22', 3]])
        e = g['edges'][0]
        self.assertEqual((e['count'], e['ports'], e['ports_more']), (1200, [['22', 3]], 899))

    def test_steps_follow_the_first_time_seen(self):
        g = G.build_network(list(reversed(self.ROWS)), {}, ordered=True)
        self.assertEqual([(e['step'], e['from']) for e in g['edges']], [(1, '9.9.9.10'), (2, '10.0.0.1')])

    def test_the_focus_is_drawn_even_among_busier_connections(self):
        rows = [['s%d' % i, 'd%d' % i, 1000, 1, T % 1, T % 1] for i in range(G.NET_EDGES + 5)] + [['me', 'you', 1, 1, T % 1, T % 1]]
        g = G.build_network(rows, {}, 'me')
        self.assertIn('me', [n['id'] for n in g['nodes']])
        self.assertTrue(g['truncated'])

    def test_a_refused_connection_reaches_nobody(self):
        rows = self.ROWS
        self.assertEqual(G.reached(rows, {}, {'9.9.9.10'}, {}), {'10.0.0.1': T % 1})
        self.assertEqual(G.reached(rows, {('9.9.9.10', '10.0.0.1'): 60}, {'9.9.9.10'}, {}), {})
        self.assertEqual(G.reached(rows, {}, {'10.0.0.1'}, {'10.0.0.1': T % 20}), {})      # before it was reached itself

    def test_the_same_pair_in_two_logs_is_one_line(self):
        self.assertEqual(G.merge_rows([['a', 'b', 2, 1, T % 5, T % 6], ['a', 'b', 3, 4, T % 1, T % 2]]), [['a', 'b', 5, 4, T % 1, T % 6]])


KW, IP, NUM = {'type': 'keyword', 'agg': True}, {'type': 'ip', 'agg': True}, {'type': 'long', 'agg': True}
FIELDS_4 = {'data.srcip': KW, 'data.dstip': KW, 'data.dstport': KW, 'agent.name': KW, 'data.action': KW, 'rule.groups': KW,
            'data.win.eventdata.newProcessName': KW, 'data.win.system.eventID': KW, 'data.win.eventdata.parentProcessName': KW}
FIELDS_5 = {'source.ip': IP, 'destination.ip': IP, 'destination.port': NUM, 'wazuh.agent.name': KW, 'process.executable': KW,
            'event.outcome': KW, 'event.action': KW}


class TestTools(unittest.TestCase):
    """Both tools with a faked indexer that answers for the pairs it is given."""

    def setUp(self):
        self.asked = []
        self.pairs = {}           # layout -> {src: {dst: (count, refused, first, last)}}
        self.fields = FIELDS_4
        self.hits = []
        for name, fake in (('search', self.search), ('count', lambda *a: 0)):
            p = mock.patch.object(ai_indexer, name, fake)
            p.start()
            self.addCleanup(p.stop)
        p = mock.patch.object(ai_tools, 'fields', lambda index: self.fields)
        p.start()
        self.addCleanup(p.stop)
        self.agents = {}
        p = mock.patch.object(G, '_agents', lambda c: self.agents)
        p.start()
        self.addCleanup(p.stop)

    def search(self, index, body, *a, **k):
        self.asked.append((index, body))
        if body.get('size'):
            return {'hits': {'total': {'value': len(self.hits)}, 'hits': self.hits}}
        aggs = {}
        for name, spec in body['aggs'].items():
            if 'aggs' not in spec:                 # how many process events a layout has
                aggs[name] = {'doc_count': len(self.hits)}
                continue
            text = json.dumps(spec['filter'])
            src = []
            for s, dsts in self.pairs.get(name, {}).items():
                got = {d: v for d, v in dsts.items() if '"terms"' not in text or '"%s"' % s in text or '"%s"' % d in text}
                if got:
                    src.append({'key': s, 'doc_count': 1, 'd': {'buckets': [
                        {'key': d, 'doc_count': v[0], 'refused': {'doc_count': v[1]}, 'first': {'value': v[2]}, 'last': {'value': v[3]}}
                        for d, v in got.items()]}})
            aggs[name] = {'doc_count': 1, 's': {'buckets': src}}
        return {'hits': {'total': {'value': 1}}, 'aggregations': aggs}

    def net(self, major=4, **args):
        return G.network_graph(dict(RANGE_ARGS, **args), ctx(major), [])

    def test_the_firewall_and_the_host_are_drawn_together_on_4x(self):
        self.agents = {'web-01': '10.0.0.1'}
        self.pairs = {'firewall': {'9.9.9.10': {'10.0.0.1': (60, 0, T % 1, T % 5)}},
                      'host': {'9.9.9.10': {'web-01': (3, 3, T % 2, T % 3)}}}
        out = self.net()
        self.assertEqual(out['index'], 'wazuh-alerts-*')
        self.assertEqual([(e['from'], e['to'], e['count']) for e in out['graph']['edges']], [('9.9.9.10', '10.0.0.1', 63)])
        box = next(n for n in out['graph']['nodes'] if n['id'] == '10.0.0.1')
        self.assertEqual((box['label'], box['zone']), ('web-01', 'internal'))
        self.assertIn('agent.name:"web-01"', box['q'])
        self.assertIn('data.dstip:"10.0.0.1"', box['q'])
        self.assertIn('Only traffic that raised an alert', out['note'])

    def test_an_address_is_followed_into_the_hosts_it_reached(self):
        self.pairs = {'firewall': {'9.9.9.10': {'10.0.0.1': (5, 0, T % 1, T % 2), '10.0.0.9': (5, 5, T % 1, T % 2)},
                                   '10.0.0.1': {'10.0.0.2': (4, 0, T % 9, T % 9)}, '10.0.0.9': {'10.0.0.3': (4, 0, T % 9, T % 9)}}}
        with mock.patch.object(G._Net, 'read', self.read_without_history):
            out = self.net(ip='9.9.9.10', ordered=True)
        pairs = {(e['from'], e['to']) for e in out['graph']['edges']}
        self.assertIn(('10.0.0.1', '10.0.0.2'), pairs)
        self.assertNotIn(('10.0.0.9', '10.0.0.3'), pairs)       # every attempt on .9 was refused
        self.assertEqual(out['chain'][0], {'hop': 1, 'reached': ['10.0.0.1']})
        self.assertEqual(out['graph']['focus'], '9.9.9.10')

    _read = G._Net.read

    @staticmethod
    def read_without_history(net, q, frm, to, focus=None, sources=None, ports=True):
        if not ports:                                            # the days before: nothing was seen
            return [], {}, []
        return TestTools._read(net, q, frm, to, focus=focus, sources=sources, ports=ports)

    def test_what_a_host_always_does_is_not_a_step(self):
        self.pairs = {'firewall': {'9.9.9.10': {'10.0.0.1': (5, 0, T % 5, T % 6)}, '10.0.0.1': {'10.0.0.2': (4, 0, T % 1, T % 9)}}}
        out = self.net(ip='9.9.9.10')
        self.assertNotIn(('10.0.0.1', '10.0.0.2'), {(e['from'], e['to']) for e in out['graph']['edges']})

    def test_events_are_read_on_5x_and_a_name_never_goes_into_an_address_field(self):
        self.fields = FIELDS_5
        self.agents = {'web-01': '10.0.0.1'}
        self.pairs = {'network': {'9.9.9.10': {'10.0.0.1': (7, 0, T % 1, T % 1)}}}
        out = self.net(5, ip='web-01', query='data.srcip:9.9.9.10')
        self.assertEqual(out['index'], 'wazuh-events-v5-*')
        self.assertIn('source.ip', out['query'])
        clause = json.dumps(self.asked[0][1]['aggs']['network']['filter'])
        self.assertNotIn('"source.ip": ["web-01"', clause)
        for n in out['graph']['nodes']:
            self.assertNotIn('source.ip:"web-01"', n['q'])
        self.assertNotIn('Only traffic that raised an alert', out['note'])

    def test_a_query_with_a_rule_reads_the_findings_on_5x(self):
        self.fields = FIELDS_5
        self.assertEqual(self.net(5, query='rule.level:>=10')['index'], 'wazuh-findings-v5-*')

    def test_no_connection_is_no_graph(self):
        out = self.net()
        self.assertIsNone(out['graph'])
        self.assertIn('do not refer to a graph', out['note'])

    def hit(self, i, image, parent, cmd, pid, ppid):
        return {'_id': 'h%d' % i, '_source': {'timestamp': T % i, 'agent': {'name': 'win-01'}, 'data': {'win': {'eventdata': {
            'newProcessName': image, 'parentProcessName': parent, 'commandLine': cmd, 'subjectUserName': 'alice',
            'newProcessId': pid, 'processId': ppid}}}}}

    def test_windows_4688_events_become_a_tree(self):
        self.hits = [self.hit(1, r'C:\\Windows\\System32\\cmd.exe', r'C:\\Windows\\explorer.exe', 'cmd', '0x10', '0x1'),
                     self.hit(2, r'C:\\Windows\\System32\\whoami.exe', r'C:\\Windows\\System32\\cmd.exe', 'whoami /all', '0x11', '0x10')]
        out = G.process_tree(dict(RANGE_ARGS, host='win-01.example.com'), ctx(), [])
        self.assertEqual(out['layout'], 'windows_4688')
        self.assertIn({'started': 'cmd.exe -> whoami.exe', 'times': 1}, out['starts'])
        node = next(n for n in out['graph']['nodes'] if n['label'] == 'whoami.exe')
        self.assertEqual(node['image'], r'C:\Windows\System32\whoami.exe')
        self.assertIn('agent.name:"win-01"', node['q'])
        self.assertIn('"win-01"', out['query'])

    def test_processes_of_5x(self):
        self.fields = FIELDS_5
        g = '{11111111-2222-3333-4444-%012d}'
        self.hits = [{'_id': str(i), '_source': {'@timestamp': T % i, 'wazuh': {'agent': {'name': 'h'}}, 'process': {
            'executable': '/usr/bin/p%d' % i, 'command_line': 'p%d' % i, 'entity_id': g % i, 'parent': {'entity_id': g % (i - 1)}}}} for i in (1, 2, 3)]
        out = G.process_tree(dict(RANGE_ARGS), ctx(5), [])
        self.assertEqual((out['index'], out['processes']), ('wazuh-events-v5-*', 3))
        node = next(n for n in out['graph']['nodes'] if n['label'] == 'p3')
        self.assertEqual(node['q'], 'process.entity_id:"%s"' % (g % 3))

    def test_no_process_events_says_so(self):
        out = G.process_tree(dict(RANGE_ARGS), ctx(), [])
        self.assertIsNone(out['graph'])
        self.assertIn('No process-creation events', out['note'])

    def test_the_model_gets_words_and_the_page_gets_the_drawing(self):
        self.pairs = {'firewall': {'9.9.9.10': {'10.0.0.1': (60, 0, T % 1, T % 5)}}}
        r = ai_tools.call_tool('network_graph', dict(RANGE_ARGS), ctx())
        self.assertTrue(r['ok'], r)
        self.assertIn('drawn on the page: 2 nodes, 1 edges', r['result'])
        rec = ai_chat.call_record('network_graph', dict(RANGE_ARGS), r, 5)
        self.assertEqual(len(rec['graph']['nodes']), 2)
        self.assertIn('data.srcip:"9.9.9.10"', next(n['q'] for n in rec['graph']['nodes'] if n['id'] == '9.9.9.10'))
        self.assertIsNone(ai_charts.spec_from_call(rec, 0))      # it is no chart of a dashboard or a summary


RANGE_ARGS = {'range_from': RANGE['from'], 'range_to': RANGE['to']}


class TestRecord(unittest.TestCase):
    def test_a_stored_graph_has_only_known_keys_and_short_text(self):
        g = ai_chat.graph_record({'kind': 'process_tree', 'edges': [['a', 'b'], ['', 'b']], 'nodes': [
            {'id': 'a', 'label': 'x' * 900, 'secret': 1, 'q': 'y' * 500}, {'id': 'b', 'label': 'b', 'q': 'z' * 700}, 'junk']})
        self.assertEqual(len(g['nodes']), 2)
        self.assertEqual((len(g['nodes'][0]['label']), len(g['nodes'][0]['q'])), (300, 500))
        self.assertNotIn('secret', g['nodes'][0])
        self.assertNotIn('q', g['nodes'][1])            # a cut query would be a wrong query
        self.assertEqual(g['edges'], [['a', 'b']])

    def test_queries_on_events_and_archives_are_not_offered_as_an_alert(self):
        def call(index):
            return {'name': 'network_graph', 'ok': True, 'args': {}, 'query': 'data.srcip:1', 'index': index, 'range': RANGE, 'count': 3}
        self.assertFalse(ai_followup.alert_queries({'calls': [call('wazuh-events-v5-*'), call('wazuh-archives-*')]}))
        self.assertTrue(ai_followup.alert_queries({'calls': [call('wazuh-alerts-*')]}))


if __name__ == '__main__':
    unittest.main()
