"""jt-alert-digest on Wazuh 5.x (beta): findings from the indexer instead of alerts.json.

Offline: the jt5 helper's I/O (indexer, wazuh-db, the engine's ingest socket, wazuh-manager.conf) is
replaced by fakes; its pure functions (finding_as_alert, level_number, severities_from) are the real
ones. The finding documents have the shape seen on a 5.0.0 GA manager (2026-12-20).
"""

import copy
import importlib.util
import io
import json
import os
import shutil
import sys
import tempfile
import time
import types
import unittest

sys.dont_write_bytecode = True

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(ROOT, 'packs', 'jt-alert-digest', 'scripts', 'jt-alert-digest.py')
JT5 = os.path.join(ROOT, 'packs5-base', 'scripts', 'jt5.py')

T0 = time.mktime((2026, 12, 20, 12, 0, 0, 0, 0, -1))     # local noon
NS = 10 ** 9


def load(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def iso(epoch_ns):
    sec, frac = divmod(epoch_ns, NS)
    return time.strftime('%Y-%m-%dT%H:%M:%S', time.gmtime(sec)) + '.%09dZ' % frac


def to_ns(value):
    sec = time.strptime(value[:19], '%Y-%m-%dT%H:%M:%S')
    import calendar
    frac = value[20:-1] if '.' in value else ''
    return calendar.timegm(sec) * NS + int((frac or '0').ljust(9, '0')[:9])


def finding(n, when, level='high', rule='131001', pack='jt-fail2ban', agent=('001', 'web1'), title=None,
            integration=None, **extra):
    """A finding as a 5.0 GA indexer returns it (fields of a jt-fail2ban finding on the test box)."""
    src = {
        '@timestamp': iso(int(when * NS) + n),
        'wazuh': {
            'cluster': {'node': 'manager', 'name': 'wazuh'},
            'protocol': {'location': '/var/log/fail2ban.log', 'queue': 49},
            'agent': {'name': agent[1], 'id': agent[0]},
            'integration': {'name': integration or pack, 'category': 'security',
                            'decoders': ['decoder/jt-core/0', 'decoder/jt-fail2ban/0']},
            'rule': {'sigma_id': '%s-%s' % (pack, rule) if rule else None, 'level': level,
                     'id': 'uuid-%s' % (rule or 'stock'),
                     'title': title or ('fail2ban: sshd banned 203.0.113.%d' % (n % 250)),
                     'tags': [level, pack] + (['jt.rule.%s' % rule, 'jt.pack.%s' % pack] if rule else []),
                     'mitre': {'technique': {'id': ['T1110'], 'name': ['Brute Force']},
                               'tactic': {'id': ['TA0006'], 'name': ['Credential Access']}},
                     'status': 'experimental'},
            'space': {'name': 'custom'},
        },
        'source': {'address': '203.0.113.%d' % (n % 250), 'ip': '203.0.113.%d' % (n % 250)},
        'event': {'original': 'line %d' % n, 'kind': 'event', 'action': 'ban'},
        'message': 'ban %d' % n,
    }
    src.update(extra)
    return {'_index': '.ds-wazuh-findings-v5-security-000001', '_id': 'id%05d' % n, '_source': src}


class FakeIndexer(object):
    """search/count over a list of finding hits: range, terms, bool filter, sort, search_after."""

    url = 'https://indexer.example.com:9200'

    def __init__(self):
        self.docs, self.events, self.calls, self.down = [], [], [], None

    def _key(self, hit):
        return (to_ns(hit['_source']['@timestamp']), hit['_id'])

    def _match(self, hit, q):
        if not q or 'match_all' in q:
            return True
        if 'bool' in q:
            return all(self._match(hit, c) for c in q['bool'].get('filter', []))
        if 'range' in q:
            spec = q['range']['@timestamp']
            ns = self._key(hit)[0]
            for op, test in (('gte', lambda a, b: a >= b), ('gt', lambda a, b: a > b),
                             ('lte', lambda a, b: a <= b), ('lt', lambda a, b: a < b)):
                if op in spec and not test(ns, to_ns(spec[op])):
                    return False
            return True
        if 'terms' in q:
            (field, values), = q['terms'].items()
            value = hit['_source']
            for part in field.split('.'):
                value = (value or {}).get(part)
            return value in values
        raise AssertionError('query not faked: %r' % q)

    def search(self, index, body):
        if self.down:
            raise OSError(self.down)
        self.calls.append((index, copy.deepcopy(body)))
        docs = self.events if 'events' in index else self.docs
        hits = [h for h in docs if self._match(h, body.get('query'))]
        desc = 'desc' in json.dumps(body.get('sort', [{}])[0])
        hits.sort(key=self._key, reverse=desc)
        if 'search_after' in body:
            after = (int(body['search_after'][0]), str(body['search_after'][1]))
            hits = [h for h in hits if (self._key(h) < after if desc else self._key(h) > after)]
        out = []
        for h in hits[:body.get('size', 10)]:
            h = copy.deepcopy(h)
            h['sort'] = list(self._key(h))
            out.append(h)
        return {'timed_out': False, '_shards': {'failed': 0}, 'hits': {'hits': out}}

    def count(self, index, query=None):
        return len([h for h in self.docs if self._match(h, query)])


def fake_jt5(test, master=True):
    real = load(JT5, 'jt5_real_for_test')
    j = types.ModuleType('jt5')
    for name in ('FINDINGS', 'EVENTS', 'finding_as_alert', 'level_number', 'severities_from', 'rule_number',
                 'LEVELS', '_get'):
        setattr(j, name, getattr(real, name))
    j.ix = FakeIndexer()
    j.emitted = []
    j.node_name = lambda: 'manager' if master else 'worker1'
    j.is_master = lambda: master
    j.Indexer = lambda: j.ix
    j.agents = lambda: [{'id': 1, 'name': 'web1', 'ip': '192.0.2.10'}]

    def emit(location, message, **kw):
        j.emitted.append((location, json.loads(message)))
        return True, ''
    j.emit = emit
    return j


class Tree5(object):
    """A 5.x manager home: bin/wazuh-manager-analysisd, the pack's settings, var/."""

    def __init__(self, test, conf=None):
        self.root = tempfile.mkdtemp(prefix='jtad5-')
        test.addCleanup(shutil.rmtree, self.root, True)
        for d in ('bin', 'etc/jt-packs', 'var', 'logs', 'queue/sockets'):
            os.makedirs(os.path.join(self.root, d))
        open(self.path('bin/wazuh-manager-analysisd'), 'w').close()
        self.conf(conf if conf is not None else
                  'smtp_server = 192.0.2.25\nemail_from = wazuh@example.com\nemail_to = soc@example.com\n'
                  'email_alert_level = 12\nrepeat = 0\ndaily = off\n')

    def path(self, rel):
        return os.path.join(self.root, rel)

    def conf(self, text):
        with io.open(self.path('etc/jt-packs/jt-alert-digest.conf'), 'w', encoding='utf-8') as fh:
            fh.write(text)

    def state(self):
        with open(self.path('var/jt-alert-digest.state')) as fh:
            return json.load(fh)


class Digest5Case(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        if not (os.path.isfile(SCRIPT) and os.path.isfile(JT5)):
            raise unittest.SkipTest('jt-alert-digest or jt5.py is not present')
        cls.mod = load(SCRIPT, 'jt_alert_digest_5x')
        cls.saved = {k: getattr(cls.mod, k) for k in ('deliver', 'log', 'NOW', 'JT5', 'V5', '_EMIT5', '_QUEUE',
                                                     'analysisd5_running')}
        cls.post = cls.mod.WebhookChannel.post

    def setUp(self):
        self.sent, self.logs, self.refuse, self.posted = [], [], None, []
        mod = self.mod

        def deliver(message, options):
            if self.refuse:
                raise mod.DeliveryError(self.refuse, 'refused: %s' % self.refuse)
            self.sent.append(message)
            return {}
        mod.deliver = deliver
        mod.log = self.logs.append
        mod.NOW = T0
        mod.V5_AGENT_IPS.clear()
        mod.AGENTS.clear()
        self.j = fake_jt5(self)
        mod.JT5 = self.j
        mod.WebhookChannel.post = lambda ch, item: self.posted.append(item)
        mod.analysisd5_running = lambda proc='/proc': True     # this machine is not a 5.x manager

    def tearDown(self):
        for k, v in self.saved.items():
            setattr(self.mod, k, v)
        self.mod.WebhookChannel.post = self.post

    def run_digest(self, tree, *args):
        return self.mod.run(self.mod.parse_args(['--wazuh-path', tree.root] + list(args)))

    def body(self, message=None):
        return (message or self.sent[-1]).get_body(('plain',)).get_content()


class TestFindings(Digest5Case):

    def test_first_run_starts_at_the_newest_settled_finding_and_sends_nothing(self):
        t = Tree5(self)
        self.j.ix.docs = [finding(1, T0 - 3600), finding(2, T0 - 1200)]
        self.assertEqual(self.run_digest(t), 0)
        self.assertEqual(self.sent, [])
        pos = t.state()['pos']
        self.assertEqual(pos['v5'], 1)
        self.assertEqual(pos['after'], [to_ns(self.j.ix.docs[1]['_source']['@timestamp']), 'id00002'])

    def test_new_findings_are_mailed_once(self):
        t = Tree5(self)
        self.run_digest(t)
        self.j.ix.docs = [finding(3, T0 - 200), finding(4, T0 - 190, level='informational', rule='131002')]
        self.mod.NOW = T0 + 600
        self.assertEqual(self.run_digest(t), 0)
        self.assertEqual(len(self.sent), 1)
        text = self.body()
        self.assertIn('fail2ban: sshd banned 203.0.113.3', text)
        self.assertIn('131001', text)
        self.assertNotIn('203.0.113.4', text)          # informational (4.x level 3) is below level 12
        self.mod.NOW = T0 + 720
        self.run_digest(t)
        self.assertEqual(len(self.sent), 1)             # not repeated

    def test_a_finding_is_read_only_once_it_has_settled(self):
        t = Tree5(self)
        self.run_digest(t)
        self.j.ix.docs = [finding(5, T0 + 60)]          # written "now": within the settle time
        self.mod.NOW = T0 + 120
        self.run_digest(t)
        self.assertEqual(self.sent, [])
        self.mod.NOW = T0 + 60 + 301
        self.run_digest(t)
        self.assertEqual(len(self.sent), 1)

    def test_a_late_qualifying_finding_is_taken_once_and_a_late_low_one_is_not(self):
        t = Tree5(self)
        self.j.ix.docs = [finding(1, T0 - 900)]
        self.run_digest(t)
        self.j.ix.docs.append(finding(2, T0 - 700))
        self.mod.NOW = T0 + 120
        self.run_digest(t)
        self.assertEqual(len(self.sent), 1)
        # written by its detector after the cursor had passed its time
        self.j.ix.docs += [finding(3, T0 - 800), finding(4, T0 - 800, level='low', rule='131003')]
        self.mod.NOW = T0 + 240
        self.run_digest(t)
        self.assertEqual(len(self.sent), 2)
        self.assertIn('203.0.113.3', self.body())
        self.assertNotIn('203.0.113.4', self.body())
        self.assertNotIn('203.0.113.1 ', self.body())   # the start marker is not sent
        self.mod.NOW = T0 + 360
        self.run_digest(t)
        self.assertEqual(len(self.sent), 2)
        self.assertIn('id00003', t.state()['pos']['seen'])

    def test_a_failed_send_keeps_the_cursor_and_delivers_later(self):
        t = Tree5(self)
        self.run_digest(t)
        before = t.state()['pos']
        self.j.ix.docs = [finding(6, T0 - 200)]
        self.refuse = 'rcpt-450'
        self.mod.NOW = T0 + 600
        self.assertEqual(self.run_digest(t), 1)
        self.assertEqual(t.state()['pos']['after'], before['after'])
        events = [e for loc, e in self.j.emitted]
        self.assertEqual(self.j.emitted[0][0], 'jt-alert-digest')
        self.assertEqual(events[0]['jt_alert_digest']['event'], 'delivery_failed')
        self.assertEqual(events[0]['jt_alert_digest']['node'], 'manager')
        self.refuse = None
        self.mod.NOW = T0 + 720
        self.assertEqual(self.run_digest(t), 0)
        self.assertEqual(len(self.sent), 1)
        self.assertIn('recovered', [e['jt_alert_digest']['event'] for _, e in self.j.emitted])

    def test_mail_settings_come_from_the_settings_file(self):
        t = Tree5(self, conf='smtp_server = 192.0.2.25\nemail_to = soc@example.com\ndaily = off\n')
        self.run_digest(t)
        problems = [e['jt_alert_digest'] for _, e in self.j.emitted
                    if e['jt_alert_digest']['event'] == 'config_error']
        self.assertTrue(problems)
        self.assertIn('no email_from in etc/jt-packs/jt-alert-digest.conf', problems[0]['problem'])

    def test_no_unknown_setting_warning_for_the_5x_keys(self):
        t = Tree5(self)
        site = self.mod.read_site_settings(t.root)
        config, warnings = self.mod.read_global_config5(site)
        self.assertEqual(config['email_from'], 'wazuh@example.com')
        self.assertEqual(config['email_to'], ['soc@example.com'])
        self.assertEqual(config['level'], 12)
        self.assertEqual(config['node_type'], 'master')
        self.assertEqual(warnings, [])

    def test_unreadable_indexer_is_a_configuration_problem_not_a_crash(self):
        t = Tree5(self)
        self.run_digest(t)
        self.j.ix.down = 'connection refused'
        self.assertEqual(self.run_digest(t), 2)
        problems = [e['jt_alert_digest']['problem'] for _, e in self.j.emitted
                    if e['jt_alert_digest']['event'] == 'config_error']
        self.assertTrue(any('indexer' in p for p in problems), problems)

    def test_a_4x_position_is_replaced_by_a_cursor_and_reported_once(self):
        t = Tree5(self)
        with open(t.path('var/jt-alert-digest.state'), 'w') as fh:
            json.dump(self.mod.fresh_state({'ino': 1, 'dev': 2, 'path': '2026/Dec/ossec-alerts-20.json',
                                            'offset': 10}), fh)
        self.j.ix.docs = [finding(7, T0 - 600)]
        self.run_digest(t)
        self.assertEqual(t.state()['pos']['v5'], 1)
        skipped = [e for _, e in self.j.emitted if e['jt_alert_digest']['event'] == 'skipped']
        self.assertEqual(len(skipped), 1)

    def test_worker_only_watches_its_analysisd(self):
        self.j = fake_jt5(self, master=False)
        self.mod.JT5 = self.j
        t = Tree5(self)
        self.assertEqual(self.run_digest(t), 0)
        self.assertFalse(os.path.exists(t.path('var/jt-alert-digest.state')))
        self.assertEqual(self.j.ix.calls, [])

    def test_a_chat_channel_keeps_its_own_cursor(self):
        t = Tree5(self, conf='smtp_server = 192.0.2.25\nemail_from = wazuh@example.com\n'
                             'email_to = soc@example.com\nrepeat = 0\ndaily = off\n'
                             'webhook_url = https://hooks.example.com/in\n')
        self.run_digest(t)
        self.assertEqual(t.state()['webhook']['pos']['v5'], 1)
        self.j.ix.docs = [finding(8, T0 - 200)]
        self.refuse = 'rcpt-450'                        # mail fails, the webhook does not
        self.mod.NOW = T0 + 600
        self.run_digest(t)
        self.assertEqual(len(self.posted), 1)
        self.assertNotEqual(t.state()['pos']['after'], t.state()['webhook']['pos']['after'])
        self.mod.NOW = T0 + 720
        self.run_digest(t)
        self.assertEqual(len(self.posted), 1)

    def test_dry_run_prints_and_changes_nothing(self):
        t = Tree5(self)
        self.run_digest(t)
        state = t.state()
        self.j.ix.docs = [finding(9, T0 - 200)]
        self.mod.NOW = T0 + 600
        out = io.StringIO()
        real, sys.stdout = sys.stdout, out
        try:
            self.assertEqual(self.run_digest(t, '--dry-run'), 0)
        finally:
            sys.stdout = real
        self.assertIn('203.0.113.9', out.getvalue())
        self.assertEqual(t.state(), state)
        self.assertEqual(self.j.emitted, [])


class TestShapes(Digest5Case):

    def test_finding_alert_has_the_4x_shape(self):
        self.mod.V5_AGENT_IPS['001'] = '192.0.2.10'
        alert = self.mod.finding_alert(finding(10, T0, user={'name': 'alice'}))
        raw = json.dumps(alert).encode()
        self.assertTrue(self.mod.LEVEL_HINT.search(raw, 0, 600))       # Batch.take's quick check
        self.assertEqual(alert['rule']['id'], '131001')
        self.assertEqual(alert['rule']['level'], 12)
        self.assertIn('fail2ban', alert['rule']['groups'])            # daily_groups = fail2ban
        self.assertEqual(alert['rule']['mitre'], {'id': ['T1110'], 'tactic': ['Credential Access']})
        self.assertEqual(alert['agent'], {'id': '001', 'name': 'web1', 'ip': '192.0.2.10'})
        self.assertEqual(alert['data'], {'srcip': '203.0.113.10', 'dstuser': 'alice'})
        self.assertEqual(self.mod.parse_ts(alert['timestamp']), int(T0))
        self.mod.learn_agent(raw)
        self.assertIn('192.0.2.10', self.mod.AGENTS)

    def test_a_stock_rule_without_a_number_keeps_its_uuid(self):
        alert = self.mod.finding_alert(finding(11, T0, rule=None, pack='linux', level='medium'))
        self.assertEqual(alert['rule']['id'], 'uuid-stock')
        self.assertEqual(alert['rule']['level'], 9)

    def test_fim_finding_becomes_a_syscheck_card(self):
        hit = finding(12, T0, rule=None, pack='wazuh-fim', integration='wazuh-fim', level='medium',
                      title='File modified - /etc/.pwd.lock',
                      file={'path': '/etc/.pwd.lock', 'mode': ['rw-------'], 'owner': 'root', 'group': 'root',
                            'size': 0, 'hash': {'sha256': 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'}},
                      event={'action': 'modified', 'category': ['file'], 'changed_fields': ['file.inode']})
        alert = self.mod.finding_alert(hit)
        self.assertEqual(self.mod.alert_kind(alert), 'fim')
        fields = dict(self.mod.interesting_fields(alert))
        self.assertIn('/etc/.pwd.lock', fields['File'])
        self.assertEqual(fields['Changed'], 'file.inode')

    def test_local_stamp(self):
        stamp = self.mod.local_stamp(iso(int(T0 * NS) + 128575677))
        self.assertEqual(self.mod.parse_ts(stamp), T0 + 0.128)

    def test_analysisd_is_found_by_cmdline(self):
        d = tempfile.mkdtemp(prefix='jtad5-proc-')
        self.addCleanup(shutil.rmtree, d, True)
        for pid, argv in (('1', b'/sbin/init\0'), ('7', b'/var/wazuh-manager/bin/wazuh-manager-authd\0')):
            os.makedirs(os.path.join(d, pid))
            with open(os.path.join(d, pid, 'cmdline'), 'wb') as fh:
                fh.write(argv)
            with open(os.path.join(d, pid, 'comm'), 'w') as fh:
                fh.write('wazuh-manager-a\n')               # comm is cut to 15 characters
        running = self.saved['analysisd5_running']
        self.assertFalse(running(d))
        os.makedirs(os.path.join(d, '9'))
        with open(os.path.join(d, '9', 'cmdline'), 'wb') as fh:
            fh.write(b'/var/wazuh-manager/bin/wazuh-manager-analysisd\0')
        self.assertTrue(running(d))

    def test_pipeline_stop_is_mailed_with_the_5x_command(self):
        t = Tree5(self)
        d = tempfile.mkdtemp(prefix='jtad5-proc-')
        self.addCleanup(shutil.rmtree, d, True)
        os.makedirs(os.path.join(d, '1'))
        with open(os.path.join(d, '1', 'cmdline'), 'wb') as fh:
            fh.write(b'/sbin/init\0')
        mod = self.mod
        mod.analysisd5_running = self.saved['analysisd5_running']
        site = mod.read_site_settings(t.root)
        config, _w = mod.read_global_config5(site)
        options, fatal, _w = mod.build_options({k: v for k, v in site.items() if k not in mod.KEYS5}, config)
        for _ in range(2):
            mod.pipeline_watch(t.root, site, options, fatal, mod.make_context(config, options), proc=d)
        self.assertEqual(len(self.sent), 1)
        self.assertIn('wazuh-manager-control start', self.body())

    def test_the_status_event_is_what_the_5x_cases_replay(self):
        """cases.json replays these exact lines at location jt-alert-digest."""
        mod = self.mod
        mod._EMIT5, mod._NODE = self.j.emit, 'node02'
        mod.emit('delivery_failed', channel='zulip', error_class='http-502', error='HTTP 502: Bad Gateway',
                 pending=6)
        location, message = self.j.emitted[-1]
        self.assertEqual(location, 'jt-alert-digest')
        with open(os.path.join(ROOT, 'packs', 'jt-alert-digest', 'v5', 'cases.json'), encoding='utf-8') as fh:
            cases = json.load(fh)
        replayed = [json.loads(c['event']) for c in cases if c['location'] == 'jt-alert-digest'
                    and c['event'].startswith('{')]
        self.assertTrue(any(set(r.get('jt_alert_digest', {})) >= set(message['jt_alert_digest'])
                            for r in replayed if r.get('jt_alert_digest', {}).get('channel') == 'zulip'))

    def test_a_4x_tree_does_not_load_jt5(self):
        self.mod.JT5 = None
        root = tempfile.mkdtemp(prefix='jtad4-')
        self.addCleanup(shutil.rmtree, root, True)
        self.assertFalse(self.mod.is_5x_tree(root))
        os.makedirs(os.path.join(root, 'bin'))
        open(os.path.join(root, 'bin', 'wazuh-analysisd'), 'w').close()
        self.assertFalse(self.mod.is_5x_tree(root))


if __name__ == '__main__':
    unittest.main(verbosity=2)
