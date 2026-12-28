"""First-time-seen rules on Wazuh 5.x (beta): packs5-base/scripts/jt-first-seen.py, the generated
definitions, decoders and rules (tools/gen_first_seen.py), and their install. Offline."""
import importlib.util
import json
import os
import re
import sys
import tempfile
import unittest

import yaml

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)


def load(path, name):
    spec = importlib.util.spec_from_file_location(name, os.path.join(ROOT, path))
    mod = importlib.util.module_from_spec(spec)
    sys.dont_write_bytecode, old = True, sys.dont_write_bytecode
    try:
        spec.loader.exec_module(mod)
    finally:
        sys.dont_write_bytecode = old
    return mod


fs = load('packs5-base/scripts/jt-first-seen.py', 'jt_first_seen')
gen = load('tools/gen_first_seen.py', 'gen_first_seen')
NOW = 1_798_500_000.0
RULE = {'id': '132306', 'match': {'event.dataset': 'odoo.log'}, 'key': ['user.name', 'source.ip'],
        'keep': ['service.target.name']}
DOC = {'pack': 'jt-odoo', 'index': 'wazuh-events-v5-applications', 'rules': [RULE]}


class FakeIndexer:
    """Answers the composite aggregation from a list of (epoch, document); two buckets a page."""

    def __init__(self, events):
        self.events, self.calls, self.fail = events, [], False

    def search(self, index, body):
        self.calls.append((index, body))
        if self.fail:
            raise RuntimeError('partial indexer answer')
        comp = body['aggs']['g']['composite']
        rng = next(f['range']['@timestamp'] for f in body['query']['bool']['filter'] if 'range' in f)
        fields = [list(s.values())[0]['terms']['field'] for s in comp['sources']]
        groups = {}
        for t, doc in sorted(self.events, key=lambda e: e[0]):
            if rng['gte'] <= t * 1000 < rng['lt']:
                groups.setdefault(tuple(fs.get(doc, f) for f in fields), doc)
        order = sorted(groups, key=str)
        if comp.get('after'):
            order = [k for k in order if str(k) > str(tuple(comp['after'].values()))]
        page = order[:2]
        out = {'buckets': [{'key': {'k%d' % i: v for i, v in enumerate(k)}, 'doc_count': 1,
                            'first': {'hits': {'hits': [{'_source': groups[k]}]}}} for k in page]}
        if page:
            out['after_key'] = {'k%d' % i: v for i, v in enumerate(page[-1])}
        return {'aggregations': {'g': out}}


def login(user, ip, host='erp1'):
    return {'@timestamp': 'T', 'user': {'name': user}, 'source': {'ip': ip}, 'host': {'hostname': host},
            'service': {'target': {'name': 'prod'}}}


class TestRunner(unittest.TestCase):
    def setUp(self):
        self.sent = []
        self.state = {'sets': {}, 'until': {}}
        self.log, fs.log = fs.log, lambda t: None
        self.addCleanup(setattr, fs, 'log', self.log)

    def run_once(self, ix, now, docs=None, dry=False):
        return fs.run(ix, docs or [DOC], self.state, now, self.sent.extend, dry)

    def test_first_run_learns_without_reporting(self):
        ix = FakeIndexer([(NOW - 86400 * d, login('u%d' % d, '10.0.0.1')) for d in range(1, 6)])
        self.assertEqual(self.run_once(ix, NOW), 0)
        self.assertEqual(self.sent, [])
        self.assertEqual(len(self.state['sets']['jt-odoo/132306']), 5)

    def test_reports_a_new_key_once(self):
        ix = FakeIndexer([(NOW - 3600, login('alice', '10.0.0.1'))])
        self.run_once(ix, NOW)
        ix.events += [(NOW + 60, login('alice', '10.0.0.1')), (NOW + 90, login('alice', '10.0.0.2')),
                      (NOW + 95, login('alice', '10.0.0.2'))]
        self.run_once(ix, NOW + 300)
        self.run_once(ix, NOW + 600)
        self.assertEqual(len(self.sent), 1)
        ev = json.loads(self.sent[0])['jt_first_seen']
        self.assertEqual((ev['pack'], ev['rule'], ev['user_name'], ev['source_ip'], ev['host_hostname'],
                          ev['service_target_name']), ('jt-odoo', '132306', 'alice', '10.0.0.2', 'erp1', 'prod'))

    def test_a_late_event_is_not_missed(self):
        ix = FakeIndexer([])
        self.run_once(ix, NOW)
        ix.events.append((NOW - 100, login('bob', '10.0.0.3')))     # indexed after the run that covered it
        self.run_once(ix, NOW + 300)
        self.assertEqual(len(self.sent), 1)

    def test_a_failed_search_is_read_again(self):
        ix = FakeIndexer([])
        self.run_once(ix, NOW)
        ix.events.append((NOW + 10, login('bob', '10.0.0.3')))
        ix.fail = True
        self.assertEqual(self.run_once(ix, NOW + 300), 1)
        ix.fail = False
        self.run_once(ix, NOW + 3600)
        self.assertEqual(len(self.sent), 1)

    def test_a_failed_emit_is_repeated(self):
        ix = FakeIndexer([])
        self.run_once(ix, NOW)
        ix.events.append((NOW + 10, login('bob', '10.0.0.3')))

        def broken(_messages):
            raise RuntimeError('engine down')
        self.assertEqual(fs.run(ix, [DOC], self.state, NOW + 300, broken), 1)
        self.run_once(ix, NOW + 600)
        self.assertEqual(len(self.sent), 1)

    def test_many_new_keys_wait_for_the_next_run(self):
        ix = FakeIndexer([])
        self.run_once(ix, NOW)
        ix.events += [(NOW + 10, login('u%03d' % n, '10.0.0.3')) for n in range(fs.MAX_PER_RUN + 30)]
        self.run_once(ix, NOW + 300)
        self.assertEqual(len(self.sent), fs.MAX_PER_RUN)
        self.run_once(ix, NOW + 600)
        self.assertEqual(len(self.sent), fs.MAX_PER_RUN + 30)

    def test_rules_of_one_set_share_what_they_saw(self):
        a = dict(RULE, id='132261', set='pair', match={'network.direction': 'external'})
        b = dict(RULE, id='132260', set='pair', match={'network.direction': 'internal'})
        docs = [dict(DOC, rules=[a, b])]
        ix = FakeIndexer([])
        self.run_once(ix, NOW, docs)
        ix.events.append((NOW + 10, login('bob', '10.0.0.3')))      # the fake ignores match: both rules see it
        self.run_once(ix, NOW + 300, docs)
        self.assertEqual([json.loads(m)['jt_first_seen']['rule'] for m in self.sent], ['132261'])

    def test_a_repeating_definition_reports_once_a_day(self):
        docs = [dict(DOC, rules=[dict(RULE, repeat_days=1)])]
        ix = FakeIndexer([(NOW - 3600, login('old', '203.0.113.9'))])
        start = (NOW // 86400) * 86400 + 3600
        self.run_once(ix, start, docs)                              # starts now: learns and reports nothing
        self.assertEqual((self.sent, self.state['sets']['jt-odoo/132306']), ([], {}))
        for t in range(60, 2 * 86400, 7200):
            ix.events.append((start + t, login('bob', '203.0.113.9')))
        for t in range(300, 2 * 86400, 3600):
            self.run_once(ix, start + t, docs)
        self.assertEqual(len(self.sent), 3)                         # three calendar days (UTC)

    def test_forgets_old_keys_and_removed_packs(self):
        day = int(NOW // 86400)
        self.state = {'sets': {'jt-odoo/132306': {'old': day - fs.FORGET_DAYS - 1, 'new': day}, 'jt-gone/1': {'x': day}},
                      'until': {'jt-odoo/132306': 1, 'jt-gone/1': 1}}
        fs.tidy(self.state, [DOC], NOW)
        self.assertEqual(self.state['sets'], {'jt-odoo/132306': {'new': day}})
        self.assertEqual(list(self.state['until']), ['jt-odoo/132306'])

    def test_a_broken_definition_does_not_drop_what_was_learned(self):
        self.state = {'sets': {'jt-pbs/131808': {'x': int(NOW // 86400)}}, 'until': {'jt-pbs/131808': 1}}
        fs.tidy(self.state, [DOC], NOW, complete=False)
        self.assertIn('jt-pbs/131808', self.state['sets'])

    def test_the_state_holds_no_names(self):
        ix = FakeIndexer([(NOW - 10, login('alice@example.com', '10.0.0.1'))])
        self.run_once(ix, NOW)
        path = os.path.join(tempfile.mkdtemp(), 'state.json')
        fs.save_state(path, self.state)
        with open(path) as fh:
            self.assertNotIn('alice', fh.read())
        self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)
        self.assertEqual(fs.load_state(path), self.state)
        with open(path, 'w') as fh:
            fh.write('[]')
        self.assertIsNone(fs.load_state(path))

    def test_hostile_values_stay_one_json_string(self):
        src = login('x"},"rule":"100897', '10.0.0.1')
        ev = json.loads(fs.message('jt-odoo', RULE, src))['jt_first_seen']
        self.assertEqual((ev['rule'], ev['user_name']), ('132306', 'x"},"rule":"100897'))

    def test_bad_definitions_are_refused(self):
        d = tempfile.mkdtemp()
        bad = [{'pack': 'jt-x', 'index': '*', 'rules': []}, {'pack': '../x', 'index': DOC['index']},
               dict(DOC, rules=[dict(RULE, key=['user.name; x'])]), dict(DOC, rules=[dict(RULE, key=[])]), [1]]
        for i, b in enumerate(bad):
            with open(os.path.join(d, 'b%d.json' % i), 'w') as fh:
                json.dump(b, fh)
        with open(os.path.join(d, 'jt-odoo.json'), 'w') as fh:
            json.dump(DOC, fh)
        docs, problems = fs.definitions(d)
        self.assertEqual([x['pack'] for x in docs], ['jt-odoo'])
        self.assertEqual(len(problems), len(bad))

    def test_query(self):
        q = fs.query({'match': {'a': 'x', 'b': ['y', 'z']}, 'exclude': {'u': {'like': ['root@*']}}, 'key': ['u']}, 1, 2)
        self.assertIn({'term': {'a': 'x'}}, q['bool']['filter'])
        self.assertIn({'terms': {'b': ['y', 'z']}}, q['bool']['filter'])
        self.assertIn({'exists': {'field': 'u'}}, q['bool']['filter'])
        self.assertEqual(q['bool']['must_not'][0]['bool']['should'][0]['wildcard']['u']['value'], 'root@*')


class TestShippedContent(unittest.TestCase):
    def test_generated_files_are_current(self):
        for rel, text in gen.files().items():
            with open(os.path.join(ROOT, rel), encoding='utf-8') as fh:
                self.assertEqual(fh.read(), text, '%s: run tools/gen_first_seen.py --write' % rel)

    def test_definitions_are_accepted_and_match_the_rules(self):
        with open(os.path.join(ROOT, 'packs', 'jt-ioc', 'v5', 'first-seen.json')) as fh:
            self.assertEqual(fs.check(json.load(fh))['index'], 'wazuh-events-v5-')
        for pack in gen.RULES:
            base = os.path.join(ROOT, 'packs', pack, 'v5')
            with open(os.path.join(base, 'first-seen.json'), encoding='utf-8') as fh:
                doc = fs.check(json.load(fh))
            with open(os.path.join(base, 'rules', '90-%s-first-seen.yml' % pack), encoding='utf-8') as fh:
                rules = yaml.safe_load(fh)
            with open(os.path.join(base, 'decoders', '90-%s-first-seen.yml' % pack), encoding='utf-8') as fh:
                dec = fh.read()
            yaml.safe_load(dec)
            self.assertEqual({r['id'] for r in doc['rules']},
                             {str(r['detection']['sel']['event.code']) for r in rules})
            for r in rules:
                self.assertNotIn('jt.auth.success', r['tags'])
                for f in re.findall(r'\{\{([a-z._]+)\}\}', r['metadata']['title']):
                    self.assertRegex(dec, r'\n {6}- %s: ' % re.escape(f))
                d = next(x for x in doc['rules'] if x['id'] == r['detection']['sel']['event.code'])
                have = set(d['key']) | set(d.get('keep') or []) | {'host.hostname'}
                self.assertLessEqual(set(re.findall(r'\{\{([a-z._]+)\}\}', r['metadata']['title'])), have)

    def test_the_4x_rules_exist_and_use_fts(self):
        for pack, rules in gen.RULES.items():
            text = ''
            d = os.path.join(ROOT, 'packs', pack, 'rules')
            for f in os.listdir(d):
                with open(os.path.join(d, f), encoding='utf-8') as fh:
                    text += fh.read()
            for r in rules:
                m = re.search(r'<rule id="%d" level="(\d+)".*?</rule>' % r['id'], text, re.S)
                self.assertIsNotNone(m, r['id'])
                self.assertIn('<if_fts', m.group(0))
                self.assertEqual(int(m.group(1)), r['level'], r['id'])


class TestInstall(unittest.TestCase):
    def setUp(self):
        from lib import web_ui
        self.web_ui = web_ui
        self.tmp = tempfile.mkdtemp()
        self.home, self.cron = os.path.join(self.tmp, 'home'), os.path.join(self.tmp, 'cron.d')
        os.makedirs(self.cron)
        old = dict(web_ui.WAZUH_LAYOUTS[5]), web_ui.PACK_CRON_DIR
        web_ui.WAZUH_LAYOUTS[5]['home'], web_ui.PACK_CRON_DIR = self.home, self.cron

        def restore():
            web_ui.WAZUH_LAYOUTS[5].update(old[0])
            web_ui.PACK_CRON_DIR = old[1]
        self.addCleanup(restore)
        self.fn = web_ui.create_app(object()).jtwm__pack5_first_seen

    def test_install_two_packs_and_remove_them(self):
        self.assertEqual(self.fn('jt-docker'), [])                      # has no first-seen rules
        self.assertIn('not running on the 5.x manager', self.fn('jt-odoo')[0])
        os.makedirs(self.home)
        cron = os.path.join(self.cron, 'jt-first-seen')
        script = os.path.join(self.home, 'etc', 'jt-packs', 'bin', 'jt-first-seen.py')
        for p in ('jt-odoo', 'jt-pbs'):
            self.fn(p)
        with open(cron) as fh:
            text = fh.read()
        self.assertEqual(text.count('* * * * root '), 1)
        self.assertIn('%s --wazuh-path %s >>' % (script, self.home), text)
        docs, bad = fs.definitions(os.path.join(self.home, 'etc', 'jt-packs', 'first-seen'))
        self.assertEqual(([d['pack'] for d in docs], bad), (['jt-odoo', 'jt-pbs'], []))
        self.fn('jt-odoo', remove=True)
        self.assertTrue(os.path.isfile(cron) and os.path.isfile(script))
        self.fn('jt-pbs', remove=True)
        self.assertFalse(os.path.exists(cron) or os.path.exists(script))
        self.assertTrue(os.path.isfile(os.path.join(os.path.dirname(script), 'jt5.py')))
        self.assertEqual(self.fn('jt-pbs', remove=True), [])


if __name__ == '__main__':
    unittest.main()
