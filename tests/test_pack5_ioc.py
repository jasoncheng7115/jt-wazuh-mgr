"""jt-ioc on Wazuh 5.x (beta): the threat-IP updater's 5.x mode and the sharded KVDBs.

On 5.x there are no CDB lists and no analysisd queue. The updater collects and grades
the feeds as on 4.x and writes KVDB resources for jt-wazuh-mgr to upload: a KVDB is
refused above 100,000 bytes and has no prefix lookup, so the list is ranked (high
first), split by first octet into V5_SHARDS KVDBs, and jt-ioc-threat-ip-shards tells
decoder/jt-ioc-lookup/0 which shard holds an octet. Failures go to the engine through
jt5.emit with location "jt-ioc" (decoder/jt-ioc-update/0; cases in
packs/jt-ioc/v5/cases.json).

Offline: jt5, the indexer and the downloads are faked; the indexer answers in the
shape a 5.0.0 GA manager gives for wazuh-threatintel-kvdbs-a.
"""

import argparse
import importlib.util
import json
import os
import re
import shutil
import sys
import tempfile
import time
import types
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(ROOT, 'packs', 'jt-ioc', 'scripts', 'update-threat-ip-list.py')
V5 = os.path.join(ROOT, 'packs', 'jt-ioc', 'v5')


def load():
    spec = importlib.util.spec_from_file_location('ioc_updater_v5', SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    previous = sys.dont_write_bytecode
    sys.dont_write_bytecode = True
    try:
        spec.loader.exec_module(mod)
    finally:
        sys.dont_write_bytecode = previous
    return mod


def args(**kw):
    base = dict(dry_run=False, force=False, reload_if_stale=False, no_reload=False, skip_download=False)
    base.update(kw)
    return argparse.Namespace(**base)


def yaml_docs(path):
    import yaml
    with open(path, encoding='utf-8') as fh:
        return [d for d in yaml.safe_load_all(fh) if d]


class FakeIndexer:
    """wazuh-threatintel-kvdbs-a as a 5.0 GA indexer answers it (custom space)."""

    def __init__(self, kvdbs=None):
        self.kvdbs = kvdbs or {}
        self.queries = []

    def search(self, index, body):
        self.queries.append((index, body))
        if index != 'wazuh-threatintel-kvdbs-a':
            raise AssertionError('unexpected index %s' % index)
        flt = body['query']['bool']['filter']
        title = next(f['term']['document.metadata.title'] for f in flt if 'document.metadata.title' in f.get('term', {}))
        hits = [{'_source': {'document': {'metadata': {'title': title}, 'content': self.kvdbs[title]},
                             'space': {'name': 'custom'}}}] if title in self.kvdbs else []
        return {'hits': {'total': {'value': len(hits)}, 'hits': hits}, '_shards': {'failed': 0}}


FEED_DATA = {
    'lists.blocklist.de': '198.51.100.10\n198.51.100.20\n',
    'cinsscore.com': '198.51.100.20\n',
    'torstatus': '198.51.100.30\n',
    'spamhaus.org': '{"cidr": "203.0.113.0/24", "sblid": "SBL1"}\n',
    'blocklist.net.ua': '',
    'emergingthreats': '192.0.2.200\n',
    'stamparm/ipsum': '198.51.100.10\n',     # an aggregate: not a second vote
}


class Base(unittest.TestCase):
    master = True

    def setUp(self):
        self.mod = load()
        self.mod.ALWAYS_EXCLUDE = []           # the cases use documentation ranges, which 4.x always excludes
        self.mod._EMIT = None
        self.logs = []
        self.mod.log = self.logs.append
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir)
        self.wazuh = os.path.join(self.dir, 'wazuh-manager')
        os.makedirs(os.path.join(self.wazuh, 'bin'))
        os.makedirs(os.path.join(self.wazuh, 'etc', 'jt-packs'))
        open(os.path.join(self.wazuh, 'bin', 'wazuh-manager-analysisd'), 'w').close()
        self.outdir = os.path.join(self.wazuh, 'var', 'jt-ioc', 'kvdbs')
        self.workdir = os.path.join(self.wazuh, 'etc', 'jt-packs', 'ioc-cache')
        self.emitted = []
        self.ix = FakeIndexer()
        fake = types.ModuleType('jt5')
        fake.is_master = lambda: self.master
        fake.emit = lambda location, message: self.emitted.append((location, message)) or (True, '')
        fake.Indexer = lambda: self.ix
        self.mod._jt5 = lambda: fake
        self.fake = fake
        self.down = set()
        self.feed = dict(FEED_DATA)

        def fetch(urls, dest, headers, timeout=120, delays=()):
            for url in urls:
                if 'abuse.ch' in url:
                    raise AssertionError('an abuse.ch feed is off by default')
                for name in self.down:
                    if name in url:
                        raise OSError('timed out')
                for host, body in self.feed.items():
                    if host in url:
                        if host == 'blocklist.net.ua':
                            body = '198.51.100.40;%d;0;ssh\n' % time.time()
                        with open(dest, 'w', encoding='utf-8') as fh:
                            fh.write(body)
                        return len(body)
            raise OSError('no fake for %s' % urls)
        self.mod.fetch = fetch
        self.conf('research_scanners = no\n')

    def conf(self, text):
        with open(os.path.join(self.wazuh, 'etc', 'jt-packs', 'jt-ioc.conf'), 'w') as fh:
            fh.write(text)

    def run_v5(self, **kw):
        return self.mod.main_v5(args(**kw), self.wazuh)

    def kvdb(self, title):
        with open(os.path.join(self.outdir, title + '.json'), encoding='utf-8') as fh:
            return json.load(fh)

    def keys(self):
        """{key: value} over every shard, and {octet: shard} from the index."""
        out = {}
        for i in range(self.mod.V5_SHARDS):
            c = self.kvdb('jt-ioc-threat-ip-%02d' % i)['content']
            out.update({k: (v, '%02d' % i) for k, v in c.items() if k != 'jt-ioc-shard'})
        return out

    def state(self):
        with open(os.path.join(self.workdir, 'feed-state.json'), encoding='utf-8') as fh:
            return json.load(fh)


class TestDetection(Base):
    def test_a_5x_tree_goes_to_main_v5_and_a_4x_tree_does_not(self):
        self.assertTrue(self.mod.is_5x(self.wazuh))
        legacy = os.path.join(self.dir, 'ossec')
        os.makedirs(os.path.join(legacy, 'bin'))
        open(os.path.join(legacy, 'bin', 'wazuh-analysisd'), 'w').close()
        self.assertFalse(self.mod.is_5x(legacy))
        called = []
        self.mod.main_v5 = lambda a, w: called.append(w) or 0
        argv = sys.argv
        sys.argv = ['update-threat-ip-list.py', '--wazuh-path', self.wazuh]
        try:
            self.assertEqual(self.mod.main(), 0)
        finally:
            sys.argv = argv
        self.assertEqual(called, [os.path.abspath(self.wazuh)])

    def test_jt5_is_found_in_the_source_tree(self):
        jt5 = load()._jt5()
        self.assertTrue(hasattr(jt5, 'emit') and hasattr(jt5, 'Indexer') and hasattr(jt5, 'is_master'))

    def test_4x_failures_still_go_to_the_queue_only(self):
        self.mod._EMIT = None
        self.mod._QUEUE = None
        self.mod.report_failure('failed', 'x')          # no socket, no emit: only the log line
        self.assertEqual(self.emitted, [])


class TestKvdbs(Base):
    def test_lists_become_sharded_kvdbs_with_tier_and_feed_codes(self):
        self.assertEqual(self.run_v5(), 0)
        keys = self.keys()
        self.assertEqual(keys['198.51.100.10'][0], 'lbi')       # IPsum is no second vote: still low
        self.assertEqual(keys['198.51.100.20'][0], 'hbc')       # two votes: high
        self.assertEqual(keys['198.51.100.30'][0], 'lt')        # Tor exit: never high alone
        self.assertEqual(keys['203.0.113.'][0], 'hs')           # curated network as a /24 prefix key
        self.assertEqual(keys['198.51.100.40'][0], 'ln')
        self.assertEqual(keys['192.0.2.200'][0], 'le')
        self.assertFalse([k for k in keys if k.startswith('::ffff:')])
        index = self.kvdb('jt-ioc-threat-ip-shards')['content']
        for key, (_value, shard) in keys.items():
            self.assertEqual(index[key.split('.')[0] + '.'], shard)    # the map names the shard of the key
        self.assertIsNotNone(self.mod._parse_heartbeat(index['jt-ioc-refreshed']))
        self.assertEqual(index['jt-ioc-coverage'], '6 of 6 keys (2 of 2 high-confidence)')
        feeds = self.kvdb('jt-ioc-feeds')['content']
        self.assertEqual(feeds['bc'], 'blocklist_de,cins')
        self.assertEqual(feeds['s'], 'spamhaus_drop')
        self.assertEqual(self.emitted, [])
        st = self.state()
        self.assertEqual(st['v5_keys'], 6)
        self.assertTrue(st['v5_first_written'])

    def test_resources_have_the_shape_and_titles_of_the_shipped_kvdbs(self):
        self.run_v5()
        shipped = {}
        for name in os.listdir(os.path.join(V5, 'kvdbs')):
            for d in yaml_docs(os.path.join(V5, 'kvdbs', name)):
                shipped[d['metadata']['title']] = d
        written = sorted(n[:-5] for n in os.listdir(self.outdir) if n.endswith('.json'))
        self.assertEqual(written, sorted(shipped))
        for title in written:
            w = self.kvdb(title)
            self.assertEqual(sorted(w), sorted(shipped[title]))
            self.assertEqual(sorted(w['metadata']), sorted(shipped[title]['metadata']))
            self.assertTrue(w['enabled'])
            if title.startswith('jt-ioc-threat-ip-') and title[-2:].isdigit():
                self.assertEqual(w['content']['jt-ioc-shard'], shipped[title]['content']['jt-ioc-shard'])
        self.assertFalse([n for n in os.listdir(self.outdir) if n.endswith('.new')])

    def test_eight_bit_and_mapped_keys_are_not_written(self):
        main = {'203.': {'dshield'}, '::ffff:198.51.100.10': {'cins'}, '198.51.100.10': {'cins'}}
        res, st = self.mod.v5_build(main, {})
        self.assertEqual(st['skipped'], 2)
        self.assertEqual(st['kept'], 1)

    def test_every_resource_fits_and_high_keys_come_first(self):
        main, high = {}, {}
        for a in range(1, 200):
            for b in range(0, 256, 4):
                main['%d.%d.7.9' % (a, b)] = {'net_ua'}
        for a in range(1, 200):
            k = '%d.1.2.3' % a
            main[k] = high[k] = {'blocklist_de', 'cins'}
            main['%d.9.9.9' % a] = {'tor_exit'}
            main['%d.8.8.' % a] = {'net_ua'}
        res, st = self.mod.v5_build(main, high, shards=4, budget=20000)
        self.assertEqual(len(res), 6)
        for r in res:
            self.assertLessEqual(self.mod.v5_size(r), 20000)
        self.assertEqual(st['high_kept'], st['high'])
        kept = set()
        for r in res[:4]:
            kept |= set(r['content'])
        self.assertTrue(all('%d.9.9.9' % a in kept for a in range(1, 200)))     # Tor before net_ua
        self.assertTrue(all('%d.8.8.' % a in kept for a in range(1, 200)))      # networks before addresses
        self.assertLess(st['kept'], st['keys'])
        self.assertIn('%d of %d keys' % (st['kept'], st['keys']), res[4]['content']['jt-ioc-coverage'])
        index = res[4]['content']
        for i, r in enumerate(res[:4]):
            for k in r['content']:
                if k != 'jt-ioc-shard':
                    self.assertEqual(index[k.split('.')[0] + '.'], '%02d' % i)

    def test_a_full_size_list_fits_the_engine_limit(self):
        main, high = {}, {}
        for a in range(1, 224):
            for b in range(0, 256):
                for c in (3, 77, 141, 250):
                    main['%d.%d.%d.%d' % (a, b, c, b)] = {'net_ua', 'tor_exit'}
        for k in list(main)[::3]:
            main[k] = high[k] = {'blocklist_de', 'cins', 'et_compromised'}
        res, st = self.mod.v5_build(main, high)
        self.assertEqual(len(res), self.mod.V5_SHARDS + 2)
        for r in res:
            self.assertLessEqual(self.mod.v5_size(r), self.mod.V5_KVDB_MAX)
            self.assertLessEqual(len(json.dumps({'integration': '0' * 36, 'resource': r})), 100000)
        self.assertGreater(st['kept'], 3000 * self.mod.V5_SHARDS)
        self.assertLess(st['high_kept'], st['high'])               # more high keys than fit: reported

    def test_high_keys_that_do_not_fit_are_reported(self):
        real = self.mod.v5_build
        self.mod.v5_build = lambda m, h, **kw: real(m, h, shards=1, budget=700, **kw)
        self.feed['lists.blocklist.de'] = ''.join('198.51.100.%d\n' % i for i in range(1, 60))
        self.feed['cinsscore.com'] = self.feed['lists.blocklist.de']
        self.assertEqual(self.run_v5(), 0)
        msgs = [m for loc, m in self.emitted if loc == 'jt-ioc']
        self.assertTrue(msgs and msgs[0].startswith('jt-ioc: ERROR feed: kvdb capacity: '), msgs)
        self.assertTrue(os.path.exists(os.path.join(self.outdir, 'jt-ioc-threat-ip-00.json')))


class TestModes(Base):
    def test_a_worker_does_nothing(self):
        self.master = False
        self.assertEqual(self.run_v5(), 0)
        self.assertFalse(os.path.exists(self.outdir))
        self.assertEqual(self.emitted, [])

    def test_reload_if_stale_is_a_no_op_on_5x(self):
        self.assertEqual(self.run_v5(reload_if_stale=True), 0)
        self.assertFalse(os.path.exists(self.outdir))

    def test_dry_run_writes_and_emits_nothing(self):
        self.conf('research_scanners = no\nblocklist_de = no\ncins = no\nnet_ua = no\net_compromised = no\n'
                  'spamhaus_drop = no\ntor_exit = no\nipsum = no\n')
        self.assertEqual(self.run_v5(dry_run=True), 1)
        self.assertEqual(self.emitted, [])
        self.setUp()
        self.assertEqual(self.run_v5(dry_run=True), 0)
        self.assertFalse(os.path.exists(self.outdir))
        self.assertEqual(self.emitted, [])

    def test_skip_download_uses_the_cache(self):
        self.run_v5()
        self.feed = {}
        self.assertEqual(self.run_v5(skip_download=True, force=True), 0)
        self.assertIn('198.51.100.20', self.keys())


class TestHealth(Base):
    def cases(self):
        with open(os.path.join(V5, 'cases.json'), encoding='utf-8') as fh:
            return {c['event']: c for c in json.load(fh) if c.get('location') == 'jt-ioc'}

    def assert_case(self, message, rule):
        case = self.cases().get(message)
        self.assertIsNotNone(case, 'no case in v5/cases.json for the line the 5.x updater emits: %s' % message)
        self.assertEqual(case['rules'], [rule])

    def test_no_feed_reaches_the_engine_as_906090(self):
        self.conf('research_scanners = no\nblocklist_de = no\ncins = no\nnet_ua = no\net_compromised = no\n'
                  'spamhaus_drop = no\ntor_exit = no\nipsum = no\n')
        self.assertEqual(self.run_v5(), 1)
        self.assertEqual(self.emitted, [('jt-ioc', 'jt-ioc: ERROR failed: no feed has a usable copy; '
                                                   'the KVDB files are unchanged')])
        self.assert_case(self.emitted[0][1], '906090')
        self.assertFalse(os.path.exists(self.outdir))

    def test_a_failed_feed_reaches_the_engine_as_906092(self):
        self.down = {'torstatus', 'torproject'}
        self.assertEqual(self.run_v5(), 0)
        self.assertEqual([m for _l, m in self.emitted],
                         ['jt-ioc: ERROR feed: tor_exit: timed out; its previous copy is used'])
        self.assert_case(self.emitted[0][1], '906092')

    def test_shrink_guard(self):
        self.run_v5()
        st = self.state()
        st['v5_keys'] = 100
        with open(os.path.join(self.workdir, 'feed-state.json'), 'w') as fh:
            json.dump(st, fh)
        before = self.kvdb('jt-ioc-threat-ip-shards')
        self.emitted.clear()
        self.assertEqual(self.run_v5(), 1)
        self.assertTrue(self.emitted[0][1].startswith('jt-ioc: ERROR failed: the new list has 6 keys against 100'))
        self.assertEqual(self.kvdb('jt-ioc-threat-ip-shards'), before)
        self.assertEqual(self.run_v5(force=True), 0)

    def test_written_but_never_uploaded_is_stale(self):
        self.run_v5()
        st = self.state()
        st['v5_first_written'] = time.time() - 61 * 3600
        with open(os.path.join(self.workdir, 'feed-state.json'), 'w') as fh:
            json.dump(st, fh)
        self.emitted.clear()
        self.assertEqual(self.run_v5(), 1)
        msg = [m for _l, m in self.emitted if 'stale' in m]
        self.assertEqual(msg, ['jt-ioc: ERROR stale: jt-ioc-threat-ip-shards has not been refreshed for 61 h '
                               '(limit 48 h): no refresh was uploaded to the indexer yet (files in '
                               'var/jt-ioc/kvdbs/); new threat addresses are not being matched'])
        self.assert_case(msg[0], '906091')
        self.emitted.clear()
        self.assertEqual(self.run_v5(), 1)               # stale, but reported at most every six hours
        self.assertFalse([m for _l, m in self.emitted if 'stale' in m])

    def test_the_heartbeat_in_the_indexer_decides(self):
        self.run_v5()
        st = self.state()
        st['v5_first_written'] = time.time() - 100 * 3600
        with open(os.path.join(self.workdir, 'feed-state.json'), 'w') as fh:
            json.dump(st, fh)
        self.ix.kvdbs['jt-ioc-threat-ip-shards'] = {'jt-ioc-refreshed': self.mod.v5_heartbeat(time.time() - 3600)}
        self.emitted.clear()
        self.assertEqual(self.run_v5(), 0)
        self.assertEqual(self.emitted, [])
        q = [b for i, b in self.ix.queries if i == 'wazuh-threatintel-kvdbs-a'][-1]
        self.assertIn({'term': {'space.name': 'custom'}}, q['query']['bool']['filter'])
        self.ix.kvdbs['jt-ioc-threat-ip-shards'] = {'jt-ioc-refreshed': self.mod.v5_heartbeat(time.time() - 50 * 3600)}
        self.assertEqual(self.mod.v5_check_stale(self.ix, {}, {}, self.workdir), True)
        self.assertTrue(self.emitted[-1][1].startswith('jt-ioc: ERROR stale: jt-ioc-threat-ip-shards has not '
                                                        'been refreshed for 50 h (limit 48 h): the KVDB in the indexer'))

    def test_heartbeat_round_trip_is_utc(self):
        now = 1766300000
        self.assertEqual(self.mod._parse_heartbeat(self.mod.v5_heartbeat(now)), now)
        self.assertIsNone(self.mod._parse_heartbeat('sample'))


class TestDecoders(unittest.TestCase):
    """The decoders and the updater agree on the shard names, the map and the value format."""

    def setUp(self):
        self.mod = load()
        self.dec = {}
        for name in os.listdir(os.path.join(V5, 'decoders')):
            for d in yaml_docs(os.path.join(V5, 'decoders', name)):
                self.dec[d['name']] = d
        self.kvdbs = set()
        for name in os.listdir(os.path.join(V5, 'kvdbs')):
            self.kvdbs |= {d['metadata']['title'] for d in yaml_docs(os.path.join(V5, 'kvdbs', name))}

    def test_one_lookup_block_per_shard_and_slot(self):
        text = json.dumps(self.dec['decoder/jt-ioc-lookup/0'])
        used = set(re.findall(r"kvdb_lookup\('([^']+)'", text))
        shards = {self.mod.V5_SHARD % i for i in range(self.mod.V5_SHARDS)}
        self.assertEqual(used, shards | {self.mod.V5_INDEX})
        for slot in ('src', 'dst', 'any', 'wr', 'wc'):
            for i in range(self.mod.V5_SHARDS):
                self.assertIn("$_tmp.%ssh == '%02d'" % (slot, i), text)
        self.assertLessEqual(len(json.dumps({'integration': '0' * 36, 'resource': self.dec['decoder/jt-ioc-lookup/0']})),
                             50000)                        # the indexer refuses a larger decoder

    def test_every_kvdb_a_decoder_reads_is_shipped(self):
        used = set()
        for d in self.dec.values():
            used |= set(re.findall(r"kvdb_lookup\('([^']+)'", json.dumps(d)))
        self.assertEqual(used, self.kvdbs)
        self.assertIn(self.mod.V5_FEEDS, used)

    def test_the_match_decoder_reads_the_lookup_and_the_value_format(self):
        m = json.dumps(self.dec['decoder/jt-ioc-match/0'])
        self.assertEqual(self.dec['decoder/jt-ioc-match/0']['parents'], ['decoder/jt-ioc-lookup/0'])
        self.assertIn("starts_with($_tmp.srck0, 'h')", m)
        self.assertIn("kvdb_lookup('jt-ioc-feeds', $_tmp.ioc_codes)", m)

    def test_shipped_sample_values_use_the_updater_format(self):
        order = [self.mod.FEED_CODES[n] for n in sorted(self.mod.FEED_CODES)]
        for name in os.listdir(os.path.join(V5, 'kvdbs')):
            for d in yaml_docs(os.path.join(V5, 'kvdbs', name)):
                if not re.match(r'^jt-ioc-threat-ip-[0-9][0-9]$', d['metadata']['title']):
                    continue
                for k, v in d['content'].items():
                    if k == 'jt-ioc-shard':
                        continue
                    self.assertRegex(v, r'^[hl][%s]+$' % ''.join(order))
                    self.assertEqual(list(v[1:]), sorted(v[1:], key=order.index))
                    self.assertEqual(self.mod.v5_codes({n for n in self.mod.FEED_CODES
                                                         if self.mod.FEED_CODES[n] in v[1:]}), v[1:])

if __name__ == '__main__':
    unittest.main()
