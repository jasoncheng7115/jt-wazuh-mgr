"""An earlier jt-wazuh-mgr's shared decoders are brought up to date in place (lib/pack5._update_base)."""
import copy
import os
import sys
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, '.vendor'))
from lib import pack5  # noqa: E402


class FakeIx:
    def __init__(self, docs):
        self.docs, self.calls = docs, []

    def call(self, method, path, body=None, ok=(200, 201)):
        self.calls.append((method, path, body))
        return {}

    def search(self, index, query, size=500, source=None):
        return [{'_source': {'document': d}} for d in self.docs]


class TestUpdateBase(unittest.TestCase):
    def setUp(self):
        self.base = pack5.load(os.path.join(ROOT, 'packs5-base'))
        # what the draft holds: the same decoders with an id and the metadata the server fills in
        self.docs = []
        for i, d in enumerate(self.base['decoders']):
            d = copy.deepcopy(d)
            d['id'] = 'dec-%d' % i
            d.setdefault('metadata', {})['date'] = '2026-12-01'
            self.docs.append(d)

    def test_unchanged_base_is_left_alone(self):
        ix, log = FakeIx(self.docs), []
        self.assertEqual(pack5._update_base(ix, self.base, log), set())
        self.assertEqual((ix.calls, log), ([], []))

    def test_changed_decoder_is_replaced_under_its_own_id(self):
        root = next(d for d in self.docs if d['name'] == pack5.ROOT_DECODER)
        root['normalize'] = [{'map': [{'message': '$event.original'}]}]
        ix, log = FakeIx(self.docs), []
        self.assertEqual(pack5._update_base(ix, self.base, log), {root['id']})
        self.assertEqual([c[:2] for c in ix.calls], [('PUT', '%s/decoders/%s' % (pack5.CM, root['id']))])
        want = next(d for d in self.base['decoders'] if d['name'] == pack5.ROOT_DECODER)
        self.assertEqual(ix.calls[0][2], {'resource': want})
        self.assertIn(pack5.ROOT_DECODER, log[0])

    def test_every_shared_decoder_that_shipped_is_still_there(self):
        # a decoder under the packs may be changed, never renamed: their parents name it
        self.assertEqual(sorted(d['name'] for d in self.base['decoders']),
                         sorted(['decoder/jt-core/0', 'decoder/jt-syslog/0']))


class TestStalePreview(unittest.TestCase):
    """Right after a deletion the promotion preview can still list what is gone (5.0.0, 2026-12-25)."""

    class Ix:
        def __init__(self, refuse):
            self.refuse, self.posts = refuse, 0

        def call(self, method, path, body=None, ok=(200, 201)):
            if method == 'GET':
                return {'changes': {'rules': [{'id': 'a'}], 'policy': []}}
            self.posts += 1
            if self.posts <= self.refuse:
                raise pack5.Pack5Error('POST promote: HTTP 400 The promotion does not match the content of the spaces: x')

    def test_the_preview_is_read_again(self):
        with mock.patch.object(pack5.time, 'sleep'):
            ix, log = self.Ix(2), []
            pack5._promote(ix, 'draft', {'a'}, log)
            self.assertEqual((ix.posts, len(log)), (3, 1))
            with self.assertRaises(pack5.Pack5Error):
                pack5._promote(self.Ix(3), 'draft', {'a'}, [])


class FakeSpaces:
    """The Content Manager as far as an installation needs it: spaces with resources, promotion, detectors."""

    def __init__(self, fail_on=None):
        self.fail_on, self.n = fail_on, 0
        self.spaces = {s: {'integrations': {}, 'decoders': {}, 'kvdbs': {}, 'rules': {}, 'policies': {'p': {}}}
                       for s in ('draft', 'test', 'custom')}
        self.detectors = {}
        self.wrote = []

    def call(self, method, path, body=None, ok=(200, 201)):
        if method in ('POST', 'PUT', 'DELETE') and '_search' not in path:
            self.wrote.append((method, path))
        if path.startswith('/_cluster'):
            return {}
        if path == pack5.SA + '/detectors/_search':
            return {'hits': {'hits': [{'_id': k, '_source': {'name': v}} for k, v in self.detectors.items()]}}
        if path.startswith(pack5.SA + '/detectors'):
            if method == 'POST':
                self.n += 1
                self.detectors['det-%d' % self.n] = body['name']
            else:
                self.detectors.pop(path.rsplit('/', 1)[1])
            return {}
        if path.startswith(pack5.ALERTING):
            return {}
        rest = path[len(pack5.CM) + 1:]
        if rest.startswith('promote'):
            src = rest.partition('space=')[2] or body['space']
            dst = {'draft': 'test', 'test': 'custom'}[src]
            a, b = self.spaces[src], self.spaces[dst]
            if method == 'GET':
                changes = {'policy': [{'id': 'p'}]}
                for k in ('integrations', 'decoders', 'kvdbs', 'rules'):
                    changes[k] = [{'id': i} for i in set(a[k]) ^ set(b[k])]
                return {'changes': changes}
            after = {k: dict(v) for k, v in b.items()}
            for k in ('integrations', 'decoders', 'kvdbs', 'rules'):
                for c in body['changes'][k]:
                    if c['id'] in a[k]:
                        after[k][c['id']] = a[k][c['id']]
                    else:
                        after[k].pop(c['id'], None)
            after['policies'] = copy.deepcopy(a['policies'])
            for i in after['policies']['p'].get('integrations') or []:
                if i not in after['integrations']:
                    raise pack5.Pack5Error("Integration with UUID '%s' does not exist" % i)
            self.spaces[dst] = after
            return {}
        kind, _, rid = rest.partition('/')
        draft = self.spaces['draft']
        if kind == 'policy':
            draft['policies']['p'] = copy.deepcopy(body['resource'])
            return {}
        if method == 'DELETE':
            draft[kind].pop(rid, None)
            order = draft['policies']['p'].get('integrations') or []
            if rid in order:
                order.remove(rid)
            return {}
        res = copy.deepcopy(body['resource'])
        if kind == 'rules' and self.fail_on and self.fail_on in str(res):
            raise pack5.Pack5Error('POST rules: HTTP 409 already exists')
        self.n += 1
        res['id'] = '%s-%d' % (kind, self.n)
        draft[kind][res['id']] = res
        if kind == 'integrations':
            draft['policies']['p'].setdefault('integrations', []).append(res['id'])
        else:
            draft['integrations'][body['integration']].setdefault(kind, []).append(res['id'])
        return {'message': res['id']}

    def search(self, index, query, size=500, source=None):
        text = str(query)
        space = next(s for s in self.spaces if "'space.name': '%s'" % s in text)
        kind = next(k for k in self.spaces[space] if '-%s-' % k in index)
        docs = self.spaces[space][kind].values()
        if 'logsource.product' in text:
            docs = [d for d in docs if "'%s'" % d['logsource']['product'] in text]
        return [{'_source': {'document': copy.deepcopy(d)}} for d in docs]


class TestFailedInstallation(unittest.TestCase):
    """2026-12-23: one pack that failed half way kept 19 others from being installed after it."""

    BASE = os.path.join(ROOT, 'packs5-base')

    def install(self, ix, pack):
        return pack5.install(ix, os.path.join(ROOT, 'packs'), self.BASE, pack, '1.0')

    def titles(self, ix, space):
        return sorted(i['metadata']['title'] for i in ix.spaces[space]['integrations'].values())

    def setUp(self):
        p = mock.patch.object(pack5, '_monitors', lambda *a, **k: None)
        p.start()
        self.addCleanup(p.stop)

    def test_the_next_pack_can_still_be_installed(self):
        for first in (None, 'jt-fail2ban'):
            with self.subTest(first=first):
                ix = FakeSpaces()
                if first:
                    self.install(ix, first)
                ix.fail_on = 'jt.rule.133171'
                with self.assertRaisesRegex(pack5.Pack5Error, '409.*Nothing of the pack was left behind'):
                    self.install(ix, 'jt-php')
                want = ['jt-base'] + [first] * bool(first)
                self.assertEqual(self.titles(ix, 'draft'), want)
                self.assertEqual(self.titles(ix, 'test'), want)
                self.install(ix, 'jt-docker')
                self.assertEqual(self.titles(ix, 'custom'), sorted(want + ['jt-docker']))

    def test_a_failed_update_keeps_the_version_in_use(self):
        ix = FakeSpaces()
        self.install(ix, 'jt-php')
        before = copy.deepcopy(ix.spaces['custom'])
        ix.fail_on = 'jt.rule.133171'
        with self.assertRaisesRegex(pack5.Pack5Error, 'install this pack again'):
            self.install(ix, 'jt-php')
        self.assertEqual(ix.spaces['custom'], before)
        self.assertEqual(list(ix.detectors.values()), ['jt-php'])
        ix.fail_on = None
        self.install(ix, 'jt-php')
        self.assertEqual(self.titles(ix, 'custom'), ['jt-base', 'jt-php'])
        self.assertEqual(list(ix.detectors.values()), ['jt-php'])

    def test_a_removal_cut_off_half_way_is_finished_by_the_next_one(self):
        ix = FakeSpaces()
        for pack in ('jt-php', 'jt-docker'):
            self.install(ix, pack)
        for space in ('draft', 'test'):             # cut off before this space was promoted
            with self.subTest(space=space):
                real = ix.call

                def cut(method, path, *a, **k):
                    if path.endswith('promote?space=' + space):
                        raise OSError('cut off')
                    return real(method, path, *a, **k)
                with mock.patch.object(ix, 'call', cut), self.assertRaises(OSError):
                    pack5.remove(ix, os.path.join(ROOT, 'packs'), 'jt-php')
                self.assertIn('jt-php', self.titles(ix, 'custom'))
                pack5.remove(ix, os.path.join(ROOT, 'packs'), 'jt-php')
                for s in ('draft', 'test', 'custom'):
                    self.assertEqual(self.titles(ix, s), ['jt-base', 'jt-docker'])
                self.install(ix, 'jt-php')

    def test_a_reset_draft_never_empties_custom(self):
        ix = FakeSpaces()
        for pack in ('jt-php', 'jt-docker'):
            self.install(ix, pack)
        ix.spaces['draft'] = FakeSpaces().spaces['draft']
        with self.assertRaisesRegex(pack5.Pack5Error, 'looks reset'):
            pack5.remove(ix, os.path.join(ROOT, 'packs'), 'jt-php')
        self.assertEqual(self.titles(ix, 'custom'), ['jt-base', 'jt-docker', 'jt-php'])

    def test_repeated_rule_titles_are_refused_before_anything_changes(self):
        real = pack5.load

        def load(path):
            c = real(path)
            if c['rules']:
                c['rules'].append(copy.deepcopy(c['rules'][0]))
            return c
        ix = FakeSpaces()
        with mock.patch.object(pack5, 'load', load):
            with self.assertRaisesRegex(pack5.Pack5Error, 'two rules named'):
                self.install(ix, 'jt-fail2ban')
        self.assertEqual(ix.wrote, [])

    def test_rule_titles_are_unique_across_all_packs(self):
        # they share one space, and the server refuses the second rule of a name
        seen = {}
        for pack in sorted(os.listdir(os.path.join(ROOT, 'packs'))):
            v5 = os.path.join(ROOT, 'packs', pack, 'v5')
            if not os.path.isfile(os.path.join(v5, 'integration.yml')):
                continue
            for r in pack5.load(v5)['rules']:
                title = r['metadata']['title']
                self.assertNotIn(title, seen, '%s and %s' % (pack, seen.get(title)))
                seen[title] = pack
        self.assertGreater(len(seen), 2000)


class TestVersionOf(unittest.TestCase):
    def test_revision_marks_changes_that_only_concern_5x(self):
        self.assertEqual(pack5.version_of({'version': '1.4'}), '1.4')
        self.assertEqual(pack5.version_of({'version': '1.4', 'v5_revision': 2}), '1.4-5x.2')

    def test_catalog_shows_the_5x_version(self):
        import json
        packs = os.path.join(ROOT, 'packs')
        for p in pack5.catalog(packs):
            with open(os.path.join(packs, p['id'], 'manifest.json'), encoding='utf-8') as fh:
                self.assertEqual(p['version'], pack5.version_of(json.load(fh)))


if __name__ == '__main__':
    unittest.main()
