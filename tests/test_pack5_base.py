"""An earlier jt-wazuh-mgr's shared decoders are brought up to date in place (lib/pack5._update_base)."""
import copy
import os
import sys
import unittest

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
