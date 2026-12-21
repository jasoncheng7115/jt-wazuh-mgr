"""Uploading the lists (KVDBs) a pack's 5.x updater refreshed on the manager (lib/pack5 pending_kvdbs,
upload_kvdbs). Offline: a fake indexer records the Content Manager calls."""
import json
import os
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, '.vendor'))
from lib import pack5  # noqa: E402


def _pack(packs, kvdbs=('jt-demo-list',)):
    v5 = os.path.join(packs, 'jt-demo', 'v5')
    os.makedirs(os.path.join(v5, 'kvdbs'))
    with open(os.path.join(v5, 'integration.yml'), 'w') as fh:
        fh.write('metadata: {title: jt-demo}\ncategory: security\n')
    for k in kvdbs:
        with open(os.path.join(v5, 'kvdbs', k + '.yml'), 'w') as fh:
            fh.write('metadata: {title: %s}\nenabled: true\ncontent: {"a": 1}\n' % k)


def _write(home, name, res):
    d = os.path.join(home, 'var', 'jt-demo', 'kvdbs')
    os.makedirs(d, exist_ok=True)
    with open(os.path.join(d, name), 'w') as fh:
        fh.write(res if isinstance(res, str) else json.dumps(res))


class FakeIx:
    def __init__(self, draft_docs, installed=True, changes=None):
        self.draft_docs, self.installed, self.calls = draft_docs, installed, []
        self.changes = changes or {}

    def call(self, method, path, body=None, ok=(200, 201)):
        self.calls.append((method, path, body))
        if path.startswith(pack5.CM + '/promote?space='):
            space = path.split('=')[-1]
            return {'changes': self.changes.get(space, {})}
        return {}

    def search(self, index, query, size=500, source=None):
        filt = query['bool']['filter']
        space = filt[0]['term']['space.name']
        if index.endswith('integrations-a'):
            return [{'_source': {'document': {'id': 'i1', 'metadata': {'title': 'jt-demo'}}}}] if self.installed and space == 'custom' else []
        if index.endswith('kvdbs-a') and space == 'draft':
            title = filt[1]['match_phrase']['document.metadata.title']
            return [{'_source': {'document': d}} for d in self.draft_docs if d['metadata']['title'] == title]
        return []


class TestPendingKvdbs(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.packs, self.home = os.path.join(self.tmp, 'packs'), os.path.join(self.tmp, 'home')
        _pack(self.packs)

    def test_valid_foreign_big_and_broken(self):
        _write(self.home, 'ok.json', {'metadata': {'title': 'jt-demo-list'}, 'enabled': True, 'content': {'x': 1}})
        _write(self.home, 'other.json', {'metadata': {'title': 'jt-other-list'}, 'content': {}})
        _write(self.home, 'big.json', {'metadata': {'title': 'jt-demo-list'},
                                       'content': {'k%06d' % i: 'v' * 40 for i in range(3000)}})
        _write(self.home, 'broken.json', '{not json')
        got = {os.path.basename(p): problem for p, _r, problem in pack5.pending_kvdbs(self.home, self.packs, 'jt-demo')}
        self.assertEqual(got['ok.json'], '')
        self.assertIn('not a KVDB of this pack', got['other.json'])
        self.assertIn('larger than', got['big.json'])
        self.assertIn('unreadable', got['broken.json'])

    def test_no_directory(self):
        self.assertEqual(pack5.pending_kvdbs(self.home, self.packs, 'jt-demo'), [])


class TestUploadKvdbs(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.packs = os.path.join(self.tmp, 'packs')
        _pack(self.packs)
        self.res = {'metadata': {'title': 'jt-demo-list'}, 'enabled': True, 'content': {'x': 1, 'y': 2}}

    def test_updates_by_id_and_promotes_only_that_kvdb(self):
        other = {'id': 'someone-elses-rule'}
        mine = {'id': 'k1'}
        ix = FakeIx([{'id': 'k1', 'metadata': {'title': 'jt-demo-list'}}],
                    changes={'draft': {'kvdbs': [mine], 'rules': [other], 'policy': [{'id': 'p'}]},
                             'test': {'kvdbs': [mine], 'decoders': [other]}})
        log = pack5.upload_kvdbs(ix, self.packs, 'jt-demo', [self.res])
        puts = [c for c in ix.calls if c[0] == 'PUT']
        self.assertEqual(puts, [('PUT', pack5.CM + '/kvdbs/k1', {'resource': self.res})])
        promotes = [c[2] for c in ix.calls if c[0] == 'POST' and c[1] == pack5.CM + '/promote']
        self.assertEqual([p['space'] for p in promotes], ['draft', 'test'])
        for p in promotes:          # nobody else's pending work, not even the policy, goes with it
            self.assertEqual(p['changes']['kvdbs'], [mine])
            self.assertFalse(any(p['changes'].get(k) for k in p['changes'] if k != 'kvdbs'))
        self.assertTrue(any('updated (2 keys)' in line for line in log))

    def test_not_installed(self):
        with self.assertRaises(pack5.Pack5Error):
            pack5.upload_kvdbs(FakeIx([], installed=False), self.packs, 'jt-demo', [self.res])

    def test_ambiguous_draft(self):
        docs = [{'id': 'a', 'metadata': {'title': 'jt-demo-list'}}, {'id': 'b', 'metadata': {'title': 'jt-demo-list'}}]
        with self.assertRaises(pack5.Pack5Error):
            pack5.upload_kvdbs(FakeIx(docs), self.packs, 'jt-demo', [self.res])


if __name__ == '__main__':
    unittest.main()
