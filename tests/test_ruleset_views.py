"""CDB lists by page and by entry, and the decoder hierarchy, on 4.x and 5.x."""
import os
import shutil
import sys
import tempfile
import time
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, 'tests'))

from lib import cdblist, decoder_tree, pack5, web_ui          # noqa: E402
from test_web_ui import WebUITestCase                         # noqa: E402


class TestCdbListFile(unittest.TestCase):

    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.path = os.path.join(self.dir, 'demo')

    def write(self, text):
        with open(self.path, 'w', encoding='utf-8', newline='') as fh:
            fh.write(text)

    def read(self):
        with open(self.path, encoding='utf-8', newline='') as fh:
            return fh.read()

    def change(self, action, **kw):
        return cdblist.change(self.path, cdblist.signature(self.path), action, **kw)

    def test_a_line_is_split_with_and_without_quotes(self):
        for line, want in [('a:1', ('a', '1')), ('a:', ('a', '')), ('a', ('a', '')), ('"2001:db8::1":bad', ('2001:db8::1', 'bad')),
                           ('a:"x:y"', ('a', 'x:y')), ('a:b:c\r\n', ('a', 'b:c'))]:
            with self.subTest(line=line):
                self.assertEqual(cdblist.split(line), want)

    def test_a_colon_needs_the_quotes_and_nothing_else_does(self):
        self.assertEqual(cdblist.join('2001:db8::1', 'x'), '"2001:db8::1":x')
        self.assertEqual(cdblist.join('a', 'x:y'), 'a:"x:y"')
        self.assertEqual(cdblist.join('a', ''), 'a:')

    def test_a_line_break_or_a_quote_cannot_be_written(self):
        for key, value in [('a\nb', ''), ('a', 'x\r'), ('a"', ''), ('', 'x'), ('k' * 5000, '')]:
            with self.subTest(key=key[:10], value=value), self.assertRaises(cdblist.ListError):
                cdblist.join(key, value)

    def test_every_page_of_a_long_list_is_right_across_blocks(self):
        lines = ['key%05d:v%d' % (n, n % 7) for n in range(5321)]
        for ending in ('', '\n'):
            self.write('\n'.join(lines) + ending)
            with mock.patch.object(cdblist, 'BLOCK', 997), self.subTest(ending=ending):
                got, offset = [], 0
                while True:
                    page = cdblist.page(self.path, offset, 499)
                    self.assertEqual(page['entries'], len(lines))
                    if not page['rows']:
                        break
                    got += [r['line'] for r in page['rows']]
                    offset += 499
                self.assertEqual(got, lines)

    def test_a_search_covers_key_and_value_and_ignores_case(self):
        self.write('alpha:one\nbeta:ALPHA\ngamma:three\n"al:pha":x\n')
        find = lambda text, scope='both': [r['key'] for r in cdblist.page(self.path, 0, 100, text, scope)['rows']]
        self.assertEqual(find('Alpha'), ['alpha', 'beta'])
        self.assertEqual(find('alpha', 'key'), ['alpha'])
        self.assertEqual(find('alpha', 'value'), ['beta'])
        self.assertEqual(find('al:pha', 'key'), ['al:pha'])
        self.assertEqual(find('nothing'), [])
        with self.assertRaises(cdblist.ListError):
            find('x', 'line')

    def test_a_search_with_very_many_matches_stops_and_says_so(self):
        self.write('\n'.join('k%d:v' % n for n in range(50)))
        with mock.patch.object(cdblist, 'MAX_MATCHES', 20):
            page = cdblist.page(self.path, 0, 10, 'k')
        self.assertEqual((page['total'], page['complete'], page['entries']), (20, False, 50))

    def test_entries_are_added_edited_and_deleted_and_the_rest_is_untouched(self):
        self.write('a:1\n"b:b":2\nc:3')
        os.chmod(self.path, 0o660)
        self.change('add', key='d', value='4')
        self.assertEqual(self.read(), 'a:1\n"b:b":2\nc:3\nd:4\n')
        row = cdblist.find_key(self.path, 'b:b')
        self.change('edit', key='b:b', value='two', at=row['at'], line=row['line'])
        self.assertEqual(self.read(), 'a:1\n"b:b":two\nc:3\nd:4\n')
        row = cdblist.find_key(self.path, 'a')
        self.change('delete', at=row['at'], line=row['line'])
        self.assertEqual(self.read(), '"b:b":two\nc:3\nd:4\n')
        self.assertEqual(os.stat(self.path).st_mode & 0o777, 0o660)
        self.assertEqual(os.listdir(self.dir), ['demo'])

    def test_the_only_entry_can_be_deleted_and_added_again(self):
        self.write('a:1\n')
        self.change('delete', at=0, line='a:1')
        self.assertEqual((self.read(), cdblist.page(self.path)['rows']), ('', []))
        self.change('add', key='a', value='')
        self.assertEqual(self.read(), 'a:\n')

    def test_a_key_is_not_stored_twice(self):
        self.write('aa:1\nb:2\n"c":3\n')
        for key in ('b', 'c'):
            with self.subTest(key=key), self.assertRaisesRegex(cdblist.ListError, 'already in the list'):
                self.change('add', key=key, value='x')
        with self.assertRaisesRegex(cdblist.ListError, 'already in the list'):
            self.change('edit', key='b', value='1', at=0, line='aa:1')
        self.change('add', key='a', value='part of another key')
        self.assertIn('\na:part', self.read())

    def test_a_list_changed_meanwhile_is_not_written(self):
        self.write('a:1\nb:2\n')
        seen = cdblist.signature(self.path)
        self.write('a:1\nx:9\nb:2\n')
        with self.assertRaises(cdblist.ListChanged):
            cdblist.change(self.path, seen, 'delete', at=4, line='b:2')
        for at, line in ((4, 'b:2'), (5, ':9'), (999, 'b:2')):
            with self.subTest(at=at), self.assertRaises(cdblist.ListChanged):
                self.change('delete', at=at, line=line)
        self.assertEqual(self.read(), 'a:1\nx:9\nb:2\n')


class TestDecoderTree(unittest.TestCase):

    ITEMS = [
        {'name': 'sshd', 'parents': [''], 'file': 'sshd.xml'},
        {'name': 'sshd-failed', 'parents': ['sshd'], 'file': 'sshd.xml'},
        {'name': 'sudo', 'parents': [''], 'file': 'sudo.xml'},
        {'name': 'sudo', 'parents': ['sudo'], 'file': 'sudo.xml'},
        {'name': 'sudo', 'parents': ['sudo'], 'file': 'local.xml', 'custom': True},
        {'name': 'lost', 'parents': ['gone'], 'file': 'local.xml', 'custom': True},
    ]

    def names(self, node):
        return [node['name'], [self.names(c) for c in node['children']]]

    def test_children_are_under_their_parent_and_same_names_are_one_node(self):
        tree = decoder_tree.build(self.ITEMS)
        self.assertEqual([self.names(r) for r in tree['roots']],
                         [['sshd', [['sshd-failed', []]]], ['sudo', [['sudo', []]]], ['lost', []]])
        child = tree['roots'][1]['children'][0]
        self.assertEqual((child['count'], child['files'], child['custom']), (2, ['sudo.xml', 'local.xml'], True))
        self.assertTrue(tree['roots'][2]['orphan'])
        self.assertEqual((tree['decoders'], tree['matches'], tree['truncated']), (6, 0, False))

    def test_a_search_keeps_the_whole_tree_of_a_match(self):
        tree = decoder_tree.build(self.ITEMS, 'FAILED')
        self.assertEqual([self.names(r) for r in tree['roots']], [['sshd', [['sshd-failed', []]]]])
        self.assertEqual((tree['roots'][0]['match'], tree['roots'][0]['children'][0]['match']), (False, True))
        # an exact name wins over names that only contain the text; a file name works too
        self.assertEqual(decoder_tree.build(self.ITEMS, 'sshd')['matches'], 1)
        self.assertEqual([r['name'] for r in decoder_tree.build(self.ITEMS, 'local.xml')['roots']], ['sudo', 'lost'])
        self.assertEqual(decoder_tree.build(self.ITEMS, 'nothing')['roots'], [])

    def test_a_decoder_with_two_parents_is_shown_under_both(self):
        tree = decoder_tree.build([{'name': 'r', 'parents': []}, {'name': 'a', 'parents': ['r']},
                                   {'name': 'b', 'parents': ['r']}, {'name': 'c', 'parents': ['a', 'b']}])
        self.assertEqual(self.names(tree['roots'][0]), ['r', [['a', [['c', []]]], ['b', [['c', []]]]]])

    def test_a_loop_and_a_huge_set_end(self):
        decoder_tree.build([{'name': 'r', 'parents': []}, {'name': 'a', 'parents': ['r', 'b']}, {'name': 'b', 'parents': ['a']}])
        with mock.patch.object(decoder_tree, 'MAX_NODES', 10):
            tree = decoder_tree.build([{'name': 'd%d' % n, 'parents': []} for n in range(30)])
        self.assertEqual((len(tree['roots']), tree['truncated']), (10, True))


class TestRulesetRoutes(WebUITestCase):

    LISTS = [{'filename': 'demo', 'relative_dirname': 'etc/lists'}, {'filename': 'elsewhere', 'relative_dirname': 'etc/lists'}]
    DECODERS = [
        {'name': 'mine', 'filename': 'local_decoder.xml', 'relative_dirname': 'etc/decoders', 'position': 0, 'details': {}},
        {'name': 'sshd-ok', 'filename': 'a.xml', 'relative_dirname': 'ruleset/decoders', 'position': 1, 'details': {'parent': 'sshd'}},
        {'name': 'sshd', 'filename': 'a.xml', 'relative_dirname': 'ruleset/decoders', 'position': 0, 'details': {}},
    ]

    def setUp(self):
        super().setUp()
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        os.makedirs(os.path.join(self.tmp, 'etc', 'lists'))
        self.path = os.path.join(self.tmp, 'etc', 'lists', 'demo')
        with open(self.path, 'w') as fh:
            fh.write(''.join('k%d:v%d\n' % (n, n % 3) for n in range(250)))
        real, tmp = web_ui.get_config(), self.tmp

        class FakeConfig:
            wazuh_path = tmp

            def __getattr__(self, name):
                return getattr(real, name)

        patch = mock.patch.object(web_ui, 'get_config', lambda *a, **k: FakeConfig())
        patch.start()
        self.addCleanup(patch.stop)
        self.policies = {'lists:update': {'*:*:*': 'allow'}, 'rbac_mode': 'white'}
        self.fail = None

        def fake_request(_self, method, endpoint, data=None, params=None):
            self.api_calls.append((method, endpoint, params))
            if self.fail:
                return {'error': self.fail}
            if endpoint == '/security/users/me/policies':
                return {'error': 0, 'data': self.policies}
            items = self.DECODERS if endpoint == '/decoders' else self.LISTS
            return {'error': 0, 'data': {'affected_items': [dict(i) for i in items], 'total_affected_items': len(items)}}
        web_ui.WazuhAPISession.request = fake_request
        self.app = web_ui.create_app()
        self.app.config['TESTING'] = True
        self.client = self.app.test_client()
        with self.client.session_transaction() as sess:
            sess['api_session'] = {'host': 'h', 'port': 1, 'username': 'tester', 'token': 't',
                                   'session_exp': int(time.time()) + 3600}

    def entries(self, **args):
        return self.client.get('/api/lists/entries', query_string=dict({'filename': 'demo'}, **args))

    def change(self, action, **body):
        page = self.entries().get_json()
        return self.client.post('/api/lists/entry', json=dict({'filename': 'demo', 'action': action, 'signature': page['signature']}, **body))

    def test_a_page_and_a_search_are_answered(self):
        page = self.entries(offset=200).get_json()
        self.assertEqual((page['total'], len(page['rows']), page['rows'][0]['key'], page['local']), (250, 50, 'k200', True))
        found = self.entries(q='v1', field='value').get_json()
        self.assertEqual((found['total'], found['entries']), (83, 250))

    def test_bad_requests_and_a_list_without_a_file_here(self):
        self.assertEqual(self.entries(offset='x').status_code, 400)
        self.assertEqual(self.entries(field='all', q='x').status_code, 400)
        self.assertEqual(self.entries(filename='../x').status_code, 400)
        self.assertFalse(self.entries(filename='elsewhere').get_json()['local'])
        self.fail = 'down'
        self.assertEqual(self.entries().status_code, 502)

    def test_an_entry_is_added_edited_and_deleted(self):
        self.assertEqual(self.change('add', key='new', value='x').status_code, 200)
        row = self.entries(q='new').get_json()['rows'][0]
        self.assertEqual(self.change('edit', key='new', value='y', at=row['at'], line=row['line']).status_code, 200)
        self.assertEqual(self.entries(q='new').get_json()['rows'][0]['value'], 'y')
        self.assertEqual(self.change('delete', at=row['at'], line='new:y').status_code, 200)
        self.assertEqual(self.entries().get_json()['entries'], 250)

    def test_an_account_that_may_not_change_lists_is_refused(self):
        with open(self.path) as fh:
            before = fh.read()
        for policies in ({'lists:update': {'*:*:*': 'deny'}, 'rbac_mode': 'white'}, {'rbac_mode': 'white'}, {}):
            self.policies = policies
            with self.subTest(policies=policies):
                self.assertEqual(self.change('add', key='new').status_code, 403)
        with open(self.path) as fh:
            self.assertEqual(fh.read(), before)
        self.policies = {'rbac_mode': 'black'}
        self.assertEqual(self.change('add', key='new').status_code, 200)

    def test_a_list_changed_meanwhile_and_wrong_input(self):
        r = self.change('add', key='x', signature='1-1')
        self.assertEqual((r.status_code, r.get_json()['changed']), (409, True))
        for body in ({'action': 'drop'}, {'action': 'delete'}, {'action': 'edit', 'at': True, 'line': 'k0:v0'},
                     {'action': 'add', 'key': 5}, {'action': 'add', 'key': 'k0'}, {'action': 'add', 'key': ''}):
            with self.subTest(body=body):
                self.assertEqual(self.change(body.pop('action'), **body).status_code, 400)
        self.assertEqual(self.client.post('/api/lists/entry', json=['x']).status_code, 400)
        self.assertEqual(self.change('add', key='x', filename='elsewhere').status_code, 404)

    def test_a_long_list_is_not_sent_as_one_text(self):
        with open(self.path, 'w') as fh:
            fh.write('k:v\n' * 300000)
        with mock.patch.object(web_ui.WazuhAPISession, 'request_raw') as raw:
            self.assertEqual(self.client.get('/api/lists/file?filename=demo').status_code, 413)
        raw.assert_not_called()

    def test_the_decoder_hierarchy_on_4x(self):
        tree = self.client.get('/api/decoders/hierarchy').get_json()
        self.assertEqual([r['name'] for r in tree['roots']], ['sshd', 'mine'])
        self.assertEqual(tree['roots'][0]['children'][0]['name'], 'sshd-ok')
        self.assertTrue(tree['roots'][1]['custom'])
        self.assertEqual(len(self.client.get('/api/decoders/hierarchy?q=sshd-ok').get_json()['roots']), 1)
        self.assertEqual(self.client.get('/api/decoders/hierarchy?q=' + 'x' * 200).status_code, 400)
        self.fail = 'down'
        self.assertEqual(self.client.get('/api/decoders/hierarchy').status_code, 502)

    def test_a_decoder_name_is_asked_with_the_parameter_the_api_knows(self):
        self.client.get('/api/decoders?name=sshd')
        self.assertEqual(self.api_calls[-1][2].get('decoder_names'), 'sshd')


class FakeIx:
    def __init__(self, docs):
        self.docs, self.bodies = docs, []

    def call(self, method, path, body=None, ok=(200, 201)):
        self.bodies.append((path, body))
        docs = self.docs
        for f in body['query']['bool']['filter']:
            if 'document.id' in f['term']:
                docs = [d for d in docs if d['document']['id'] == f['term']['document.id']]
        start = next((i + 1 for i, d in enumerate(docs) if [d['document']['id']] == body.get('search_after')), 0)
        return {'hits': {'hits': [{'_id': d['document']['id'], 'sort': [d['document']['id']], '_source': d}
                                  for d in docs[start:start + body['size']]]}}


class TestRulesetViews5(unittest.TestCase):

    def test_one_item_as_text(self):
        ix = FakeIx([{'document': {'id': 'a', 'name': 'decoder/a/0', 'metadata': {'title': 'A'}}, 'yaml': 'name: decoder/a/0\n'}])
        self.assertEqual(pack5.item(ix, 'decoders', 'custom', 'a'), {'title': 'A', 'yaml': 'name: decoder/a/0\n'})
        for kind, space, doc in (('secrets', 'custom', 'a'), ('decoders', 'other', 'a'), ('decoders', 'custom', 'gone')):
            with self.subTest(kind=kind, space=space, doc=doc), self.assertRaises(pack5.Pack5Error):
                pack5.item(ix, kind, space, doc)

    def test_all_decoders_are_read_page_by_page(self):
        ix = FakeIx([{'document': {'id': '%05d' % n, 'name': 'decoder/d%d/0' % n, 'parents': 'decoder/d0/0' if n else []}}
                     for n in range(2300)])
        rows = pack5.decoder_parents(ix, 'standard')
        self.assertEqual((len(rows), len(ix.bodies)), (2300, 3))
        self.assertEqual((rows[0]['parents'], rows[1]['parents']), ([], ['decoder/d0/0']))
        self.assertEqual(len(decoder_tree.build(rows)['roots'][0]['children']), 2299)
        with self.assertRaises(pack5.Pack5Error):
            pack5.decoder_parents(ix, 'other')

    def test_a_key_value_database_by_page_and_search(self):
        ix = FakeIx([{'document': {'id': 'k', 'content': {'k%d' % n: 'v%d' % (n % 3) if n else {'a': 1} for n in range(250)}}}])
        page = pack5.kvdb_entries(ix, 'custom', 'k', offset=200)
        self.assertEqual((page['total'], page['entries'], len(page['rows'])), (250, 250, 50))
        self.assertEqual(pack5.kvdb_entries(ix, 'custom', 'k')['rows'][0]['value'], '{"a": 1}')
        self.assertEqual(pack5.kvdb_entries(ix, 'custom', 'k', 'V1', 'value')['total'], 83)
        self.assertEqual(pack5.kvdb_entries(ix, 'custom', 'k', 'V1', 'key')['total'], 0)
        with self.assertRaises(pack5.Pack5Error):
            pack5.kvdb_entries(ix, 'custom', 'k', 'x', 'all')


class TestRefusedFile(unittest.TestCase):
    """The Wazuh API refuses a list file with a 200 answer whose only content is failed_items."""

    def ask(self, payload, content_type='application/json'):
        session = web_ui.WazuhAPISession.__new__(web_ui.WazuhAPISession)
        session.token, session.base_url, session._verify = 'x', 'https://192.0.2.1:55000', False
        answer = mock.Mock(status_code=200, headers={'Content-Type': content_type}, text='text')
        answer.json.return_value = payload
        with mock.patch.object(web_ui.http_requests, 'request', return_value=answer):
            return session.request_raw('PUT', '/lists/files/demo', 'k:v\n')

    def test_a_refusal_is_not_a_success(self):
        refused = {'error': 1, 'message': 'Could not upload list file',
                   'data': {'affected_items': [], 'failed_items': [{'error': {'code': 1905, 'message': 'exists already'}}]}}
        self.assertEqual(self.ask(refused), (False, 'exists already'))
        self.assertEqual(self.ask({'error': 0, 'data': {'affected_items': ['demo'], 'failed_items': []}}), (True, 'text'))
        self.assertEqual(self.ask(None, 'text/plain'), (True, 'text'))


if __name__ == '__main__':
    unittest.main()
