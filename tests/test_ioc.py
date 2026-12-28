"""The search for the indicators of an advisory in past records (v1.71.0). The queries run on the small search engine
of the browser tests, on 4.x alerts and on 5.x events."""
import json
import time
import unittest
from unittest import mock

from test_soc import DAY, Index  # noqa: E402  (test_soc puts the paths in place)
from lib import ai_indexer, ai_ioc, ai_notify, ai_store  # noqa: E402
from test_ai import RouteBase  # noqa: E402
from e2e.mock_ext import ai as engine  # noqa: E402

WEB, DB = ('001', 'web-01'), ('002', 'db-01')
SHA = '9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08'


def values(text):
    return [(i['kind'], i['value']) for i in ai_ioc.parse(text)['items']]


class TestParse(unittest.TestCase):
    def test_made_harmless_and_back(self):
        self.assertEqual(values('hxxps://evil[.]example[.]com/gate.php?x=1 and 203.0.113[.]7:8443, [2001:DB8::5]:443; bad(dot)example.net hxxp[:]//192.0.2.9/a.sh'),
                         [('domain', 'evil.example.com'), ('ip', '203.0.113.7'), ('ip', '2001:db8::5'), ('domain', 'bad.example.net'), ('ip', '192.0.2.9')])

    def test_hashes_and_mail(self):
        self.assertEqual(values('(SHA256=%s) joe[at]phish[.]example.org, <Boss@evil.example.com>' % SHA.upper()),
                         [('hash', SHA), ('mail', 'joe@phish.example.org'), ('mail', 'boss@evil.example.com')])

    def test_other_languages_and_punctuation(self):
        self.assertEqual(values('惡意網域：cn.example.tw。另外 1.2.3.4、5.6.7.8（*.wild.example.com）"x.example.co.uk:8080"'),
                         [('domain', 'cn.example.tw'), ('ip', '1.2.3.4'), ('ip', '5.6.7.8'), ('domain', 'wild.example.com'), ('domain', 'x.example.co.uk')])

    def test_networks(self):
        p = ai_ioc.parse('198.51.100.0/30 10.0.0.0/8 2001:db8::/32')
        self.assertEqual([i['value'] for i in p['items']], ['198.51.100.%d' % i for i in range(4)])
        self.assertEqual(p['skipped']['wide'], ['10.0.0.0/8', '2001:db8::/32'])

    def test_what_is_no_indicator(self):
        p = ai_ioc.parse('Version 1.2.3, e.g. update.exe and lib.dll on 127.0.0.1; md5 d41d8cd98f00b204e9800998ecf8427e; pc1.local; i.e. nothing.')
        self.assertEqual(p['items'], [])
        self.assertEqual(p['skipped'], {'file': ['update.exe', 'lib.dll', 'pc1.local'], 'local': ['127.0.0.1'], 'empty': ['d41d8cd98f00b204e9800998ecf8427e']})

    def test_the_limit(self):
        p = ai_ioc.parse(' '.join('h%d.example.com' % i for i in range(ai_ioc.MAX_ITEMS + 7)))
        self.assertEqual((len(p['items']), p['more']), (ai_ioc.MAX_ITEMS, 7))

    def test_a_long_line_is_read_quickly(self):
        t = time.monotonic()
        for text in ('a' * 200_000, '[' * 200_000, 'a.' * 100_000, 'a@' * 100_000, 'hxxp' * 50_000, '1.' * 100_000):
            ai_ioc.parse(text)
        self.assertLess(time.monotonic() - t, 20)

    def test_patterns_stay_below_the_limit_of_the_indexer(self):
        items = [{'kind': 'domain', 'value': 'name-%d.%s.example.com' % (i, 'x' * 40)} for i in range(100)] + [{'kind': 'hash', 'value': '%064x' % i} for i in range(60)]
        groups = ai_ioc._together(items, ai_ioc.F4)
        self.assertEqual(sum(len(g) for g, _ in groups), 160)
        for _, cs in groups:
            for c in cs:
                self.assertLess(len(next(iter(c['regexp'].values()))['value']), 1000)


class Search(Index):
    def setUp(self):
        super().setUp()
        p = mock.patch.object(ai_indexer, 'request', lambda index, op, body, params=None, conn=None: ai_indexer.search(index, body))
        p.start()
        self.addCleanup(p.stop)

    def records(self):
        self.add(100, 5, 3 * DAY, WEB, 2, data={'srcip': '203.0.113.7'})
        self.add(101, 7, DAY, DB, data={'srcip': '10.0.0.5', 'dstip': '203.0.113.7'})
        self.add(102, 3, 60, DB, data={'dns': {'query': 'a.b.evil.example.com'}})
        self.add(103, 3, 50, DB, data={'dns': {'query': 'notevil.example.com'}})
        self.add(104, 7, 40, WEB, data={'url': 'http://cdn.bad.example.net/x.sh'})
        self.add(105, 7, 30, WEB, syscheck={'path': '/tmp/x', 'sha256_after': SHA})
        self.add(106, 7, 20, WEB, data={'win': {'eventdata': {'hashes': 'MD5=0123456789ABCDEF0123456789ABCDEF,SHA256=' + SHA.upper()}}})
        self.add(107, 3, 10, WEB, log='mail from <joe@phish.example.org>', data={'x': 'y'})

    def find(self, text, days=30, now=None):
        now = now or time.time()
        return {r['value']: r for r in ai_ioc.search(ai_ioc.parse(text)['items'], now - days * 86400 if days else 0, now)}

    def wait(self):
        for _ in range(200):
            if not ai_ioc._progress and not ai_ioc._lock.locked():
                return
            time.sleep(0.02)
        self.fail('the search did not end')


class TestSearch(Search):
    def test_where_they_stand(self):
        self.records()
        r = self.find('203.0.113.7 evil.example.com bad.example.net %s 0123456789abcdef0123456789abcdef joe@phish.example.org 192.0.2.250 none.example.com' % SHA)
        self.assertEqual(set(r), {'203.0.113.7', 'evil.example.com', 'bad.example.net', SHA, '0123456789abcdef0123456789abcdef', 'joe@phish.example.org'})
        a = r['203.0.113.7']
        self.assertEqual((a['count'], a['to'], dict(a['hosts'])), (3, 1, {'web-01': 2, 'db-01': 1}))
        self.assertAlmostEqual(a['last'] - a['first'], 2 * 86400, delta=60)
        self.assertEqual({b['id']: b['level'] for b in a['by']}, {'100': 5, '101': 7})
        self.assertEqual((r['evil.example.com']['count'], r[SHA]['count']), (1, 2))

    def test_the_period(self):
        self.records()
        self.assertEqual(self.find('203.0.113.7', 2)['203.0.113.7']['count'], 1)
        self.assertEqual(self.find('203.0.113.7', 0)['203.0.113.7']['count'], 3)

    def test_many_at_once(self):
        self.records()
        text = ' '.join('n%d.example.org 198.51.100.%d' % (i, i) for i in range(200))
        told = []
        r = ai_ioc.search(ai_ioc.parse(text + ' evil.example.com')['items'], 0, time.time(), told.append)
        self.assertEqual([x['value'] for x in r], ['evil.example.com'])
        self.assertEqual(told, sorted(told))
        self.assertEqual(told[-1], 1)

    def test_the_link_finds_them_too(self):
        self.records()
        for i in ai_ioc.parse('203.0.113.7 %s' % SHA)['items']:
            self.assertTrue(ai_indexer.search('wazuh-alerts-*', {'size': 0, 'query': {'query_string': {'query': ai_ioc.link_query(i)}}})['hits']['total']['value'])


class TestSearchOn5x(Search):
    five = True

    def test_events_not_findings(self):
        t = engine.iso(engine.now() - engine.timedelta(minutes=30))
        host = {'agent': {'name': 'web-01'}, 'integration': {'name': 'zeek'}}
        self.events = [{'@timestamp': t, 'wazuh': host, 'source': {'ip': '10.0.0.5'}, 'destination': {'ip': '203.0.113.7'}, 'message': 'x'},
                       {'@timestamp': t, 'wazuh': host, 'dns': {'question': {'name': 'a.evil.example.com'}}, 'message': 'x'},
                       {'@timestamp': t, 'wazuh': host, 'file': {'hash': {'sha256': SHA}}, 'message': 'x'}]
        r = self.find('203.0.113.7 evil.example.com %s 192.0.2.1' % SHA)
        self.assertEqual(set(r), {'203.0.113.7', 'evil.example.com', SHA})
        self.assertEqual((r['203.0.113.7']['to'], r['203.0.113.7']['hosts'], r['203.0.113.7']['by'][0]['id']), (1, [['web-01', 1]], 'zeek'))
        self.assertTrue(all(i.startswith('wazuh-events') for i in self.asked))


class TestKept(Search):
    def go(self, text='evil.example.com 203.0.113.7', keep=30, **kw):
        lid = ai_ioc.start(text, kw.get('name', ''), kw.get('days', 30), keep, 'joe')
        self.wait()
        return lid

    def one(self, lid):
        return next(s for s in ai_ioc.view() if s['id'] == lid)

    def test_a_search_and_what_it_found(self):
        self.records()
        s = self.one(self.go('evil.example.com 203.0.113.7 update.exe', keep=0))
        self.assertEqual((s['name'], s['status'], s['items'], len(s['hits']), s['open'], s['new'], s['until']), ('evil.example.com +1', 'done', 2, 2, 2, 0, 0))
        self.assertEqual(s['skipped'], {'file': ['update.exe']})

    def test_what_came_in_since_is_added_and_reported(self):
        self.records()
        lid = self.go('evil.example.com 203.0.113.7 198.51.100.9')
        ai_ioc.check(lid, '203.0.113.7', True, 'joe')
        later = time.time() + 86400
        self.assertFalse(ai_ioc.stale(3600))
        with mock.patch('time.time', return_value=later):
            self.assertTrue(ai_ioc.stale(3600))
        self.alerts += [engine.alert(200, 9, 'New', DB, -600, data={'srcip': '203.0.113.7'}), engine.alert(200, 9, 'New', DB, -600, data={'dstip': '198.51.100.9'}),
                        engine.alert(102, 3, 'Again', WEB, -600, data={'dns': {'query': 'evil.example.com'}})]
        with mock.patch.object(ai_notify, 'notify_indicators') as told:
            self.assertEqual(ai_ioc.run(later), 2)
        (_, found), = [c.args for c in told.call_args_list]
        self.assertEqual({r['value'] for r in found[0][1]}, {'203.0.113.7', '198.51.100.9'})
        h = {r['value']: r for r in self.one(lid)['hits']}
        self.assertEqual((h['203.0.113.7']['count'], h['203.0.113.7']['checked']), (4, None))
        self.assertEqual((h['evil.example.com']['count'], dict(h['evil.example.com']['hosts'])), (2, {'db-01': 1, 'web-01': 1}))
        self.assertEqual(self.one(lid)['new'], 2)
        with mock.patch.object(ai_notify, 'notify_indicators') as told:       # nothing came in since: nothing is counted twice
            self.assertEqual(ai_ioc.run(later + 60), 0)
        self.assertFalse(told.called)
        self.assertEqual({r['value']: r['count'] for r in self.one(lid)['hits']}, {'203.0.113.7': 4, 'evil.example.com': 2, '198.51.100.9': 1})

    def test_a_failed_daily_search_is_made_up_for(self):
        lid, ran = self.go(), None
        ran = self.one(lid)['ran']
        with mock.patch.object(ai_ioc, 'search', side_effect=ai_indexer.IndexerError('down')):
            self.assertEqual(ai_ioc.run(time.time() + 86400), 0)
        s = self.one(lid)
        self.assertEqual((s['error'], s['ran'], s['status']), ('down', ran, 'done'))
        ai_ioc.run(time.time() + 86400)
        self.assertEqual(self.one(lid)['error'], '')

    def test_a_failed_search_says_so(self):
        with mock.patch.object(ai_ioc, 'search', side_effect=ai_indexer.IndexerError('down')):
            lid = self.go(keep=0)
        self.assertEqual((self.one(lid)['status'], self.one(lid)['error']), ('error', 'down'))
        with self.assertRaises(ai_ioc.IocError):
            ai_ioc.keep(lid, 5)

    def test_one_at_a_time_and_a_restart(self):
        self.assertTrue(ai_ioc._lock.acquire(blocking=False))
        try:
            with self.assertRaises(ai_ioc.IocError):
                ai_ioc.start('evil.example.com', '', 7, 0, 'joe')
        finally:
            ai_ioc._lock.release()
        lid = self.go(keep=0)
        ai_store._write("UPDATE ioc_list SET status='running' WHERE id=?", (lid,))
        self.assertEqual((self.one(lid)['status'], self.one(lid)['error']), ('error', 'Interrupted: the service was restarted'))
        ai_ioc.drop(lid)
        self.assertEqual(ai_ioc.view(), [])
        with self.assertRaises(ai_ioc.IocError):
            ai_ioc.drop(lid)

    def test_only_the_last_ones_stay_unless_they_are_kept(self):
        kept = self.go(keep=5)
        with mock.patch.object(ai_ioc, 'KEEP_LAST', 3):
            for _ in range(5):
                last = self.go('1.2.3.4', keep=0)
        ids = [s['id'] for s in ai_ioc.view()]
        self.assertEqual((len(ids), ids[0], ids[-1]), (4, last, kept))
        with mock.patch.object(ai_ioc, 'MAX_LISTS', 1):
            with self.assertRaises(ai_ioc.IocError):
                ai_ioc.keep(last, 5)
            ai_ioc.keep(kept, 0)
            ai_ioc.keep(last, 5)

    def test_nothing_to_search_for(self):
        with self.assertRaises(ai_ioc.IocError):
            ai_ioc.start('nothing here', '', 7, 0, 'joe')
        self.assertFalse(ai_ioc._lock.locked())

    def test_the_message(self):
        sent = []
        s = {'notify': {'language': 'en', 'channels': {'x': {'enabled': True}}}}
        r = {'value': 'evil.example.com', 'count': 2, 'hosts': [['db-01', 2]]}
        with mock.patch.object(ai_notify, '_has_channel', return_value=True), mock.patch.object(ai_notify, '_background', lambda *a: sent.append(a)):
            ai_notify.notify_indicators(s, [('Advisory', [r] * 12)])
            ai_notify.notify_indicators(s, [])
        self.assertEqual(len(sent), 1)
        self.assertIn('12', sent[0][1])
        self.assertIn('- evil[.]example[.]com: 2 records on db-01', sent[0][2])
        self.assertIn('+2', sent[0][2])


class TestRoutes(RouteBase):
    def call(self, method, path, body=None):
        r = self.client.open(path, method=method, data=json.dumps(body or {}), content_type='application/json', headers={'X-Requested-With': 'XMLHttpRequest'})
        return r.status_code, r.get_json()

    def test_input_is_checked(self):
        for body in ({}, {'text': 5, 'days': 7, 'keep_days': 0}, {'text': ' ', 'days': 7, 'keep_days': 0}, {'text': 'x' * 200001, 'days': 7, 'keep_days': 0},
                     {'text': '1.2.3.4'}, {'text': '1.2.3.4', 'days': True, 'keep_days': 0}, {'text': '1.2.3.4', 'days': 7, 'keep_days': 366}, {'text': '1.2.3.4', 'days': -1, 'keep_days': 0}):
            self.assertEqual(self.call('POST', '/api/soc/ioc', body)[0], 400, body)
        self.assertEqual(self.call('POST', '/api/soc/ioc/9/keep', {'days': 'x'})[0], 400)
        self.assertEqual(self.call('POST', '/api/soc/ioc/9/keep', {'days': 5})[0], 400)
        self.assertEqual(self.call('POST', '/api/soc/ioc/9/remove')[0], 400)
        self.assertEqual(self.call('POST', '/api/soc/ioc/9/check', {'value': 'x'})[0], 404)

    def test_without_an_indexer(self):
        with mock.patch.object(ai_indexer, 'load_conn', return_value=None):
            status, d = self.call('GET', '/api/soc/ioc')
            self.assertEqual((status, d['indexer'], d['searches']), (200, False, []))
            status, d = self.call('POST', '/api/soc/ioc', {'text': '1.2.3.4', 'days': 7, 'keep_days': 0})
            self.assertEqual(status, 400)
            self.assertIn('indexer', d['error'])


if __name__ == '__main__':
    unittest.main()
