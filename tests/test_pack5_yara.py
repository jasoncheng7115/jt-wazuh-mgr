"""jt-yara-inventory.py on Wazuh 5.x (beta): agent table from jt5.agents(), last status lines from the
pack's own events in the indexer, events to the engine through jt5. Offline: a fake jt5 whose answers
have the shapes seen on the 5.0.0 GA test manager (agent table rows, an indexer terms/top_hits answer
over wazuh-events-v5-*)."""

import argparse
import contextlib
import importlib.util
import io
import json
import os
import re
import sys
import tempfile
import time
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(ROOT, 'packs', 'jt-yara', 'scripts', 'jt-yara-inventory.py')
_spec = importlib.util.spec_from_file_location('jt_yara_inventory_5x', SCRIPT)
inv = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(inv)


def iso(epoch):
    return time.strftime('%Y-%m-%dT%H:%M:%S.123456789Z', time.gmtime(epoch))


def status_hit(name, epoch, state='ok', original=True):
    src = {'@timestamp': iso(epoch), 'tags': ['jt-yara.state-%s' % state]}
    if original:
        src['event'] = {'original': 'wazuh-yara: STATUS - state=%s yr=1.22.1 rules=8c1ddb28cf24 '
                                    'rules_name=yara-forge-core-20261026 rules_age=5 scans=3 errors=0 hits=0 '
                                    'quarantine=yes problem=-' % state}
    return {'key': name, 'doc_count': 4, 'last': {'hits': {'total': {'value': 4}, 'hits': [
        {'_index': '.ds-wazuh-events-v5-security-000001', '_id': 'x', '_source': src, 'sort': [epoch * 1000]}]}}}


class FakeIndexer:
    def __init__(self, buckets, fail=None):
        self.buckets, self.fail, self.bodies = buckets, fail, []

    def search(self, index, body):
        if self.fail:
            raise self.fail
        self.bodies.append((index, body))
        return {'took': 3, 'timed_out': False, '_shards': {'total': 8, 'successful': 8, 'failed': 0},
                'hits': {'total': {'value': 7}, 'hits': []},
                'aggregations': {'agents': {'buckets': self.buckets}}}


class FakeJt5:
    EVENTS = 'wazuh-events-v5-*'

    def __init__(self, rows, buckets=(), master=True, emit_ok=True, ix_fail=None, wdb_fail=None):
        self.rows, self.master, self.emit_ok, self.wdb_fail = rows, master, emit_ok, wdb_fail
        self.ix = FakeIndexer(list(buckets), ix_fail)
        self.sent = []

    def is_master(self):
        return self.master

    def agents(self):
        if self.wdb_fail:
            raise self.wdb_fail
        return self.rows

    def Indexer(self):
        return self.ix

    def emit_many(self, location, messages, **kw):
        self.sent.extend((location, m) for m in messages)
        return (True, '') if self.emit_ok else (False, 'engine answered 503: busy')

    def emit(self, location, message, **kw):
        return self.emit_many(location, [message], **kw)


def row(aid, name, group='default', status='active'):
    # a 5.x agent table row as jt5.agents() returns it (no node_name; group is a comma list)
    return {'id': aid, 'name': name, 'ip': '192.0.2.%d' % aid, 'os_name': 'Amazon Linux', 'os_version': '2023',
            'os_platform': 'amzn', 'version': 'Wazuh v5.0.0', 'date_add': 1766000000,
            'last_keepalive': 1766200000, 'connection_status': status, 'disconnection_time': 0, 'group': group}


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = self.tmp.name
        for d in ('bin', 'var', os.path.join('etc', 'jt-packs')):
            os.makedirs(os.path.join(self.home, d))
        open(os.path.join(self.home, 'bin', 'wazuh-manager-analysisd'), 'w').close()
        self.state_path = os.path.join(self.home, 'var', 'jt-yara-inventory.state')
        self.now = int(time.time())

    def tearDown(self):
        self.tmp.cleanup()

    def conf(self, text):
        with open(os.path.join(self.home, 'etc', 'jt-packs', 'jt-yara.conf'), 'w') as fh:
            fh.write(text)

    def state(self, st):
        with open(self.state_path, 'w') as fh:
            json.dump(st, fh)

    def run5(self, jt5, *flags):
        args = argparse.Namespace(wazuh_path=self.home, dry_run='--dry-run' in flags, list='--list' in flags)
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = inv.main5(args, jt5=jt5)
        return rc, out.getvalue()

    def events(self, jt5):
        self.assertTrue(all(loc == 'jt-yara-inventory' for loc, _ in jt5.sent))
        return [json.loads(m)['jt_yara_inv'] for _, m in jt5.sent]


class TestDetect(Base):
    def test_5x_tree_detected(self):
        self.assertTrue(inv.is_5x(self.home))
        self.assertFalse(inv.is_5x(os.path.join(self.home, 'var')))

    def test_main_takes_the_5x_branch(self):
        called = []
        orig = inv.main5
        inv.main5 = lambda args: called.append(args.wazuh_path) or 0
        try:
            self.assertEqual(inv.main(['--wazuh-path', self.home]), 0)
        finally:
            inv.main5 = orig
        self.assertEqual(called, [self.home])

    def test_4x_tree_does_not_take_the_5x_branch(self):
        orig = inv.main5
        inv.main5 = lambda args: self.fail('5.x branch on a 4.x tree')
        try:
            with contextlib.redirect_stderr(io.StringIO()):
                rc = inv.main(['--wazuh-path', os.path.join(self.home, 'var'), '--dry-run'])
        finally:
            inv.main5 = orig
        self.assertEqual(rc, 2)        # no 4.x wazuh-db socket there: the 4.x error path

    def test_jt5_found_in_the_repo(self):
        jt5 = inv.load_jt5()
        self.assertTrue(hasattr(jt5, 'emit_many') and hasattr(jt5, 'agents'))


class TestAgents5(Base):
    def test_rows_become_the_4x_shape(self):
        jt5 = FakeJt5([row(1, 'web1', 'default,yara'), row(2, 'db1', None), {'id': 0, 'name': 'manager'}])
        got = inv.agents5(jt5)
        self.assertEqual(got, [
            {'id': '001', 'name': 'web1', 'node': '', 'status': 'active', 'groups': ['default', 'yara']},
            {'id': '002', 'name': 'db1', 'node': '', 'status': 'active', 'groups': []}])

    def test_group_as_list(self):
        r = row(3, 'mail9')
        r['group'] = ['default', 'yara']
        self.assertEqual(inv.agents5(FakeJt5([r]))[0]['groups'], ['default', 'yara'])


class TestSeen5(Base):
    def test_last_status_per_agent(self):
        t = self.now - 3600
        jt5 = FakeJt5([], [status_hit('web1', t, 'ok'), status_hit('web2', t - 60, 'stale', original=False)])
        seen = {'web1': {'ts': t - 86400, 'state': 'ok'}, 'old': {'ts': self.now - 61 * 86400, 'state': 'ok'}}
        inv.seen5(jt5, jt5.ix, seen, self.now)
        self.assertEqual(seen, {'web1': {'ts': t, 'state': 'ok'}, 'web2': {'ts': t - 60, 'state': 'stale'}})
        index, body = jt5.ix.bodies[0]
        self.assertEqual(index, 'wazuh-events-v5-*')
        f = body['query']['bool']['filter']
        self.assertIn({'term': {'wazuh.integration.name': 'jt-yara'}}, f)
        self.assertIn({'term': {'event.action': 'status'}}, f)
        self.assertEqual(body['aggs']['agents']['terms']['field'], 'wazuh.agent.name')

    def test_older_index_answer_does_not_replace_newer_memory(self):
        t = self.now - 3600
        seen = {'web1': {'ts': t, 'state': 'broken'}}
        jt5 = FakeJt5([], [status_hit('web1', t - 7200, 'ok')])
        inv.seen5(jt5, jt5.ix, seen, self.now)
        self.assertEqual(seen['web1'], {'ts': t, 'state': 'broken'})

    def test_timestamp_is_utc(self):
        self.assertEqual(inv._epoch_utc('2026-12-20T09:39:05.447497886Z'), 1797759545)


class TestMain5(Base):
    def test_worker_exits_quietly(self):
        jt5 = FakeJt5([row(1, 'web1', 'yara')], master=False)
        self.assertEqual(self.run5(jt5), (0, ''))
        self.assertEqual(jt5.sent, [])
        self.assertFalse(os.path.exists(self.state_path))

    def test_first_run_records_since_and_sends_nothing(self):
        jt5 = FakeJt5([row(1, 'web1', 'yara')])
        self.assertEqual(self.run5(jt5)[0], 0)
        self.assertEqual(jt5.sent, [])
        st = json.load(open(self.state_path))
        self.assertLessEqual(abs(st['since'] - self.now), 5)
        self.assertEqual(st['wazuh'], 5)

    def test_missing_silent_unexpected(self):
        self.conf('expected = mail9\n')
        self.state({'since': self.now - 40 * 3600})
        jt5 = FakeJt5([row(1, 'web1', 'default,yara'), row(2, 'mail9'), row(3, 'dev9'), row(4, 'off1', 'yara', 'disconnected')],
                      [status_hit('web1', self.now - 40 * 3600), status_hit('dev9', self.now - 3600)])
        self.assertEqual(self.run5(jt5)[0], 0)
        evs = {e['agent_name']: e for e in self.events(jt5)}
        self.assertEqual(set(evs), {'web1', 'mail9', 'dev9'})          # off1: disconnected, not judged
        self.assertEqual(evs['web1']['event'], 'silent')
        self.assertEqual(evs['web1']['hours'], 40)
        self.assertEqual(evs['web1']['why'], 'agent group yara')
        self.assertEqual(evs['mail9']['event'], 'missing')
        self.assertEqual(evs['mail9']['why'], 'listed in jt-yara.conf')
        self.assertEqual(evs['dev9']['event'], 'unexpected')
        self.assertTrue(all(e['change'] == 'new' for e in evs.values()))
        # same run again: nothing new; then the host reports and is back
        jt5b = FakeJt5(jt5.rows, jt5.ix.buckets)
        self.run5(jt5b)
        self.assertEqual(jt5b.sent, [])
        jt5c = FakeJt5(jt5.rows, [status_hit('web1', self.now - 600), status_hit('dev9', self.now - 3600)])
        self.run5(jt5c)
        self.assertEqual(self.events(jt5c), [{'event': 'back', 'agent_name': 'web1', 'change': 'gone', 'was': 'silent'}])

    def test_message_shape_matches_the_4x_body_and_the_v5_cases(self):
        self.state({'since': self.now - 40 * 3600})
        jt5 = FakeJt5([row(12, 'web1', 'yara')], [status_hit('web1', self.now - 40 * 3600)])
        self.run5(jt5)
        loc, msg = jt5.sent[0]
        self.assertEqual(loc, inv.LOCATION)
        self.assertTrue(msg.startswith('{"jt_yara_inv":{'))
        self.assertEqual(msg, json.dumps({'jt_yara_inv': json.loads(msg)['jt_yara_inv']}, sort_keys=True,
                                         separators=(',', ':')))
        cases = json.load(open(os.path.join(ROOT, 'packs', 'jt-yara', 'v5', 'cases.json')))
        self.assertTrue(any(c.get('location') == 'jt-yara-inventory' and c.get('from5x_script') for c in cases))

    def test_dry_run_prints_and_keeps_no_state(self):
        self.state({'since': self.now - 40 * 3600})
        jt5 = FakeJt5([row(1, 'web1', 'yara')])
        rc, out = self.run5(jt5, '--dry-run')
        self.assertEqual(rc, 0)
        self.assertEqual(jt5.sent, [])
        self.assertRegex(out, r'^1:jt-yara-inventory:\{"jt_yara_inv":\{.*"event":"missing"')
        self.assertNotIn('findings', json.load(open(self.state_path)))

    def test_list(self):
        jt5 = FakeJt5([row(1, 'web1', 'yara'), row(2, 'other')], [status_hit('web1', self.now - 3600, 'stale')])
        rc, out = self.run5(jt5, '--list')
        self.assertEqual(rc, 0)
        self.assertIn('web1', out)
        self.assertIn('stale', out)
        self.assertNotIn('other', out)
        self.assertEqual(jt5.sent, [])

    def test_indexer_failure_sends_error(self):
        jt5 = FakeJt5([row(1, 'web1', 'yara')], ix_fail=RuntimeError('partial indexer answer for wazuh-events-v5-*'))
        self.assertEqual(self.run5(jt5)[0], 2)
        self.assertEqual(self.events(jt5), [{'event': 'error', 'detail': 'partial indexer answer for wazuh-events-v5-*'}])

    def test_wazuh_db_failure_sends_error_unless_dry(self):
        jt5 = FakeJt5([], wdb_fail=OSError('wazuh-db socket missing'))
        self.assertEqual(self.run5(jt5, '--dry-run')[0], 2)
        self.assertEqual(jt5.sent, [])
        self.assertEqual(self.run5(jt5)[0], 2)
        self.assertEqual(self.events(jt5)[0]['event'], 'error')

    def test_engine_refusal_keeps_the_old_state(self):
        self.state({'since': self.now - 40 * 3600})
        jt5 = FakeJt5([row(1, 'web1', 'yara')], emit_ok=False)
        self.assertEqual(self.run5(jt5)[0], 2)
        self.assertNotIn('findings', json.load(open(self.state_path)))     # reported again next run


class TestDeclared(unittest.TestCase):
    def test_manager_yml_lists_the_script(self):
        text = open(os.path.join(ROOT, 'packs', 'jt-yara', 'v5', 'manager.yml')).read()
        self.assertRegex(text, r'(?m)^scripts:\s*\n\s*-\s*jt-yara-inventory\.py\s*$')

    def test_standard_library_only(self):
        src = open(SCRIPT).read()
        mods = set(re.findall(r'^\s*(?:import|from)\s+(\w+)', src, re.M))
        self.assertLessEqual(mods - {'jt5'}, set(sys.stdlib_module_names))


if __name__ == '__main__':
    unittest.main()
