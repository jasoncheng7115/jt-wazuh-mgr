"""jt-ai-agent-inventory.py on Wazuh 5.x (beta): the indexer-based branch, offline.

A fake jt5 module stands in for packs5-base/scripts/jt5.py; its indexer answers are built from the
shapes of a 5.0.0 GA test manager (wazuh-states-inventory-packages / processes / ports,
wazuh-states-fim-files, wazuh-events-v5-* composite aggregation). The 4.x branch is tested by
tests/test_pack_ai_agent.py and must not change.
"""
import importlib.util
import io
import json
import os
import shutil
import sys
import tempfile
import time
import unittest
from contextlib import redirect_stdout, redirect_stderr

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
INV = os.path.join(ROOT, 'packs', 'jt-ai-agent', 'scripts', 'jt-ai-agent-inventory.py')


def load():
    spec = importlib.util.spec_from_file_location('jt_ai_agent_inventory_v5', INV)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def agent_doc(aid, name):
    return {'id': aid, 'name': name, 'groups': ['default'], 'version': 'v5.0.0',
            'host': {'hostname': 'h' + aid, 'os': {'name': 'Ubuntu', 'type': 'linux', 'platform': 'ubuntu'}}}


def iso(epoch):
    return time.strftime('%Y-%m-%dT%H:%M:%S.000Z', time.gmtime(epoch))


class FakeIndexer:
    def __init__(self, fim=(), pairs=(), fail_search=False):
        self.fim = list(fim)
        self.pairs = list(pairs)            # (agent name, tool, epoch)
        self.fail_search = fail_search
        self.searches = []

    def scan(self, index, query=None, source=None, sort=None, page=1000, limit=None):
        assert index == 'wazuh-states-fim-files*'
        for path, aid in self.fim:
            yield {'_source': {'file': {'path': path}, 'wazuh': {'agent': agent_doc(aid, 'x')}}}

    def search(self, index, body):
        self.searches.append((index, body))
        if self.fail_search:
            raise RuntimeError('partial indexer answer for %s' % index)
        assert index == 'wazuh-events-v5-*'
        f = body['query']['bool']['filter']
        assert {'term': {'wazuh.integration.name': 'jt-ai-agent'}} in f
        rng = [c for c in f if 'range' in c][0]['range']['@timestamp']
        buckets = [{'key': {'host': h, 'tool': t}, 'doc_count': 1, 'last': {'value': ts * 1000.0}}
                   for h, t, ts in self.pairs if rng['gte'] <= ts * 1000 <= rng['lte']]
        return {'aggregations': {'pairs': {'buckets': buckets}}}


class FakeJt5:
    EVENTS = 'wazuh-events-v5-*'

    def __init__(self, agents, packages=(), processes=(), ports=(), ix=None, master=True, emit_ok=True,
                 inventory_error=None):
        self._agents = agents
        self.docs = {'packages': list(packages), 'processes': list(processes), 'ports': list(ports)}
        self.ix = ix or FakeIndexer()
        self.master = master
        self.emit_ok = emit_ok
        self.inventory_error = inventory_error
        self.emitted = []
        self.queries = {}

    def is_master(self):
        return self.master

    def agents(self):
        return self._agents

    def Indexer(self):
        return self.ix

    def inventory(self, ix, kind, query=None, source=None, limit=None):
        if self.inventory_error:
            raise self.inventory_error
        self.queries[kind] = query
        for d in self.docs[kind]:
            yield d

    def emit_many(self, location, messages, **kw):
        if not self.emit_ok:
            return False, 'engine ingest socket: [Errno 111] Connection refused'
        self.emitted.extend((location, m) for m in messages)
        return True, ''


def pkg(aid, name, version='1.0', typ='npm'):
    return {'package': {'name': name, 'version': version, 'type': typ}, 'wazuh': {'agent': agent_doc(aid, 'x')}}


def proc(aid, pid, name, cmd, start, utime=0, stime=0):
    return {'process': {'pid': pid, 'name': name, 'command_line': cmd, 'args': cmd.split()[1:], 'start': iso(start),
                        'utime': utime, 'stime': stime, 'state': 'S'},
            'wazuh': {'agent': agent_doc(aid, 'x')}}


def port(aid, pid, ip, p, transport='tcp', state='listening', name=None):
    return {'process': {'pid': pid, 'name': name}, 'source': {'ip': [ip], 'port': p},
            'destination': {'ip': ['0.0.0.0'], 'port': 0}, 'interface': {'state': state},
            'network': {'transport': transport}, 'wazuh': {'agent': agent_doc(aid, 'x')}}


AGENTS = [{'id': 0, 'name': 'manager', 'ip': '127.0.0.1', 'connection_status': 'active', 'group': None,
           'os_platform': 'ubuntu'},
          {'id': 12, 'name': 'build7', 'ip': '192.0.2.12', 'connection_status': 'active', 'group': 'default,ai-agent',
           'os_platform': 'ubuntu'},
          {'id': 13, 'name': 'build8', 'ip': '192.0.2.13', 'connection_status': 'disconnected', 'group': 'default',
           'os_platform': 'ubuntu'},
          {'id': 14, 'name': 'win9', 'ip': '192.0.2.14', 'connection_status': 'active', 'group': 'ai-agent',
           'os_platform': 'windows'},
          {'id': 15, 'name': 'new1', 'ip': 'any', 'connection_status': 'never_connected', 'group': 'ai-agent',
           'os_platform': 'ubuntu'}]


class Pack5Base(unittest.TestCase):
    def setUp(self):
        self.inv = load()
        self.home = tempfile.mkdtemp(prefix='jtai5-')
        os.makedirs(os.path.join(self.home, 'bin'))
        os.makedirs(os.path.join(self.home, 'var'))
        open(os.path.join(self.home, 'bin', 'wazuh-manager-analysisd'), 'w').close()
        self.state_path = os.path.join(self.home, 'var', 'jt-ai-agent-inventory.state')

    def tearDown(self):
        shutil.rmtree(self.home, ignore_errors=True)

    def run_main(self, fake, *extra):
        self.inv._JT5 = fake
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            rc = self.inv.main(['--wazuh-path', self.home] + list(extra))
        return rc, out.getvalue(), err.getvalue()

    def events(self, fake):
        return [json.loads(m)['jt_ai_inv'] for loc, m in fake.emitted if loc == 'jt-ai-agent-inventory']

    def state(self):
        with open(self.state_path) as fh:
            return json.load(fh)


class TestDetect5x(Pack5Base):
    def test_5x_tree_takes_the_5x_branch(self):
        self.assertTrue(self.inv.is_5x(self.home))
        self.assertFalse(self.inv.is_5x(os.path.join(self.home, 'var')))

    def test_4x_tree_does_not_import_jt5(self):
        # a 4.x run never touches jt5 (main fails on the missing wdb socket before anything else)
        tree = tempfile.mkdtemp(prefix='jtai4-')
        try:
            self.inv._JT5 = None
            err = io.StringIO()
            with redirect_stderr(err):
                rc = self.inv.main(['--wazuh-path', tree, '--dry-run'])
            self.assertEqual(rc, 2)
            self.assertIn('cannot read the agent list', err.getvalue())
            self.assertIsNone(self.inv._JT5)
        finally:
            shutil.rmtree(tree)

    def test_jt5_is_found_in_the_repository(self):
        self.inv._JT5 = None
        mod = self.inv.load_jt5()
        self.assertTrue(hasattr(mod, 'emit_many') and hasattr(mod, 'inventory'))

    def test_a_worker_exits_quietly(self):
        fake = FakeJt5(AGENTS, master=False)
        rc, out, err = self.run_main(fake)
        self.assertEqual(rc, 0)
        self.assertEqual(fake.emitted, [])
        self.assertIn('master', err)
        self.assertFalse(os.path.exists(self.state_path))


class TestMapping(Pack5Base):
    def test_agents_skip_manager_and_never_connected_and_read_groups(self):
        agents = self.inv.agents5(FakeJt5(AGENTS))
        self.assertEqual([a['id'] for a in agents], ['012', '013', '014'])
        self.assertEqual(agents[0]['groups'], ['default', 'ai-agent'])
        self.assertEqual(agents[2]['platform'], 'windows')

    def test_inventory_docs_become_syscollector_rows(self):
        p = self.inv.process5(proc('012', 41, 'node', '/usr/bin/node /usr/local/bin/codex exec', 1766000000, 150, 90))
        self.assertEqual(p['pid'], 41)
        self.assertEqual(p['start_time'], 1766000000)
        self.assertEqual(p['utime'] + p['stime'], 240)
        self.assertEqual(p['euser'], '')
        self.assertIn('codex', self.inv.proc_text(p))
        q = self.inv.port5(port('012', 9, '0.0.0.0', 11434))
        self.assertEqual((q['protocol'], q['local_ip'], q['local_port'], q['state'], q['pid']),
                         ('tcp', '0.0.0.0', 11434, 'listening', 9))
        self.assertEqual(self.inv.package5(pkg('012', '@openai/codex', '0.9', 'npm')),
                         {'name': '@openai/codex', 'version': '0.9', 'format': 'npm'})

    def test_prefilter_queries_are_case_insensitive_wildcards(self):
        fake = FakeJt5(AGENTS)
        self.inv.collect5(fake, fake.ix, self.inv.agents5(fake))
        should = fake.queries['packages']['bool']['should']
        self.assertIn({'wildcard': {'package.name': {'value': '*claude*', 'case_insensitive': True}}}, should)
        fields = {list(c['wildcard'])[0] for c in fake.queries['processes']['bool']['should']}
        self.assertEqual(fields, {'process.name', 'process.command_line', 'process.args'})


class TestFindings5x(Pack5Base):
    def test_unaudited_hook_missing_model_exposed(self):
        now = int(time.time())
        fake = FakeJt5(AGENTS,
                       packages=[pkg('013', '@anthropic-ai/claude-code', '2.1.0'), pkg('012', 'ollama', '0.5', 'deb')],
                       processes=[proc('012', 41, 'codex', '/usr/local/bin/codex', now - 7200),
                                  proc('012', 9, 'ollama', '/usr/local/bin/ollama serve', now - 86400)],
                       ports=[port('012', 9, '0.0.0.0', 11434), port('012', 9, '127.0.0.1', 11435)],
                       ix=FakeIndexer(fim=[]))
        rc, out, err = self.run_main(fake)
        self.assertEqual(rc, 0, err)
        evs = {(e['agent_name'], e['event'], e['tool']): e for e in self.events(fake)}
        self.assertIn(('build8', 'unaudited', 'claude-code'), evs)
        self.assertIn(('build7', 'hook_missing', 'codex'), evs)
        exp = evs[('build7', 'model_exposed', 'ollama')]
        self.assertEqual(exp['listen'], 'tcp 0.0.0.0:11434')
        self.assertEqual(exp['change'], 'new')
        self.assertEqual(exp['agent_id'], '012')
        self.assertTrue(all(loc == 'jt-ai-agent-inventory' for loc, _ in fake.emitted))
        st = self.state()
        self.assertIn('events', st)
        self.assertNotIn('alerts', st)
        # the second run reports nothing new
        fake.emitted = []
        rc, out, err = self.run_main(fake)
        self.assertEqual(self.events(fake), [])

    def test_hook_from_file_integrity_state_and_windows_path(self):
        now = int(time.time())
        fake = FakeJt5(AGENTS,
                       processes=[proc('012', 41, 'codex', '/usr/local/bin/codex', now - 7200),
                                  proc('014', 77, 'claude.exe', 'C:/Users/dev/claude.exe', now - 7200)],
                       ix=FakeIndexer(fim=[(self.inv.HOOK, '012'),
                                           ('C:\\Program Files\\jt-ai-agent\\jt-ai-agent-hook.ps1', '014')]))
        rc, out, err = self.run_main(fake)
        self.assertEqual(rc, 0, err)
        self.assertEqual([e for e in self.events(fake) if e['event'] == 'hook_missing'], [])

    def test_fim_unreadable_means_hook_not_judged(self):
        now = int(time.time())

        class BrokenFim(FakeIndexer):
            def scan(self, *a, **k):
                raise RuntimeError('no index')
                yield  # pragma: no cover

        fake = FakeJt5(AGENTS, processes=[proc('012', 41, 'codex', '/usr/local/bin/codex', now - 7200)],
                       ix=BrokenFim())
        rc, out, err = self.run_main(fake)
        self.assertEqual(rc, 0)
        self.assertEqual([e for e in self.events(fake) if e['event'] == 'hook_missing'], [])
        self.assertIn('file integrity', err)

    def test_silent_from_audit_events(self):
        now = int(time.time())
        started = now - 3600
        procs = [proc('012', 7, 'gemini', '/usr/bin/node /usr/local/bin/gemini', started)]
        # first run: the gapless reading starts now, nothing is judged silent yet
        fake = FakeJt5(AGENTS, processes=procs, ix=FakeIndexer(fim=[(self.inv.HOOK, '012')]))
        self.run_main(fake)
        st = self.state()
        self.assertEqual(st['events']['since'], st['run'])
        # the gapless reading began before the process started: silent
        st['events']['since'] = started - 600
        st['events']['until'] = now - 600
        with open(self.state_path, 'w') as fh:
            json.dump(st, fh)
        fake.emitted = []
        self.run_main(fake)
        silent = [e for e in self.events(fake) if e['event'] == 'silent']
        self.assertEqual(len(silent), 1)
        self.assertEqual(silent[0]['tool'], 'gemini')
        self.assertIn('none seen', silent[0]['evidence'])

    def test_an_audit_line_from_the_host_keeps_it_from_being_silent(self):
        now = int(time.time())
        started = now - 3600
        procs = [proc('012', 7, 'gemini', '/usr/bin/node /usr/local/bin/gemini', started)]
        ix = FakeIndexer(fim=[(self.inv.HOOK, '012')], pairs=[('build7', 'gemini', started + 30)])
        with open(self.state_path, 'w') as fh:
            json.dump({'events': {'since': started - 600, 'until': now - 600}}, fh)
        fake = FakeJt5(AGENTS, processes=procs, ix=ix)
        self.run_main(fake)
        self.assertEqual([e for e in self.events(fake) if e['event'] == 'silent'], [])
        self.assertEqual(self.state()['seen']['build7|gemini'], started + 30)
        # the query asked for the events since the last read (minus the overlap), up to now
        rng = [c for c in ix.searches[0][1]['query']['bool']['filter'] if 'range' in c][0]['range']['@timestamp']
        self.assertEqual(rng['gte'], (now - 600 - self.inv.EVENTS_OVERLAP) * 1000)

    def test_busy_silent_between_two_runs(self):
        now = int(time.time())
        started = now - 30 * 86400
        ix = FakeIndexer(fim=[(self.inv.HOOK, '012')])
        fake = FakeJt5(AGENTS, processes=[proc('012', 1227, 'claude', '/usr/local/bin/claude', started, 100, 100)], ix=ix)
        self.run_main(fake)
        st = self.state()
        self.assertEqual(st['cpu']['012:1227'][1], 200)
        # six hours later the session used 90 more CPU seconds and no audit line came
        st['cpu']['012:1227'][2] = now - 6 * 3600
        st['events']['since'] = now - 7 * 3600
        with open(self.state_path, 'w') as fh:
            json.dump(st, fh)
        fake.docs['processes'] = [proc('012', 1227, 'claude', '/usr/local/bin/claude', started, 4600, 4600)]
        fake.emitted = []
        self.run_main(fake)
        busy = [e for e in self.events(fake) if e['event'] == 'busy_silent']
        self.assertEqual(len(busy), 1)
        self.assertIn('90 CPU seconds', busy[0]['evidence'])

    def test_events_unreadable_means_silent_not_judged_and_position_kept(self):
        now = int(time.time())
        with open(self.state_path, 'w') as fh:
            json.dump({'events': {'since': now - 86400, 'until': now - 7200}}, fh)
        fake = FakeJt5(AGENTS, processes=[proc('012', 7, 'gemini', '/usr/local/bin/gemini', now - 3600)],
                       ix=FakeIndexer(fim=[(self.inv.HOOK, '012')], fail_search=True))
        rc, out, err = self.run_main(fake)
        self.assertEqual(rc, 0)
        self.assertEqual([e for e in self.events(fake) if e['event'] == 'silent'], [])
        self.assertEqual(self.state()['events'], {'since': now - 86400, 'until': now - 7200})

    def test_inventory_unreadable_sends_status_and_keeps_findings(self):
        now = int(time.time())
        with open(self.state_path, 'w') as fh:
            json.dump({'findings': {'013:claude-code:unaudited': {'event': 'unaudited', 'tool': 'claude-code',
                                                                  'agent_name': 'build8', 'evidence': ['x'],
                                                                  'first': now, 'reported': now}}}, fh)
        fake = FakeJt5(AGENTS, inventory_error=RuntimeError('partial indexer answer'))
        rc, out, err = self.run_main(fake)
        self.assertEqual(rc, 0)
        evs = self.events(fake)
        self.assertEqual([e['event'] for e in evs], ['status'])
        self.assertEqual(evs[0]['state'], 'indexer_error')
        self.assertIn('partial indexer answer', evs[0]['detail'])
        self.assertIn('013:claude-code:unaudited', self.state()['findings'])

    def test_cleared_when_gone(self):
        now = int(time.time())
        fake = FakeJt5(AGENTS, packages=[pkg('013', 'aider-chat', '0.86.0', 'pypi')])
        self.run_main(fake)
        self.assertEqual([e['event'] for e in self.events(fake)], ['no_hook'])
        fake.docs['packages'] = []
        fake.emitted = []
        self.run_main(fake)
        self.assertEqual([(e['event'], e['was']) for e in self.events(fake)], [('cleared', 'no_hook')])

    def test_dry_run_prints_4x_shaped_lines_and_saves_nothing(self):
        fake = FakeJt5(AGENTS, packages=[pkg('013', '@anthropic-ai/claude-code', '2.1.0')])
        rc, out, err = self.run_main(fake, '--dry-run')
        self.assertEqual(rc, 0)
        self.assertEqual(fake.emitted, [])
        line = out.strip().splitlines()[0]
        self.assertTrue(line.startswith('1:jt-ai-agent-inventory:{"jt_ai_inv":{'))
        self.assertFalse(os.path.exists(self.state_path))

    def test_list_mode(self):
        fake = FakeJt5(AGENTS, packages=[pkg('013', '@anthropic-ai/claude-code', '2.1.0')])
        rc, out, err = self.run_main(fake, '--list')
        self.assertEqual(rc, 0)
        self.assertIn('unaudited', out)
        self.assertEqual(fake.emitted, [])

    def test_engine_refusing_events_is_an_error_and_state_is_not_saved(self):
        fake = FakeJt5(AGENTS, packages=[pkg('013', '@anthropic-ai/claude-code', '2.1.0')], emit_ok=False)
        rc, out, err = self.run_main(fake)
        self.assertEqual(rc, 2)
        self.assertIn('engine', err)
        self.assertFalse(os.path.exists(self.state_path))

    def test_emitted_message_is_what_the_v5_decoder_expects(self):
        # the same JSON body the 4.x script wrote after "1:jt-ai-agent-inventory:" (cases.json uses it)
        fake = FakeJt5(AGENTS, packages=[pkg('013', '@anthropic-ai/claude-code', '2.1.0')])
        self.run_main(fake)
        loc, msg = fake.emitted[0]
        self.assertEqual(loc, 'jt-ai-agent-inventory')
        body = json.loads(msg)
        self.assertEqual(list(body), ['jt_ai_inv'])
        self.assertEqual(msg, json.dumps(body, sort_keys=True, separators=(',', ':')))


class TestManagerYml(unittest.TestCase):
    def test_manager_yml_lists_the_5x_ready_script(self):
        import yaml
        with open(os.path.join(ROOT, 'packs', 'jt-ai-agent', 'v5', 'manager.yml')) as fh:
            doc = yaml.safe_load(fh)
        self.assertEqual(doc['scripts'], ['jt-ai-agent-inventory.py'])


if __name__ == '__main__':
    unittest.main()
