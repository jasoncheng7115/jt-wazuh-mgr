"""What the AI chat tab talks to, faked for the browser tests: an LLM server, the Wazuh indexer, Wazuh
Dashboards, the notification channels, and a user with conversations of every kind.

Nothing leaves this machine: each server is a thread on 127.0.0.1. A test steers it over POST /e2e-control:
  {"clear": true}                                  forget the rules below
  {"match": "^POST /api/ai/chat$", "status": 500, "body": {...}, "delay": 1, "drop": true, "times": 1}
                                                   the next matching request to the tool is refused, waits, or breaks
  {"set": {"name": value}}                         a switch of the fakes (see SWITCHES)
and reads back what the fakes received with GET /e2e-control.
"""
import base64
import datetime
import json
import re
import socket
import threading
import time
from email.parser import BytesParser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

USER = 'soc-analyst'
ODD = '<b>x</b>\'"&'
SWITCHES = {
    'llm': '',              # 'fail': HTTP 500; 'bad-summary': no JSON where the summary is asked
    'indexer': '',          # 'fail': every search is refused; 'empty': nothing is found
    'dash': '',             # 'no-pattern', 'refuse'
    'monitor': '',          # 'refuse'
    'channels': True,       # the indexer has notification channels
    'chunk': 0.12,          # seconds between two pieces of a slow answer
}
LOG = {'llm': [], 'indexer': [], 'dash': [], 'monitor': [], 'webhook': []}


def serve(handler):
    srv = ThreadingHTTPServer(('127.0.0.1', 0), handler)
    srv.daemon_threads = True
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return 'http://127.0.0.1:%d' % srv.server_address[1]


class Base(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'

    def log_message(self, *a):
        pass

    def body(self):
        return self.rfile.read(int(self.headers.get('Content-Length') or 0))

    def answer(self, obj, status=200):
        raw = json.dumps(obj).encode()
        self.send_response(status)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


# ---- the model -----------------------------------------------------------------------------
HTML_PAGE = '```html\n<!doctype html><html><body><h1>Live page</h1><script>parent.document.title="owned"</script></body></html>\n```\n'
LONG_CODE = '```bash\n' + '\n'.join('echo line %d' % n for n in range(1, 23)) + '\n```\n'
FOLLOW = '\n[[follow-up]]\nWhich accounts did they try?\nIs 198.51.100.7 known elsewhere? %s\n[[chart-ideas]]\nFailed logins per hour as a line\n'


class LLM(Base):
    def do_GET(self):
        self.answer({'data': [{'id': 'demo-model', 'context_length': 131072}]})

    def do_POST(self):
        req = json.loads(self.body() or b'{}')
        msgs = req.get('messages') or []
        system = str((msgs[0] if msgs else {}).get('content') or '')
        asked = [str(m.get('content') or '') for m in msgs if m.get('role') == 'user']
        q = asked[-1] if asked else ''
        LOG['llm'].append({'model': req.get('model'), 'question': q[-3000:], 'system': system[:80], 'n': len(msgs)})
        self.stream = bool(req.get('stream'))
        if SWITCHES['llm'] == 'fail':
            return self.answer({'error': {'message': 'model is broken ' + ODD}}, 500)
        if system.startswith('You write the summary report'):
            if SWITCHES['llm'] == 'bad-summary':
                return self.say('no JSON here')
            time.sleep(0.5)
            return self.say(json.dumps({'title': 'Report of the model', 'summary': 'Failed logins came from one address.',
                                        'findings': [{'title': 'One source ' + ODD, 'detail': '198.51.100.7', 'charts': []}],
                                        'recommendations': ['Block it'], 'limitations': '', 'chart_titles': []}))
        if system.startswith('You write the handover'):
            time.sleep(0.5)
            return self.say('## Findings\n\n- The handover text of the model\n\n## To do\n\n- Check web-01\n')
        word = (re.search(r'\bE2E-([a-z-]+)', q) or [None, ''])[1]
        # results of this question's own tools come after the last question
        last = max([k for k, m in enumerate(msgs) if m.get('role') == 'user'] or [0])
        done = [m for m in msgs[last:] if m.get('role') == 'tool']
        if word == 'refuse':
            return self.answer({'error': {'message': 'the model is not loaded ' + ODD}}, 500)
        if word == 'slow':
            return self.say(['Slow answer, piece %d. ' % n for n in range(1, 400)], wait=True)
        if word == 'late':
            time.sleep(1.5)
            return self.say('The late answer.')
        if word == 'think':
            return self.say(['The answer after thinking. '] * 12, reasoning=['I look at the question %d. ' % n for n in range(12)], wait=True)
        if word == 'ponder':
            return self.say('Thought through.', reasoning=['A long thought, part %d. ' % n for n in range(40)], wait=True)
        if word == 'draw':
            return self.say(['Drawing:\n\n', '```html\n<!doctype html><html><body><h1>Slow page</h1>\n']
                            + ['<p>Line %d <!-- %s --></p>\n' % (n, 'x' * 40) for n in range(40)]
                            + ['</body></html>\n```\n'] + ['Text after the page. '] * 12, wait=True)
        if word == 'page':
            return self.say(['The page:\n\n'] + [HTML_PAGE[k:k + 40] for k in range(0, len(HTML_PAGE), 40)], wait=True)
        if word == 'diagram':
            if 'syntax error' in q:
                return self.say('Fixed:\n\n```mermaid\ngraph TD\n  A-->B\n```\n')
            return self.say('Here:\n\n```mermaid\ngraph TD\n  A--(((>B[\n```\n')
        if word == 'search' and not done:
            rng = {'query': 'data.srcip:198.51.100.7', 'range_from': 'now-24h', 'range_to': 'now'}
            return self.say('', tools=[('top_values', dict(rng, field='data.srcip', limit=5)), ('count_alerts', rng)])
        if word == 'search':
            return self.say('The top source is 198.51.100.7.' + FOLLOW % '')
        return self.say('You asked: ' + (q.strip().splitlines() or [''])[-1][:200])

    def say(self, text, tools=None, reasoning=None, wait=False):
        parts = text if isinstance(text, list) else [text]
        usage = {'prompt_tokens': 900, 'completion_tokens': 100, 'total_tokens': 1000}
        calls = [{'index': k, 'id': 'call_%d' % k, 'type': 'function', 'function': {'name': n, 'arguments': json.dumps(a)}}
                 for k, (n, a) in enumerate(tools or [])]
        end = 'tool_calls' if calls else 'stop'
        if not self.stream:
            m = {'role': 'assistant', 'content': ''.join(parts)}
            if calls:
                m['tool_calls'] = calls
            return self.answer({'model': 'demo-model', 'choices': [{'index': 0, 'message': m, 'finish_reason': end}], 'usage': usage})
        self.send_response(200)
        self.send_header('Content-Type', 'text/event-stream')
        self.send_header('Connection', 'close')
        self.end_headers()
        self.close_connection = True

        def out(o):
            self.wfile.write(b'data: ' + (o if isinstance(o, bytes) else json.dumps(o).encode()) + b'\n\n')
            self.wfile.flush()
        try:
            for r in reasoning or []:
                out({'model': 'demo-model', 'choices': [{'index': 0, 'delta': {'reasoning_content': r}}]})
                time.sleep(SWITCHES['chunk'])
            for p in parts:
                if p:
                    out({'model': 'demo-model', 'choices': [{'index': 0, 'delta': {'content': p}}]})
                if wait:
                    time.sleep(SWITCHES['chunk'])
            if calls:
                out({'choices': [{'index': 0, 'delta': {'tool_calls': calls}}]})
            out({'choices': [{'index': 0, 'delta': {}, 'finish_reason': end}]})
            out({'choices': [], 'usage': usage})
            out(b'[DONE]')
        except OSError:
            pass            # stopped: the tool closed the connection


# ---- the indexer ---------------------------------------------------------------------------
KEYWORDS = ('rule.id', 'rule.description', 'rule.groups', 'agent.id', 'agent.name', 'decoder.name', 'location', 'data.srcip', 'data.dstip',
            'data.dstport', 'data.srcuser', 'data.dstuser', 'wazuh.rule.sigma_id', 'wazuh.rule.title', 'wazuh.rule.tags',
            'wazuh.agent.id', 'wazuh.agent.name', 'source.ip', 'destination.ip', 'destination.port', 'user.name', 'source.user.name')


def fields():
    out = {k: {'keyword': {'type': 'keyword', 'aggregatable': True, 'searchable': True}} for k in KEYWORDS}
    out.update({'timestamp': {'date': {'aggregatable': True}}, '@timestamp': {'date': {'aggregatable': True}},
                'rule.level': {'long': {'aggregatable': True}}, 'wazuh.rule.level': {'keyword': {'aggregatable': True}},
                'full_log': {'text': {'aggregatable': False}}, 'event.original': {'keyword': {'aggregatable': False}}})
    return out


def iso(back=0):
    return (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(seconds=back)).strftime('%Y-%m-%dT%H:%M:%S.000Z')


def keys_of(field):
    f = str(field or '')
    if f.endswith('.ip') or f.endswith('ip'):
        return ['198.51.100.7', '198.51.100.9', '10.0.5.21']
    if 'agent.id' in f:
        return ['001', '002']
    if 'agent.name' in f:
        return ['web-01', 'db-01']
    if f in ('rule.id', 'wazuh.rule.sigma_id'):
        return ['5712', '5710']
    if 'user' in f:
        return ['root', 'admin' + ODD]
    if 'level' in f:
        return ['12', '10']
    return ['sshd', 'syslog']


def doc(n):
    agent = [('001', 'web-01'), ('002', 'db-01')][n % 2]
    text = 'Failed password for root from 198.51.100.7 port %d ssh2 %s' % (4000 + n, ODD)
    return {'timestamp': iso(600 * n), '@timestamp': iso(600 * n), 'full_log': text, 'location': '/var/log/auth.log',
            'rule': {'id': ['5712', '5710'][n % 2], 'level': 12 - n % 2, 'description': 'sshd: brute force ' + ODD, 'groups': ['sshd']},
            'agent': {'id': agent[0], 'name': agent[1]}, 'data': {'srcip': '198.51.100.7', 'dstuser': 'root'},
            'source': {'ip': '198.51.100.7'}, 'user': {'name': 'root'}, 'event': {'original': text},
            'wazuh': {'agent': {'id': agent[0], 'name': agent[1]},
                      'rule': {'level': 'critical', 'title': 'sshd: brute force ' + ODD, 'sigma_id': '5712', 'tags': ['sshd']}}}


def aggs(spec, scale=40):
    out = {}
    for name, a in (spec or {}).items():
        sub = a.get('aggs') or a.get('aggregations')
        kind = next((k for k in a if k not in ('aggs', 'aggregations', 'meta')), '')
        p = a.get(kind) or {}
        if kind in ('terms', 'multi_terms'):
            if kind == 'multi_terms':
                keys = [list(t) for t in zip(*[(keys_of(x.get('field')) * 2)[:3] for x in p.get('terms') or []])]
            else:
                keys = keys_of(p.get('field'))
            rows = []
            for k, key in enumerate(keys[:int(p.get('size') or 10)]):
                n = max(1, scale // (k + 1))
                rows.append(dict({'key': key, 'doc_count': n}, **({'key_as_string': '|'.join(key)} if isinstance(key, list) else {}),
                                 **aggs(sub, n)))
            out[name] = {'buckets': rows, 'sum_other_doc_count': 0, 'doc_count_error_upper_bound': 0}
        elif kind in ('date_histogram', 'auto_date_histogram'):
            now = int(time.time() // 3600 * 3600)
            out[name] = {'interval': '1h', 'buckets': [
                dict({'key': (now - 3600 * k) * 1000, 'key_as_string': iso(3600 * k), 'doc_count': 5 + k}, **aggs(sub, 5 + k))
                for k in range(6, -1, -1)]}
        elif kind in ('filter', 'missing', 'global'):
            out[name] = dict({'doc_count': scale}, **aggs(sub, scale))
        elif kind == 'filters':
            f = p.get('filters')
            out[name] = {'buckets': {k: dict({'doc_count': scale}, **aggs(sub, scale)) for k in f} if isinstance(f, dict)
                         else [dict({'doc_count': scale}, **aggs(sub, scale)) for _ in f or []]}
        elif kind == 'top_hits':
            out[name] = {'hits': {'total': {'value': 1, 'relation': 'eq'}, 'hits': [{'_id': 'e1', '_index': 'x', '_source': doc(0)}]}}
        elif kind in ('min', 'max') and 'timestamp' in str(p.get('field')):
            back = 30 * 86400 if kind == 'min' else 60
            out[name] = {'value': (time.time() - back) * 1000, 'value_as_string': iso(back)}
        elif kind in ('min', 'max', 'avg', 'sum', 'cardinality', 'value_count'):
            out[name] = {'value': 12 if kind == 'max' else 3}
        else:
            out[name] = {'buckets': []}
    return out


class IndexerServer(Base):
    def do_GET(self):
        self.answer({'version': {'number': '2.19.1'}, 'cluster_name': 'demo', 'status': 'green'})

    def do_POST(self):
        try:
            body = json.loads(self.body() or b'{}')
        except ValueError:
            body = {}
        path = self.path.split('?')[0]
        LOG['indexer'].append({'path': path, 'body': json.dumps(body)[:3000]})
        shards = {'total': 1, 'successful': 1, 'skipped': 0, 'failed': 0}
        if path.endswith('/_field_caps'):
            return self.answer({'indices': ['x'], 'fields': fields()})
        if SWITCHES['indexer'] == 'fail':
            return self.answer({'error': {'reason': 'the indexer is broken ' + ODD, 'type': 'x'}, 'status': 500}, 500)
        none = SWITCHES['indexer'] == 'empty'
        if path.endswith('/_count'):
            return self.answer({'count': 0 if none else 42, '_shards': shards})
        n = 0 if none else min(6, int(body.get('size', 10)))
        r = {'took': 1, 'timed_out': False, '_shards': shards,
             'hits': {'total': {'value': 0 if none else 42, 'relation': 'eq'},
                      'hits': [{'_id': 'd%d' % k, '_index': 'wazuh-alerts-4.x-demo', '_source': doc(k), 'sort': [k]} for k in range(n)]}}
        spec = body.get('aggs') or body.get('aggregations')
        if spec:
            r['aggregations'] = aggs(spec) if not none else {k: {'buckets': [], 'value': None} for k in spec}
        self.answer(r)


# ---- Wazuh Dashboards and the notification channels ----------------------------------------
class Dash(Base):
    def user(self):
        try:
            return base64.b64decode(self.headers.get('Authorization', '')[6:]).decode()
        except ValueError:
            return ''

    def seen(self, extra=None):
        LOG['dash'].append(dict({'method': self.command, 'path': self.path, 'user': self.user()}, **(extra or {})))

    def do_GET(self):
        self.seen()
        if self.user() != 'admin:right-password':
            return self.answer({'message': 'Unauthorized'}, 401)
        if '/configuration/account' in self.path:
            return self.answer({'data': {'user_name': 'admin', 'user_requested_tenant': None}})
        if '/index-pattern/' in self.path and SWITCHES['dash'] == 'no-pattern':
            return self.answer({'message': 'not found'}, 404)
        self.answer({'id': 'x', 'attributes': {'title': 'x'}})

    def do_POST(self):
        raw = self.body()
        ctype = self.headers.get('Content-Type', '')
        objs = []
        if 'multipart' in ctype:
            for part in BytesParser().parsebytes(b'Content-Type: ' + ctype.encode() + b'\r\n\r\n' + raw).get_payload():
                objs += [json.loads(x) for x in part.get_payload(decode=True).decode().splitlines() if x.strip()]
        self.seen({'objects': [{'type': o.get('type'), 'title': (o.get('attributes') or {}).get('title'), 'id': o.get('id')} for o in objs]})
        if SWITCHES['dash'] == 'refuse':
            return self.answer({'success': False, 'message': 'no permission ' + ODD}, 403)
        self.answer({'success': True, 'successCount': len(objs)})


class Hook(Base):
    def do_POST(self):
        raw = self.body().decode()
        LOG['webhook'].append({'path': self.path, 'body': raw[:6000]})
        ok = self.path.startswith('/good')
        self.answer({'ok': ok} if ok else {'error': 'channel archived'}, 200 if ok else 500)


# ---- the conversations of the signed-in user -------------------------------------------------
def seed(five):
    from lib import ai_store
    index = 'wazuh-findings-v5-*' if five else 'wazuh-alerts-*'
    rng = {'from': iso(86400), 'to': iso(0)}
    q = 'data.srcip:198.51.100.7'

    def call(name, args, **kw):
        c = {'name': name, 'ok': True, 'ms': 310, 'args': dict({'query': q, 'range_from': 'now-24h', 'range_to': 'now'}, **args),
             'query': q, 'index': index, 'source': 'indexer', 'range': rng, 'count': 42}
        c.update(kw)
        return c

    network = {'kind': 'network', 'focus': '198.51.100.7', 'ordered': False, 'truncated': False, 'nodes': [
        {'id': '198.51.100.7', 'label': '198.51.100.7', 'address': '198.51.100.7', 'in': 0, 'out': 40, 'blocked': 2, 'zone': 'external', 'focus': True, 'q': q},
        {'id': '10.0.5.21', 'label': 'web-01 ' + ODD, 'address': '10.0.5.21', 'in': 30, 'out': 0, 'blocked': 0, 'zone': 'internal', 'q': 'data.dstip:10.0.5.21'},
        {'id': '10.0.5.22', 'label': '10.0.5.22', 'address': '10.0.5.22', 'in': 10, 'out': 0, 'blocked': 2, 'zone': 'internal', 'q': 'data.dstip:10.0.5.22'}],
        'edges': [{'from': '198.51.100.7', 'to': '10.0.5.21', 'count': 30, 'first': rng['from'], 'last': rng['to'], 'ports': [[22, 28], [443, 2]], 'ports_more': 1},
                  {'from': '198.51.100.7', 'to': '10.0.5.22', 'count': 10, 'first': rng['from'], 'last': rng['to'], 'ports': [[22, 10]], 'ports_more': 0, 'blocked': 2}]}
    tree = {'kind': 'process_tree', 'roots': ['p1'], 'total': 3, 'truncated': False, 'flagged': 1, 'nodes': [
        {'id': 'p1', 'label': 'explorer.exe', 'image': 'C:\\Windows\\explorer.exe', 'user': 'alice', 'host': 'pc-01', 'time': rng['from'], 'pid': 10, 'outside': True},
        {'id': 'p2', 'label': 'cmd.exe', 'image': 'C:\\Windows\\cmd.exe', 'cmd': 'cmd /c "a&b" <b>x</b>', 'user': 'alice', 'host': 'pc-01', 'time': rng['from'], 'pid': 11, 'message_id': 'm1'},
        {'id': 'p3', 'label': 'powershell.exe', 'image': 'C:\\Windows\\powershell.exe', 'cmd': 'powershell -enc AAAA', 'user': 'alice', 'host': 'pc-01',
         'time': rng['to'], 'pid': 12, 'flags': ['encoded command'], 'hash': 'ab' * 32, 'count': 2}], 'edges': [['p1', 'p2'], ['p2', 'p3']]}
    new, add = ai_store.chat_new_conv, ai_store.chat_add
    made = {}

    def when(cid, days):
        ts = time.time() - days * 86400
        ai_store._write('UPDATE chat_conv SET updated=?, ts=? WHERE id=?', (ts, ts, cid))

    def conv(key, title, question, answer, days=0.0, **kw):
        cid = made[key] = new(USER, title)
        add(cid, 'user', question)
        if answer is not None:
            add(cid, 'assistant', answer, model='demo-model', llm='Local', tokens=1234, elapsed_ms=4200, **kw)
        when(cid, days)
        return cid

    for n in range(60):
        conv('old%d' % n, 'Old talk %02d' % n, 'What happened on day %d?' % n, 'Nothing.', 30 + n)
    conv('week', 'Talk of this week', 'And this week?', 'Quiet.', 4)
    conv('yesterday', 'Talk of yesterday', 'And yesterday?', 'Quiet.', 1)
    conv('rename', 'Title to change', 'A question to rename', 'Fine.', 0.004)
    conv('gone', 'Talk to delete', 'A question to delete', 'Fine.', 0.004)
    conv('gone2', 'Talk to delete from the list', 'Another question to delete', 'Fine.', 0.004)
    for n in range(4):
        conv('pin%d' % n, 'Pin candidate %d' % n, 'Pin me %d' % n, 'Fine.', 0.005)
    conv('odd', 'Odd title ' + ODD, 'Odd question <img src=x onerror="window.__owned=1"> ' + ODD,
         '# Head <script>window.__owned=1</script>\n\n<img src=x onerror="window.__owned=1"> **bold** `code <i>`\n\n'
         '[bad](javascript:window.__owned=1) [http](http://example.com/a) [good](https://example.com/a?b=1&c="onmouseover=window.__owned=1)\n\n'
         '| Name <b>x</b> | N |\n|---|---|\n| <img src=x onerror="window.__owned=1"> | 1 |\n\n'
         '```bash"onclick="window.__owned=1\necho <script>window.__owned=1</script>\n```\n', 0.003,
         followups=['Why ' + ODD + '?'], chart_ideas=['Chart ' + ODD])
    blocks = ('Three sources.\n\n' + LONG_CODE + '\n```python\nprint("short")\n```\n\n'
              '| Source | Count |\n|---|---|\n| 198.51.100.7 | 40 |\n| 198.51.100.9 | 20 |\n\n'
              '| Time | Event |\n|---|---|\n| 2026-12-20 01:00:00 | first login |\n| 2026-12-20 02:30:00 | sudo |\n| 2026-12-20 04:00:00 | logout |\n\n'
              '| Hour | Failed logins |\n|---|---|\n| 01:00 | 5 |\n| 02:00 | 9 |\n| 03:00 | 2 |\n\n'
              '| Start | End | Host |\n|---|---|---|\n| 2026-12-20 01:00 | 2026-12-20 02:00 | web-01 |\n| 2026-12-20 03:00 | 2026-12-20 05:00 | db-01 |\n\n'
              '```html\n<!doctype html><html><body><h1>Chart page</h1><script>try{parent.window.__owned=1}catch(e){}</script></body></html>\n```\n\n'
              '```svg\n<svg xmlns="http://www.w3.org/2000/svg" width="40" height="40"><circle cx="20" cy="20" r="10"/></svg>\n```\n\n'
              '```markdown\n# Note\n\n**text**\n```\n')
    conv('blocks', 'Blocks of every kind', 'Show every block', blocks, 0.002)
    conv('graphs', 'Graphs', 'Draw the connections', 'Two graphs.', 0.002,
         calls=[call('network_graph', {}, graph=network), call('process_tree', {}, graph=tree)])
    conv('act', 'Failed logins from outside', 'Who failed to log in most?',
         'The source 198.51.100.7 failed 40 times on 10.0.5.21, 8.8.4.4 failed twice. The page bad.example.net was asked for; example.org too.', 0.001,
         calls=[call('top_values', {'field': 'data.srcip', 'limit': 5}, rows=3),
                call('alerts_over_time', {'interval': '1h'}, rows=7),
                call('count_alerts', {}, count=0),
                call('count_alerts', {'query': 'rule.id:5712'}, query='rule.id:5712 AND data.srcip:198.51.100.7 AND agent.name:web-01 AND NOT data.dstuser:nobody-of-them', count=12),
                {'name': 'sample_alerts', 'ok': False, 'ms': 12, 'args': {'query': 'bad:('}, 'query': 'bad:(', 'error': 'The query has an error ' + ODD}],
         followups=['Which accounts did they try?', 'Is it known elsewhere?'], chart_ideas=['Failed logins per hour as a line'])
    conv('plain', 'Nothing to act on', 'What is Wazuh?', 'Wazuh is a security platform.', 0.001)
    conv('open', 'Without an answer', 'E2E-search who is it?', None, 0.001)
    cid = conv('compact', 'Compressed talk', 'First part', 'Answer of the first part.', 0.001)
    mid = ai_store.chat_get(cid, USER)['messages'][-1]['id']
    add(cid, 'user', 'Second part')
    add(cid, 'assistant', 'Answer of the second part.', model='demo-model', truncated=True, notes=['no_data'])
    ai_store.chat_set_compact(cid, 'Summary of the first part ' + ODD, mid)
    when(cid, 0.001)
    now = time.time()
    ai_store._write('INSERT INTO ai_case (ts, updated, status, title, members, entities, first, last, level, by, reason, note, source) '
                    'VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)',
                    (now, now, 'open', 'sshd brute force ' + ODD, json.dumps([{'rule_id': '5712', 'agent_id': '001', 'agent_name': 'web-01',
                     'description': 'sshd: brute force ' + ODD, 'level': 12, 'count': 40}]), json.dumps(['198.51.100.7']), iso(86400), iso(0), 12, '', '', '', ''))
    return made


def install(mock, web_ui):
    from lib import ai_indexer, ai_store, pack5
    llm, index, dash, hook = serve(LLM), serve(IndexerServer), serve(Dash), serve(Hook)
    server = {'kind': 'openai', 'url': llm + '/v1', 'api_key': 'k', 'context_tokens': 131072, 'timeout_seconds': 60}
    ai_store.save_settings({
        'enabled': True, 'chat_enabled': True, 'default_llm': 'Local', 'dashboard_url': dash,
        'llm_servers': [dict(server, name='Local', model='demo-model'), dict(server, name='Second ' + ODD, model='other-model')],
        'notify': {'language': 'en', 'link_base': 'https://wazuh.example.com:5000', 'channels': {
            'mattermost': {'enabled': True, 'webhook_url': hook + '/good'}, 'slack': {'enabled': True, 'webhook_url': hook + '/bad'},
            'email': {'enabled': False, 'smtp_host': '127.0.0.1', 'smtp_port': 9, 'from_addr': 'soc@example.com', 'to_addrs': ['soc@example.com']}}}})
    with open(ai_indexer.conn_path(), 'w') as fh:
        json.dump({'url': index, 'username': 'ai-reader', 'password': 'x', 'ca': ''}, fh)
    base = ai_store.load_settings()
    made = seed(mock.FIVE)

    # the indexer as an administrator: monitors and notification channels
    before = pack5.Indexer.call

    def call(self, method, path, body=None, ok=(200, 201), **kw):
        if '/_plugins/_notifications/configs' not in path and '/_plugins/_alerting/monitors' not in path:
            return before(self, method, path, body, ok, **kw)
        user, password = self.auth
        LOG['monitor'].append({'method': method, 'path': path, 'url': getattr(self, 'url', ''), 'user': user, 'body': body})
        if password == 'wrong':
            raise pack5.Pack5Error('The indexer refused the user name or password')
        if 'configs' in path:
            rows = [('c1', 'slack', 'SOC room ' + ODD), ('c2', 'smtp_account', 'Relay'), ('c3', 'webhook', 'Pager')] if SWITCHES['channels'] else []
            return {'config_list': [{'config_id': i, 'config': {'config_type': k, 'name': n, 'is_enabled': True}} for i, k, n in rows]}
        if SWITCHES['monitor'] == 'refuse':
            raise pack5.Pack5Error('Too many monitors ' + ODD)
        return {'_id': 'mon-1'}
    pack5.Indexer.call = call

    rules, make = [], web_ui.create_app

    def create_app(*a, **kw):
        from flask import jsonify, request
        app = make(*a, **kw)

        @app.route('/e2e-control', methods=['GET', 'POST'])
        def e2e_control():
            if request.method == 'GET':
                return jsonify({'log': LOG, 'conversations': made, 'dash': dash, 'indexer': index})
            o = request.get_json()
            if o.get('clear'):
                del rules[:]
            for k, v in (o.get('set') or {}).items():
                assert k in SWITCHES, k
                SWITCHES[k] = v
            if o.get('settings') is not None:       # settings of the AI response tab, over the ones above
                ai_store.save_settings(dict(base, **o['settings']))
            if o.get('forget'):
                for k in LOG:
                    del LOG[k][:]
            if o.get('match'):
                rules.append(dict(o, times=o.get('times', 1)))
            return jsonify({'rules': len(rules)})

        @app.before_request
        def e2e_fault():
            line = '%s %s' % (request.method, request.full_path.rstrip('?'))
            for r in rules:
                if r['times'] and re.search(r['match'], line):
                    r['times'] -= 1
                    time.sleep(r.get('delay') or 0)
                    if r.get('drop'):
                        request.environ['werkzeug.socket'].shutdown(socket.SHUT_RDWR)
                        return jsonify({}), 500
                    if r.get('status'):
                        return jsonify(r.get('body') or {}), r['status']
                    return None
            return None
        return app
    web_ui.create_app = create_app
