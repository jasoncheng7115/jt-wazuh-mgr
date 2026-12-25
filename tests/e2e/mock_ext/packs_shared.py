"""What the mock extensions packs.py, response.py and relay.py have in common.

faults()     POST /e2e-control lets a test order the next answers: a refusal or a wait of one of our
             routes, the answer of the Wazuh API to a call, or a state the extension defines.
Indexer5     a small 5.x indexer: the Content Manager with its spaces, detectors, monitors, settings.
"""
import copy
import re
import time

GOOD_URL = 'https://10.0.1.20:9200'
GOOD_PASSWORD = 'idx-secret'


def faults(web_ui, sets=None):
    """`sets`: {name: function(value) -> JSON value} for POST /e2e-control {"set": name, "value": ...}."""
    rules, wazuh = [], []
    real, real_request = web_ui.create_app, web_ui.WazuhAPISession.request

    def wazuh_request(self, method, endpoint, data=None, params=None):
        for r in wazuh:
            if r['times'] and re.search(r['wazuh'], '%s %s' % (method, endpoint)):
                r['times'] -= 1
                return copy.deepcopy(r['answer'])
        return real_request(self, method, endpoint, data=data, params=params)
    web_ui.WazuhAPISession.request = wazuh_request

    def create_app(*a, **kw):
        app = real(*a, **kw)
        from flask import jsonify, request

        @app.route('/e2e-control', methods=['POST'])
        def e2e_control():
            o = request.get_json()
            if 'clear' in o:
                del rules[:], wazuh[:]
            elif 'set' in o:
                return jsonify({'value': sets[o['set']](o.get('value'))})
            else:
                (wazuh if 'wazuh' in o else rules).append(dict(o, times=o.get('times', 1)))
            return jsonify({'rules': len(rules)})

        @app.before_request
        def e2e_fault():
            if request.path == '/e2e-control':
                return None
            line = '%s %s' % (request.method, request.full_path.rstrip('?'))
            for r in rules:
                if r['times'] and re.search(r['match'], line):
                    r['times'] -= 1
                    if r.get('delay'):
                        time.sleep(r['delay'])
                    if r.get('status'):
                        return jsonify(r.get('body') or {}), r['status']
                    return None
            return None
        return app
    web_ui.create_app = create_app


class Indexer5:
    SPACES = ('draft', 'test', 'custom')

    def __init__(self, pack5):
        import requests
        self.pack5, self.x = pack5, requests.exceptions
        self.spaces = {s: {k: {} for k in ('integrations', 'decoders', 'rules', 'kvdbs')} for s in self.SPACES + ('standard',)}
        self.policy = {s: {'integrations': [], 'root_decoder': '', 'metadata': {}} for s in self.SPACES}
        self.detectors, self.monitors, self.settings = {}, {}, {'plugins.alerting.monitor.max_monitors': '10'}
        self.channels, self.history, self.events, self.n = [], [], {}, 0
        self.fail = {}          # {'POST /_plugins/_content_manager/promote': 'text'}: refused once each
        self.down = {}          # the same, but the connection breaks
        self.calls = []
        mine = self

        def call(ix, method, path, body=None, ok=(200, 201)):
            return mine.answer(ix, method, path, body, ok)
        pack5.Indexer.call = call

    def _id(self):
        self.n += 1
        return 'id-%04d' % self.n

    def answer(self, ix, method, path, body, ok):
        line = '%s %s' % (method, path.split('?')[0])
        self.calls.append(line)
        if ix.url == 'https://10.0.1.21:9200' and ix.verify:
            raise self.x.SSLError('certificate verify failed')
        if ix.url not in (GOOD_URL, 'https://10.0.1.21:9200'):
            raise self.x.ConnectionError('refused')
        if ix.auth[1] != GOOD_PASSWORD:
            raise self.pack5.Pack5Error('%s: HTTP 401 Unauthorized' % line)
        for table, error in ((self.fail, self.pack5.Pack5Error), (self.down, self.x.ConnectionError)):
            for k in list(table):
                if line.startswith(k):
                    raise error(table.pop(k))
        code, data = self.route(method, path, body)
        if code not in ok:
            raise self.pack5.Pack5Error('%s: HTTP %s %s' % (line, code, data.get('message')))
        return data

    def route(self, method, path, body):
        p, _, query = path.partition('?')
        if p == '/_cluster/settings':
            if method == 'PUT':
                self.settings.update(body['persistent'])
            return 200, {'defaults': dict(self.settings)}
        m = re.match(r'/wazuh-threatintel-(\w+)-a/_search$', p)
        if m:
            return 200, {'hits': {'hits': self.search(m.group(1), body)}}
        if p.startswith(self.pack5.CM):
            return self.content(method, p[len(self.pack5.CM) + 1:], query, body)
        for prefix, table in ((self.pack5.SA + '/detectors', self.detectors), (self.pack5.ALERTING + '/monitors', self.monitors)):
            if p == prefix + '/_search':
                return 200, {'hits': {'hits': [{'_id': i, '_source': d} for i, d in table.items()]}}
            if p == prefix and method == 'POST':
                table[self._id()] = body
                return 201, {}
            if p.startswith(prefix + '/') and method == 'DELETE':
                return (200, {}) if table.pop(p.rsplit('/', 1)[1], None) else (404, {})
        if p.startswith('/_plugins/_notifications/configs'):
            return 200, {'config_list': self.channels}
        if p == '/wazuh-active-responses*/_search':
            return 200, {'hits': {'hits': [{'_source': r} for r in self.history]}}
        if p == '/wazuh-events-v5-*/_search':
            return 200, self.events.get('test' if 'aggs' not in body else 'activity') or {}
        return 200, {}

    def search(self, kind, body):
        filters = body['query']['bool']['filter']
        space = next(f['term']['space.name'] for f in filters if 'space.name' in f.get('term', {}))
        if kind == 'policies':
            return [{'_source': {'document': self.policy.get(space, {})}}]
        docs = list(self.spaces[space][kind].values())
        for f in filters:
            for field, want in f.get('match_phrase', {}).items():
                keys = field.split('.')[1:]

                def value(d):
                    for k in keys:
                        d = (d or {}).get(k)
                    return d
                docs = [d for d in docs if value(d) == want]
        return [{'_id': d['id'], 'sort': [d['id']], '_source': {'document': d, 'yaml': ''}} for d in docs]

    def content(self, method, rest, query, body):
        draft = self.spaces['draft']
        if rest == 'logtest':
            return 200, {'message': self.logtest(body)}
        if rest == 'policy/draft':
            self.policy['draft'] = body['resource']
            return 200, {}
        if rest == 'promote':
            space = query.split('=')[1] if method == 'GET' else body['space']
            to = self.SPACES[self.SPACES.index(space) + 1]
            if method == 'GET':
                changes = {}
                for kind, docs in self.spaces[space].items():
                    there = self.spaces[to][kind]
                    changes[kind] = [{'id': i} for i in set(docs) | set(there) if docs.get(i) != there.get(i)]
                return 200, {'changes': dict(changes, policy=[])}
            for kind, entries in body['changes'].items():
                for c in entries if kind != 'policy' else []:
                    doc = self.spaces[space][kind].get(c['id'])
                    if doc is None:
                        self.spaces[to][kind].pop(c['id'], None)
                    else:
                        self.spaces[to][kind][c['id']] = copy.deepcopy(doc)
            self.policy[to] = copy.deepcopy(self.policy[space])
            return 200, {}
        kind, _, rid = rest.partition('/')
        if method == 'POST':
            rid = self._id()
            draft[kind][rid] = dict(body['resource'], id=rid)
            if kind == 'integrations':
                self.policy['draft'].setdefault('integrations', []).append(rid)
            else:
                draft['integrations'][body['integration']].setdefault(kind, []).append(rid)
            return 201, {'message': rid}
        if method == 'PUT':
            for docs in (draft[kind], self.spaces['standard'][kind]):
                if rid in docs:
                    docs[rid] = dict(docs[rid], **body['resource'])
                    return 200, {}
            return 404, {'message': 'not found'}
        if method == 'DELETE':
            return (200, {}) if draft[kind].pop(rid, None) else (404, {'message': 'not found'})
        return 200, {}

    def logtest(self, body):
        return {'normalization': {'output': None}, 'detection': {'status': 'skipped'}}
