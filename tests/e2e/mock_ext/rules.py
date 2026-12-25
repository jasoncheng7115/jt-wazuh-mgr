"""What the control tests of the Rules tab need beyond mock_api.py: a larger ruleset, small CDB lists, a
stateful list deletion and log test, the content of a 5.x indexer, and answers a test can script.

POST /e2e/rules {"clear": true, "set": {"http": [...], "api": [...], "raw": [...], "indexer": [...]}}
Each scripted entry: match (regex on "METHOD path"), body (regex, optional), times (default 1), delay (s),
answer (left out: only delayed). An http answer is {"status": n, "json": ...}.
"""
import io
import json
import os
import re
import time

ODD = "<b>x</b>'\"&"
ODD_XML = "&lt;b&gt;x&lt;/b&gt;'\"&amp;"


def _rules():
    many = ''.join(
        '  <rule id="%d" level="%d">\n    <decoded_as>demo-bulk</decoded_as>\n    <description>Bulk rule number %03d.</description>\n  </rule>\n'
        % (710000 + n, n % 16, n) for n in range(260))
    return {
        '0500-bulk_rules.xml': '<group name="bulk,">\n%s</group>\n' % many,
        '0510-parents_rules.xml': '''<group name="parents,">
  <rule id="720000" level="0" noalert="1">
    <decoded_as>demo-app</decoded_as>
    <description>Demo application messages grouped.</description>
  </rule>
  <rule id="720001" level="5">
    <if_sid>720000</if_sid>
    <description>Demo login failed.</description>
    <group>demo_failed,</group>
  </rule>
  <rule id="720002" level="3">
    <if_sid>720000</if_sid>
    <description>Demo session closed.</description>
  </rule>
  <rule id="720003" level="7">
    <if_sid>720001, 720002</if_sid>
    <description>Child of two rules.</description>
  </rule>
  <rule id="720004" level="8">
    <if_group>demo_failed</if_group>
    <description>Child by group.</description>
  </rule>
  <rule level="9" id="720005">
    <if_sid>720002</if_sid>
    <description>The level stands before the ID.</description>
  </rule>
  <rule id="720006" level="4">
    <if_sid>720000</if_sid>
    <description>Built-in text of an overwritten rule.</description>
  </rule>
</group>
''',
        '0520-broken_rules.xml': '<group name="broken,">\n  <rule id="730000" level="3">\n    <description>a < b</description>\n',
    }


CUSTOM = {
    'site_odd_rules.xml': '''<group name="odd%s,">
  <rule id="740000" level="12">
    <if_sid>720000</if_sid>
    <match>needle-in-the-body</match>
    <description>Odd %s text</description>
  </rule>
  <rule id="720006" level="11" overwrite="yes">
    <if_sid>720000</if_sid>
    <description>Site text of an overwritten rule.</description>
  </rule>
  <rule id="740001" level="6">
    <if_group>demo_failed</if_group>
    <description></description>
  </rule>
</group>
''' % ("&lt;b&gt;", ODD_XML),
}


def _content5():
    """The indexer of a 5.x server: more than one page of rules, one integration that is switched off."""
    rules = [{'id': 'r%03d' % n, 'metadata': {'title': 'Demo rule %03d' % n, 'description': 'Number %d' % n},
              'level': ('low', 'medium', 'high', 'critical')[n % 4], 'sigma_id': 'sigma-%03d' % n, 'status': 'stable',
              'tags': ['jt.rule.%d' % (740000 + n)], 'logsource': {'product': 'demo'}, 'enabled': n != 3} for n in range(230)]
    rules.append({'id': 'rodd', 'metadata': {'title': 'Demo %s rule' % ODD, 'description': ODD}, 'level': 'high',
                  'sigma_id': 'sigma-odd', 'status': 'stable', 'tags': [ODD], 'logsource': {'product': ODD}})
    integ = [{'id': 'i1', 'metadata': {'title': 'demo-app', 'description': 'Demo application', 'author': 'Example'},
              'category': 'applications', 'decoders': ['d2'], 'rules': ['r000', 'r001'], 'kvdbs': ['k1'], 'enabled': True},
             {'id': 'i2', 'metadata': {'title': 'demo-off', 'description': ODD}, 'category': 'system-activity',
              'decoders': [], 'rules': [], 'kvdbs': [], 'enabled': False}]
    return rules, integ


def install(mock, web_ui):
    import requests
    from flask import jsonify, request
    from lib import pack5

    script = {'http': [], 'api': [], 'raw': [], 'indexer': []}
    seen = []

    def scripted(kind, what, body=''):
        for s in script[kind]:
            if s.get('times', 1) > 0 and re.search(s['match'], what) and re.search(s.get('body', ''), body):
                s['times'] = s.get('times', 1) - 1
                time.sleep(s.get('delay', 0))
                return s.get('answer')
        return None

    # ---- content ----
    mock.BUILTIN_RULES.update(_rules())
    mock.CUSTOM_RULES.update(CUSTOM)
    mock.DECODER_ITEMS.extend([
        ("odd'name", 'sshd', 'local_decoder.xml', 'etc/decoders', {'prematch': ODD}),
        ('demo-old', '', 'old_decoder.xml', 'ruleset/decoders', {'program_name': '^demo-old'}),
    ])
    lists = {
        'demo-small': '10.0.0.1:gateway\n10.0.0.2:printer\n"2001:db8::1":ipv6 host\nspace key:a value\nangle:%s\n' % ODD.replace('"', ''),
        'demo-paged': ''.join('host-%03d:number-%03d\n' % (n, n) for n in range(250)),
        'demo-empty': '',
        'demo-remote': 'only:elsewhere\n',
    }
    mock.CDB_LISTS.update(lists)

    def write_list(name):
        path = os.path.join(mock.WORKDIR, 'etc/lists', name)
        with io.open(path, 'w', encoding='utf-8') as fh:
            fh.write(mock.CDB_LISTS[name])

    def read_lists():
        """An entry is changed in the file itself, so the manager's answer follows the files."""
        for name in mock.CDB_LISTS:
            path = os.path.join(mock.WORKDIR, 'etc/lists', name)
            if os.path.exists(path):
                with io.open(path, encoding='utf-8') as fh:
                    mock.CDB_LISTS[name] = fh.read()
    for name in lists:
        if name != 'demo-remote':        # in the manager's answer only: this host has no copy of it
            write_list(name)
    rules5, integ5 = _content5()
    mock.DEMO5['rules'].extend(rules5)
    mock.DEMO5['integrations'].extend(integ5)
    mock.DEMO5['kvdbs'].append({'id': 'k2', 'metadata': {'title': 'demo-small5'},
                                'content': {'plain': 'one', 'colon:key': 'a:b', 'angle': ODD, 'object': {'x': 1}}})
    mock.DEMO5['decoders'].append({'id': 'd4', 'name': 'decoder/demo-off/0', 'parents': ['decoder/demo-root/0'],
                                   'metadata': {'title': 'Odd ' + ODD}, 'enabled': False})

    # ---- the Wazuh API ----
    real_request, real_raw = web_ui.WazuhAPISession.request, web_ui.WazuhAPISession.request_raw

    def api_request(self, method, endpoint, data=None, params=None):
        answer = scripted('api', method + ' ' + endpoint, json.dumps(data or params or {}))
        if answer is not None:
            return answer
        if not mock.FIVE:
            found = re.match(r'/lists/files/([^/?]+)$', endpoint)
            if method == 'DELETE' and found:
                name = found.group(1)
                if name not in mock.CDB_LISTS:
                    return mock.items([], [{'error': {'code': 1906, 'message': 'File does not exist'}, 'id': [name]}])
                del mock.CDB_LISTS[name]
                path = os.path.join(mock.WORKDIR, 'etc/lists', name)
                if os.path.exists(path):
                    os.remove(path)
                return mock.items([name])
            if endpoint == '/logtest' and method == 'PUT':
                seen.append(data)
                event = data.get('event') or ''
                out = {'predecoder': {'program_name': 'sshd'}, 'decoder': {'name': 'sshd'},
                       'data': {'srcip': '203.0.113.9', 'dstuser': ODD if 'odd-user' in event else 'root'},
                       'rule': {'id': '5760', 'level': 5, 'description': 'sshd: authentication failed.',
                                'groups': ['syslog', 'sshd', 'authentication_failed']}}
                if 'nothing-matches' in event:
                    out = {'predecoder': {}, 'decoder': {}, 'data': {}}
                return {'error': 0, 'data': {'token': data.get('token') or 'e2etoken1', 'output': out,
                                             'messages': ['WARNING: (7003): demo message'] if 'with-message' in event else []}}
            if endpoint.startswith('/logtest/sessions/') and method == 'DELETE':
                seen.append({'ended': endpoint.rsplit('/', 1)[1]})
                return {'error': 0, 'data': {'affected_items': []}}
        return real_request(self, method, endpoint, data, params)

    def api_raw(self, method, endpoint, body=None, params=None, content_type='application/octet-stream'):
        text = body.decode('utf-8', 'replace') if isinstance(body, bytes) else str(body or '')
        answer = scripted('raw', method + ' ' + endpoint, text)
        if answer is not None:
            return tuple(answer)
        if method == 'GET' and endpoint == '/lists/files/demo-remote':
            return True, mock.CDB_LISTS['demo-remote']
        if method == 'PUT' and (params or {}).get('overwrite') == 'false' and endpoint.rsplit('/', 1)[1] in mock.CDB_LISTS:
            return False, 'File could not be updated, it already exists'
        if endpoint.startswith('/decoders/files/') and not mock.FIVE:
            name = endpoint.rsplit('/', 1)[1]
            return True, mock.DECODERS.get(name) or '<decoder name="demo">\n  <prematch>%s</prematch>\n</decoder>\n<!-- %s -->\n' % (ODD_XML, name)
        return real_raw(self, method, endpoint, body, params, content_type)

    web_ui.WazuhAPISession.request = api_request
    web_ui.WazuhAPISession.request_raw = api_raw

    # ---- the indexer of a 5.x server ----
    def indexer(self, method, path, body=None, ok=(200,), **kw):
        text = json.dumps(body or {})
        answer = scripted('indexer', method + ' ' + path, text)
        if isinstance(answer, dict) and answer.get('error'):
            raise pack5.Pack5Error(answer['error'])
        if isinstance(answer, dict) and answer.get('network'):
            raise requests.exceptions.ConnectionError('refused')
        if answer is not None:
            return answer
        if path.endswith('/logtest'):
            seen.append(body)
            event = body.get('event') or ''
            if 'nobody-knows' in event:
                return {'message': {'normalization': {'output': {}}, 'detection': {'status': 'skipped'}}}
            out = {'wazuh': {'integration': {'name': 'demo-app'}}, 'source': {'ip': '203.0.113.9'},
                   'user': {'name': ODD if 'odd-user' in event else 'root'}}
            if not body.get('integration'):
                return {'message': {'normalization': {'output': out}, 'detection': {'status': 'skipped'}}}
            hit = [] if 'no-rule' in event else [{'rule': {'title': 'Demo %s rule' % ODD, 'level': 'high', 'sigma_id': 'sigma-odd',
                                                           'id': 'rodd', 'tags': ['jt.rule.740000']}, 'matched_conditions': ['sel']}]
            return {'message': {'normalization': {'output': out}, 'detection': {'status': 'success', 'matches': hit}}}
        found = re.match(r'/wazuh-threatintel-(\w+)-a/_search$', path)
        if not found:
            return {}
        docs, words, space = list(mock.DEMO5[found.group(1)]), '', ''
        for f in ((body or {}).get('query') or {}).get('bool', {}).get('filter', []):
            term = f.get('term') or {}
            space = term.get('space.name', space)
            if 'document.id' in term:
                docs = [d for d in docs if d['id'] == term['document.id']]
            if 'multi_match' in f:
                words = f['multi_match']['query'].lower()
            if 'match_phrase' in f:
                title = str(list(f['match_phrase'].values())[0]).lower()
                docs = [d for d in docs if d['metadata']['title'].lower() == title]
        if space == 'draft':
            docs = []
        elif space == 'standard':
            docs = docs[:2]
        if words:
            docs = [d for d in docs if words in json.dumps([d['metadata'], d.get('name'), d.get('sigma_id'), d.get('tags')],
                                                           ensure_ascii=False).lower().replace('\\"', '"')]
        total = len(docs)
        if body.get('search_after'):
            docs = []
        first = int(body.get('from') or 0)
        docs = docs[first:first + int(body.get('size') or 10)]
        return {'hits': {'total': {'value': total}, 'hits': [
            {'_id': d['id'], 'sort': [d['id']],
             '_source': {'document': d, 'yaml': 'name: %s\ntitle: %s\n' % (d.get('name') or d['id'], d['metadata']['title'])}}
            for d in docs]}}

    pack5.Indexer.call = indexer

    # ---- the control route ----
    real_create = web_ui.create_app

    def create_app(*a, **kw):
        app = real_create(*a, **kw)

        @app.route('/e2e/rules', methods=['POST'])
        def e2e_rules():
            body = request.get_json(silent=True) or {}
            if body.get('clear'):
                for k in script:
                    script[k] = []
                del seen[:]
            for k, rows in (body.get('set') or {}).items():
                script[k].extend(rows)
            read_lists()
            left = {k: [s['match'] for s in v if s.get('times', 1) > 0] for k, v in script.items()}
            return jsonify(ok=True, seen=seen, left=left, lists={k: v for k, v in mock.CDB_LISTS.items() if len(v) < 20000})

        @app.before_request
        def e2e_script():
            if request.path.startswith('/e2e/'):
                return None
            answer = scripted('http', request.method + ' ' + request.full_path.rstrip('?'), request.get_data(as_text=True))
            if answer is None:
                return None
            response = jsonify(answer.get('json'))
            response.status_code = answer.get('status', 200)
            return response
        return app

    web_ui.create_app = create_app
