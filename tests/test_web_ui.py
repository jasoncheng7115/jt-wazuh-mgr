#!/usr/bin/env python3
"""Test suite for the JT Wazuh Manager web UI.

Runs entirely offline: the Wazuh API layer is mocked and the ruleset directories
are faked, so no Wazuh manager is required.

    python3 -m unittest discover -s tests -v
    python3 tests/test_web_ui.py

Flask/requests must be importable. On a host without them, point PYTHONPATH at a
directory holding the wheels from offline_packages/.
"""

import builtins
import io
import json
import os
import re
import atexit
import shutil
import tempfile
import subprocess
import sys
import textwrap
import time
import unittest
from unittest import mock
from contextlib import contextmanager, redirect_stdout as _redirect_stdout

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

DATA_DIR = tempfile.mkdtemp(prefix='jt-wazuh-mgr-data-')     # never the records of this machine, or of whoever starts the tests
atexit.register(shutil.rmtree, DATA_DIR, True)
os.environ['JTWM_AI_DATA'] = DATA_DIR
import lib.web_ui as web_ui  # noqa: E402


# --------------------------------------------------------------------------
# Fixtures
# --------------------------------------------------------------------------

BUILTIN_RULES = {
    '0915-win-powershell_rules.xml': '''<group name="windows,powershell,">
  <rule id="91801" level="0">
    <if_sid>60009</if_sid>
    <field name="win.system.channel" type="pcre2">Powershell/Operational</field>
    <description>Group of Windows rules for the Powershell/Operational channel.</description>
  </rule>
  <rule id="91837" level="4">
    <if_sid>91801</if_sid>
    <field name="win.eventdata.scriptBlockText" type="pcre2">(?i)(IEX|Invoke-Expression)</field>
    <options>no_full_log</options>
    <description>Powershell executed Invoke-Expression.</description>
  </rule>
</group>
''',
    # Mirrors a real defect: Wazuh 4.14.7 ships a rule file whose pcre2 regex
    # contains \\< and \\>, which ElementTree refuses to parse.
    'malformed_rules.xml': '''<group name="broken,">
  <rule id="91003" level="12">
    <regex type="pcre2">Set-.+Url.+\\<\\w+.*\\>.*?VirtualDirectory</regex>
    <description>MS Exchange proxylogon exploitation.</description>
  </rule>
</group>
''',
}

CUSTOM_RULES = {
    'local_rules.xml': '''<group name="local,">
  <rule id="100500" level="10">
    <decoded_as>json</decoded_as>
    <field name="alert.signature">sqlmap</field>
    <description>Custom SQL injection tool detected.</description>
  </rule>
</group>
''',
}

BUILTIN_DIR = '/var/ossec/ruleset/rules/'
CUSTOM_DIR = '/var/ossec/etc/rules/'


@contextmanager
def fake_ruleset(builtin=None, custom=None):
    """Serve a synthetic ruleset from the two hard-coded rule directories."""
    builtin = BUILTIN_RULES if builtin is None else builtin
    custom = CUSTOM_RULES if custom is None else custom
    real_open, real_listdir, real_isdir = builtins.open, os.listdir, os.path.isdir

    def fake_open(path, *a, **kw):
        p, base = str(path), os.path.basename(str(path))
        if p.startswith(BUILTIN_DIR) and base in builtin:
            return io.StringIO(builtin[base])
        if p.startswith(CUSTOM_DIR) and base in custom:
            return io.StringIO(custom[base])
        return real_open(path, *a, **kw)

    def fake_listdir(path):
        p = str(path)
        if p == BUILTIN_DIR:
            return list(builtin)
        if p == CUSTOM_DIR:
            return list(custom)
        return real_listdir(path)

    def fake_isdir(path):
        return True if str(path) in (BUILTIN_DIR, CUSTOM_DIR) else real_isdir(path)

    builtins.open, os.listdir, os.path.isdir = fake_open, fake_listdir, fake_isdir
    try:
        yield
    finally:
        builtins.open, os.listdir, os.path.isdir = real_open, real_listdir, real_isdir


class WebUITestCase(unittest.TestCase):
    """Base: an app whose Wazuh API calls are mocked and whose session is logged in."""

    api_reply = {
        'error': 0,
        'data': {'affected_items': [
            {'id': '001', 'name': 'agent-1', 'ip': '10.0.0.1', 'status': 'active',
             'os': {'name': 'Ubuntu', 'version': '22.04'}, 'version': 'Wazuh v4.14.7',
             'group': ['default'], 'node_name': 'node01', 'group_config_status': 'synced'},
        ], 'total_affected_items': 1},
    }

    def setUp(self):
        self.api_calls = []

        def fake_request(_self, method, endpoint, data=None, params=None):
            self.api_calls.append((method, endpoint, params))
            return self.api_reply

        self._real_request = web_ui.WazuhAPISession.request
        web_ui.WazuhAPISession.request = fake_request

        self.app = web_ui.create_app()
        self.app.config['TESTING'] = True
        self.client = self.app.test_client()
        with self.client.session_transaction() as sess:
            sess['api_session'] = {
                'host': 'localhost', 'port': 55000, 'username': 'tester',
                'token': 'fake-token', 'session_exp': int(time.time()) + 3600,
            }

    def tearDown(self):
        web_ui.WazuhAPISession.request = self._real_request


# --------------------------------------------------------------------------
# Authentication
# --------------------------------------------------------------------------

class TestAuthentication(WebUITestCase):

    def test_endpoints_require_login(self):
        anon = web_ui.create_app().test_client()
        for method, path in [('get', '/api/agents'), ('get', '/api/groups'),
                             ('get', '/api/nodes'), ('get', '/api/rules'),
                             ('get', '/api/rules/search?q=x'), ('get', '/api/users'),
                             ('post', '/api/agents/restart'), ('delete', '/api/agents')]:
            with self.subTest(path=path):
                self.assertEqual(getattr(anon, method)(path).status_code, 401)

    def test_expired_session_is_rejected(self):
        with self.client.session_transaction() as sess:
            # replace the whole dict: Flask does not notice nested mutations
            sess['api_session'] = dict(sess['api_session'], session_exp=int(time.time()) - 1)
        resp = self.client.get('/api/agents')
        self.assertEqual(resp.status_code, 401)
        self.assertTrue(resp.get_json().get('session_expired'))

    def test_login_page_renders(self):
        self.assertEqual(web_ui.create_app().test_client().get('/login').status_code, 200)


# --------------------------------------------------------------------------
# Security headers, CSRF, supply chain
# --------------------------------------------------------------------------

class TestSecurityHardening(WebUITestCase):

    def test_security_headers_are_set(self):
        resp = self.client.get('/login')
        expected = {
            'X-Content-Type-Options': 'nosniff',
            'X-Frame-Options': 'DENY',
            'Referrer-Policy': 'no-referrer',
            'Cross-Origin-Opener-Policy': 'same-origin',
            'Cross-Origin-Resource-Policy': 'same-origin',
        }
        for header, value in expected.items():
            with self.subTest(header=header):
                self.assertEqual(resp.headers.get(header), value)
        self.assertIn('Permissions-Policy', resp.headers)

    def test_csp_locks_down_the_page(self):
        csp = self.client.get('/login').headers.get('Content-Security-Policy', '')
        for directive in ["default-src 'self'", "object-src 'none'",
                          "frame-ancestors 'none'", "form-action 'self'",
                          "connect-src 'self'", "base-uri 'self'"]:
            with self.subTest(directive=directive):
                self.assertIn(directive, csp)

    def test_no_response_header_leaks_the_wsgi_version(self):
        headers = self.client.get('/login').headers
        self.assertNotIn('Werkzeug', str(headers))
        self.assertNotIn('Python/3', str(headers))

    def test_wsgi_handler_version_is_overridden(self):
        """werkzeug writes its own Server header below Flask; after_request
        cannot reach it, so the handler class must be patched."""
        self.assertTrue(web_ui.harden_wsgi_server())
        from werkzeug.serving import WSGIRequestHandler
        self.assertEqual(WSGIRequestHandler.server_version, 'jt-wazuh-mgr')
        self.assertEqual(WSGIRequestHandler.sys_version, '')
        self.assertNotIn('Werkzeug', WSGIRequestHandler.server_version)

    def test_login_form_carries_a_csrf_token(self):
        # a signed-in browser is sent back to the app (1.57.2), so ask as a new visitor
        body = web_ui.create_app().test_client().get('/login').get_data(as_text=True)
        self.assertIn('name="csrf_token"', body)
        self.assertNotIn('name="csrf_token" value=""', body)

    def test_login_post_without_a_csrf_token_is_rejected(self):
        client = web_ui.create_app().test_client()
        client.get('/login')
        resp = client.post('/login', data={'username': 'x', 'password': 'y',
                                           'host': 'localhost', 'port': '55000'})
        self.assertEqual(resp.status_code, 400)

    def test_login_post_with_a_wrong_csrf_token_is_rejected(self):
        client = web_ui.create_app().test_client()
        client.get('/login')
        resp = client.post('/login', data={'csrf_token': 'not-the-token', 'username': 'x',
                                           'password': 'y', 'host': 'localhost', 'port': '55000'})
        self.assertEqual(resp.status_code, 400)

    def test_login_does_not_reflect_unescaped_input(self):
        """host/port/username are echoed back into value="" attributes."""
        client = web_ui.create_app().test_client()      # not signed in: the form is shown
        body = client.get('/login').get_data(as_text=True)
        token = re.search(r'name="csrf_token" value="([^"]*)"', body).group(1)
        payload = '"><script>alert(1)</script><x y="'
        resp = client.post('/login', data={
            'csrf_token': token, 'username': payload, 'host': payload,
            'port': payload, 'password': 'x'})
        body = resp.get_data(as_text=True)
        self.assertNotIn('<script>alert(1)</script>', body)
        self.assertIn('&lt;script&gt;', body)

    def test_page_uses_nothing_the_csp_would_block(self):
        tpl = web_ui.HTML_TEMPLATE
        for pattern, what in [(r'\beval\(', 'eval()'), (r'new Function\(', 'new Function()'),
                              (r'href="javascript:', 'javascript: URI'),
                              (r'new Worker\(', 'Worker'), (r'new WebSocket\(', 'WebSocket')]:
            with self.subTest(what=what):
                self.assertEqual(re.findall(pattern, tpl), [],
                                 '%s is blocked by the CSP' % what)
        remote = {u for u in re.findall(r'(?:src|href)="(https?://[^"]+)"', tpl)
                  if u.endswith(('.js', '.css'))}
        for url in remote:
            with self.subTest(url=url):
                self.assertTrue(url.startswith('https://cdnjs.cloudflare.com/'),
                                'CSP only allows cdnjs for scripts/styles')

    def test_session_cookie_flags(self):
        app = web_ui.create_app()
        self.assertTrue(app.config['SESSION_COOKIE_HTTPONLY'])
        self.assertEqual(app.config['SESSION_COOKIE_SAMESITE'], 'Lax')
        # Not Flask's default name, which any other app on the host may use too
        self.assertNotEqual(app.config['SESSION_COOKIE_NAME'], 'session')

    def test_third_party_scripts_pin_a_subresource_integrity_hash(self):
        """A CDN asset without SRI is an unverified dependency in a privileged UI."""
        tags = re.findall(r'<(?:script|link)[^>]*(?:src|href)="(https?://[^"]+)"[^>]*>',
                          web_ui.HTML_TEMPLATE)
        remote_assets = [t for t in tags if t.endswith(('.js', '.css'))]
        self.assertTrue(remote_assets, 'expected the CodeMirror assets to be present')
        for tag_match in re.finditer(r'<(?:script|link)[^>]*(https?://[^"]+\.(?:js|css))[^>]*>',
                                     web_ui.HTML_TEMPLATE):
            with self.subTest(asset=tag_match.group(1)):
                self.assertIn('integrity="sha384-', tag_match.group(0))
                self.assertIn('crossorigin="anonymous"', tag_match.group(0))


# --------------------------------------------------------------------------
# Request body handling  (regression: werkzeug BadRequest surfaced as 500)
# --------------------------------------------------------------------------

class TestTransportSecurity(unittest.TestCase):
    """HTTPS as it is actually started: --ssl-auto, explicit files, or the
    Wazuh dashboard's certificate. The session cookie carries the Wazuh API
    token, and a browser sends a cookie to every port of the host it came from."""

    def setUp(self):
        import shutil
        import tempfile
        if not shutil.which('openssl'):
            self.skipTest('openssl not available')
        self.tmp = tempfile.mkdtemp(prefix='jtwm-tls-')
        self.addCleanup(shutil.rmtree, self.tmp, True)
        for var in ('WEB_SSL_CERT', 'WEB_SSL_KEY', 'WEB_SSL_AUTO'):
            if var in os.environ:
                self.addCleanup(os.environ.__setitem__, var, os.environ.pop(var))

    def _pair(self, name, san=True):
        cert, key = os.path.join(self.tmp, name + '.pem'), os.path.join(self.tmp, name + '-key.pem')
        cmd = ['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '2',
               '-keyout', key, '-out', cert, '-subj', '/CN=test']
        if san:
            cmd += ['-addext', 'subjectAltName=IP:127.0.0.1']
        subprocess.run(cmd, check=True, capture_output=True)
        return cert, key

    def _conf(self, body):
        path = os.path.join(self.tmp, 'opensearch_dashboards.yml')
        with open(path, 'w') as fh:
            fh.write(body)
        return path

    def _started(self, **kwargs):
        """run_web_server up to the point of listening: the app and its TLS files."""
        seen = {}

        def fake_run(app_self, **kw):
            seen['app'], seen['ssl_context'] = app_self, kw.get('ssl_context')
        from flask import Flask
        original = Flask.run
        Flask.run = fake_run
        try:
            with open(os.devnull, 'w') as quiet, _redirect_stdout(quiet):
                web_ui.run_web_server(**kwargs)
        finally:
            Flask.run = original
        return seen

    def test_cookie_over_https_is_secure_and_host_only(self):
        app = web_ui.create_app()
        web_ui.configure_session_cookie(app, tls=True)
        header = app.test_client().get('/login', base_url='https://localhost').headers.get('Set-Cookie', '')
        self.assertTrue(header.startswith('__Host-jtwm_session='), header)
        self.assertIn('Secure', header)
        self.assertIn('Path=/', header)
        self.assertNotIn('Domain=', header)

    def test_cookie_over_plain_http_is_not_prefixed(self):
        header = web_ui.create_app().test_client().get('/login').headers.get('Set-Cookie', '')
        self.assertTrue(header.startswith('jtwm_session='), header)
        self.assertNotIn('Secure', header)

    def test_serving_https_from_certificate_files_makes_the_cookie_secure(self):
        """Regression: only WEB_SSL_CERT in the environment used to set Secure,
        so the service as installed (--ssl-auto) sent the token-bearing cookie
        to every port of the host, plain HTTP included."""
        cert, key = self._pair('given')
        seen = self._started(ssl_cert=cert, ssl_key=key)
        self.assertEqual(seen['ssl_context'], (cert, key))
        self.assertTrue(seen['app'].config['SESSION_COOKIE_SECURE'])
        self.assertEqual(seen['app'].config['SESSION_COOKIE_NAME'], '__Host-jtwm_session')

    def test_ssl_auto_serves_the_dashboard_certificate(self):
        cert, key = self._pair('dashboard')
        conf = self._conf('server.ssl.enabled: true\nserver.ssl.key: "%s"\nserver.ssl.certificate: "%s"\n' % (key, cert))
        original = web_ui.DASHBOARD_CONF
        web_ui.DASHBOARD_CONF = conf
        try:
            seen = self._started(ssl_auto=True)
        finally:
            web_ui.DASHBOARD_CONF = original
        self.assertEqual(seen['ssl_context'], (cert, key))
        self.assertTrue(seen['app'].config['SESSION_COOKIE_SECURE'])

    def test_dashboard_certificate_is_read_from_either_yaml_spelling(self):
        cert, key = self._pair('dashboard')
        dotted = self._conf('server.ssl.key: %s\nserver.ssl.certificate: %s\n' % (key, cert))
        self.assertEqual(web_ui._dashboard_certificate(dotted), (cert, key))
        nested = self._conf('server:\n  ssl:\n    key: %s\n    certificate: %s\n' % (key, cert))
        self.assertEqual(web_ui._dashboard_certificate(nested), (cert, key))

    def test_dashboard_certificate_that_would_break_startup_is_not_used(self):
        cert, _ = self._pair('one')
        _, other_key = self._pair('two')
        cases = {
            'missing configuration': os.path.join(self.tmp, 'absent.yml'),
            'key of another certificate': self._conf('server.ssl.key: %s\nserver.ssl.certificate: %s\n' % (other_key, cert)),
            'relative paths': self._conf('server.ssl.key: k.pem\nserver.ssl.certificate: c.pem\n'),
            'not a mapping': self._conf('- just\n- a list\n'),
        }
        for label, conf in cases.items():
            with self.subTest(label):
                self.assertIsNone(web_ui._dashboard_certificate(conf))

    def test_generated_certificate_names_the_host(self):
        """Browsers check subjectAltName and ignore the CN; the certificates made
        before 1.11.3 had none and failed the name check even once accepted."""
        cert, key = os.path.join(self.tmp, 'auto.pem'), os.path.join(self.tmp, 'auto-key.pem')
        with open(os.devnull, 'w') as quiet, _redirect_stdout(quiet):
            self.assertTrue(web_ui._generate_ssl_cert(cert, key, days=1))
        self.assertTrue(web_ui._cert_has_san(cert))
        self.assertEqual(os.stat(key).st_mode & 0o077, 0)
        self.assertFalse(web_ui._cert_has_san(self._pair('old', san=False)[0]))


class TestRequestBodyHandling(WebUITestCase):

    def test_missing_body_never_returns_500(self):
        for method, path in [('delete', '/api/groups/testgrp'), ('delete', '/api/agents'),
                             ('post', '/api/groups'), ('post', '/api/agents/restart'),
                             ('post', '/api/agents/reconnect'), ('post', '/api/agents/upgrade'),
                             ('post', '/api/groups/rename'), ('post', '/api/users')]:
            with self.subTest(path=path):
                self.assertNotEqual(getattr(self.client, method)(path).status_code, 500)

    def test_non_json_content_type_is_tolerated(self):
        resp = self.client.delete('/api/groups/testgrp', data='', content_type='text/plain')
        self.assertEqual(resp.status_code, 200)

    def test_malformed_json_is_tolerated(self):
        resp = self.client.delete('/api/groups/testgrp', data='{oops',
                                  content_type='application/json')
        self.assertEqual(resp.status_code, 200)


# --------------------------------------------------------------------------
# Input validation
# --------------------------------------------------------------------------

class TestInputValidation(WebUITestCase):

    BULK = [('delete', '/api/agents'), ('post', '/api/agents/restart'),
            ('post', '/api/agents/reconnect'), ('post', '/api/agents/upgrade')]

    def test_bulk_actions_require_agent_ids(self):
        for method, path in self.BULK:
            for payload in (None, {}, {'agent_ids': []}, {'agent_ids': '001'}):
                with self.subTest(path=path, payload=payload):
                    kw = {} if payload is None else {'json': payload}
                    self.assertEqual(getattr(self.client, method)(path, **kw).status_code, 400)
        self.assertEqual(self.api_calls, [], 'a rejected request must not reach the Wazuh API')

    def test_bulk_actions_reject_malformed_agent_ids(self):
        for bad in ['../../etc/passwd', '1; rm -rf /', 'abc', '', '1234567', '$(id)']:
            with self.subTest(agent_id=bad):
                resp = self.client.post('/api/agents/restart', json={'agent_ids': [bad]})
                self.assertEqual(resp.status_code, 400)
        self.assertEqual(self.api_calls, [])

    def test_valid_agent_ids_are_accepted(self):
        resp = self.client.post('/api/agents/restart', json={'agent_ids': ['001', '002']})
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(self.api_calls[0][:2], ('PUT', '/agents/restart'))

    def test_group_creation_validates_the_name(self):
        for payload, code in [({}, 400), ({'name': ''}, 400), ({'name': 'bad;name'}, 400),
                              ({'name': '../escape'}, 400), ({'name': 'web_servers'}, 200)]:
            with self.subTest(payload=payload):
                self.assertEqual(self.client.post('/api/groups', json=payload).status_code, code)

    def test_group_deletion_validates_the_name(self):
        self.assertEqual(self.client.delete('/api/groups/bad;name').status_code, 400)

    def test_validator_helpers(self):
        self.assertTrue(web_ui.validate_agent_id('001'))
        self.assertFalse(web_ui.validate_agent_id('1;id'))
        self.assertTrue(web_ui.validate_group_name('web-servers.1'))
        self.assertFalse(web_ui.validate_group_name('a/b'))
        self.assertTrue(web_ui.validate_path('/var/ossec/etc/ossec.conf'))
        self.assertFalse(web_ui.validate_path('/var/ossec/etc/../../etc/shadow'))
        self.assertFalse(web_ui.validate_path('/etc/passwd'))
        self.assertFalse(web_ui.validate_path('/var/ossec/etc/x;id'))


# --------------------------------------------------------------------------
# Rules: listing, parse errors, hierarchy
# --------------------------------------------------------------------------

class TestRules(WebUITestCase):

    def test_rules_list_reports_unparseable_files(self):
        with fake_ruleset():
            data = self.client.get('/api/rules').get_json()
        self.assertEqual(data['total'], 3, 'rules from the readable files must still load')
        self.assertEqual([e['file'] for e in data['parse_errors']], ['malformed_rules.xml'])
        self.assertIn('not well-formed', data['parse_errors'][0]['error'])

    def test_rules_list_has_no_parse_errors_for_a_clean_ruleset(self):
        with fake_ruleset(builtin={'ok.xml': BUILTIN_RULES['0915-win-powershell_rules.xml']}):
            data = self.client.get('/api/rules').get_json()
        self.assertEqual(data['parse_errors'], [])

    def test_hierarchy_search_by_file_name(self):
        """A non-numeric query is a file name fragment, not a bad rule ID.

        Reviewing a pack means asking what a file contains, which the rule-ID
        lookup cannot answer.
        """
        with fake_ruleset():
            resp = self.client.get('/api/rules/hierarchy?rule_id=local_rules')
        data = resp.get_json()
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(data['mode'], 'file')
        self.assertEqual(data['matched_files'], ['local_rules.xml'])
        self.assertEqual(data['hierarchy'][0]['id'], 'local_rules.xml')
        self.assertTrue(data['hierarchy'][0]['is_file'])
        self.assertIn('100500', data['all_rules'])

    def test_hierarchy_file_search_accepts_the_extension_and_ignores_case(self):
        for query in ('local_rules.xml', 'LOCAL_RULES', 'cal_rul'):
            with self.subTest(query=query):
                with fake_ruleset():
                    data = self.client.get(
                        '/api/rules/hierarchy?rule_id=' + query).get_json()
                self.assertEqual(data.get('matched_files'), ['local_rules.xml'])

    def test_hierarchy_file_search_nests_children_under_their_parent(self):
        rules = ('<group name="t,">'
                 '<rule id="700100" level="0"><description>base</description></rule>'
                 '<rule id="700101" level="5"><if_sid>700100</if_sid>'
                 '<description>child</description></rule></group>')
        with fake_ruleset(builtin={}, custom={'nest_rules.xml': rules}):
            data = self.client.get('/api/rules/hierarchy?rule_id=nest').get_json()
        file_node = data['hierarchy'][0]
        self.assertEqual([r['id'] for r in file_node['children']], ['700100'])
        self.assertEqual([r['id'] for r in file_node['children'][0]['children']], ['700101'])

    def test_hierarchy_file_search_rejects_path_like_input(self):
        for bad in ('../../etc/passwd', 'a/b', 'x' * 65, 'rule;name'):
            with self.subTest(query=bad):
                with fake_ruleset():
                    resp = self.client.get(
                        '/api/rules/hierarchy?rule_id=' + bad)
                self.assertEqual(resp.status_code, 400)

    def test_hierarchy_file_search_reports_no_match(self):
        with fake_ruleset():
            resp = self.client.get('/api/rules/hierarchy?rule_id=no-such-file')
        self.assertEqual(resp.status_code, 404)
        self.assertIn('No rule file matches', resp.get_json()['error'])

    def test_hierarchy_resolves_parent_and_child(self):
        with fake_ruleset():
            resp = self.client.get('/api/rules/hierarchy?rule_id=91801')
        data = resp.get_json()
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(data['hierarchy'][0]['id'], '91801')
        self.assertEqual(data['hierarchy'][0]['children'][0]['id'], '91837')

    def test_hierarchy_rejects_bad_input(self):
        self.assertEqual(self.client.get('/api/rules/hierarchy').status_code, 400)
        with fake_ruleset():
            # A plain word is now a file-name query, so it is valid input that
            # simply matches nothing -- 404, not 400. Only input that could not
            # be a file name at all is refused outright.
            self.assertEqual(
                self.client.get('/api/rules/hierarchy?rule_id=abc').status_code, 404)
            self.assertEqual(
                self.client.get('/api/rules/hierarchy?rule_id=a/b').status_code, 400)
            self.assertEqual(self.client.get('/api/rules/hierarchy?rule_id=999999').status_code, 404)

    def test_deep_chain_does_not_exhaust_the_stack(self):
        """Regression: find_children() used to recurse without a depth limit."""
        depth = sys.getrecursionlimit() * 2
        rules = ['<group name="deep,">']
        for i in range(depth):
            parent = '<if_sid>%d</if_sid>' % (i - 1) if i else ''
            rules.append('<rule id="%d" level="1">%s<description>r%d</description></rule>'
                         % (i, parent, i))
        rules.append('</group>')
        with fake_ruleset(builtin={'deep.xml': '\n'.join(rules)}, custom={}):
            resp = self.client.get('/api/rules/hierarchy?rule_id=0')
        self.assertEqual(resp.status_code, 200, 'a long if_sid chain must not raise RecursionError')


# --------------------------------------------------------------------------
# Rules: full-content keyword search
# --------------------------------------------------------------------------

class TestRuleContentSearch(WebUITestCase):

    def search(self, query):
        with fake_ruleset():
            resp = self.client.get('/api/rules/search?' + query)
        return resp, resp.get_json()

    def test_matches_text_outside_the_description(self):
        _, data = self.search('q=scriptBlockText')
        self.assertEqual(data['total'], 1)
        self.assertEqual(data['rules'][0]['id'], '91837')
        self.assertIn('scriptBlockText', data['rules'][0]['snippet'])
        self.assertEqual(data['rules'][0]['matched'], ['scriptblocktext'])

    def test_multiple_keywords_default_to_and(self):
        self.assertEqual(self.search('q=powershell+invoke-expression')[1]['total'], 1)
        self.assertEqual(self.search('q=powershell+sqlmap')[1]['total'], 0)

    def test_match_any_returns_the_union(self):
        _, data = self.search('q=powershell+sqlmap&match=any')
        self.assertEqual(data['match'], 'any')
        self.assertEqual(data['total'], 3)

    def test_search_is_case_insensitive(self):
        _, data = self.search('q=SQLMAP')
        self.assertEqual(data['total'], 1)
        self.assertTrue(data['rules'][0]['is_custom'])

    def test_finds_rules_the_xml_parser_cannot_read(self):
        """Content search greps raw text, so it sees rules missing from /api/rules."""
        _, data = self.search('q=proxylogon')
        self.assertEqual(data['total'], 1)
        self.assertEqual(data['rules'][0]['file'], 'malformed_rules.xml')

    def test_rejects_empty_or_oversized_queries(self):
        self.assertEqual(self.search('q=')[0].status_code, 400)
        self.assertEqual(self.search('')[0].status_code, 400)
        self.assertEqual(self.search('q=' + 'x' * 600)[0].status_code, 400)

    def test_keyword_count_is_capped(self):
        _, data = self.search('q=' + '+'.join('k%d' % i for i in range(40)) + '&match=any')
        self.assertEqual(len(data['keywords']), 10)

    def test_query_is_never_used_as_a_path(self):
        """The keywords must not influence which files are read."""
        _, data = self.search('q=' + '../../../../etc/passwd')
        self.assertEqual(data['total'], 0)
        self.assertNotIn('error', data)


# --------------------------------------------------------------------------
# Config safety, custom WPK upgrade, agent runtime config
# --------------------------------------------------------------------------

class TestConfigSafety(WebUITestCase):

    def setUp(self):
        super().setUp()
        self.seen = []
        outer = self

        def fake_request(_self, method, endpoint, data=None, params=None):
            outer.seen.append((method, endpoint, params))
            if endpoint == '/cluster/local/info':
                return {'error': 0, 'data': {'affected_items': [{'node': 'master-node'}]}}
            if endpoint.endswith('/configuration/validation'):
                return {'error': 0, 'data': {'affected_items': [{'status': 'OK'}],
                                             'failed_items': []}}
            return {'error': 0, 'data': {'affected_items': ['master-node'], 'failed_items': []}}

        web_ui.WazuhAPISession.request = fake_request

    def test_validation_targets_the_right_endpoint(self):
        # /cluster/configuration/validation?nodes_list= is in 4.14 and 5.0; the per-node path
        # /cluster/{node}/configuration/validation never existed (a worker always failed)
        self.assertTrue(self.client.get('/api/nodes/master-node/config/validate').get_json()['valid'])
        self.assertIn(('GET', '/cluster/configuration/validation', {'nodes_list': 'master-node'}), self.seen)
        self.seen.clear()
        self.client.get('/api/nodes/worker-1/config/validate')
        self.assertIn(('GET', '/cluster/configuration/validation', {'nodes_list': 'worker-1'}), self.seen)
        self.assertFalse(any('/cluster/worker-1/configuration' in e for _, e, _ in self.seen))

    def test_validation_falls_back_on_a_4x_manager_without_cluster(self):
        def nocluster(_self, method, endpoint, data=None, params=None):
            self.seen.append((method, endpoint, params))
            if endpoint.startswith('/cluster/'):
                return {'error': 3013, 'data': {}}
            return {'error': 0, 'data': {'affected_items': [{'status': 'OK'}], 'failed_items': []}}
        web_ui.WazuhAPISession.request = nocluster
        self.assertTrue(self.client.get('/api/nodes/master-node/config/validate').get_json()['valid'])
        self.assertIn(('GET', '/manager/configuration/validation', None), self.seen)

    def test_validation_reports_failures(self):
        def failing(_self, method, endpoint, data=None, params=None):
            if endpoint == '/cluster/local/info':
                return {'error': 0, 'data': {'affected_items': [{'node': 'master-node'}]}}
            return {'error': 0, 'data': {'affected_items': [],
                                         'failed_items': [{'error': {'message': 'bad XML at line 3'}}]}}
        web_ui.WazuhAPISession.request = failing
        data = self.client.get('/api/nodes/master-node/config/validate').get_json()
        self.assertFalse(data['valid'])
        self.assertIn('bad XML at line 3', data['details'])

    def test_ruleset_reload_targets_the_right_node(self):
        self.assertEqual(self.client.put('/api/nodes/master-node/reload-ruleset').status_code, 200)
        self.assertIn(('PUT', '/manager/analysisd/reload', None), self.seen)
        self.seen.clear()
        self.client.put('/api/nodes/worker-1/reload-ruleset')
        self.assertIn(('PUT', '/cluster/analysisd/reload', {'nodes_list': 'worker-1'}), self.seen)

    def test_node_endpoints_validate_the_node_name(self):
        self.assertEqual(self.client.get('/api/nodes/bad;name/config/validate').status_code, 400)
        self.assertEqual(self.client.put('/api/nodes/bad;name/reload-ruleset').status_code, 400)


class TestCustomWpkUpgrade(WebUITestCase):

    api_reply = {'error': 0, 'data': {'affected_items': ['001'], 'failed_items': []}}

    def upgrade(self, **payload):
        return self.client.post('/api/agents/upgrade-custom', json=payload)

    def test_queues_an_upgrade_from_a_local_wpk(self):
        resp = self.upgrade(agent_ids=['001'], file_path='wazuh_agent_v4.14.7_linux_amd64.deb.wpk')
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.get_json()['success_count'], 1)
        (method, endpoint, params), = [c for c in self.api_calls if c[0] != 'GET']
        self.assertEqual((method, endpoint), ('PUT', '/agents/upgrade_custom'))
        # 4.14.10 refuses 'var/upgrade/x.wpk' ("is not a 'wpk_path'"): it takes a full path only
        self.assertEqual(params['file_path'],
                         '/var/ossec/var/upgrade/wazuh_agent_v4.14.7_linux_amd64.deb.wpk')

    def test_rejects_anything_that_is_not_a_wpk_name(self):
        for bad in ['', 'x.sh', '/var/ossec/etc/ossec.conf', 'a b.wpk', '.wpk']:
            with self.subTest(file_path=bad):
                self.assertEqual(self.upgrade(agent_ids=['001'], file_path=bad).status_code, 400)

    def test_path_is_rebuilt_so_traversal_cannot_escape(self):
        resp = self.upgrade(agent_ids=['001'], file_path='../../../../etc/evil.wpk')
        self.assertEqual(resp.status_code, 200)
        self.assertEqual([c[2]['file_path'] for c in self.api_calls if c[0] != 'GET'], ['/var/ossec/var/upgrade/evil.wpk'])

    def test_still_validates_agent_ids(self):
        self.assertEqual(self.upgrade(file_path='a.wpk').status_code, 400)
        self.assertEqual(self.upgrade(agent_ids=['1;id'], file_path='a.wpk').status_code, 400)


class TestAgentRuntimeConfig(WebUITestCase):

    api_reply = {'error': 0, 'data': {'client': {'server': [{'address': '10.0.0.1'}]}}}

    def test_reads_the_running_config(self):
        resp = self.client.get('/api/agents/001/runtime-config?component=agent&configuration=client')
        self.assertEqual(resp.status_code, 200)
        self.assertIn('client', resp.get_json()['config'])
        self.assertEqual(self.api_calls[0][1], '/agents/001/config/agent/client')

    def test_rejects_injected_component_or_configuration(self):
        for query in ['component=../etc', 'configuration=../../x', 'component=A" ',
                      'component=' + 'a' * 40]:
            with self.subTest(query=query):
                self.assertEqual(
                    self.client.get('/api/agents/001/runtime-config?' + query).status_code, 400)

    def test_a_refusal_shows_its_reason_not_its_number(self):
        web_ui.WazuhAPISession.request = lambda *a, **k: {
            'title': 'Bad Request', 'detail': 'Action only available for active agents', 'error': 1740}
        for path in ('/api/agents/001/runtime-config', '/api/agents/001/key', '/api/agents/001', '/api/agents/upgrade-result'):
            with self.subTest(path=path):
                resp = self.client.get(path)
                self.assertGreaterEqual(resp.status_code, 400)
                self.assertEqual(resp.get_json()['error'], 'Action only available for active agents')

    def test_upgrade_results_of_some_agents_are_kept(self):
        # the agents without a task are refused one by one, and "error" is 2
        web_ui.WazuhAPISession.request = lambda *a, **k: {'error': 2, 'data': {
            'affected_items': [{'agent': '001', 'task_id': 3, 'status': 'Updated'}],
            'failed_items': [{'error': {'code': 1813, 'message': 'No task in DB'}, 'id': ['002']}]}}
        data = self.client.get('/api/agents/upgrade-result?agent_ids=001,002').get_json()
        self.assertEqual([(r['agent_id'], r['status']) for r in data['results']], [('001', 'Updated')])

    def test_agent_key_requires_a_valid_id(self):
        self.assertEqual(self.client.get('/api/agents/abc/key').status_code, 400)


# --------------------------------------------------------------------------
# Logtest, decoders, CDB lists
# --------------------------------------------------------------------------

class TestLogtest(WebUITestCase):

    api_reply = {'error': 0, 'data': {
        'token': 'abc123',
        'messages': ['INFO: Session initialized'],
        'output': {'rule': {'id': '5715', 'level': 3, 'description': 'sshd auth success'},
                   'decoder': {'name': 'sshd'}}}}

    def test_reports_the_matching_rule(self):
        resp = self.client.post('/api/logtest', json={'event': 'sshd: Accepted password',
                                                      'log_format': 'syslog'})
        data = resp.get_json()
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(data['output']['rule']['id'], '5715')
        self.assertTrue(data['alert'])
        self.assertEqual(data['token'], 'abc123')

    def test_rejects_bad_input(self):
        for payload, why in [({}, 'no event'), ({'event': '   '}, 'blank event'),
                             ({'event': 'x', 'log_format': 'made-up'}, 'unknown format'),
                             ({'event': 'x', 'token': '../etc'}, 'bad token'),
                             ({'event': 'x' * 20001}, 'oversized')]:
            with self.subTest(why=why):
                self.assertEqual(self.client.post('/api/logtest', json=payload).status_code, 400)

    def test_session_token_is_validated_on_delete(self):
        self.assertEqual(self.client.delete('/api/logtest/session/abc123').status_code, 200)
        self.assertEqual(self.client.delete('/api/logtest/session/bad-token').status_code, 400)


class TestDecoders(WebUITestCase):

    api_reply = {'error': 0, 'data': {'affected_items': [
        {'name': 'sshd', 'filename': '0095-sshd_decoders.xml', 'relative_dirname': 'ruleset/decoders'},
        {'name': 'mine', 'filename': 'local_decoder.xml', 'relative_dirname': 'etc/decoders'},
    ], 'total_affected_items': 2}}

    def test_flags_custom_decoders_by_relative_path(self):
        decoders = self.client.get('/api/decoders').get_json()['decoders']
        self.assertFalse(decoders[0]['is_custom'])
        self.assertTrue(decoders[1]['is_custom'])

    def test_search_is_forwarded(self):
        self.client.get('/api/decoders?search=sshd')
        self.assertEqual(self.api_calls[0][2].get('search'), 'sshd')

    def test_file_name_is_restricted(self):
        for bad in ['../../etc/passwd', 'x.sh', '', 'a/b.xml']:
            with self.subTest(filename=bad):
                self.assertEqual(
                    self.client.get('/api/decoders/file?filename=' + bad).status_code, 400)


class TestRulesetApiFailures(WebUITestCase):
    """A failed API call used to show up as an empty table ("no CDB lists")."""

    api_reply = {'error': 'Read timed out. (read timeout=60)'}

    def test_cdb_list_failure_is_reported(self):
        resp = self.client.get('/api/lists')
        self.assertEqual(resp.status_code, 502)
        self.assertIn('timed out', resp.get_json()['error'])

    def test_decoder_failure_is_reported(self):
        resp = self.client.get('/api/decoders')
        self.assertEqual(resp.status_code, 502)
        self.assertIn('timed out', resp.get_json()['error'])


class TestCdbLists(WebUITestCase):

    api_reply = {'error': 0, 'data': {
        'affected_items': [{'filename': 'blacklist', 'relative_dirname': 'etc/lists'}],
        'failed_items': []}}

    def setUp(self):
        super().setUp()
        self.raw_calls = []
        outer = self

        def fake_raw(_self, method, endpoint, body=None, params=None,
                     content_type='application/octet-stream'):
            outer.raw_calls.append((method, endpoint, body, params))
            return (True, 'key1:value1\n') if method == 'GET' else (True, '')

        self._real_raw = web_ui.WazuhAPISession.request_raw
        web_ui.WazuhAPISession.request_raw = fake_raw

    def tearDown(self):
        web_ui.WazuhAPISession.request_raw = self._real_raw
        super().tearDown()

    def test_lists_are_flagged_custom(self):
        self.assertTrue(self.client.get('/api/lists').get_json()['lists'][0]['is_custom'])

    def test_lists_are_read_by_name_not_with_their_content(self):
        # /lists returns every entry of every list: a million-entry hash list
        # made the request time out on a production manager.
        self.client.get('/api/lists')
        self.assertEqual(self.api_calls[0][1], '/lists/files')

    def test_read_returns_plain_text(self):
        data = self.client.get('/api/lists/file?filename=blacklist').get_json()
        self.assertIn('key1:value1', data['content'])
        self.assertEqual(self.raw_calls[0][3], {'raw': 'true'})

    def test_save_sends_a_raw_body_and_asks_for_a_reload(self):
        resp = self.client.put('/api/lists/file', json={'filename': 'blacklist', 'content': 'a:1'})
        self.assertEqual(resp.status_code, 200)
        self.assertIn('Reload', resp.get_json()['message'])
        method, endpoint, body, params = self.raw_calls[0]
        self.assertEqual((method, endpoint), ('PUT', '/lists/files/blacklist'))
        self.assertEqual(body, 'a:1')
        self.assertEqual(params, {'overwrite': 'true'})

    def test_names_are_restricted(self):
        for bad in ['../etc/passwd', 'a/b', '', 'x' * 200, 'a b']:
            with self.subTest(name=bad):
                self.assertEqual(
                    self.client.get('/api/lists/file?filename=' + bad).status_code, 400)
                self.assertEqual(
                    self.client.delete('/api/lists/file?filename=' + bad).status_code, 400)

    def test_save_requires_content(self):
        self.assertEqual(self.client.put('/api/lists/file', json={'filename': 'x'}).status_code, 400)

    def test_oversized_list_is_rejected(self):
        resp = self.client.put('/api/lists/file',
                               json={'filename': 'x', 'content': 'a' * (5 * 1024 * 1024 + 1)})
        self.assertEqual(resp.status_code, 400)


# --------------------------------------------------------------------------
# Cross-agent inventory search
# --------------------------------------------------------------------------

class TestInventorySearch(WebUITestCase):

    AGENTS = [
        {'id': '000', 'name': 'manager'},
        {'id': '001', 'name': 'web1'},
        {'id': '002', 'name': 'db1'},
    ]
    PACKAGES = {
        '001': [{'name': 'openssl', 'version': '3.0.2'}],
        '002': [{'name': 'openssl', 'version': '1.1.1'}],
    }

    def setUp(self):
        super().setUp()
        outer = self

        def fake_request(_self, method, endpoint, data=None, params=None):
            outer.api_calls.append((method, endpoint, params))
            if endpoint == '/agents':
                return {'error': 0, 'data': {'affected_items': [
                    {'id': a['id'], 'name': a['name'], 'status': 'active',
                     'os': {'name': 'Ubuntu', 'version': '22.04'},
                     'version': 'Wazuh v4.14.7', 'group': ['default']}
                    for a in outer.AGENTS]}}
            for agent_id, items in outer.PACKAGES.items():
                if endpoint == '/syscollector/%s/packages' % agent_id:
                    return {'error': 0, 'data': {'affected_items': items}}
            return {'error': 0, 'data': {'affected_items': []}}

        web_ui.WazuhAPISession.request = fake_request

    def test_finds_the_same_package_across_agents(self):
        data = self.client.get('/api/inventory/search?type=packages&q=openssl').get_json()
        self.assertEqual(data['total'], 2)
        self.assertEqual(data['agents_matched'], 2)
        self.assertEqual({r['version'] for r in data['rows']}, {'3.0.2', '1.1.1'})
        self.assertTrue(all('agent_name' in r for r in data['rows']))

    def test_the_manager_itself_is_skipped(self):
        data = self.client.get('/api/inventory/search?type=packages').get_json()
        self.assertNotIn('000', {r['agent_id'] for r in data['rows']})

    def test_scope_can_be_narrowed_to_specific_agents(self):
        data = self.client.get('/api/inventory/search?type=packages&agents=001').get_json()
        self.assertEqual(data['agents_queried'], 1)
        self.assertEqual(data['total'], 1)

    def test_query_is_forwarded_as_a_search(self):
        self.client.get('/api/inventory/search?type=packages&q=openssl')
        syscollector = [p for _, e, p in self.api_calls if 'syscollector' in e]
        self.assertTrue(syscollector)
        self.assertTrue(all(p.get('search') == 'openssl' for p in syscollector))

    def test_rejects_bad_input(self):
        self.assertEqual(self.client.get('/api/inventory/search?type=evil').status_code, 400)
        self.assertEqual(self.client.get('/api/inventory/search?q=' + 'x' * 200).status_code, 400)
        self.assertEqual(self.client.get('/api/inventory/search?agents=1;id').status_code, 400)

    def test_agent_errors_do_not_fail_the_whole_search(self):
        def flaky(_self, method, endpoint, data=None, params=None):
            if endpoint == '/agents':
                return {'error': 0, 'data': {'affected_items': [
                    {'id': '001', 'name': 'web1', 'status': 'active', 'os': {}, 'group': []},
                    {'id': '002', 'name': 'db1', 'status': 'active', 'os': {}, 'group': []}]}}
            if endpoint.endswith('/002/packages'):
                raise RuntimeError('agent unreachable')
            return {'error': 0, 'data': {'affected_items': [{'name': 'openssl'}]}}
        web_ui.WazuhAPISession.request = flaky
        data = self.client.get('/api/inventory/search?type=packages').get_json()
        self.assertEqual(data['total'], 1)
        self.assertEqual([f['agent_id'] for f in data['agents_failed']], ['002'])

    def test_types_endpoint_lists_columns(self):
        types = self.client.get('/api/inventory/types').get_json()['types']
        self.assertIn('packages', types)
        self.assertIn('name', types['packages']['columns'])


# --------------------------------------------------------------------------
# Daemon health, group files, active response, pre-registration
# --------------------------------------------------------------------------

class TestClientAddress(WebUITestCase):
    """The login lockout counts by address: a client must not choose the one it is counted under."""

    def _tries(self, peer, forwarded):
        """Four wrong logins; -> how many of them reached the Wazuh API (three, then the lockout)."""
        client = web_ui.create_app().test_client()
        with mock.patch.object(web_ui.WazuhAPISession, 'authenticate', return_value=False) as asked:
            for n in range(4):
                page = client.get('/login', environ_overrides={'REMOTE_ADDR': peer}).get_data(as_text=True)
                token = re.search(r'name="csrf_token" value="([^"]+)"', page).group(1)
                client.post('/login', data={'username': 'u', 'password': 'p', 'host': 'localhost', 'port': '55000', 'csrf_token': token},
                            headers={'X-Forwarded-For': forwarded % n}, environ_overrides={'REMOTE_ADDR': peer})
        return asked.call_count

    def test_a_forged_header_does_not_avoid_the_lockout(self):
        self.assertEqual(self._tries('198.51.100.7', '203.0.113.%d'), 3)

    def test_a_proxy_on_this_host_reports_the_address_it_saw(self):
        self.assertEqual(self._tries('127.0.0.1', '203.0.113.%d, 198.51.100.8'), 3)
        self.assertEqual(self._tries('127.0.0.1', '198.51.100.%d'), 4)


class TestBatchDEndpoints(WebUITestCase):

    api_reply = {'error': 0, 'data': {'affected_items': [], 'failed_items': []}}

    def test_daemon_stats_pick_the_right_endpoint(self):
        def fake(_self, method, endpoint, data=None, params=None):
            self.api_calls.append((method, endpoint, params))
            if endpoint == '/cluster/local/info':
                return {'error': 0, 'data': {'affected_items': [{'node': 'master-node'}]}}
            return {'error': 0, 'data': {'affected_items': [{'name': 'wazuh-analysisd'}],
                                         'failed_items': []}}
        web_ui.WazuhAPISession.request = fake
        # the per-node cluster endpoint exists in 4.x and 5.x; /manager/daemons/stats only in 4.x
        self.assertEqual(self.client.get('/api/nodes/master-node/daemon-stats').status_code, 200)
        self.assertTrue(any(e == '/cluster/master-node/daemons/stats' for _, e, _ in self.api_calls))
        self.api_calls.clear()
        self.client.get('/api/nodes/worker-1/daemon-stats')
        self.assertTrue(any(e == '/cluster/worker-1/daemons/stats' for _, e, _ in self.api_calls))
        self.assertFalse(any(e.startswith('/manager/') for _, e, _ in self.api_calls))

    def test_daemon_stats_validate_the_node(self):
        self.assertEqual(self.client.get('/api/nodes/bad;name/daemon-stats').status_code, 400)

    def test_group_file_names_are_restricted(self):
        self.assertEqual(self.client.get('/api/groups/bad;name/files').status_code, 400)
        self.assertEqual(self.client.get('/api/groups/default/files/..%2F..%2Fetc%2Fpasswd').status_code, 400)

    def test_active_response_validates_the_command(self):
        for bad in ['', 'rm -rf /', 'a;b', 'x' * 100, '$(id)']:
            with self.subTest(command=bad):
                resp = self.client.post('/api/active-response',
                                        json={'agent_ids': ['001'], 'command': bad})
                self.assertEqual(resp.status_code, 400)
        self.assertEqual(self.api_calls, [])

    def test_active_response_validates_arguments(self):
        resp = self.client.post('/api/active-response',
                                json={'agent_ids': ['001'], 'command': 'firewall-drop',
                                      'arguments': ['1.2.3.4; rm -rf /']})
        self.assertEqual(resp.status_code, 400)

    def test_active_response_sends_command_and_agents(self):
        self.api_reply = {'error': 0, 'data': {'affected_items': ['001', '002'], 'failed_items': []}}
        resp = self.client.post('/api/active-response',
                                json={'agent_ids': ['001', '002'], 'command': 'firewall-drop',
                                      'arguments': ['1.2.3.4']})
        self.assertEqual(resp.status_code, 200)
        method, endpoint, params = self.api_calls[0]
        self.assertEqual((method, endpoint), ('PUT', '/active-response'))
        self.assertEqual(params['agents_list'], '001,002')

    def test_active_response_dry_run_sends_nothing(self):
        resp = self.client.post('/api/active-response',
                                json={'agent_ids': ['001'], 'command': 'restart-wazuh',
                                      'dry_run': True})
        self.assertTrue(resp.get_json()['dry_run'])
        self.assertEqual(self.api_calls, [])

    def test_registration_validates_names(self):
        for payload in [{}, {'names': []}, {'names': ['bad name']}, {'names': ['a/b']},
                        {'names': ['x' * 200]}, {'names': ['ok'] * 101}]:
            with self.subTest(payload=str(payload)[:40]):
                self.assertEqual(
                    self.client.post('/api/agents/register', json=payload).status_code, 400)

    def test_registration_returns_ids_and_keys(self):
        def fake(_self, method, endpoint, data=None, params=None):
            self.api_calls.append((method, endpoint, params))
            return {'error': 0, 'data': {'id': '099', 'key': 'KEYDATA'}}      # as 4.14.10 answers: no affected_items
        web_ui.WazuhAPISession.request = fake
        data = self.client.post('/api/agents/register', json={'names': ['web-01']}).get_json()
        self.assertEqual(data['created'][0]['id'], '099')
        self.assertEqual(data['created'][0]['key'], 'KEYDATA')
        self.assertEqual(self.api_calls[0][1], '/agents/insert/quick')


# --------------------------------------------------------------------------
# Cluster-wide ruleset reload
# --------------------------------------------------------------------------

class TestClusterRulesetReload(WebUITestCase):
    """Rule files sync to workers, but each node's analysisd keeps its own
    in-memory ruleset until reloaded -- a fix can look live while the node that
    processes those agents still runs the old rules."""

    def _api(self, clustered=True, failed=None):
        outer = self

        def fake(_self, method, endpoint, data=None, params=None):
            outer.api_calls.append((method, endpoint, params))
            if endpoint == '/cluster/status':
                return {'data': {'enabled': 'yes' if clustered else 'no',
                                 'running': 'yes' if clustered else 'no'}}
            if method == 'GET' and endpoint.endswith('/status'):
                return {'error': 0, 'data': {'affected_items': [{'wazuh-analysisd': 'running'}]}}
            return {'error': 0, 'data': {
                'affected_items': [{'name': 'master-node', 'warnings': []},
                                   {'name': 'worker-1', 'warnings': ['rule 100170 ignored']}],
                'failed_items': failed or []}}
        web_ui.WazuhAPISession.request = fake
        real_wait = web_ui.RELOAD_SETTLE_SECONDS
        web_ui.RELOAD_SETTLE_SECONDS = 0
        self.addCleanup(setattr, web_ui, 'RELOAD_SETTLE_SECONDS', real_wait)

    def test_clustered_reload_hits_every_node(self):
        self._api(clustered=True)
        data = self.client.post('/api/cluster/reload-ruleset').get_json()
        self.assertEqual(data['scope'], 'cluster')
        self.assertEqual(data['ok_count'], 2)
        self.assertEqual({n['node'] for n in data['nodes']}, {'master-node', 'worker-1'})
        # no nodes_list -> the API reloads every node
        self.assertIn(('PUT', '/cluster/analysisd/reload', None), self.api_calls)

    def test_standalone_manager_uses_the_manager_endpoint(self):
        self._api(clustered=False)
        data = self.client.post('/api/cluster/reload-ruleset').get_json()
        self.assertEqual(data['scope'], 'manager')
        self.assertIn(('PUT', '/manager/analysisd/reload', None), self.api_calls)
        self.assertNotIn(('PUT', '/cluster/analysisd/reload', None), self.api_calls)

    def test_warnings_are_surfaced_per_node(self):
        self._api(clustered=True)
        data = self.client.post('/api/cluster/reload-ruleset').get_json()
        worker = [n for n in data['nodes'] if n['node'] == 'worker-1'][0]
        self.assertEqual(worker['warnings'], ['rule 100170 ignored'])

    def test_failed_nodes_are_reported(self):
        self._api(clustered=True,
                  failed=[{'id': ['worker-2'], 'error': {'message': 'socket unavailable'}}])
        data = self.client.post('/api/cluster/reload-ruleset').get_json()
        self.assertEqual(data['fail_count'], 1)
        self.assertIn('worker-2: socket unavailable', data['errors'])
        self.assertFalse([n for n in data['nodes'] if n['node'] == 'worker-2'][0]['ok'])

    def test_requires_authentication(self):
        anon = web_ui.create_app().test_client()
        self.assertEqual(anon.post('/api/cluster/reload-ruleset').status_code, 401)


# --------------------------------------------------------------------------
# Node configuration drift
# --------------------------------------------------------------------------

class TestNodeConfigDiff(WebUITestCase):
    """The cluster syncs rules and lists but NOT ossec.conf, so a worker can be
    missing a <list> declaration and silently ignore every rule that uses it."""

    MASTER_CONF = """<ossec_config>
  <ruleset>
    <decoder_dir>ruleset/decoders</decoder_dir>
    <rule_dir>ruleset/rules</rule_dir>
    <list>etc/lists/audit-keys</list>
    <list>etc/lists/jason_tools_blacklist</list>
    <list>etc/lists/malware_hash</list>
  </ruleset>
  <wodle name="osquery"><disabled>no</disabled></wodle>
  <syscheck><directories>/etc</directories></syscheck>
</ossec_config>"""
    WORKER_CONF = """<ossec_config>
  <ruleset>
    <decoder_dir>ruleset/decoders</decoder_dir>
    <rule_dir>ruleset/rules</rule_dir>
    <list>etc/lists/audit-keys</list>
  </ruleset>
  <wodle name="osquery"><disabled>yes</disabled></wodle>
  <syscheck><directories>/etc</directories><directories>/opt</directories></syscheck>
</ossec_config>"""

    def setUp(self):
        super().setUp()
        outer = self

        def fake(_self, method, endpoint, data=None, params=None):
            outer.api_calls.append((method, endpoint, params))
            if endpoint == '/cluster/nodes':
                return {'data': {'affected_items': [
                    {'name': 'master-node', 'type': 'master', 'ip': '10.0.0.1', 'version': '4.14.7'},
                    {'name': 'worker-1', 'type': 'worker', 'ip': '10.0.0.2', 'version': '4.14.7'}]}}
            return {'error': 0, 'data': {}}

        def fake_raw(_self, method, endpoint, body=None, params=None,
                     content_type='application/octet-stream'):
            if '/cluster/master-node/configuration' in endpoint:
                return True, outer.MASTER_CONF
            if '/cluster/worker-1/configuration' in endpoint:
                return True, outer.WORKER_CONF
            return False, 'not found'

        web_ui.WazuhAPISession.request = fake
        self._real_raw = web_ui.WazuhAPISession.request_raw
        web_ui.WazuhAPISession.request_raw = fake_raw

    def tearDown(self):
        web_ui.WazuhAPISession.request_raw = self._real_raw
        super().tearDown()

    def diff(self):
        return self.client.get('/api/nodes/config-diff').get_json()

    def test_master_is_the_reference(self):
        self.assertEqual(self.diff()['reference'], 'master-node')

    def test_missing_list_declaration_is_reported(self):
        ruleset = [d for d in self.diff()['differences'] if d['section'] == 'ruleset']
        self.assertEqual(len(ruleset), 1)
        missing = ruleset[0]['missing_on_node']
        self.assertIn('list: etc/lists/jason_tools_blacklist', missing)
        self.assertIn('list: etc/lists/malware_hash', missing)
        self.assertEqual(ruleset[0]['node'], 'worker-1')

    def test_disabled_module_is_reported(self):
        wodle = [d for d in self.diff()['differences'] if d['section'] == 'wodle']
        self.assertTrue(wodle)
        self.assertIn('osquery: disabled=yes', wodle[0]['extra_on_node'])
        self.assertIn('osquery: disabled=no', wodle[0]['missing_on_node'])

    def test_extra_item_on_the_worker_is_reported(self):
        syscheck = [d for d in self.diff()['differences'] if d['section'] == 'syscheck']
        self.assertTrue(syscheck)
        self.assertIn('directories: /opt', syscheck[0]['extra_on_node'])

    def test_identical_nodes_report_no_difference(self):
        original = TestNodeConfigDiff.WORKER_CONF
        TestNodeConfigDiff.WORKER_CONF = self.MASTER_CONF
        try:
            data = self.diff()
            self.assertEqual(data['diff_count'], 0)
            self.assertEqual(data['differences'], [])
        finally:
            TestNodeConfigDiff.WORKER_CONF = original

    def test_unreadable_node_is_reported_not_fatal(self):
        def raw(_self, method, endpoint, body=None, params=None,
                content_type='application/octet-stream'):
            if 'master-node' in endpoint:
                return True, self.MASTER_CONF
            return False, 'permission denied'
        web_ui.WazuhAPISession.request_raw = raw
        data = self.diff()
        self.assertIn('worker-1', data['errors'])
        self.assertEqual(data['diff_count'], 0)

    def test_requires_authentication(self):
        anon = web_ui.create_app().test_client()
        self.assertEqual(anon.get('/api/nodes/config-diff').status_code, 401)


# --------------------------------------------------------------------------
# Rule packs (install / uninstall)
# --------------------------------------------------------------------------

class PackFixture(WebUITestCase):
    """A throwaway Wazuh tree and a session, shared by the pack test classes."""

    ANALYSISD_OK = '#!/bin/sh\necho "loaded"\nexit 0\n'
    ANALYSISD_BAD = '#!/bin/sh\necho "ERROR: bad rule"\nexit 0\n'

    def setUp(self):
        super().setUp()
        import tempfile
        self.tmp = tempfile.mkdtemp(prefix='jtpack-')
        for sub in ('etc/rules', 'etc/lists', 'etc/decoders', 'bin'):
            os.makedirs(os.path.join(self.tmp, sub), exist_ok=True)
        with io.open(os.path.join(self.tmp, 'etc/ossec.conf'), 'w', encoding='utf-8') as fh:
            fh.write('<ossec_config>\n  <ruleset>\n'
                     '    <list>etc/lists/audit-keys</list>\n'
                     '  </ruleset>\n</ossec_config>\n')
        self._write_analysisd(self.ANALYSISD_OK)

        # Scheduled updaters go to a scratch cron.d, never the real /etc/cron.d
        # of the machine running the suite.
        self._cron_dir = os.path.join(self.tmp, 'cron.d')
        os.makedirs(self._cron_dir)
        self.addCleanup(setattr, web_ui, 'PACK_CRON_DIR', web_ui.PACK_CRON_DIR)
        web_ui.PACK_CRON_DIR = self._cron_dir

        # A single-node cluster. Without this the shared API fixture answers
        # /cluster/nodes with the agent list, and declaring a CDB list would try
        # to reach nodes named after agents. Cluster behaviour has its own tests
        # in test_ui_operations.py.
        self._real_get_nodes = web_ui.WazuhAPISession.get_nodes
        web_ui.WazuhAPISession.get_nodes = lambda _self: [
            {'name': 'node01', 'type': 'master', 'ip': '127.0.0.1'}]
        self.addCleanup(setattr, web_ui.WazuhAPISession, 'get_nodes', self._real_get_nodes)

        # wrap the real config so only wazuh_path is redirected; restore even if
        # setUp fails partway, otherwise the override leaks into every other test
        self._real_get_config = web_ui.get_config
        self.addCleanup(setattr, web_ui, 'get_config', self._real_get_config)
        real_config = self._real_get_config()
        tmp_path = self.tmp

        class FakeConfig:
            wazuh_path = tmp_path

            def __getattr__(self, name):
                return getattr(real_config, name)

        web_ui.get_config = lambda *a, **k: FakeConfig()
        # the app was built with the real config; rebuild so routes see the fake one
        self.app = web_ui.create_app()
        self.app.config['TESTING'] = True
        self.client = self.app.test_client()
        with self.client.session_transaction() as sess:
            sess['api_session'] = {'host': 'h', 'port': 1, 'username': 'tester',
                                   'token': 't', 'session_exp': int(time.time()) + 3600}

    def _write_analysisd(self, body):
        path = os.path.join(self.tmp, 'bin', 'wazuh-analysisd')
        with io.open(path, 'w', encoding='utf-8') as fh:
            fh.write(body)
        os.chmod(path, 0o755)

    def tearDown(self):
        import shutil
        shutil.rmtree(self.tmp, ignore_errors=True)
        super().tearDown()

    def conf(self):
        with io.open(os.path.join(self.tmp, 'etc/ossec.conf'), encoding='utf-8') as fh:
            return fh.read()




class TestPackSettings(PackFixture):
    """1.37.4: a pack's site settings (manifest "settings") in a file of its agent group."""

    CONF = '# comment kept\nprompts = off\n# trailing comment\n'

    def _settings_pack(self):
        manifest = {
            'id': 'jt-testset', 'name': 'T', 'name_zh': 'T', 'version': '1.0', 'summary': 's', 'summary_zh': 's',
            'notes': [], 'notes_zh': [], 'author': 'a', 'license': 'Apache-2.0', 'rule_id_range': '139500-139599',
            'files': [{'type': 'rule', 'name': 'r.xml', 'dest': 'etc/rules/r.xml'}],
            'agent_group': {'name': 'testset', 'config': 'agent.conf', 'files': ['testset.conf']},
            'settings': {'file': 'testset.conf', 'items': [
                {'key': 'prompts', 'choices': ['off', 'local', 'wazuh'], 'default': 'off',
                 'title': 'P', 'title_zh': 'P'}]},
        }
        TestRulePacks._fake_pack(self, 'jt-testset', manifest, {
            'rules/r.xml': TestRulePacks.RULE_XML, 'agent/agent.conf': '<agent_config></agent_config>\n',
            'agent/testset.conf': self.CONF})
        return os.path.join(self.tmp, 'etc', 'shared', 'testset', 'testset.conf')

    def test_not_installed_shows_but_refuses(self):
        self._settings_pack()
        d = self.client.get('/api/packs/jt-testset').get_json()
        self.assertEqual(d['settings']['items'][0]['value'], 'off')
        self.assertFalse(d['settings']['editable'])
        r = self.client.post('/api/packs/jt-testset/settings', json={'values': {'prompts': 'local'}})
        self.assertEqual(r.status_code, 400)

    def test_change_keeps_comments_and_validates(self):
        path = self._settings_pack()
        self.assertEqual(self.client.post('/api/packs/jt-testset/install').status_code, 200)
        self.assertTrue(os.path.isfile(path))
        for bad in ({'prompts': 'everything'}, {'other': 'off'}, {'prompts': 1}, 'prompts=local', {}):
            with self.subTest(bad=bad):
                r = self.client.post('/api/packs/jt-testset/settings', json={'values': bad})
                self.assertEqual(r.status_code, 400)
        r = self.client.post('/api/packs/jt-testset/settings', json={'values': {'prompts': 'local'}})
        data = r.get_json()
        self.assertEqual(r.status_code, 200, data)
        self.assertEqual(data['changed'], {'prompts': ['off', 'local']})
        with io.open(path, encoding='utf-8') as fh:
            body = fh.read()
        self.assertEqual(body, '# comment kept\nprompts = local\n# trailing comment\n')
        self.assertEqual(oct(os.stat(path).st_mode & 0o777), '0o660')
        d = self.client.get('/api/packs/jt-testset').get_json()
        self.assertEqual((d['settings']['items'][0]['value'], d['settings']['editable']), ('local', True))
        r = self.client.post('/api/packs/jt-testset/settings', json={'values': {'prompts': 'local'}})
        self.assertEqual(r.get_json()['changed'], {})

    def test_a_pack_without_settings(self):
        TestRulePacks._fake_pack(self, 'jt-testscript2', dict(TestRulePacks._script_manifest(self), id='jt-testscript2'),
                        {'rules/r.xml': TestRulePacks.RULE_XML, 'scripts/upd.py': TestRulePacks.SCRIPT_BODY})
        self.assertEqual(self.client.post('/api/packs/jt-testscript2/settings',
                                          json={'values': {'prompts': 'off'}}).status_code, 400)


class TestRulePacks(PackFixture):
    """Packs write into the manager, so the install path must be all-or-nothing."""

    def test_catalogue_lists_packs_as_not_installed(self):
        data = self.client.get('/api/packs').get_json()
        self.assertGreaterEqual(data['total'], 1)
        self.assertTrue(all(not p['installed'] for p in data['packs']))

    def test_install_copies_files_and_declares_lists(self):
        resp = self.client.post('/api/packs/jt-portable-detect/install')
        self.assertEqual(resp.status_code, 200, resp.get_data(as_text=True))
        self.assertTrue(os.path.isfile(
            os.path.join(self.tmp, 'etc/rules/zz-906100-jt_portable_rules.xml')))
        self.assertTrue(os.path.isfile(os.path.join(self.tmp, 'etc/lists/jt-approved-portable')))
        self.assertIn('<list>etc/lists/jt-approved-portable</list>', self.conf())
        listing = self.client.get('/api/packs').get_json()['packs']
        self.assertTrue([p for p in listing if p['id'] == 'jt-portable-detect'][0]['installed'])

    def _two_node_cluster(self, peer_reachable):
        """A master plus one worker whose configuration may or may not be writable."""
        web_ui.WazuhAPISession.get_nodes = lambda _self: [
            {'name': 'node01', 'type': 'master', 'ip': '127.0.0.1'},
            {'name': 'node02', 'type': 'worker', 'ip': '10.0.1.11'}]
        stored = {}
        # The worker's own copy, captured before the install edits the local one.
        # Reading self.conf() lazily would hand the peer the master's already
        # modified file, and the declaration would look like it was in place.
        baseline = self.conf()

        def fake_raw(_self, method, endpoint, body=None, params=None,
                     content_type='application/octet-stream'):
            node = endpoint.split('/')[2]
            if method == 'GET':
                if not peer_reachable:
                    return False, 'node is down'
                return True, stored.get(node, baseline)
            if not peer_reachable:
                return False, 'node is down'
            stored[node] = body
            return True, 'ok'

        real = web_ui.WazuhAPISession.request_raw
        web_ui.WazuhAPISession.request_raw = fake_raw
        self.addCleanup(setattr, web_ui.WazuhAPISession, 'request_raw', real)
        # SSH is not configured in this fixture, so the fallback is unavailable
        # too -- which is the situation an operator without SSH keys is in.
        return stored

    def test_install_aborts_when_a_worker_cannot_be_declared(self):
        """A pack whose list is undeclared on a worker is ignored there, silently."""
        self._two_node_cluster(peer_reachable=False)
        resp = self.client.post('/api/packs/jt-portable-detect/install', json={})
        self.assertEqual(resp.status_code, 400, resp.get_data(as_text=True))
        body = resp.get_json()
        self.assertTrue(body.get('rolled_back'))
        self.assertIn('node02', body['error'])
        self.assertIn('local_only', body['error'], 'the way forward is not stated')
        # nothing left behind
        self.assertNotIn('<list>etc/lists/jt-approved-portable</list>', self.conf())
        self.assertFalse(os.path.isfile(
            os.path.join(self.tmp, 'etc/rules/zz-906100-jt_portable_rules.xml')))

    def test_local_only_installs_but_records_which_nodes_are_short(self):
        self._two_node_cluster(peer_reachable=False)
        resp = self.client.post('/api/packs/jt-portable-detect/install',
                                json={'local_only': True})
        self.assertEqual(resp.status_code, 200, resp.get_data(as_text=True))
        self.assertIn('<list>etc/lists/jt-approved-portable</list>', self.conf())
        detail = self.client.get('/api/packs/jt-portable-detect').get_json()
        self.assertEqual(detail['undeclared_nodes'], ['node02'],
                         'the incomplete install is not visible afterwards')
        self.assertIn('node02', resp.get_json()['message'])

    def test_a_reachable_worker_is_declared_too(self):
        stored = self._two_node_cluster(peer_reachable=True)
        resp = self.client.post('/api/packs/jt-portable-detect/install', json={})
        self.assertEqual(resp.status_code, 200, resp.get_data(as_text=True))
        self.assertIn('node02', stored, 'the worker was never written to')
        self.assertIn('<list>etc/lists/jt-approved-portable</list>', stored['node02'])
        detail = self.client.get('/api/packs/jt-portable-detect').get_json()
        self.assertEqual(detail['undeclared_nodes'], [])

    def test_agent_group_carries_the_files_the_agent_needs(self):
        """An auditd rules file is no use sitting on the manager.

        Files listed under agent_group.files ride along in the group
        directory, which the cluster distributes to every assigned agent.
        """
        resp = self.client.post('/api/packs/jt-portable-detect/install', json={})
        self.assertEqual(resp.status_code, 200, resp.get_data(as_text=True))
        gdir = os.path.join(self.tmp, 'etc', 'shared', 'portable-detect')
        self.assertTrue(os.path.isfile(os.path.join(gdir, 'agent.conf')))
        self.assertTrue(os.path.isfile(os.path.join(gdir, 'jt-portable.rules')),
                        'the auditd rules file never reached the agent group')
        with io.open(os.path.join(gdir, 'jt-portable.rules'), encoding='utf-8') as fh:
            body = fh.read()
        self.assertIn('jt_portable_tmpexec', body,
                      'the shipped audit rules do not set the key the rules match on')

    def test_removing_the_pack_leaves_the_agent_group_and_says_so(self):
        """The group is deliberately left behind, and the operator is told.

        Agents may already be assigned to it. Pulling its configuration out
        from under them would stop collection they still depend on, so the
        removal reports what it left rather than deciding for them.
        """
        self.client.post('/api/packs/jt-portable-detect/install', json={})
        gdir = os.path.join(self.tmp, 'etc', 'shared', 'portable-detect')
        self.assertTrue(os.path.isfile(os.path.join(gdir, 'jt-portable.rules')))
        resp = self.client.delete('/api/packs/jt-portable-detect')
        self.assertEqual(resp.status_code, 200, resp.get_data(as_text=True))
        self.assertTrue(os.path.isfile(os.path.join(gdir, 'agent.conf')),
                        'the agent group config was pulled from under assigned agents')
        self.assertTrue(os.path.isfile(os.path.join(gdir, 'jt-portable.rules')))
        self.assertIn('portable-detect', resp.get_json().get('message', ''),
                      'the removal did not say which group it left behind')

    def test_an_unsafe_agent_group_file_name_is_refused(self):
        view = self.app.view_functions['install_pack']
        while hasattr(view, '__wrapped__'):
            view = view.__wrapped__
        install = None
        for name, cell in zip(view.__code__.co_freevars, view.__closure__ or ()):
            if name == '_install_agent_group':
                install = cell.cell_contents
        self.assertIsNotNone(install, '_install_agent_group is no longer reachable')
        for bad in ('../../etc/passwd', 'a/b', '..', 'x' * 80):
            with self.subTest(name=bad):
                with self.assertRaises(ValueError):
                    install(os.path.join(self.tmp, 'nopack'),
                            {'agent_group': {'name': 'g', 'config': 'agent.conf',
                                             'files': [bad]}},
                            self.tmp, [])

    def test_install_rolls_back_when_the_ruleset_stops_validating(self):
        self._write_analysisd(self.ANALYSISD_BAD)
        resp = self.client.post('/api/packs/jt-portable-detect/install')
        self.assertEqual(resp.status_code, 400)
        self.assertTrue(resp.get_json()['rolled_back'])
        self.assertFalse(os.path.isfile(
            os.path.join(self.tmp, 'etc/rules/zz-906100-jt_portable_rules.xml')))
        self.assertNotIn('jt-approved-portable', self.conf())
        self.assertFalse([p for p in self.client.get('/api/packs').get_json()['packs']
                          if p['id'] == 'jt-portable-detect'][0]['installed'])

    def test_uninstall_removes_files_and_declaration(self):
        self.client.post('/api/packs/jt-portable-detect/install')
        resp = self.client.delete('/api/packs/jt-portable-detect')
        self.assertEqual(resp.status_code, 200)
        self.assertFalse(os.path.isfile(
            os.path.join(self.tmp, 'etc/rules/zz-906100-jt_portable_rules.xml')))
        self.assertNotIn('jt-approved-portable', self.conf())
        self.assertFalse([p for p in self.client.get('/api/packs').get_json()['packs']
                          if p['id'] == 'jt-portable-detect'][0]['installed'])

    def test_uninstall_refuses_to_discard_local_edits(self):
        """An edited rule file is someone's work: removal refuses until forced.
        An edited site list (keep) is not a reason to refuse, and survives even
        a forced removal -- it used to be deleted with the pack."""
        self.client.post('/api/packs/jt-portable-detect/install')
        rule = os.path.join(self.tmp, 'etc/rules/zz-906100-jt_portable_rules.xml')
        with io.open(rule, 'a', encoding='utf-8') as fh:
            fh.write('<!-- local tuning -->\n')
        target = os.path.join(self.tmp, 'etc/lists/jt-approved-portable')
        with io.open(target, 'a', encoding='utf-8') as fh:
            fh.write('MyTool.exe:approved\n')
        resp = self.client.delete('/api/packs/jt-portable-detect')
        self.assertEqual(resp.status_code, 409)
        self.assertIn('etc/rules/zz-906100-jt_portable_rules.xml', resp.get_json()['modified'])
        self.assertNotIn('etc/lists/jt-approved-portable', resp.get_json()['modified'])
        self.assertTrue(os.path.isfile(target))
        forced = self.client.delete('/api/packs/jt-portable-detect', json={'force': True})
        self.assertEqual(forced.status_code, 200)
        self.assertFalse(os.path.exists(rule))
        self.assertTrue(os.path.isfile(target), 'the site list went with the pack')
        self.assertIn('etc/lists/jt-approved-portable', forced.get_json()['kept'])

    def test_conflicting_rule_ids_block_the_install(self):
        with io.open(os.path.join(self.tmp, 'etc/rules/other.xml'), 'w', encoding='utf-8') as fh:
            fh.write('<group name="x,"><rule id="906100" level="3">'
                     '<description>squatter</description></rule></group>')
        resp = self.client.post('/api/packs/jt-portable-detect/install')
        self.assertEqual(resp.status_code, 409)
        self.assertIn('906100', resp.get_json()['conflicts'])
        forced = self.client.post('/api/packs/jt-portable-detect/install', json={'force': True})
        self.assertEqual(forced.status_code, 200)

    def _fake_pack(self, pack_id, manifest, files=None):
        """Build a throwaway pack under the real catalogue directory."""
        import shutil
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        pdir = os.path.join(root, 'packs', pack_id)
        self.addCleanup(shutil.rmtree, pdir, True)
        for sub in ('rules', 'scripts', 'agent'):
            os.makedirs(os.path.join(pdir, sub), exist_ok=True)
        for rel, body in (files or {}).items():
            path = os.path.join(pdir, rel)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with io.open(path, 'w', encoding='utf-8') as fh:
                fh.write(body)
        import hashlib
        for group, sub in (('files', None), ('scripts', 'scripts')):
            for entry in manifest.get(group) or []:
                d = sub or {'rule': 'rules', 'list': 'lists',
                            'decoder': 'decoders'}[entry['type']]
                path = os.path.join(pdir, d, entry['name'])
                with io.open(path, 'rb') as fh:
                    entry['sha256'] = hashlib.sha256(fh.read()).hexdigest()
        with io.open(os.path.join(pdir, 'manifest.json'), 'w', encoding='utf-8') as fh:
            json.dump(manifest, fh)
        return pdir

    RULE_XML = ('<group name="t,"><rule id="139500" level="3">'
                '<description>t</description></rule></group>\n')
    SCRIPT_BODY = '#!/usr/bin/env python3\nprint("updater")\n'

    def _script_manifest(self, cron='17 */6 * * *'):
        return {
            'id': 'jt-testscript', 'name': 'T', 'name_zh': 'T', 'version': '1.0',
            'summary': 's', 'summary_zh': 's', 'notes': [], 'notes_zh': [],
            'author': 'a', 'license': 'Apache-2.0', 'rule_id_range': '139500-139599',
            'files': [{'type': 'rule', 'name': 'r.xml', 'dest': 'etc/rules/r.xml'}],
            'scripts': [{'name': 'upd.py', 'dest': 'etc/jt-packs/bin/upd.py',
                         'cron': cron, 'args': '--wazuh-path {wazuh_path}'}],
        }

    def test_install_writes_the_script_and_schedules_it(self):
        """A pack whose rules read a CDB list is inert until something fills it."""
        self._fake_pack('jt-testscript', self._script_manifest(),
                        {'rules/r.xml': self.RULE_XML, 'scripts/upd.py': self.SCRIPT_BODY})
        resp = self.client.post('/api/packs/jt-testscript/install')
        data = resp.get_json()
        self.assertEqual(resp.status_code, 200, data)
        script = os.path.join(self.tmp, 'etc/jt-packs/bin/upd.py')
        self.assertTrue(os.path.isfile(script))
        self.assertEqual(oct(os.stat(script).st_mode & 0o777), '0o750')
        self.assertEqual(len(data.get('scheduled') or []), 1)
        self.assertIn('17 */6 * * *', data['message'])
        # the schedule landed in the fixture, not in the host's /etc/cron.d
        self.assertTrue(os.path.isfile(os.path.join(self._cron_dir, 'jt-jt-testscript')))
        self.assertFalse(os.path.exists('/etc/cron.d/jt-jt-testscript'))

    def test_a_manager_without_cron_d_is_told_the_schedule_was_not_written(self):
        """2026-10-27 release gate: the official wazuh-manager image has no
        /etc/cron.d; the install said "scheduled" and the feed never updated."""
        web_ui.PACK_CRON_DIR = os.path.join(self.tmp, 'no-cron.d')
        self._fake_pack('jt-testscript', self._script_manifest(),
                        {'rules/r.xml': self.RULE_XML, 'scripts/upd.py': self.SCRIPT_BODY})
        resp = self.client.post('/api/packs/jt-testscript/install')
        data = resp.get_json()
        self.assertEqual(resp.status_code, 200, data)
        self.assertFalse(data['scheduled'][0]['written'])
        self.assertNotIn('scheduled upd.py', data['message'])
        self.assertIn('could NOT schedule upd.py', data['message'])
        self.assertIn('17 */6 * * *', data['message'], 'the line to add by hand is missing')
        self.assertFalse(os.path.exists(os.path.join(self.tmp, 'no-cron.d')))

    def _cron_local(self, text, mode=0o644):
        os.makedirs(os.path.join(self.tmp, 'etc/jt-packs'), exist_ok=True)
        path = os.path.join(self.tmp, 'etc/jt-packs/jt-testscript.cron.local')
        if os.path.lexists(path):
            os.unlink(path)
        with io.open(path, 'w', encoding='utf-8') as fh:
            fh.write(text)
        os.chmod(path, mode)
        return path

    def _cron_text(self):
        return io.open(os.path.join(self._cron_dir, 'jt-jt-testscript'), encoding='utf-8').read()

    def test_site_options_in_cron_local_are_applied_and_survive_a_rewrite(self):
        """1.26: offline options added to /etc/cron.d by hand were lost on every
        pack update, which rewrites that file; <id>.cron.local keeps them."""
        self._fake_pack('jt-testscript', self._script_manifest(),
                        {'rules/r.xml': self.RULE_XML, 'scripts/upd.py': self.SCRIPT_BODY})
        self.assertEqual(self.client.post('/api/packs/jt-testscript/install').status_code, 200)
        self._cron_local('# offline\nupd.py: --skip-download --source file:///var/ossec/etc/jt-packs/offline/\n'
                         'https_proxy=http://proxy.example.com:3128\n')
        resp = self.client.post('/api/packs/jt-testscript/schedule')
        data = resp.get_json()
        self.assertEqual(resp.status_code, 200, data)
        self.assertTrue(data['changed'])
        text = self._cron_text()
        line = [l for l in text.splitlines() if 'upd.py' in l and not l.startswith('#')][0]
        self.assertIn('--skip-download --source file:///var/ossec/etc/jt-packs/offline/ >>', line)
        self.assertIn('\nhttps_proxy=http://proxy.example.com:3128\n', text)
        self.assertLess(text.index('https_proxy='), text.index(line), 'environment must precede the job')
        self.assertIn('--skip-download', data['scheduled'][0]['crontab_line'])
        again = self.client.post('/api/packs/jt-testscript/schedule').get_json()
        self.assertFalse(again['changed'], 'an unchanged schedule must not be rewritten')

    def test_cron_local_refuses_what_could_reach_the_shell(self):
        self._fake_pack('jt-testscript', self._script_manifest(),
                        {'rules/r.xml': self.RULE_XML, 'scripts/upd.py': self.SCRIPT_BODY})
        self.assertEqual(self.client.post('/api/packs/jt-testscript/install').status_code, 200)
        before = self._cron_text()
        for text, mode, why in (
                ('upd.py: --x; rm -rf /\n', 0o644, 'semicolon'),
                ('upd.py: --x $(id)\n', 0o644, 'command substitution'),
                ('upd.py: --x > /etc/passwd\n', 0o644, 'redirection'),
                ('upd.py: --date +%Y\n', 0o644, 'percent is a newline to cron'),
                ('other.py: --x\n', 0o644, 'not a script of this pack'),
                ('PATH=/tmp\n', 0o644, 'PATH'),
                ('X=a b\n', 0o644, 'space in a value'),
                ('just text\n', 0o644, 'unparsable line'),
                ('upd.py: --x\n', 0o666, 'writable by others'),
                ('upd.py: --x\n', 0o664, 'writable by group')):
            with self.subTest(why=why):
                self._cron_local(text, mode)
                resp = self.client.post('/api/packs/jt-testscript/schedule')
                self.assertEqual(resp.status_code, 400, resp.get_json())
                self.assertIn('cron.local', resp.get_json()['error'])
                self.assertEqual(self._cron_text(), before)
        real = self._cron_local('upd.py: --x\n')
        link = real + '.link'
        os.rename(real, link)
        os.symlink(link, real)
        self.assertEqual(self.client.post('/api/packs/jt-testscript/schedule').status_code, 400)

    NDJSON = ('{"type":"visualization","id":"jt-pack-jt-testscript-count","attributes":{}}\n'
              '{"type":"dashboard","id":"jt-pack-jt-testscript-dashboard","attributes":{}}\n')

    class FakeDashboard(object):
        """Stands in for requests.Session against the Wazuh dashboard."""

        def __init__(self, test, account_tenant=None, status=None, pattern=200, import_ok=True):
            self.calls, self.headers, self.auth, self.verify = [], {}, None, None
            self.account_tenant, self.status, self.pattern, self.import_ok = account_tenant, status, pattern, import_ok
            test.dash = self

        def _resp(self, code, body):
            class R(object):
                pass
            r = R()
            r.status_code = code
            r.json = lambda: body
            return r

        def get(self, url, timeout=None):
            self.calls.append(('GET', url, dict(self.headers)))
            if self.status:
                return self._resp(self.status, {})
            if url.endswith('/api/v1/configuration/account'):
                return self._resp(200, {'data': {'user_requested_tenant': self.account_tenant}})
            if '/index-pattern/' in url:
                return self._resp(self.pattern, {})
            return self._resp(404, {})

        def post(self, url, files=None, timeout=None):
            self.calls.append(('POST', url, dict(self.headers)))
            self.posted_file = files['file'][0]
            n = files['file'][1].decode().count('\n')
            return self._resp(200, {'success': self.import_ok, 'successCount': n if self.import_ok else 0,
                                    'errors': [] if self.import_ok else [{'type': 'dashboard', 'id': 'x',
                                                                           'error': {'type': 'conflict'}}]})

        def delete(self, url, timeout=None):
            self.calls.append(('DELETE', url, dict(self.headers)))
            return self._resp(404 if 'count' in url else 200, {})

    def _dash_pack(self, **kw):
        files = {'rules/r.xml': self.RULE_XML, 'scripts/upd.py': self.SCRIPT_BODY,
                 'dashboards/jt-testscript.ndjson': self.NDJSON,
                 'dashboards/jt-testscript.zh-TW.ndjson': self.NDJSON}
        self._fake_pack('jt-testscript', self._script_manifest(), files)
        self.assertEqual(self.client.post('/api/packs/jt-testscript/install').status_code, 200)
        self.addCleanup(setattr, web_ui.http_requests, 'Session', web_ui.http_requests.Session)
        test = self
        web_ui.http_requests.Session = lambda: TestRulePacks.FakeDashboard(test, **kw)

    def _dash_post(self, **body):
        data = dict({'action': 'import', 'url': 'https://dash.example.com', 'username': 'admin',
                     'password': 'S3cret-pass', 'verify_tls': True}, **body)
        return self.client.post('/api/packs/jt-testscript/dashboard', json=data)

    def test_pack_dashboard_imports_with_xsrf_and_records_the_objects(self):
        self._dash_pack()
        info = self.client.get('/api/packs/jt-testscript/dashboard').get_json()
        self.assertEqual(info['objects'], 2)
        resp = self._dash_post()
        data = resp.get_json()
        self.assertEqual(resp.status_code, 200, data)
        self.assertEqual(data['link'], 'https://dash.example.com/app/dashboards#/view/jt-pack-jt-testscript-dashboard')
        posts = [c for c in self.dash.calls if c[0] == 'POST']
        self.assertTrue(posts[0][1].endswith('/api/saved_objects/_import?overwrite=true'))
        self.assertEqual(posts[0][2].get('osd-xsrf'), 'true')
        self.assertNotIn('securitytenant', posts[0][2], 'multitenancy is off: no tenant header')
        state = json.load(io.open(os.path.join(self.tmp, 'etc/jt-packs/jt-testscript.json'), encoding='utf-8'))
        self.assertEqual(len(state['dashboard']['objects']), 2)
        self.assertNotIn('S3cret-pass', json.dumps(state), 'the password must never be stored')

    def test_pack_dashboard_goes_to_the_global_tenant_when_multitenancy_is_on(self):
        self._dash_pack(account_tenant='__user__')
        self.assertEqual(self._dash_post().status_code, 200)
        post = [c for c in self.dash.calls if c[0] == 'POST'][0]
        self.assertEqual(post[2].get('securitytenant'), 'global')

    def test_pack_dashboard_reports_refusals_and_missing_pattern(self):
        # scope "login" tells the browser's import-all loop to stop at the first pack;
        # a failure of one pack's import has no scope, so the loop goes on.
        self._dash_pack(status=401)
        refused = self._dash_post().get_json()
        self.assertIn('refused', refused['error'])
        self.assertEqual(refused.get('scope'), 'login')
        web_ui.http_requests.Session = lambda: TestRulePacks.FakeDashboard(self, pattern=404)
        resp = self._dash_post()
        self.assertEqual(resp.status_code, 400)
        self.assertIn('wazuh-alerts-*', resp.get_json()['error'])
        self.assertEqual(resp.get_json().get('scope'), 'login')
        self.assertFalse([c for c in self.dash.calls if c[0] == 'POST'], 'nothing imported without the pattern')
        web_ui.http_requests.Session = lambda: TestRulePacks.FakeDashboard(self, import_ok=False)
        failed = self._dash_post().get_json()
        self.assertIn('Import failed', failed['error'])
        self.assertNotIn('scope', failed, 'one pack failing must not stop the others')
        self.assertEqual(self._dash_post(url='ftp://dash.example.com').get_json().get('scope'), 'login')

    def test_pack_dashboard_validates_address_and_credentials(self):
        self._dash_pack()
        for body in ({'url': 'ftp://dash.example.com'}, {'url': 'https://user:pw@dash.example.com'},
                     {'url': 'https://dash.example.com/app?x=1'}, {'password': ''}, {'action': 'drop'}):
            with self.subTest(body=body):
                self.assertEqual(self._dash_post(**body).status_code, 400)

    def test_all_installed_pack_dashboards_import_with_one_login(self):
        self._dash_pack()
        info = self.client.get('/api/packs/dashboards').get_json()
        self.assertIn('jt-testscript', info['packs'])
        resp = self.client.post('/api/packs/dashboards', json={
            'url': 'https://dash.example.com', 'username': 'admin', 'password': 'S3cret-pass'})
        data = resp.get_json()
        self.assertEqual(resp.status_code, 200, data)
        mine = [r for r in data['results'] if r['pack'] == 'jt-testscript'][0]
        self.assertTrue(mine['ok'], mine)
        self.assertEqual(data['failed'], 0)
        state = json.load(io.open(os.path.join(self.tmp, 'etc/jt-packs/jt-testscript.json'), encoding='utf-8'))
        self.assertEqual(len(state['dashboard']['objects']), 2)
        self.assertNotIn('S3cret-pass', json.dumps(state))
        bad = self.client.post('/api/packs/dashboards', json={'url': 'https://dash.example.com', 'username': 'admin'})
        self.assertEqual(bad.status_code, 400, 'no password: nothing is attempted')

    def test_pack_dashboard_follows_the_interface_language(self):
        # 2026-10-30: one edition per language instead of bilingual labels
        self._dash_pack()
        self.assertEqual(self._dash_post(lang='zh-TW').status_code, 200)
        self.assertEqual(self.dash.posted_file, 'jt-testscript.zh-TW.ndjson')
        self.assertEqual(self._dash_post(lang='en').status_code, 200)
        self.assertEqual(self.dash.posted_file, 'jt-testscript.ndjson')
        self.assertEqual(self._dash_post(lang='ja').status_code, 200)
        self.assertEqual(self.dash.posted_file, 'jt-testscript.ndjson', 'Japanese gets English')

    def test_pack_dashboard_remove_deletes_every_object(self):
        self._dash_pack()
        self.assertEqual(self._dash_post().status_code, 200)
        resp = self._dash_post(action='remove')
        self.assertEqual(resp.status_code, 200, resp.get_json())
        deletes = [c[1] for c in self.dash.calls if c[0] == 'DELETE']
        self.assertTrue(any(u.endswith('/api/saved_objects/dashboard/jt-pack-jt-testscript-dashboard') for u in deletes))
        self.assertTrue(any(u.endswith('/api/saved_objects/visualization/jt-pack-jt-testscript-count') for u in deletes),
                        'an object already gone (404) is fine')
        state = json.load(io.open(os.path.join(self.tmp, 'etc/jt-packs/jt-testscript.json'), encoding='utf-8'))
        self.assertNotIn('dashboard', state)

    def test_rewriting_the_schedule_needs_the_pack_installed(self):
        self._fake_pack('jt-testscript', self._script_manifest(),
                        {'rules/r.xml': self.RULE_XML, 'scripts/upd.py': self.SCRIPT_BODY})
        self.assertEqual(self.client.post('/api/packs/jt-testscript/schedule').status_code, 400)
        self.assertEqual(self.client.post('/api/packs/no-such-pack/schedule').status_code, 404)

    def test_the_schedule_names_the_system_python_not_the_running_one(self):
        # v1.16.0: run from Wazuh's framework python, the tool wrote that interpreter
        # into the schedule, and it has no CA certificates (Zulip TLS failed).
        fake = os.path.join(self.tmp, 'system-python3')
        with open(fake, 'w') as fh:
            fh.write('#!/bin/sh\n')
        os.chmod(fake, 0o755)
        self.addCleanup(setattr, web_ui, 'PACK_SYSTEM_PYTHON', web_ui.PACK_SYSTEM_PYTHON)
        web_ui.PACK_SYSTEM_PYTHON = fake
        self._fake_pack('jt-testscript', self._script_manifest(),
                        {'rules/r.xml': self.RULE_XML, 'scripts/upd.py': self.SCRIPT_BODY})
        resp = self.client.post('/api/packs/jt-testscript/install')
        self.assertEqual(resp.status_code, 200, resp.get_json())
        line = [l for l in io.open(os.path.join(self._cron_dir, 'jt-jt-testscript'), encoding='utf-8').read().splitlines()
                if 'upd.py' in l][0]
        self.assertIn(' root %s ' % fake, line)
        # without it, the running interpreter is the fallback
        web_ui.PACK_SYSTEM_PYTHON = os.path.join(self.tmp, 'missing-python3')
        self.assertEqual(self.client.delete('/api/packs/jt-testscript').status_code, 200)
        self.assertEqual(self.client.post('/api/packs/jt-testscript/install').status_code, 200)
        line = [l for l in io.open(os.path.join(self._cron_dir, 'jt-jt-testscript'), encoding='utf-8').read().splitlines()
                if 'upd.py' in l][0]
        self.assertIn(' root %s ' % sys.executable, line)

    def test_uninstall_removes_the_script(self):
        self._fake_pack('jt-testscript', self._script_manifest(),
                        {'rules/r.xml': self.RULE_XML, 'scripts/upd.py': self.SCRIPT_BODY})
        self.client.post('/api/packs/jt-testscript/install')
        script = os.path.join(self.tmp, 'etc/jt-packs/bin/upd.py')
        self.assertTrue(os.path.isfile(script))
        resp = self.client.delete('/api/packs/jt-testscript')
        self.assertEqual(resp.status_code, 200, resp.get_json())
        self.assertFalse(os.path.isfile(script),
                         'a cron entry pointing at a deleted script would fail forever')

    def test_a_malformed_cron_schedule_is_refused_and_rolled_back(self):
        self._fake_pack('jt-testscript', self._script_manifest(cron='17 */6 * * * ; rm -rf /'),
                        {'rules/r.xml': self.RULE_XML, 'scripts/upd.py': self.SCRIPT_BODY})
        resp = self.client.post('/api/packs/jt-testscript/install')
        self.assertEqual(resp.status_code, 400)
        self.assertTrue(resp.get_json().get('rolled_back'))
        self.assertFalse(os.path.isfile(os.path.join(self.tmp, 'etc/rules/r.xml')),
                         'a refused install must not leave its rule file behind')

    def test_existing_agent_group_config_is_never_overwritten(self):
        """Someone else's group config may hold settings this pack knows nothing of."""
        manifest = self._script_manifest()
        del manifest['scripts']
        manifest['agent_group'] = {'name': 'testgrp', 'config': 'agent.conf'}
        self._fake_pack('jt-testscript', manifest,
                        {'rules/r.xml': self.RULE_XML,
                         'agent/agent.conf': '<agent_config><!-- from pack --></agent_config>\n'})
        gdir = os.path.join(self.tmp, 'etc/shared/testgrp')
        os.makedirs(gdir, exist_ok=True)
        with io.open(os.path.join(gdir, 'agent.conf'), 'w', encoding='utf-8') as fh:
            fh.write('<agent_config><!-- pre-existing --></agent_config>\n')
        resp = self.client.post('/api/packs/jt-testscript/install')
        self.assertEqual(resp.status_code, 200, resp.get_json())
        with io.open(os.path.join(gdir, 'agent.conf'), encoding='utf-8') as fh:
            self.assertIn('pre-existing', fh.read())
        self.assertTrue((resp.get_json().get('agent_group') or {}).get('already_present'))

    def test_agent_group_is_created_when_absent(self):
        manifest = self._script_manifest()
        del manifest['scripts']
        manifest['agent_group'] = {'name': 'newgrp', 'config': 'agent.conf'}
        self._fake_pack('jt-testscript', manifest,
                        {'rules/r.xml': self.RULE_XML,
                         'agent/agent.conf': '<agent_config><!-- from pack --></agent_config>\n'})
        resp = self.client.post('/api/packs/jt-testscript/install')
        self.assertEqual(resp.status_code, 200, resp.get_json())
        self.assertTrue(os.path.isfile(os.path.join(self.tmp, 'etc/shared/newgrp/agent.conf')))
        self.assertIn('assign agents', resp.get_json()['message'])

    def test_uninstalling_something_not_installed_is_404(self):
        self.assertEqual(self.client.delete('/api/packs/jt-ioc').status_code, 404)

    def test_unknown_pack_is_rejected(self):
        self.assertEqual(self.client.post('/api/packs/nope/install').status_code, 404)
        self.assertEqual(self.client.get('/api/packs/nope').status_code, 404)

    def test_pack_ids_cannot_escape_the_catalogue(self):
        for bad in ['..', '../../etc', 'a b']:
            with self.subTest(pack=bad):
                self.assertIn(self.client.get('/api/packs/' + bad).status_code, (400, 404, 301, 308))

    def test_requires_authentication(self):
        anon = web_ui.create_app().test_client()
        self.assertEqual(anon.get('/api/packs').status_code, 401)
        self.assertEqual(anon.post('/api/packs/jt-ioc/install').status_code, 401)
        self.assertEqual(anon.delete('/api/packs/jt-ioc').status_code, 401)


# --------------------------------------------------------------------------
# Front-end assets embedded in the template
# --------------------------------------------------------------------------

class TestPackUpdate(PackFixture):
    """Updating an installed pack to the catalogue's newer version.

    A scratch catalogue holds a small pack, jt-test, written first as 1.0 and
    then rewritten as 1.1, so every kind of change between two versions can be
    produced on purpose: a rule changed, added and dropped, a list added and
    dropped, a list the site owns, a script, agent-group files, a new step.
    """

    def setUp(self):
        super().setUp()
        import tempfile
        self.cat = tempfile.mkdtemp(prefix='jtpack-cat-')
        self.addCleanup(__import__('shutil').rmtree, self.cat, True)
        self.addCleanup(setattr, web_ui, 'PACKS_DIR', web_ui.PACKS_DIR)
        web_ui.PACKS_DIR = self.cat
        self.write_version('1.0')

    RULE = '<group name="jt_test,">\n  <rule id="%s" level="%d">\n    <match>%s</match>\n    <description>test %s</description>\n  </rule>\n</group>\n'

    def write_version(self, version):
        import hashlib, json as _json, shutil as _sh
        pdir = os.path.join(self.cat, 'jt-test')
        _sh.rmtree(pdir, ignore_errors=True)
        for sub in ('rules', 'lists', 'scripts', 'agent'):
            os.makedirs(os.path.join(pdir, sub))
        v11 = version == '1.1'
        files = {
            ('rule', 'zz-990000-test.xml'): self.RULE % ('990001', 4 if v11 else 3, 'alpha', 'alpha'),
            ('list', 'jt-test-approved'): 'shipped-in-%s:x\n' % version,
        }
        if v11:
            files[('rule', 'zz-990200-new.xml')] = self.RULE % ('990201', 3, 'gamma', 'gamma')
            files[('list', 'jt-test-new')] = 'new:x\n'
        else:
            files[('rule', 'zz-990100-old.xml')] = self.RULE % ('990101', 3, 'beta', 'beta')
            files[('list', 'jt-test-old')] = 'old:x\n'
        entries = []
        for (kind, name), body in files.items():
            sub = 'rules' if kind == 'rule' else 'lists'
            with io.open(os.path.join(pdir, sub, name), 'w', encoding='utf-8') as fh:
                fh.write(body)
            e = {'type': kind, 'name': name, 'dest': 'etc/%s/%s' % (sub, name),
                 'sha256': hashlib.sha256(body.encode()).hexdigest()}
            if kind == 'list':
                e['declare'] = True
                e['keep'] = name == 'jt-test-approved'
            entries.append(e)
        with io.open(os.path.join(pdir, 'scripts', 'jt-test-updater.py'), 'w', encoding='utf-8') as fh:
            fh.write('print("%s")\n' % version)
        with io.open(os.path.join(pdir, 'agent', 'agent.conf'), 'w', encoding='utf-8') as fh:
            fh.write('<agent_config><!-- %s --></agent_config>\n' % ('1.1' if v11 else '1.0'))
        with io.open(os.path.join(pdir, 'agent', 'x.rules'), 'w', encoding='utf-8') as fh:
            fh.write('-w /tmp -p x -k t\n')
        agent_files = ['x.rules']
        if v11:
            with io.open(os.path.join(pdir, 'agent', 'y.ps1'), 'w', encoding='utf-8') as fh:
                fh.write('Write-Output 1\n')
            agent_files.append('y.ps1')
        setup = [{'platform': 'manager', 'required': True, 'title': 'Install', 'title_zh': '安裝',
                  'body': 'b', 'body_zh': 'b'}]
        if v11:
            setup.append({'platform': 'windows', 'required': False, 'title': 'New agent step',
                          'title_zh': '新步驟', 'body': 'b', 'body_zh': 'b', 'since': '1.1'})
        manifest = {'id': 'jt-test', 'name': 'Test', 'version': version, 'rule_id_range': '990000-990299',
                    'files': entries,
                    'scripts': [{'name': 'jt-test-updater.py', 'dest': 'etc/jt-packs/bin/jt-test-updater.py',
                                 'cron': '0 * * * *'}],
                    'agent_group': {'name': 'jt-test', 'config': 'agent.conf', 'files': agent_files},
                    'setup': setup}
        with io.open(os.path.join(pdir, 'manifest.json'), 'w', encoding='utf-8') as fh:
            _json.dump(manifest, fh)

    def path(self, rel):
        return os.path.join(self.tmp, rel)

    @staticmethod
    def slurp(path):
        with io.open(path, encoding='utf-8') as fh:
            return fh.read()

    def read(self, rel):
        return self.slurp(self.path(rel))

    def write(self, rel, body):
        os.makedirs(os.path.dirname(self.path(rel)), exist_ok=True)
        with io.open(self.path(rel), 'w', encoding='utf-8') as fh:
            fh.write(body)

    def install(self):
        r = self.client.post('/api/packs/jt-test/install', json={})
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))

    def plan(self):
        r = self.client.get('/api/packs/jt-test/update')
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
        return r.get_json()

    @staticmethod
    def actions(plan):
        return {f['dest']: f['action'] for f in plan['files']}

    def state(self):
        with io.open(self.path('etc/jt-packs/jt-test.json'), encoding='utf-8') as fh:
            return json.load(fh)

    def listed(self):
        r = self.client.get('/api/packs')
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
        body = r.get_json()
        return body, next(p for p in body['packs'] if p['id'] == 'jt-test')

    def set_installed_version(self, version):
        st = self.state()
        st['version'] = version
        self.write('etc/jt-packs/jt-test.json', json.dumps(st))

    def test_the_list_shows_the_installed_and_the_available_version(self):
        body, p = self.listed()
        self.assertEqual((p['version_status'], p['installed_version'], p['update_available']),
                         ('not-installed', None, False))
        self.install()
        body, p = self.listed()
        self.assertEqual((p['version_status'], p['installed_version'], p['version']),
                         ('current', '1.0', '1.0'))
        self.assertEqual(body['updates'], 0)
        self.write_version('1.1')
        body, p = self.listed()
        self.assertEqual((p['version_status'], p['installed_version'], p['version'], p['update_available']),
                         ('update', '1.0', '1.1', True))
        self.assertEqual(body['updates'], 1)
        d = self.client.get('/api/packs/jt-test').get_json()
        self.assertEqual((d['version_status'], d['installed_version']), ('update', '1.0'))

    def test_an_older_copy_in_the_tool_is_not_offered_as_an_update(self):
        # 3.10 is newer than 3.9, and a tool rolled back to an older catalogue
        # must not call going back an "update"
        self.install()
        self.set_installed_version('1.10')
        self.write_version('1.1')
        body, p = self.listed()
        self.assertEqual((p['version_status'], p['update_available']), ('newer', False))
        self.assertEqual(body['updates'], 0)
        self.set_installed_version('1.0.0')
        self.write_version('1.0')
        self.assertEqual(self.listed()[1]['version_status'], 'current')

    def test_files_in_place_without_a_record_show_the_version_they_match(self):
        import shutil as _sh
        pdir = os.path.join(self.cat, 'jt-test')
        for name, sub in (('zz-990000-test.xml', 'rules'), ('zz-990100-old.xml', 'rules'),
                          ('jt-test-approved', 'lists'), ('jt-test-old', 'lists')):
            _sh.copy(os.path.join(pdir, sub, name), self.path('etc/%s/%s' % (sub, name)))
        p = self.listed()[1]
        self.assertEqual((p['version_status'], p['installed_version']), ('untracked', '1.0'))
        self.write('etc/rules/zz-990000-test.xml', '<group name="x,"></group>\n')
        p = self.listed()[1]
        self.assertEqual((p['version_status'], p['installed_version']), ('untracked', None))

    def test_the_plan_names_what_happens_to_every_file(self):
        self.install()
        self.write('etc/lists/jt-test-approved', 'site-approved:x\n')
        self.write_version('1.1')
        plan = self.plan()
        self.assertEqual((plan['from'], plan['to'], plan['direction']), ('1.0', '1.1', 'up'))
        self.assertEqual(self.actions(plan), {
            'etc/rules/zz-990000-test.xml': 'update',
            'etc/rules/zz-990200-new.xml': 'add',
            'etc/rules/zz-990100-old.xml': 'remove',
            'etc/lists/jt-test-approved': 'keep',
            'etc/lists/jt-test-new': 'add',
            'etc/lists/jt-test-old': 'remove',
            'etc/jt-packs/bin/jt-test-updater.py': 'update',
        })
        self.assertEqual({g['file']: g['action'] for g in plan['group']['files']},
                         {'agent.conf': 'update', 'x.rules': 'same', 'y.ps1': 'add'})
        self.assertEqual(plan['lists'], {'declare': ['etc/lists/jt-test-new'],
                                         'undeclare': ['etc/lists/jt-test-old']})
        self.assertEqual([st['title'] for st in plan['setup_new']], ['New agent step'])
        self.assertEqual(plan['needs_choice'], [])
        # nothing written by looking
        self.assertIn('level="3"', self.read('etc/rules/zz-990000-test.xml'))

    def test_update_applies_the_new_version_and_leaves_site_data(self):
        self.install()
        self.write('etc/lists/jt-test-approved', 'site-approved:x\n')
        self.write_version('1.1')
        r = self.client.post('/api/packs/jt-test/update', json={})
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
        body = r.get_json()
        self.assertIn('level="4"', self.read('etc/rules/zz-990000-test.xml'))
        self.assertTrue(os.path.isfile(self.path('etc/rules/zz-990200-new.xml')))
        self.assertFalse(os.path.exists(self.path('etc/rules/zz-990100-old.xml')))
        self.assertEqual(self.read('etc/lists/jt-test-approved'), 'site-approved:x\n')
        self.assertIn('<list>etc/lists/jt-test-new</list>', self.conf())
        self.assertNotIn('<list>etc/lists/jt-test-old</list>', self.conf())
        self.assertIn('1.1', self.read('etc/jt-packs/bin/jt-test-updater.py'))
        self.assertIn('<!-- 1.1 -->', self.read('etc/shared/jt-test/agent.conf'))
        self.assertTrue(os.path.isfile(self.path('etc/shared/jt-test/y.ps1')))
        self.assertTrue(body['group_changed'])
        self.assertEqual([st['title'] for st in body['setup_new']], ['New agent step'])
        st = self.state()
        self.assertEqual(st['version'], '1.1')
        self.assertEqual([(h['from'], h['to']) for h in st['history']], [('1.0', '1.1')])
        # a second look finds nothing left to do
        self.assertTrue(all(a in ('same', 'keep') for a in self.actions(self.plan()).values()))

    def test_a_rule_edited_on_the_manager_is_left_unless_asked(self):
        self.install()
        self.write('etc/rules/zz-990000-test.xml', self.RULE % ('990001', 9, 'alpha', 'site edit'))
        self.write_version('1.1')
        plan = self.plan()
        self.assertEqual(self.actions(plan)['etc/rules/zz-990000-test.xml'], 'modified')
        self.assertIn('etc/rules/zz-990000-test.xml', plan['needs_choice'])
        r = self.client.post('/api/packs/jt-test/update', json={}).get_json()
        self.assertIn('etc/rules/zz-990000-test.xml', r['left'])
        self.assertIn('site edit', self.read('etc/rules/zz-990000-test.xml'))
        # still reads as changed afterwards, and the operator can replace it later
        self.assertEqual(self.actions(self.plan())['etc/rules/zz-990000-test.xml'], 'modified')
        r = self.client.post('/api/packs/jt-test/update', json={'overwrite_modified': True}).get_json()
        self.assertTrue(r['success'], r)
        self.assertIn('level="4"', self.read('etc/rules/zz-990000-test.xml'))
        backups = [h['backup_dir'] for h in self.state()['history']]
        saved = os.path.join(backups[-1], 'etc__rules__zz-990000-test.xml')
        self.assertIn('site edit', self.slurp(saved))

    def test_an_update_leaves_an_unchanged_schedule_untouched(self):
        # Rewriting it moved only the mtime, which FIM on /etc/cron.d reported as a
        # modified scheduled task (jt-zimbra 100940, level 13) on every update.
        self.install()
        cron = os.path.join(self._cron_dir, 'jt-jt-test')
        body = self.slurp(cron)
        os.utime(cron, (1000000000, 1000000000))
        self.write_version('1.1')
        r = self.client.post('/api/packs/jt-test/update', json={})
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
        self.assertEqual(os.stat(cron).st_mtime, 1000000000)
        self.assertEqual(self.slurp(cron), body)
        # a schedule that differs is written
        with io.open(cron, 'w', encoding='utf-8') as fh:
            fh.write('# edited\n')
        self.write_version('1.2')
        r = self.client.post('/api/packs/jt-test/update', json={})
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
        self.assertEqual(self.slurp(cron), body)

    def test_a_failed_ruleset_check_rolls_the_whole_update_back(self):
        self.install()
        conf_before = self.conf()
        cron = os.path.join(self._cron_dir, 'jt-jt-test')
        cron_before = self.slurp(cron)
        self.write_version('1.1')
        self._write_analysisd(self.ANALYSISD_BAD)
        r = self.client.post('/api/packs/jt-test/update', json={})
        self.assertEqual(r.status_code, 400, r.get_data(as_text=True))
        self.assertTrue(r.get_json()['rolled_back'])
        self.assertIn('level="3"', self.read('etc/rules/zz-990000-test.xml'))
        self.assertTrue(os.path.isfile(self.path('etc/rules/zz-990100-old.xml')))
        self.assertFalse(os.path.exists(self.path('etc/rules/zz-990200-new.xml')))
        self.assertFalse(os.path.exists(self.path('etc/shared/jt-test/y.ps1')))
        self.assertIn('<!-- 1.0 -->', self.read('etc/shared/jt-test/agent.conf'))
        self.assertIn('1.0', self.read('etc/jt-packs/bin/jt-test-updater.py'))
        self.assertEqual(self.conf(), conf_before)
        self.assertEqual(self.slurp(cron), cron_before)
        self.assertEqual(self.state()['version'], '1.0')

    def test_removing_after_an_update_restores_the_original_and_keeps_site_lists(self):
        self.write('etc/rules/zz-990000-test.xml', '<!-- the site file this pack replaced -->\n')
        self.install()
        self.write('etc/lists/jt-test-approved', 'site-approved:x\n')
        self.write_version('1.1')
        self.assertTrue(self.client.post('/api/packs/jt-test/update', json={}).get_json()['success'])
        r = self.client.delete('/api/packs/jt-test', json={})
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
        self.assertEqual(self.read('etc/rules/zz-990000-test.xml'), '<!-- the site file this pack replaced -->\n')
        self.assertFalse(os.path.exists(self.path('etc/rules/zz-990200-new.xml')))
        self.assertEqual(self.read('etc/lists/jt-test-approved'), 'site-approved:x\n')
        self.assertIn('etc/lists/jt-test-approved', r.get_json()['kept'])

    def test_an_agent_group_file_the_site_edited_is_not_overwritten(self):
        self.install()
        self.write('etc/shared/jt-test/agent.conf', '<agent_config><!-- site --></agent_config>\n')
        self.write_version('1.1')
        self.assertEqual({g['file']: g['action'] for g in self.plan()['group']['files']}['agent.conf'], 'modified')
        r = self.client.post('/api/packs/jt-test/update', json={}).get_json()
        self.assertIn('etc/shared/jt-test/agent.conf', r['left'])
        self.assertIn('<!-- site -->', self.read('etc/shared/jt-test/agent.conf'))
        self.assertTrue(os.path.isfile(self.path('etc/shared/jt-test/y.ps1')))

    def test_an_install_recorded_before_group_hashes_is_treated_as_edited(self):
        """Installs from before 1.11.6 kept no hashes for the agent group, so a
        differing file there cannot be told apart from a site edit."""
        self.install()
        st = self.state()
        st['agent_group'].pop('hashes', None)
        with io.open(self.path('etc/jt-packs/jt-test.json'), 'w', encoding='utf-8') as fh:
            json.dump(st, fh)
        self.write_version('1.1')
        group = {g['file']: g['action'] for g in self.plan()['group']['files']}
        self.assertEqual(group, {'agent.conf': 'modified', 'x.rules': 'same', 'y.ps1': 'add'})

    def test_a_site_list_present_before_install_is_never_replaced(self):
        self.write('etc/lists/jt-test-approved', 'already-here:x\n')
        self.install()
        self.assertEqual(self.read('etc/lists/jt-test-approved'), 'already-here:x\n')
        self.assertIn('<list>etc/lists/jt-test-approved</list>', self.conf())
        r = self.client.delete('/api/packs/jt-test', json={})
        self.assertEqual(r.status_code, 200)
        self.assertEqual(self.read('etc/lists/jt-test-approved'), 'already-here:x\n')

    def test_removal_uses_the_catalogue_for_records_without_keep(self):
        """Records written before keep existed: an edited site list used to make
        removal refuse, and force then deleted the site's data."""
        self.install()
        st = self.state()
        for e in st['files']:
            e.pop('keep', None)
            e.pop('written', None)
        with io.open(self.path('etc/jt-packs/jt-test.json'), 'w', encoding='utf-8') as fh:
            json.dump(st, fh)
        self.write('etc/lists/jt-test-approved', 'site-approved:x\n')
        r = self.client.delete('/api/packs/jt-test', json={})
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
        self.assertEqual(self.read('etc/lists/jt-test-approved'), 'site-approved:x\n')

    def test_registering_files_already_in_place_does_not_make_them_originals(self):
        """A pack copied in by hand and then installed through the tool to record
        it: the files on disk are the pack's own. Treated as site originals, a
        later removal would put them straight back instead of removing them."""
        pdir = os.path.join(self.cat, 'jt-test')
        for sub, name in (('rules', 'zz-990000-test.xml'), ('rules', 'zz-990100-old.xml')):
            self.write('etc/%s/%s' % (sub, name), self.slurp(os.path.join(pdir, sub, name)))
        self.write('etc/jt-packs/bin/jt-test-updater.py', self.slurp(os.path.join(pdir, 'scripts', 'jt-test-updater.py')))
        self.install()
        self.assertEqual(self.state()['replaced'], [])
        r = self.client.delete('/api/packs/jt-test', json={})
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
        self.assertFalse(os.path.exists(self.path('etc/rules/zz-990000-test.xml')))
        self.assertFalse(os.path.exists(self.path('etc/rules/zz-990100-old.xml')))

    def test_an_existing_group_records_only_the_files_that_are_the_packs(self):
        pdir = os.path.join(self.cat, 'jt-test')
        self.write('etc/shared/jt-test/agent.conf', self.slurp(os.path.join(pdir, 'agent', 'agent.conf')))
        self.write('etc/shared/jt-test/x.rules', '-w /home -p x -k site\n')
        self.install()
        self.assertEqual(sorted(self.state()['agent_group']['hashes']), ['agent.conf'])
        self.write_version('1.1')
        group = {g['file']: g['action'] for g in self.plan()['group']['files']}
        self.assertEqual(group, {'agent.conf': 'update', 'x.rules': 'modified', 'y.ps1': 'add'})

    def test_updating_needs_an_installed_pack(self):
        self.assertEqual(self.client.get('/api/packs/jt-test/update').status_code, 400)
        self.assertEqual(self.client.post('/api/packs/jt-test/update', json={}).status_code, 400)
        self.assertEqual(self.client.get('/api/packs/no-such-pack/update').status_code, 404)


class PackArFixture(PackFixture):
    """Active response a pack offers: opt-in, on every node, reversible.

    Blocking is the one thing a pack can do that hurts when a rule is wrong,
    so the properties under test are the ones that keep a mistake small:
    nothing happens without an explicit switch, a node that rejects the block
    puts every node back, disabling leaves ossec.conf exactly as it was, and
    removing the pack takes its responses with it.
    """

    CONF = ('<ossec_config>\n  <global>\n    <white_list>127.0.0.1</white_list>\n  </global>\n'
            '  <ruleset>\n    <list>etc/lists/audit-keys</list>\n  </ruleset>\n'
            '  <command>\n    <name>firewall-drop</name>\n    <executable>firewall-drop</executable>\n'
            '    <timeout_allowed>yes</timeout_allowed>\n  </command>\n'
            '  <!-- <command><name>commented-out</name></command> -->\n'
            '</ossec_config>\n')

    def setUp(self):
        super().setUp()
        import hashlib
        import shutil
        import tempfile
        self.cat = tempfile.mkdtemp(prefix='jtpack-cat-')
        self.addCleanup(shutil.rmtree, self.cat, True)
        self.addCleanup(setattr, web_ui, 'PACKS_DIR', web_ui.PACKS_DIR)
        web_ui.PACKS_DIR = self.cat
        with io.open(os.path.join(self.tmp, 'etc/ossec.conf'), 'w', encoding='utf-8') as fh:
            fh.write(self.CONF)
        pdir = os.path.join(self.cat, 'jt-artest')
        os.makedirs(os.path.join(pdir, 'rules'))
        rule = ('<group name="t,">\n  <rule id="990001" level="10">\n    <match>x</match>\n'
                '    <description>t</description>\n  </rule>\n</group>\n')
        with io.open(os.path.join(pdir, 'rules', 'zz-990000-t.xml'), 'w', encoding='utf-8') as fh:
            fh.write(rule)
        self.manifest = {
            'id': 'jt-artest', 'name': 'AR test', 'version': '1.0', 'rule_id_range': '990000-990099',
            'files': [{'type': 'rule', 'name': 'zz-990000-t.xml', 'dest': 'etc/rules/zz-990000-t.xml',
                       'sha256': hashlib.sha256(rule.encode()).hexdigest()}],
            'active_response': [
                {'id': 'block-brute', 'command': 'firewall-drop', 'rules_id': ['990001'],
                 'location': 'local', 'timeout': 600, 'title': 'Block', 'body': 'Blocks the source.'},
                {'id': 'one-agent', 'command': 'firewall-drop', 'rules_id': ['990001'],
                 'location': 'defined-agent', 'timeout': 600, 'title': 'On one agent', 'body': 'b'},
                {'id': 'needs-cmd', 'command': 'commented-out', 'rules_id': ['990001'],
                 'location': 'local', 'timeout': 600, 'title': 'Custom', 'body': 'b'},
                {'id': 'bad--id', 'command': 'firewall-drop', 'rules_id': ['990001'],
                 'location': 'local', 'timeout': 600},
                {'id': 'bad-location', 'command': 'firewall-drop', 'rules_id': ['990001'],
                 'location': 'everywhere', 'timeout': 600},
            ]}
        self.write_manifest()

        # The manager's answers: which rules are loaded, which node this is,
        # when analysisd started. Peer configurations live in self.peer_conf.
        self.loaded_rules = {'990001'}
        self.analysisd_started = '2020-01-01T00:00:00+00:00'
        self.peer_conf, self.peer_valid, self.peer_readable = {}, True, True
        self.nodes = [{'name': 'node01', 'type': 'master', 'ip': '127.0.0.1'}]

        def fake_request(_self, method, endpoint, data=None, params=None):
            self.api_calls.append((method, endpoint, params))
            if endpoint == '/rules':
                wanted = (params or {}).get('rule_ids', '').split(',')
                return {'error': 0, 'data': {'affected_items': [
                    {'id': int(r)} for r in wanted if r in self.loaded_rules]}}
            if endpoint == '/cluster/local/info':
                return {'error': 0, 'data': {'affected_items': [{'node': 'node01'}]}}
            if endpoint.endswith('/daemons/stats'):
                return {'error': 0, 'data': {'affected_items': [
                    {'name': 'wazuh-analysisd', 'uptime': self.analysisd_started}]}}
            if endpoint.endswith('/configuration/validation'):
                status = 'OK' if self.peer_valid else 'KO'
                return {'error': 0, 'data': {'affected_items': [
                    {'name': endpoint.split('/')[2], 'status': status,
                     'details': [] if self.peer_valid else ['Invalid command']}], 'failed_items': []}}
            return self.api_reply

        def fake_raw(_self, method, endpoint, body=None, params=None,
                     content_type='application/octet-stream'):
            node = endpoint.split('/')[2]
            if method == 'GET':
                if not self.peer_readable:
                    return False, 'node unreachable'
                return True, self.peer_conf.get(node, self.CONF)
            self.peer_conf[node] = body
            return True, 'ok'

        real_request, real_raw = web_ui.WazuhAPISession.request, web_ui.WazuhAPISession.request_raw
        web_ui.WazuhAPISession.request = fake_request
        web_ui.WazuhAPISession.request_raw = fake_raw
        self.addCleanup(setattr, web_ui.WazuhAPISession, 'request_raw', real_raw)
        web_ui.WazuhAPISession.get_nodes = lambda _self: self.nodes

    def write_manifest(self):
        with io.open(os.path.join(self.cat, 'jt-artest', 'manifest.json'), 'w', encoding='utf-8') as fh:
            json.dump(self.manifest, fh)

    def install(self):
        r = self.client.post('/api/packs/jt-artest/install', json={})
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))

    def switch(self, ar_id, enabled, **extra):
        return self.client.post('/api/packs/jt-artest/active-response/' + ar_id,
                                json={'enabled': enabled, **extra})

    def state(self):
        with io.open(os.path.join(self.tmp, 'etc/jt-packs/jt-artest.json'), encoding='utf-8') as fh:
            return json.load(fh)

    def two_nodes(self):
        self.nodes = [{'name': 'node01', 'type': 'master', 'ip': '127.0.0.1'},
                      {'name': 'node02', 'type': 'worker', 'ip': '192.0.2.2'}]


class TestPackActiveResponse(PackArFixture):
    """The pack dialog's switch for each response (fixture in PackArFixture)."""

    def test_installing_the_pack_enables_nothing(self):
        self.install()
        self.assertNotIn('<active-response>', self.conf())

    def test_enable_writes_a_marked_block_and_disable_restores_the_file_exactly(self):
        self.install()
        before = self.conf()
        r = self.switch('block-brute', True)
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
        conf = self.conf()
        self.assertIn('<!-- jt-wazuh-mgr active-response jt-artest/block-brute begin -->', conf)
        self.assertIn('<command>firewall-drop</command>', conf)
        self.assertIn('<rules_id>990001</rules_id>', conf)
        self.assertIn('<timeout>600</timeout>', conf)
        self.assertLess(conf.index('<active-response>'), conf.rindex('</ossec_config>'))
        self.assertEqual(r.get_json()['changed_nodes'], ['node01'])
        self.assertTrue(r.get_json()['restart_required'])
        self.assertIn('block-brute', self.state()['active_response'])
        self.assertEqual(self.state()['ar_restart_pending'], ['node01'])

        again = self.switch('block-brute', True)
        self.assertEqual(again.get_json()['changed_nodes'], [], 'enabling twice wrote a second block')
        self.assertEqual(self.conf().count('<active-response>'), 1)

        off = self.switch('block-brute', False)
        self.assertEqual(off.status_code, 200)
        self.assertEqual(self.conf(), before, 'disabling did not leave ossec.conf as it was')
        self.assertNotIn('block-brute', self.state().get('active_response', {}))

    def test_markers_are_valid_xml_comments(self):
        self.install()
        self.switch('block-brute', True)
        for comment in re.findall(r'<!--(.*?)-->', self.conf(), re.S):
            self.assertNotIn('--', comment, 'an XML comment may not contain "--"')

    def test_enabling_needs_an_installed_pack(self):
        r = self.switch('block-brute', True)
        self.assertEqual(r.status_code, 409)
        self.assertNotIn('<active-response>', self.conf())

    def test_rules_the_manager_has_not_loaded_are_refused(self):
        self.install()
        self.loaded_rules = set()
        r = self.switch('block-brute', True)
        self.assertEqual(r.status_code, 409)
        self.assertEqual(r.get_json()['missing_rules'], ['990001'])
        self.assertNotIn('<active-response>', self.conf())

    def test_a_command_the_node_does_not_define_is_refused(self):
        """A commented-out <command> does not count as defined."""
        self.install()
        r = self.switch('needs-cmd', True)
        self.assertEqual(r.status_code, 409)
        self.assertEqual(r.get_json()['missing_command_on'], ['node01'])
        self.assertNotIn('<active-response>', self.conf())

    def test_block_time_must_be_bounded(self):
        self.install()
        for bad in (0, 5, 10 ** 9, 'soon'):
            r = self.switch('block-brute', True, timeout=bad)
            self.assertEqual(r.status_code, 400, bad)
        self.assertNotIn('<active-response>', self.conf())
        ok = self.switch('block-brute', True, timeout=3600)
        self.assertEqual(ok.status_code, 200)
        self.assertIn('<timeout>3600</timeout>', self.conf())

    def test_defined_agent_needs_a_real_agent_id(self):
        self.install()
        for bad in (None, '', '000', '1; rm', '../x'):
            r = self.switch('one-agent', True, agent_id=bad)
            self.assertEqual(r.status_code, 400, bad)
        r = self.switch('one-agent', True, agent_id='001')
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
        self.assertIn('<agent_id>001</agent_id>', self.conf())

    def test_malformed_definitions_are_not_offered(self):
        self.install()
        d = self.client.get('/api/packs/jt-artest/active-response').get_json()
        self.assertEqual(sorted(x['id'] for x in d['responses']), ['block-brute', 'needs-cmd', 'one-agent'])
        self.assertEqual(self.switch('bad--id', True).status_code, 400)
        self.assertEqual(self.switch('bad-location', True).status_code, 404)

    def test_enabled_must_be_a_boolean(self):
        self.install()
        r = self.client.post('/api/packs/jt-artest/active-response/block-brute', json={'enabled': 'yes'})
        self.assertEqual(r.status_code, 400)

    def test_a_block_the_manager_rejects_is_taken_out_again(self):
        self.install()
        before = self.conf()
        self._write_analysisd(self.ANALYSISD_BAD)
        r = self.switch('block-brute', True)
        self.assertEqual(r.status_code, 422)
        self.assertEqual(self.conf(), before)
        self.assertNotIn('active_response', self.state())

    def test_a_peer_that_rejects_the_block_puts_every_node_back(self):
        self.two_nodes()
        self.install()
        before = self.conf()
        self.peer_valid = False
        r = self.switch('block-brute', True)
        self.assertEqual(r.status_code, 422, r.get_data(as_text=True))
        self.assertEqual(r.get_json()['node'], 'node02')
        self.assertEqual(self.conf(), before, 'the master kept a block the worker rejected')
        self.assertEqual(self.peer_conf.get('node02', self.CONF), self.CONF,
                         'the worker was not put back')

    def test_both_nodes_get_the_block(self):
        self.two_nodes()
        self.install()
        r = self.switch('block-brute', True)
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
        self.assertEqual(sorted(r.get_json()['changed_nodes']), ['node01', 'node02'])
        self.assertIn('jt-artest/block-brute begin', self.peer_conf['node02'])

    def test_an_unreachable_peer_stops_it_unless_asked_for_this_node_only(self):
        self.two_nodes()
        self.install()
        self.peer_readable = False
        r = self.switch('block-brute', True)
        self.assertEqual(r.status_code, 409)
        self.assertTrue(r.get_json()['local_only_possible'])
        self.assertNotIn('<active-response>', self.conf())
        r = self.switch('block-brute', True, local_only=True)
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
        self.assertEqual(r.get_json()['skipped_nodes'], ['node02'])
        self.assertIn('<active-response>', self.conf())

    def test_status_reports_where_it_is_on_and_a_changed_definition(self):
        self.install()
        self.switch('block-brute', True)
        d = self.client.get('/api/packs/jt-artest/active-response').get_json()
        brute = [x for x in d['responses'] if x['id'] == 'block-brute'][0]
        self.assertEqual(brute['enabled_on'], ['node01'])
        self.assertEqual(brute['stale_on'], [])
        self.assertEqual(d['nodes'][0]['white_list'], ['127.0.0.1'])
        self.manifest['active_response'][0]['rules_id'] = ['990001', '990002']
        self.write_manifest()
        d = self.client.get('/api/packs/jt-artest/active-response').get_json()
        brute = [x for x in d['responses'] if x['id'] == 'block-brute'][0]
        self.assertEqual(brute['stale_on'], ['node01'])

    def test_a_response_the_pack_no_longer_offers_can_still_be_removed(self):
        self.install()
        before = self.conf()
        self.switch('block-brute', True)
        self.manifest['active_response'] = []
        self.write_manifest()
        d = self.client.get('/api/packs/jt-artest/active-response').get_json()
        self.assertEqual(d['nodes'][0]['leftover'], ['block-brute'])
        self.assertEqual(self.switch('block-brute', False).status_code, 200)
        self.assertEqual(self.conf(), before)

    def test_restart_pending_until_analysisd_restarts(self):
        self.install()
        self.switch('block-brute', True)
        d = self.client.get('/api/packs/jt-artest/active-response').get_json()
        self.assertEqual(d['restart_pending'], ['node01'])
        self.analysisd_started = '2999-01-01T00:00:00Z'
        d = self.client.get('/api/packs/jt-artest/active-response').get_json()
        self.assertEqual(d['restart_pending'], [])

    def test_removing_the_pack_takes_its_responses_out(self):
        self.install()
        before = self.conf()
        self.switch('block-brute', True)
        r = self.client.delete('/api/packs/jt-artest', json={})
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
        self.assertEqual(r.get_json()['ar_removed_on'], ['node01'])
        self.assertEqual(self.conf(), before)


class TestActiveResponseOverview(PackArFixture):
    """v1.34.0: one view of every active response on every node, not only a pack's own.

    A site's hand-written response (a YARA scan, an extra firewall-drop) was
    invisible in the tool. The overview must show it next to the pack-managed
    ones, flag what cannot work, and list recent runs and still-open blocks.
    """

    SITE = ('<ossec_config>\n  <command>\n    <name>jt-yara</name>\n    <executable>jt-yara.sh</executable>\n'
            '    <timeout_allowed>no</timeout_allowed>\n  </command>\n'
            '  <active-response>\n    <command>jt-yara</command>\n    <location>local</location>\n'
            '    <rules_id>990001,554</rules_id>\n  </active-response>\n'
            '  <active-response>\n    <command>host-deny</command>\n    <location>all</location>\n'
            '    <rules_id>990001</rules_id>\n    <timeout>300</timeout>\n  </active-response>\n'
            '  <active-response>\n    <disabled>no</disabled>\n    <ca_store>etc/wpk_root.pem</ca_store>\n'
            '  </active-response>\n</ossec_config>\n')

    def alerts(self, *events):
        d = os.path.join(self.tmp, 'logs', 'alerts')
        os.makedirs(d, exist_ok=True)
        with io.open(os.path.join(d, 'alerts.json'), 'w', encoding='utf-8') as fh:
            for e in events:
                fh.write(json.dumps(e) + '\n')

    def ar_alert(self, rule_id, command, ip, minutes_ago, program='active-response/bin/firewall-drop'):
        from datetime import datetime, timedelta, timezone
        ts = (datetime.now(timezone.utc) - timedelta(minutes=minutes_ago)).strftime('%Y-%m-%dT%H:%M:%S.000+0000')
        return {'timestamp': ts, 'rule': {'id': rule_id, 'level': 3, 'description': 'ar', 'groups': ['ossec', 'active_response']},
                'agent': {'id': '005', 'name': 'web1'},
                'data': {'command': command, 'parameters': {'program': program,
                         'alert': {'rule': {'id': '990001'}, 'data': {'srcip': ip}}}}}

    def overview(self):
        r = self.client.get('/api/active-response/overview')
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
        return r.get_json()

    def test_site_and_pack_responses_are_listed_with_their_problems(self):
        self.install()
        self.assertEqual(self.switch('block-brute', True).status_code, 200)
        with io.open(os.path.join(self.tmp, 'etc/ossec.conf'), 'a', encoding='utf-8') as fh:
            fh.write(self.SITE)
        data = self.overview()
        rs = data['nodes'][0]['responses']
        self.assertEqual(len(rs), 3, 'the agent-side settings block is not a response')
        pack = [r for r in rs if r['managed_by']]
        self.assertEqual([(r['managed_by']['pack'], r['managed_by']['id']) for r in pack], [('jt-artest', 'block-brute')])
        self.assertEqual(pack[0]['problems'], [])
        yara = next(r for r in rs if r['command'] == 'jt-yara')
        self.assertIsNone(yara['managed_by'])
        self.assertTrue(any('554' in p for p in yara['problems']), yara['problems'])
        deny = next(r for r in rs if r['command'] == 'host-deny')
        self.assertTrue(any('not defined' in p for p in deny['problems']), deny['problems'])
        names = [c['name'] for c in data['nodes'][0]['commands']]
        self.assertEqual(names, ['firewall-drop', 'jt-yara'], 'a commented-out command counts as defined')

    def test_recent_runs_and_open_blocks_come_from_the_alerts(self):
        self.install()
        self.assertEqual(self.switch('block-brute', True).status_code, 200)
        self.alerts(self.ar_alert('651', 'add', '198.51.100.7', 5),          # still blocked (600 s)
                    self.ar_alert('651', 'add', '198.51.100.8', 8),
                    self.ar_alert('652', 'delete', '198.51.100.8', 2),       # lifted
                    self.ar_alert('651', 'add', '198.51.100.9', 30),         # expired after 600 s
                    {'timestamp': '2020-01-01T00:00:00.000+0000', 'rule': {'id': '651', 'groups': ['active_response']}},
                    {'timestamp': '2026-01-01T00:00:00.000+0000', 'rule': {'id': '5710', 'groups': ['sshd']}})
        data = self.overview()
        self.assertEqual(len(data['history']), 4, data['history'])
        self.assertEqual(data['history'][0]['srcip'], '198.51.100.8', 'newest first')
        self.assertEqual([b['srcip'] for b in data['blocks']], ['198.51.100.7'])
        self.assertTrue(data['blocks'][0]['expires'])

    def test_a_node_that_cannot_be_read_is_reported_not_dropped(self):
        self.install()
        self.two_nodes()
        self.peer_readable = False
        data = self.overview()
        names = {n['name']: n for n in data['nodes']}
        self.assertIn('node02', names)
        self.assertTrue(names['node02']['error'])

class TestPackDeployment(PackFixture):
    """The deployment guide and the 'already there, no record' state (1.10.0)."""

    def _copy_pack_files_by_hand(self, pack_id):
        import shutil
        m = json.load(open(os.path.join(web_ui.__file__.rsplit('/lib/', 1)[0], 'packs', pack_id,
                                        'manifest.json'), encoding='utf-8'))
        pdir = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(web_ui.__file__))),
                            'packs', pack_id)
        for e in m['files']:
            sub = {'rule': 'rules', 'list': 'lists'}.get(e['type'], 'decoders')
            shutil.copy(os.path.join(pdir, sub, e['name']), os.path.join(self.tmp, e['dest']))

    def test_hand_copied_pack_is_reported_untracked_not_in_conflict_with_itself(self):
        """Our own manager ran all eight packs; the catalogue said none was installed and the
        detail page listed each pack's own rule IDs as conflicts."""
        self._copy_pack_files_by_hand('jt-portable-detect')
        packs = {p['id']: p for p in self.client.get('/api/packs').get_json()['packs']}
        p = packs['jt-portable-detect']
        self.assertFalse(p['installed'])
        self.assertTrue(p['untracked'])
        self.assertTrue(p['untracked_identical'])
        d = self.client.get('/api/packs/jt-portable-detect').get_json()
        self.assertEqual(d['conflicts'], [])
        self.assertEqual(d['presence']['identical'], d['presence']['total'])
        # and installing over the hand-copied files is not refused as a conflict
        resp = self.client.post('/api/packs/jt-portable-detect/install')
        self.assertEqual(resp.status_code, 200, resp.get_data(as_text=True))

    def test_rules_in_another_file_still_conflict(self):
        with io.open(os.path.join(self.tmp, 'etc/rules/local_rules.xml'), 'w', encoding='utf-8') as fh:
            fh.write('<group name="x,"><rule id="906101" level="3"><description>mine</description></rule></group>')
        d = self.client.get('/api/packs/jt-portable-detect').get_json()
        self.assertIn({'rule': '906101', 'file': 'local_rules.xml'}, d['conflicts'])

    def test_a_site_override_of_a_pack_rule_is_not_a_conflict(self):
        """overwrite="yes" is Wazuh's way to re-level a rule defined elsewhere;
        a site tuning a pack rule that way could not install or update it."""
        with io.open(os.path.join(self.tmp, 'etc/rules/zzz-tuning.xml'), 'w', encoding='utf-8') as fh:
            fh.write('<group name="x,"><rule id="906101" level="3" overwrite="yes">'
                     '<if_sid>61603</if_sid><description>tuned</description></rule></group>')
        d = self.client.get('/api/packs/jt-portable-detect').get_json()
        self.assertEqual(d['conflicts'], [])
        self.assertIn({'rule': '906101', 'file': 'zzz-tuning.xml'}, d['overrides'])
        r = self.client.post('/api/packs/jt-portable-detect/install', json={})
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
        plan = self.client.get('/api/packs/jt-portable-detect/update').get_json()
        self.assertEqual(plan['conflicts'], [])
        self.assertIn({'rule': '906101', 'file': 'zzz-tuning.xml'}, plan['overrides'])

    def test_detail_carries_the_setup_guide_and_agent_files(self):
        d = self.client.get('/api/packs/jt-portable-detect').get_json()
        self.assertTrue(d['setup'])
        self.assertIn('sysmon-jt-portable.xml', d['agent_files'])

    def test_agent_file_can_be_viewed_and_downloaded(self):
        r = self.client.get('/api/packs/jt-portable-detect/file?path=agent/sysmon-jt-portable.xml')
        self.assertEqual(r.status_code, 200)
        self.assertIn('FileExecutableDetected', r.get_json()['content'])
        r = self.client.get('/api/packs/jt-portable-detect/file?path=agent/jt-portable.rules&download=1')
        self.assertEqual(r.status_code, 200)
        self.assertIn('attachment', r.headers.get('Content-Disposition', ''))
        self.assertIn('jt_portable_tmpexec', r.get_data(as_text=True))

    def test_file_endpoint_refuses_anything_outside_the_pack_folders(self):
        for bad in ('manifest.json', '../jt-ioc/manifest.json', 'agent/../manifest.json',
                    '/etc/passwd', 'agent/.hidden', 'secrets/agent.conf', 'agent/a/b',
                    'agent/' + 'x' * 200, ''):
            r = self.client.get('/api/packs/jt-portable-detect/file?path=' + bad)
            self.assertEqual(r.status_code, 400, bad)
        r = self.client.get('/api/packs/jt-portable-detect/file?path=agent/missing.xml')
        self.assertEqual(r.status_code, 404)
        r = self.client.get('/api/packs/no-such-pack/file?path=agent/agent.conf')
        self.assertEqual(r.status_code, 404)


class TestFrontend(unittest.TestCase):

    # The template uses optional chaining, so an old node cannot parse it even
    # though every current browser can.
    MIN_NODE_MAJOR = 14

    @classmethod
    def setUpClass(cls):
        cls.tpl = web_ui.HTML_TEMPLATE
        cls.have_node = False
        cls.node_reason = 'node not available'
        try:
            probe = subprocess.run(['node', '--version'], capture_output=True, text=True)
        except (OSError, FileNotFoundError):
            return
        if probe.returncode == 0:
            try:
                major = int(probe.stdout.strip().lstrip('v').split('.')[0])
            except ValueError:
                major = 0
            if major >= cls.MIN_NODE_MAJOR:
                cls.have_node = True
            else:
                cls.node_reason = ('node %s is too old to parse the template (need >= %d)'
                                   % (probe.stdout.strip(), cls.MIN_NODE_MAJOR))

    def _js(self):
        blocks = re.findall(r'<script[^>]*>(.*?)</script>', self.tpl, re.S)
        js = '\n;\n'.join(b for b in blocks if b.strip())
        js = re.sub(r'\{%.*?%\}', '', js, flags=re.S)
        return re.sub(r'\{\{.*?\}\}', '0', js, flags=re.S)

    def test_javascript_parses(self):
        if not self.have_node:
            self.skipTest(self.node_reason)
        import tempfile
        with tempfile.NamedTemporaryFile('w', suffix='.js', delete=False, encoding='utf-8') as fh:
            fh.write(self._js())
            path = fh.name
        try:
            result = subprocess.run(['node', '--check', path], capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
        finally:
            os.unlink(path)

    def test_version_comparator_is_numeric(self):
        """4.14.7 must rank above 4.9.0 -- a string compare gets this backwards."""
        if not self.have_node:
            self.skipTest(self.node_reason)
        start = self.tpl.index('        function parseVersion(ver) {')
        end = self.tpl.index('        // Format agent version with color coding')
        cases = [('4.14.7', '4.9.0', 1), ('4.9.0', '4.14.7', -1),
                 ('Wazuh v4.14.7', '4.14.7', 0), ('Wazuh v4.13.1', '4.14.7', -1),
                 ('v4.14.7', '4.14.7', 0), ('4.14.10', '4.14.9', 1),
                 ('4.14', '4.14.7', -1), ('-', '4.14.7', -1)]
        script = self.tpl[start:end] + '\n' + '\n'.join(
            'if (compareVersions(%r, %r) !== %d) { console.log("FAIL %s vs %s"); process.exit(1); }'
            % (a, b, want, a, b) for a, b, want in cases)
        result = subprocess.run(['node', '-e', script], capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_pack_rule_ranges_accept_a_string_or_a_list(self):
        """A manifest's rule_id_range is "lo-hi" or a list of them (jt-zimbra
        3.5). The catalogue filters by rule number and prints the blocks."""
        if not self.have_node:
            self.skipTest(self.node_reason)
        start = self.tpl.index('        function packRanges(r) {')
        end = self.tpl.index('        // A pack matches the filter on its name')
        script = self.tpl[start:end] + """
const a = packRanges('100800-100999'), b = packRanges(['100800-100999', '133300-133399']);
const ok = a.length === 1 && a[0][0] === 100800 && a[0][1] === 100999 &&
    b.length === 2 && b[1][0] === 133300 && packRanges('').length === 0 && packRanges(undefined).length === 0 &&
    packRangeText(['100800-100999', '133300-133399']) === '100800-100999, 133300-133399' &&
    packRangeText('100800-100999') === '100800-100999' && packRangeText(undefined) === '';
if (!ok) { console.log(JSON.stringify([a, b])); process.exit(1); }"""
        result = subprocess.run(['node', '-e', script], capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_version_helpers_are_defined_once(self):
        for name in ('function parseVersion', 'function compareVersions'):
            self.assertEqual(self.tpl.count(name), 1,
                             '%s must not be shadowed by a duplicate definition' % name)

    def test_rules_hierarchy_view_can_scroll(self):
        """Regression: the view had no sizing, so its content was clipped."""
        m = re.search(r'<div id="rulesHierarchyView"([^>]*)>', self.tpl)
        self.assertIsNotNone(m)
        style = m.group(1)
        for prop in ('flex:1', 'min-height:0', 'display:flex', 'overflow:hidden'):
            self.assertIn(prop, style.replace(' ', ''))

    def test_every_tab_panel_has_a_scroll_container(self):
        panels = ['agents-panel', 'groups-panel', 'nodes-panel', 'rules-panel',
                  'stats-panel', 'users-panel', 'logs-panel']
        positions = sorted((self.tpl.index('id="%s"' % p), p) for p in panels)
        for idx, (pos, name) in enumerate(positions):
            end = positions[idx + 1][0] if idx + 1 < len(positions) else pos + 20000
            body = self.tpl[pos:end]
            scrollable = ('table-container' in body or 'rules-content' in body
                          or 'stats-content' in body or 'log-container' in body
                          or re.search(r'overflow[-a-z]*\s*:\s*(auto|scroll)', body))
            self.assertTrue(scrollable, '%s has no scrollable container' % name)

    def test_template_has_no_backspace_characters(self):
        """A JS regex written as /\\b.../ inside the non-raw template reaches the
        browser as a backspace, not a word boundary. That silently broke the JSON
        and alert-log highlighters until 1.10.0."""
        for name in ('HTML_TEMPLATE', 'LOGIN_TEMPLATE'):
            self.assertNotIn('\x08', getattr(web_ui, name), name)

    def test_json_highlighter_marks_literals(self):
        if not self.have_node:
            self.skipTest(self.node_reason)
        start = self.tpl.index('function highlightJson(json) {')
        end = self.tpl.index('\n        }', self.tpl.index('return json.replace(', start)) + 10
        script = ('const escapeHtml = s => String(s);\n' + self.tpl[start:end] + '\n'
                  'const out = highlightJson(JSON.stringify({a: true, b: null, c: -1.5, d: String.fromCharCode(120, 34, 121)}));\n'
                  'for (const cls of ["json-key", "json-boolean", "json-null", "json-number", "json-string"])\n'
                  '  if (!out.includes(cls)) { console.log("missing " + cls + " in " + out); process.exit(1); }\n')
        result = subprocess.run(['node', '-e', script], capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)


class TestPythonCompatibility(unittest.TestCase):
    """The managers this runs on move between Python versions with the OS."""

    ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

    def _sources(self):
        for top in ('.', 'lib', 'tools', 'tests', 'packs'):
            base = os.path.join(self.ROOT, top)
            for dirpath, dirnames, filenames in os.walk(base):
                dirnames[:] = [d for d in dirnames if d not in ('.vendor', 'vendor', '__pycache__', 'github', 'node_modules')]
                for f in filenames:
                    if f.endswith('.py'):
                        yield os.path.join(dirpath, f)
                if top == '.':
                    break

    def test_sources_compile_with_warnings_as_errors(self):
        """Python 3.12 warns on an unknown escape such as '\\d' in a normal string
        and a later release makes it a SyntaxError -- the service would then not
        start at all after an OS upgrade."""
        import warnings
        for path in self._sources():
            with open(path, encoding='utf-8') as fh:
                src = fh.read()
            with warnings.catch_warnings():
                warnings.simplefilter('error')
                try:
                    compile(src, path, 'exec')
                except SyntaxError as exc:
                    self.fail('%s: %s' % (os.path.relpath(path, self.ROOT), exc))

    def test_installer_does_not_pip_into_the_system(self):
        """PEP 668 refuses that on Ubuntu 24.04 / Debian 12, and packages pip put
        under one Python version are gone after the OS moves to the next."""
        with open(os.path.join(self.ROOT, 'install.sh'), encoding='utf-8') as fh:
            body = fh.read()
        self.assertNotRegex(body, r'(?m)^\s*pip3? install')
        self.assertIn('--target "$INSTALL_DIR/vendor.new"', body)

    def test_entry_points_load_the_vendor_directory(self):
        for name in ('wazuh_agent_mgr.py', 'create_api_user.py'):
            with open(os.path.join(self.ROOT, name), encoding='utf-8') as fh:
                self.assertIn("'vendor')", fh.read(), name)


# --------------------------------------------------------------------------
# Colour themes
# --------------------------------------------------------------------------

class TestThemes(unittest.TestCase):
    """Dark (the original look, the default) and light, switched in the header."""

    @classmethod
    def setUpClass(cls):
        cls.head = web_ui._THEME_HEAD
        cls.dark = cls._palette(cls.head, ':root {')
        cls.light = cls._palette(cls.head, 'html[data-theme="light"] {')
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        with io.open(os.path.join(root, 'lib', 'i18n_engine.js'), encoding='utf-8') as fh:
            cls.engine = fh.read()

    @staticmethod
    def _palette(src, marker):
        start = src.index(marker) + len(marker)
        body = src[start:src.index('}', start)]
        return dict(re.findall(r'(--[\w-]+)\s*:\s*([^;]+);', body))

    @staticmethod
    def _contrast(a, b):
        def lum(h):
            h = h.lstrip('#')
            if len(h) == 3:
                h = ''.join(c * 2 for c in h)
            def ch(c):
                c = int(c, 16) / 255.0
                return c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4
            r, g, b_ = ch(h[0:2]), ch(h[2:4]), ch(h[4:6])
            return 0.2126 * r + 0.7152 * g + 0.0722 * b_
        hi, lo = sorted((lum(a), lum(b)), reverse=True)
        return (hi + 0.05) / (lo + 0.05)

    def test_both_pages_load_the_theme_before_any_stylesheet(self):
        """Applied before the first paint, or a light setting flashes dark first."""
        for name in ('HTML_TEMPLATE', 'LOGIN_TEMPLATE'):
            tpl = getattr(web_ui, name)
            head = tpl[:tpl.index('</head>')]
            with self.subTest(page=name):
                self.assertIn(self.head, head)
                at = head.index("localStorage.getItem(KEY)")
                for css in ('<style>', 'rel="stylesheet"'):
                    if css in head:
                        self.assertLess(at, head.index(css), css)

    def test_dark_is_the_default_and_light_redefines_every_token(self):
        self.assertIn("var pref = 'dark';", self.head)
        self.assertGreater(len(self.dark), 40)
        self.assertEqual(set(self.dark) - set(self.light), set(),
                         'a token with no light value stays dark on the light page')

    def test_every_variable_used_is_defined(self):
        """var(--typo) silently falls back to nothing: text vanishes, no error."""
        used = set()
        for src in (web_ui.HTML_TEMPLATE, web_ui.LOGIN_TEMPLATE):
            used |= set(re.findall(r'var\((--[\w-]+)', src))
        # palette tokens, plus the --btn-* variables the light button rules set
        defined = set(self.dark) | set(re.findall(r'(--[\w-]+)\s*:', self.head))
        self.assertEqual(sorted(used - defined), [])

    def test_dark_surfaces_are_not_hard_coded_any_more(self):
        """A new rule written with the dark page colour stays dark on the light page."""
        surfaces = ('#1a1a2e', '#16213e', '#0f3460', '#0a0a15')
        for name in ('HTML_TEMPLATE', 'LOGIN_TEMPLATE'):
            # a fallback inside var(--token, #hex) is fine: it is the dark value
            tpl = re.sub(r'var\([^)]*\)', 'var()', getattr(web_ui, name).replace(self.head, ''))
            for hexv in surfaces:
                with self.subTest(page=name, colour=hexv):
                    m = re.search(r'(?:background(?:-color)?|border(?:-[a-z]+)?)\s*:\s*[^;"\']*'
                                  + hexv + r'\b', tpl)
                    self.assertIsNone(m, m and tpl[max(0, m.start() - 80):m.end() + 20])

    def test_light_text_meets_wcag_aa(self):
        backgrounds = ('--bg', '--panel', '--surface', '--sunken', '--hover')
        texts = ('--text', '--text-dim', '--text-muted', '--text-faint', '--accent',
                 '--danger', '--warning', '--success', '--info', '--orange')
        for fg in texts:
            for bg in backgrounds:
                ratio = self._contrast(self.light[fg], self.light[bg])
                with self.subTest(fg=fg, bg=bg):
                    self.assertGreaterEqual(ratio, 4.5, '%s on %s is %.2f:1' % (fg, bg, ratio))

    def _light_rules(self):
        """(selector, declarations) for every rule scoped to the light theme."""
        css = self.head[self.head.index('/* ---- Light theme components'):]
        css = re.sub(r'/\*.*?\*/', '', css, flags=re.S)
        for m in re.finditer(r'([^{}]+)\{([^{}]*)\}', css):
            sel = ' '.join(m.group(1).split())
            if sel.startswith('html[data-theme="light"]'):
                yield sel, m.group(2)

    @staticmethod
    def _decl(decls, prop):
        m = re.search(r'(?:^|;)\s*%s\s*:\s*(#[0-9a-fA-F]{3,6})\b' % prop, decls)
        return m.group(1) if m else None

    def test_light_buttons_and_pills_meet_wcag_aa(self):
        """Every fill/text pair the light theme sets, and every coloured outline
        label on the white (and hover grey) button face, is at least 4.5:1."""
        checked = 0
        for sel, decls in self._light_rules():
            fg = self._decl(decls, 'color')
            bg = self._decl(decls, 'background') or self._decl(decls, 'background-color')
            if not fg:
                continue
            if bg:
                pairs = [bg]
            elif '.btn' in sel or '--solid-' in sel or '.rules-pagination' in sel:
                pairs = [self.BTN_FACE, self.BTN_HOVER]    # outline button face and its hover
            else:
                pairs = [self.light['--panel'], self.light['--surface'], self.ROW_HOVER]
            for back in pairs:
                ratio = self._contrast(fg, back)
                checked += 1
                with self.subTest(selector=sel[:90], fg=fg, bg=back):
                    self.assertGreaterEqual(ratio, 4.5, '%.2f:1' % ratio)
        self.assertGreater(checked, 60)

    # the light theme's outline-button face, its hover, the row hover, and the
    # label of a disabled button
    BTN_FACE, BTN_HOVER, ROW_HOVER, DISABLED_INK = '#f5f7fa', '#e2e7ed', '#ebeff3', '#57606a'

    def _btn_rules(self):
        for sel, decls in self._light_rules():
            if re.search(r'--btn-fill\s*:', decls):
                v = dict(re.findall(r'(--btn-[a-z]+)\s*:\s*(#[0-9a-fA-F]{6})', decls))
                yield sel, v

    def test_light_buttons_meet_wcag_aa(self):
        """Every button colour set: label on the fill and on the hover fill, and the
        grey label of a disabled button on that button's pale tint."""
        rules = list(self._btn_rules())
        self.assertGreater(len(rules), 15)
        for sel, v in rules:
            for fill in ('--btn-fill', '--btn-hover'):
                with self.subTest(selector=sel[:90], fill=fill):
                    self.assertGreaterEqual(self._contrast(v['--btn-ink'], v[fill]), 4.5)
            with self.subTest(selector=sel[:90], fill='disabled'):
                self.assertGreaterEqual(self._contrast(self.DISABLED_INK, v['--btn-tint']), 4.5)
        disabled = [d for s_, d in self._light_rules() if ':disabled' in s_ and '.btn' in s_]
        self.assertTrue(any(self.DISABLED_INK in d for d in disabled))

    def test_light_has_no_pure_white_surface(self):
        """Pure white on large areas was tiring; white is only for text on fills."""
        for tok in ('--bg', '--panel', '--surface', '--sunken', '--code-bg'):
            self.assertNotIn(self.light[tok].lower(), ('#fff', '#ffffff'), tok)
        for sel, decls in self._light_rules():
            bg = self._decl(decls, 'background') or self._decl(decls, 'background-color')
            with self.subTest(selector=sel[:90]):
                self.assertNotIn((bg or '').lower(), ('#fff', '#ffffff'))

    def test_light_fills_from_inline_styles_meet_wcag_aa(self):
        """Inline fills use --solid-* tokens. As a badge or banner the light theme
        gives them a tint and dark text; as a button, a deeper fill of the same
        hue. Chart segments carry white labels."""
        rules = dict(self._light_rules())
        btn_rules = dict(self._btn_rules())
        solids = [k for k in self.light if k.startswith('--solid-')]
        self.assertGreater(len(solids), 10)
        for tok in solids:
            sel = 'html[data-theme="light"] :not(.btn)[style*="var(%s)"]' % tok
            self.assertIn(sel, rules, tok)
            fg = self._decl(rules[sel], 'color')
            for back in (self.light[tok], self.light['--panel'], self.ROW_HOVER):
                with self.subTest(token=tok, bg=back):
                    self.assertGreaterEqual(self._contrast(fg, back), 4.5)
            self.assertIn('html[data-theme="light"] .btn[style*="var(%s)"]' % tok, btn_rules, tok)
        for tok in [k for k in self.light if k.startswith('--chart-')]:
            with self.subTest(token=tok):
                self.assertGreaterEqual(self._contrast('#ffffff', self.light[tok]), 4.5)
        for tok in solids + [k for k in self.light if k.startswith('--chart-')]:
            self.assertEqual(self.dark[tok], '#' + tok.split('-')[-1], 'dark value must stay the original')

    def test_saturated_fills_with_text_are_restyled_in_light(self):
        """The bright fills of the dark theme (white text on #00c853 and similar)
        are below 4.5:1 on the light page; each such class has a light rule."""
        selectors = ' '.join(sel for sel, _ in self._light_rules())
        for cls in ('.btn-primary', '.btn-success', '.btn-danger', '.btn-warning', '.btn-login',
                    '.status-active', '.status-disconnected', '.status-pending', '.status-never',
                    '.badge-master', '.badge-worker', '.badge-disconnected', '.badge-not-in-cluster',
                    '.rule-level.high', '.rule-level.medium', '.rule-level.low', '.rule-level.zero',
                    '.rule-if-group-badge', '.rule-custom-badge', '.rule-type-badge.custom',
                    '.rule-type-badge.pack-installed', '.rule-type-badge.pack-update',
                    '.rule-copy-btn.copied', '.filter-badge', '.connection-error .retry-btn', '.btn-logout',
                    '.toast.success', '.toast.error', '.toast.info', '.toast.warning', '.btn:disabled'):
            with self.subTest(cls=cls):
                self.assertIn('html[data-theme="light"] ' + cls, selectors)
        # no inline style may use a raw saturated fill: it would bypass the light theme
        for name in ('HTML_TEMPLATE', 'LOGIN_TEMPLATE'):
            raw = re.findall(r'style="[^"]*?background(?:-color)?:\s*(#[0-9a-fA-F]{3,6})\b(?![0-9a-fA-F])',
                             getattr(web_ui, name))
            self.assertEqual(sorted(set(raw)), [], name)

    def test_dark_values_are_the_original_colours(self):
        """The dark theme is the look the tool always had; spot-check the main ones."""
        expect = {'--bg': '#1a1a2e', '--panel': '#16213e', '--surface': '#0f3460',
                  '--sunken': '#0a0a15', '--text': '#eee', '--text-dim': '#aaa',
                  '--text-muted': '#888', '--accent': '#4fc3f7', '--danger': '#e94560',
                  '--border': '#0f3460'}
        for k, v in expect.items():
            self.assertEqual(self.dark[k], v, k)

    def test_editors_follow_the_theme(self):
        self.assertNotIn("theme: 'dracula',", web_ui.HTML_TEMPLATE)
        self.assertIn('window.jtwzCmTheme()', web_ui.HTML_TEMPLATE)
        # no new external resource: the light editor uses CodeMirror's built-in default theme
        self.assertEqual(len(re.findall(r'cdnjs\.cloudflare\.com', web_ui.HTML_TEMPLATE)), 6)

    def test_theme_control_is_next_to_the_language_menu(self):
        self.assertIn("btn.id = 'themeToggle';", self.engine)
        self.assertIn('buildThemeToggle(buildToggle());', self.engine)
        self.assertIn('hb.insertBefore(wrap, langWrap.nextSibling)', self.engine)
        for name in ('HTML_TEMPLATE', 'LOGIN_TEMPLATE'):
            self.assertIn("btn.id = 'themeToggle';", getattr(web_ui, name), name)

    def test_theme_strings_are_translated(self):
        block = self.engine[self.engine.index('var I18N ='):self.engine.index('var I18N_PATTERNS =')]
        for lang in ('zh-TW', 'ja'):
            sub = block[block.index("'%s': {" % lang):]
            sub = sub[:sub.index('\n    }')]
            for key in ('Theme', 'Dark', 'Light', 'Follow system'):
                with self.subTest(lang=lang, key=key):
                    self.assertRegex(sub, r"\n\s*'%s':\s*'[^']+'" % re.escape(key))
        self.assertIn("'Light': '淺色'", block)
        self.assertIn("'Dark': '深色'", block)

    def test_head_script_applies_and_persists_the_choice(self):
        if not shutil.which('node'):
            self.skipTest('node not available')
        script = self.head[self.head.index('<script>') + 8:self.head.index('</script>')]
        harness = textwrap.dedent('''
            function run(stored, opts) {
                opts = opts || {};
                const attrs = {}, store = {};
                if (stored !== undefined) store.jtwz_theme = stored;
                global.document = {
                    documentElement: { setAttribute: (k, v) => { attrs[k] = v; }, getAttribute: k => attrs[k] },
                    querySelectorAll: () => [],
                };
                global.localStorage = opts.storageThrows
                    ? { getItem() { throw new Error('denied'); }, setItem() { throw new Error('denied'); } }
                    : { getItem: k => (k in store ? store[k] : null), setItem: (k, v) => { store[k] = String(v); } };
                global.window = {
                    matchMedia: () => ({ matches: !!opts.osLight, addEventListener() {} }),
                    dispatchEvent() {},
                };
                global.CustomEvent = function () {};
                new Function(SCRIPT)();
                return { attrs, store, win: global.window };
            }
            const out = [];
            let r = run(undefined); out.push(['nothing stored -> dark', r.attrs['data-theme'] === 'dark']);
            r = run('light'); out.push(['stored light', r.attrs['data-theme'] === 'light']);
            out.push(['editor theme follows', r.win.jtwzCmTheme() === 'default']);
            r = run('nonsense'); out.push(['garbage -> dark', r.attrs['data-theme'] === 'dark']);
            r = run(undefined, { storageThrows: true }); out.push(['blocked storage -> dark', r.attrs['data-theme'] === 'dark']);
            r = run('system', { osLight: true }); out.push(['system + light OS', r.attrs['data-theme'] === 'light' && r.attrs['data-theme-pref'] === 'system']);
            r = run('system', { osLight: false }); out.push(['system + dark OS', r.attrs['data-theme'] === 'dark']);
            r = run(undefined); r.win.jtwzSetTheme('light');
            out.push(['set persists', r.store.jtwz_theme === 'light' && r.attrs['data-theme'] === 'light']);
            out.push(['pref reported', r.win.jtwzThemePref() === 'light']);
            r = run(undefined, { storageThrows: true }); r.win.jtwzSetTheme('light');
            out.push(['set works without storage', r.attrs['data-theme'] === 'light']);
            const bad = out.filter(o => !o[1]).map(o => o[0]);
            if (bad.length) { console.log(bad.join('; ')); process.exit(1); }
        ''')
        result = subprocess.run(['node', '-e', 'const SCRIPT = %s;\n%s' % (json.dumps(script), harness)],
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)


# --------------------------------------------------------------------------
# Translations
# --------------------------------------------------------------------------

class TestI18n(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        with io.open(os.path.join(root, 'lib', 'i18n_engine.js'), encoding='utf-8') as fh:
            cls.engine = fh.read()
        cls.dict_block = cls._block(cls.engine, 'var I18N =')
        cls.pattern_block = cls._block(cls.engine, 'var I18N_PATTERNS =')

    @staticmethod
    def _block(src, marker):
        i = src.index(marker)
        j = src.index('{', i)
        depth, k = 0, j
        for k in range(j, len(src)):
            if src[k] == '{':
                depth += 1
            elif src[k] == '}':
                depth -= 1
                if depth == 0:
                    break
        return src[j:k + 1]

    def test_engine_is_embedded_in_the_template(self):
        with io.open(web_ui.__file__, encoding='utf-8') as fh:
            self.assertIn('BEGIN i18n auto-embed', fh.read())
        self.assertIn('jtwzSetLang', web_ui.HTML_TEMPLATE)
        self.assertIn('jtwzSetLang', web_ui.LOGIN_TEMPLATE)

    def test_embedded_copy_matches_the_source(self):
        """tools/build_i18n.py must have been re-run after editing the engine."""
        marker = "var I18N_PATTERNS = {"
        self.assertIn(marker, web_ui.HTML_TEMPLATE)
        sample = self.dict_block[:2000]
        self.assertIn(sample, web_ui.HTML_TEMPLATE,
                      'lib/web_ui.py is stale -- run: python3 tools/build_i18n.py')

    @classmethod
    def _lang_blocks(cls, block):
        """Split the I18N object into one sub-block per language.

        Duplicate-key checks have to be per language: 'Agents' appears once in
        each language with a different value, which is correct, while twice in
        the same language with different values is the bug being looked for.
        """
        out = {}
        for m in re.finditer(r"^\s{4}'([\w-]+)':\s*\{", block, re.M):
            out[m.group(1)] = cls._block(block[m.start():], "'%s':" % m.group(1))
        return out

    def test_no_duplicate_keys_with_conflicting_values(self):
        for lang, sub in self._lang_blocks(self.dict_block).items():
            values = {}
            for m in re.finditer(r"^\s*'((?:[^'\\]|\\.)*)':\s*'((?:[^'\\]|\\.)*)',?\s*$",
                                 sub, re.M):
                values.setdefault(m.group(1), []).append(m.group(2))
            conflicting = {k: v for k, v in values.items() if len(set(v)) > 1}
            with self.subTest(lang=lang):
                self.assertEqual(conflicting, {},
                                 'a later duplicate key silently overrides the earlier one')

    def test_every_language_translates_the_same_keys(self):
        """A key present in one language and missing from another shows through
        as untranslated English in the middle of a translated page."""
        blocks = self._lang_blocks(self.dict_block)
        self.assertGreaterEqual(len(blocks), 2, 'expected more than one language')
        keys = {}
        for lang, sub in blocks.items():
            keys[lang] = set(re.findall(r"^\s*'((?:[^'\\]|\\.)*)':\s*'", sub, re.M))
        reference = max(keys, key=lambda k: len(keys[k]))
        for lang in keys:
            if lang == reference:
                continue
            missing = keys[reference] - keys[lang]
            with self.subTest(lang=lang):
                self.assertEqual(sorted(missing)[:10], [],
                                 '%s is missing keys that %s has' % (lang, reference))

    def test_patterns_are_not_double_escaped(self):
        """A regex literal written with \\d matches a backslash then 'd'.

        Seven patterns were written that way and could never match anything;
        they were found only when a third language was added and the block was
        read line by line. Nothing else catches it -- the file parses, the rule
        loads, and the string simply stays in English.
        """
        offenders = []
        for line in self.pattern_block.splitlines():
            m = re.match(r"\s*\[/(.+?)/[a-z]*,", line)
            if m and '\\\\' in m.group(1):
                offenders.append(m.group(1)[:70])
        self.assertEqual(offenders, [],
                         'double-escaped regex literal: these can never match')

    def test_product_name_is_not_translated(self):
        self.assertNotIn("'JT Wazuh Manager':", self.dict_block)

    def test_key_strings_have_translations(self):
        for key in ['Agents', 'Groups', 'Nodes', 'Rules', 'Statistics', 'Logs',
                    'Upgrade Agents', 'Upgrade to manager version', 'Updated',
                    'Exit Selection', 'Add Agents to Group', 'Clean Queue DB Results']:
            with self.subTest(key=key):
                self.assertIn("'%s':" % key, self.dict_block)

    def _translator(self, strings):
        """Run the engine's own translate() under node and return, per language,
        the strings it leaves untranslated."""
        if not shutil.which('node'):
            self.skipTest('node not available')
        hook = '  function getLang() {'
        self.assertIn(hook, self.engine)
        engine = self.engine.replace(
            hook, '  globalThis.__jtTranslate = function (r, l) { return translate(r, l); };\n' + hook, 1)
        js = ('global.document = { readyState: "loading", addEventListener() {} }; global.window = {};\n' +
              engine + '\nconst S = %s, out = {};\n'
              'for (const l of ["zh-TW", "ja"]) out[l] = S.filter(s => __jtTranslate(s, l) === null);\n'
              'console.log(JSON.stringify(out));' % json.dumps(strings))
        r = subprocess.run(['node', '-'], input=js, capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        return json.loads(r.stdout)

    def test_pack_dialog_sentences_are_translated(self):
        """Every fixed sentence in the pack dialogs has a dictionary key.

        The pack dialogs are HTML strings split around <code>, so one sentence
        is several text nodes and each needs its own key; the "Agent group"
        section shipped in English for months that way. This reads the pack UI
        source, joins literals concatenated with +, and takes every piece of text
        that sits between two tags -- the text nodes the browser will create.
        Text next to an interpolated value is left to the patterns and to the
        E2E journey J25, which opens every pack dialog in both languages.
        """
        import html
        src = web_ui.HTML_TEMPLATE
        block = src[src.index('// ---------- Rule packs ----------'):
                    src.index('// ---------- Node daemon health ----------')]
        lit = r"'(?:[^'\\\n]|\\.)*'"
        segments = set()
        for m in re.finditer(lit + r"(?:\s*\+\s*" + lit + r")*", block):
            s = ''.join(x[1:-1] for x in re.findall(lit, m.group(0))).replace("\\'", "'")
            for t in re.finditer(r'<(\w+)[^<>]*>([^<>]+)<', s):
                if t.group(1) in ('code', 'pre'):
                    continue
                text = html.unescape(t.group(2)).strip()
                if re.search(r'[A-Za-z]{2,}', text) and text not in ('ID',):
                    segments.add(text)
        self.assertIn('Creates the agent group', segments)   # the extraction itself works
        self.assertGreater(len(segments), 60)
        missing = self._translator(sorted(segments))
        for lang, left in missing.items():
            with self.subTest(lang=lang):
                self.assertEqual(left, [], 'pack dialog text with no %s translation' % lang)

    def test_multi_line_template_sentences_are_looked_up_with_whitespace_collapsed(self):
        # A sentence written over several template lines keeps the line break
        # and indentation inside its text node.
        raw = ('Wazuh API does not provide access to raw config files on worker nodes.\n'
               '                            To enable remote config editing, you need to set up SSH key-based authentication\n'
               '                            from the master node to worker nodes.')
        self.assertEqual(self._translator([raw]), {'zh-TW': [], 'ja': []})


class TestShippedPacks(unittest.TestCase):
    """Validate the real packs/ catalogue, not a fixture.

    The manifest carries a sha256 per file; editing a rule without refreshing it
    makes uninstall think the file was locally edited and refuse to remove it.
    """

    @classmethod
    def setUpClass(cls):
        import glob, json
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        cls.packs_dir = os.path.join(root, 'packs')
        cls.packs = []
        for mf in sorted(glob.glob(os.path.join(cls.packs_dir, '*', 'manifest.json'))):
            with io.open(mf, encoding='utf-8') as fh:
                cls.packs.append((os.path.dirname(mf), json.load(fh)))
        if not cls.packs:
            raise unittest.SkipTest('no packs/ catalogue in this checkout')

    SUBDIR = {'rule': 'rules', 'list': 'lists', 'decoder': 'decoders'}

    def test_hash_lookups_on_sysmon_hang_off_every_level_0_rule_on_their_path(self):
        """analysisd tries a level-0 child before every other child of the same
        parent (rules.c stores level 0 as 99 while loading). The per-event Sysmon
        rules are level-0 children of 61600, and 0800-sysmon_id_1.xml hangs four
        more level-0 rules on every process start, so a lookup placed beside them
        is never reached: in a sandbox only event 29 matched before the fix."""
        import xml.etree.ElementTree as ET
        path = os.path.join(self.packs_dir, 'jt-malware-hash', 'rules', 'jasontools-malware-rule.xml')
        with io.open(path, encoding='utf-8') as fh:
            root = ET.fromstring('<r>' + fh.read() + '</r>')
        need = {'61603': {'61603', '92025', '92028', '92042', '92069'}, '61608': {'61608'}, '61609': {'61609'},
                '61617': {'61617'}, '61651': {'61651'}, '61654': {'61654'}}
        seen = set()
        for rule in root.iter('rule'):
            lists = [l.get('field') for l in rule.iter('list')]
            if not any(f in ('win.eventdata.hashes', 'win.eventdata.hash') for f in lists):
                continue
            parents = {s.strip() for el in rule.iter('if_sid') for s in el.text.split(',')}
            with self.subTest(rule=rule.get('id')):
                if parents == {'61600'}:
                    eids = [f.text for f in rule.iter('field') if f.get('name') == 'win.system.eventID']
                    self.assertEqual(eids, ['^29$'], 'under 61600 only an event with no built-in level-0 rule is reached')
                    continue
                for event_rule, required in need.items():
                    if event_rule in parents:
                        self.assertTrue(required <= parents, sorted(required - parents))
                        seen.add(event_rule)
        self.assertEqual(seen, set(need))

    # ---- cross-pack login groups (jt-account-guard, 1.15) ----
    JT_AUTH = ('jt_auth_success', 'jt_auth_failure', 'jt_auth_lockout')

    def _all_pack_rules(self):
        import xml.etree.ElementTree as ET
        for pdir, m in self.packs:
            for entry in m.get('files', []):
                if entry['type'] != 'rule':
                    continue
                with io.open(os.path.join(pdir, 'rules', entry['name']), encoding='utf-8') as fh:
                    root = ET.fromstring('<r>' + re.sub(r'<\?xml[^>]*\?>', '', fh.read()) + '</r>')
                for group in root.iter('group'):
                    outer = group.get('name') or ''
                    for rule in group.findall('rule'):
                        inner = ''.join(g.text or '' for g in rule.findall('group'))
                        yield m['id'], entry['name'], rule, outer + ',' + inner

    def test_login_groups_are_only_on_single_attempt_rules(self):
        # jt-account-guard's cross-service rules (levels 10 to 13) are children
        # of the rules tagged jt_auth_success / jt_auth_failure, and a matching
        # child replaces its parent's alert. A tagged rule that is itself a
        # detection at level 10 or more (brute force, "cracked", a login from a
        # threat address) would lose its alert to a child of the same or a lower
        # level. A frequency rule is many attempts, not one. Lockouts are only
        # ever the earlier event, so their level does not matter. Level 0 never
        # enters correlation at all.
        for pack, fname, rule, groups in self._all_pack_rules():
            tags = [t for t in self.JT_AUTH if t in groups]
            if not tags:
                continue
            with self.subTest(pack=pack, rule=rule.get('id')):
                self.assertGreaterEqual(int(rule.get('level')), 1, 'level 0 never correlates')
                if set(tags) & {'jt_auth_success', 'jt_auth_failure'}:
                    self.assertLessEqual(int(rule.get('level')), 9,
                                         'a level 10+ detection must not carry ' + tags[0])
                    self.assertIsNone(rule.get('frequency'), 'a frequency rule must not carry ' + tags[0])

    def test_the_cross_pack_correlation_loads_after_every_pack(self):
        # its rules hang off rules of every other pack, and a parent defined
        # later is dropped (if_sid) or never matched (if_matched_*), pitfall 35
        mine, others = [], []
        for pdir, m in self.packs:
            for entry in m.get('files', []):
                if entry['type'] == 'rule':
                    (mine if m['id'] == 'jt-account-guard' else others).append(os.path.basename(entry['dest']))
        if not mine:
            self.skipTest('jt-account-guard not in this catalogue')
        for name in mine:
            self.assertGreater(name, max(others), '%s must sort after %s' % (name, max(others)))

    def test_mitre_ids_exist_in_the_manager_database(self):
        # An id the manager's MITRE database does not know (sub-techniques added
        # to ATT&CK after Wazuh 4.14.7 froze its copy) makes analysisd write a
        # warning for every alert of that rule. Five such ids slipped into the
        # packs at once in 2026-10.
        here = os.path.dirname(os.path.abspath(__file__))
        with io.open(os.path.join(here, 'mitre_techniques_4.14.7.txt'), encoding='utf-8') as fh:
            known = {l.strip() for l in fh if l.strip() and not l.startswith('#')}
        for pdir, m in self.packs:
            for entry in m.get('files', []):
                if entry['type'] != 'rule':
                    continue
                with io.open(os.path.join(pdir, 'rules', entry['name']), encoding='utf-8') as fh:
                    # every <id> inside <mitre>, so a tactic id (TA0011) is caught too
                    used = {i.strip() for block in re.findall(r'<mitre>(.*?)</mitre>', fh.read(), re.S)
                            for i in re.findall(r'<id>(.*?)</id>', block)}
                with self.subTest(pack=m['id'], file=entry['name']):
                    self.assertEqual(sorted(used - known), [],
                                     'not in the Wazuh 4.14.7 MITRE database; use the parent technique')

    def test_every_manifest_file_exists_and_matches_its_hash(self):
        import hashlib
        for pdir, m in self.packs:
            for entry in m.get('files', []):
                path = os.path.join(pdir, self.SUBDIR[entry['type']], entry['name'])
                with self.subTest(pack=m['id'], file=entry['name']):
                    self.assertTrue(os.path.isfile(path), 'missing %s' % path)
                    with io.open(path, 'rb') as fh:
                        digest = hashlib.sha256(fh.read()).hexdigest()
                    self.assertEqual(digest, entry.get('sha256'),
                                     'stale sha256 for %s; refresh the manifest' % entry['name'])

    def test_no_decoder_is_a_child_of_the_builtin_json_decoder(self):
        """A single child of "json" stops field decoding for every JSON event.

        Verified on 4.14.7 (2026-10-11): with one unrelated <parent>json</parent>
        decoder loaded, a Suricata alert line lost all of its fields and no
        longer reached 86601. A pack that did this would silence other packs
        and the built-in JSON rules on the whole manager. JSON lines are left
        to the built-in decoder and matched on its fields.
        """
        for pdir, m in self.packs:
            for entry in m.get('files', []):
                if entry['type'] != 'decoder':
                    continue
                with io.open(os.path.join(pdir, 'decoders', entry['name']), encoding='utf-8') as fh:
                    body = re.sub(r'<!--.*?-->', '', fh.read(), flags=re.S)
                with self.subTest(pack=m['id'], file=entry['name']):
                    self.assertNotRegex(body, r'<parent>\s*json\s*</parent>')

    # mirrors _validate_dest() in web_ui.create_app(), which is nested and not
    # importable; stated here as the contract every shipped manifest must meet
    ALLOWED_ROOTS = ('etc/rules/', 'etc/lists/', 'etc/decoders/')

    def test_destinations_stay_inside_the_ruleset_directories(self):
        for _, m in self.packs:
            for entry in m.get('files', []):
                dest = entry.get('dest', '')
                with self.subTest(pack=m['id'], dest=dest):
                    self.assertTrue(dest, 'missing dest')
                    self.assertNotIn('..', dest)
                    self.assertFalse(dest.startswith('/'))
                    self.assertTrue(any(dest.startswith(r) for r in self.ALLOWED_ROOTS),
                                    'dest outside the ruleset dirs: %r' % dest)
                    self.assertRegex(dest, r'^[A-Za-z0-9._/-]+$')
                    expected = self.SUBDIR[entry['type']].replace('rules', 'rules')
                    self.assertTrue(dest.startswith('etc/%s/' % expected),
                                    'type %r should install under etc/%s/'
                                    % (entry['type'], expected))

    def test_rule_xml_parses_and_ids_are_unique_across_packs(self):
        import xml.etree.ElementTree as ET
        seen = {}
        for pdir, m in self.packs:
            for entry in m.get('files', []):
                if entry['type'] != 'rule':
                    continue
                path = os.path.join(pdir, 'rules', entry['name'])
                with io.open(path, encoding='utf-8') as fh:
                    body = fh.read()
                with self.subTest(pack=m['id'], file=entry['name']):
                    root = ET.fromstring('<rules>' + body + '</rules>')
                    for rule in root.iter('rule'):
                        rid = rule.get('id')
                        self.assertNotIn(rid, seen,
                                         'rule %s duplicated in %s and %s'
                                         % (rid, seen.get(rid), m['id']))
                        seen[rid] = m['id']

    def test_rule_ids_stay_inside_the_declared_blocks(self):
        """rule_id_range is "lo-hi", or a list of them once a pack has outgrown
        its first block (jt-zimbra 3.5: 100800-100999 was full). Every rule
        must fall inside one of its pack's blocks, and no two packs may
        declare overlapping blocks."""
        claimed = []
        for pdir, m in self.packs:
            declared = m.get('rule_id_range')
            parts = declared if isinstance(declared, list) else [declared]
            blocks = []
            with self.subTest(pack=m['id'], field='rule_id_range'):
                self.assertTrue(parts and all(parts))
                for part in parts:
                    self.assertRegex(part, r'^\d+-\d+$')
                    lo, hi = (int(x) for x in part.split('-'))
                    self.assertLess(lo, hi)
                    for other, (olo, ohi) in claimed:
                        self.assertFalse(lo <= ohi and olo <= hi,
                                         '%s %s overlaps %s' % (m['id'], part, other))
                    blocks.append((lo, hi))
            claimed += [(m['id'], b) for b in blocks]
            for entry in m.get('files', []):
                if entry['type'] != 'rule':
                    continue
                with io.open(os.path.join(pdir, 'rules', entry['name']), encoding='utf-8') as fh:
                    ids = re.findall(r'<rule id="(\d+)"', fh.read())
                for rid in ids:
                    with self.subTest(pack=m['id'], rule=rid):
                        self.assertTrue(any(lo <= int(rid) <= hi for lo, hi in blocks),
                                        'rule %s is outside %s' % (rid, declared))

    def test_decoder_xml_parses(self):
        import xml.etree.ElementTree as ET
        for pdir, m in self.packs:
            for entry in m.get('files', []):
                if entry['type'] != 'decoder':
                    continue
                path = os.path.join(pdir, 'decoders', entry['name'])
                with io.open(path, encoding='utf-8') as fh:
                    body = fh.read()
                with self.subTest(pack=m['id'], file=entry['name']):
                    ET.fromstring('<decoders>' + body + '</decoders>')

    def test_manifest_has_the_fields_the_catalogue_renders(self):
        for _, m in self.packs:
            with self.subTest(pack=m.get('id')):
                for field in ('id', 'name', 'name_zh', 'version', 'summary',
                              'summary_zh', 'author', 'license', 'files'):
                    self.assertIn(field, m)
                self.assertTrue(m['files'])

    def _pack_dir_of(self, m):
        return os.path.join(self.packs_dir, m['id'])

    def test_setup_steps_are_complete_in_both_languages(self):
        for _, m in self.packs:
            for i, st in enumerate(m.get('setup') or []):
                with self.subTest(pack=m['id'], step=i):
                    for field in ('title', 'title_zh', 'body', 'body_zh', 'platform'):
                        self.assertTrue(st.get(field), field)
                    self.assertIn(st['platform'], ('manager', 'all', 'windows', 'linux', 'macos', 'network'))
                    if st.get('verify'):
                        self.assertTrue(st.get('verify_zh'))
                    if st.get('file'):
                        sub, name = st['file'].split('/')
                        self.assertIn(sub, ('agent', 'rules', 'lists', 'decoders', 'scripts'))
                        self.assertTrue(os.path.isfile(os.path.join(self._pack_dir_of(m), sub, name)),
                                        st['file'])

    def test_custom_parent_rules_are_defined_in_the_same_pack(self):
        """jt-portable-detect hung its Windows rules off 100110, a rule in another
        pack. Installed alone, the parent was missing; with an old copy of the other
        pack it silenced them. A pack may only depend on built-in rules and itself."""
        import xml.etree.ElementTree as ET
        for _, m in self.packs:
            defined, used = set(), set()
            for e in m['files']:
                if e['type'] != 'rule':
                    continue
                with io.open(os.path.join(self._pack_dir_of(m), 'rules', e['name']), encoding='utf-8') as fh:
                    root = ET.fromstring('<r>' + fh.read() + '</r>')
                for rule in root.iter('rule'):
                    defined.add(int(rule.get('id')))
                    for tag in ('if_sid', 'if_matched_sid'):
                        for el in rule.iter(tag):
                            used.update(int(x) for x in re.split(r'[,\s]+', el.text.strip()) if x)
            with self.subTest(pack=m['id']):
                self.assertEqual(sorted(x for x in used if x >= 100000 and x not in defined), [])

    def test_no_broad_level_one_parent_under_builtin_fim_or_sysmon(self):
        """A level 0/1 rule that matches nearly every event of its kind silences
        the built-in detections it sits beside: 906200 did it to FIM for a month."""
        import xml.etree.ElementTree as ET
        broad_parents = {'550', '553', '554', '61603', '61607', '61613', '61615', '61617'}
        for _, m in self.packs:
            for e in m['files']:
                if e['type'] != 'rule':
                    continue
                with io.open(os.path.join(self._pack_dir_of(m), 'rules', e['name']), encoding='utf-8') as fh:
                    root = ET.fromstring('<r>' + fh.read() + '</r>')
                for rule in root.iter('rule'):
                    sids = {s.strip() for el in rule.iter('if_sid') for s in el.text.split(',')}
                    if int(rule.get('level')) <= 1 and sids & broad_parents:
                        conds = [c for c in rule if c.tag in ('field', 'list', 'match', 'regex')]
                        with self.subTest(rule=rule.get('id')):
                            # an exclusion must at least name a concrete path or value,
                            # not merely require that a field exists
                            self.assertTrue(conds)
                            for c in conds:
                                self.assertNotIn((c.text or '').strip(), ('.+', '\\.+', '.*'))

    def test_windows_portable_rules_against_decoded_eventchannel_values(self):
        """wazuh-logtest cannot replay an eventchannel event on 4.14 (it decodes it
        as plain JSON), so the Windows rule chains are checked here against values
        shaped exactly as analysisd decodes them: two backslashes per separator.
        This found 906102 and 906170 both matching an archive run, through a
        lookahead that a backtracking \\\\+ could step past."""
        import xml.etree.ElementTree as ET
        path = os.path.join(self.packs_dir, 'jt-portable-detect', 'rules', 'zz-906100-jt_portable_rules.xml')
        with io.open(path, encoding='utf-8') as fh:
            root = ET.fromstring('<r>' + fh.read() + '</r>')
        rules = {}
        for r in root.iter('rule'):
            rules[r.get('id')] = {
                'fields': [(f.get('name').split('.')[-1], f.text, f.get('type')) for f in r.findall('field')],
                'lists': [(l.get('field').split('.')[-1], l.get('lookup')) for l in r.findall('list')],
                'parents': [s.strip() for el in r.findall('if_sid') for s in el.text.split(',')]}
        approved = {'PuTTY', 'WinSCP.exe'}

        def matches(rid, ev):
            r = rules[rid]
            for key, pat, typ in r['fields']:
                if ev.get(key) is None or not re.search(pat if typ == 'pcre2' else pat.replace('\\.', '.'), ev[key]):
                    return False
            for key, lookup in r['lists']:
                hit = key == 'originalFileName' and ev.get(key) in approved
                if (lookup == 'match_key') != hit:
                    return False
            return True

        def finals(parent, ev):
            out = []
            for rid in rules:
                if parent in rules[rid]['parents'] and matches(rid, ev):
                    out += finals(rid, ev) or [rid]
            return sorted(set(out))

        b = '\\\\'
        u = b.join(['C:', 'Users', 'user'])

        def p(*a):
            return b.join((u,) + a)
        cases = [
            ('61603', {'image': p('Downloads', 't.exe'), 'parentImage': 'cmd.exe'}, ['906100']),
            ('61603', {'image': p('Downloads', 't.exe'), 'parentImage': b.join(['C:', 'Windows', 'explorer.exe'])}, ['906106']),
            ('61603', {'image': p('AppData', 'Local', 'Temp', 'Temp1_t.zip', 't.exe'), 'parentImage': 'x'}, ['906170']),
            ('61603', {'image': p('AppData', 'Local', 'Temp', 'Rar$EXa12.3', 't.exe'), 'parentImage': 'x'}, ['906170']),
            ('61603', {'image': p('AppData', 'Local', 'Temp', 'abc', 't.exe'), 'parentImage': 'x'}, ['906102']),
            ('61603', {'image': p('Tools', 'nc.exe'), 'parentImage': 'x'}, ['906171']),
            ('61603', {'image': p('proj', 'target', 'debug', 'a.exe'), 'parentImage': 'x'}, ['906172']),
            ('61603', {'image': p('.cargo', 'bin', 'rustup.exe'), 'parentImage': 'x'}, []),
            ('61603', {'image': p('Downloads', 'a.exe'), 'parentImage': 'x', 'originalFileName': 'AnyDesk.exe', 'product': 'AnyDesk'}, ['906175']),
            # 3.6.2: the high rules no longer read the approved list; 906144 lowers an approved
            # tool afterwards (the real tree tries 906175 first: tests/pack_cases "win" cases)
            ('61603', {'image': p('Downloads', 'a.exe'), 'parentImage': 'x', 'originalFileName': 'WinSCP.exe', 'product': 'AnyDesk'}, ['906140', '906144']),
            ('61603', {'image': p('Downloads', 'ngrok.exe'), 'parentImage': 'x'}, ['906176']),
            ('61603', {'image': b.join(['C:', 'Windows', 'SystemTemp', 'x', 't.exe']), 'parentImage': 'x'}, ['906104']),
            ('61603', {'image': p('OneDrive - Corp', 'Desktop', 't.exe'), 'parentImage': 'x'}, ['906100']),
            ('61617', {'targetFilename': p('Downloads', 'x.zip') + ':Zone.Identifier', 'contents': 'ZoneId=3'}, ['906122']),
            ('61617', {'targetFilename': p('AppData', 'Local', 'Temp', 'WinGet', 'x.exe') + ':Zone.Identifier', 'contents': 'ZoneId=3'}, ['906123']),
            ('61617', {'targetFilename': p('Downloads', 'x.exe'), 'contents': ''}, []),
            ('61613', {'image': b.join(['C:', 'Windows', 'System32', 'OpenSSH', 'sftp-server.exe']), 'targetFilename': p('Downloads', 'x.exe')}, ['906124']),
            ('61613', {'image': b.join(['C:', 'Windows', 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe']), 'targetFilename': p('Downloads', 'x.exe')}, []),
            ('92213', {'targetFilename': p('AppData', 'Local', 'Temp', 'cfg.json')}, ['906167']),
            ('92213', {'targetFilename': p('AppData', 'Local', 'Temp', 'drop.exe')}, []),
            ('92213', {'targetFilename': p('AppData', 'Local', 'Temp', 'nsd36D2.tmp', 'System.dll'),
                       'image': 'setup.exe'}, ['906125']),
            ('92213', {'targetFilename': p('AppData', 'Local', 'Temp', 'b0rvrt0j.dll'),
                       'image': b.join(['C:', 'Windows', 'Microsoft.NET', 'Framework64', 'v4.0.30319', 'csc.exe'])}, ['906126']),
            ('92213', {'targetFilename': p('AppData', 'Local', 'Temp', 'b0rvrt0j.dll'), 'image': 'evil.exe'}, []),
            ('61600', {'eventID': '29', 'image': 'explorer.exe', 'targetFilename': p('Downloads', 'test.pdf')}, ['906183']),
            ('61600', {'eventID': '29', 'image': b.join(['C:', 'Windows', 'System32', 'OpenSSH', 'sftp-server.exe']), 'targetFilename': p('Downloads', 'x.exe')}, ['906181']),
            ('61600', {'eventID': '29', 'image': 'explorer.exe', 'targetFilename': b.join(['E:', 'x.exe'])}, ['906182']),
            ('61600', {'eventID': '29', 'image': 'chrome.exe', 'targetFilename': p('Downloads', 'Unconfirmed 1.crdownload')}, ['906180']),
            # Defender update staging: every observed shape, and only as SYSTEM
            ('61603', {'image': b.join(['C:', 'Windows', 'SystemTemp', 'C9C5A7A4-31BF-4DA8-B329-278BC1738C43', 'MpSigStub.exe']),
                       'integrityLevel': 'System', 'parentImage': 'x'}, ['906168']),
            ('61603', {'image': b.join(['C:', 'Windows', 'Temp', 'C9C5A7A4-31BF-4DA8-B329-278BC1738C43MpCommU', 'mpam-d.exe']),
                       'integrityLevel': 'System', 'parentImage': 'x'}, ['906168']),
            ('61603', {'image': b.join(['C:', 'Windows', 'Temp', 'C9C5A7A4-31BF-4DA8-B329-278BC1738C43', 'MpSigStub.exe']),
                       'integrityLevel': 'Medium', 'parentImage': 'x'}, ['906104']),
            # user-writable folders inside C:\Windows
            ('61603', {'image': b.join(['C:', 'Windows', 'System32', 'spool', 'drivers', 'color', 't.exe']), 'parentImage': 'x'}, ['906174']),
            ('61603', {'image': b.join(['C:', 'Windows', 'Tasks', 't.exe']), 'parentImage': 'x', 'originalFileName': 'PuTTY'}, ['906174']),
            ('61603', {'image': b.join(['C:', 'Windows', 'Tasks', 'ngrok.exe']), 'parentImage': 'x'}, ['906176']),
            ('61603', {'image': b.join(['C:', 'Windows', 'System32', 'whoami.exe']), 'parentImage': 'x'}, []),
            # a folder of its own at the root of a local drive; the Recycle Bin
            ('61603', {'image': b.join(['C:', 'Tools', 'putty.exe']), 'parentImage': 'x', 'originalFileName': 'PuTTY'}, ['906177']),
            ('61603', {'image': b.join(['D:', 'Data', 'tool.exe']), 'parentImage': 'x'}, ['906177']),
            ('61603', {'image': b.join(['C:', 'tool.exe']), 'parentImage': 'x'}, ['906177']),
            ('61603', {'image': b.join(['C:', 'Tools', 'ngrok.exe']), 'parentImage': 'x'}, ['906176']),
            ('61603', {'image': b.join(['C:', 'Program Files', 'App', 'app.exe']), 'parentImage': 'x'}, []),
            ('61603', {'image': b.join(['C:', 'Windows.old', 'x.exe']), 'parentImage': 'x'}, []),
            ('61603', {'image': b.join(['C:', '$Recycle.Bin', 'S-1-5-21-1', '$R1A2B3C.exe']), 'parentImage': 'x'}, ['906178']),
            ('61603', {'image': b.join(['E:', '$Recycle.Bin', 'S-1-5-21-1', '$R1A2B3C.exe']), 'parentImage': 'x'}, ['906178']),
            # started through WMI: the built-in level 0 rule 92069 (parent WmiPrvSE)
            # is a sibling of 61603's children and used to swallow these events
            ('92069', {'image': b.join(['C:', 'JtwmRoot', 'jtwm-rt.exe']), 'parentImage': 'WmiPrvSE.exe'}, ['906177']),
            ('92069', {'image': b.join(['C:', 'Windows', 'tracing', 't.exe']), 'parentImage': 'WmiPrvSE.exe'}, ['906174']),
            ('92069', {'image': p('AppData', 'Local', 'Temp', 'abc', 't.exe'), 'parentImage': 'WmiPrvSE.exe'}, ['906102']),
            # NSIS: "ns" + a letter + 1-4 hex digits; .NET's CodeDom in a same-name subdirectory
            ('92213', {'targetFilename': p('AppData', 'Local', 'Temp', 'nso5.tmp', 'System.dll'), 'image': 'setup.exe'}, ['906125']),
            ('92213', {'targetFilename': p('AppData', 'Local', 'Temp', 'nsk1F2C.tmp', 'nsDialogs.dll'), 'image': 'setup.exe'}, ['906125']),
            ('92213', {'targetFilename': p('AppData', 'Local', 'Temp', 'nsk12345.tmp', 'System.dll'), 'image': 'setup.exe'}, []),
            ('92213', {'targetFilename': p('AppData', 'Local', 'Temp', '5vcfss1u', '5vcfss1u.dll'),
                       'image': b.join(['C:', 'Windows', 'Microsoft.NET', 'Framework64', 'v4.0.30319', 'csc.exe'])}, ['906126']),
            ('92213', {'targetFilename': p('AppData', 'Local', 'Temp', 'abcdefgh', '12345678.dll'),
                       'image': b.join(['C:', 'Windows', 'Microsoft.NET', 'Framework64', 'v4.0.30319', 'csc.exe'])}, []),
            # the same compile as SYSTEM lands under 92205/92217, in SystemTemp
            ('92205', {'targetFilename': b.join(['C:', 'Windows', 'SystemTemp', 'h02vqsci', 'h02vqsci.cmdline']),
                       'image': b.join(['C:', 'Windows', 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe'])}, ['906129']),
            ('92217', {'targetFilename': b.join(['C:', 'Windows', 'SystemTemp', 'h02vqsci', 'h02vqsci.dll']),
                       'image': b.join(['C:', 'Windows', 'Microsoft.NET', 'Framework64', 'v4.0.30319', 'csc.exe'])}, ['906129']),
            ('92217', {'targetFilename': b.join(['C:', 'Windows', 'SystemTemp', 'h02vqsci', 'h02vqsci.dll']),
                       'image': 'evil.exe'}, []),
            # git checking out a repository into Temp; SSH uploads
            ('92213', {'targetFilename': p('AppData', 'Local', 'Temp', 'repo', 'static', 'js', 'csrf.js'),
                       'image': b.join(['C:', 'Program Files', 'Git', 'mingw64', 'bin', 'git.exe'])}, ['906127']),
            ('92213', {'targetFilename': p('AppData', 'Local', 'Temp', 'repo', 'package.json'),
                       'image': b.join(['C:', 'Program Files', 'Git', 'mingw64', 'bin', 'git.exe'])}, ['906167']),
            ('92213', {'targetFilename': p('AppData', 'Local', 'Temp', 'deploy_1.ps1'),
                       'image': b.join(['C:', 'Windows', 'System32', 'OpenSSH', 'sftp-server.exe'])}, ['906128']),
            ('92213', {'targetFilename': p('AppData', 'Local', 'Temp', 'notes.txt'),
                       'image': b.join(['C:', 'Windows', 'System32', 'OpenSSH', 'sftp-server.exe'])}, ['906167']),
            ('60601', {'providerName': 'jt-channel-watchdog', 'eventID': '100'}, ['906190']),
            ('60601', {'providerName': 'SomeApp', 'eventID': '100'}, []),
            ('60602', {'providerName': 'jt-channel-watchdog', 'eventID': '101'}, ['906191']),
        ]
        for parent, ev, want in cases:
            with self.subTest(parent=parent, event=ev):
                got = finals(parent, ev)
                if parent == '61600' and not got and matches('906180', ev):
                    got = ['906180']
                self.assertEqual(got, want)

    def test_rules_using_if_group_load_after_the_builtin_ruleset(self):
        """<if_group> only attaches to rules already loaded, and rule files load in
        filename order across the built-in and custom directories. jt-ioc's
        01-906000-... sorts before 0595-win-sysmon, and analysisd answered "Group
        'sysmon_event3' was not found ... will be ignored"."""
        import xml.etree.ElementTree as ET
        for _, m in self.packs:
            provided = set()        # groups the pack's own earlier rules carry
            rule_files = sorted((os.path.basename(e['dest']), e['name']) for e in m['files']
                                if e['type'] == 'rule')
            for dest, name in rule_files:
                with io.open(os.path.join(self._pack_dir_of(m), 'rules', name), encoding='utf-8') as fh:
                    root = ET.fromstring('<r>' + fh.read() + '</r>')
                for rule in root.iter('rule'):
                    for el in rule.iter('if_group'):
                        group = el.text.strip()
                        if group in provided:
                            continue    # attaches to this pack's own rules, loaded earlier
                        with self.subTest(file=name, group=group):
                            # every built-in file is named 0NNN-...; anything
                            # sorting after '0999' loads after all of them
                            self.assertGreater(dest, '0999')
                    for el in rule.iter('group'):
                        provided.update(g for g in el.text.split(',') if g)

    def test_agent_ignore_patterns_are_plain_os_match(self):
        """syscheck <ignore type="sregex"> is OS_Match: only ^ $ | ! are special.
        Brackets, parentheses or backslashes there are matched literally."""
        for dirpath, _, names in os.walk(self.packs_dir):
            for n in names:
                if not n.endswith('.conf'):
                    continue
                with io.open(os.path.join(dirpath, n), encoding='utf-8') as fh:
                    body = re.sub(r'<!--.*?-->', '', fh.read(), flags=re.S)
                for pat in re.findall(r'<ignore type="sregex">([^<]*)</ignore>', body):
                    with self.subTest(file=n, pattern=pat):
                        self.assertNotRegex(pat, r'[\\()\[\]]')

    def test_sca_policies_parse_and_use_the_packs_own_check_ids(self):
        """Every SCA policy a pack ships parses, its check ids are unique and lie
        in one of the pack's rule ID blocks, and its text is English (the
        policies are published, like rule descriptions)."""
        import yaml
        seen = {}
        for pack in sorted(os.listdir(self.packs_dir)):
            adir = os.path.join(self.packs_dir, pack, 'agent')
            if not os.path.isdir(adir):
                continue
            with io.open(os.path.join(self.packs_dir, pack, 'manifest.json'), encoding='utf-8') as fh:
                rng = json.load(fh).get('rule_id_range')
            blocks = [tuple(int(x) for x in r.split('-')) for r in (rng if isinstance(rng, list) else [rng])]
            for n in sorted(os.listdir(adir)):
                if not (n.endswith('.yml') or n.endswith('.yaml')):
                    continue
                with self.subTest(pack=pack, policy=n):
                    with io.open(os.path.join(adir, n), encoding='utf-8') as fh:
                        text = fh.read()
                    doc = yaml.safe_load(text)
                    self.assertIn('policy', doc)
                    self.assertNotRegex(text, r'[\u4e00-\u9fff]', 'non-English text in a published policy')
                    for c in doc.get('checks') or []:
                        cid = int(c['id'])
                        self.assertTrue(any(lo <= cid <= hi for lo, hi in blocks),
                                        '%s check %d outside %s' % (n, cid, rng))
                        self.assertNotIn(cid, seen, 'check id %d also in %s' % (cid, seen.get(cid)))
                        seen[cid] = '%s/%s' % (pack, n)

    def test_agent_restrict_patterns_are_plain_os_match(self):
        """<directories restrict="..."> is OS_Match too (4.14.9, measured): a
        backslash is a literal character, so restrict="\\.php$" recorded no file
        at all, and a group listing /etc/php that way took /etc/php out of the
        linux group's /etc watch (jt-php 1.0-1.2, jt-librenms 1.0-1.2.1)."""
        for dirpath, _, names in os.walk(self.packs_dir):
            for n in names:
                if not n.endswith('.conf'):
                    continue
                with io.open(os.path.join(dirpath, n), encoding='utf-8') as fh:
                    body = re.sub(r'<!--.*?-->', '', fh.read(), flags=re.S)
                for pat in re.findall(r'<directories[^>]*\srestrict="([^"]*)"', body):
                    with self.subTest(file=n, pattern=pat):
                        self.assertNotRegex(pat, r'[\\()\[\]]')

    def test_process_creation_rules_also_hang_off_the_builtin_level_0_siblings(self):
        """0800-sysmon_id_1.xml attaches level 0 rules to every process creation
        through <if_group>sysmon_event1</if_group>, which makes them siblings of
        anything under 61603. When one matched first the event stopped at level 0:
        four programs started through WMI (rule 92069, parent WmiPrvSE) from
        C:\\Windows\\tracing, the Recycle Bin and the root of C: raised nothing."""
        shadowing = {'92025', '92028', '92042', '92069'}
        for pack, name in (('jt-portable-detect', 'zz-906100-jt_portable_rules.xml'),
                           ('jt-win-attack', 'zz-134000-jt_win_attack_rules.xml')):
            path = os.path.join(self.packs_dir, pack, 'rules', name)
            with io.open(path, encoding='utf-8') as fh:
                body = fh.read()
            for rid, parents in re.findall(r'<rule id="(\d+)"[^>]*>\s*<if_sid>([^<]+)</if_sid>', body):
                ids = {x.strip() for x in parents.split(',')}
                if '61603' in ids:
                    with self.subTest(rule=rid):
                        self.assertTrue(shadowing <= ids, sorted(shadowing - ids))

    def test_build_directories_are_the_same_for_files_and_for_execution(self):
        """906234 quiets files appearing in a toolchain's temp directory and 906237
        keeps the record of a program running from one. A directory added to only
        one of them would leave its executions at level 12 or its files at 10."""
        path = os.path.join(self.packs_dir, 'jt-portable-detect', 'rules', 'zz-906200-jt_portable_nix_rules.xml')
        with io.open(path, encoding='utf-8') as fh:
            body = fh.read()

        def pattern(rid, field):
            m = re.search(r'<rule id="%s"[^>]*>.*?<field name="%s" type="pcre2">([^<]+)</field>' % (rid, re.escape(field)),
                          body, re.S)
            self.assertIsNotNone(m, rid)
            return m.group(1)
        self.assertEqual(pattern('906237', 'audit.file.name'), pattern('906234', 'file'))

    def test_every_list_says_whether_the_site_owns_it(self):
        """keep decides whether an update or a removal may touch a list. A list
        the site fills in (approved tools, internal networks) or an updater
        rewrites must say so; the default would replace or delete site data."""
        for pack_id, m in ((mm["id"], mm) for _, mm in self.packs):
            for f in m.get('files', []):
                if f.get('type') == 'list':
                    with self.subTest(pack=pack_id, list=f['name']):
                        self.assertIn('keep', f)

    def test_setup_steps_marked_new_name_a_version_the_pack_has_reached(self):
        def key(v):
            return tuple(int(x) for x in re.findall(r'\d+', v))
        for pack_id, m in ((mm["id"], mm) for _, mm in self.packs):
            for st in m.get('setup') or []:
                if 'since' in st:
                    with self.subTest(pack=pack_id, step=st['title']):
                        self.assertRegex(st['since'], r'^\d+(\.\d+)*$')
                        self.assertLessEqual(key(st['since']), key(m['version']))

    def test_powershell_scripts_are_ascii(self):
        """Windows PowerShell 5.1 reads a script without a byte-order mark in the
        system code page, so one non-ASCII character in a shipped .ps1 is decoded
        differently on a Chinese or Japanese Windows than on an English one."""
        for dirpath, _, names in os.walk(self.packs_dir):
            for n in names:
                if n.endswith('.ps1'):
                    with self.subTest(file=n):
                        with io.open(os.path.join(dirpath, n), 'rb') as fh:
                            data = fh.read()
                        self.assertTrue(all(b < 0x80 for b in data))

    def test_index_matches_the_catalogue_on_disk(self):
        index_path = os.path.join(self.packs_dir, 'INDEX')
        if not os.path.isfile(index_path):
            self.skipTest('no INDEX file')
        with io.open(index_path, encoding='utf-8') as fh:
            listed = sorted(l.strip() for l in fh if l.strip())
        actual = []
        for dirpath, _, names in os.walk(self.packs_dir):
            if '__pycache__' in dirpath.split(os.sep):
                continue        # left by tests that import pack scripts; never published
            for n in names:
                if n == 'INDEX':
                    continue
                rel = os.path.relpath(os.path.join(dirpath, n), os.path.dirname(self.packs_dir))
                actual.append(rel)
        self.assertEqual(listed, sorted(actual))


class TestPreflightPrivacyPattern(unittest.TestCase):
    """The pre-release privacy check is what stops a real address being published.

    A regex that quietly stops matching would fail open, so the pattern is
    pinned here rather than only being exercised by running the tool.
    """

    @classmethod
    def setUpClass(cls):
        import importlib.util
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        path = os.path.join(root, 'tools', 'preflight.py')
        if not os.path.isfile(path):
            raise unittest.SkipTest('tools/preflight.py not present')
        spec = importlib.util.spec_from_file_location('preflight', path)
        cls.pf = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.pf)

    def _flags(self, value):
        m = self.pf.INTERNAL.search(value)
        return bool(m) and not self.pf.PLACEHOLDER.match(m.group(0))

    def test_flags_real_private_addresses_and_hosts(self):
        for value in ('192.168.1.164', '10.20.30.40', '172.16.5.9',   # preflight:allow-example
                      'dnsp1', 'edr1', 'someone@realdomain.tw',       # preflight:allow-example
                      'room@meet.realdomain.tw', 'ops@mail.jitsi.org'):  # preflight:allow-example
            with self.subTest(value=value):
                self.assertTrue(self._flags(value), '%s should be flagged' % value)

    def test_a_placeholder_does_not_hide_a_real_address_after_it(self):
        self.assertEqual(self.pf.internal_names('from 10.0.0.5 to 10.20.30.40, net 10.8.0.0/24'),  # preflight:allow-example
                         ['10.20.30.40'])                                                         # preflight:allow-example

    def test_jt_glogarch_is_a_product_and_a_host(self):
        for value in ('Dec 22 10:00:00 jt-glogarch app: x', 'root@jt-glogarch'):   # preflight:allow-example
            self.assertTrue(self._flags(value), value)
        for value in ('/opt/jt-glogarch/config.yaml', 'jt-glogarch 1.42', 'Dec 22 10:00:00 log1 jt-glogarch[812]: x'):
            self.assertFalse(self._flags(value), value)

    def test_leaves_documentation_placeholders_alone(self):
        for value in ('192.168.1.100', '192.168.1.1', '10.0.0.50',
                      '172.31.255.1', 'you@example.com', 'agent-example', 'root@host1.example.com',
                      'room@muc.meet.jitsi', 'focus@auth.meet.jitsi', 'user@0.service'):
            with self.subTest(value=value):
                self.assertFalse(self._flags(value), '%s should not be flagged' % value)

    def test_version_strings_are_not_mistaken_for_addresses(self):
        """Zimbra jars carry names like 10.1.20.1762506875."""
        for value in ('10.1.20', '10.1.20.1762506875', '10.745.688',
                      'zm-taglib-10.1.17.1762506875.jar'):
            with self.subTest(value=value):
                self.assertFalse(self._flags(value), '%s should not be flagged' % value)


if __name__ == '__main__':
    unittest.main(verbosity=2)


class TestAlertDigest(unittest.TestCase):
    """The jt-alert-digest script, which is shipped but is not part of the app.

    Three of its properties are the kind that break silently. A subject line
    that acquires one non-ASCII character becomes a MIME encoded word, which
    some clients show to the reader verbatim; that is what the format was
    replacing. A group heading built from the first alert's description puts
    one alert's address into a heading covering a dozen. And an alert field is
    attacker-influenced text going into HTML.
    """

    @classmethod
    def setUpClass(cls):
        import importlib.util
        path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                            'packs', 'jt-alert-digest', 'scripts', 'jt-alert-digest.py')
        if not os.path.isfile(path):
            raise unittest.SkipTest('jt-alert-digest is not present')
        spec = importlib.util.spec_from_file_location('jt_alert_digest', path)
        cls.mod = importlib.util.module_from_spec(spec)
        # Importing from inside packs/ would leave a __pycache__ directory
        # there, which packs/INDEX then disagrees with. The pack ships source,
        # so nothing is gained by caching the bytecode.
        previous = sys.dont_write_bytecode
        sys.dont_write_bytecode = True
        try:
            spec.loader.exec_module(cls.mod)
        finally:
            sys.dont_write_bytecode = previous

    def _group(self, level, descriptions, count=1):
        return {'level': level, 'descriptions': list(descriptions), 'mitre': [],
                'count': count, 'first': '2026-01-02T03:04:05.000+0000',
                'last': '2026-01-02T03:04:09.000+0000', 'samples': []}

    def test_subject_is_plain_ascii(self):
        groups = {('100973', 'mail2'): self._group(
            14, ['[HIGH] Account read an extreme volume — café 中文'])}
        line = self.mod.subject(groups, 1)
        line.encode('ascii')          # raises if anything non-ASCII survived

    def test_subject_drops_the_severity_marker_the_badge_already_carries(self):
        groups = {('1', 'h'): self._group(12, ['[HIGH] Something happened'])}
        self.assertNotIn('[HIGH]', self.mod.subject(groups, 1))

    def test_group_heading_keeps_only_what_the_whole_group_shares(self):
        # Wazuh interpolates $(field), so every alert's description differs.
        prefix = self.mod.shared_prefix([
            '[HIGH] Malicious remote address: 10.0.0.1',
            '[HIGH] Malicious remote address: 10.0.0.2',
        ])
        self.assertIn('Malicious remote address', prefix)
        self.assertNotIn('10.0.0.1', prefix)
        self.assertNotIn('10.0.0.2', prefix)

    def test_a_single_alert_keeps_its_whole_description(self):
        self.assertEqual(self.mod.shared_prefix(['[HIGH] One specific thing']),
                         'One specific thing')

    def test_alert_content_is_escaped_into_the_html(self):
        alert = {'rule': {'id': '1', 'level': 12, 'description': 'x'},
                 'agent': {'name': 'h'}, 'timestamp': '2026-01-02T03:04:05.000+0000',
                 'full_log': '<script>alert(1)</script>'}
        group = self._group(12, ['x'])
        group['samples'] = [alert]
        html = self.mod.render_html({('1', 'h'): group}, 1, 12, None)
        self.assertNotIn('<script>', html)
        self.assertIn('&lt;script&gt;', html)

    def test_site_settings_live_outside_the_cron_line(self):
        """Installing or updating the pack rewrites its cron entry from the
        manifest, so a --dashboard added there by hand was lost; the settings
        file is never written by the installer."""
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(self.mod.read_site_settings(d), {})
            os.makedirs(os.path.join(d, 'etc', 'jt-packs'))
            with io.open(os.path.join(d, 'etc', 'jt-packs', 'jt-alert-digest.conf'), 'w', encoding='utf-8') as fh:
                fh.write('# comment\nDashboard = https://dash.example/app/wazuh\nnot a setting\n')
            self.assertEqual(self.mod.read_site_settings(d), {'dashboard': 'https://dash.example/app/wazuh'})

    def test_every_group_names_its_host_with_address_and_agent_id(self):
        """A reader asked which machine a message was about: the agent name sat in
        small grey capitals inside the level line, with no address at all."""
        import tempfile
        alert = {'rule': {'id': '100807', 'level': 12, 'description': 'Web artefact'},
                 'agent': {'id': '047', 'name': 'dev1', 'ip': '192.0.2.86'},
                 'timestamp': '2026-10-05T14:59:34.000+0800'}
        with tempfile.TemporaryDirectory() as d:
            alerts, state = os.path.join(d, 'alerts.json'), os.path.join(d, 'state')
            with io.open(alerts, 'w', encoding='utf-8') as fh:
                fh.write(json.dumps(alert) + '\n')
            with io.open(state, 'w', encoding='utf-8') as fh:
                fh.write('0')
            groups, total, _ = self.mod.collect(alerts, state, 12)
        html = self.mod.render_html(groups, total, 12, None)
        text = self.mod.render_text(groups, total, 12, None)
        for out in (html, text):
            self.assertIn('dev1', out)
            self.assertIn('192.0.2.86', out)
            self.assertIn('agent 047', out)
        self.assertIn('Host: dev1 (192.0.2.86, agent 047)', text)
        self.assertIn('host: dev1', text)

    def test_ids_alerts_are_summarised_not_dumped(self):
        """A Suricata alert printed its whole EVE JSON line as the only field."""
        alert = {'rule': {'id': '100621', 'level': 12, 'description': 'Suricata x'},
                 'agent': {'id': '044', 'name': 'fw', 'ip': '192.0.2.1'},
                 'timestamp': '2026-10-05T16:11:36.000+0800',
                 'full_log': '{"event_type":"alert","src_ip":"198.51.100.19"}',
                 'data': {'src_ip': '198.51.100.19', 'dest_ip': '203.0.113.251', 'proto': 'TCP',
                          'src_port': '4444', 'dest_port': '443', 'in_iface': 'igb2',
                          'alert': {'signature': 'ET EXPLOIT Something', 'action': 'allowed',
                                    'category': 'Attempted Administrator Privilege Gain'}}}
        fields = dict(self.mod.interesting_fields(alert))
        self.assertEqual(fields['Signature'], 'ET EXPLOIT Something')
        self.assertEqual(fields['Flow'], '198.51.100.19:4444  ->  203.0.113.251:443  TCP')
        self.assertIn('allowed', fields['Action'])
        self.assertNotIn('Log', fields)

    def test_long_values_wrap_inside_the_card(self):
        """An unbroken JSON log widened the table past the card: word-break in a
        cell is ignored under the automatic table layout."""
        alert = {'rule': {'id': '1', 'level': 12, 'description': 'x'},
                 'agent': {'name': 'h'}, 'timestamp': '2026-01-02T03:04:05.000+0000',
                 'full_log': '{"k":"' + 'v' * 400 + '"}'}
        group = self._group(12, ['x'])
        group['samples'] = [alert]
        html = self.mod.render_html({('1', 'h'): group}, 1, 12, None)
        self.assertIn('table-layout:fixed', html)
        self.assertIn('overflow-wrap:anywhere', html)

    def test_plain_text_alternative_does_not_pad_into_columns(self):
        # Column alignment is what every mail client's rewrapping destroys.
        alert = {'rule': {'id': '1', 'level': 12, 'description': 'x'},
                 'agent': {'name': 'h'}, 'timestamp': '2026-01-02T03:04:05.000+0000',
                 'data': {'srcip': '10.0.0.1'}}
        group = self._group(12, ['x'])
        group['samples'] = [alert]
        text = self.mod.render_text({('1', 'h'): group}, 1, 12, None)
        self.assertIn('Source: 10.0.0.1', text)


class TestMalwareHashUpdater(unittest.TestCase):
    """jt-malware-hash's updater, against a small export shaped like MalwareBazaar's.

    Before 1.5 every label in the list was a MIME type (row[7:10] starts at the
    mime_type column), and nothing stopped the empty-content hash from entering
    the list, where it would match about half of all FIM events.
    """

    HEADER = ('# "first_seen_utc","sha256_hash","md5_hash","sha1_hash","reporter","file_name",'
              '"file_type_guess","mime_type","signature","clamav","vtpercent","imphash","ssdeep","tlsh"')

    @classmethod
    def setUpClass(cls):
        import importlib.util
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        path = os.path.join(root, 'packs', 'jt-malware-hash', 'scripts', 'update-malware-hashes.py')
        spec = importlib.util.spec_from_file_location('mh_updater', path)
        cls.mod = importlib.util.module_from_spec(spec)
        previous = sys.dont_write_bytecode
        sys.dont_write_bytecode = True      # no __pycache__ inside the shipped pack
        try:
            spec.loader.exec_module(cls.mod)
        finally:
            sys.dont_write_bytecode = previous

    def _zip(self, rows):
        import tempfile, zipfile
        fd, path = tempfile.mkstemp(suffix='.zip')
        os.close(fd)
        self.addCleanup(os.remove, path)
        body = '################\n# MalwareBazaar full export\n' + self.HEADER + '\n' + '\n'.join(rows) + '\n'
        with zipfile.ZipFile(path, 'w') as zf:
            zf.writestr('full.csv', body)
        return path

    def row(self, sha, signature='n/a', ftype='exe', first='2026-10-01 00:00:00', imphash='n/a'):
        return ('"%s", "%s", "%s", "%s", "someone", "x.exe", "%s", '
                '"application/x-dosexec", "%s", "n/a", "n/a", "%s", "n/a", "n/a"'
                % (first, sha, 'a' * 32, 'b' * 40, ftype, signature, imphash))

    def test_labels_come_from_the_signature_column_not_the_mime_type(self):
        a, b = '1' * 64, '2' * 64
        hashes = self.mod.extract_hashes(self._zip([self.row(a, 'RemcosRAT'), self.row(b, 'n/a', 'dll')]))
        self.assertEqual(hashes[a], 'RemcosRAT')
        self.assertEqual(hashes[b], 'dll', 'without a signature the file type is the label')
        self.assertNotIn('application/x-dosexec', hashes.values())

    def test_the_empty_content_hash_never_enters_the_list(self):
        hashes = self.mod.extract_hashes(self._zip([self.row(self.mod.EMPTY_SHA256, 'Mirai'),
                                                    self.row('3' * 64, 'Mirai')]))
        self.assertNotIn(self.mod.EMPTY_SHA256, hashes)
        self.assertIn('3' * 64, hashes)

    def test_labels_cannot_break_the_cdb_line(self):
        hashes = self.mod.extract_hashes(self._zip([self.row('4' * 64, 'Agent:Tesla"x')]))
        self.assertNotIn(':', hashes['4' * 64])
        self.assertNotIn('"', hashes['4' * 64])

    def test_sysmon_keys_are_the_string_sysmon_prints(self):
        """A CDB lookup compares the whole Hashes field, so the key must be byte for
        byte what Sysmon writes: its own order, upper case, 32 zeros for no imphash.
        The values are cmd.exe 10.0.26100.9278 as Sysmon printed it on a site."""
        rec = {'sha1': 'd1682ea6d9ece5c98560048d22f1af6960ead9a9', 'md5': 'ce396564392fafaad5c07a5e2dade4e6',
               'sha256': '97ac98b1a92c286054cce55239cfccdfc23a5517bd07fe693072c9ca96c7dabb',
               'imphash': '010b165e4c37f484601d3dbd700c9423'}
        shape, = self.mod.sysmon_formats('*')
        self.assertEqual(self.mod.sysmon_key(shape, rec),
                         'SHA1=D1682EA6D9ECE5C98560048D22F1AF6960EAD9A9,MD5=CE396564392FAFAAD5C07A5E2DADE4E6,'
                         'SHA256=97AC98B1A92C286054CCE55239CFCCDFC23A5517BD07FE693072C9CA96C7DABB,'
                         'IMPHASH=010B165E4C37F484601D3DBD700C9423')
        self.assertEqual(self.mod.sysmon_formats('sha256,MD5; SHA256'), [('MD5', 'SHA256'), ('SHA256',)])
        self.assertTrue(self.mod.sysmon_key(('SHA256', 'IMPHASH'), dict(rec, imphash=None)).endswith('=' + '0' * 32))
        self.assertIsNone(self.mod.sysmon_key(('MD5', 'SHA256'), dict(rec, md5=None)))
        with self.assertRaises(ValueError):
            self.mod.sysmon_formats('SHA512')

    def test_only_recent_samples_get_sysmon_keys(self):
        labels, extras = self.mod.extract_records(
            self._zip([self.row('1' * 64, first='2026-10-01 00:00:00'), self.row('2' * 64, first='2019-01-01 00:00:00')]),
            '2025-10-11 00:00:00')
        self.assertEqual(set(labels), {'1' * 64, '2' * 64})
        self.assertEqual(set(extras), {'1' * 64})
        lines = self.mod.build_lines(labels, extras, self.mod.sysmon_formats('*'), {'1' * 64})
        self.assertEqual(set(lines), {'2' * 64}, 'an allowlisted hash leaves both of its keys out')

    def test_the_48_hour_merge_adds_new_keys_and_drops_allowlisted_ones(self):
        import tempfile
        d = tempfile.mkdtemp()
        self.addCleanup(lambda: __import__('shutil').rmtree(d))
        path = os.path.join(d, 'malware_hash')
        with open(path, 'w') as fh:
            fh.write('%s:A\n%s:B\nSHA256=%s:B\n' % ('1' * 64, '2' * 64, '2' * 64))
        added, removed = self.mod.merge_list(path, {'1' * 64: 'A', '3' * 64: 'C'}, {'2' * 64}, d)
        self.assertEqual((added, removed), (1, 2))
        with open(path) as fh:
            self.assertEqual(sorted(l.split(':')[0] for l in fh), ['1' * 64, '3' * 64])
        self.assertEqual(self.mod.merge_list(path, {'1' * 64: 'A'}, set(), d), (0, 0))

    def test_a_refusal_reaches_the_queue_without_the_key(self):
        """abuse.ch answers 401 for a bad key (probed 2026-10-11). The updater must
        say so as an alert (rule 100192) and must never put the key in it."""
        sent = []

        class Sock:
            def __init__(self, *a): pass
            def connect(self, p): pass
            def send(self, data): sent.append(data.decode())
            def close(self): pass
        real = self.mod.socket.socket
        self.mod.socket.socket = Sock
        self.mod._QUEUE, self.mod._SECRET = '/nonexistent/queue', 'K3Y-123'
        try:
            self.mod.report_failure('refused', 'HTTP 401 for https://x/v2/files/exports/K3Y-123/full.zip')
        finally:
            self.mod.socket.socket = real
            self.mod._QUEUE = self.mod._SECRET = None
        self.assertEqual(len(sent), 1)
        self.assertTrue(sent[0].startswith('1:jt-malware-hash:jt-malware-hash: ERROR refused: '))
        self.assertNotIn('K3Y-123', sent[0])

    def test_every_shipped_list_is_a_placeholder(self):
        for name in ('malware_hash', 'malware_hash_local', 'malware_hash_allow', 'vulnerable_driver_hash'):
            with io.open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'packs', 'jt-malware-hash', 'lists', name), encoding='utf-8') as fh:
                lines = [l for l in fh.read().splitlines() if l.strip()]
            with self.subTest(list=name):
                self.assertEqual(len(lines), 1)
                self.assertRegex(lines[0], r'^PLACEHOLDER-[A-Z0-9-]+:placeholder$')

    def test_the_shipped_list_is_a_placeholder_key_not_a_comment(self):
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        with io.open(os.path.join(root, 'packs', 'jt-malware-hash', 'lists', 'malware_hash'),
                     encoding='utf-8') as fh:
            lines = [l for l in fh.read().splitlines() if l.strip()]
        self.assertTrue(lines)
        for line in lines:
            self.assertFalse(line.startswith('#'), 'CDB lists have no comments: %r' % line)
            self.assertRegex(line, r'^[^:#\s]+:\S')
            self.assertNotRegex(line, r'^[0-9a-f]{64}:', 'a shipped key must never be a real hash')


class TestAgentListOn5x(unittest.TestCase):
    """Wazuh 5.x refuses node_name and group_config_status in GET /agents?select=... and, with them,
    the whole request (400 "Not a valid select field"), which left the agent list empty."""

    def session(self, replies):
        s = web_ui.WazuhAPISession('127.0.0.1', 1, 'u', 'p')
        s.token = 't'
        calls = []

        def request(method, endpoint, data=None, params=None):
            calls.append(dict(params or {}))
            return replies[len(calls) - 1]
        s.request = request
        return s, calls

    ITEM = {'id': '001', 'name': 'a1', 'ip': '192.0.2.10', 'status': 'active', 'version': 'Wazuh v5.0.0',
            'os': {'name': 'Ubuntu', 'version': '24.04'}, 'group': ['default', 'fail2ban']}

    def test_4x_asks_once_with_every_field(self):
        item = dict(self.ITEM, node_name='master', group_config_status='synced')
        s, calls = self.session([{'data': {'affected_items': [item]}}])
        agents = s.get_agents()
        self.assertEqual(len(calls), 1)
        self.assertIn('group_config_status', calls[0]['select'])
        self.assertEqual((agents[0]['node_name'], agents[0]['synced']), ('master', 'synced'))

    def test_5x_refusal_is_retried_without_the_removed_fields(self):
        refusal = {'title': 'Bad Request', 'detail': 'Not a valid select field: Allowed select fields: '
                   'dateAdd, group, id, ip, name, status, version. Fields: group_config_status'}
        s, calls = self.session([refusal, {'data': {'affected_items': [self.ITEM]}}])
        agents = s.get_agents(group='fail2ban')
        self.assertEqual(len(calls), 2)
        self.assertNotIn('node_name', calls[1]['select'])
        self.assertNotIn('group_config_status', calls[1]['select'])
        self.assertEqual(calls[1]['group'], 'fail2ban')
        self.assertEqual(agents[0]['name'], 'a1')
        self.assertEqual(agents[0]['group'], 'default,fail2ban')
        self.assertEqual(agents[0]['version'], 'v5.0.0')

    def test_other_errors_are_not_retried(self):
        s, calls = self.session([{'error': 'Connection refused'}])
        # an unreachable API is an error, not a manager without agents
        with self.assertRaisesRegex(web_ui.WazuhAPIError, 'Connection refused'):
            s.get_agents()
        self.assertEqual(len(calls), 1)


class TestCdbListCounts(WebUITestCase):
    """The CDB tab shows each list's entry count, counted on disk, not through the API."""

    api_reply = {'error': 0, 'data': {'affected_items': [
        {'filename': 'blacklist', 'relative_dirname': 'etc/lists'},
        {'filename': 'nonewline', 'relative_dirname': 'etc/lists'},
        {'filename': 'missing', 'relative_dirname': 'etc/lists'},
        {'filename': 'linked', 'relative_dirname': 'etc/lists'},
        {'filename': 'escape', 'relative_dirname': '../outside'},
    ], 'failed_items': []}}

    def setUp(self):
        super().setUp()
        import tempfile
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        lists = os.path.join(self.tmp, 'etc', 'lists')
        os.makedirs(lists)
        with open(os.path.join(lists, 'blacklist'), 'w') as fh:
            fh.write('a:1\nb:2\nc:3\n')
        with open(os.path.join(lists, 'nonewline'), 'w') as fh:
            fh.write('a:1\nb:2')
        outside = os.path.join(self.tmp, 'secret')
        with open(outside, 'w') as fh:
            fh.write('x\n' * 5)
        os.symlink(outside, os.path.join(lists, 'linked'))
        self._real_get_config = web_ui.get_config
        self.addCleanup(setattr, web_ui, 'get_config', self._real_get_config)
        real_config = self._real_get_config()
        tmp_path = self.tmp

        class FakeConfig:
            wazuh_path = tmp_path

            def __getattr__(self, name):
                return getattr(real_config, name)

        web_ui.get_config = lambda *a, **k: FakeConfig()
        self.app = web_ui.create_app()
        self.app.config['TESTING'] = True
        self.client = self.app.test_client()
        with self.client.session_transaction() as sess:
            sess['api_session'] = {'host': 'h', 'port': 1, 'username': 'tester',
                                   'token': 't', 'session_exp': int(time.time()) + 3600}

    def counts(self):
        resp = self.client.get('/api/lists/counts')
        self.assertEqual(resp.status_code, 200)
        return resp.get_json()['counts']

    def test_lines_are_counted_from_disk(self):
        c = self.counts()
        self.assertEqual(c['blacklist'], 3)
        self.assertEqual(c['nonewline'], 2)

    def test_missing_symlinked_and_escaping_paths_are_not_counted(self):
        c = self.counts()
        self.assertIsNone(c['missing'])
        self.assertIsNone(c['linked'])
        self.assertNotIn('escape', c)

    def test_only_names_are_asked_from_the_api(self):
        self.counts()
        self.assertEqual(self.api_calls[0][1], '/lists/files')

    def test_count_is_cached_until_the_file_changes(self):
        self.counts()
        path = os.path.join(self.tmp, 'etc', 'lists', 'blacklist')
        with open(path, 'a') as fh:
            fh.write('d:4\n')
        self.assertEqual(self.counts()['blacklist'], 4)


class TestSiteControls(unittest.TestCase):
    """Buttons carry an icon, drop-downs use the site's list, and one menu is open at a time."""

    def test_every_text_button_has_an_icon(self):
        # pagination arrows and the login button are text by design
        allowed = ('btnFirstPage', 'btnPrevPage', 'btnNextPage', 'btnLastPage', 'cvGo(')
        bare = [m for m in re.findall(r'<button [^>]*class="btn[^"]*"[^>]*>[^<]{1,40}</button>',
                                      web_ui.HTML_TEMPLATE)
                if not any(a in m for a in allowed)]
        self.assertEqual(bare, [])

    def test_single_choice_selects_use_the_site_list(self):
        t = web_ui.HTML_TEMPLATE
        self.assertIn('select:not([multiple])', t)
        self.assertIn('appearance: none', t)
        self.assertIn("panel.className = 'jt-select-panel'", t)
        self.assertIn("e.preventDefault();", t[t.index('// jtSelect'):])

    def test_menus_close_each_other(self):
        t = web_ui.HTML_TEMPLATE
        # language and theme menus (i18n engine), filters, export and drop-downs all announce opening
        self.assertGreaterEqual(t.count("new CustomEvent('jtwz-menu-open'"), 4)
        self.assertIn("addEventListener('jtwz-menu-open'", t)
        with open(os.path.join(os.path.dirname(web_ui.__file__), 'i18n_engine.js'), encoding='utf-8') as fh:
            js = fh.read()
        self.assertIn("new CustomEvent('jtwz-menu-open'", js)
        self.assertIn("addEventListener('jtwz-menu-open'", js)
