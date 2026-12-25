#!/usr/bin/env python3
"""Regressions for the 1.57.2 interface fixes (user reports of 2026-12-16).

- Back from any tab landed on the login page: tabs are history entries now, and the
  login page sends a signed-in browser straight back to the app.
- A case dialog that was closed kept polling and painted its investigation over the
  next dialog (a decoder, a CDB list): every new or closed modal drops the markers.
- Searching the inventory for port 3306 also listed port 33306 and pid 3306746.
- The case time line sorted "+0800" alert times and UTC analysis times as strings.
- A running investigation listed its tool calls as raw JSON.
"""

import os
import re
import sys
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import lib.web_ui as web_ui  # noqa: E402
from lib import ai_cases, ai_indexer, ai_investigate  # noqa: E402
from test_web_ui import WebUITestCase  # noqa: E402
from test_ai import AIDirs  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _source(name):
    with open(os.path.join(ROOT, name), encoding='utf-8') as fh:
        return fh.read()


def _js_function(src, name):
    i = src.index('function ' + name + '(')
    j = src.index('\n        }\n', i)
    return src[i:j]


class TestBackGoesToTheApp(WebUITestCase):
    def test_login_page_with_a_live_session_returns_to_the_app(self):
        resp = self.client.get('/login')
        self.assertEqual(resp.status_code, 302)
        self.assertTrue(resp.headers['Location'].endswith('/'))

    def test_login_page_with_an_expired_session_shows_the_form(self):
        with self.client.session_transaction() as sess:
            sess['api_session'] = dict(sess['api_session'], session_exp=int(time.time()) - 1)
        self.assertEqual(self.client.get('/login').status_code, 200)

    def test_tabs_are_history_entries(self):
        js = _js_function(web_ui.HTML_TEMPLATE, 'switchToTab')
        self.assertIn('history.pushState', js)
        self.assertIn("addEventListener('popstate'", web_ui.HTML_TEMPLATE)


class TestModalOwnership(unittest.TestCase):
    def test_new_and_closed_modals_drop_the_case_markers(self):
        t = web_ui.HTML_TEMPLATE
        owner = _js_function(t, 'clearModalOwner')
        for attr in ('data-ai-case', 'data-ai-analysis', 'data-cdb-list'):
            self.assertIn(attr, owner)
        self.assertIn('aiCaseTimer', owner)
        self.assertIn('clearModalOwner();', _js_function(t, 'showModal'))
        self.assertIn('clearModalOwner();', _js_function(t, 'closeModal'))

    def test_pack_details_do_not_repeat_the_setup_guide(self):
        js = _js_function(web_ui.HTML_TEMPLATE, 'showPackDetail')
        self.assertNotIn('renderPackSetup(', js)
        self.assertIn('showPackSetup(', js)

    def test_cdb_list_shows_a_spinner_before_the_list_arrives(self):
        js = _js_function(web_ui.HTML_TEMPLATE, 'cvLoad')
        self.assertLess(js.index('spinner'), js.index("apiTry('/lists/entries"))

    def test_plain_tables_sort_by_their_headers(self):
        t = web_ui.HTML_TEMPLATE
        sel = re.search(r"const JT_SORT_TABLES = '([^']+)'", t).group(1)
        for table in ('#cdbTable', '#decodersTable', '#nodesTable', '#packsTable', '#usersTable', 'table.data-table'):
            self.assertIn(table, sel)


class TestInventoryExactNumber(WebUITestCase):
    PORTS = [
        {'local': {'ip': '127.0.0.1', 'port': 3306}, 'protocol': 'tcp', 'state': 'listening', 'process': 'mariadbd', 'pid': 392},
        {'local': {'ip': '127.0.0.1', 'port': 33306}, 'protocol': 'tcp', 'state': 'close_wait', 'process': 'node', 'pid': 2478043},
        {'local': {'ip': '127.0.0.1', 'port': 5432}, 'protocol': 'tcp', 'state': 'listening', 'process': 'postgres', 'pid': 3306746},
        {'local': {'ip': '10.0.0.5', 'port': 51000}, 'remote': {'ip': '10.0.0.9', 'port': 3306}, 'protocol': 'tcp',
         'state': 'established', 'process': 'php', 'pid': 77},
    ]

    def setUp(self):
        super().setUp()

        def fake_request(_self, method, endpoint, data=None, params=None):
            if endpoint.startswith('/syscollector/'):
                return {'error': 0, 'data': {'affected_items': self.PORTS}}
            return self.api_reply

        web_ui.WazuhAPISession.request = fake_request

    def test_a_number_means_the_port(self):
        rows = self.client.get('/api/inventory/search?type=ports&q=3306').get_json()['rows']
        self.assertEqual(sorted(r['pid'] for r in rows), [77, 392])

    def test_text_search_is_unchanged(self):
        rows = self.client.get('/api/inventory/search?type=ports&q=maria').get_json()['rows']
        self.assertEqual(len(rows), len(self.PORTS))      # the API's own search decides


class TestTimelineOrder(AIDirs):
    def test_offsets_without_a_colon_are_read(self):
        d = ai_cases._ts('2026-12-13T13:05:07.123+0800')
        self.assertIsNotNone(d)
        self.assertEqual(d.hour, 5)

    def test_mixed_offsets_sort_by_the_moment(self):
        case = {'id': 1, 'members': [{'rule_id': '132720', 'agent_id': '051', 'agent_name': 'whisper'}],
                'first': '2026-12-13T13:05:00+0800', 'last': '2026-12-13T13:06:00+0800'}
        hits = {'hits': {'total': {'value': 1}, 'hits': [{'_source': {
            'timestamp': '2026-12-13T13:05:08.000+0800', 'rule': {'id': '132720', 'level': 13, 'description': 'x'},
            'agent': {'id': '051', 'name': 'whisper'}, 'data': {}}}]}}
        later = time.mktime((2026, 12, 13, 5, 8, 46, 0, 0, 0)) - time.timezone   # 13:08:46 +0800 as epoch
        with mock.patch.object(ai_indexer, 'search', return_value=hits), \
                mock.patch.object(ai_cases.ai_store, 'list_analyses',
                                  return_value=[{'id': 9, 'ts': later, 'rule_id': '132720', 'agent_id': '051',
                                                 'verdict': 'suspicious', 'confidence': 'medium'}]), \
                mock.patch.object(ai_cases.ai_store, 'list_proposals', return_value=[]):
            tl = ai_cases.timeline(case)
        self.assertEqual([e['kind'] for e in tl], ['alert', 'analysis'])
        self.assertEqual(tl[1]['agent'], 'whisper')          # a name, not the bare agent ID

    def test_responses_are_words_not_json(self):
        txt = ai_cases._response_text({'action': 'block_ip', 'params': {'ip': '203.0.113.5'}, 'status': 'done'})
        self.assertNotIn('{', txt)
        self.assertIn('203.0.113.5', txt)


class TestInvestigationSteps(unittest.TestCase):
    def test_steps_are_kept_as_data(self):
        with ai_investigate._lock:
            ai_investigate._live[-5] = {'steps': [], 'phase': 'starting', 'text': ''}
        try:
            ai_investigate._emit(-5, {'phase': 'tool', 'name': 'count_alerts',
                                      'args': {'query': 'data.srcip:"203.0.113.7"', 'range_from': 'now-7d', 'limit': 5}})
            step = ai_investigate._live[-5]['steps'][0]
        finally:
            ai_investigate._live.pop(-5, None)
        self.assertEqual(step['name'], 'count_alerts')
        self.assertEqual(step['args']['limit'], 5)

    def test_the_page_writes_steps_in_words(self):
        t = web_ui.HTML_TEMPLATE
        self.assertIn('aiStepHtml(x)', t)
        self.assertNotIn("lv.steps.map(x => '<li>' + escapeHtml(x)", t)



class TestFixes1573(unittest.TestCase):
    """1.57.3: iPad showed two pickers at once; the case table opened details from its number
    and called its time columns From / To (translated as mail sender / recipient)."""

    def test_touch_keeps_the_native_picker(self):
        t = web_ui.HTML_TEMPLATE
        self.assertNotIn("addEventListener('touchend'", t)
        self.assertIn('Date.now() - lastTouch < 1500', t)

    def test_case_table_has_a_details_button_and_plain_headers(self):
        t = web_ui.HTML_TEMPLATE
        i = t.index("aiGrid('aiCaseTable'")
        grid = t[i:t.index("], cases,", i)]
        self.assertIn('Details</span></button>', grid)
        self.assertNotIn("label: 'From'", grid)
        self.assertNotIn("label: 'To'", grid)
        self.assertEqual(grid.count("label: 'Case'"), 1)

    def test_a_bold_line_is_a_report_heading(self):
        self.assertIn("[*][*]([^*]+)[*][*][:：]?$", _js_function(web_ui.HTML_TEMPLATE, 'aiMarkdown'))

    def test_investigation_headings_follow_the_answer_language(self):
        self.assertIn('translate the headings', ai_investigate.SYSTEM_RULES if hasattr(ai_investigate, 'SYSTEM_RULES') else _source('lib/ai_investigate.py'))


class TestFixes1573More(unittest.TestCase):
    """More 1.57.3 reports from an iPad: cluster.key, double-escaped files, JSON in dialogs,
    no obvious way into table rows, a squeezed header, statistics with numbers only."""

    def test_cluster_key_is_read_from_ossec_conf(self):
        import tempfile
        import textwrap
        conf = ('<ossec_config><!-- <cluster><key>commented</key></cluster> -->'
                '<cluster><name>wazuh</name><key>c98b62a9b6169ac5f67dae55ae4a9088</key><disabled>no</disabled></cluster></ossec_config>')
        with tempfile.NamedTemporaryFile('w', suffix='.conf', delete=False) as fh:
            fh.write(conf)
        try:
            code = _source('lib/web_ui.py')
            self.assertIn("_cluster_key_from_conf(wpath('conf'))", code)
            ns = {}
            body = code[code.index('    def _cluster_key_from_conf(path):'):code.index('    def _inventory_exact_match(')]
            exec(textwrap.dedent(body), {'re': re}, ns)
            self.assertEqual(ns['_cluster_key_from_conf'](fh.name), 'c98b62a9b6169ac5f67dae55ae4a9088')
            with open(fh.name, 'w') as w:
                w.write(conf.replace('<disabled>no</disabled>', '<disabled>yes</disabled>'))
            self.assertEqual(ns['_cluster_key_from_conf'](fh.name), '')
        finally:
            os.unlink(fh.name)

    def test_xml_viewers_escape_once(self):
        self.assertNotIn('highlightXml(escapeHtml(', web_ui.HTML_TEMPLATE)

    def test_dialogs_do_not_print_json(self):
        t = web_ui.HTML_TEMPLATE
        self.assertIn('decoderFieldsHtml(details)', _js_function(t, 'showDecoderDetail'))
        self.assertIn('fmt(k, details[k])', _js_function(t, 'decoderFieldsHtml'))     # 1.59.2 layout, values through fmt()
        self.assertIn('aiStepHtml(', _js_function(t, 'aiAuditDetail'))

    def test_rule_and_decoder_rows_have_a_details_button(self):
        t = web_ui.HTML_TEMPLATE
        self.assertIn('Details</span></button></td>', _js_function(t, 'renderAllRules'))
        i = t.index("tbody.innerHTML = decodersData.map(")
        self.assertIn('showDecoderDetail(', t[i:i + 1500])
        self.assertIn('Details</span></button>', t[i:i + 1500])

    def test_statistics_draw_charts_without_touching_the_header_bar(self):
        t = web_ui.HTML_TEMPLATE
        self.assertIn('stats-meter', t)
        self.assertNotIn('class="stats-bar"><span', t)       # .stats-bar is the header's figures
        self.assertIn('function donut(', t)

    def test_header_drops_words_only_when_they_do_not_fit(self):
        # 1.61.2: no fixed tablet width (a 1,230 px desktop lost the figure labels with room to spare)
        t = web_ui.HTML_TEMPLATE
        self.assertNotIn('@media (max-width: 1400px)', t)
        self.assertIn('header.hdr-c3 .stat-item .stat-label { display: none; }', t)
        f = _js_function(t, 'fitHeader')
        self.assertIn("window.innerWidth <= 760", f)
        self.assertLess(f.index('if (fits()) return;'), f.index('h.classList.add(c);'))


class TestFixes1574(AIDirs):
    """1.57.4: group files viewed like agent.conf; case entities named instead of bare hashes."""

    def test_group_and_decoder_files_use_the_agent_conf_viewer(self):
        t = web_ui.HTML_TEMPLATE
        self.assertIn('showCodeViewer(', _js_function(t, 'showGroupFileContent'))
        self.assertIn("showGroupAgentConfModal(groupName)", _js_function(t, 'showGroupFileContent'))
        self.assertIn('showCodeViewer(', _js_function(t, 'showDecoderFile'))
        self.assertIn('readOnly: true', _js_function(t, 'showCodeViewer'))

    def test_hash_entities_get_file_names(self):
        h = 'a' * 64
        case = {'entities': ['hash:' + h, 'source:203.0.113.5'], 'first': '2026-12-13T07:59:45Z', 'last': '2026-12-16T02:35:29Z'}
        reply = {'aggregations': {'h': {'buckets': [{'key': h, 'p': {'buckets': [{'key': '/opt/zimbra/lib/ext/x/jt-zbr-doc.jar'}]}}]}}}
        with mock.patch.object(ai_indexer, 'search', return_value=reply) as s:
            names = ai_cases.hash_names(case)
        self.assertEqual(names, {h: ['jt-zbr-doc.jar']})
        self.assertEqual(s.call_args[0][1]['query']['bool']['filter'][0]['terms']['syscheck.sha256_after'], [h])
        with mock.patch.object(ai_indexer, 'search', side_effect=ai_indexer.IndexerError('down')):
            self.assertEqual(ai_cases.hash_names(case), {})
        self.assertEqual(ai_cases.hash_names({'entities': ['source:203.0.113.5']}), {})


class TestTemplateHasOneBody(unittest.TestCase):
    def test_no_closing_body_inside_scripts(self):
        # the i18n engine is spliced in before the first "</body>"; one inside a JS string
        # (an export building an HTML file) put it in the middle of the script and broke the page
        self.assertEqual(web_ui.HTML_TEMPLATE.count('</body>'), 1)
        self.assertEqual(web_ui.HTML_TEMPLATE.count('</html>'), 1)


if __name__ == '__main__':
    unittest.main()
