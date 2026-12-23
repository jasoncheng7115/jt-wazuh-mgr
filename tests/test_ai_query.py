# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Jason Cheng (Jason Tools)
"""Queries written the wrong way are corrected or refused, never run as something else. Every
expected text here was run on an OpenSearch indexer and counted what the question meant."""
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

from lib import ai_chat, ai_indexer, ai_query, ai_tools, ai_v5  # noqa: E402

TYPES = {'rule.level': 'long', 'rule.id': 'keyword', 'rule.groups': 'keyword', 'agent.name': 'keyword',
         'data.srcip': 'keyword', 'full_log': 'text', 'syscheck.path': 'keyword', 'timestamp': 'date',
         'source.ip': 'ip', '@timestamp': 'date_nanos'}


def fix(q):
    return ai_query.repair(q, type_of=lambda f: TYPES.get(f, ''))


class TestRepair(unittest.TestCase):

    def test_correct_queries_stay_as_they_are(self):
        for q in ('*', 'rule.level:>=12 AND agent.name:web1', 'rule.id:(5710 OR 5712)', 'NOT rule.id:5715',
                  'rule.level:[10 TO 12]', 'full_log:"a and b"', '(rule.level:3 OR rule.level:4) AND agent.name:web*',
                  '_exists_:data.srcip', 'source.ip:"10.1.0.0/16"', r'syscheck.path:*\\Windows\\*',
                  'syscheck.path:"/etc/passwd"'):
            self.assertEqual(fix(q), q)

    def test_and_with_or_gets_its_brackets(self):
        got = fix('agent.name:a OR agent.name:b AND rule.level:3')
        self.assertEqual(got.count('('), 1, got)

    def test_not_beside_or(self):
        self.assertIn('*:* AND NOT', fix('agent.name:a OR NOT agent.name:b'))

    def test_sql_words_and_operators(self):
        self.assertEqual(fix('rule.level >= 12 and agent.name = web1'), 'rule.level:>=12 AND agent.name:web1')
        self.assertEqual(fix('agent.name != web1'), 'NOT agent.name:web1')
        self.assertIn('OR', fix('rule.id in (5710, 5712)'))

    def test_windows_paths_keep_their_backslashes(self):
        self.assertEqual(fix(r'syscheck.path:*\Windows\*'), r'syscheck.path:*\\Windows\\*')

    def test_what_cannot_be_read_is_refused(self):
        for q in ('(agent.name:a', 'agent.name:a)', 'agent.name:$host$'):
            with self.assertRaises((ai_query.QueryProblem, ai_query.Unparsed), msg=q):
                fix(q)


class TestTranslate(unittest.TestCase):
    """4.x query strings on Wazuh 5.x findings."""

    def t(self, q):
        return ai_v5.translate_query_string(q)

    def test_levels(self):
        self.assertEqual(self.t('rule.level:12'), 'wazuh.rule.level:(high)')
        self.assertEqual(self.t('rule.level:"12"'), 'wazuh.rule.level:(high)')
        self.assertEqual(self.t('rule.level:(10 OR 14)'), 'wazuh.rule.level:(high) OR wazuh.rule.level:(critical)')
        self.assertEqual(self.t('rule.level:{9 TO *]'), 'wazuh.rule.level:(high OR critical)')
        self.assertEqual(self.t('NOT rule.level:<7'), 'NOT wazuh.rule.level:(informational OR low)')

    def test_rule_numbers(self):
        one = '(wazuh.rule.tags:"jt.rule.%s" OR wazuh.rule.sigma_id:*-%s)'
        self.assertEqual(self.t('rule.id:(5710 OR 5712)'), ' OR '.join(one % (n, n) for n in ('5710', '5712')))
        self.assertEqual(self.t('rule.id:/<5700-5720>/'), r'wazuh.rule.tags:/jt\.rule\.(<5700-5720>)/')
        self.assertEqual(self.t('rule.id:[5700 TO 5720]'), r'wazuh.rule.tags:/jt\.rule\.<5700-5720>/')
        self.assertIn('wazuh.rule.tags:jt.rule.13*', self.t('rule.id:13*'))

    def test_the_log_line_is_searched_as_message(self):
        self.assertEqual(self.t('full_log:"failed password"'), 'message:"failed password"')

    def test_exists_and_windows_names(self):
        self.assertEqual(self.t('_exists_:data.srcip'), '_exists_:source.ip')
        self.assertEqual(self.t('data.win.eventdata.parentImage:*cmd.exe'), 'process.parent.executable:*cmd.exe')

    def test_values_that_look_like_names_stay(self):
        self.assertEqual(self.t('agent.name:"rule.level:3"'), 'wazuh.agent.name:"rule.level:3"')

    def test_a_text_the_parser_cannot_read_is_still_translated(self):
        self.assertIn('wazuh.agent.name:web1', self.t('(agent.name:web1'))


CAPS = {'fields': {'wazuh.rule.level': {'keyword': {'aggregatable': True}},
                   'source.ip': {'ip': {'aggregatable': True}},
                   'message': {'match_only_text': {'aggregatable': False}}}}


class TestFieldsOn5x(unittest.TestCase):

    def setUp(self):
        ai_tools._fields.clear()
        self.addCleanup(ai_tools._fields.clear)
        for name, value in (('server_major', 5), ('request', CAPS)):
            p = mock.patch.object(ai_indexer, name, return_value=value)
            p.start()
            self.addCleanup(p.stop)

    def test_4x_names_are_fields(self):
        have = ai_tools.fields('wazuh-alerts-*')
        self.assertEqual(have['rule.level'], {'type': 'long', 'agg': True})
        self.assertEqual(have['data.srcip']['type'], 'ip')
        self.assertIn('agent.name', have, 'a field that has not occurred yet')
        self.assertIn('source.ip', have)
        self.assertEqual(ai_tools.field_name('level', 'wazuh-alerts-*', [], True), 'rule.level')

    def test_other_indices_are_left_alone(self):
        self.assertNotIn('rule.level', ai_tools.fields('wazuh-states-vulnerabilities-*'))

    def test_a_note_on_the_log_line(self):
        notes = []
        self.assertEqual(ai_tools.clean_query('full_log:sshd', 'wazuh-alerts-*', notes), 'full_log:sshd')
        self.assertIn('Wazuh 5.x', ' '.join(notes))

    def test_a_query_that_cannot_be_run_says_why(self):
        with self.assertRaises(ai_tools.ToolError):
            ai_tools.clean_query('agent.name:$host$', 'wazuh-alerts-*', [])

    def test_the_model_is_told_about_5x_only_there(self):
        self.assertIn('five severities', ai_chat.system_prompt('en', major=5))
        self.assertNotIn('five severities', ai_chat.system_prompt('en'))


if __name__ == '__main__':
    unittest.main()
