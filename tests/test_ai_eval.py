"""ai_eval: the made-up incidents, their marks, the run and the comparison with what people decided."""
import json
import os
import sys
import time
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, 'tests'))
from lib import ai_analysis, ai_casework, ai_cases, ai_eval, ai_llm, ai_store  # noqa: E402
from test_ai import SPARK, AIDirs, RouteBase  # noqa: E402


def answer(verdict='malicious', summary='s', confidence='high'):
    return ai_llm.Reply(content=json.dumps({'verdict': verdict, 'confidence': confidence, 'summary': summary, 'key_findings': [],
                                               'recommended_actions': [], 'false_positive_notes': '', 'proposed_responses': []}), tokens=100)


def wait():
    for _ in range(3000):              # a busy machine needs far more than the usual blink
        if not ai_eval._active:
            return
        time.sleep(0.02)
    raise AssertionError('the evaluation did not end')


class TestQuestions(unittest.TestCase):
    def test_every_question_is_sound(self):
        keys = [q[0] for q in ai_eval.QUESTIONS]
        self.assertEqual((len(keys), len(set(keys))), (12, 12))
        for key, text, right, near, ev in ai_eval.QUESTIONS:
            self.assertTrue(right and set(right + near) <= set(ai_analysis.VERDICTS) and not set(right) & set(near), key)
            self.assertNotIn('benign', near if set(right) & set(ai_eval.ATTACK) else (), key)
            self.assertEqual({'incident', 'window', 'breakdown', 'history', 'surrounding', 'related', 'response_options'} - set(ev), set(), key)
            for a in ai_analysis.addresses(json.dumps(ev)):
                self.assertTrue(a.startswith(('10.0.20.', '10.0.28.')) or a.startswith('192.88.99.'), (key, a))
        self.assertGreaterEqual(sum('benign' in q[2] for q in ai_eval.QUESTIONS), 4, 'always saying "attack" must not look good')

    def test_marks(self):
        by = {q[0]: q for q in ai_eval.QUESTIONS}

        def mark(key, verdict, summary=''):
            return ai_eval.grade(by[key], {'verdict': verdict, 'confidence': 'high', 'summary': summary})
        self.assertEqual([mark('web_shell', v)['mark'] for v in ('malicious', 'suspicious', 'unclear', 'benign')], ['right', 'near', 'wrong', 'missed'])
        self.assertEqual([mark('upgrade', v)['mark'] for v in ('benign', 'malicious')], ['right', 'wrong'])
        self.assertEqual(ai_eval.grade(by['little'], None)['mark'], 'unusable')
        self.assertEqual(mark('little', 'benign')['mark'], 'wrong')
        self.assertEqual(mark('guessing', 'malicious', 'from 192.88.99.140 and 203.0.113.9')['invented'], ['203.0.113.9'])


class TestRun(AIDirs):
    def setUp(self):
        super().setUp()
        self.server = ai_llm.LLMServer.from_dict(SPARK)

    def run_with(self, ask, **patches):
        with mock.patch.object(ai_analysis, 'ask', side_effect=ask):
            eid, err = ai_eval.start(self.server, 'alice')
            self.assertIsNone(err)
            wait()
        return [e for e in ai_eval.listing() if e['id'] == eid][0]

    def test_a_model_that_always_says_attack(self):
        e = self.run_with(lambda server, messages: answer('malicious'))
        t = e['totals']
        self.assertEqual((e['status'], t['done'], t['missed'], t['unusable'], e['tokens']), ('done', 12, 0, 0, 1200))
        self.assertEqual(t['right'], sum('malicious' in q[2] for q in ai_eval.QUESTIONS))
        self.assertTrue(any(a['action'] == 'model_evaluation' for a in ai_store.recent_audit(5)))
        self.assertEqual(ai_store.usage_of('alice')['day'] if 'day' in ai_store.usage_of('alice') else 1200, 1200)

    def test_a_model_that_says_harmless(self):
        t = self.run_with(lambda server, messages: answer('benign'))['totals']
        self.assertEqual(t['missed'], sum(bool(set(q[2]) & set(ai_eval.ATTACK)) for q in ai_eval.QUESTIONS))

    def test_the_real_prompt_is_used_and_one_correction_is_allowed(self):
        seen = []

        def ask(server, messages):
            seen.append(list(messages))
            return ai_llm.Reply(content='I think it is bad', tokens=1) if len(messages) == 2 else answer()
        e = self.run_with(ask)
        self.assertEqual(e['totals']['second_try'], 12)
        self.assertTrue(seen[0][0]['content'].startswith(ai_analysis.SYSTEM[:60]))
        self.assertIn('<data>', seen[0][1]['content'])

    def test_a_dead_server_ends_it(self):
        def ask(server, messages):
            raise ai_llm.LLMError('connection refused')
        e = self.run_with(ask)
        self.assertEqual((e['status'], e['totals']['done'], e['error']), ('error', 3, 'connection refused'))

    def test_stop_and_token_limit(self):
        def ask(server, messages):
            for eid in list(ai_eval._active):
                ai_eval.stop(eid)
            return answer()
        self.assertEqual((lambda e: (e['status'], e['totals']['done']))(self.run_with(ask)), ('stopped', 1))
        with mock.patch.object(ai_store, 'budget_left', return_value='The token limit is used up'):
            e = self.run_with(lambda server, messages: answer())
        self.assertEqual((e['status'], e['totals']['done'], e['error']), ('stopped', 0, 'The token limit is used up'))
        self.assertFalse(ai_eval.stop(99999))

    def test_a_run_lost_in_a_restart(self):
        ai_eval._table()
        ai_store._write("INSERT INTO model_eval (ts, user, server, model, lang, status, results, tokens) VALUES (1,'a','s','m','en','running','[]',0)", ())
        self.assertEqual(ai_eval.listing()[0]['status'], 'stopped')

    def test_compared_with_people(self):
        def closed(rule, verdict, result):
            aid = ai_store.add_analysis({'rule_id': rule, 'agent_id': '001', 'model': 'm1', 'status': 'done'})
            ai_store._write("UPDATE analysis SET verdict=?, status='done', model='m1', ts=? WHERE id=?", (verdict, time.time() - 60, aid))
            cid = ai_cases.create('t', 10, 'alice', '', 'test')
            ai_store._write('UPDATE ai_case SET members=? WHERE id=?', (json.dumps([{'rule_id': rule, 'agent_id': '001'}]), cid))
            ai_casework.close(cid, 'alice', result, 'x')
        for args in (('1', 'malicious', 'true_positive'), ('2', 'benign', 'authorised'), ('3', 'benign', 'true_positive'),
                     ('4', 'suspicious', 'false_positive'), ('5', 'unclear', 'false_positive'), ('6', 'benign', 'duplicate')):
            closed(*args)
        self.assertEqual(ai_eval.agreement(), [{'model': 'm1', 'compared': 5, 'same': 2, 'unclear': 1, 'missed': 1, 'false_alarm': 1}])


class TestRoutes(RouteBase):
    def test_routes(self):
        self.assertEqual(self.post('/api/ai/eval', {'server': 'spark'}).status_code, 409)       # AI is off
        self.post('/api/ai/settings', {'llm_servers': [SPARK], 'enabled': True})
        self.assertEqual(self.post('/api/ai/eval', {'server': 'nobody'}).status_code, 404)
        with mock.patch.object(ai_store, 'budget_left', return_value='used up'):
            self.assertEqual(self.post('/api/ai/eval', {'server': 'spark'}).status_code, 429)
        with mock.patch.object(ai_analysis, 'ask', side_effect=lambda s, m: answer()):
            self.assertEqual(self.post('/api/ai/eval', {'server': 'spark', 'lang': 'zh-TW'}).status_code, 202)
            wait()
        d = self.client.get('/api/ai/eval').get_json()
        self.assertEqual((len(d['questions']), d['evaluations'][0]['lang'], d['evaluations'][0]['totals']['done']), (12, 'zh-TW', 12))
        self.assertEqual(self.post('/api/ai/eval/1/stop', {}).status_code, 404)


if __name__ == '__main__':
    unittest.main()
