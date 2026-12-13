"""Model tiers for automatic analyses (ai_auto) and one waiting proposal per action (ai_store)."""
import os
import sys
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, 'tests'))
from lib import ai_analysis, ai_auto, ai_notify, ai_store  # noqa: E402
from test_ai import SPARK, AIDirs  # noqa: E402

STRONG = dict(SPARK, name='strong', model='big')


def _settings(**extra):
    s, err = ai_store.clean_settings(dict({'llm_servers': [SPARK, STRONG], 'default_llm': 'spark', 'enabled': True,
                                           'analysis_enabled': True}, **extra), ai_store.load_settings())
    assert err is None, err
    ai_store.save_settings(s)
    return s


def _done(trigger='auto', verdict='suspicious', confidence='medium', result=None):
    aid = ai_store.add_analysis({'rule_id': '5712', 'agent_id': '018', 'trigger': trigger, 'lang': 'en'})
    ai_store.finish_analysis(aid, {'status': 'done', 'verdict': verdict, 'confidence': confidence,
                                   'result': result or {'summary': 's'}, 'evidence': {}})
    return aid


class TestTierSettings(AIDirs):
    def test_off_by_default_and_checked(self):
        self.assertEqual(_settings()['escalation_llm'], '')
        s = _settings(escalation_llm='strong', escalate_min_level=99)
        self.assertEqual((s['escalation_llm'], s['escalate_min_level']), ('strong', 16))
        _, err = ai_store.clean_settings({'escalation_llm': 'nowhere'}, s)
        self.assertIn('no LLM server', err)
        s2, err = ai_store.clean_settings({'llm_servers': [SPARK]}, s)     # its server removed: tiers off
        self.assertIsNone(err)
        self.assertEqual(s2['escalation_llm'], '')

    def test_the_default_server_is_never_its_own_second_tier(self):
        s = _settings(escalation_llm='spark')
        self.assertIsNone(ai_auto.escalation_server(s, ai_store.server_by_name('', s)))
        s = _settings(escalation_llm='strong')
        self.assertEqual(ai_auto.escalation_server(s, ai_store.server_by_name('', s)).name, 'strong')


class TestNeedsEscalation(unittest.TestCase):
    def test_cases(self):
        n = ai_auto.needs_escalation
        ok = {'status': 'done', 'result': {}}
        self.assertIsNone(n(dict(ok, verdict='benign', confidence='high')))
        self.assertIsNone(n(dict(ok, verdict='suspicious', confidence='high')))
        self.assertTrue(n(dict(ok, verdict='benign', confidence='low')))
        self.assertTrue(n(dict(ok, verdict='unclear', confidence='medium')))
        self.assertTrue(n(dict(ok, verdict='malicious', confidence='high')))      # a possible block: second opinion
        self.assertIsNone(n({'status': 'error'}))
        self.assertIsNone(n(dict(ok, verdict='malicious', confidence='low', result={'evidence_errors': ['x']})))


class TestEscalation(AIDirs):
    def test_doubtful_first_analysis_goes_to_the_second_tier(self):
        _settings(escalation_llm='strong')
        aid = _done()
        follow = {}
        with mock.patch.object(ai_analysis, 'start', return_value=(77, None)) as st, \
                mock.patch.object(ai_auto, 'respond') as rp:
            self.assertEqual(ai_auto.after_analysis(aid, object, follow), [('escalated', 77)])
        rp.assert_not_called()                         # the first result is not acted on or notified
        self.assertEqual(st.call_args[0][1].name, 'strong')
        self.assertEqual(st.call_args[1]['trigger'], 'escalated')
        self.assertEqual(follow, {'aid': 77})
        self.assertEqual([a['action'] for a in ai_store.recent_audit(5)][:1], ['analysis_escalated'])

    def test_confident_or_tiers_off_responds_at_once(self):
        _settings(escalation_llm='strong')
        for aid in (_done(verdict='benign', confidence='high'), _done(trigger='escalated')):
            with mock.patch.object(ai_analysis, 'start') as st, mock.patch.object(ai_auto, 'respond', return_value=['r']) as rp:
                self.assertEqual(ai_auto.after_analysis(aid, object), ['r'])
            st.assert_not_called()
            rp.assert_called_once()
        _settings(escalation_llm='')
        with mock.patch.object(ai_analysis, 'start') as st, mock.patch.object(ai_auto, 'respond', return_value=[]):
            ai_auto.after_analysis(_done(), object)
        st.assert_not_called()

    def test_busy_second_tier_falls_back_to_the_first(self):
        _settings(escalation_llm='strong')
        with mock.patch.object(ai_analysis, 'start', return_value=(None, 'busy')), \
                mock.patch.object(ai_auto, 'respond', return_value=['r']) as rp:
            self.assertEqual(ai_auto.after_analysis(_done(), object), ['r'])
        rp.assert_called_once()

    def test_second_tier_withdraws_what_the_first_proposed(self):
        _settings()
        first = _done()
        old = ai_store.add_proposal(first, '5712', '018', 'quarantine_file', {'path': '/tmp/x', 'agent_id': '018'}, 'x')
        second = _done(trigger='escalated', verdict='benign', confidence='high')
        with mock.patch.object(ai_notify, 'notify_analysis') as na:
            ai_auto.respond(second, object, first=first)
        p = ai_store.get_proposal(old)
        self.assertEqual((p['status'], p['result']), ('rejected', {'superseded_by': second}))
        self.assertEqual(na.call_args[0][2], [])

    def test_failed_second_tier_falls_back_to_the_first(self):
        _settings()
        first = _done()
        pid = ai_store.add_proposal(first, '5712', '018', 'block_ip', {'ip': '8.8.8.8', 'agent_id': '018'}, 'x')
        second = ai_store.add_analysis({'rule_id': '5712', 'agent_id': '018', 'trigger': 'escalated'})
        ai_store.finish_analysis(second, {'status': 'error', 'error': 'timeout', 'evidence': {}})
        with mock.patch.object(ai_notify, 'notify_analysis') as na:
            ai_auto.respond(second, object, first=first)
        self.assertEqual(ai_store.get_proposal(pid)['status'], 'proposed')
        self.assertEqual(na.call_args[0][1]['id'], first)

    def test_high_level_incidents_go_straight_to_the_second_tier(self):
        _settings(escalation_llm='strong', escalate_min_level=12)
        rows = [{'rule_id': '100', 'agent_id': '001', 'level': 13}, {'rule_id': '101', 'agent_id': '002', 'level': 10}]
        started = []

        def fake_start(s, server, user, rule_id, agent_id, lang, trigger='manual', hours=24, on_done=None):
            started.append((rule_id, server.name, trigger))
            return _done(trigger=trigger), None
        with mock.patch.object(ai_analysis, 'list_incidents', return_value=rows), \
                mock.patch.object(ai_analysis, 'start', side_effect=fake_start):
            ai_auto.tick(object)
        self.assertEqual(started, [('100', 'strong', 'escalated'), ('101', 'spark', 'auto')])


class TestOneProposalPerAction(AIDirs):
    def test_a_newer_analysis_takes_the_waiting_proposal_over(self):
        a1, a2 = _done(), _done()
        pid = ai_store.add_proposal(a1, '5712', '018', 'block_ip', {'ip': '8.8.8.8', 'agent_id': '018'}, 'old')
        self.assertIsNone(ai_store.open_proposal_like('block_ip', {'ip': '8.8.4.4', 'agent_id': '018'}))
        same = ai_store.open_proposal_like('block_ip', {'agent_id': '018', 'ip': '8.8.8.8'})
        self.assertEqual(same['id'], pid)
        self.assertTrue(ai_store.adopt_proposal(pid, a2, 'new'))
        self.assertEqual([p['id'] for p in ai_store.list_proposals(10, a2)], [pid])
        self.assertEqual(ai_store.get_proposal(pid)['reason'], 'new')
        ai_store.decide_proposal(pid, 'rejected', 'tester')
        self.assertIsNone(ai_store.open_proposal_like('block_ip', {'ip': '8.8.8.8', 'agent_id': '018'}))
        self.assertFalse(ai_store.adopt_proposal(pid, a1, 'again'))


if __name__ == '__main__':
    unittest.main()
