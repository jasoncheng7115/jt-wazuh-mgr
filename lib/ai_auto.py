# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Jason Cheng (Jason Tools)
"""Automatic analysis of new incidents, and the narrow automatic block.

Runs in the web service (one background thread, started by run_web_server, never in tests).
Every INTERVAL seconds, when the AI and "analyse new incidents automatically" are on:

* incidents (rule x agent) at or above the chosen level in the last two hours, highest first,
  that have not been analysed in the last REANALYSE_HOURS, are analysed one at a time, at most
  `auto_analysis_per_hour` an hour (each one costs a model call);
* when "block automatically" is also on, a block proposal of an analysis that says MALICIOUS
  with HIGH confidence runs at once with the restricted service account (ai_service), through
  the same policy guard as an approval, at most `auto_block_per_hour` an hour. Blocks use the
  manager's timed command, so they lift themselves. Quarantine is never automatic.
* everything else stays a proposal for a person, and the notification channels say so.
* model tiers (`escalation_llm`): incidents at or above `escalate_min_level` go straight to the
  escalation server; any other incident whose first analysis has low confidence, a doubtful
  verdict, or says malicious is analysed again there, and only the second analysis is responded
  to and notified (what the first proposed and the second did not is withdrawn).
"""
from __future__ import annotations

import logging
import threading
import time
from datetime import datetime, timezone

from . import ai_actions, ai_analysis, ai_cases, ai_casework, ai_flows, ai_notify, ai_service, ai_store, ai_verify

log = logging.getLogger('jtwm.ai.auto')
INTERVAL = 300
REANALYSE_HOURS = 12
WAIT_ANALYSIS = 900
_started = False


def start(session_class) -> None:
    global _started
    if _started:
        return
    _started = True
    threading.Thread(target=_loop, args=(session_class,), daemon=True, name='jtwm-ai-auto').start()


def _loop(session_class) -> None:
    time.sleep(60)
    while True:
        try:
            st = ai_store.load_settings()
            if st.get('enabled'):
                for pid, _old, state in ai_verify.run():     # what the agents did with the responses sent
                    if state in ('not_seen', 'not_lifted', 'refused'):
                        ai_notify.notify_response_problem(st, ai_store.get_proposal(pid) or {}, state)
            if st.get('enabled') and st.get('analysis_enabled'):
                r = ai_cases.refresh(24, min(int(st.get('analysis_min_level') or 10), 7))   # incidents into cases
                announce(st, r)
                ai_flows.tick(lambda: ai_service.session(session_class))    # the response plans of the cases that opened
            if st.get('enabled'):
                late = ai_casework.newly_overdue()
                if late:
                    ai_notify.notify_overdue(st, late)
                ai_notify.maybe_digest(st)   # the daily summary, once a day
        except Exception:
            log.exception('AI response verification failed')
        try:
            patch_refresh(session_class)
        except Exception:
            log.exception('Patch plan refresh failed')
        try:
            soc_refresh(session_class)
        except Exception:
            log.exception('Risk scores or monitoring gaps failed')
        try:
            from . import ai_attackers
            ai_attackers.tick()
        except Exception:
            log.exception('Attackers could not be judged')
        try:
            tick(session_class)
        except Exception:
            log.exception('AI automatic run failed')
        time.sleep(INTERVAL)


def announce(settings: dict, found: dict) -> None:
    """The messages about what ai_cases.refresh() found. Whoever calls refresh() calls this: a new case is new
    only once, so a page that grouped the incidents first used to swallow the message."""
    for cid in (found.get('new_ids') or [])[:5]:      # a first run may find many: at most five a run
        ai_notify.notify_case(settings, ai_cases.get_case(cid) or {})
    for cid in found.get('reopened_ids') or []:
        ai_notify.notify_case(settings, ai_cases.get_case(cid) or {}, reopened=True)


def patch_refresh(session_class, max_age: float = 3600) -> dict | None:
    """The patch plan, once an hour when the indexer connection is set up (no model involved). Groups of
    the exposed agents come from the AI service account when there is one."""
    from . import ai_indexer, ai_patch, ai_service
    if not ai_indexer.load_conn() or not ai_patch.stale(max_age):
        return None
    st = ai_store.load_settings()

    def groups():
        api = ai_service.session(session_class)
        return {a.get('name'): [g for g in (a.get('group') or '').split(',') if g]
                for a in api.get_agents(limit=100000) if a.get('name')}
    return ai_patch.refresh(st, groups_of=groups if ai_patch.exposure(st) else None, source='auto')


HUNT_AGE = 24 * 3600 - 900
ATTACKER_AGE = 840              # attackers do not wait an hour


def soc_refresh(session_class, risk_age: float = 1500, gap_age: float = 3300) -> list:
    """The risk scores every half hour, the monitoring gaps, unusual behaviour and attack paths once an hour, the attackers every quarter of an hour and
    the hunts of the library, the rule tuning, the ATT&CK coverage and the kept lists of indicators once a day, when the indexer connection is set up (no model involved). The collectors and the agent list are read with the AI service account."""
    from . import ai_attackers, ai_behavior, ai_chain, ai_coverage, ai_health, ai_hunt, ai_indexer, ai_ioc, ai_risk, ai_tuning
    if not ai_indexer.load_conn():
        return []
    done = []
    if ai_health.stale(gap_age):
        try:
            api = ai_service.session(session_class)
        except ai_service.ServiceError:
            api = None
        try:
            ai_health.refresh(api)
            done.append('gaps')
        except Exception as e:      # the scores do not wait for it
            log.warning('MONITORING GAPS: %s', str(e)[:300])
    # before the scores: what was unusual counts in them
    for name, mod, age, work in (('behavior', ai_behavior, gap_age, ai_behavior.refresh), ('paths', ai_chain, gap_age, ai_chain.refresh),
                                 ('attackers', ai_attackers, ATTACKER_AGE, ai_attackers.refresh),
                                 ('hunts', ai_hunt, HUNT_AGE, ai_hunt.run), ('tuning', ai_tuning, HUNT_AGE, ai_tuning.refresh),
                                 ('coverage', ai_coverage, HUNT_AGE, ai_coverage.refresh),
                                 ('indicators', ai_ioc, HUNT_AGE, ai_ioc.run)):
        if mod.stale(age):
            try:
                work()
                done.append(name)
            except Exception as e:
                log.warning('%s: %s', name.upper(), str(e)[:300])
    if ai_risk.stale(risk_age):
        ai_risk.refresh()
        done.append('risk')
    return done


def _recent(trigger: str, hours: float = 1.0) -> list:
    since = time.time() - hours * 3600
    return [a for a in ai_store.list_analyses(500) if a.get('trigger') == trigger and (a.get('ts') or 0) >= since]


def auto_blocks_last_hour() -> int:
    since = time.time() - 3600
    return sum(1 for p in ai_store.list_proposals(500)
               if p.get('decided_by') == 'auto' and p.get('status') == 'done' and (p.get('decided_ts') or 0) >= since)


def tick(session_class, now=None) -> list:
    """One run; returns what it did (for tests and the log)."""
    s = ai_store.load_settings()
    if not (s.get('enabled') and s.get('analysis_enabled')):
        return []
    server = ai_store.server_by_name('', s)
    if not server:
        return []
    strong = escalation_server(s, server)
    room = int(s.get('auto_analysis_per_hour') or 0) - len(_recent('auto')) - len(_recent('escalated'))
    if room <= 0:
        return []
    done = []
    latest = {}
    for a in ai_store.list_analyses(500):
        latest.setdefault((a['rule_id'], a['agent_id']), a.get('ts') or 0)
    rows = ai_analysis.list_incidents(2, int(s.get('analysis_min_level') or 10))
    lang = ((s.get('notify') or {}).get('language')) or 'zh-TW'
    closed = ai_store.incident_states()
    for r in rows:
        if room <= 0:
            break
        if r.get('suppressed'):        # nothing left once the known benign activity is set aside
            continue
        key = (str(r['rule_id']), str(r['agent_id']))
        reopened = False
        if key in closed:              # closed as a false positive: only new evidence opens it before it expires
            why = reopen_reason(closed[key])
            if not why:
                continue
            ai_store.reopen_incident(*key)
            ai_store.audit('auto', 'incident_reopen', {'rule_id': key[0], 'agent_id': key[1], 'by': 'auto', 'why': why})
            done.append(('reopened', key, why))
            reopened = True
        if not reopened and time.time() - latest.get((r['rule_id'], r['agent_id']), 0) < REANALYSE_HOURS * 3600:
            continue
        direct = strong is not None and int(s.get('escalate_min_level') or 0) and \
            int(r.get('level') or 0) >= int(s.get('escalate_min_level') or 0)
        follow = {}
        aid, err = ai_analysis.start(s, strong if direct else server, 'auto', r['rule_id'], r['agent_id'], lang,
                                     trigger='escalated' if direct else 'auto', hours=2,
                                     on_done=lambda a, f=follow: after_analysis(a, session_class, f))
        if err:
            break                      # busy: the next run tries again
        room -= 1
        t0 = time.time()               # one at a time; the response runs when the analysis is done, however long
        while ai_store.get_analysis(aid)['status'] == 'running' and time.time() - t0 < WAIT_ANALYSIS:
            time.sleep(5)
        done.append(('analysed', aid))
        if follow.get('aid'):          # the second opinion: waited for too, so two never run on one model slot
            room -= 1
            while ai_store.get_analysis(follow['aid'])['status'] == 'running' and time.time() - t0 < 2 * WAIT_ANALYSIS:
                time.sleep(5)
            done.append(('escalated', follow['aid']))
    return done


def escalation_server(s: dict, default=None):
    """The server of the second tier, or None when tiers are off (or it is the default server)."""
    name = s.get('escalation_llm') or ''
    if not name:
        return None
    srv = ai_store.server_by_name(name, s)
    if srv is None or (default is not None and srv.name == default.name):
        return None
    return srv


def needs_escalation(a: dict) -> str | None:
    """Why a first-tier analysis should be looked at by the stronger model, or None. Not on an
    error or on partial evidence (a bigger model sees the same missing data), and not on a
    confident verdict."""
    if a.get('status') != 'done' or (a.get('result') or {}).get('evidence_errors'):
        return None
    if a.get('confidence') == 'low':
        return 'low confidence'
    if a.get('verdict') in ('malicious', 'suspicious', 'unclear') and a.get('confidence') != 'high':
        return 'verdict %s with %s confidence' % (a.get('verdict'), a.get('confidence'))
    if a.get('verdict') == 'malicious':
        return 'malicious'             # anything that may lead to a block gets the second opinion
    return None


def after_analysis(aid: int, session_class, follow: dict | None = None) -> list:
    """After an automatic analysis: the second tier when it is needed, otherwise the response."""
    s = ai_store.load_settings()
    a = ai_store.get_analysis(aid) or {}
    strong = escalation_server(s, ai_store.server_by_name('', s))
    why = needs_escalation(a) if a.get('trigger') == 'auto' and strong is not None else None
    if why:
        lang = a.get('lang') or ((s.get('notify') or {}).get('language')) or 'zh-TW'
        aid2, err = ai_analysis.start(s, strong, 'auto', a['rule_id'], a['agent_id'], lang, trigger='escalated',
                                      hours=2, on_done=lambda b: respond(b, session_class, first=aid))
        if not err:
            ai_store.audit('auto', 'analysis_escalated', {'from': aid, 'to': aid2, 'server': strong.name, 'why': why})
            if follow is not None:
                follow['aid'] = aid2
            return [('escalated', aid2)]
        log.warning('AI: could not escalate analysis %s (%s); responding to the first one', aid, err)
    return respond(aid, session_class)


def reopen_reason(state: dict) -> str | None:
    """Why a closed incident should be looked at again now (alerts since it was closed with a new
    source or account, or a higher level), or None. An indexer error keeps it closed this run and
    is tried again next run."""
    basis = state.get('basis')
    if not basis:
        return None
    try:
        since = datetime.fromtimestamp(float(state.get('ts') or 0), timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
        now = ai_analysis.fingerprint(state['rule_id'], state['agent_id'], since=since)
    except Exception:
        log.warning('AI: could not check closed incident %s/%s for new evidence', state.get('rule_id'), state.get('agent_id'))
        return None
    return ai_analysis.new_evidence(basis, now)


def respond(aid: int, session_class, first: int | None = None) -> list:
    """After an automatic analysis: the narrow automatic block, then the notifications. With
    `first` (this one is the second tier's), what the first analysis proposed and this one did
    not is withdrawn: the stronger model's view replaces it."""
    s = ai_store.load_settings()
    a = ai_store.get_analysis(aid) or {}
    if first is not None and a.get('status') != 'done':
        log.warning('AI: second-tier analysis %s failed; responding to the first one (%s)', aid, first)
        return respond(first, session_class)
    if first is not None:
        for p in ai_store.list_proposals(50, first):
            if p['status'] == 'proposed':
                ai_store.decide_proposal(p['id'], 'rejected', 'auto', {'superseded_by': aid})
    props = [p for p in ai_store.list_proposals(50, aid) if p['status'] == 'proposed']
    out, blocked = [], []
    complete = not (a.get('result') or {}).get('evidence_errors')
    if (s.get('auto_block') and a.get('status') == 'done' and a.get('verdict') == 'malicious'
            and a.get('confidence') == 'high' and complete):
        for p in props:
            if p['action'] != 'block_ip':
                continue
            if auto_blocks_last_hour() >= int(s.get('auto_block_per_hour') or 0):
                out.append(('limit', p['id']))
                break
            if not ai_store.decide_proposal(p['id'], 'running', 'auto'):
                continue
            try:
                ok, result = ai_actions.run_proposal(p, ai_service.session(session_class), auto=True)
            except Exception as e:
                ok, result = False, {'error': str(e)[:300]}
            ai_store.decide_proposal(p['id'], 'done' if ok else 'failed', 'auto', result, only_if='running')
            ai_store.audit('auto', 'auto_block', {'proposal': p['id'], 'params': p['params'], 'ok': ok, 'result': result})
            out.append(('blocked' if ok else 'block_failed', p['id']))
            if ok:
                blocked.append(ai_store.get_proposal(p['id']))
    rest = [p for p in props if (ai_store.get_proposal(p['id']) or {}).get('status') == 'proposed']
    if a.get('status') == 'done':
        ai_notify.notify_analysis(s, a, rest)
        for p in blocked:
            ai_notify.notify_auto_block(s, p, (a.get('result') or {}).get('summary', ''))
    return out
