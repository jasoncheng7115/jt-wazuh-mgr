# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Jason Cheng (Jason Tools)
"""AI part 5: an investigation of a case, with the model choosing what to look at next.

The fixed analysis (ai_analysis) always runs the same queries. An investigation starts from a case
(ai_cases: incidents linked by program) and lets the model use the AI chat's read-only tools to
follow the trail, within limits: `investigation_max_rounds` model turns that may call tools, the
chat's per-answer caps on searches and web/intel lookups, the token limits of the site, and only
read-only tools (alert searches, inventory, vulnerabilities, the Wazuh API with the person's own
session, the site's MISP and Cortex when they are on). The playbooks of the packs whose rules are
in the case say what their authors would check.

The result is a written report (with every tool call kept, as in the AI chat) and, from a second
call, a verdict in the analysis format. Nothing is closed or blocked by an investigation: it is
there for a person, and numbers in the report are checked against the queries (ai_chat
answer_checks).
"""
from __future__ import annotations

import json
import logging
import threading
import time

from . import ai_analysis, ai_chat, ai_llm, ai_playbooks, ai_store, ai_tools, ai_zh_tw

log = logging.getLogger('jtwm.ai.investigate')
MAX_RUNNING = 1
_running: set = set()
_live: dict = {}
_lock = threading.Lock()

RULES = """You are running an INVESTIGATION of a security case, not answering a chat question.
- The case was formed by a program: its incidents share entities (source addresses, accounts, file hashes) within two hours. Decide whether they are really one event, and what happened, from evidence you look up with the tools.
- Plan first, then look: who or what is the source, what each account did, which hosts are affected, what happened before and after on those hosts, whether anything succeeded (a login, a download, a change), whether a response already ran. Follow the playbook steps given for the packs involved.
- Use only the tools. Never judge an address or a hash from memory: use intel_lookup when it is offered. Say which steps you could not complete and why.
- Write the report in Markdown with '## ' headings, in the language of the answer (translate the headings too): Summary, What happened (a time line with the real times from the alerts), Affected hosts and accounts, Evidence for and against an attack, What is still unknown, Recommended actions. Write the Summary as three to five short bullet points, and every other section as bullet points or a table, not long paragraphs. Put paths, hashes and queries in backticks. Every number and time in it must come from a tool result.
- You cannot change anything; recommend, a person decides."""

HUNT_RULES = """You are running a THREAT HUNT, not answering a chat question. A person gave a hypothesis: something an intruder may have done here without anybody noticing. Nothing says that it happened.
- Plan first: which records would show it, on which hosts, over which time. Check with the tools that this site has such records at all; if it has none, say that the hypothesis cannot be tested here and which log would be needed. That is a result, not a failure.
- Then look for evidence for AND against it. Compare with what is usual at this site (the same search over the weeks before) before you call something unusual. Search at least the last 14 days unless the hypothesis names a time.
- Use only the tools. Never judge an address or a hash from memory: use intel_lookup when it is offered. The searches read alerts, so an action that no rule raised is not in them: say so where it matters.
- Write the report in Markdown with '## ' headings, in the language of the answer (translate the headings too): Result, What was searched, What was found, What speaks against it, What could not be checked, Recommended actions. Start Result with one of: evidence found, nothing found, cannot be tested. Write bullet points or tables, not long paragraphs. Put paths, hashes and queries in backticks. Every number and time in it must come from a tool result.
- You cannot change anything; recommend, a person decides."""
HUNT_VERDICT = (' This was a hunt from a hypothesis: malicious or suspicious only when evidence for it was found; benign when the records '
                'needed were there and showed nothing; unclear when they were missing or incomplete.')

VERDICT_ASK = ('From your report above, give the verdict as ONE JSON object with the keys verdict, confidence, summary, '
               'key_findings, recommended_actions, false_positive_notes, proposed_responses (always an empty list here). '
               'Write the text values in {language}; keep verdict and confidence values in English.')


def live(iid: int) -> dict | None:
    with _lock:
        cur = _live.get(int(iid))
        return dict(cur, steps=list(cur['steps'])) if cur else None


def _row(r) -> dict:
    keys = ('id', 'ts', 'user', 'case_id', 'rule_id', 'agent_id', 'status', 'report', 'verdict', 'confidence',
            'result', 'calls', 'tokens', 'model', 'elapsed_ms', 'error', 'checks')
    d = dict(zip(keys, r))
    for k in ('result', 'calls', 'checks'):
        try:
            d[k] = json.loads(d[k]) if d[k] else ([] if k != 'result' else None)
        except ValueError:
            d[k] = None
    if d['status'] == 'running' and time.time() - (d['ts'] or 0) > 3 * 3600:
        d['status'], d['error'] = 'error', 'Interrupted (the service restarted or the thread died)'
    return d


_COLS = 'id, ts, user, case_id, rule_id, agent_id, status, report, verdict, confidence, result, calls, tokens, model, elapsed_ms, error, checks'


def get(iid: int) -> dict | None:
    rows = ai_store._read('SELECT %s FROM investigation WHERE id=?' % _COLS, (int(iid),))
    return _row(rows[0]) if rows else None


def for_case(cid: int) -> list:
    return [_row(r) for r in ai_store._read('SELECT %s FROM investigation WHERE case_id=? ORDER BY id DESC' % _COLS, (int(cid),))]


def hunts(limit: int = 50) -> list:
    """The hunts from a hypothesis, newest first, without the long texts."""
    rows = ai_store._read("SELECT id, ts, user, status, verdict, confidence, model, elapsed_ms, error, question FROM investigation "
                          "WHERE rule_id='hunt' ORDER BY id DESC LIMIT ?", (int(limit),))
    out = [dict(zip(('id', 'ts', 'user', 'status', 'verdict', 'confidence', 'model', 'elapsed_ms', 'error', 'question'), r)) for r in rows]
    for d in out:
        if d['status'] == 'running' and time.time() - (d['ts'] or 0) > 3 * 3600:
            d['status'], d['error'] = 'error', 'Interrupted (the service restarted or the thread died)'
    return out


def question_of(iid: int) -> str:
    r = ai_store._read('SELECT question FROM investigation WHERE id=?', (int(iid),))
    return (r[0][0] or '') if r else ''


def start_hunt(settings: dict, server, api, user: str, hypothesis: str, lang: str = 'en') -> tuple:
    """A hunt from a person's hypothesis: an investigation without a case."""
    return start(settings, server, api, user, {'id': 0, 'hypothesis': hypothesis}, lang)


def question_for(case: dict) -> str:
    if case.get('hypothesis'):
        return 'The hypothesis to test (written by a person of this site):\n' + case['hypothesis']
    members = case.get('members') or []
    lines = ['Investigate case #%s (%s).' % (case.get('id'), case.get('title')),
             'Time span: %s to %s. Highest rule level: %s.' % (case.get('first'), case.get('last'), case.get('level')),
             'Shared entities that linked its incidents: %s.' % ', '.join(case.get('entities') or []),
             'Incidents (rule x agent, alerts, first-last):']
    for m in members[:40]:
        lines.append('- rule %s L%s "%s" on agent %s (%s): %s alerts, %s - %s' % (
            m['rule_id'], m.get('level'), m.get('description', '')[:120], m.get('agent_name') or '', m['agent_id'],
            m.get('count'), m.get('first'), m.get('last')))
    books = ai_playbooks.for_rules([m['rule_id'] for m in members])
    for b in books:
        lines.append('Playbook of the %s pack (what its authors would check):' % b['name'])
        lines += ['  * ' + s for s in b['steps']]
    return '\n'.join(lines)


def start(settings: dict, server, api, user: str, case: dict, lang: str = 'en') -> tuple:
    """(investigation id, error). Runs in the background; one at a time."""
    with _lock:
        if len(_running) >= MAX_RUNNING:
            return None, 'An investigation is running already; try again when it has finished'
        if case['id'] in _running:
            return None, 'This case is being investigated already'
        _running.add(case['id'])
    hunt = case.get('hypothesis') or ''
    iid = ai_store._write('INSERT INTO investigation (ts, user, case_id, rule_id, agent_id, status, model, tokens, elapsed_ms, question) '
                          'VALUES (?,?,?,?,?,?,?,?,?,?)', (time.time(), user, int(case['id']), 'hunt' if hunt else '', '', 'running', server.model, 0, 0, hunt))
    with _lock:
        _live[iid] = {'steps': [], 'phase': 'starting', 'text': ''}
    threading.Thread(target=_run, args=(iid, settings, server, api, user, case, lang), daemon=True,
                     name='jtwm-ai-investigation-%d' % iid).start()
    ai_store.audit(user, 'hunt_start' if hunt else 'investigation_start', dict({'id': iid}, **({'hypothesis': hunt[:200]} if hunt else {'case': case['id']})))
    return iid, None


def _emit(iid: int, ev: dict) -> None:
    with _lock:
        cur = _live.get(iid)
        if cur is None:
            return
        if ev.get('phase') == 'tool':
            # kept as data: the page writes it out in words (no raw JSON on screen)
            args = ev.get('args') if isinstance(ev.get('args'), dict) else {}
            cur['steps'].append({'name': str(ev.get('name') or ''),
                                 'args': {str(k)[:40]: (v if isinstance(v, (int, float, bool)) else
                                                         v[:20] if isinstance(v, list) else str(v)[:300])
                                          for k, v in list(args.items())[:12]}})
        elif ev.get('phase') == 'answer':
            cur['text'] = (ev['text'] if ev.get('reset') else cur['text'] + ev.get('delta', ''))[-20000:]
            cur['phase'] = 'writing'
        elif ev.get('phase'):
            cur['phase'] = ev['phase']


def _run(iid, settings, server, api, user, case, lang) -> None:
    t0 = time.monotonic()
    row = {'status': 'done', 'report': '', 'verdict': None, 'confidence': None, 'result': None, 'calls': [],
           'tokens': 0, 'model': server.model, 'error': '', 'checks': []}
    try:
        ctx = ai_tools.Ctx(api=api, user=user, settings=settings)
        res = ai_chat.run_chat(server, ctx, [], question_for(case), lang, lambda ev: _emit(iid, ev),
                               notes_text=(settings.get('site_context') or '').strip(), extra_rules=HUNT_RULES if case.get('hypothesis') else RULES,
                               max_rounds=int(settings.get('investigation_max_rounds') or 8), purpose='investigation')
        row.update(report=res.get('answer') or '', calls=res.get('calls') or [], tokens=res.get('tokens') or 0,
                   model=res.get('model') or server.model, checks=res.get('checks') or [])
        if not row['report']:
            raise ai_llm.LLMError(res.get('error') or 'The model wrote no report')
        _emit(iid, {'phase': 'verdict'})
        messages = [{'role': 'system', 'content': 'You turn a security investigation report into a structured verdict. '
                                                  'Use only what the report says.'},
                    {'role': 'user', 'content': ai_analysis.data_block(row['report'][:30000]) + '\n\n'
                                                + VERDICT_ASK.format(language=ai_analysis.LANG_NAMES.get(lang, 'English'))
                                                + (HUNT_VERDICT if case.get('hypothesis') else '')}]
        rep = ai_analysis.ask(server, messages)
        row['tokens'] += rep.tokens
        ai_store.record_usage(user, server.name, server.model, 'investigation', rep.tokens)
        result = ai_analysis.parse_analysis(rep.content)
        if result is not None:
            result['proposed_responses'] = []
            if lang == 'zh-TW':
                result = ai_zh_tw.deep(result)
            if any(str(c).startswith(('tool_failed', 'unchecked_numbers', 'no_data', 'all_failed')) for c in row['checks']) \
                    and result.get('confidence') == 'high':
                result['confidence'] = 'medium'     # a report with unchecked numbers or failed queries is not high
            row.update(verdict=result['verdict'], confidence=result['confidence'], result=result)
        # run_chat takes the suggested questions off the answer; the page reads them at the end of the report
        ask = [' '.join(str(q).split()) for q in (res.get('followups') or [])][:3]
        if ask:
            row['report'] = row['report'].rstrip()[:95000] + '\n\n' + ai_chat.FOLLOWUP_TAG + '\n' + '\n'.join('- ' + q for q in ask)
    except Exception as e:     # any failure leaves a row saying why
        row['status'] = 'error'
        row['error'] = str(e)[:500] or type(e).__name__
    row['elapsed_ms'] = int((time.monotonic() - t0) * 1000)
    try:
        ai_store._write('UPDATE investigation SET status=?, report=?, verdict=?, confidence=?, result=?, calls=?, tokens=?, '
                        'model=?, elapsed_ms=?, error=?, checks=? WHERE id=?',
                        (row['status'], row['report'][:100000], row['verdict'], row['confidence'],
                         json.dumps(row['result'], ensure_ascii=False) if row['result'] else '',
                         json.dumps(row['calls'], ensure_ascii=False, default=str)[:200000], int(row['tokens']),
                         row['model'], row['elapsed_ms'], row['error'], json.dumps(row['checks'], ensure_ascii=False), iid))
        ai_store.audit(user, 'hunt' if case.get('hypothesis') else 'investigation', {'id': iid, 'case': case['id'], 'status': row['status'],
                                               'verdict': row['verdict'], 'error': row['error'][:200]})
    except Exception:
        log.exception('AI investigation %s could not be stored', iid)
    finally:
        with _lock:
            _running.discard(case['id'])
            _live.pop(iid, None)
