# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Jason Cheng (Jason Tools)
"""What the people of this site decided about similar cases before.

A closed case keeps who closed it, the result (real, false alarm, authorised, ...) and the reason. When
new alerts look like an earlier case, that answer is worth more than a fresh guess, so it is shown on the
case page, given to the AI analysis as evidence and offered to the AI chat.

Every closing by a person is kept on its own (table case_decision): a case that new alerts opened again has
lost its result, and that earlier answer is the one to look at first. Only what a person closed counts: what the AI closed on its own never becomes evidence for the AI.
A program decides what is similar (no model): the same rule on the same agent, the same rule on another
agent, or a shared source address, account or file. What appears in many closed cases (a monitoring
system) tells nothing and is left out.
"""
from __future__ import annotations

import json
from datetime import datetime, timezone

LIMIT = 5
LOOK_BACK = 2000          # closed cases read
MIN_SCORE = 3
SAME_RULE_AND_AGENT, SAME_ENTITY, SAME_RULE = 3, 2, 1
MACHINES = ('', 'auto', 'ai', 'schedule', 'system')


def _pairs(members) -> set:
    return {(str(m.get('rule_id')), str(m.get('agent_id'))) for m in members or []}


def _day(ts) -> str:
    return datetime.fromtimestamp(float(ts), timezone.utc).strftime('%Y-%m-%d') if ts else ''


def remember(cid: int, user: str, resolution: str, reason: str, now: float) -> None:
    from . import ai_cases, ai_store
    c = ai_cases.get_case(cid)
    if not c or c['status'] != 'open' or user.lower() in MACHINES or not (resolution or reason):
        return
    ai_store._write('INSERT INTO case_decision (case_id, ts, by, resolution, reason, title, members, entities) VALUES (?,?,?,?,?,?,?,?)',
                    (cid, now, user, resolution, reason, c['title'], json.dumps(c['members'], ensure_ascii=False),
                     json.dumps(c['entities'], ensure_ascii=False)))


def decisions() -> list:
    """Every closing by a person, as cases: the kept ones and closed cases from before they were kept."""
    from . import ai_cases, ai_store
    keys = ('id', 'closed', 'by', 'resolution', 'reason', 'title', 'members', 'entities')
    out = [dict(zip(keys, r)) for r in ai_store._read('SELECT case_id, ts, by, resolution, reason, title, members, entities '
                                                      'FROM case_decision ORDER BY id DESC LIMIT ?', (LOOK_BACK,))]
    for d in out:
        for k in ('members', 'entities'):
            d[k] = ai_store._json_list(d[k])
    kept = {d['id'] for d in out}
    return out + [c for c in ai_cases.list_cases('closed', LOOK_BACK) if c['id'] not in kept
                  and str(c.get('by') or '').lower() not in MACHINES and (c.get('resolution') or c.get('reason'))]


def similar(members, entities, exclude=None, limit: int = LIMIT, cases=None) -> list:
    """Closings like this case, the most alike first: [{id, title, closed, by, result, reason,
    same_incident, same_rules, same_entities}]. `exclude`: (case, time) of the closing being looked at."""
    from . import ai_cases
    cases = [c for c in (decisions() if cases is None else cases)
             if (c['id'], int(c.get('closed') or c.get('updated') or 0)) != exclude]
    seen = {}
    for c in cases:
        for e in set(c.get('entities') or []):
            seen[e] = seen.get(e, 0) + 1
    common = {e for e, n in seen.items() if n >= 5 and n > ai_cases.COMMON_SHARE * len(cases)}
    pairs, wanted = _pairs(members), set(entities or []) - common
    rules = {r for r, _ in pairs}
    out = []
    for c in cases:
        theirs = _pairs(c.get('members'))
        same = pairs & theirs
        same_rules = sorted((rules & {r for r, _ in theirs}) - {r for r, _ in same}, key=lambda r: (len(r), r))
        shared = sorted(wanted & set(c.get('entities') or []))
        score = (SAME_RULE_AND_AGENT if same else 0) + min(len(shared), 3) * SAME_ENTITY + (SAME_RULE if same_rules else 0)
        if score < MIN_SCORE:
            continue
        out.append((score, float(c.get('closed') or c.get('updated') or 0), {
            'id': c['id'], 'title': c.get('title') or '', 'closed': c.get('closed') or c.get('updated'), 'by': c.get('by') or '',
            'result': c.get('resolution') or '', 'reason': c.get('reason') or '',
            'same_incident': [list(p) for p in sorted(same)][:5], 'same_rules': same_rules[:5], 'same_entities': shared[:5]}))
    out.sort(key=lambda x: (x[0], x[1]), reverse=True)
    return [x[2] for x in out[:limit]]


def of_case(case: dict) -> list:
    shut = case.get('status') == 'closed'
    return similar(case.get('members'), case.get('entities'),
                   exclude=(case.get('id'), int(case.get('closed') or case.get('updated') or 0)) if shut else None)


def for_incident(rule_id: str, agent_id: str, sources=(), accounts=()) -> list:
    """The same for one incident (a rule on an agent), in words for the model."""
    from . import ai_cases
    ents = ['source:%s' % s for s in sources if s] + ['account:%s' % a for a in map(ai_cases._norm_account, accounts) if a]
    return [{'case': c['id'], 'title': c['title'][:200], 'closed': _day(c['closed']), 'closed_by': c['by'], 'result': c['result'] or 'not stated',
             'reason': c['reason'][:300], 'in_common': (['the same rule on the same agent'] if c['same_incident'] else [])
             + (['the same rule on another agent'] if c['same_rules'] else []) + c['same_entities']}
            for c in similar([{'rule_id': rule_id, 'agent_id': agent_id}], ents)]
