# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Jason Cheng (Jason Tools)
"""Working a case: who has it, how urgent it is, what is left to do, and how it ended.

ai_cases finds and groups; this adds what people do with a case. Times count from when the case was opened
(or opened again): `acked` when a person first took it, `closed` when it was closed. The priority follows the
highest alert level until a person sets one. Each priority has two deadlines, minutes to take the case and
minutes to close it (settings case_sla). A required task has to be done before a case can be closed.
Every change is written to the case's own history (case_item, kind log) and to the audit trail.
"""
from __future__ import annotations

import time

from . import ai_cases, ai_store

STAGES = ('new', 'investigating', 'containing', 'recovering', 'watching')
RESOLUTIONS = ('true_positive', 'false_positive', 'authorised', 'duplicate', 'inconclusive')
DEFAULT_SLA = {'1': [30, 480], '2': [120, 1440], '3': [480, 4320], '4': [1440, 10080]}
MAX_TEXT = 4000
MAX_ITEMS = 500
STATS_DAYS = 30


class CaseError(Exception):
    pass


def priority_of(case: dict) -> int:
    p = case.get('priority')
    if p in (1, 2, 3, 4):
        return p
    lv = int(case.get('level') or 0)
    return 1 if lv >= 14 else 2 if lv >= 12 else 3 if lv >= 10 else 4


def sla(settings: dict | None = None) -> dict:
    have = (settings if settings is not None else ai_store.load_settings()).get('case_sla') or {}
    return {k: list(have.get(k) or v) for k, v in DEFAULT_SLA.items()}


def clean_sla(raw) -> dict:
    out = {}
    for k, v in (raw if isinstance(raw, dict) else {}).items():
        if str(k) not in DEFAULT_SLA or not isinstance(v, (list, tuple)) or len(v) != 2:
            raise CaseError('Deadlines: priority 1-4, minutes to take and to close')
        try:
            take, close = int(v[0]), int(v[1])
        except (TypeError, ValueError):
            raise CaseError('Deadlines must be whole numbers of minutes')
        if not 1 <= take <= close <= 525600:
            raise CaseError('Deadlines: 1 minute to 1 year, and the time to take a case not longer than the time to close it')
        out[str(k)] = [take, close]
    if not out:
        raise CaseError('Deadlines: priority 1-4, minutes to take and to close')
    return out


def decorate(case: dict, limits: dict | None = None, now: float | None = None) -> dict:
    """The case with its priority, stage and deadlines."""
    now = now or time.time()
    limits = limits or sla()
    p = priority_of(case)
    take, close = limits[str(p)]
    opened = case.get('opened') or case.get('ts') or now
    out = dict(case, priority=p, priority_set=case.get('priority') in (1, 2, 3, 4), owner=case.get('owner') or '',
               stage=case.get('stage') or ('investigating' if case.get('acked') else 'new'),
               ack_due=opened + take * 60, close_due=opened + close * 60)
    is_open = case.get('status') == 'open'
    out['ack_overdue'] = bool(is_open and not case.get('acked') and now > out['ack_due'])
    out['close_overdue'] = bool(is_open and now > out['close_due'])
    return out


# ---- the case's own items ------------------------------------------------------------------------

def log(cid: int, user: str, what: str) -> None:
    ai_store._write('INSERT INTO case_item (case_id, kind, ts, by, text) VALUES (?,?,?,?,?)',
                    (int(cid), 'log', time.time(), str(user)[:64], str(what)[:500]))


def items(cid: int) -> dict:
    keys = ('id', 'kind', 'ts', 'by', 'text', 'owner', 'required', 'done', 'done_by')
    rows = [dict(zip(keys, r)) for r in ai_store._read(
        'SELECT %s FROM case_item WHERE case_id=? ORDER BY ts, id' % ', '.join(keys), (int(cid),))]
    out = {'notes': [], 'tasks': [], 'history': []}
    for r in rows:
        out[{'note': 'notes', 'task': 'tasks'}.get(r['kind'], 'history')].append(r)
    return out


def _case(cid: int) -> dict:
    c = ai_cases.get_case(cid)
    if not c:
        raise CaseError('Not found')
    return c


def _text(v, what: str) -> str:
    v = str(v or '').strip()
    if not v:
        raise CaseError('%s: write something first' % what)
    if len(v) > MAX_TEXT:
        raise CaseError('%s: at most %d characters' % (what, MAX_TEXT))
    return v


def _person(v) -> str:
    v = str(v or '').strip()
    if len(v) > 64 or any(ord(c) < 32 for c in v):
        raise CaseError('A name has at most 64 characters')
    return v


def _touch(c: dict, user: str) -> None:
    """The first thing a person does with an open case takes note of it."""
    now = time.time()
    if c.get('status') == 'open' and not c.get('acked'):
        ai_store._write('UPDATE ai_case SET acked=?, updated=? WHERE id=?', (now, now, c['id']))
    else:
        ai_store._write('UPDATE ai_case SET updated=? WHERE id=?', (now, c['id']))


def _room(cid: int) -> None:
    n = ai_store._read("SELECT COUNT(*) FROM case_item WHERE case_id=? AND kind<>'log'", (int(cid),))[0][0]
    if n >= MAX_ITEMS:
        raise CaseError('At most %d notes and tasks in one case' % MAX_ITEMS)


def update(cid: int, user: str, change: dict) -> dict:
    """owner, priority (0 = by level) and stage of an open case."""
    c = _case(cid)
    if c['status'] != 'open':
        raise CaseError('The case is closed: open it again first')
    shown = decorate(c)
    todo, said = {}, []
    if 'owner' in change:
        todo['owner'] = _person(change['owner'])
        if todo['owner'] != shown['owner']:
            said.append('owner: %s' % (todo['owner'] or '-'))
    if 'priority' in change:
        try:
            p = int(change['priority'] or 0)
        except (TypeError, ValueError):
            p = -1
        if p not in (0, 1, 2, 3, 4):
            raise CaseError('Priority 1-4, or 0 for the one of the alert level')
        todo['priority'] = p or None
        if (p or None) != c.get('priority'):
            said.append('priority: %s' % ('P%d' % p if p else 'by level'))
    if 'stage' in change:
        if change['stage'] not in STAGES:
            raise CaseError('Not a stage')
        todo['stage'] = change['stage']
        if change['stage'] != shown['stage']:
            said.append('stage: %s' % change['stage'])
    if not todo:
        raise CaseError('Nothing to change')
    if 'priority' in todo:              # other deadlines: a passed one may be reported again
        todo['warned'] = None
    ai_store._write('UPDATE ai_case SET %s WHERE id=?' % ', '.join('%s=?' % k for k in todo), tuple(todo.values()) + (int(cid),))
    _touch(c, user)
    for s in said:
        log(cid, user, s)
    return _case(cid)


def add_note(cid: int, user: str, text) -> int:
    c = _case(cid)
    text = _text(text, 'Note')
    _room(cid)
    n = ai_store._write('INSERT INTO case_item (case_id, kind, ts, by, text) VALUES (?,?,?,?,?)',
                        (int(cid), 'note', time.time(), str(user)[:64], text))
    _touch(c, user)
    return n


def add_task(cid: int, user: str, text, owner='', required=False) -> int:
    c = _case(cid)
    if c['status'] != 'open':
        raise CaseError('The case is closed: open it again first')
    text = _text(text, 'Task')
    owner = _person(owner)
    _room(cid)
    n = ai_store._write('INSERT INTO case_item (case_id, kind, ts, by, text, owner, required) VALUES (?,?,?,?,?,?,?)',
                        (int(cid), 'task', time.time(), str(user)[:64], text, owner, 1 if required else 0))
    _touch(c, user)
    return n


def set_task(cid: int, iid: int, user: str, done: bool) -> None:
    c = _case(cid)
    if c['status'] != 'open':
        raise CaseError('The case is closed: open it again first')
    r = ai_store._read("SELECT text FROM case_item WHERE id=? AND case_id=? AND kind='task'", (int(iid), int(cid)))
    if not r:
        raise CaseError('Not found')
    ai_store._write('UPDATE case_item SET done=?, done_by=? WHERE id=?', (time.time() if done else None, str(user)[:64] if done else None, int(iid)))
    _touch(c, user)
    log(cid, user, '%s: %s' % ('task done' if done else 'task open again', r[0][0][:200]))


def delete_item(cid: int, iid: int, user: str) -> None:
    """A task, or a note by its own author. The history keeps that it was there."""
    r = ai_store._read('SELECT kind, by, text FROM case_item WHERE id=? AND case_id=?', (int(iid), int(cid)))
    if not r or r[0][0] == 'log':
        raise CaseError('Not found')
    if r[0][0] == 'note' and r[0][1] != user:
        raise CaseError('Only %s can delete this note' % r[0][1])
    ai_store._write('DELETE FROM case_item WHERE id=?', (int(iid),))
    log(cid, user, '%s deleted: %s' % (r[0][0], r[0][2][:200]))


def close(cid: int, user: str, resolution: str, reason: str) -> None:
    c = _case(cid)
    if c['status'] != 'open':
        raise CaseError('The case is closed already')
    if resolution and resolution not in RESOLUTIONS:
        raise CaseError('Not a result')
    left = [t for t in items(cid)['tasks'] if t['required'] and not t['done']]
    if left:
        raise CaseError('Required tasks are not done: %s' % '; '.join(t['text'][:80] for t in left[:5]))
    ai_cases.set_state(cid, 'closed', user, reason, resolution)
    log(cid, user, ': '.join(x for x in ('closed', resolution, str(reason or '').strip()[:300]) if x))


def reopen(cid: int, user: str) -> None:
    c = _case(cid)
    if c['status'] == 'open':
        raise CaseError('The case is open already')
    ai_cases.set_state(cid, 'open', user)
    log(cid, user, 'reopened')


# ---- deadlines and numbers -----------------------------------------------------------------------

def _middle(v: list):
    v = sorted(v)
    n = len(v)
    return None if not n else v[n // 2] if n % 2 else (v[n // 2 - 1] + v[n // 2]) / 2.0


def stats(now: float | None = None) -> dict:
    """Open work now, and how long taking and closing took over the last STATS_DAYS days. The middle value
    (median), not the average: one forgotten case would hide all others."""
    now = now or time.time()
    limits = sla()
    opened = [decorate(c, limits, now) for c in ai_cases.list_cases('open', 1000)]
    shut = [c for c in ai_cases.list_cases('closed', 2000) if (c.get('closed') or 0) > now - STATS_DAYS * 86400 and c.get('opened')]
    by = {}
    for c in shut:
        by[c.get('resolution') or 'none'] = by.get(c.get('resolution') or 'none', 0) + 1
    late = sum(1 for c in shut if c['closed'] > c['opened'] + limits[str(priority_of(c))][1] * 60)
    return {'open': len(opened), 'no_owner': sum(1 for c in opened if not c['owner']),
            'overdue': sum(1 for c in opened if c['ack_overdue'] or c['close_overdue']), 'closed': len(shut), 'closed_late': late,
            'days': STATS_DAYS, 'results': by,
            'take': _middle([c['acked'] - c['opened'] for c in shut if c.get('acked') and c['acked'] >= c['opened']]),
            'close': _middle([c['closed'] - c['opened'] for c in shut])}


def newly_overdue(now: float | None = None) -> list:
    """Open cases past a deadline that was not reported yet; marks them as reported."""
    now, limits, out = now or time.time(), sla(), []
    warned = {r[0]: r[1] or '' for r in ai_store._read("SELECT id, warned FROM ai_case WHERE status='open'", ())}
    for c in ai_cases.list_cases('open', 1000):
        d = decorate(c, limits, now)
        said = set((warned.get(c['id']) or '').split(',')) - {''}
        new = {k for k, on in (('take', d['ack_overdue']), ('close', d['close_overdue'])) if on} - said
        if new:
            ai_store._write('UPDATE ai_case SET warned=? WHERE id=?', (','.join(sorted(said | new)), c['id']))
            out.append(dict(d, late=sorted(new)))
    return out
