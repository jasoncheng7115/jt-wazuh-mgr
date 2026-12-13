# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Jason Cheng (Jason Tools)
"""AI part 4b: what really happened on the agent after a response was sent.

Wazuh's answer to PUT /active-response only says the command was sent to the agent. What the agent
did is in its own active-responses.log, which agents read by default, so it comes back as alerts:

* a block (firewall-drop / netsh): the script logs the request it ran, "add" when it blocks and
  "delete" when its timeout lifts it (built-in rules 651/652 for firewall-drop, 657 for the
  others). The address is in data.parameters.alert.data.srcip.
* a quarantine (jt-yara-quarantine): the script logs "moved <file> to ...", or why it refused or
  failed (jt-yara rule 133420).

States: sent (waiting for the agent), executed (the agent ran it), lifted (a block's timeout
removed it), refused (the agent declined or failed), not_seen (no report from the agent:
the agent may not read active-responses.log, or never ran it), not_lifted (a block still in
place well after its timeout). Final states are not checked again.
"""
from __future__ import annotations

import logging
import time
from datetime import datetime, timezone

from . import ai_indexer, ai_store

log = logging.getLogger('jtwm.ai.verify')
ALERTS = 'wazuh-alerts-*'
BLOCK_RULES = ('651', '652', '657')
QUARANTINE_RULES = ('133420',)
REPORT_WAIT = 15 * 60          # an agent reports within seconds; after this, "not_seen"
LIFT_GRACE = 15 * 60           # a block's delete comes at its timeout; after timeout + this, "not_lifted"
KEEP_CHECKING = 8 * 24 * 3600  # how long after sending a response it is looked at
FINAL = ('lifted', 'refused', 'not_seen_final', 'done')


def _iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')


def _ts(v: str) -> float | None:
    try:
        return datetime.fromisoformat(str(v).replace('Z', '+00:00')).timestamp()
    except ValueError:
        return None


def _search(agent_id: str, rules, since: float, extra: list) -> list:
    d = ai_indexer.search(ALERTS, {
        'size': 50, 'sort': [{'timestamp': 'asc'}],
        'query': {'bool': {'filter': [{'term': {'agent.id': agent_id}}, {'terms': {'rule.id': list(rules)}},
                                      {'range': {'timestamp': {'gte': _iso(since - 60)}}}],
                           'must': extra}},
        '_source': ['timestamp', 'rule.id', 'data.command', 'data.parameters.program', 'data.yara', 'full_log']})
    return [h.get('_source') or {} for h in (d.get('hits') or {}).get('hits') or []]


def check_block(p: dict, now: float) -> dict:
    params, result = p.get('params') or {}, p.get('result') or {}
    sent, ip = float(p.get('decided_ts') or 0), str(params.get('ip') or '')
    timeout = int(result.get('timeout') or 0)
    hits = _search(str(p['agent_id']), BLOCK_RULES, sent,
                   [{'bool': {'should': [{'term': {'data.parameters.alert.data.srcip': ip}},
                                         {'match_phrase': {'full_log': ip}}], 'minimum_should_match': 1}}])
    added = next((h for h in hits if str((h.get('data') or {}).get('command')) == 'add'), None)
    deleted = next((h for h in hits if str((h.get('data') or {}).get('command')) == 'delete'), None)
    out = {'checked': now, 'timeout': timeout}
    if added:
        out['executed_at'] = added.get('timestamp')
    if deleted:
        out.update(state='lifted', lifted_at=deleted.get('timestamp'))
    elif added:
        out['state'] = 'not_lifted' if timeout and now > sent + timeout + LIFT_GRACE else 'executed'
        if timeout:
            out['lift_due'] = _iso(sent + timeout)
    else:
        out['state'] = 'not_seen' if now > sent + REPORT_WAIT else 'sent'
    return out


def check_quarantine(p: dict, now: float) -> dict:
    params = p.get('params') or {}
    sent, path = float(p.get('decided_ts') or 0), str(params.get('file') or '')
    hits = _search(str(p['agent_id']), QUARANTINE_RULES, sent, [{'match_phrase': {'full_log': path}}])
    out = {'checked': now}
    for h in hits:
        msg = str(((h.get('data') or {}).get('yara') or {}).get('message') or h.get('full_log') or '')
        if 'moved ' + path in msg:
            return dict(out, state='done', executed_at=h.get('timestamp'), detail=msg[:300])
        if path in msg:
            return dict(out, state='refused', executed_at=h.get('timestamp'), detail=msg[:300])
    return dict(out, state='not_seen' if now > sent + REPORT_WAIT else 'sent')


def verify(p: dict, now: float | None = None) -> dict:
    now = now or time.time()
    if p.get('action') == 'block_ip':
        return check_block(p, now)
    if p.get('action') == 'quarantine_file':
        return check_quarantine(p, now)
    return {'state': 'unknown', 'checked': now}


def pending(limit: int = 200) -> list:
    """Responses sent in the last KEEP_CHECKING whose outcome is not final."""
    now = time.time()
    out = []
    for p in ai_store.list_proposals(limit):
        if p.get('status') != 'done' or now - float(p.get('decided_ts') or 0) > KEEP_CHECKING:
            continue
        if ((p.get('verify') or {}).get('state')) in FINAL:
            continue
        out.append(p)
    return out


def run(now: float | None = None) -> list:
    """Checks every pending response once; returns [(proposal id, old state, new state)]. An
    indexer error leaves the stored state alone (tried again next run). A change to not_seen or
    not_lifted is written to the audit log."""
    changed = []
    for p in pending():
        old = (p.get('verify') or {}).get('state') or 'sent'
        try:
            v = verify(p, now)
        except ai_indexer.IndexerError as e:
            log.warning('AI verify: proposal %s not checked: %s', p['id'], e)
            continue
        if v.get('state') == 'not_seen' and time.time() - float(p.get('decided_ts') or 0) > 24 * 3600:
            v['state'] = 'not_seen_final'
        ai_store.set_verification(p['id'], v)
        if v.get('state') != old:
            changed.append((p['id'], old, v.get('state')))
            if v.get('state') in ('not_seen', 'not_lifted', 'refused'):
                ai_store.audit('auto', 'response_' + v['state'], {'proposal': p['id'], 'action': p['action'],
                                                                   'params': p['params'], 'verify': v})
    return changed
