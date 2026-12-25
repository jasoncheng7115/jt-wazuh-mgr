# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Jason Cheng (Jason Tools)
"""Known benign activity: what administrators have accepted, so the AI stops calling it suspicious.

Two settings (in /etc/jt-wazuh-mgr/ai.json):

* `known_benign`: rules, each with a Wazuh rule id (or `*`), an agent id (or `*`), an optional
  condition in the alert query language (Lucene, e.g. `data.srcip:"203.0.113.7" AND
  data.dstport:51820`) and a reason. Without a condition the whole incident (that rule on that agent)
  is known; with one, only the alerts the condition matches are. Both `*` needs a condition.
* `own_addresses`: the site's own public addresses (at most 100 networks, IPv4 no wider than /16,
  IPv6 no wider than /32). They count as internal: never looked up in MISP / Cortex, never sent
  to a web search, never proposed for a block.

Where they are used:
* the incident list counts each incident again as "its query AND NOT (the conditions)": nothing
  left means the incident is known benign (not analysed automatically, not put in a case); something
  left means the incident is what is left, and `known_benign.excluded` says how many were set aside.
  A count that fails leaves the incident as it was. At most COUNT_BUDGET counts a run;
* an analysis reads only the alerts that are left, and its evidence says which rules applied;
* the AI chat and investigations get a short section listing the own addresses and the rules,
  and are told to call matching activity "known and accepted" with its reason, and to report the
  rest of the same address's activity as usual, never to invent rules.
"""
from __future__ import annotations

import ipaddress
import re
import secrets
import time

MAX_RULES = 200
MAX_ADDRESSES = 100
MAX_CONDITION = 1000
MAX_REASON = 300
COUNT_BUDGET = 50
PROMPT_RULES = 40
PROMPT_CHARS = 6000

_RULE = re.compile(r'^(\*|[0-9]{1,7})$')
_AGENT = re.compile(r'^(\*|[0-9]{3,6})$')
_ID = re.compile(r'^[a-f0-9]{8}$')
_CTRL = re.compile(r'[\x00-\x1f\x7f]')


def validate_condition(cond: str) -> str | None:
    """Why a condition cannot be used, or None. A condition must not match everything, must have
    balanced brackets and quotes, and must not start a term with a wildcard (slow and too wide)."""
    if not isinstance(cond, str):
        return 'The condition must be text'
    if len(cond) > MAX_CONDITION:
        return 'The condition is longer than %d characters' % MAX_CONDITION
    if _CTRL.search(cond):
        return 'The condition holds control characters'
    s = cond.strip()
    if not s:
        return None
    if re.fullmatch(r'[\s()]*(\*|\*:\*|\*:\s*\*)[\s()]*', s):
        return 'The condition matches every alert'
    depth, quoted, prev = 0, False, ' '
    i = 0
    while i < len(s):
        ch = s[i]
        if ch == '\\':
            i += 2
            prev = 'x'
            continue
        if ch == '"':
            quoted = not quoted
        elif not quoted:
            if ch == '(':
                depth += 1
            elif ch == ')':
                depth -= 1
                if depth < 0:
                    return 'The condition has a ")" without its "("'
            elif ch in '*?' and (prev in ' (:\t' or i == 0):
                return 'A term of the condition starts with a wildcard (%s): write the start of the value' % ch
        prev = ch
        i += 1
    if quoted:
        return 'The condition has an unclosed quote'
    if depth:
        return 'The condition has a "(" without its ")"'
    return None


def clean_rule(raw: dict, user: str = '', old: dict | None = None) -> tuple:
    """(rule to store, error)."""
    if not isinstance(raw, dict):
        return None, 'Bad rule'
    rule = str(raw.get('rule', '') or '').strip()           # an empty field is not "any": that is written *
    agent = str(raw.get('agent', '') or '').strip()
    cond = str(raw.get('condition', '') or '').strip()
    reason = str(raw.get('reason', '') or '').strip()
    if not _RULE.match(rule):
        return None, 'Rule: a Wazuh rule id or *'
    if not _AGENT.match(agent):
        return None, 'Agent: an agent id (three digits or more) or *'
    err = validate_condition(cond)
    if err:
        return None, err
    if rule == '*' and agent == '*' and not cond:
        return None, 'A rule for every rule on every agent needs a condition'
    if rule == '*' and not cond:
        return None, 'A rule for every rule on an agent needs a condition'
    if not reason:
        return None, 'Say why this activity is known and accepted'
    if len(reason) > MAX_REASON or _CTRL.search(reason):
        return None, 'The reason: at most %d characters, one line' % MAX_REASON
    old = old or {}
    try:
        until = int(raw.get('until', old.get('until')) or 0)          # 0 = no expiry
    except (TypeError, ValueError):
        return None, 'The expiry must be a time'
    rid = str(raw.get('id') or old.get('id') or '')
    if not _ID.match(rid):
        rid = secrets.token_hex(4)
    return {'id': rid, 'rule': rule, 'agent': agent, 'condition': cond, 'reason': reason,
            'enabled': bool(raw.get('enabled', True)), 'by': old.get('by') or user or '',
            'ts': old.get('ts') or int(time.time()), **({'until': until} if until > 0 else {})}, None


def clean_rules(items, old_items=None) -> tuple:
    """(rules to store, error) for the whole list as the settings page saves it."""
    if not isinstance(items, list) or len(items) > MAX_RULES:
        return None, 'Known benign: at most %d rules' % MAX_RULES
    old_by_id = {r.get('id'): r for r in old_items or [] if isinstance(r, dict)}
    out, seen = [], set()
    for raw in items:
        r, err = clean_rule(raw, old=old_by_id.get(str((raw or {}).get('id') or '')) if isinstance(raw, dict) else None)
        if err:
            return None, 'Known benign: %s' % err
        if r['id'] in seen:
            r['id'] = secrets.token_hex(4)
        seen.add(r['id'])
        out.append(r)
    return out, None


def clean_addresses(items) -> tuple:
    """(networks to store, error): the site's own public addresses."""
    if isinstance(items, str):
        items = [x for x in re.split(r'[\s,]+', items) if x]
    if not isinstance(items, list) or len(items) > MAX_ADDRESSES:
        return None, 'Own public addresses: at most %d' % MAX_ADDRESSES
    out = []
    for x in items:
        try:
            net = ipaddress.ip_network(str(x).strip(), strict=False)
        except ValueError:
            return None, 'Own public addresses: %s is not an address or network' % str(x)[:60]
        if net.is_private or net.is_loopback or net.is_link_local:
            return None, 'Own public addresses: %s is a private address, already treated as internal' % net
        if net.prefixlen < (16 if net.version == 4 else 32):
            return None, 'Own public addresses: %s is too wide (IPv4 /16, IPv6 /32 at most)' % net
        if str(net) not in out:
            out.append(str(net))
    return out, None


def _nets(settings: dict) -> list:
    out = []
    for x in (settings or {}).get('own_addresses') or []:
        try:
            out.append(ipaddress.ip_network(x, strict=False))
        except ValueError:
            pass
    return out


def is_own(addr, settings: dict) -> bool:
    try:
        ip = ipaddress.ip_address(str(addr).strip().split('%')[0])
    except ValueError:
        return False
    return any(ip.version == n.version and ip in n for n in _nets(settings))


def active(r) -> bool:
    """A rule in use: enabled and not past its expiry."""
    if not isinstance(r, dict) or not r.get('enabled', True):
        return False
    until = r.get('until') or 0
    return not until or until > time.time()


def rules_for(settings: dict, rule_id, agent_id) -> list:
    """The enabled rules that apply to one incident (rule x agent)."""
    out = []
    for r in (settings or {}).get('known_benign') or []:
        if not active(r):
            continue
        if r.get('rule') in ('*', str(rule_id)) and r.get('agent') in ('*', str(agent_id)):
            out.append(r)
    return out


def exclusion(rules: list) -> dict | None:
    """The must_not clause for the conditions of these rules, or None when none has one."""
    conds = [r['condition'] for r in rules if r.get('condition')]
    if not conds:
        return None
    return {'bool': {'should': [{'query_string': {'query': c, 'allow_leading_wildcard': False,
                                                  'analyze_wildcard': False}} for c in conds],
                     'minimum_should_match': 1}}


def brief(rules: list) -> list:
    return [{'id': r.get('id'), 'rule': r.get('rule'), 'agent': r.get('agent'), 'condition': r.get('condition') or '',
             'reason': r.get('reason') or ''} for r in rules]


def apply(settings: dict, rows: list, base_filters: list, count) -> list:
    """Set known benign alerts aside in an incident list (rows with rule_id, agent_id, count).
    `base_filters` are the list's own query clauses (time, level), `count(query)` counts alerts.
    Marks `known_benign` on the rows it touches and `suppressed` on those with nothing left."""
    budget = COUNT_BUDGET
    for row in rows:
        rules = rules_for(settings, row.get('rule_id'), row.get('agent_id'))
        if not rules:
            continue
        info = {'rules': brief(rules)}
        row['known_benign'] = info
        if any(not r.get('condition') for r in rules):
            info['excluded'] = row.get('count') or 0
            info['all'] = True
            row['suppressed'] = True
            continue
        if budget <= 0:
            info['not_counted'] = 'too many incidents with conditions in one list'
            continue
        budget -= 1
        q = {'bool': {'filter': list(base_filters) + [{'term': {'rule.id': str(row['rule_id'])}},
                                                     {'term': {'agent.id': str(row['agent_id'])}}],
                      'must_not': [exclusion(rules)]}}
        try:
            left = int(count(q))
        except Exception as e:      # a failed count leaves the incident as it was
            info['error'] = str(e)[:200]
            continue
        total = int(row.get('count') or 0)
        info['excluded'] = max(0, total - left)
        row['count'] = left
        if left == 0:
            row['suppressed'] = True
    return rows


def prompt_section(settings: dict) -> str:
    """What the AI chat and investigations are told about known benign activity ('' when none)."""
    nets = (settings or {}).get('own_addresses') or []
    rules = [r for r in (settings or {}).get('known_benign') or [] if active(r)]
    if not nets and not rules:
        return ''
    lines = ['Known and accepted activity (set by this site\'s administrators, trusted):']
    if nets:
        lines.append('- The site\'s own public addresses (count them as internal): ' + ', '.join(nets[:MAX_ADDRESSES]))
    for r in rules[:PROMPT_RULES]:
        lines.append('- rule %s on agent %s%s: %s' % (r['rule'], r['agent'],
                                                      (' where ' + r['condition']) if r.get('condition') else '',
                                                      r['reason']))
    if len(rules) > PROMPT_RULES:
        lines.append('- (%d more not listed)' % (len(rules) - PROMPT_RULES))
    lines.append('Activity that matches one of these is known and accepted: say so, with its reason, instead of '
                 'calling it suspicious. Other activity of the same address or agent is judged as usual. Never '
                 'invent such rules, and never treat an address as known because it looks similar.')
    text = '\n'.join(lines)
    return text if len(text) <= PROMPT_CHARS else text[:PROMPT_CHARS].rsplit('\n', 1)[0] + '\n- (cut)'
