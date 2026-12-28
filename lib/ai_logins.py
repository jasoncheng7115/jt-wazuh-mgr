# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Jason Cheng (Jason Tools)
"""Logins as both Wazuh generations record them: where they are, and what their fields are called.

4.x  the alerts (wazuh-alerts-*): a login is an alert whose rule is in the group authentication_success
     (Wazuh) or jt_auth_success (the packs); a failure likewise.
5.x  (beta) the decoded events (wazuh-events-v5-*): event.category authentication with event.outcome. The
     findings would miss most logins, because an ordinary login matches no rule there.

Only logins with a source address count: sessions a program opens on its own host (cron, sudo, su) are no
logins of a person. Shared by the unusual behaviour (ai_behavior) and the attack paths (ai_chain)."""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass

from . import ai_indexer, ai_known, ai_v5

PRIVATE = [ipaddress.ip_network(n) for n in ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '100.64.0.0/10', 'fc00::/7')]
LOCAL = ['-', '127.0.0.1', '::1', '0.0.0.0', '::ffff:127.0.0.1', 'localhost']


@dataclass(frozen=True)
class Layout:
    major: int
    index: str
    pattern: str              # the index pattern of the Wazuh dashboard that shows these documents
    time: str
    host: str
    accounts: tuple           # (field of the account, field of the source address)
    country: str
    success: dict
    failure: dict
    success_q: str            # the same as a Lucene query
    failure_q: str
    sudo: dict
    sudo_q: str
    sudo_user: str
    command: str


L4 = Layout(4, 'wazuh-alerts-*', 'wazuh-alerts-*', 'timestamp', 'agent.name',
            (('data.dstuser', 'data.srcip'), ('data.win.eventdata.targetUserName', 'data.win.eventdata.ipAddress')),
            'GeoLocation.country_name',
            {'terms': {'rule.groups': ['authentication_success', 'jt_auth_success']}},
            {'terms': {'rule.groups': ['authentication_failed', 'authentication_failures', 'jt_auth_failure']}},
            'rule.groups:(authentication_success OR jt_auth_success)',
            'rule.groups:(authentication_failed OR authentication_failures OR jt_auth_failure)',
            {'term': {'rule.groups': 'sudo'}}, 'rule.groups:sudo', 'data.srcuser', 'data.command')
L5 = Layout(5, ai_v5.EVENTS_5, 'wazuh-events-v5*', '@timestamp', 'wazuh.agent.name',
            (('user.name', 'source.ip'), ('user.target.name', 'source.ip')), 'source.geo.country_name',
            {'bool': {'filter': [{'term': {'event.category': 'authentication'}}, {'term': {'event.outcome': 'success'}}],
                      'must_not': [{'term': {'event.action': 'sudo'}}]}},
            {'bool': {'filter': [{'term': {'event.category': 'authentication'}}, {'term': {'event.outcome': 'failure'}}]}},
            'event.category:authentication AND event.outcome:success AND NOT event.action:sudo',
            'event.category:authentication AND event.outcome:failure',
            {'term': {'event.action': 'sudo'}}, 'event.action:sudo', 'user.name', 'process.command_line')


def layout() -> Layout:
    return L5 if ai_indexer.server_major() >= 5 else L4


def from_somewhere(lay: Layout, ip_field: str) -> dict:
    """A successful login with a source address that is not the host itself."""
    return {'bool': {'filter': [lay.success, {'exists': {'field': ip_field}}],
                     'must_not': [{'terms': {ip_field: [x for x in LOCAL if lay.major < 5 or _is_ip(x)]}}]}}


def _is_ip(v) -> bool:
    try:
        ipaddress.ip_address(str(v))
        return True
    except ValueError:
        return False


def is_internal(ip: str, settings: dict | None = None) -> bool:
    """An address of the site: a private one, or one of the site's own public networks."""
    try:
        a = ipaddress.ip_address(str(ip).strip())
    except ValueError:
        return False
    return any(a in n for n in PRIVATE if n.version == a.version) or ai_known.is_own(str(a), settings or {})


def is_public(ip: str, settings: dict | None = None) -> bool:
    try:
        a = ipaddress.ip_address(str(ip).strip())
    except ValueError:
        return False
    return not (a.is_loopback or a.is_link_local or a.is_multicast or a.is_unspecified) and not is_internal(ip, settings)


def quoted(v) -> str:
    """A value inside a Lucene query."""
    return '"%s"' % str(v).replace('\\', '\\\\').replace('"', '\\"')


def any_of(values) -> str:
    return '(%s)' % ' OR '.join(quoted(v) for v in values)


def host_addresses() -> dict:
    """{address: agent name} of the agents' own addresses, from the inventory. An address several agents
    have (docker bridges, cluster networks) names none of them and is left out."""
    agent = 'wazuh.agent.name' if ai_indexer.server_major() >= 5 else 'agent.name'
    out, after = {}, None
    for _ in range(40):                                 # 40,000 addresses
        comp = {'size': 1000, 'sources': [{'ip': {'terms': {'field': 'network.ip'}}}, {'agent': {'terms': {'field': agent}}}]}
        if after:
            comp['after'] = after
        d = ai_indexer.search('wazuh-states-inventory-networks*', {'size': 0, 'aggs': {'a': {'composite': comp}}})
        agg = (d.get('aggregations') or {}).get('a') or {}
        for b in agg.get('buckets') or []:
            ip = str(b['key']['ip'])
            try:
                a = ipaddress.ip_address(ip)
            except ValueError:
                continue
            if not (a.is_loopback or a.is_link_local or a.is_multicast or a.is_unspecified):
                out.setdefault(ip, set()).add(str(b['key']['agent']))
        after = agg.get('after_key')
        if not after or not agg.get('buckets'):
            break
    return {ip: next(iter(names)) for ip, names in out.items() if len(names) == 1}
