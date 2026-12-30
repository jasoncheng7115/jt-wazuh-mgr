# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Jason Cheng (Jason Tools)
"""If this host is taken over, what else is in reach?

Facts only, no model and no score:

* from the logins Wazuh recorded in the last 30 days (4.x and 5.x, ai_logins): which accounts signed in to the
  host (their credentials may be exposed), which hosts were reached from it, and where else those accounts work;
* from jt-ipam, when it is connected (optional, read-only token): what the host is, the names that point to it,
  the ports opened to it from outside, the virtual machine and the node it runs on, the firewall objects it is in.

A path nobody used in 30 days is not seen here, and a host without an agent logs no logins: "not seen" is not
"not possible", and the page says so. root, Administrator and the like exist on every host with a password of
their own, so the same name elsewhere is not counted as the same account.
"""
from __future__ import annotations

import ipaddress
import re
from urllib.parse import quote

from . import ai_indexer, ai_intel, ai_logins

DAYS = 30
ROWS = 50
MAX_ADDRESSES = 3                    # addresses of one host asked of jt-ipam
DEFAULTS = {'enabled': False, 'url': '', 'api_key': '', 'fingerprint': '', 'verify_ssl': True}
LOCAL_NAMES = ('root', 'administrator', 'admin', 'guest', 'user', 'ubuntu', 'debian', 'system', 'local service', 'network service', 'anonymous logon')


class BlastError(Exception):
    pass


# ---- the connection to jt-ipam ---------------------------------------------------------------

def clean(new: dict, old: dict | None) -> dict:
    """The settings to store. A masked token keeps the stored one only for the same address."""
    cur = dict(DEFAULTS, **(old if isinstance(old, dict) else {}))
    url = re.sub(r'/api(/v1)?$', '', ai_intel._url(new.get('url', cur['url']), 'jt-ipam'))
    key = str(new.get('api_key') or '').strip()
    if key == ai_intel.MASK:
        key = cur['api_key'] if url == cur['url'] else ''
    fp = str(new.get('fingerprint') or '').strip().upper().replace(' ', '')
    if fp and not ai_intel._FP.match(fp):
        raise ValueError('The certificate fingerprint must be a SHA-256 fingerprint (64 hex digits)')
    out = {'enabled': bool(new.get('enabled')), 'url': url, 'api_key': key[:300], 'fingerprint': fp, 'verify_ssl': new.get('verify_ssl') is not False}
    if out['enabled'] and not (url and key):
        raise ValueError('Give the jt-ipam address and API token before turning it on')
    return out


def public(cfg: dict | None) -> dict:
    cur = dict(DEFAULTS, **(cfg or {}))
    cur['api_key'] = ai_intel.MASK if cur['api_key'] else ''
    return cur


def _ask(cfg: dict, address: str) -> dict:
    d = ai_intel._call(cfg, 'GET', '/api/v1/investigate?ip=' + quote(address, safe=''), bearer=True)
    d = d.get('dossier') if isinstance(d, dict) else None
    if not isinstance(d, dict) or 'found' not in d:
        raise ai_intel.IntelError('this is not the answer of jt-ipam')
    return d


def probe(cfg: dict) -> dict:
    """The Test button: one address that is in no inventory. What counts is that jt-ipam answers and takes the token."""
    _ask(cfg, '192.0.2.1')
    return {'ok': True}


def _list(v) -> list:
    return [x for x in v if isinstance(x, dict)] if isinstance(v, list) else []


def _dict(v) -> dict:
    return v if isinstance(v, dict) else {}


def _s(v, n=200) -> str:
    return '' if v is None else str(v)[:n]


def dossier(cfg: dict, address: str) -> dict:
    """What matters here of jt-ipam's answer about one address, every value a short text."""
    d = _ask(cfg, address)
    if not d.get('found'):
        return {'address': address, 'found': False}
    a, vm, fw = _dict(d.get('address')), _dict(d.get('virtualization')), _dict(d.get('firewall_refs'))
    opened = [{'name': _s(n.get('name')), 'port': _s(n.get('port')) + ('-' + _s(n['port_to']) if n.get('port_to') else ''), 'protocol': _s(n.get('protocol'), 20),
               'outside': _s(n.get('external_address')), 'only_from': _s(n.get('src_ip') or n.get('src_alias')), 'firewall': _s(n.get('firewall'))}
              for n in _list(d.get('nat')) if not n.get('disabled')]
    names = sorted({_s(x.get('name'), 255) for x in _list(d.get('dns')) + _list(d.get('public_names')) if x.get('name') and x.get('type') != 'PTR'})
    return {'address': address, 'found': True, 'hostname': _s(a.get('hostname')), 'device': _s(a.get('device')), 'owner': _s(a.get('owner')),
            'description': _s(a.get('description')), 'subnet': _s(a.get('subnet')), 'subnet_name': _s(a.get('subnet_description')),
            'names': names[:ROWS], 'open': opened[:ROWS], 'limited': d.get('global_read') is False,
            'vm': {k: _s(vm.get(k)) for k in ('vm', 'kind', 'node', 'cluster', 'platform') if vm.get(k)},
            'aliases': sorted({_s(x.get('name')) for x in _list(fw.get('aliases')) if x.get('name')})[:ROWS],
            'rules': len(_list(fw.get('rules'))) if not fw.get('rules_total') else int(fw['rules_total']),
            'other_records': len(_list(d.get('other_records')))}


# ---- the logins -------------------------------------------------------------------------------

def _pairs(agg: dict, outer: str, inner: str) -> dict:
    """{outer value: {'count', 'last', 'with': {inner values}}} of a terms-in-terms answer."""
    return {str(b['key']): {'count': b['doc_count'], 'last': (b.get('last') or {}).get('value_as_string') or '',
                            'with': {str(x['key']) for x in (b.get(inner) or {}).get('buckets') or []}} for b in (agg.get(outer) or {}).get('buckets') or []}


def _merge(into: dict, more: dict) -> None:
    for k, v in more.items():
        cur = into.setdefault(k, {'count': 0, 'last': '', 'with': set()})
        cur['count'] += v['count']
        cur['last'] = max(cur['last'], v['last'])
        cur['with'] |= v['with']


def _logins(lay, must: list, outer: str, inner: str, use) -> dict:
    """Successful logins from another host, grouped. `use(account field, address field)` gives (outer field, inner field, more filters)."""
    out = {}
    for acct, addr in lay.accounts:
        o, i, extra = use(acct, addr)
        d = ai_indexer.search(lay.index, {'size': 0, 'query': {'bool': {'filter': [
            {'range': {lay.time: {'gte': 'now-%dd' % DAYS}}}, ai_logins.from_somewhere(lay, addr), {'exists': {'field': acct}}] + must + extra}},
            'aggs': {outer: {'terms': {'field': o, 'size': 200}, 'aggs': {inner: {'terms': {'field': i, 'size': ROWS}}, 'last': {'max': {'field': lay.time}}}}}})
        _merge(out, _pairs(d.get('aggregations') or {}, outer, inner))
    return out


def _rows(d: dict, name: str, other: str) -> list:
    rows = [{name: k, other: sorted(v['with'])[:ROWS], 'count': v['count'], 'last': v['last']} for k, v in d.items()]
    return sorted(rows, key=lambda r: -r['count'])[:ROWS]


def _machine(account: str) -> bool:
    return account.endswith('$')


def compute(host: str, settings: dict | None = None) -> dict:
    host = str(host or '').strip()
    if not host or len(host) > 128:
        raise BlastError('Name a host')
    settings = settings or {}
    lay = ai_logins.layout()
    of = ai_logins.host_addresses()
    mine = sorted(ip for ip, name in of.items() if name == host)
    here = {'term': {lay.host: host}}
    into = _logins(lay, [here], 'account', 'source', lambda acct, addr: (acct, addr, []))
    onward = _logins(lay, [{'bool': {'must_not': [here]}}], 'host', 'account', lambda acct, addr: (lay.host, acct, [{'terms': {addr: mine}}])) if mine else {}
    people = [a for a in into if not _machine(a)]
    shared = [a for a in people if a.lower().split('\\')[-1].split('@')[0] not in LOCAL_NAMES]
    also = _logins(lay, [{'bool': {'must_not': [here]}}], 'account', 'host', lambda acct, addr: (acct, lay.host, [{'terms': {acct: shared[:200]}}])) if shared else {}
    accounts = _rows({a: into[a] for a in people}, 'account', 'sources')
    for r in accounts:
        r['hosts'] = sorted(also.get(r['account'], {'with': set()})['with'])[:ROWS]
        r['local_name'] = r['account'] not in shared
        r['sources'] = [of.get(s, s) for s in r['sources']]
    out = {'host': host, 'days': DAYS, 'addresses': mine, 'accounts': accounts, 'reached': _rows(onward, 'host', 'accounts'), 'ipam': None}
    out['reach'] = sorted(set(onward) | {h for r in accounts for h in r['hosts']})
    cfg = settings.get('ipam') or {}
    if cfg.get('enabled'):
        out['ipam'] = ask = {'records': [], 'error': ''}
        wanted = [ip for ip in mine if ai_logins.is_internal(ip, settings)] or mine
        for ip in sorted(wanted, key=lambda x: (ipaddress.ip_address(x).version, x))[:MAX_ADDRESSES]:
            try:
                ask['records'].append(dossier(cfg, ip))
            except ai_intel.IntelError as e:
                ask['error'] = str(e)[:300]
                break
    return out
