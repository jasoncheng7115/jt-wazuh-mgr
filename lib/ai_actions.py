# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Jason Cheng (Jason Tools)
"""AI part 4: the fixed catalogue of responses, the policy guard, and running an approved one.

The model never acts. An analysis may lead to a PROPOSAL of one of a few fixed actions, built
from the evidence (never from text the model wrote): block the incident's source address on the
agent, or quarantine a file YARA matched. This module decides whether a proposal is allowed at
all; a person approves it in the AI tab, and the approval runs it through the Wazuh API with that
person's own session, so Wazuh's RBAC applies.

* Blocks use the active-response commands the manager already has with a timeout
  (firewall-drop2400 / netsh2400 in etc/shared/ar.conf): they lift themselves. A command
  without a timeout, or a script name ("!..."), is never used.
* Quarantine uses jt-yara-quarantine, which scans the file again and moves it only if the same
  YARA rule matches that very path; a proposal can name only a file YARA reported.

Refused, whatever the model or the person says:
* an address that is not a single public unicast address (private, loopback, link-local,
  multicast, reserved, documentation, CGNAT, or a network instead of an address);
* an address on the site's never-block list, the manager's own addresses, or an agent's address;
* an address of a CDN or reverse proxy the site sits behind (blocking it blocks everyone);
* a block longer than the maximum, or with no expiry.
"""
from __future__ import annotations

import ipaddress
import json
import os
import re

ACTIONS = ('block_ip', 'quarantine_file')
AR_CONF = '/var/ossec/etc/shared/ar.conf'
PROPOSAL_HOURS = 24          # an undecided proposal expires
YARA_RULES = ('133401', '133402')
MIN_TIMEOUT = 60
MAX_TIMEOUT = 7 * 24 * 3600
AUTO_MAX_TIMEOUT = 24 * 3600

# Cloudflare's published ranges (https://www.cloudflare.com/ips/): a site behind Cloudflare
# sees these as the client of every request.
CDN_NETWORKS = tuple(ipaddress.ip_network(n) for n in (
    '173.245.48.0/20', '103.21.244.0/22', '103.22.200.0/22', '103.31.4.0/22', '141.101.64.0/18',
    '108.162.192.0/18', '190.93.240.0/20', '188.114.96.0/20', '197.234.240.0/22', '198.41.128.0/17',
    '162.158.0.0/15', '104.16.0.0/13', '104.24.0.0/14', '172.64.0.0/13', '131.0.72.0/22',
    '2400:cb00::/32', '2606:4700::/32', '2803:f800::/32', '2405:b500::/32', '2405:8100::/32',
    '2a06:98c0::/29', '2c0f:f248::/32'))


def parse_networks(items) -> list:
    out = []
    for x in items or []:
        try:
            out.append(ipaddress.ip_network(str(x).strip(), strict=False))
        except ValueError:
            continue
    return out


def check_block(addr: str, timeout: int, never_block=(), own=(), auto: bool = False, site_public=()) -> str | None:
    """Why blocking `addr` for `timeout` seconds is refused, or None."""
    try:
        ip = ipaddress.ip_address(str(addr).strip())
    except ValueError:
        return 'Not a single IP address'
    if not ip.is_global or ip.is_multicast or ip.is_reserved:
        return 'Only public addresses are blocked'
    for net in CDN_NETWORKS:
        if ip in net:
            return 'The address belongs to a CDN (blocking it would block every visitor behind it)'
    for net in parse_networks(never_block):
        if ip in net:
            return 'The address is on the never-block list'
    for net in parse_networks(own):
        if ip in net:
            return 'The address is a manager or an agent of this site'
    for net in parse_networks(site_public):
        if ip in net:
            return "The address is one of the site's own public addresses"
    try:
        t = int(timeout)
    except (TypeError, ValueError):
        return 'A block needs an expiry'
    if t < MIN_TIMEOUT or t > (AUTO_MAX_TIMEOUT if auto else MAX_TIMEOUT):
        return 'Block duration must be between %d seconds and %d hours' % (
            MIN_TIMEOUT, (AUTO_MAX_TIMEOUT if auto else MAX_TIMEOUT) // 3600)
    return None


def parse_ar_conf(text: str) -> dict:
    """{command name: (script, timeout seconds)} from etc/shared/ar.conf."""
    out = {}
    for line in (text or '').splitlines():
        parts = [p.strip() for p in line.split(' - ')]
        if len(parts) == 3 and parts[0]:
            try:
                out[parts[0]] = (parts[1], int(parts[2]))
            except ValueError:
                continue
    return out


def block_command(platform: str, commands: dict, auto: bool = False, longest: bool = False) -> tuple:
    """(command, timeout) to block an address on an agent of this platform, or (None, why).
    Only a firewall-drop / netsh command with a timeout is acceptable; an automatic block only one
    that lifts itself within AUTO_MAX_TIMEOUT."""
    script = 'netsh.exe' if (platform or '').lower() == 'windows' else 'firewall-drop'
    limit = AUTO_MAX_TIMEOUT if auto else MAX_TIMEOUT
    best = None
    for name, (scr, timeout) in commands.items():
        if scr == script and MIN_TIMEOUT <= timeout <= limit:
            if best is None or (timeout > best[1] if longest else timeout < best[1]):
                best = (name, timeout)
    if not best:
        return None, ('The manager has no %s command with a timeout of at most %d hours; add an <active-response> '
                      'block with a <timeout> for it in ossec.conf first' % (script, limit // 3600))
    return best


def quarantine_command(commands: dict):
    for name, (scr, _t) in commands.items():
        if scr == 'jt-yara-quarantine.sh':
            return name
    return None


# Wazuh 5.0 removed PUT /active-response: nothing can be sent to an agent through the API.
AR_REMOVED = 'Wazuh 5.0 removed the active-response API (PUT /active-response): jt-wazuh-mgr cannot send this response'


def api_major(api) -> int:
    """Major version of the Wazuh server behind a session, from GET / (4.x and 5.x); 0 if unknown."""
    try:
        v = str(((api.request('GET', '/') or {}).get('data') or {}).get('api_version') or '')
        return int(v.lstrip('v').split('.')[0]) if v else 0
    except Exception:  # noqa: BLE001
        return 0


def local_is_wazuh5() -> bool:
    """This tool runs on a manager; a 5.x manager has /var/wazuh-manager and no /var/ossec."""
    return os.path.isdir('/var/wazuh-manager') and not os.path.isdir('/var/ossec')


def candidates(evidence: dict, agent_id: str, rule_id: str) -> list:
    """The actions this incident could lead to, from the evidence alone."""
    out = []
    if local_is_wazuh5():
        return out      # no active-response API to carry them out
    src = (evidence or {}).get('source') or {}
    # only an incident with ONE source address: the analysis judged the incident as a whole, and with
    # several sources that judgement says nothing about which of them, if any, attacked
    if (src.get('field') in ('data.srcip', 'data.win.eventdata.ipAddress') and src.get('value')
            and src.get('private') is False and src.get('distinct_sources') == 1):
        out.append({'action': 'block_ip', 'agent_id': agent_id, 'ip': str(src['value'])})
    if str(rule_id) in YARA_RULES:
        for s in (evidence or {}).get('yara') or []:
            if s.get('rule') and s.get('file'):
                out.append({'action': 'quarantine_file', 'agent_id': agent_id, 'rule': s['rule'], 'file': s['file']})
                break
    return out


def _items(result):
    return (result or {}).get('data', {}).get('affected_items') or []


def all_agent_addresses(api) -> tuple:
    """(addresses of every agent, None) or (None, why). Fails closed: a block is checked against
    the agents' addresses, so an answer that is an error, or that holds fewer agents than Wazuh
    says there are, stops the block instead of checking against a partial list."""
    res = api.request('GET', '/agents', params={'select': 'ip', 'limit': 100000})
    data = (res or {}).get('data') if isinstance(res, dict) else None
    if not isinstance(res, dict) or res.get('error') not in (0, None) or not isinstance(data, dict):
        return None, 'The agent list could not be read, so the block was not sent'
    items = data.get('affected_items')
    total = data.get('total_affected_items')
    if not isinstance(items, list) or not isinstance(total, int) or total != len(items) or total < 1:
        return None, 'The agent list came back incomplete, so the block was not sent'
    return [a.get('ip') for a in items if a.get('ip') and a.get('ip') != 'any'], None


def sent_to(res, agent_id: str) -> bool:
    """Whether Wazuh's answer to PUT /active-response confirms the command went to this agent.
    Wazuh confirms delivery to the agent, not what the script did there."""
    if not isinstance(res, dict) or res.get('error') != 0:
        return False
    data = res.get('data')
    if not isinstance(data, dict) or data.get('failed_items') or data.get('total_failed_items'):
        return False
    items = [str(x.get('id') if isinstance(x, dict) else x) for x in data.get('affected_items') or []]
    return str(agent_id) in items


def run_proposal(p: dict, api, auto: bool = False, longest: bool = False) -> tuple:
    """Runs an approved proposal through the Wazuh API: the approver's own session, or the
    restricted service account for an automatic block (auto=True: the shorter limits apply; longest=True:
    the longest of the manager's timed commands within them instead of the shortest).
    Returns (ok, result); ok only when Wazuh confirms the command was sent to the agent."""
    from . import ai_store
    params = p.get('params') or {}
    agent_id = str(params.get('agent_id') or '')
    if not re.match(r'^\d{3,6}$', agent_id) or agent_id == '000':
        return False, {'error': 'Bad agent'}
    if api_major(api) >= 5:
        return False, {'error': AR_REMOVED}
    try:
        with open(AR_CONF, encoding='utf-8') as fh:
            commands = parse_ar_conf(fh.read())
    except OSError as e:
        return False, {'error': 'Cannot read ar.conf: %s' % e}
    agents = _items(api.request('GET', '/agents', params={'agents_list': agent_id,
                                                              'select': 'name,status,os.platform,ip'}))
    if not agents:
        return False, {'error': 'Agent %s not found' % agent_id}
    agent = agents[0]
    if agent.get('status') != 'active':
        return False, {'error': 'Agent %s is %s' % (agent.get('name'), agent.get('status'))}
    if p['action'] == 'block_ip':
        cmd, timeout = block_command((agent.get('os') or {}).get('platform', ''), commands, auto=auto, longest=longest)
        if not cmd:
            return False, {'error': timeout}
        own, why = all_agent_addresses(api)
        if why:
            return False, {'error': why}
        st = ai_store.load_settings()
        why = check_block(params.get('ip'), timeout, never_block=st.get("never_block") or [], own=own, auto=auto,
                          site_public=st.get('own_addresses') or [])
        if why:
            return False, {'error': why}
        body = {'command': cmd, 'alert': {'data': {'srcip': params['ip']}}}
        extra = {'timeout': timeout}
    elif p['action'] == 'quarantine_file':
        cmd = quarantine_command(commands)
        if not cmd:
            return False, {'error': 'The manager has no jt-yara-quarantine command (install the jt-yara pack)'}
        if not re.match(r'^[A-Za-z0-9_]{1,128}$', str(params.get('rule') or '')) or not str(params.get('file') or '').startswith('/'):
            return False, {'error': 'Bad quarantine request'}
        body = {'command': cmd, 'alert': {'data': {'yara': {'rule': params['rule'], 'file': params['file']}}}}
        extra = {}
    else:
        return False, {'error': 'Unknown action'}
    res = api.request('PUT', '/active-response', data=body, params={'agents_list': agent_id})
    if not sent_to(res, agent_id):
        return False, {'error': 'Wazuh did not confirm that the command was sent to agent %s' % agent_id,
                       'response': json.dumps(res, default=str)[:600]}
    return True, dict(extra, command=cmd, agent=agent.get('name'), message=(res or {}).get('message', ''),
                      sent=True, auto=bool(auto))
