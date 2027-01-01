"""What became of the agent upgrades started in this tool.

Wazuh 4.x keeps the result of an upgrade for a short time and only knows what the agent reported; 5.x
has no results at all. Neither says that an agent never came back. So the tool writes down what it
started (agent, version before, version asked for) and compares that with what the manager says about
the agent now. Nothing here changes an agent.
"""
from __future__ import annotations

import functools
import ipaddress
import re
import socket
import time
from datetime import datetime, timezone

from . import ai_store

KEEP_DAYS = 30
WAIT = 15 * 60                   # an upgrade and the restart of the agent may take this long
STATES = ('lost', 'unchanged', 'other', 'unclear', 'waiting', 'done')      # in the order a person has to look at them


def _tables() -> None:
    ai_store.ensure('CREATE TABLE IF NOT EXISTS agent_upgrade (ts REAL, server TEXT, agent_id TEXT, name TEXT, before TEXT, '
                    'target TEXT, file TEXT, by TEXT, PRIMARY KEY (server, agent_id))')


@functools.lru_cache(maxsize=64)
def manager(host, port) -> str:
    """One name for a manager, whichever of its addresses was typed: this machine is 'local'."""
    ip = host = str(host or 'localhost').strip().strip('[]').lower()
    try:
        ip = host if re.fullmatch(r'[0-9.]+|.*:.*', host) else min((a[4][0] for a in socket.getaddrinfo(host, None)), key=lambda x: (':' in x, int(ipaddress.ip_address(x.split('%')[0]))))
        ip = str(ipaddress.ip_address(ip))      # one spelling of an IPv6 address
        mine = ipaddress.ip_address(ip).is_loopback
        if not mine:
            with socket.socket(socket.AF_INET6 if ':' in ip else socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.bind((ip, 0))          # works only for an address of this machine
                mine = True
    except (OSError, ValueError):       # not resolved, or not an address of this machine
        mine = False
    return '%s:%s' % ('local' if mine else ip, port or 55000)


def number(version) -> tuple:
    """'Wazuh v4.14.10' -> (4, 14, 10), '5.0.0-rc2' -> (5, 0, 0, 'rc2'); () when there is no version in it."""
    m = re.search(r'(\d+)\.(\d+)\.(\d+)(?:-((?:alpha|beta|rc)\d*))?', str(version or '').lower())
    return tuple(int(x) for x in m.groups()[:3]) + ((m[4],) if m[4] else ()) if m else ()


def _plain(version) -> str:
    return str(version or '').replace('Wazuh ', '')


def started(server: str, agents: list, target: str, by: str, file: str = '', now: float | None = None) -> None:
    """Remembers an upgrade that the manager accepted, for agents as {'id', 'name', 'version'}.

    Only the latest upgrade of an agent is kept."""
    _tables()
    now = time.time() if now is None else now
    ai_store._write('DELETE FROM agent_upgrade WHERE ts<?', (now - KEEP_DAYS * 86400,))
    v = number(target) or number(file)
    target = '.'.join(map(str, v[:3])) + ''.join('-' + x for x in v[3:])
    for a in agents:
        ai_store._write('INSERT INTO agent_upgrade VALUES (?,?,?,?,?,?,?,?) ON CONFLICT(server, agent_id) DO UPDATE SET ts=excluded.ts, '
                        'name=excluded.name, before=excluded.before, target=excluded.target, file=excluded.file, by=excluded.by '
                        'WHERE excluded.ts>=ts',       # the one started last, whichever answer came first
                        (now, server, a['id'], a.get('name') or '', a.get('version') or '', target, file, by))


def _seen(text) -> float:
    try:
        t = datetime.fromisoformat(str(text).replace('Z', '+00:00'))
        return (t if t.tzinfo else t.replace(tzinfo=timezone.utc)).timestamp()
    except ValueError:
        return 0.0


def state(row: dict, agent: dict, now: float) -> str:
    before, have, target = number(row['before']), number(agent.get('version')), number(row['target'])
    over = now - row['ts'] > WAIT
    changed = bool(before and have) and have != before
    # an agent may leave out that it is a prerelease
    reached = have in (target, target[:3]) if target else changed
    if reached and changed:
        return 'done'
    if not over:
        return 'waiting'
    if changed:                     # it did come back
        return 'other'
    if agent.get('status') != 'active' and _seen(agent.get('lastKeepAlive')) <= row['ts'] + WAIT:
        return 'lost'
    # the version asked for was there before, or the one before is not known: it proves nothing
    return 'unclear' if reached or not (before and have) else 'unchanged'


def rows(server: str, now: float | None = None) -> list:
    _tables()
    now = time.time() if now is None else now
    return [dict(zip(('ts', 'agent_id', 'name', 'before', 'target', 'file', 'by'), r)) for r in ai_store._read(
        'SELECT ts, agent_id, name, before, target, file, by FROM agent_upgrade WHERE server=? AND ts>=? ORDER BY ts DESC, agent_id',
        (server, now - KEEP_DAYS * 86400))]


def view(upgrades: list, agents: dict, now: float | None = None) -> list:
    """The upgrades of rows() with their state; agents: what the manager said after that, by ID. One it does not show is left out."""
    now = time.time() if now is None else now
    out = []
    for r in upgrades:
        a = agents.get(r['agent_id'])
        if a:
            out.append(dict(r, name=a.get('name') or r['name'], before=_plain(r['before']), version=_plain(a.get('version')), status=a.get('status') or '',
                            seen=a.get('lastKeepAlive') or '', state=state(r, a, now)))
    return sorted(out, key=lambda r: STATES.index(r['state']))


def lost(server: str, agents: list, now: float | None = None) -> dict:
    """{agent id: {'ts', 'target', 'by'}} of the disconnected agents that did not come back from an upgrade."""
    now = time.time() if now is None else now
    found, out = {r['agent_id']: r for r in rows(server, now)}, {}
    for a in agents:
        r = found.get(str(a['id']))
        # one that was gone long before the upgrade was not lost by it
        if r and _seen(a.get('lastKeepAlive')) >= r['ts'] - WAIT and state(r, a, now) == 'lost':
            out[str(a['id'])] = {k: r[k] for k in ('ts', 'target', 'by')}
    return out
