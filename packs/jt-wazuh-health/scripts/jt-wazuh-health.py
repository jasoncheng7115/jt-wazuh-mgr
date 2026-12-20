#!/usr/bin/env python3
"""jt-wazuh-health: agents that stay offline, never connect or share a name.

Wazuh raises one alert when an agent disconnects (rule 504) and then nothing, however long
the agent stays away, and nothing is mailed. This script, run every 15 minutes on every
cluster node, reads the agent table through wazuh-db (SELECT only) and sends:

  critical_offline  a host listed as critical is offline >= critical_minutes   -> 134101/134102
  offline           any other host is offline >= offline_hours                 -> 134103/134104
  back              a host reported above is connected again                   -> 134105
  never_connected   registered more than offline_hours ago, never connected    -> 134106
  duplicate         two or more agent IDs carry the same name (master only)    -> 134107
  error             wazuh-db could not be read                                 -> 134110
  gap               this script had not run for 2 hours or more                -> 134111

Reminders: critical hosts every remind_hours, other hosts and duplicates once a day, errors
every six hours. never_connected is reported once per agent.

Which node judges which agent: each node the agents whose node_name is this node. The master
also takes the agents with no node (never connected) and those of a node none of whose agents
is connected with a fresh keepalive (a worker that is down, or a node that no longer exists):
nobody else would report them. With the cluster disabled every agent is judged.

Settings: <wazuh>/etc/jt-packs/jt-wazuh-health.conf (written with comments on the first run
when missing; every node reads its own copy):
    critical = web1, mail*, 012      names (shell wildcards * ? allowed) or agent IDs
    critical_minutes = 30
    offline_hours = 24
    remind_hours = 24
    ignore = old-laptop, 042         never reported
    ignore_never_connected = no

Events are the manager's own (1:jt-wazuh-health:{json}): analysisd drops queue events that
claim an agent's identity. The agent is named in the event's own fields.

Wazuh 5.x (beta; --wazuh-path /var/wazuh-manager, found by bin/wazuh-manager-analysisd): the agent
table comes from wazuh-db through jt5.py (installed next to this script) and has no node column,
so the master judges every agent and a worker does nothing; the events go to the engine through
jt5.emit_many (same location, same JSON). Settings and state keep their places under that path.
    --list     print the judgement for every agent this node handles, send nothing
    --dry-run  print the events instead of sending them, keep no state
"""

import argparse
import fnmatch
import grp
import json
import os
import re
import socket
import struct
import sys
import time

VERSION = '1.0'
PROG = 'jt-wazuh-health'
LOCATION = 'jt-wazuh-health'
CONF_NAME = 'jt-wazuh-health.conf'
STATE_NAME = 'jt-wazuh-health.state'

DEFAULTS = {'critical': [], 'critical_minutes': 30, 'offline_hours': 24, 'remind_hours': 24,
            'ignore': [], 'ignore_never_connected': False}
LIMITS = {'critical_minutes': (5, 7 * 1440), 'offline_hours': (1, 24 * 90), 'remind_hours': (1, 24 * 30)}
DAY = 86400
ERROR_REMIND = 6 * 3600
GAP_SECONDS = 2 * 3600
# An agent the table shows as connected whose keepalive is older than this is not reaching
# the node that keeps the table (agents send one every 10 seconds; the node that serves them
# marks them disconnected after agents_disconnection_time, 10 to 15 minutes by default).
STALE_KEEPALIVE = 30 * 60
NO_NODE = ('', 'unknown')
ONLINE = ('active', 'pending')

CONF_TEMPLATE = """\
# jt-wazuh-health: which agents matter, and when an offline agent is reported.
# Read by etc/jt-packs/bin/jt-wazuh-health.py every 15 minutes on this node; each cluster node
# reads its own copy, so keep the copies the same. No restart is needed after a change.
#
# Agents that must not be offline for long: names (shell wildcards * and ? allowed) or agent
# IDs, separated by commas; the key may be repeated. Reported at level 10 and mailed.
# critical = web1, mail*, 012
critical =
#
# Minutes a critical agent may be offline before it is reported (5 or more).
critical_minutes = 30
#
# Hours any other agent may be offline before it is reported (level 7, once a day after that),
# and the age a never connected registration must reach before it is reported.
offline_hours = 24
#
# Hours between reminders while a critical agent stays offline.
remind_hours = 24
#
# Agents never reported at all (retired hosts not yet removed from Wazuh): names or IDs.
ignore =
#
# yes: do not report agents that were registered and never connected.
ignore_never_connected = no
"""


def log(msg):
    print('%s: %s' % (PROG, msg), file=sys.stderr)


# ---------------------------------------------------------------- reading Wazuh

def wdb_query(path, query):
    if not re.match(r'^global sql SELECT ', query):
        raise ValueError('only SELECT queries are sent to wazuh-db')
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(30)
    try:
        s.connect(path)
        body = query.encode('utf-8')
        s.sendall(struct.pack('<I', len(body)) + body)
        head = b''
        while len(head) < 4:
            chunk = s.recv(4 - len(head))
            if not chunk:
                raise OSError('wazuh-db closed the connection')
            head += chunk
        size = struct.unpack('<I', head)[0]
        data = b''
        while len(data) < size:
            chunk = s.recv(min(65536, size - len(data)))
            if not chunk:
                raise OSError('wazuh-db closed the connection')
            data += chunk
    finally:
        s.close()
    text = data.decode('utf-8', 'replace')
    status, _, payload = text.partition(' ')
    if status != 'ok':
        raise OSError('wazuh-db: %s' % text[:200])
    return json.loads(payload or '[]')


# never internal_key: the agent's secret has no business in this script
AGENT_QUERY = ('global sql SELECT id, name, ip, register_ip, node_name, connection_status, '
               'last_keepalive, disconnection_time, date_add, version FROM agent')


def _int(v):
    try:
        return int(v)
    except (TypeError, ValueError):
        return 0


def agents(wdb):
    return agent_rows(wdb_query(wdb, AGENT_QUERY))


def agent_rows(rows):
    """Agent table rows (4.x wazuh-db, or 5.x through jt5.agents(): no node_name, no register_ip)
    in the shape the judgement reads."""
    out = []
    for a in rows:
        aid = _int(a.get('id', -1)) if a.get('id') is not None else -1
        if aid <= 0:
            continue
        ip = a.get('ip') or ''
        if not ip and a.get('register_ip') not in (None, 'any'):
            ip = a.get('register_ip')
        out.append({'id': '%03d' % aid, 'name': a.get('name') or '', 'ip': ip,
                    'node': a.get('node_name') or '', 'status': a.get('connection_status') or '',
                    'keepalive': _int(a.get('last_keepalive')),
                    'disconnected': _int(a.get('disconnection_time')),
                    'added': _int(a.get('date_add')), 'version': a.get('version') or ''})
    return out


def cluster_info(wazuh):
    """(node name, node type) of this node, or (None, None) when the cluster is disabled."""
    try:
        with open(os.path.join(wazuh, 'etc', 'ossec.conf'), encoding='utf-8', errors='replace') as fh:
            conf = fh.read()
    except OSError:
        return None, None
    m = re.search(r'<cluster>(.*?)</cluster>', re.sub(r'<!--.*?-->', '', conf, flags=re.S), re.S)
    if not m or re.search(r'<disabled>\s*yes\s*</disabled>', m.group(1)):
        return None, None
    n = re.search(r'<node_name>\s*([^<\s]+)\s*</node_name>', m.group(1))
    t = re.search(r'<node_type>\s*([^<\s]+)\s*</node_type>', m.group(1))
    if not n:
        return None, None
    return n.group(1), (t.group(1).lower() if t else 'master')


# ---------------------------------------------------------------- settings

def _items(value):
    return [x.strip() for x in value.split(',') if x.strip()]


def parse_conf(text):
    """(settings, warnings). Lists accumulate over repeated keys, other keys: the last wins."""
    conf = {k: (list(v) if isinstance(v, list) else v) for k, v in DEFAULTS.items()}
    warnings = []
    for num, line in enumerate(text.splitlines(), 1):
        line = line.split('#', 1)[0].strip()
        if not line:
            continue
        if '=' not in line:
            warnings.append('line %d ignored: no "="' % num)
            continue
        key, value = (x.strip() for x in line.split('=', 1))
        key = key.lower()
        if key in ('critical', 'ignore'):
            conf[key].extend(_items(value))
        elif key in LIMITS:
            low, high = LIMITS[key]
            if value.isdigit() and low <= int(value) <= high:
                conf[key] = int(value)
            else:
                warnings.append('%s = %s ignored (a whole number from %d to %d)' % (key, value, low, high))
        elif key == 'ignore_never_connected':
            if value.lower() in ('yes', 'true', '1', 'on'):
                conf[key] = True
            elif value.lower() in ('no', 'false', '0', 'off', ''):
                conf[key] = False
            else:
                warnings.append('ignore_never_connected = %s ignored (yes or no)' % value)
        else:
            warnings.append('unknown key %s ignored' % key)
    return conf, warnings


def read_conf(wazuh, create=True):
    path = os.path.join(wazuh, 'etc', 'jt-packs', CONF_NAME)
    try:
        with open(path, encoding='utf-8') as fh:
            return parse_conf(fh.read())
    except FileNotFoundError:
        if create:
            write_template(path)
        return parse_conf('')
    except OSError as exc:
        conf, warnings = parse_conf('')
        return conf, warnings + ['cannot read %s: %s' % (path, exc)]


def write_template(path):
    """The commented settings file, once, so the site has something to edit."""
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o640)
        with os.fdopen(fd, 'w', encoding='utf-8') as fh:
            fh.write(CONF_TEMPLATE)
        os.chmod(path, 0o640)          # whatever the umask (cron's, or a caller's)
        for group in ('wazuh', 'wazuh-manager'):    # 4.x, 5.x
            try:
                os.chown(path, 0, grp.getgrnam(group).gr_gid)
                break
            except (KeyError, OSError):
                pass
    except OSError:
        pass


def listed(agent, patterns):
    for p in patterns:
        if p.isdigit():
            if int(p) == int(agent['id']):
                return True
        elif fnmatch.fnmatchcase(agent['name'], p):
            return True
    return False


# ---------------------------------------------------------------- judging

def live(a, now):
    return a['status'] in ONLINE and (not a['keepalive'] or now - a['keepalive'] < STALE_KEEPALIVE)


def handled(all_agents, node, node_type, now):
    """The agents this node judges."""
    if not node:
        return list(all_agents)
    if node_type != 'master':
        return [a for a in all_agents if a['node'] == node]
    live_nodes = {a['node'] for a in all_agents if live(a, now)}
    return [a for a in all_agents
            if a['node'] == node or a['node'] in NO_NODE or a['node'] not in live_nodes]


def offline_since(a, now):
    """When an offline agent went away (epoch), or None when it is connected."""
    if a['status'] in ONLINE:
        if a['keepalive'] and now - a['keepalive'] >= STALE_KEEPALIVE:
            return a['keepalive']
        return None
    if a['status'] == 'disconnected':
        # the last keepalive is when the agent was last heard; disconnection_time comes
        # agents_disconnection_time later (or at the next manager start)
        times = [t for t in (a['disconnected'], a['keepalive']) if t]
        return min(times) if times else None
    return None


def _n(count, unit):
    return '%d %s%s' % (count, unit, '' if count == 1 else 's')


def duration(seconds):
    seconds = max(0, int(seconds))
    if seconds < 3600:
        return _n(seconds // 60, 'minute')
    if seconds < 2 * DAY:
        return _n(seconds // 3600, 'hour')
    days, hours = seconds // DAY, (seconds % DAY) // 3600
    return '%s %s' % (_n(days, 'day'), _n(hours, 'hour')) if hours else _n(days, 'day')


def stamp(epoch):
    return time.strftime('%Y-%m-%d %H:%M', time.localtime(epoch)) if epoch else '-'


def judge(all_agents, node, node_type, conf, now):
    """{state key: finding} for what is wrong now, and {state key: agent} for agents connected
    now (to close what was reported before)."""
    found = {}
    # connected now, whichever node serves it: an agent that failed over to another node
    # still closes what this node reported
    online = {a['id']: a for a in all_agents if a['status'] in ONLINE and offline_since(a, now) is None}
    for a in handled(all_agents, node, node_type, now):
        if listed(a, conf['ignore']):
            continue
        key = a['id']
        base = {'agent_id': a['id'], 'agent_name': a['name'], 'agent_ip': a['ip'], 'node': a['node'] or '-'}
        if a['status'] == 'never_connected':
            if conf['ignore_never_connected'] or not a['added']:
                continue
            age = now - a['added']
            if age >= conf['offline_hours'] * 3600:
                found[key] = dict(base, event='never_connected', since=a['added'], registered=stamp(a['added']),
                                  hours=int(age / 3600), duration=duration(age))
            continue
        since = offline_since(a, now)
        if since is None:
            continue
        gone = now - since
        crit = listed(a, conf['critical'])
        common = dict(base, since=since, offline_since=stamp(since), last_keepalive=stamp(a['keepalive']),
                      minutes=int(gone / 60), hours=int(gone / 3600), duration=duration(gone),
                      status=a['status'] if a['status'] == 'disconnected' else 'no keepalive')
        if crit and gone >= conf['critical_minutes'] * 60:
            found[key] = dict(common, event='critical_offline', critical='yes')
        elif not crit and gone >= conf['offline_hours'] * 3600:
            found[key] = dict(common, event='offline', critical='no')
    if not node or node_type == 'master':
        by_name = {}
        for a in all_agents:
            if not listed(a, conf['ignore']):
                by_name.setdefault(a['name'], []).append(a)
        for name, group in sorted(by_name.items()):
            if len(group) > 1:
                ids = sorted(x['id'] for x in group)
                found['dup:' + name] = {'event': 'duplicate', 'agent_name': name, 'agent_id': ids[0],
                                        'ids': ','.join(ids), 'count': len(ids),
                                        'statuses': ','.join('%s=%s' % (x['id'], x['status'])
                                                             for x in sorted(group, key=lambda x: x['id']))}
    return found, online


def remind_after(event, conf):
    if event == 'critical_offline':
        return conf['remind_hours'] * 3600
    if event in ('offline', 'duplicate'):
        return DAY
    return None          # never_connected: once


def evaluate(found, online, previous, conf, now):
    """(events to send, new state of findings)."""
    events, state = [], {}
    for key, f in sorted(found.items()):
        old = previous.get(key)
        if old and old.get('event') == f['event'] and old.get('since') == f.get('since'):
            every = remind_after(f['event'], conf)
            change = 'reminder' if every and now - old.get('reported', 0) >= every else None
        elif old and old.get('event') in ('offline', 'critical_offline') and \
                f['event'] in ('offline', 'critical_offline') and f.get('since', 0) > old.get('since', 0) + 120:
            # came back and went away again between two runs: close the first outage
            events.append(back_event(old, key, f['since'], 'reconnected and disconnected again'))
            change = 'new'
        else:
            change = 'new'
        entry = {'event': f['event'], 'since': f.get('since'), 'agent_name': f.get('agent_name'),
                 'agent_ip': f.get('agent_ip', ''), 'node': f.get('node', ''),
                 'reported': now if change else old.get('reported', now)}
        state[key] = entry
        if change:
            events.append(dict({k: v for k, v in f.items() if k != 'since'}, change=change))
    for key, old in sorted(previous.items()):
        if key in found:
            continue
        if old.get('event') in ('offline', 'critical_offline') and key in online:
            events.append(back_event(old, key, now, 'connected'))
        # anything else that is no longer found (removed, ignored, connected after being
        # never_connected, a duplicate resolved) is dropped without a word
    return events, state


def back_event(old, key, until, how):
    gone = until - (old.get('since') or until)
    return {'event': 'back', 'change': how, 'agent_id': key, 'agent_name': old.get('agent_name', ''),
            'agent_ip': old.get('agent_ip', ''), 'node': old.get('node', ''), 'was': old.get('event'),
            'offline_since': stamp(old.get('since')), 'hours': int(gone / 3600), 'duration': duration(gone)}


def run_checks(state, now):
    """gap: the previous run is too long ago (cron stopped, host down, script failing)."""
    last = state.get('last_run')
    if last and now - last >= GAP_SECONDS:
        return [{'event': 'gap', 'change': 'new', 'last_run': stamp(last), 'hours': int((now - last) / 3600),
                 'duration': duration(now - last)}]
    return []


def error_events(state, error, now):
    """error on the first failure and every six hours while it lasts."""
    err = state.get('error') or {}
    if not err or now - err.get('reported', 0) >= ERROR_REMIND:
        state['error'] = {'since': err.get('since', now), 'reported': now}
        return [{'event': 'error', 'change': 'reminder' if err else 'new', 'detail': error[:300],
                 'hours': int((now - err.get('since', now)) / 3600)}]
    return []


# ---------------------------------------------------------------- output and state

def event_body(event):
    return json.dumps({'jt_wazuh_health': event}, sort_keys=True, separators=(',', ':'))


def send(queue, event, dry=False):
    msg = '1:%s:%s' % (LOCATION, event_body(event))
    if dry:
        print(msg)
        return
    s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    try:
        s.connect(queue)
        s.send(msg.encode('utf-8'))
    finally:
        s.close()


def load_state(path):
    try:
        with open(path, encoding='utf-8') as fh:
            state = json.load(fh)
        return state if isinstance(state, dict) else {}
    except (OSError, ValueError):
        return {}


def save_state(path, state):
    tmp = path + '.tmp'
    with open(tmp, 'w', encoding='utf-8') as fh:
        json.dump(state, fh, sort_keys=True)
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)


# ---------------------------------------------------------------- Wazuh 5.x (beta)

def is_5x(wazuh):
    """A 5.x manager tree (the same test as jt5.is_5x)."""
    return os.path.exists(os.path.join(wazuh, 'bin', 'wazuh-manager-analysisd'))


def load_jt5():
    """jt5.py: installed next to this script; in the source tree, packs5-base/scripts."""
    here = os.path.dirname(os.path.abspath(__file__))
    for d in (here, os.path.join(here, '..', '..', '..', 'packs5-base', 'scripts')):
        if os.path.isfile(os.path.join(d, 'jt5.py')) and d not in sys.path:
            sys.path.insert(0, d)
    import jt5
    return jt5


def send5(jt5, events, dry=False):
    """Every event of a run in one request to the engine (agent 000, queue 1, location
    jt-wazuh-health: what the 4.x script wrote to analysisd). Raises OSError when it fails."""
    if dry:
        for ev in events:
            print('1:%s:%s' % (LOCATION, event_body(ev)))
        return
    ok, detail = jt5.emit_many(LOCATION, [event_body(ev) for ev in events])
    if not ok:
        raise OSError(detail)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split('\n\n')[0])
    ap.add_argument('--wazuh-path', default='/var/ossec')
    ap.add_argument('--dry-run', action='store_true')
    ap.add_argument('--list', action='store_true')
    args = ap.parse_args(argv)
    wazuh = args.wazuh_path
    quiet = args.dry_run or args.list
    jt5 = load_jt5() if is_5x(wazuh) else None
    if jt5 is not None and not jt5.is_master():
        # 5.x: the agent table has no node column; the master judges every agent
        log('Wazuh 5.x worker: the master judges every agent, nothing to do here')
        return 0
    queue = os.path.join(wazuh, 'queue', 'sockets', 'queue')
    state_path = os.path.join(wazuh, 'var', STATE_NAME)
    now = int(time.time())
    state = load_state(state_path)
    # --list is the first setup step: it writes the commented settings file when there is none
    # (the steps then edit it and copy it to the workers); --dry-run writes nothing
    conf, warnings = read_conf(wazuh, create=not args.dry_run)
    for w in warnings:
        log('%s: %s' % (CONF_NAME, w))
    if jt5 is None:
        node, node_type = cluster_info(wazuh)
        reporter = node or 'standalone'
        where = node or 'standalone'
    else:
        node, node_type = None, None      # judge every agent, duplicates included
        reporter = jt5.node_name()
        where = '%s (5.x master)' % reporter
    events = run_checks(state, now)
    try:
        if jt5 is None:
            all_agents = agents(os.path.join(wazuh, 'queue', 'db', 'wdb'))
        else:
            all_agents = agent_rows(jt5.agents())
    except (OSError, ValueError, RuntimeError) as exc:
        log('cannot read the agent table: %s' % exc)
        events += error_events(state, 'cannot read the agent table from wazuh-db: %s' % exc, now)
        all_agents = None
    if all_agents is not None:
        state.pop('error', None)
        found, online = judge(all_agents, node, node_type, conf, now)
        if args.list:
            mine = handled(all_agents, node, node_type, now)
            for a in sorted(mine, key=lambda x: x['name']):
                since = offline_since(a, now)
                f = found.get(a['id'], {})
                print('%-28s %s %-16s %-15s %-14s %s%s' % (
                    a['name'][:28], a['id'], a['status'], a['node'] or '-',
                    duration(now - since) if since else '-', f.get('event', ''),
                    ' (ignored)' if listed(a, conf['ignore']) else
                    (' (critical)' if listed(a, conf['critical']) else '')))
            for key, f in sorted(found.items()):
                if f['event'] == 'duplicate':
                    print('duplicate name %s: %s' % (f['agent_name'], f['statuses']))
            print('(node %s%s judges %d of %d agents; critical after %d minutes, others after %d hours)' % (
                where, ' (%s)' % node_type if node else '', len(mine), len(all_agents),
                conf['critical_minutes'], conf['offline_hours']))
            return 0
        new_events, state['findings'] = evaluate(found, online, state.get('findings') or {}, conf, now)
        events += new_events
    for ev in events:
        ev['reporter'] = reporter
    if jt5 is None:
        for ev in events:
            try:
                send(queue, ev, dry=args.dry_run)
            except OSError as exc:
                log('cannot write to the analysisd queue: %s' % exc)
                return 2
    else:
        try:
            send5(jt5, events, dry=args.dry_run)
        except OSError as exc:
            log('cannot hand the events to the engine: %s' % exc)
            return 2
    if not quiet:
        state['version'] = VERSION
        state['last_run'] = now
        save_state(state_path, state)
    if all_agents is None:
        return 2
    log('%d agents, %d findings, %d events' % (len(all_agents), len(state.get('findings') or {}), len(events)))
    return 0


if __name__ == '__main__':
    sys.exit(main())
