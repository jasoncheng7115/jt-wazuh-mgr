"""Graphs drawn from the indexer's data by jt-wazuh-mgr, not by the model: who connected to whom, and which
process started which. The model only decides to ask for one; every node and every edge is counted by the
indexer, so nothing in the picture is made up. (Written after jt-glogarch's ai/graphs.py, same author.)

A Wazuh server holds the same thing in several shapes at once (Suricata, firewalls, Sysmon, logins reported
by the host itself), so every shape that has data is read in one search and the results are put together.
Wazuh 4.x: the alerts, or the archives when the site keeps them. Wazuh 5.x (beta): all decoded events, or
the findings when the query names a rule."""
import ipaddress
import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from . import ai_indexer, ai_tools, ai_v5

MAX_EVENTS = 2000         # process-creation events read for one tree
MAX_NODES = 150           # nodes drawn; the rest is summarised
CMD_CHARS = 300
ARCHIVES = 'wazuh-archives-*'
EVENTS_5 = 'wazuh-events-v5-*'


@dataclass(frozen=True)
class Layout:
    name: str
    query: str            # the process-creation events of this layout
    image: str
    parent_image: str
    cmd: str
    user: str
    pid: str = ""
    ppid: str = ""
    guid: str = ""        # a unique process id (best: no PID reuse)
    parent_guid: str = ""
    parent_cmd: str = ""
    hashes: str = ""


_W = 'data.win.eventdata.'
LAYOUTS_4 = (
    Layout('sysmon', 'data.win.system.eventID:1 AND _exists_:%sparentImage' % _W, _W + 'image', _W + 'parentImage',
           _W + 'commandLine', _W + 'user', _W + 'processId', _W + 'parentProcessId', _W + 'processGuid',
           _W + 'parentProcessGuid', _W + 'parentCommandLine', _W + 'hashes'),
    Layout('windows_4688', 'data.win.system.eventID:4688', _W + 'newProcessName', _W + 'parentProcessName',
           _W + 'commandLine', _W + 'subjectUserName', _W + 'newProcessId', _W + 'processId'),
    # auditd: the command line is in execve.a0, a1, ... and the parent is known by its PID only
    Layout('auditd', '_exists_:data.audit.exe AND _exists_:data.audit.execve.a0', 'data.audit.exe', '', 'data.audit.execve',
           'data.audit.uid', 'data.audit.pid', 'data.audit.ppid'),
)
LAYOUTS_5 = (
    Layout('ecs', 'event.category:process AND _exists_:process.executable AND NOT event.type:end', 'process.executable',
           'process.parent.executable', 'process.command_line', 'user.name', 'process.pid', 'process.parent.pid',
           'process.entity_id', 'process.parent.entity_id', 'process.parent.command_line', 'process.hash.sha256'),
)
# every event is put into this one shape before the tree is built
CANON = Layout('', '', 'image', 'parent_image', 'cmd', 'user', 'pid', 'ppid', 'guid', 'parent_guid', 'parent_cmd', 'hashes')

# Command lines worth a second look: each is a plain text match, shown as "matches: <reason>" (a hint
# for the reader, never a verdict). Kept to well-known attacker tooling and living-off-the-land use.
WATCH = (
    (re.compile(r"(?i)\s-(e|en|enc|enco|encodedcommand)\s+[A-Za-z0-9+/=]{16,}"), "encoded PowerShell"),
    (re.compile(r"(?i)\s-(nop|noprofile)\b.*\s-(w|windowstyle)\s+hidden"), "hidden PowerShell"),
    (re.compile(r"(?i)\b(invoke-mimikatz|sekurlsa|lsadump|dumpcreds|mimikatz)\b"), "credential dumping"),
    (re.compile(r"(?i)procdump.*lsass|comsvcs\.dll.*minidump"), "LSASS memory dump"),
    (re.compile(r"(?i)\bvssadmin(\.exe)?\s+delete\s+shadows|\bwmic\b.*shadowcopy\s+delete"), "shadow copies deleted"),
    (re.compile(r"(?i)\bwevtutil(\.exe)?\s+cl\b|clear-eventlog"), "event log cleared"),
    (re.compile(r"(?i)\bnet1?(\.exe)?\s+(user|localgroup|group)\b.*\s/add\b"), "account or group added"),
    (re.compile(r"(?i)\bcertutil(\.exe)?\b.*-urlcache"), "certutil download"),
    (re.compile(r"(?i)\b(mshta|regsvr32|rundll32)(\.exe)?\b.*(https?://|javascript:|scrobj)"), "script proxy execution"),
    (re.compile(r"(?i)\bwhoami(\.exe)?\b|\bnltest\b|\bnet1?(\.exe)?\s+(group|view)\b"), "discovery"),
    (re.compile(r"(?i)\bschtasks(\.exe)?\s+/create\b"), "scheduled task created"),
)


def watch_reasons(cmd: str) -> list[str]:
    return [why for rx, why in WATCH if rx.search(cmd or "")]


def base_name(path) -> str:
    p = str(path or "").strip().strip('"')
    return re.split(r"[\\/]", p)[-1] or p


def _q(v: str) -> str:
    return '"' + str(v).replace("\\", "\\\\").replace('"', '\\"') + '"'


def build_tree(messages: list[dict], layout: Layout, focus: str = "") -> dict:
    """{nodes, edges, roots, total, truncated} from process-creation messages (oldest first).
    A process is joined to its parent by GUID when the layout has one, else by host + PID (the newest
    earlier process with that PID: Windows reuses PIDs). A parent that started before the range is
    drawn once from the child's ParentImage, marked `outside`. Identical siblings (same image and
    command line) are folded into one node with a count."""
    nodes: dict[str, dict] = {}
    by_pid: dict[tuple, str] = {}
    edges: list[list[str]] = []
    for m in messages:
        img = str(m.get(layout.image) or "")
        if not img:
            continue
        host = str(m.get("source") or "")
        nid = str(m.get(layout.guid) or "") if layout.guid else ""
        pid = str(m.get(layout.pid) or "") if layout.pid else ""
        nid = nid or f"{host}|{pid}|{m.get('timestamp')}"
        cmd = str(m.get(layout.cmd) or "")
        node = {"id": nid, "label": base_name(img), "image": img, "cmd": cmd[:CMD_CHARS], "user": str(m.get(layout.user) or ""),
                "host": host, "time": str(m.get("timestamp") or ""), "pid": pid, "message_id": str(m.get("_id") or ""),
                "flags": watch_reasons(cmd)}
        if layout.hashes and m.get(layout.hashes):
            node["hash"] = str(m.get(layout.hashes))[:200]
        nodes[nid] = node
        if pid:
            by_pid[(host, pid)] = nid
        # the parent
        pg = str(m.get(layout.parent_guid) or "") if layout.parent_guid else ""
        pp = str(m.get(layout.ppid) or "") if layout.ppid else ""
        parent = pg if pg and pg in nodes else (by_pid.get((host, pp)) if pp and not pg else None)
        if parent is None:
            pimg = str(m.get(layout.parent_image) or "")
            parent = pg or f"{host}|{pp}|parent:{pimg}"
            if parent not in nodes:
                nodes[parent] = {"id": parent, "label": base_name(pimg) or "?", "image": pimg,
                                 "cmd": str(m.get(layout.parent_cmd) or "")[:CMD_CHARS] if layout.parent_cmd else "",
                                 "user": "", "host": host, "time": "", "pid": pp, "outside": True,
                                 "flags": watch_reasons(str(m.get(layout.parent_cmd) or "")) if layout.parent_cmd else []}
        if parent != nid:
            edges.append([parent, nid])
    # fold identical siblings
    kids: dict[str, list[str]] = {}
    for a, b in edges:
        kids.setdefault(a, []).append(b)
    fold: dict[str, str] = {}
    for a, cs in kids.items():
        seen: dict[tuple, str] = {}
        for c in cs:
            n = nodes[c]
            k = (n["image"].lower(), n["cmd"], n["user"])
            if k in seen and not kids.get(c) and not n["flags"]:
                fold[c] = seen[k]
                nodes[seen[k]]["count"] = nodes[seen[k]].get("count", 1) + 1
            else:
                seen[k] = c
    edges = [[a, b] for a, b in edges if b not in fold and a not in fold]
    for c in fold:
        nodes.pop(c, None)
    keep = set(nodes)
    if focus:
        f = focus.lower()
        hit = {n for n, v in nodes.items() if f in v["image"].lower() or f in v["cmd"].lower()}
        up = {b: a for a, b in edges}
        down: dict[str, list[str]] = {}
        for a, b in edges:
            down.setdefault(a, []).append(b)
        keep = set()
        for h in hit:
            x = h
            while x is not None and x not in keep:      # every ancestor
                keep.add(x)
                x = up.get(x)
            stack = [h]
            while stack:                                 # every descendant
                y = stack.pop()
                keep.add(y)
                stack += down.get(y, [])
    total = len(keep)
    if len(keep) > MAX_NODES:
        # flagged processes and their ancestors first, then the oldest
        up = {b: a for a, b in edges}
        pri = []
        for n in sorted(keep, key=lambda n: (not nodes[n]["flags"], nodes[n]["time"])):
            x = n
            while x is not None and x not in pri:
                pri.append(x)
                x = up.get(x)
            if len(pri) >= MAX_NODES:
                break
        keep = set(pri[:MAX_NODES])
    out_nodes = [nodes[n] for n in nodes if n in keep]
    out_edges = [[a, b] for a, b in edges if a in keep and b in keep]
    has_parent = {b for _, b in out_edges}
    return {"nodes": out_nodes, "edges": out_edges, "roots": [n["id"] for n in out_nodes if n["id"] not in has_parent],
            "total": total, "truncated": total > len(out_nodes),
            "flagged": sum(1 for n in out_nodes if n["flags"])}


def drawable(t: dict) -> bool:
    """A tree worth drawing has a parent with a name: at least one arrow from a known process, or two
    processes under the same parent. A lone process under an unrecorded parent ("?") is not."""
    by = {n["id"]: n for n in t["nodes"]}
    known = [e for e in t["edges"] if (by.get(e[0]) or {}).get("label", "?") != "?"]
    kids: dict = {}
    for a, b in t["edges"]:
        kids.setdefault(a, []).append(b)
    return bool(known) or any(len(v) >= 2 for v in kids.values())


# --- reading the indexer ---------------------------------------------------------------------------

def _get(d, path: str):
    for k in path.split('.'):
        d = d.get(k) if isinstance(d, dict) else None
        if d is None:
            return None
    return d


def _plain(v) -> str:
    """One value as text, with the doubled backslashes of 4.x Windows events read as one."""
    if isinstance(v, list):
        v = v[0] if v else ''
    s = str(v if v is not None else '')
    unc = s.startswith('\\\\')
    s = re.sub(r'\\{2,}', lambda m: '\\', s)
    return '\\' + s if unc and re.match(r'\\[^\\?]+\\', s) else s


def _where(ctx, q: str, frm, to) -> tuple:
    """(index, time field, query, major) to read. 4.x: the archives hold every event, but few sites keep
    them, so they are used when they have something in this range; else the alerts. 5.x: every decoded
    event, or the findings when the query names a rule (only findings have one)."""
    major = ctx.server_major()
    if major >= 5:
        q5 = ai_v5.translate_query_string(q)
        return (ai_v5.FINDINGS_5 if 'wazuh.rule' in q5 else EVENTS_5), '@timestamp', q5, major
    try:
        if ai_indexer.count(ARCHIVES, ai_tools.build_query(q, frm, to)):
            return ARCHIVES, 'timestamp', q, major
    except ai_indexer.IndexerError:       # not kept, or the account may not read them
        pass
    return ai_tools.ALERTS, 'timestamp', q, major


def _have(index: str) -> dict:
    return ai_tools.fields(index)


def _search(index, body) -> dict:
    return ai_tools._indexer_call(ai_indexer.search, index, body)


def _agents(ctx) -> dict:
    """{agent name: address}, to show one host as one box whether a record names it or its address."""
    try:
        d = ai_tools._api(ctx, '/agents', {'select': 'id,name,ip', 'limit': 5000})
    except Exception:  # noqa: BLE001 - without the list the graph has both names
        return {}
    out = {}
    for a in d.get('affected_items') or []:
        ip = str(a.get('ip') or '')
        try:
            if a.get('name') and not ipaddress.ip_address(ip).is_loopback:
                out[str(a['name'])] = ip
        except ValueError:
            continue
    return out


# --- the process tree ------------------------------------------------------------------------------

def _event(hit: dict, layouts, major: int) -> dict | None:
    """An indexer hit in the one shape build_tree reads."""
    src = hit.get('_source') or {}
    lo = next((x for x in layouts if _get(src, x.image)), None)
    if not lo:
        return None
    out = {k: _plain(_get(src, getattr(lo, k))) if getattr(lo, k) else ''
           for k in ('image', 'parent_image', 'user', 'pid', 'ppid', 'guid', 'parent_guid', 'parent_cmd', 'hashes')}
    if lo.name == 'auditd':
        ex = _get(src, 'data.audit.execve') or {}
        args = sorted((int(k[1:]), str(v)) for k, v in ex.items() if re.fullmatch(r'a\d{1,3}', k))
        out['cmd'] = ' '.join(v for _, v in args)
    else:
        out['cmd'] = _plain(_get(src, lo.cmd))
    if re.fullmatch(r'\{?0{8}-(0{4}-){3}0{12}\}?', out['parent_guid']):
        out['parent_guid'] = ''
    out['timestamp'] = str(src.get('@timestamp') or src.get('timestamp') or '')
    out['source'] = str(_get(src, 'wazuh.agent.name' if major >= 5 else 'agent.name') or '')
    out['_id'] = str(hit.get('_id') or '')
    return out


_GUID = re.compile(r'\{?[0-9A-Fa-f-]{20,}\}?\Z')


def process_tree(args, ctx, notes) -> dict:
    """The process_tree tool."""
    host = str(args.get('host') or '').strip()[:200]
    user = str(args.get('user') or '').strip()[:200]
    focus = str(args.get('process') or '').strip()[:200]
    frm, to = ai_tools.time_range(args, ctx, notes)
    extra = ai_tools.clean_query(args.get('query'), ai_tools.ALERTS, notes)
    index, tf, extra, major = _where(ctx, extra, frm, to)
    have = _have(index)
    layouts = [x for x in (LAYOUTS_5 if major >= 5 else LAYOUTS_4) if x.image in have]
    base = {'index': index, 'timerange': {'from': ai_tools.iso(frm), 'to': ai_tools.iso(to)}}
    agent = 'wazuh.agent.name' if major >= 5 else 'agent.name'

    def scope(lo):
        parts = ['(%s)' % lo.query]
        if host:
            short = host.split('.')[0]
            parts.append('%s:(%s)' % (agent, ' OR '.join(_q(h) for h in dict.fromkeys((host, short)))))
        if user:
            parts.append('%s:(%s OR %s)' % (lo.user, _q(user), '*' + re.sub(r'([^\w*?])', r'\\\1', user)))
        if extra != '*':
            parts.append('(%s)' % extra)
        return ' AND '.join(parts)
    counts = {}
    if layouts:
        d = _search(index, {'size': 0, 'query': ai_tools.build_query('*', frm, to, tf), 'aggs': {
            x.name: {'filter': ai_tools._qs(scope(x))} for x in layouts}})
        counts = {x.name: int(((d.get('aggregations') or {}).get(x.name) or {}).get('doc_count') or 0) for x in layouts}
    use = [x for x in layouts if counts.get(x.name)]
    if any(x.name == 'sysmon' for x in use):     # both record the same start: the one with process GUIDs is kept
        use = [x for x in use if x.name != 'windows_4688']
    only_alerts = major < 5 and index != ARCHIVES
    if not use:
        return dict(base, graph=None, count=0, layouts_checked=counts,
                    note='No process-creation events (Sysmon event 1, Windows 4688, auditd) %sin this range%s. This site may not '
                         'collect them from that host.' % ('among the alerts ' if only_alerts else '', ' for ' + host if host else ''))
    q = ' OR '.join('(%s)' % scope(x) for x in use) if len(use) > 1 else scope(use[0])
    want = {tf, agent, 'data.audit.execve'} | {getattr(x, k) for x in use for k in Layout.__dataclass_fields__
                                               if k not in ('name', 'query')}
    d = _search(index, {'size': MAX_EVENTS, 'track_total_hits': True, 'query': ai_tools.build_query(q, frm, to, tf),
                        'sort': [{tf: 'asc'}], '_source': sorted(x for x in want if x)})
    events = [e for e in (_event(h, use, major) for h in (d.get('hits') or {}).get('hits') or []) if e]
    total = ai_tools._total(d)
    t = build_tree(events, CANON, focus)
    base.update(query=q, layout=', '.join(x.name for x in use), count=total, events_read=len(events), events_total=total)
    limits = (' Only processes that raised an alert are known here, not every process that ran.' if only_alerts else '') + (
        ' Only the oldest %d of %d events were read: narrow by host, user or time.' % (len(events), total)
        if total > len(events) else '')
    if not drawable(t):
        # one process under a parent nobody recorded is a "?" box and an arrow: say it in words instead
        return dict(base, graph=None, processes=[{'process': n['label'], 'host': n['host'], 'time': n['time'],
                                                  'cmd': n['cmd'][:160], 'matches': n['flags']}
                                                 for n in t['nodes'] if not n.get('outside')][:20],
                    note='Too little to draw: %s No tree is shown; describe the processes above in words.%s' % (
                        'the parent of these processes is not in the logs.' if events and t['nodes'] else
                        'no process matches.', limits))
    for n in t['nodes']:
        if n.get('outside'):
            continue
        if _GUID.match(n['id']):
            n['q'] = ' OR '.join('%s:%s' % (x.guid, _q(n['id'])) for x in use if x.guid)
        elif n.get('image'):        # paths are kept with doubled backslashes in 4.x: the name is enough
            name = re.sub(r'([^\w.])', r'\\\1', base_name(n['image']))
            n['q'] = '(%s)' % ' OR '.join('%s:*%s' % (x.image, name) for x in use) + (
                ' AND %s:%s' % (agent, _q(n['host'])) if n.get('host') else '')
    flagged = [{'process': n['label'], 'host': n['host'], 'time': n['time'], 'matches': n['flags'], 'cmd': n['cmd'][:160]}
               for n in t['nodes'] if n['flags']][:20]
    names = {n['id']: n['label'] for n in t['nodes']}
    starts = {}
    for a, b in t['edges']:
        k = '%s -> %s' % (names.get(a), names.get(b))
        starts[k] = starts.get(k, 0) + next((n.get('count', 1) for n in t['nodes'] if n['id'] == b), 1)
    return dict(base, graph={'kind': 'process_tree', 'nodes': t['nodes'], 'edges': t['edges'], 'roots': t['roots'],
                             'truncated': t['truncated'] or total > len(events)},
                processes=sum(1 for n in t['nodes'] if not n.get('outside')), flagged=flagged,
                starts=[{'started': k, 'times': n} for k, n in sorted(starts.items(), key=lambda x: -x[1])[:25]],
                note="jt-wazuh-mgr draws this tree on the page from the events above; describe what it shows, do not redraw "
                     "it. 'matches' are text patterns worth a look, not verdicts." + limits)


# --- network behaviour: who talked to whom --------------------------------------------------------
# (name, source, destination, destination port). A login is a connection to the host whose agent reports
# it: it has a source address only, and the agent is the destination.
NET_4 = (
    ('firewall', 'data.srcip', 'data.dstip', 'data.dstport'),
    ('suricata', 'data.src_ip', 'data.dest_ip', 'data.dest_port'),
    ('sysmon', _W + 'sourceIp', _W + 'destinationIp', _W + 'destinationPort'),
    ('host', 'data.srcip', 'agent.name', ''),
    ('windows_logon', _W + 'ipAddress', 'agent.name', ''),
)
NET_5 = (
    ('network', 'source.ip', 'destination.ip', 'destination.port'),
    ('host', 'source.ip', 'wazuh.agent.name', ''),
)
BLOCK_WORDS = ('block', 'blocked', 'deny', 'denied', 'drop', 'dropped', 'reject', 'rejected')
NET_EDGES = 80
NET_ROWS = (40, 40, 5)          # src x dst x port, per layout (OpenSearch caps a search at 65,535 buckets)


def build_network(rows: list, blocked: dict, focus: str = "", ordered: bool = False,
                  internal=None, ports: list | None = None) -> dict:
    """{nodes, edges} from aggregation rows [src, dst, count, distinct ports, first, last] (totals per pair,
    whatever the port) + `ports` rows [src, dst, port, count] (the top ports of each pair) + blocked counts
    per (src, dst). Totals never come from the port rows: those keep only the top ports of a pair, and a
    scan over 1,000 ports would then read as a handful of connections. The busiest NET_EDGES edges are
    kept, always with the focus address's; ordered numbers the edges by first seen (an attack path)."""
    edges: dict[tuple, dict] = {}
    for r in rows:
        if len(r) < 6:
            continue
        s, d = str(r[0]), str(r[1])
        if "(Empty Value)" in (s, d) or not s or not d:
            continue
        e = edges.setdefault((s, d), {"from": s, "to": d, "count": 0, "ports": {}, "first": "", "last": "", "port_count": 0})
        e["count"] += int(float(r[2] or 0))
        e["port_count"] = max(e["port_count"], int(float(r[3] or 0)))
        f, l = _ts(r[4]), _ts(r[5])
        e["first"] = min(x for x in (e["first"], f) if x) if (e["first"] or f) else ""
        e["last"] = max(e["last"], l)
    for r in ports or []:
        if len(r) >= 4 and (str(r[0]), str(r[1])) in edges and str(r[2]) not in ("", "(Empty Value)"):
            e = edges[(str(r[0]), str(r[1]))]
            e["ports"][str(r[2])] = e["ports"].get(str(r[2]), 0) + int(float(r[3] or 0))
    for (s, d), n in (blocked or {}).items():
        if (s, d) in edges:
            edges[(s, d)]["blocked"] = min(n, edges[(s, d)]["count"])
    allv = sorted(edges.values(), key=lambda e: -e["count"])
    keep = allv[:NET_EDGES]
    if focus:
        keep += [e for e in allv[NET_EDGES:] if focus in (e["from"], e["to"])][:40]
    if ordered:
        keep.sort(key=lambda e: e["first"] or "9")
        for i, e in enumerate(keep, 1):
            e["step"] = i
    out_edges = []
    for e in keep:
        ports = sorted(e["ports"].items(), key=lambda x: -x[1])
        out_edges.append({**{k: v for k, v in e.items() if k not in ("ports", "port_count")},
                          "ports": [[p, n] for p, n in ports[:5]],
                          "ports_more": max(0, max(e.get("port_count", 0), len(ports)) - min(5, len(ports)))})
    names = {}
    for e in out_edges:
        for side, role in ((e["from"], "out"), (e["to"], "in")):
            nd = names.setdefault(side, {"id": side, "label": side, "in": 0, "out": 0, "blocked": 0})
            nd[role] += e["count"]
            nd["blocked"] += e.get("blocked", 0)
    for nd in names.values():
        if internal is not None:
            try:
                ext = internal(nd["id"])
                nd["zone"] = "external" if ext is True else ("internal" if ext is False else "")
            except Exception:  # noqa: BLE001 - an address that cannot be judged has no zone
                nd["zone"] = ""
        if focus and nd["id"] == focus:
            nd["focus"] = True
    return {"nodes": list(names.values()), "edges": out_edges, "edges_total": len(allv),
            "truncated": len(allv) > len(out_edges)}


def _ts(v) -> str:
    """min/max of a date come back as epoch ms or as text."""
    s = str(v if v is not None else "")
    if re.fullmatch(r"\d{11,}(\.\d+)?", s):
        return datetime.fromtimestamp(float(s) / 1000, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    return s if s not in ("0", "0.0") else ""


NET_HOPS_MAX = 6          # how far a chain is followed from the address asked about
NET_HOP_FANOUT = 8        # per hop, only the busiest reached addresses are followed
NET_HABIT_DAYS = 7        # a connection a host already made in the days before it was reached is its normal traffic, not a hop


def reached(rows: list, refused: dict, sources: set, since: dict) -> dict:
    """Addresses the `sources` got into: a pair with at least one connection that was neither blocked nor a failed
    login, seen at or after the source itself was reached (`since`, ISO text; '' = from the start). Returns
    {address: first time it was reached}, the busiest NET_HOP_FANOUT."""
    got = {}
    for r in rows:
        if len(r) < 6:
            continue
        s, d = str(r[0]), str(r[1])
        if s not in sources or not d or d in sources or "(Empty Value)" in (s, d):
            continue
        n = int(float(r[2] or 0))
        if n - refused.get((s, d), 0) <= 0:
            continue
        first, last = _ts(r[4]), _ts(r[5])
        if since.get(s) and last and last < since[s]:
            continue                       # only traffic after the source itself was reached
        t = max(first, since.get(s) or "") if first else (since.get(s) or "")
        if d not in got or (t and t < got[d][1]):
            got[d] = (n, t)
    best = sorted(got.items(), key=lambda kv: -kv[1][0])[:NET_HOP_FANOUT]
    return {a: t for a, (n, t) in best}


def refused_query(major: int) -> str:
    """Refused = blocked by a firewall, or a failed login (a spray shows where it failed and where it got in)."""
    words = ' OR '.join(w for b in BLOCK_WORDS for w in (b, b.capitalize(), b.upper()))
    if major >= 5:
        return 'event.outcome:failure OR event.action:(%s)' % words
    return ('data.action:(%s) OR data.alert.action:blocked OR rule.groups:(authentication_failed OR authentication_failures OR '
            'jt_auth_failure OR invalid_login)' % words)


def _is_ip(v) -> bool:
    try:
        ipaddress.ip_address(str(v))
        return True
    except ValueError:
        return False


def _side(field: str, values, have: dict) -> dict | None:
    """field is one of values, or None when it cannot be (a host name in an address field)."""
    vals = [v for v in values if have.get(field, {}).get('type') != 'ip' or _is_ip(v)]
    return {'terms': {field: vals}} if vals else None


def _any(clauses) -> dict:
    got = [c for c in clauses if c]
    return {'bool': {'should': got, 'minimum_should_match': 1}} if got else {'match_none': {}}


class _Net:
    """The connections of one index: every layout read in one search, hosts under one name."""

    def __init__(self, index, tf, major, agents):
        self.index, self.tf, self.major = index, tf, major
        self.have = _have(index)
        self.agents = agents                                    # name -> address
        self.names = {ip: n for n, ip in agents.items()}        # address -> name
        self.layouts = [x for x in (NET_5 if major >= 5 else NET_4)
                        if self.have.get(x[1], {}).get('agg') and self.have.get(x[2], {}).get('agg')]
        self.used = {}

    def _spell(self, addrs) -> list:
        """An address and the agent that has it are the same box."""
        out = []
        for a in addrs:
            out += [x for x in (a, self.agents.get(a), self.names.get(a)) if x and x not in out]
        return out

    def _node(self, v) -> str:
        v = str(v)
        v = v[7:] if v.lower().startswith('::ffff:') and '.' in v else v
        return self.agents.get(v, v)

    def node_query(self, v) -> str:
        """A Lucene query for the records of one box, whichever field names it."""
        fields = dict.fromkeys(f for x in self.layouts if x[0] in self.used for f in (x[1], x[2]))
        return ' OR '.join('%s:%s' % (f, _q(a)) for f in fields for a in self._spell([v])
                           if self.have[f].get('type') != 'ip' or _is_ip(a))

    def read(self, q, frm, to, focus=None, sources=None, ports=True) -> tuple:
        """(rows, refused, port rows) for build_network, between the addresses asked about."""
        aggs = {}
        for name, sf, df, pf in self.layouts:
            must = [{'exists': {'field': sf}}, {'exists': {'field': df}}]
            if focus:
                who = self._spell([focus])
                must.append(_any([_side(sf, who, self.have), _side(df, who, self.have)]))
            if sources:
                must.append(_any([_side(sf, self._spell(sources), self.have)]))
            no = []
            if not pf:             # a record that names both ends is counted by its own layout
                no = [{'exists': {'field': x[2]}} for x in self.layouts if x[3] and x[1] == sf]
            inner = {'first': {'min': {'field': self.tf}}, 'last': {'max': {'field': self.tf}},
                     'refused': {'filter': ai_tools._qs(refused_query(self.major))}}
            if pf in self.have and ports and self.have[pf]['agg']:
                inner['port_n'] = {'cardinality': {'field': pf}}
                inner['port'] = {'terms': {'field': pf, 'size': NET_ROWS[2]}}
            aggs[name] = {'filter': {'bool': {'filter': must, 'must_not': no}}, 'aggs': {'s': {
                'terms': {'field': sf, 'size': NET_ROWS[0]}, 'aggs': {'d': {
                    'terms': {'field': df, 'size': NET_ROWS[1]}, 'aggs': inner}}}}}
        if not aggs:
            return [], {}, []
        d = _search(self.index, {'size': 0, 'query': ai_tools.build_query(q, frm, to, self.tf), 'aggs': aggs})
        rows, refused, port_rows = [], {}, []
        for name, _sf, _df, _pf in self.layouts:
            a = (d.get('aggregations') or {}).get(name) or {}
            for s in ai_tools._buckets(a.get('s')):
                for t in ai_tools._buckets(s.get('d')):
                    pair = (self._node(s.get('key')), self._node(t.get('key')))
                    if pair[0] == pair[1] or pair[0] in ('127.0.0.1', '::1', '-', '0.0.0.0', ''):
                        continue
                    n = int(t.get('doc_count') or 0)
                    self.used[name] = self.used.get(name, 0) + n
                    rows.append([*pair, n, (t.get('port_n') or {}).get('value') or 0,
                                 (t.get('first') or {}).get('value'), (t.get('last') or {}).get('value')])
                    if (t.get('refused') or {}).get('doc_count'):
                        refused[pair] = refused.get(pair, 0) + int(t['refused']['doc_count'])
                    port_rows += [[*pair, p.get('key'), p.get('doc_count')] for p in ai_tools._buckets(t.get('port'))]
        return merge_rows(rows), refused, port_rows


def merge_rows(rows: list) -> list:
    """One row per pair: a connection can be in the logs of the firewall, of Suricata and of the host."""
    out = {}
    for s, d, n, ports, first, last in rows:
        first, last = _ts(first), _ts(last)
        e = out.setdefault((s, d), [s, d, 0, 0, first, last])
        e[2] += n
        e[3] = max(e[3], int(ports or 0))
        e[4] = min(x for x in (e[4], first) if x) if (e[4] or first) else ''
        e[5] = max(e[5], last)
    return list(out.values())


def network_graph(args, ctx, notes) -> dict:
    """The network_graph tool."""
    from . import ai_known
    frm, to = ai_tools.time_range(args, ctx, notes)
    q0 = ai_tools.clean_query(args.get('query'), ai_tools.ALERTS, notes)
    index, tf, q, major = _where(ctx, q0, frm, to)
    net = _Net(index, tf, major, _agents(ctx))
    focus = str(args.get('ip') or '').strip()[:100]
    focus = net._node(focus) if focus else ''
    base = {'query': q, 'index': index, 'timerange': {'from': ai_tools.iso(frm), 'to': ai_tools.iso(to)}}
    rows, blocked, port_rows = net.read(q, frm, to, focus=focus)

    def external(v) -> bool:
        if not _is_ip(v) or v in net.names or ai_known.is_own(v, ctx.settings):
            return False
        return ipaddress.ip_address(v).is_global

    # follow the chain: what the addresses the focus got into did afterwards. A hop is followed only through a
    # connection that was neither blocked nor a failed login, and only when it is NEW: a host's own backups,
    # name lookups and browsing (seen before it was reached, up to NET_HABIT_DAYS back) are its normal traffic.
    # Later hops follow every connection; the query narrows only the address's own ones.
    chain = []
    if focus and rows:
        seen = {(r[0], r[1]) for r in rows}
        since, visited = {focus: ''}, {focus}
        frontier = reached(rows, blocked, {focus}, since)
        hop = 0
        for hop in range(1, NET_HOPS_MAX):
            new = {a: t for a, t in frontier.items() if a not in visited and not external(a)}
            if not new:
                break
            visited |= set(new)
            since.update(new)
            chain.append({'hop': hop, 'reached': sorted(net.names.get(a, a) for a in new)})
            try:
                hrows, hrefused, hports = net.read('*', frm, to, sources=sorted(new))
                habit = set()
                starts = [t for t in new.values() if t]
                if starts and hrows:
                    end = datetime.fromisoformat(max(starts).replace('Z', '+00:00'))
                    before, _, _ = net.read('*', end - timedelta(days=NET_HABIT_DAYS), end, sources=sorted(new), ports=False)
                    habit = {(r[0], r[1]) for r in before if r[4] and new.get(r[0]) and r[4] < new[r[0]]}
            except (ai_tools.ToolError, ai_indexer.IndexerError) as e:
                notes.append('the chain stops at hop %d: %s' % (hop, str(e)[:150]))
                break
            hrows = [r for r in hrows if r[0] in new and (r[0], r[1]) not in seen and (r[0], r[1]) not in habit
                     and not (since.get(r[0]) and r[4] and r[4] < since[r[0]])]
            pairs = {(r[0], r[1]) for r in hrows}
            seen |= pairs
            rows += hrows
            port_rows += [p for p in hports if (p[0], p[1]) in pairs]
            blocked.update({k: n for k, n in hrefused.items() if k in pairs})
            frontier = reached(hrows, hrefused, set(new), since)
    ordered = str(args.get('ordered')).lower() in ('true', '1', 'yes')
    g = build_network(rows, blocked, focus, ordered, external, port_rows)
    base['layout'] = ', '.join(sorted(net.used, key=lambda k: -net.used[k]))
    base['count'] = sum(int(r[2]) for r in rows)
    only_alerts = major < 5 and index != ARCHIVES
    if not g['edges']:
        # nothing is drawn on the page: the model must not describe a graph "above"
        base['query'] = q
        return dict(base, graph=None, connections=0, connections_total=0,
                    note='No connections between two addresses were found for this query in this time range, so no graph is '
                         'drawn; say so, and do not refer to a graph.')
    for n in g['nodes']:
        if n['id'] in net.names:
            n['label'] = net.names[n['id']]
            n['address'] = n['id']
        n['q'] = net.node_query(n['id'])
    show = {n['id']: ('%s (%s)' % (n['label'], n['id']) if n.get('address') else n['id']) for n in g['nodes']}
    busiest = [{'from': show[e['from']], 'to': show[e['to']], 'count': e['count'], 'ports': e['ports'][:3],
                'other_ports': e.get('ports_more', 0), 'refused': e.get('blocked', 0), 'first': e['first'], 'last': e['last'],
                **({'step': e['step']} if e.get('step') else {})} for e in g['edges'][:15]]
    return dict(base, graph={'kind': 'network', 'nodes': g['nodes'], 'edges': g['edges'], 'ordered': ordered,
                             'focus': focus,
                             'truncated': g['truncated']},
                connections=len(g['edges']), connections_total=g['edges_total'], busiest=busiest,
                **({'chain': chain} if chain else {}),
                note='jt-wazuh-mgr draws this graph on the page from the counts of the indexer; describe what it shows, do not '
                     'redraw it. Counts are log records, not single connections.'
                     + (' Only traffic that raised an alert is known here, not every connection.' if only_alerts else '')
                     + (' Edges are numbered by first seen.' if ordered else '')
                     + (' The chain was followed from %s: `chain` lists, hop by hop, the hosts it got into (only through '
                        'connections that were neither blocked nor failed logins, and only NEW connections after they were '
                        'reached, not the ones they already made before); red lines were blocked or failed logins; describe the '
                        'path in that order.' % focus if chain else '')
                     + (' Only the busiest %d of %d connections are drawn.' % (len(g['edges']), g['edges_total'])
                        if g['truncated'] else ''))
