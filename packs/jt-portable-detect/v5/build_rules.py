#!/usr/bin/env python3
"""Generate rules/jt-portable-detect.yml (Sigma, Wazuh 5.x beta) from readable patterns.

    python3 packs/jt-portable-detect/v5/build_rules.py

Why a generator: the 4.x pack is a rule TREE (if_sid parents, siblings tried in level order, the
first match wins, level 0 children silence their parent). 5.x Sigma rules are independent, so each
4.x outcome becomes one Sigma rule whose condition is "the path to that node in the 4.x tree": its
own condition, NOT the earlier siblings', NOT its children's. Written by hand, a change in one
location rule would have to be copied into thirty conditions; here the tree is declared once (TREE
below) and the conditions are derived. One event therefore gives at most one finding, as in 4.x.

Facts of the 5.0 GA Sigma engine this relies on (tested on the GA test machine, see PORTING.md):
- matching is case sensitive; |re works and is a Lucene regular expression: no (?i), no lookahead,
  no backslash escapes OUTSIDE a character class (a literal backslash is [\\\\], a dot [.]), ^ and $
  only at the very start and end, a top-level alternation must be inside a group. Windows paths are
  case insensitive, so every letter of a Windows pattern becomes a class ([uU][sS]...).
- a negated selection on a field the event does not have never matches: NOT on an optional field is
  written (field is null OR NOT selection).
- negation is pushed down to the selections (negation normal form): a negated group that itself
  contains a negation never matches on GA.
"""

import json
import os
import re
import xml.etree.ElementTree as ET

import yaml

HERE = os.path.dirname(os.path.abspath(__file__))
PACK = 'jt-portable-detect'
X4 = os.path.join(HERE, '..', 'rules')
LISTS = os.path.join(HERE, '..', 'lists')

# ── regex helpers (Lucene dialect, see the docstring) ─────────────────────────────────────────
BS = '[\\\\]'          # one literal backslash
NB = '[^\\\\]'         # any character but a backslash
SPECIAL = set('.$()[{}+*?|"@#&~<>/-=:,;\'!%')   # never ] ^ in a literal


def lit(text, ci=True):
    """A literal (path, name) as a regex fragment; letters case insensitive for Windows."""
    out = []
    for ch in text:
        if ch == '\\':
            out.append(BS)
        elif ci and ch.isalpha() and ch.lower() != ch.upper():
            out.append('[%s%s]' % (ch.lower(), ch.upper()))
        elif ch in SPECIAL:
            out.append('[%s]' % ch)
        else:
            out.append(ch)
    return ''.join(out)


def alt(*parts):
    return '(' + '|'.join(parts) + ')'


def lits(*names, ci=True):
    return alt(*[lit(n, ci) for n in names])


DRIVE = '[a-zA-Z]:'
EXEXT = lits('exe', 'com', 'dll', 'vbs', 'js', 'bat', 'cmd', 'pif', 'wsh', 'ps1', 'msi', 'vbe')
EXEXT_LNK = lits('exe', 'com', 'dll', 'vbs', 'js', 'bat', 'cmd', 'pif', 'wsh', 'ps1', 'lnk', 'msi', 'vbe')   # 92203 / 92207 / 92217

# ── boolean expressions over named selections ─────────────────────────────────────────────────
SEL = {}        # name -> {field[|modifier]: value or list}
NULLABLE = {}   # name -> name of the "field is absent" selection, for selections on optional fields


MAX_RX = 900     # GA refuses a regular expression longer than 1000 characters


def _groups(r):
    """(start, end, [alternative spans]) of every parenthesised group, classes skipped."""
    out, stack, i = [], [], 0
    while i < len(r):
        c = r[i]
        if c == '[':
            i = r.index(']', i + 2 if r[i + 1:i + 2] in (']', '^') else i + 1)
        elif c == '(':
            stack.append((i, [i + 1]))
        elif c == '|' and stack:
            stack[-1][1].append(i + 1)
        elif c == ')':
            start, alts = stack.pop()
            out.append((start, i, alts))
        i += 1
    return out


def split_rx(r):
    """A regex longer than MAX_RX as several shorter ones (their OR), split on its widest alternation."""
    if len(r) <= MAX_RX:
        return [r]
    cand = [g for g in _groups(r) if len(g[2]) > 1 and r[g[1] + 1:g[1] + 2] not in ('?', '*', '+', '{')]
    start, end, alts = max(cand, key=lambda g: g[1] - g[0])
    pieces = [r[a:b - 1] for a, b in zip(alts, alts[1:] + [end + 1])]
    pre, post = r[:start], r[end + 1:]
    room = MAX_RX - len(pre) - len(post) - 2
    chunks, cur = [], []
    for p in pieces:
        if cur and len('|'.join(cur + [p])) > room:
            chunks.append(cur)
            cur = []
        cur.append(p)
    chunks.append(cur)
    out = []
    for ch in chunks:
        out.extend(split_rx(pre + '(' + '|'.join(ch) + ')' + post))
    return out


def sel(name, spec, nullable=None):
    for k, v in list(spec.items()):
        if k.endswith('|re'):
            vs = [x for r in (v if isinstance(v, list) else [v]) for x in split_rx(r)]
            spec[k] = vs if len(vs) > 1 else vs[0]
    SEL[name] = spec
    if nullable:
        SEL[name + '_null'] = {nullable: None}
        NULLABLE[name] = name + '_null'
    return ('s', name)


def S(name):
    return ('s', name)


def AND(*xs):
    xs = [x for x in xs if x is not None]
    return xs[0] if len(xs) == 1 else ('and', xs)


def OR(*xs):
    xs = [x for x in xs if x is not None]
    return xs[0] if len(xs) == 1 else ('or', xs)


def NOT(x):
    return ('not', x)


def nnf(x, neg=False):
    t = x[0]
    if t == 's':
        if not neg:
            return x
        n = NULLABLE.get(x[1])
        return ('or', [('s', n), ('not', x)]) if n else ('not', x)
    if t == 'not':
        return nnf(x[1], not neg)
    kids = [nnf(k, neg) for k in x[1]]
    op = t if not neg else ('or' if t == 'and' else 'and')
    flat = []
    for k in kids:
        flat.extend(k[1] if k[0] == op else [k])
    return (op, flat)


MERGED = {}


def _merged(names_):
    """One selection holding the values of several single-field selections on the same field."""
    key = tuple(sorted(names_))
    if key not in MERGED:
        f = next(iter(SEL[key[0]]))
        vals = []
        for n in key:
            v = SEL[n][f]
            for x in (v if isinstance(v, list) else [v]):
                if x not in vals:
                    vals.append(x)
        MERGED[key] = 'm_' + key[0]
        k = 2
        while MERGED[key] in SEL and SEL[MERGED[key]] != {f: vals}:
            MERGED[key] = 'm_%s_%d' % (key[0], k)
            k += 1
        SEL[MERGED[key]] = {f: vals}
    return MERGED[key]


def _t(x):
    return x if x[0] in ('s', 'not') else (x[0], tuple(_t(k) for k in x[1]))


def factor(x):
    """OR(AND(c, a), AND(c, b)) -> AND(c, OR(a, b)), recursively, and duplicate terms removed."""
    x = _t(x)
    if x[0] in ('s', 'not'):
        return x
    kids = []
    for k in (factor(k) for k in x[1]):
        if k not in kids:
            kids.append(k)
    if len(kids) == 1:
        return kids[0]
    if x[0] == 'or':
        sets = [list(k[1]) if k[0] == 'and' else [k] for k in kids]
        common = [t for t in sets[0] if all(t in s_ for s_ in sets[1:])]
        if common:
            rest = []
            for s_ in sets:
                r = [t for t in s_ if t not in common]
                if not r:          # one branch is just the common part: the OR is true whenever it is
                    return factor(('and', tuple(common)))
                rest.append(r[0] if len(r) == 1 else ('and', tuple(r)))
            return factor(('and', tuple(common) + (('or', tuple(rest)),)))
    return (x[0], tuple(kids))


def merge(x):
    """Shorten a condition (GA allows 4096 characters): in an AND, "not a and not b" on the same single
    field become one "not m"; in an OR, "a or b" on the same field become "m"."""
    if x[0] in ('s', 'not'):
        return x
    kids = [merge(k) for k in x[1]]
    want = 'not' if x[0] == 'and' else 's'
    groups, rest = {}, []
    for k in kids:
        n = k[1][1] if k[0] == 'not' else k[1] if k[0] == 's' else None
        if k[0] == want and n and len(SEL[n]) == 1 and n not in NULLABLE and SEL[n][next(iter(SEL[n]))] is not None:
            groups.setdefault(next(iter(SEL[n])), []).append(n)
        else:
            rest.append(k)
    for f, ns in groups.items():
        sk = ('s', ns[0] if len(ns) == 1 else _merged(ns))
        rest.append(('not', sk) if want == 'not' else sk)
    return rest[0] if len(rest) == 1 else (x[0], rest)


def render(x, top=True):
    t = x[0]
    if t == 's':
        return x[1]
    if t == 'not':
        return 'not ' + x[1][1]
    s = (' %s ' % t).join(render(k, False) for k in x[1])
    return s if top else '(' + s + ')'


def names(x, acc):
    if x[0] == 's':
        acc.add(x[1])
    elif x[0] == 'not':
        names(x[1], acc)
    else:
        for k in x[1]:
            names(k, acc)
    return acc


# ── 4.x metadata (levels, descriptions, MITRE) read from the 4.x rule files ──────────────────
X4RULES = {}
for fn in sorted(os.listdir(X4)):
    root = ET.fromstring('<r>%s</r>' % re.sub(r'<\?xml[^>]*>', '', open(os.path.join(X4, fn), encoding='utf-8').read()))
    for r in root.iter('rule'):
        X4RULES[r.get('id')] = {'level': int(r.get('level')), 'desc': (r.findtext('description') or '').strip(),
                                'mitre': [m.text.strip() for m in r.iter('id')]}

MITRE = {
    'T1204': 'User Execution', 'T1204.002': 'Malicious File', 'T1105': 'Ingress Tool Transfer',
    'T1572': 'Protocol Tunneling', 'T1547': 'Boot or Logon Autostart Execution',
    'T1547.001': 'Registry Run Keys / Startup Folder', 'T1218': 'System Binary Proxy Execution',
    'T1218.011': 'Rundll32', 'T1218.010': 'Regsvr32', 'T1091': 'Replication Through Removable Media',
    'T1036': 'Masquerading', 'T1036.005': 'Match Legitimate Resource Name or Location',
    'T1036.008': 'Masquerade File Type', 'T1036.007': 'Double File Extension',
    'T1036.003': 'Rename Legitimate Utilities', 'T1564': 'Hide Artifacts', 'T1564.001': 'Hidden Files and Directories',
    'T1219': 'Remote Access Tools', 'T1203': 'Exploitation for Client Execution', 'T1090': 'Proxy',
    'T1059': 'Command and Scripting Interpreter', 'T1059.004': 'Unix Shell', 'T1570': 'Lateral Tool Transfer',
    'T1567': 'Exfiltration Over Web Service', 'T1567.002': 'Exfiltration to Cloud Storage', 'T1566': 'Phishing',
    'T1566.001': 'Spearphishing Attachment', 'T1565': 'Data Manipulation', 'T1565.001': 'Stored Data Manipulation',
    'T1562': 'Impair Defenses', 'T1562.001': 'Disable or Modify Tools', 'T1553': 'Subvert Trust Controls',
    'T1553.005': 'Mark-of-the-Web Bypass', 'T1222': 'File and Directory Permissions Modification',
    'T1222.002': 'Linux and Mac File and Directory Permissions Modification', 'T1087': 'Account Discovery',
    'T1087.002': 'Domain Account', 'T1046': 'Network Service Discovery', 'T1021': 'Remote Services',
    'T1021.002': 'SMB/Windows Admin Shares'}
TACTIC_OF = {'T1204': ['TA0002'], 'T1105': ['TA0011'], 'T1572': ['TA0011'], 'T1547': ['TA0003', 'TA0004'],
             'T1218': ['TA0005'], 'T1091': ['TA0001', 'TA0008'], 'T1036': ['TA0005'], 'T1564': ['TA0005'],
             'T1219': ['TA0011'], 'T1203': ['TA0002'], 'T1090': ['TA0011'], 'T1059': ['TA0002'],
             'T1570': ['TA0008'], 'T1567': ['TA0010'], 'T1566': ['TA0001'], 'T1565': ['TA0040'],
             'T1562': ['TA0005'], 'T1553': ['TA0005'], 'T1222': ['TA0005'], 'T1087': ['TA0007'],
             'T1046': ['TA0007'], 'T1021': ['TA0008']}
TACTIC = {'TA0001': 'Initial Access', 'TA0002': 'Execution', 'TA0003': 'Persistence',
          'TA0004': 'Privilege Escalation', 'TA0005': 'Defense Evasion', 'TA0007': 'Discovery',
          'TA0008': 'Lateral Movement', 'TA0010': 'Exfiltration', 'TA0011': 'Command and Control',
          'TA0040': 'Impact'}


def mitre_block(ids):
    if not ids:
        return None
    tech, sub, tac = [], [], []
    for i in ids:
        base = i.split('.')[0]
        if base not in tech:
            tech.append(base)
        if '.' in i and i not in sub:
            sub.append(i)
        for t in TACTIC_OF[base]:
            if t not in tac:
                tac.append(t)
    out = {'tactic': {'id': tac, 'name': [TACTIC[t] for t in tac]},
           'technique': {'id': tech, 'name': [MITRE[t] for t in tech]}}
    if sub:
        out['subtechnique'] = {'id': sub, 'name': [MITRE[s] for s in sub]}
    return out


FIELD_FOR = {'win.eventdata.image': 'process.executable', 'win.eventdata.user': 'user.name',
             'win.eventdata.hashes': 'process.hash.sha256', 'win.eventdata.parentImage': 'process.parent.executable',
             'win.eventdata.commandLine': 'process.command_line', 'win.eventdata.product': 'process.pe.product',
             'win.eventdata.description': 'process.pe.description', 'win.eventdata.originalFileName': 'process.pe.original_file_name',
             'win.eventdata.targetFilename': 'file.path', 'win.eventdata.contents': 'event.reason',
             'win.eventdata.queryName': 'dns.question.name', 'win.eventdata.iD': 'rule.id', 'win.eventdata.path': 'file.path',
             'win.eventdata.data': 'message', 'file': 'file.path', 'perm': 'file.mode', 'uname': 'file.owner',
             'size': 'file.size', 'process_name': 'process.executable', 'audit.file.name': 'process.command_line',
             'audit.exe': 'process.executable', 'audit.uid': 'user.id', 'audit.execve.a0': 'process.args',
             'audit.execve.a1': 'process.command_line'}


def title_of(rid, override=None):
    d = override or X4RULES[rid]['desc']
    d = re.sub(r'\$\(([^)]+)\)', lambda m: '{{%s}}' % FIELD_FOR.get(m.group(1), m.group(1)), d)
    d = re.sub(r'\s*\{\{win\.ruleAndFileData\.[^}]+\}\}', '', d)
    return d


# ── the 4.x tree ──────────────────────────────────────────────────────────────────────────────
WIN = sel('win', {'wazuh.integration.name': 'windows'})
FIM = sel('fim', {'wazuh.integration.name': 'wazuh-fim'})
AUD = sel('aud', {'wazuh.integration.name': 'auditd', 'event.code': 'SYSCALL'})
WD = sel('wd', {'wazuh.integration.name': PACK, 'event.dataset': 'jt-portable-detect.watchdog'})


def img(name, *rx):
    return sel(name, {'process.executable|re': list(rx) if len(rx) > 1 else rx[0]})


def tgt(name, *rx):
    return sel(name, {'file.path|re': list(rx) if len(rx) > 1 else rx[0]})


U = DRIVE + BS + lit('Users') + BS                       # X:\Users\
UP = U + NB + '+' + BS                                   # X:\Users\<user>\
WINDIR = DRIVE + BS + lit('Windows') + BS
TEMP = UP + lit('AppData\\Local\\Temp') + BS
ARCHIVE_DIRS = alt(lit('Rar$') + '[a-zA-Z]{2}[a-z]{0,3}[0-9.]+', lit('7z') + '[a-zA-Z0-9]{3,}',
                   lit('Temp') + '[0-9]+_' + NB + '+' + lit('.zip'), lit('wz') + '[0-9a-fA-F]{3,}')
GUID = '[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}'
WRITABLE_WIN = alt(lit('Tasks'), lit('tracing'), lit('Registration\\CRMLog'),
                   alt(lit('System32'), lit('SysWOW64')) + BS + alt(lit('Tasks') + '(' + lit('_Migrated') + ')?', lit('FxsTmp'),
                                                                     lit('com\\dmp'), lit('Microsoft\\Crypto\\RSA\\MachineKeys'),
                                                                     lit('spool') + BS + lits('drivers\\color', 'PRINTERS', 'SERVERS')))

# Sysmon event 1 (4.x 61603 and the level 0 built-in siblings 92025 / 92028 / 92042 / 92069, which do not exist on 5.x)
S1 = AND(WIN, sel('s1', {'event.code': '1', 'event.dataset': 'sysmon'}))
c906100 = img('img_userdir', '^' + U + lit('Public') + BS, '^' + UP + '(' + lit('OneDrive') + NB + '*' + BS + ')?' + lits('Downloads', 'Desktop', 'Documents') + BS,
              '^' + UP + NB + '+$')
c906101 = img('img_drive_ez', '^[e-zE-Z]:' + BS)
c906102 = AND(img('img_usertemp', '^' + TEMP), NOT(img('img_archive', '^' + TEMP + ARCHIVE_DIRS + BS)))
c906170 = S('img_archive')
c906103 = img('img_unc', '^' + BS + '+' + NB + '+' + BS + '+' + NB + '+' + BS)
c906104 = img('img_wintemp', '^' + WINDIR + '(' + lit('System') + ')?' + lit('Temp') + BS)
c906105 = img('img_programdata', '^' + DRIVE + BS + lit('ProgramData') + BS)
c906106 = sel('parent_explorer', {'process.parent.executable|re': BS + lit('explorer.exe') + '$'})
c906107 = img('img_winget', '^' + TEMP + lit('WinGet') + BS)
c906108 = img('img_dism', BS + lit('AppData\\Local\\Temp') + BS + GUID + BS + lit('DismHost.exe') + '$')
c906109 = img('img_browser_unpack', '^' + WINDIR + '(' + lit('System') + ')?' + lit('Temp') + BS +
              lits('GoogleUpdater', 'msedge', 'MicrosoftEdgeUpdate', 'chrome') + '_[a-zA-Z0-9_]*' + lit('Unpacker_BeginUnzipping') + '[0-9]+_[0-9]+' + BS)
c906168 = AND(img('img_defender_stage', '^' + WINDIR + '(' + lit('System') + ')?' + lit('Temp') + BS + GUID + '(' + lit('MpCommU') + ')?' + BS +
                  lits('MpSigStub', 'MpRecovery', 'mpam-d', 'mpam-fe', 'mpam-fex64', 'mpas-d', 'mpas-fe', 'mpav-d', 'mpav-fe') + lit('.exe') + '$'),
              sel('integrity_system', {'event.reason|startswith': 'IntegrityLevel=System '}))
c906173 = img('img_wix', '^' + WINDIR + lit('Temp') + BS + '[{]' + '[-0-9a-fA-F]{36}' + '[}]' + BS + '[.]' + lits('cr', 'be') + BS + NB + '+' + lit('.exe') + '$')
c906174 = img('img_win_writable', '^' + WINDIR + WRITABLE_WIN + BS)
ROOT_SKIP = [lit(x) for x in ('Windows', 'Program Files', 'Program Files (x86)', 'ProgramData', 'Users', '$Recycle.Bin',
                              'RECYCLER.BIN', 'RECYCLERS.BIN', 'PerfLogs', 'System Volume Information', 'Recovery',
                              '$WinREAgent', '$Windows.~BT', '$Windows.~WS', 'Windows.old', '$SysReset',
                              '$GetCurrent', 'Config.Msi')]
c906177 = AND(img('img_rootdir', '^[cdCD]:' + BS + NB + '+' + BS, '^[cdCD]:' + BS + NB + '+$'),
              NOT(img('img_rootdir_known', '^[cdCD]:' + BS + alt(*ROOT_SKIP) + BS)))
c906178 = img('img_recycle', '^' + DRIVE + BS + alt(lit('$Recycle.Bin'), lit('RECYCLER') + '[sS]?' + lit('.BIN')) + BS)
c906157 = img('img_outlook', '^' + UP + lit('AppData\\Local\\Microsoft\\Windows') + BS +
              lits('INetCache', 'Temporary Internet Files') + BS + lit('Content.Outlook') + BS)
c906158 = img('img_win_noprog', '^' + DRIVE + BS + alt(lit('PerfLogs'), lit('Windows') + BS + lits(
    'addins', 'AppReadiness', 'Cursors', 'debug', 'Fonts', 'Help', 'L2Schemas', 'Media', 'Offline Web Pages', 'PLA',
    'Prefetch', 'repair', 'schemas', 'security')) + BS)
c906185 = AND(sel('parent_winrar', {'process.parent.executable|re': BS + lit('WinRAR.exe') + '$'}),
              sel('cmd_rar_space_ext', {'process.command_line|re': BS + lit('AppData\\Local\\Temp') + BS + lit('Rar$') + '[a-zA-Z]{2}' + NB + '*' + BS +
                                        '.*[.][a-zA-Z0-9]{1,5} [.][a-zA-Z0-9]{1,4}'}))
c906169 = img('img_defender_platform', '^' + DRIVE + BS + lit('ProgramData\\Microsoft\\Windows Defender\\Platform') + BS + '[-0-9.]+' + BS + NB + '+' + lit('.exe') + '$')
# 906171: a folder of its own in the profile; the 4.x lookaheads become NOT selections
c906171 = AND(img('img_profile_sub', '^' + UP + NB + '+' + BS),
              NOT(img('img_profile_known', '^' + U + lit('Public') + BS,
                      '^' + UP + alt(lit('AppData'), lit('OneDrive') + NB + '*', lit('Downloads'), lit('Desktop'), lit('Documents')) + BS,
                      '^' + UP + '[.]')))
c906172 = img('img_build_out', BS + alt(lit('target') + BS + lits('debug', 'release'), lit('bin') + BS + lits('Debug', 'Release'),
                                         lit('obj') + BS + lits('Debug', 'Release'), lit('node_modules'),
                                         '([.])?' + lit('venv\\Scripts')) + BS)
RAT_PRODUCTS = ['AnyDesk', 'TeamViewer', 'RustDesk', 'ScreenConnect', 'Splashtop', 'NetSupport', 'UltraViewer', 'Supremo',
                'Ammyy', 'Radmin', 'Remote Utilities', 'DWAgent', 'MeshCentral', 'Mesh Agent', 'Tactical RMM', 'RemotePC',
                'Zoho Assist', 'LogMeIn', 'Atera', 'Chrome Remote Desktop', 'Parsec', 'Alpemix', 'Aspia', 'RemSupp', 'Getscreen.me']
WB = '([^a-zA-Z0-9_].*)?'        # 4.x \b ... \b around a name: start or a non-word character before, the same after
c906175 = sel('product_rat', {'process.pe.product|re': ['^(.*[^a-zA-Z0-9_])?' + lits(*RAT_PRODUCTS) + '([^a-zA-Z0-9_].*)?$']},
              nullable='process.pe.product')
TUNNEL_IMG = [BS + lits('ngrok', 'frpc', 'frps', 'chisel', 'plink', 'bore', 'localtonet', 'zrok', 'tor', 'devtunnel', 'code-tunnel') + lit('.exe') + '$',
              BS + alt(lit('cloudflared') + NB + '*', lit('ligolo') + NB + '*') + lit('.exe') + '$',
              BS + lit('Tor Browser') + BS]
c906176 = img('img_tunnel', *TUNNEL_IMG)
RMM = ['action1_agent', 'action1_remote', 'action1_connector', 'aeroadmin', 'awesun', 'basupapp', 'basupsrvc', 'dwrcs', 'dwrcst',
       'fleetdeck_agent_svc', 'getscreen', 'iperiusremote', 'isllight', 'isllightclient', 'level-windows-amd64',
       'level-remote-control-ffmpeg', 'lmnoipserver', 'romserver', 'romviewer', 'romfusclient', 'ltsvc', 'lttray', 'ninjarmm-cli',
       'orayremoteservice', 'orayremoteshell', 'pcmonitorsrv', 'pcmonitormanager', 'remotely_agent', 'remotely_desktop', 'rport',
       'simplegatewayservice', 'simplehelpcustomer', 'syncro.app.runner', 'todesk', 'todesk_service', 'tvnserver', 'vncserver', 'winvnc']
RMM_PREFIX = ['aweray_remote', 'basupapp', 'basupsrvc', 'bomgar-scc', 'bomgar-pac', 'fixmeitclient', 'gotohttp', 'gotoresolve',
              'hoptodesk', 'mikogo', 'ninjarmmagent', 'nomachine', 'showmypc', 'sunlogin', 'syncrolive.agent']
c906179 = AND(img('img_rmm', BS + lits(*RMM) + lit('.exe') + '$', BS + lits(*RMM_PREFIX) + NB + '*' + lit('.exe') + '$',
                  BS + lit('winvnc') + '[0-9]' + lit('.exe') + '$'),
              NOT(img('img_rmm_vendor', BS + lit('ProgramData') + BS + alt(lit('NinjaRMMAgent'), lit('bomgar-') + lits('scc', 'pac') + '-' + NB + '*',
                                                                           lit('JWrapper-Remote ') + lits('Access', 'Support')) + BS)))
SP = '[ \t]'
NSP = '[^ \t]'
c906152 = AND(sel('cmd_tunnel', {'process.command_line|re': [
    SP + lits('tcp', 'tls') + SP + '+[0-9]{2,5}([^a-zA-Z0-9_].*)?$',
    SP + '(' + lit('config') + SP + '+' + lit('add-') + ')?' + lit('authtoken') + SP,
    SP + lit('start') + SP + '+' + lit('--all') + '([^a-zA-Z0-9_].*)?$',
    SP + lit('tunnel') + SP + '+(' + lit('run') + SP + '+)?' + lit('--') + lits('token', 'url', 'credentials-file', 'credentials-contents') + SP,
    SP + lit('tunnel') + SP + '+' + lit('--accept-server-license-terms'),
    SP + lits('client', 'server') + SP + '.*' + lits('--reverse', '--socks5'),
    SP + lits('client', 'server') + SP + '.*' + SP + lit('R:') + NSP,
    SP + lits('client', 'server') + SP + '.*' + lit(':socks') + '([^a-zA-Z0-9_].*)?$',
    SP + lit('-c') + SP + '+' + NSP + '*' + lit('frp') + '[cCsS][.]' + lits('ini', 'toml', 'yaml', 'yml', 'json'),
    SP + '-[rRlL]' + SP + '+' + NSP + '*' + lit(':3389') + '([^0-9].*)?$',
    SP + lit('host') + SP + '.*' + lit('--allow-anonymous')]}),
    NOT(S('img_tunnel')))
c906154 = sel('desc_dualuse', {'process.pe.description|re': ['.*' + lits('Rsync for cloud storage', 'Application for scanning networks', 'Advanced IP Scanner') + '.*']},
              nullable='process.pe.description')
c906155 = sel('ofn_adfind', {'process.pe.original_file_name|re': '^' + lit('AdFind.exe') + '$'})
c906156 = img('img_double_ext', '.*' + alt('[.]' + lits('pdf', 'doc', 'docx', 'xls', 'xlsx', 'ppt', 'pptx', 'rtf', 'txt', 'csv', 'jpg', 'jpeg', 'png', 'gif', 'svg',
                                                    'mp3', 'mp4', 'mkv', 'mov') + '(' + SP + '+|_{3,})?', SP + '{5,}', '_{6,}') +
              '[.]' + lits('exe', 'scr', 'com', 'pif') + '$')
DLLPATH = [DRIVE + BS + alt(lit('users\\public'), lit('users') + BS + NB + '+' + BS + lit('appdata') + BS + lits('local\\temp', 'roaming'),
                            lit('windows\\temp')) + BS + '[^",]*[.]' + lits('dll', 'ocx', 'cpl', 'tmp', 'dat') + '([^a-zA-Z0-9_].*)?$',
           DRIVE + BS + lit('programdata') + BS + '[^\\\\",]+[.]' + lits('dll', 'ocx', 'cpl', 'tmp', 'dat') + '([^a-zA-Z0-9_].*)?$',
           BS + BS + '[^\\\\", \t]+' + BS + '[^",]*[.]' + lits('dll', 'ocx', 'cpl', 'tmp', 'dat') + '([^a-zA-Z0-9_].*)?$']
c906114 = AND(img('img_rundll', BS + lits('rundll32.exe', 'regsvr32.exe') + '$'), sel('cmd_dll_writable', {'process.command_line|re': DLLPATH}))
c906115 = AND(sel('ofn_rundll', {'process.pe.original_file_name|re': '^' + lits('rundll32.exe', 'regsvr32.exe') + '$'}), S('cmd_dll_writable'))
c906116 = sel('cmd_dll_public', {'process.command_line|re': [DRIVE + BS + lit('users\\public') + BS, BS + BS + NB]})


def approved_lists():
    names_, paths, hashes = [], [], []
    for line in open(os.path.join(LISTS, 'jt-approved-portable'), encoding='utf-8'):
        line = line.strip()
        if not line or line.startswith('#'):
            continue
        key = line.rsplit(':', 1)[0].strip('"').replace('\\\\', '\\')
        (paths if '\\' in key else names_).append(key)
    for line in open(os.path.join(LISTS, 'jt-approved-portable-hash'), encoding='utf-8'):
        key = line.strip().rsplit(':', 1)[0].strip('"')
        if key.upper().startswith('SHA256=') and 'PLACEHOLDER' not in key:
            hashes.append(key[7:])
    return names_, paths, hashes


APPROVED_NAMES, APPROVED_PATHS, APPROVED_HASHES = approved_lists()
c906140 = sel('approved_name', {'process.pe.original_file_name': APPROVED_NAMES or ['jt-approved-portable-empty']})
c906141 = sel('approved_path', {'process.executable': APPROVED_PATHS or ['jt-approved-portable-empty']})
c906142 = sel('approved_hash', {'process.hash.sha256': APPROVED_HASHES or ['jt-approved-portable-empty']}, nullable='process.hash.sha256')

G12 = [('906175', c906175), ('906176', c906176), ('906179', c906179), ('906152', c906152), ('906156', c906156)]
G10 = [('906154', c906154), ('906155', c906155)]
APPROVED = [('906140', c906140), ('906141', c906141), ('906142', c906142)]
G_APPROVED = [('906144', S('approved_name')), ('906145', S('approved_path'))]


def node(rid, cond, *kids, level=None, grp=None):
    return {'id': rid, 'cond': cond, 'kids': list(kids), 'level': X4RULES[rid]['level'] if level is None else level, 'grp': grp}


def g_kids(with10=True):
    """The remote access / tunnel / dual-use children of a location rule. 4.x hung the approved-tool
    lowering (906144 / 906145) under each of them; written here as one earlier sibling "any of them and
    approved", which gives the same outcome with a much shorter condition."""
    gs = G12 + (G10 if with10 else [])
    gany = OR(*[c for _, c in gs])
    # for the G rules themselves "not (any of them and approved)" reduces to "not approved"
    return ([dict(node(a, AND(gany, ac)), neg_for_g=ac) for a, ac in G_APPROVED] +
            [dict(node(r, c), g=True) for r, c in gs])


def approved():
    return [node(r, c) for r, c in APPROVED]


def loc(rid, cond, excl=(), with10=True, extra=(), appr=True):
    """A location rule (906100-906105, 906170-906178, 906157, 906158). Their paths do not overlap, so
    as siblings they need not exclude each other (grp 'loc')."""
    kids = [node(r, c) for r, c in excl] + g_kids(with10) + list(extra) + (approved() if appr else [])
    return node(rid, cond, *kids, grp='loc')


SYSMON1 = [
    node('906185', c906185),
    loc('906103', c906103, with10=False, appr=False),
    loc('906174', c906174, with10=False, appr=False),
    loc('906157', c906157, with10=False, appr=False),
    loc('906101', c906101, extra=[loc('906178', c906178, appr=False)]),
    loc('906102', c906102, excl=[('906107', c906107), ('906108', c906108)]),
    loc('906104', c906104, excl=[('906109', c906109), ('906168', c906168)], extra=[node('906173', c906173)]),
    dict(loc('906178', c906178, appr=False), grp=None),     # overlaps 906101 (E:\\$Recycle.Bin)
    loc('906158', c906158, appr=False),
    loc('906170', c906170),
    node('906114', c906114, node('906116', c906116)),
    node('906115', c906115, node('906116', c906116)),
    loc('906100', c906100, extra=[node('906106', c906106, *approved())]),
    loc('906105', c906105, excl=[('906169', c906169)]),
    loc('906177', c906177, appr=False),
    loc('906171', c906171, excl=[('906172', c906172)]),
]

# Sysmon event 11 (file created). Wazuh 4.x built-in rules 92200-92217 the pack tuned are ported too
# (Wazuh 5.0 has no standard rule for these), tagged with the built-in id, as jt-docker did.
S11 = AND(WIN, sel('s11', {'event.code': '11', 'event.dataset': 'sysmon'}))
t92200 = tgt('t_script_user', '^[c-zC-Z]:' + BS + alt(lit('Windows\\Temp'), lit('Users')) + '.+[.]' + lits('bat', 'cmd', 'lnk', 'pif', 'vbs', 'vbe', 'js', 'wsh', 'ps1'))
t92201 = img('img_script_host', BS + lits('cscript', 'wscript', 'powershell') + lit('.exe'))
t92203 = AND(img('img_powershell_any', lit('powershell.exe')), tgt('t_exec_ext', '[.]' + EXEXT_LNK))
t92204 = tgt('t_appdata', lit('AppData') + BS + lits('Roaming', 'local'))
t92205 = tgt('t_winroot_sys', lit('Windows') + BS + lits('system', 'syswow64', 'temp'))
t92207 = tgt('t_public_exec', '^[c-zC-Z]:' + BS + lit('Users\\Public') + BS + '.*[.]' + EXEXT_LNK)
t92213 = tgt('t_usertemp_exec', '^[c-zC-Z]:' + BS + lit('Users') + BS + '.+' + BS + lit('AppData\\Local\\Temp') + BS + '.+[.]' + EXEXT)
t92216 = AND(tgt('t_tmp_user', '^[c-zC-Z]:' + BS + alt(lit('Windows\\Temp'), lit('Users')) + '.+[.]' + lit('tmp')),
             img('img_powershell_bs', BS + lit('powershell.exe')))
t92217 = tgt('t_win_exec', '^[c-zC-Z]:' + BS + lit('Windows') + BS + '.+[.]' + EXEXT_LNK + '$')
PSPROBE = tgt('t_psprobe', BS + lit('__PSScriptPolicyTest_') + '[a-zA-Z0-9]+[.][a-zA-Z0-9]+[.]' + lit('ps') + '[mM]?' + lit('1') + '$')
t906162 = tgt('t_ngen', '^' + WINDIR + lit('assembly') + BS + lit('NativeImages_') + '[a-zA-Z0-9_.]+' + BS + lit('Temp') + BS)
t906163 = tgt('t_pooltags', '^' + WINDIR + lit('Temp') + BS + lit('pool_tags_summary.json') + '(' + lit('.dup') + ')?$')
t906164 = tgt('t_browser_unpack', BS + alt(lits('msedge', 'GoogleUpdater', 'chrome', 'chromiumcrx') + '_[a-zA-Z0-9_]*' + lit('Unpacker_BeginUnzipping') + '[a-zA-Z0-9_]*',
                                          lit('scoped_dir') + '[0-9]+_[0-9]+' + BS + lit('CRX_INSTALL')) + BS)
t906138 = AND(img('img_browser', BS + lits('msedge', 'chrome', 'brave', 'vivaldi') + lit('.exe') + '$'),
              tgt('t_crx_meta', BS + lit('AppData\\Local\\Temp') + BS + lit('scoped_dir') + '[0-9]+_[0-9]+' + BS + lits('component', 'extensions') +
                  lit('_crx_cache') + BS + lit('metadata.json') + '[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}' + lit('.tmp') + '$'))
t906165 = tgt('t_public_lnk', '^' + DRIVE + BS + lit('Users\\Public\\Desktop') + BS + NB + '+' + lit('.lnk') + '$')
t906136 = AND(img('img_svchost', '^' + WINDIR + lit('System32\\svchost.exe') + '$'),
              tgt('t_am_delta', '^' + WINDIR + lit('SoftwareDistribution\\Download\\Install') + BS + lit('AM_Delta') + '(' + lit('_Patch_') + '[0-9.]+)?' + lit('.exe') + '$'))
t906137 = AND(img('img_msiexec', '^' + WINDIR + lits('System32', 'SysWOW64') + BS + lit('msiexec.exe') + '$'),
              tgt('t_msi_cache', '^' + WINDIR + lit('Installer') + BS + '[0-9a-fA-F]+[.][mM][sS][iIpP]$'))
t906166 = tgt('t_pkgmgr', BS + lit('AppData\\Local') + BS + lits('uv', 'pip', 'pipx', 'poetry', 'virtualenv', 'npm-cache', 'Yarn', 'pnpm', 'NuGet') + BS,
              BS + lit('uv-trampoline-') + '[0-9]+' + lit('.exe') + '$',
              BS + lit('Scripts') + BS + alt(lit('activate'), lit('deactivate'), lit('pydoc'), lit('pip') + '[0-9.]*', lit('easy_install')) + NB + '*$')
t906167 = NOT(tgt('t_exec_last', '[.]' + lits('exe', 'com', 'dll', 'vbs', 'js', 'bat', 'cmd', 'pif', 'wsh', 'ps1', 'msi', 'vbe', 'tmp') + '$'))
NSIS_PLUGINS = ['System', 'nsDialogs', 'nsExec', 'nsisdl', 'INetC', 'NSISdl', 'StartMenu', 'UserInfo', 'LangDLL', 'Banner', 'BgImage',
                'InstallOptions', 'AdvSplash', 'Splash', 'Math', 'nsProcess', 'registry', 'ExecDos', 'nsArray', 'ShellExecAsUser', 'UAC']
t906125 = tgt('t_nsis', BS + lit('AppData\\Local\\Temp') + BS + lit('ns') + '[a-zA-Z][0-9a-fA-F]{1,4}' + lit('.tmp') + BS + lits(*NSIS_PLUGINS) + lit('.dll') + '$')
A8 = '[a-zA-Z0-9]{8}'
t906126 = AND(img('img_csc_ps', BS + lits('csc', 'powershell', 'pwsh') + lit('.exe') + '$'),
              tgt('t_addtype', BS + lit('AppData\\Local\\Temp') + BS + '(' + A8 + BS + ')?' + A8 + lit('.dll') + '$'))
t906129 = AND(S('img_csc_ps'), tgt('t_addtype_sys', '^' + WINDIR + '(' + lit('System') + ')?' + lit('Temp') + BS + '(' + A8 + BS + ')?' + A8 +
                                   '[.]' + lits('dll', 'cmdline', '0.cs', 'out', 'err', 'tmp', 'pdb') + '$'))
EXEXT_END = '[.]' + EXEXT + '$'
t906127 = AND(img('img_git', BS + lit('git.exe') + '$'), tgt('t_exec_end', EXEXT_END))
t906128 = AND(img('img_ssh_copy', BS + lits('sftp-server', 'scp') + lit('.exe') + '$'), S('t_exec_end'))
DL = '^' + UP + '(' + lit('OneDrive') + NB + '*' + BS + ')?' + lits('Downloads', 'Desktop', 'Documents') + BS
t906124 = AND(tgt('t_download_exec', DL + '.+[.]' + lits('exe', 'dll', 'scr', 'com', 'msi', 'iso', 'img', 'vhd', 'vhdx') + '$'),
              NOT(img('img_ps_pwsh', BS + lits('powershell', 'pwsh') + lit('.exe') + '$')))
t906159 = AND(img('img_archiver', BS + lits('WinRAR', 'Rar', 'UnRAR', '7z', '7zG', '7zFM', '7za') + lit('.exe') + '$'),
              tgt('t_startup_any', BS + lit('Start Menu\\Programs\\Startup') + BS))
STARTUP_USER = tgt('t_startup_user', BS + lit('appdata\\roaming\\microsoft\\windows\\start menu\\programs\\startup') + BS + NB + '+[.]' +
                   lits('exe', 'dll', 'scr', 'lnk', 'url', 'vbs', 'vbe', 'js', 'jse', 'hta', 'bat', 'cmd', 'ps1') + '$')
t906118 = AND(STARTUP_USER, img('img_script_hosts', BS + lits('powershell', 'pwsh', 'wscript', 'cscript', 'mshta', 'rundll32') + lit('.exe') + '$'))
t906117 = AND(STARTUP_USER, NOT(img('img_explorer_msiexec', BS + lits('explorer', 'msiexec') + lit('.exe') + '$')))

SYSMON11 = [
    node('92216', t92216, node('906118', t906118), node('906117', t906117), level=0),
    node('92213', t92213, node('906166', t906166), node('906167', t906167), node('906128', t906128), node('906126', t906126),
         node('906164', t906164), node('906138', t906138), node('906125', t906125), node('906127', t906127), level=15),
    node('92207', t92207, node('906165', t906165), level=12),
    node('906159', t906159),
    node('906118', t906118),
    node('906117', t906117),
    node('92200', t92200, node('906161', PSPROBE), node('906163', t906163), node('92201', t92201, level=9), level=6),
    node('92203', t92203, node('906166', t906166), node('92204', t92204, level=9),
         node('92205', t92205, node('906160', PSPROBE), node('906129', t906129), level=9), level=6),
    node('92217', t92217, node('906162', t906162), node('906136', t906136), node('906137', t906137), node('906129', t906129), level=6),
    node('906124', t906124),
]

# Sysmon event 15 (file stream: the download mark)
S15 = AND(WIN, sel('s15', {'event.code': '15', 'event.dataset': 'sysmon'}))
t906121 = tgt('t_motw', '^' + U + '.+[.]' + lits('exe', 'dll', 'msi', 'msp', 'msix', 'msixbundle', 'appx', 'appxbundle', 'appinstaller', 'application',
                                                  'scr', 'com', 'pif', 'cpl', 'xll', 'ps1', 'jar', 'bat', 'cmd', 'vbs', 'vbe', 'js', 'jse', 'wsf', 'wsh',
                                                  'hta', 'chm', 'one', 'reg', 'rdp', 'url', 'library-ms', 'search-ms', 'settingcontent-ms', 'lnk',
                                                  'iso', 'img', 'vhd', 'vhdx', 'zip', '7z', 'rar', 'cab') + lit(':Zone.Identifier') + '$')
t906122 = sel('motw_internet', {'event.reason|re': lit('ZoneId') + SP + '*=' + SP + '*[34]'}, nullable='event.reason')
t906123 = tgt('t_winget', '^' + TEMP + lit('WinGet') + BS)
SYSMON15 = [node('906121', t906121, node('906123', t906123), node('906122', t906122, node('906123', t906123)))]

# Sysmon event 29 (executable content detected); 4.x base 906180 is level 1 (not ported)
S29 = AND(WIN, sel('s29', {'event.code': '29', 'event.dataset': 'sysmon'}))
PEEXT = '[.]' + lits('exe', 'dll', 'sys', 'scr', 'com', 'cpl', 'ocx', 'msi', 'msp', 'mui', 'drv', 'efi', 'ax', 'tlb', 'winmd', 'pyd', 'node', 'xll',
                     'ime', 'acm', 'tsp', 'tmp', 'crdownload', 'part', 'partial', 'download', 'opdownload') + '$'
REMOTE = img('img_remote_copy', BS + lit('OpenSSH') + BS + lits('sftp-server', 'scp') + lit('.exe') + '$', '^' + lit('System') + '$')
t906181 = AND(REMOTE, tgt('t_pe_ext', PEEXT))
t906182 = AND(tgt('t_pe_ez', '^[e-zE-Z]:' + BS + '.*' + PEEXT), NOT(S('img_remote_copy')))
t906183 = NOT(S('t_pe_ext'))
t906184 = AND(tgt('t_pe_winwritable', '^' + WINDIR + WRITABLE_WIN + BS + '.*' + PEEXT), NOT(S('img_remote_copy')))
SYSMON29 = [node('906181', t906181), node('906182', t906182), node('906183', t906183), node('906184', t906184)]

# Sysmon event 22 (DNS query)
S22 = AND(WIN, sel('s22', {'event.code': '22', 'event.dataset': 'sysmon'}))
t906153 = AND(sel('dns_tunnel', {'dns.question.name|re': ['^(.*[.])?' + lits('argotunnel.com', 'cftunnel.com', 'ngrok-agent.com', 'rel.tunnels.api.visualstudio.com') + '[.]?$',
                                                          '^' + lit('api.trycloudflare.com') + '[.]?$']}),
              NOT(img('img_program_files', '^' + DRIVE + BS + alt(lit('Program Files') + '(' + lit(' (x86)') + ')?',
                                                                 UP[len(DRIVE + BS):] + lit('AppData\\Local\\Programs\\Microsoft VS Code') + '(' + lit(' Insiders') + ')?') + BS)))
SYSMON22 = [node('906153', t906153)]

# AppLocker (4.x parents 67012 / 67013 / 60010 / 60011). The standard decoder maps no file path or user
# for these (the values are in UserData), so the titles name the host only.
APPLOCKER = [
    node('906110', sel('al8003', {'event.code': '8003', 'event.dataset': 'applocker'})),
    node('906111', sel('al8004', {'event.code': '8004', 'event.dataset': 'applocker'})),
    node('906112', sel('al8006', {'event.code': '8006', 'event.dataset': 'microsoft-windows-applocker/msi and script'})),
    node('906113', sel('al8007', {'event.code': '8007', 'event.dataset': 'microsoft-windows-applocker/msi and script'})),
]
ASR = ['01443614-cd74-433a-b99e-2ecdc07bfc25', 'b2b3f03d-6a65-4f7b-a9c7-1c7ef74a9ba4', 'be9ba2d9-53ea-4cdc-84e5-9b1eeee46550',
       'd3e037e1-3eb8-44c8-a917-57927947596d', 'd1e49aac-8f56-4280-b9ba-993a6d77406c', 'c0033c00-d16d-4114-a5a0-dc9b3a7d2ceb']
asr = sel('asr_untrusted', {'rule.id|re': '^[{]?' + alt(*[lit(g) for g in ASR]) + '[}]?$'})
DEFENDER = [node('906186', AND(sel('d1121', {'event.code': '1121', 'event.dataset': 'defender'}), asr)),
            node('906187', AND(sel('d1122', {'event.code': '1122', 'event.dataset': 'defender'}), asr))]

# channel watchdog: this pack's own decoder (the standard one does not map the provider of an Application event)
WATCHDOG = [node('906190', sel('wd100', {'event.code': '100', 'log.level': 'warning'})),
            node('906192', sel('wd102', {'event.code': '102', 'log.level': 'warning'})),
            node('906191', sel('wderr', {'log.level': 'error'}))]

# ── Linux / macOS file integrity (4.x 550 modified / 554 added) ───────────────────────────────
# A "/" inside a |re value breaks the rule on GA (Lucene regexes are written between slashes): every
# Linux rule with one never matched. Paths are therefore matched with startswith / endswith /
# wildcards, and the few regexes use SL (any punctuation but - _ .) where 4.x had a "/".
SL = '[^-a-zA-Z0-9_ .]'
SEG = '[-a-zA-Z0-9_.@+]+'          # one path segment (4.x [^/]+), for user names and temp folder names
ADDED = sel('fim_added', {'event.action': 'created'})
MOD = sel('fim_modified', {'event.action': 'modified'})
XPERM = sel('perm_x', {'file.mode': '*x*'})
HOME_W = ['/home/*/*', '/root/*', '/Users/*/*']
HOME = sel('p_home', {'file.path': HOME_W})
TMP_W = ['/tmp/', '/var/tmp/']
f906201 = AND(MOD, HOME, sel('chg_perm', {'event.changed_fields': ['file.permissions', 'permission', 'perm']}), XPERM)
f906202 = AND(OR(ADDED, MOD), sel('p_tmp', {'file.path|startswith': TMP_W}), XPERM)
f906203 = AND(OR(ADDED, MOD), sel('p_shm', {'file.path|startswith': '/dev/shm/'}), XPERM)
f906214 = sel('p_script_ext', {'file.path|endswith': ['.sh', '.py', '.pl', '.elf', '.bin']})
f906215 = AND(OR(ADDED, MOD), sel('p_tmp_shm', {'file.path|startswith': ['/tmp/', '/var/tmp/', '/dev/shm/']}),
              sel('p_webapp_ext', {'file.path|endswith': ['.jsp', '.jspx', '.class', '.jar', '.war']}))
f906204 = AND(ADDED, HOME, sel('ext_portable', {'file.name|re': '[.]' + lits('AppImage', 'run', 'bin') + '$'}), XPERM)


def dirs(base, names_):
    """Wildcards for <base>/<name>/... in the usual spellings (4.x matched these names case insensitively)."""
    return [base + v + '/*' for n in names_ for v in sorted({n, n.lower(), n.upper()})]


f906207 = AND(ADDED, sel('p_home_dl', {'file.path': dirs('/home/*/', ['Downloads', 'Desktop']) + dirs('/root/', ['Downloads', 'Desktop']) +
                                       dirs('/Users/*/', ['Downloads', 'Desktop'])}),
              sel('ext_jar', {'file.name|re': '[.]' + lit('jar') + '$'}))
f906205 = AND(ADDED, sel('p_mac_docs', {'file.path': dirs('/Users/*/', ['Downloads', 'Desktop', 'Documents'])}),
              sel('ext_dmg', {'file.name|re': '[.]' + lits('dmg', 'pkg') + '$'}))
f906206 = AND(OR(ADDED, MOD), sel('p_mac_app', {'file.path': [w[:-1] + '*.app/Contents/MacOS/*' for w in dirs('/Users/*/', ['Downloads', 'Desktop', 'Documents', 'Public'])]}))
# exclusions (4.x level 0)
PKGM = ['apt', 'dpkg', 'rpm', 'yum', 'dnf', 'snap', 'snapd', 'flatpak', 'ansible', 'chef', 'puppet', 'salt', 'mkinitramfs']
f906220 = sel('p_pkgmgr_tmp', {'file.path|startswith': [d + n + c for d in TMP_W for n in PKGM for c in '-_.']})
f906221 = sel('p_doc_ext', {'file.name|re': '[.]' + lits('pem', 'key', 'crt', 'cer', 'csr', 'conf', 'cfg', 'yaml', 'yml', 'json', 'xml', 'log', 'txt', 'md', 'icc', 'icm',
                                                     'ttf', 'otf', 'woff', 'woff2', 'css', 'map', 'png', 'jpg', 'jpeg', 'gif', 'svg', 'ico') + '$'})
f906222 = sel('p_monitor_tmp', {'file.path|startswith': [d + n for d in TMP_W for n in ('ossec', 'wazuh', 'zabbix', 'nagios', 'nrpe', 'telegraf', 'datadog', 'newrelic')]})
SHM_IPC = ['sem.', '.com.', 'com.', '.org.', 'org.', '.net.', 'net.', 'pulse-shm-', 'PostgreSQL.', 'mono.', 'lttng-', 'ust-', 'aio-', '.nvidia', '.io.']
f906224 = OR(sel('p_shm_ipc', {'file.path|startswith': ['/dev/shm/' + x for x in SHM_IPC]}),
             AND(S('p_shm'), sel('n_shm_ipc', {'file.name|re': '_(shm|mtx|sem|evt|lock|mutex|cond|queue)$'})))
f906232 = sel('empty_hash', {'file.hash.sha256': 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'})
f906233 = AND(sel('p_git_sample', {'file.path': '*/.git/hooks/*.sample'}), NOT(sel('p_git_deeper', {'file.path': '*/.git/hooks/*/*'})))
# 906234: the build / test toolchain scratch directories. The same list as jt-zimbra 100810 and
# 906237 below (and the 4.x 906234); keep the three identical.
BUILD_TMP = ['pytest-of-', 'pytest-', 'tox-', 'pip-', 'virtualenv-', 'go-build', 'cargo-', 'rustc', 'npm-', 'yarn--', 'node-compile-cache',
             'v8-compile-cache', 'bazel', 'gradle', 'maven-', 'mvn', 'sbt_', 'ccache', 'cmake-', 'meson-', 'conan', 'jenkins',
             'gitlab-runner', 'actions-runner', 'buildkite', 'cabal-', 'stack-']
BUILD_TMP_PREFIXES = [d + n for d in TMP_W for n in BUILD_TMP]
f906234 = sel('p_build_tmp', {'file.path|startswith': BUILD_TMP_PREFIXES})
f906238 = AND(sel('p_venv_bin', {'file.directory': ['/tmp/*/bin', '/var/tmp/*/bin']}),
              NOT(sel('p_venv_deeper', {'file.directory': ['/tmp/*/*/bin', '/var/tmp/*/*/bin']})),
              sel('n_venv_entry', {'file.name|re': '^(pip[0-9.]*|wheel|easy_install[-0-9.]*)$'}),
              sel('size_small', {'file.size|lte': 999}))
f906239 = AND(sel('p_containerd', {'file.path|startswith': '/tmp/containerd-mount'}),
              sel('p_containerd_n', {'file.directory|re': '^' + SL + 'tmp' + SL + 'containerd-mount[0-9]+(' + SL + '.*)?$'}))
EXCL_COMMON = [('906220', f906220), ('906221', f906221), ('906222', f906222), ('906232', f906232), ('906233', f906233),
               ('906234', f906234), ('906239', f906239)]
FIMTREE = [
    node('906215', f906215, *[node(r, c) for r, c in [('906232', f906232), ('906234', f906234), ('906239', f906239)]]),
    node('906202', f906202, *[node(r, c) for r, c in EXCL_COMMON], node('906214', f906214), node('906238', f906238)),
    node('906201', f906201, *[node(r, c) for r, c in EXCL_COMMON]),
    node('906204', f906204, *[node(r, c) for r, c in EXCL_COMMON]),
    node('906206', f906206),
    node('906203', f906203, *[node(r, c) for r, c in [('906221', f906221), ('906224', f906224), ('906232', f906232)]], node('906214', f906214)),
    node('906205', f906205),
    node('906207', f906207),
]

# ── auditd execution (4.x 80700 / 92600) ───────────────────────────────────────────────────────
k_exec = sel('key_exec', {'rule.name': 'jt_portable_exec'})
k_tmp = sel('key_tmpexec', {'rule.name': 'jt_portable_tmpexec'}, nullable='rule.name')
INTERP = '(sh|bash|dash|ksh|zsh|tcsh|csh|python[0-9.]*|perl|ruby|php|node|lua[0-9.]*|ld-linux(-[-a-z0-9_]+)?[.]so[.][0-9]+|ld-musl-[a-z0-9_]+[.]so[.][0-9]+|ld[.]so)'
TMPFS = '(tmp|var' + SL + 'tmp|dev' + SL + 'shm|var' + SL + 'crash|run' + SL + 'user' + SL + '[0-9]+)'
a906213 = AND(NOT(S('key_tmpexec')), sel('cmd_interp_tmp', {'process.command_line|re': '^([^ ]*' + SL + ')?' + INTERP + ' ' + SL + TMPFS + SL}))
# 4.x audit.file.name (the PATH record of the executed file): 5.x writes no file field for an execve
# line, so the executable and every argument are checked instead.
CFG_NAMES = '(ansible|salt|chef|puppet|rpm-tmp|dnf|yum|pip|cloud-init)'
CFG_STAGE = ['^' + SL + '(tmp|var' + SL + 'tmp)' + SL + CFG_NAMES + '[-_.a-z0-9]*' + SL,
             '^' + SL + '(home' + SL + SEG + '|root)' + SL + '[.]ansible' + SL + 'tmp' + SL + CFG_NAMES + '[-_.a-z0-9]*' + SL]
PKG_SCRIPT = ['^' + SL + '(tmp|var' + SL + 'tmp)' + SL + '(rpm-tmp[.]|dpkg-|apt-|deb-)', '^' + SL + '(tmp|var' + SL + 'tmp)' + SL + 'tmp[.][A-Za-z0-9]{6,}$']
a906230 = OR(sel('exe_cfg_stage', {'process.executable|re': CFG_STAGE}), sel('arg_cfg_stage', {'process.args|re': CFG_STAGE}))
a906231 = OR(sel('exe_pkg_script', {'process.executable|re': PKG_SCRIPT}), sel('arg_pkg_script', {'process.args|re': PKG_SCRIPT}))
DEBCONF = '^' + SL + 'tmp' + SL + '[a-z0-9][-a-z0-9.+]*[.]config[.][A-Za-z0-9]{6}$'
a906236 = OR(sel('exe_debconf', {'process.executable|re': DEBCONF}), sel('arg_debconf', {'process.args|re': DEBCONF}))
a906237 = OR(sel('exe_build_tmp', {'process.executable|startswith': BUILD_TMP_PREFIXES}),
             sel('arg_build_tmp', {'process.args|startswith': BUILD_TMP_PREFIXES}))
a906235 = sel('exe_versioned_cli', {'process.executable|re': '^' + SL + '(root|home' + SL + SEG + ')' + SL + '([.]cache' + SL + '(ms-playwright|puppeteer)' + SL +
                                                             '|[.]local' + SL + 'share' + SL + 'claude' + SL + 'versions' + SL + ')'})
AUDIT = [
    node('906211', k_tmp, node('906230', a906230), node('906231', a906231), node('906236', a906236), node('906237', a906237)),
    node('906210', k_exec, node('906230', a906230), node('906231', a906231), node('906235', a906235)),
    node('906213', a906213, node('906237', a906237)),
]

TREES = [('Sysmon process creation', S1, SYSMON1), ('Sysmon file creation', S11, SYSMON11), ('Sysmon file stream', S15, SYSMON15),
         ('Sysmon executable detected', S29, SYSMON29), ('Sysmon DNS query', S22, SYSMON22), ('AppLocker', WIN, APPLOCKER),
         ('Defender ASR', WIN, DEFENDER), ('channel watchdog', WD, WATCHDOG), ('file integrity', FIM, FIMTREE), ('auditd', AUD, AUDIT)]

LEVEL = lambda l: 'informational' if l <= 4 else 'low' if l <= 6 else 'medium' if l <= 9 else 'high' if l <= 12 else 'critical'

BUILTIN_DESC = {'92200': 'Scripting file created under Windows Temp or a user folder - {{file.path}} by {{process.executable}}',
                '92201': '{{process.executable}} created a new scripting file under Windows Temp or a user folder - {{file.path}}',
                '92203': 'Executable file created by PowerShell - {{file.path}}',
                '92204': 'PowerShell created an executable file in an AppData folder - {{file.path}}',
                '92205': 'PowerShell created an executable file in a Windows system or Temp folder - {{file.path}}',
                '92207': 'Executable file dropped in Users\\Public - {{file.path}} by {{process.executable}}',
                '92213': 'Executable file dropped in a user Temp folder, commonly used by malware - {{file.path}} by {{process.executable}}',
                '92217': 'Executable dropped in a Windows folder - {{file.path}} by {{process.executable}}'}
BUILTIN_MITRE = {'92200': ['T1105'], '92201': ['T1059'], '92203': ['T1059'], '92204': ['T1059'], '92205': ['T1059'],
                 '92207': ['T1105'], '92213': ['T1105'], '92217': ['T1105']}
OVERRIDE_TITLE = {
    '906110': '[WARN] AppLocker audit mode saw an execution it would have blocked on {{host.name}}',
    '906111': 'AppLocker enforcement blocked an execution on {{host.name}}',
    '906112': '[WARN] AppLocker audit mode saw a script or installer it would have blocked on {{host.name}}',
    '906113': 'AppLocker enforcement blocked a script or installer on {{host.name}}',
    '906153': '[WARN] Tunnelling service contacted by a program outside Program Files - {{dns.question.name}} by {{process.executable}}',
    '906190': 'Channel watchdog restarted the Wazuh agent on {{host.name}}: {{message}}',
    '906192': 'Channel watchdog found the Wazuh agent stopped (set to start automatically) and started it on {{host.name}}; check who or what stopped it: {{message}}',
    '906191': 'Channel watchdog could not restart the Wazuh agent on {{host.name}}; Defender or Sysmon events may not be collected: {{message}}',
    '906186': 'Microsoft Defender attack surface reduction blocked an untrusted program - rule {{rule.id}} path: {{file.path}}',
    '906187': 'Microsoft Defender attack surface reduction (audit) would have blocked an untrusted program - rule {{rule.id}} path: {{file.path}}',
    '906210': '[WARN] Program executed from a user-writable area - {{process.command_line}} via {{process.executable}} uid: {{user.id}}',
    '906211': '[HIGH] Program executed from a temporary, memory or world-writable filesystem - {{process.command_line}} via {{process.executable}} uid: {{user.id}}',
    '906213': '[WARN] Script executed through an interpreter from a temporary or memory filesystem - {{process.command_line}}',
    '906236': 'Debconf package configuration script run from /tmp by dpkg-preconfigure (normal) - {{process.command_line}}',
    '906237': 'Program run from a build or test toolchain\'s own temporary directory - {{process.command_line}}',
    '906235': 'Browser automation runtime or self-updating CLI running from its own versioned install directory - {{process.executable}}',
    '906214': '[HIGH] Executable script or binary in a temporary directory, possible attacker tooling: {{file.path}} process: {{process.executable}}',
    '906215': '[HIGH] Web application artefact in a temporary directory, possible attacker tooling: {{file.path}} process: {{process.executable}}',
}


def outcomes():
    """Walk every tree: yield (rule id, level, condition) for each node a 4.x event could end at."""
    out = []

    def walk(nd, path):
        kids = nd['kids']
        here = AND(path, nd['cond'])
        final = AND(here, *[NOT(k['cond']) for k in kids]) if kids else here
        if nd['level'] >= 3:
            out.append((nd['id'], nd['level'], final))
        earlier = []
        for k in kids:
            # a later sibling that is not a G rule also excludes every G rule, which implies "not (any G and approved)"
            neg = [NOT(e.get('neg_for_g', e['cond']) if k.get('g') else e['cond']) for e in earlier if k.get('g') or 'neg_for_g' not in e]
            walk(k, AND(here, *neg) if neg else here)
            earlier.append(k)

    for _, base, tree in TREES:
        earlier = []
        for nd in tree:
            neg = [NOT(e['cond']) for e in earlier if not (nd['grp'] and e['grp'] == nd['grp'])]
            walk(nd, AND(base, *neg) if neg else base)
            earlier.append(nd)
    return out


# 906144 / 906145 (an approved remote access, tunnel or dual-use tool) as derived from the tree is the OR
# of every location path and exceeds the GA limit of 128 logical operators. Written instead as
# "a G rule matches, in any location the G rules hang under, and the tool is approved"; it leaves out the
# level 0 exclusions of the locations (an approved tool there is informational instead of silent) and the
# precedence of 906185 / 906114 / 906115 (an approved tool matching those as well gives two findings).
LOC_G = OR(S('img_userdir'), S('img_drive_ez'), S('img_usertemp'), S('img_unc'), S('img_wintemp'), S('img_programdata'),
           S('img_archive'), S('img_win_writable'), S('img_recycle'), S('img_outlook'), S('img_win_noprog'),
           AND(S('img_profile_sub'), NOT(S('img_profile_known'))), AND(S('img_rootdir'), NOT(S('img_rootdir_known'))))
G_ANY = OR(*[c for _, c in G12 + G10])
FLAT = {'906144': AND(S1, LOC_G, G_ANY, S('approved_name')),
        '906145': AND(S1, LOC_G, G_ANY, S('approved_path'))}
MAX_OPS, MAX_COND = 128, 4096


def build():
    byid = {}
    for rid, level, cond in outcomes():
        byid.setdefault(rid, []).append((level, cond))
    for rid, cond in FLAT.items():
        byid[rid] = [(byid[rid][0][0], cond)]
    rules = []
    for rid, items in byid.items():
        level = items[0][0]
        cond = merge(factor(nnf(OR(*[c for _, c in items]))))
        used = sorted(names(cond, set()))
        builtin = rid.startswith('92')
        desc = BUILTIN_DESC.get(rid) or OVERRIDE_TITLE.get(rid) or title_of(rid)
        r = {'metadata': {'title': desc[:300],
                          'author': 'Jason Tools',
                          'description': ('Wazuh 4.x built-in rule %s, which jt-portable-detect tuned; Wazuh 5.0 has no standard equivalent. ' % rid if builtin else '') +
                                         desc.replace('{{', '').replace('}}', '') + '.',
                          'references': ['Migrated from %s 4.x rule %s' % ('Wazuh built-in' if builtin else PACK, rid)]},
             'sigma_id': '%s-%s' % (PACK, rid), 'enabled': True, 'status': 'experimental', 'level': LEVEL(level),
             'logsource': {'product': PACK},
             'detection': dict({n: SEL[n] for n in used}, condition=render(cond))}
        mb = mitre_block(BUILTIN_MITRE.get(rid) if builtin else X4RULES[rid]['mitre'])
        if mb:
            r['mitre'] = mb
        r['tags'] = ['jt.rule.' + rid, 'jt.pack.' + PACK]
        c = r['detection']['condition']
        ops = len(re.findall(r'\b(and|or|not)\b', c))
        if ops > MAX_OPS or len(c) > MAX_COND:
            raise SystemExit('%s: condition has %d operators, %d characters (GA: %d, %d)' % (rid, ops, len(c), MAX_OPS, MAX_COND))
        rules.append(r)
    return rules


HEADER = """# jt-portable-detect rules for Wazuh 5.x (Sigma, beta). GENERATED by build_rules.py: edit that file and run it.
# One rule per 4.x outcome of level 3 or more (tags jt.rule.<4.x id>, jt.pack.jt-portable-detect); the Wazuh 4.x
# built-in Sysmon file rules the pack tuned (92200-92217) carry the built-in id. Each condition is the path to the
# rule in the 4.x rule tree, so one event gives at most one finding. Levels: 4.x 3-4 informational, 5-6 low,
# 7-9 medium, 10-12 high, 13-15 critical. The rules read the standard windows, wazuh-fim and auditd events and
# this pack's own channel watchdog decoder. Approved tools (4.x CDB list jt-approved-portable): the
# approved_name / approved_path / approved_hash selections, generated from ../lists/; see PORTING.md.
"""


def main():
    rules = build()
    os.makedirs(os.path.join(HERE, 'rules'), exist_ok=True)
    with open(os.path.join(HERE, 'rules', 'jt-portable-detect.yml'), 'w', encoding='utf-8') as fh:
        fh.write(HEADER + '\n')
        fh.write(yaml.safe_dump(rules, sort_keys=False, allow_unicode=True, width=200))
    print('%d rules' % len(rules))


if __name__ == '__main__':
    main()
