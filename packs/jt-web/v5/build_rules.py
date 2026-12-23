#!/usr/bin/env python3
"""Generate rules/30-jt-web-exec.yml (next to this file) from readable patterns: python3 build_rules.py

The rules on programs started by a web service. Linux: one event.action per event, settled by
decoders/60-jt-web-audit.yml. Windows: Sysmon and Security events the standard windows integration
decoded, matched with Lucene regular expressions (what Sigma |re is on 5.0: anchored on the whole
value, no \\b \\s \\d, no look-around), written here as lower-case templates:
  letters outside [...] become [xX]
  {B}  word start at the beginning of the value:  (.*[^A-Za-z0-9_])?
  {E}  word end at the end of the value:          ([^A-Za-z0-9_].*)?
  {M}  between two words                          {S}  whitespace       {O}  an option character
  \\\\  a literal backslash
A slash cannot be written at all (the detector's query parser ends the expression there): use . for it.
"""
import json
import os
import re

import yaml

OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'rules', '30-jt-web-exec.yml')
W = 'A-Za-z0-9_'
TOK = {'{B}': '(.*[^%s])?' % W, '{E}': '([^%s].*)?' % W, '{M}': '[^%s](.*[^%s])?' % (W, W),
       '{S}': '[^!-~]', '{O}': '[^%s"\']' % W}


def rx(t):
    """Template -> Lucene regex (case-insensitive by character classes)."""
    out, i, depth = [], 0, 0
    while i < len(t):
        if t.startswith('\\\\', i):          # (written as two characters in the template) literal backslash
            out.append('[\\\\]')
            i += 2
            continue
        tok = next((k for k in TOK if t.startswith(k, i)), None)
        if tok and depth == 0:
            out.append(TOK[tok])
            i += len(tok)
            continue
        c = t[i]
        if c == '[' and depth == 0:
            j = t.index(']', i + 2 if t[i + 1] == '^' else i + 1)
            body = t[i + 1:j]
            add = ''
            for m in re.finditer(r'([a-z])-([a-z])|(?<![A-Za-z]-)([a-z])(?!-)', body):
                if m.group(1):
                    u = '%s-%s' % (m.group(1).upper(), m.group(2).upper())
                else:
                    u = m.group(3).upper()
                if u not in body and u not in add:
                    add += u
            out.append('[' + body + add + ']')
            i = j + 1
            continue
        if c == ' ':                         # a space is written without a space (see PORTING.md)
            out.append(TOK['{S}'])
        elif c.isalpha() and c.isascii():
            out.append('[%s%s]' % (c.lower(), c.upper()) if c.lower() != c.upper() else c)
        else:
            out.append(c)
        i += 1
    r = ''.join(out)
    assert '/' not in r and ' ' not in r and '\t' not in r, t
    assert len(r) <= 1000, 'regex longer than the 1000 characters the detector allows: %s' % t
    re.compile(r.replace('[\\\\]', 'X'))     # sanity (Python is close enough to Java here)
    return r


def ci_file(names, ext='exe'):
    """Image path ending in \\<name>.<ext> for any of the names."""
    return rx('.*\\\\(%s)[.]%s' % ('|'.join(names), ext))

# ------------------------------------------------------------------ site setting
# Accounts whose web service is expected to start programs: the user name without the domain part (an
# IIS application pool is its own name). The 4.x list jt-web-approved-accounts; Sigma cannot look up a
# list, so it is written here. Edit, run this script and update the pack's 5.x content again.
APPROVED = ['Example Pool']


# ------------------------------------------------------------------ boolean expressions
# leaf: dict (one Sigma selection); ('and', ...), ('or', ...), ('not', x)

def AND(*a):
    return ('and',) + a


def OR(*a):
    return ('or',) + a


def NOT(a):
    return ('not', a)


def nnf(e, neg=False):
    if isinstance(e, dict):
        return ('not', e) if neg else e
    op = e[0]
    if op == 'not':
        return nnf(e[1], not neg)
    if neg:
        op = 'or' if op == 'and' else 'and'
    return (op,) + tuple(nnf(x, neg) for x in e[1:])


def render(e, sels):
    """NNF expression -> Sigma condition text; selections collected into sels (deduplicated)."""
    def name(d):
        key = json.dumps(d, sort_keys=True)
        for k, v in sels.items():
            if json.dumps(v, sort_keys=True) == key:
                return k
        k = 's%d' % (len(sels) + 1)
        sels[k] = d
        return k

    def go(e, top=False):
        if isinstance(e, dict):
            return name(e)
        if e[0] == 'not':
            return 'not ' + name(e[1])
        parts = [go(x) for x in e[1:]]
        s = (' %s ' % e[0]).join(parts)
        return s if top or len(parts) == 1 else '(%s)' % s
    return go(e, True)

# ------------------------------------------------------------------ MITRE
TECH = {
    'T1505.001': ('Server Software Component', 'SQL Stored Procedures', ['TA0003']),
    'T1505.003': ('Server Software Component', 'Web Shell', ['TA0003']),
    'T1136.001': ('Create Account', 'Local Account', ['TA0003']),
    'T1036.003': ('Masquerading', 'Rename System Utilities', ['TA0005']),
    'T1059.003': ('Command and Scripting Interpreter', 'Windows Command Shell', ['TA0002']),
    'T1059.004': ('Command and Scripting Interpreter', 'Unix Shell', ['TA0002']),
    'T1071.001': ('Application Layer Protocol', 'Web Protocols', ['TA0011']),
    'T1095': ('Non-Application Layer Protocol', None, ['TA0011']),
    'T1105': ('Ingress Tool Transfer', None, ['TA0011']),
    'T1082': ('System Information Discovery', None, ['TA0007']),
    'T1033': ('System Owner/User Discovery', None, ['TA0007']),
    'T1190': ('Exploit Public-Facing Application', None, ['TA0001']),
}
TACTIC = {'TA0001': 'Initial Access', 'TA0002': 'Execution', 'TA0003': 'Persistence', 'TA0005': 'Defense Evasion',
          'TA0007': 'Discovery', 'TA0011': 'Command and Control'}


def mitre(ids):
    tac, tech, sub = {}, {}, {}
    for i in ids:
        tac.update((t, TACTIC[t]) for t in TECH[i][2])
        tech[i.split('.')[0]] = TECH[i][0]
        if TECH[i][1]:
            sub[i] = TECH[i][1]
    m = {'tactic': {'id': list(tac), 'name': list(tac.values())}, 'technique': {'id': list(tech), 'name': list(tech.values())}}
    if sub:
        m['subtechnique'] = {'id': list(sub), 'name': list(sub.values())}
    return m


def level(l4):        # as in the pack's other rule files
    return 'critical' if l4 >= 13 else 'high' if l4 >= 10 else 'medium' if l4 >= 7 else 'low' if l4 >= 5 else 'informational'


# ------------------------------------------------------------------ shared selections
def win(code, dataset):
    return {'wazuh.integration.name': 'windows', 'event.dataset': dataset, 'event.code': code}


def rex(field, *tmpl):
    v = [rx(t) for t in tmpl]
    return {field + '|re': v if len(v) > 1 else v[0]}


SERVER = ('w3wp', 'nginx', 'caddy', 'tomcat[0-9]*', 'coldfusion', 'jrun', 'lighttpd')
PHP = ('httpd', 'php-cgi', 'php-win', 'lsphp')
SHELL = ('cmd', 'powershell', 'powershell_ise', 'pwsh', 'wscript', 'cscript', 'mshta', 'rundll32', 'regsvr32', 'bash', 'sh', 'wsl')
PARENT = 'process.parent.executable'
CMD = 'process.command_line'


def path(names):
    return '(.*\\\\)?(%s)[.]exe' % '|'.join(names)


A, AS = rex(PARENT, path(SERVER)), rex(PARENT, path(SERVER + ('sqlservr',)))
ABS = rex(PARENT, path(SERVER + ('sqlservr',) + PHP))
SQL, PHPS = rex(PARENT, path(('sqlservr',))), rex(PARENT, path(PHP))
RUNS_SHELL = rex('process.executable', path(SHELL))

# a program name standing as a word: after the start, a space, a quote, a backslash or a separator
# The separator in front is required on purpose; a tool at the very start of the command line is caught by
# its image path (*_EXE). logtest searches inside the value, an optional border would match anywhere there.
N0, N1 = '.*([^!-~]|["\'&|;(\\\\])', '([.]exe)?(([^!-~]|["\'&|;)]).*)?'
Q = '([.]exe)?"?{S}+'
NET = '{B}net1?' + Q + '(user|group|localgroup|accounts|view|session|use){E}'
DL = ('{B}download(string|file|data){E}', '{B}certutil{M}(urlcache.*|(.*[^a-z0-9_])?https?:.*)', '{B}bitsadmin{M}transfer{E}',
      '{B}(mshta|regsvr32|rundll32|msiexec){M}https?:.*')
STRONG = (N0 + '(whoami|nltest|quser|qwinsta|dsquery|adfind)' + N1, NET) + DL
WIDE = (N0 + '(whoami|nltest|quser|qwinsta|dsquery|adfind|systeminfo|ipconfig|tasklist)' + N1,
        N0 + '(netstat|hostname|nslookup|certutil|bitsadmin|curl|wget|wmic)' + N1, NET) + DL + (
        '{B}reg' + Q + '(query|save){E}', '{B}sc' + Q + 'query{E}', '{B}invoke-(webrequest|restmethod){E}', '{B}(iwr|irm){S}.*',
        '{B}start-bitstransfer{E}', '.*net[.]webclient{E}',
        # an encoded command: -e, -ec, -enc..., then 20 or more characters of base64 ([.-9] holds the slash)
        '.*{S}[^A-Za-z0-9_"\']e(nc[a-z0-9_]*|c)?{S}+["\']?[+.-9=A-Za-z]{20,}.*')
STRONG_EXE = ('whoami', 'nltest', 'quser', 'qwinsta', 'dsquery', 'adfind')
WIDE_EXE = STRONG_EXE + ('systeminfo', 'ipconfig', 'tasklist', 'netstat', 'hostname', 'nslookup', 'certutil', 'bitsadmin', 'curl', 'wget', 'wmic')
EXE = 'process.executable'
DISCOVERY = OR(rex(CMD, *WIDE), rex(EXE, path(WIDE_EXE)))
SERVER_CMD = OR(rex(CMD, *STRONG), rex(EXE, path(STRONG_EXE)))
ACCOUNT = rex(CMD, '{B}net1?' + Q + '(user|localgroup|group){S}.*.add{E}', '{B}(new-localuser|add-localgroupmember|new-aduser|add-adgroupmember){E}')
SHELL_ORIG = rex('process.pe.original_file_name', '(cmd|powershell|pwsh)[.](exe|dll)')
SHELL_NAME = rex('process.executable', path(('cmd', 'powershell', 'pwsh')))
RENAMED = AND(SHELL_ORIG, NOT(SHELL_NAME))
TEMP = rex('process.executable', '.*\\\\(windows\\\\temp|users\\\\public|appdata\\\\local\\\\temp|perflogs|[$]recycle[.]bin|app_data|uploads?)\\\\.*')
APP = {'user.name': APPROVED}

PC = 'process.parent.command_line'
JAVA_SRV = rex(PC, '.*(catalina|org[.]apache[.]tomcat|jetty|wildfly|jboss|weblogic|glassfish|payara|com[.]ibm[.]ws|coldfusion|resin|undertow|springframework|solr).*',
               '.*[.]war{E}')
BUILD = rex(PC, '.*(jenkins|agent[.]jar|remoting[.]jar|msbuild|vstest|testhost|\\\\sdk\\\\).*')
JENKINS = rex(PC, '.*(jenkins|agent[.]jar|remoting[.]jar).*')
JAVAW = rex(PARENT, path(('javaw?',)))
APPSRV = OR(
    AND(JAVAW, JAVA_SRV),
    AND(rex(PARENT, path(('node',))), rex(PC, '{B}(server|app|index|main)[.][cm]?js{E}', '{B}next{M}start{E}', '{B}bin\\\\www{E}')),
    AND(rex(PARENT, path(('python[0-9.]*w?', 'gunicorn', 'uvicorn', 'hypercorn', 'daphne', 'waitress-serve'))),
        rex(PC, '.*(gunicorn|uvicorn|hypercorn|waitress|daphne|flask|runserver|wsgi|asgi|cherrypy).*')),
    AND(rex(PARENT, path(('ruby',))), rex(PC, '.*(puma|unicorn|passenger|rails|rackup).*')),
    AND(rex(PARENT, path(('dotnet',))), rex(PC, '.*[.]dll{E}')))

P1, S1 = win('1', 'sysmon'), win('4688', 'security')
RULES = []


def rule(rid, l4, expr, title, desc, tech=()):
    RULES.append((rid, l4, expr, title, desc, tech))


# ================================================================== Linux
LINUX = {'event.module': 'jt-web', 'event.dataset': 'jt-web.audit'}
RAN = '{{process.executable}} (uid {{user.id}}, in {{process.working_directory}})'
FILE = RAN + ': {{file.path}}'


def linux(rid, l4, action, title, desc, tech=()):
    rule(rid, l4, dict(LINUX, **{'event.action': action}), title, desc, tech)


WEB, ANY = 'An account whose audit key is jt_web_exec (it never starts programs in normal operation) ', 'A web service account '
linux('133014', 3, 'program-started', 'jt-web: a web server account started ' + RAN, WEB + 'started a program that no other rule describes.')
linux('133029', 13, 'account-tool', '[HIGH] jt-web: a web service account ran an account management tool: ' + RAN, ANY + 'ran useradd, usermod, chpasswd or a similar tool.', ['T1136.001', 'T1505.003'])
linux('133026', 13, 'network-channel', '[HIGH] jt-web: a web service account opened a raw network channel: ' + RAN, ANY + 'ran netcat or socat, or a shell command line using the network devices of bash.', ['T1059.004', 'T1095'])
linux('133031', 12, 'temporary-file-started', '[HIGH] jt-web: a web service account ran a file from a temporary or upload directory: ' + FILE, ANY + 'executed a file in /tmp, /var/tmp, /dev/shm or an upload directory, places the service itself can write to.', ['T1505.003', 'T1105'])
linux('133032', 12, 'own-file-started', '[HIGH] jt-web: a web server account ran a file it owns itself: ' + FILE, WEB + 'executed a file that belongs to the same account: written first, then started.', ['T1505.003', 'T1105'])
linux('133019', 12, 'discovery-command', '[HIGH] jt-web: a web server account ran a discovery or privilege tool: ' + RAN, WEB + 'ran whoami, id, ss, find, crontab, sudo or a similar tool.', ['T1505.003', 'T1033', 'T1082'])
linux('133027', 12, 'download-tool', '[HIGH] jt-web: a web server account ran a download, remote access or build tool: ' + RAN, WEB + 'ran curl, wget, ssh, a compiler or a similar tool.', ['T1505.003', 'T1105'])
linux('133017', 12, 'shell-started', '[HIGH] jt-web: a web server account started a shell or interpreter: ' + RAN, WEB + 'started a shell or an interpreter. If the site does start helpers, give the account the key jt_web_app in agent/jt-web.rules.', ['T1505.003', 'T1059.004'])
linux('133018', 3, 'service-started', 'jt-web: a service of a web server account was started: ' + RAN, 'The parent is systemd (process 1): the service itself, its start script or its interpreter.')
linux('133016', 3, 'known-helper', 'jt-web: a web server account ran a known helper through a shell: ' + RAN, 'One known helper and nothing else on the command line: mail(), image and PDF conversion, piped logs.')
linux('133024', 6, 'discovery-tool', 'jt-web: a web service account ran a discovery tool: {{process.name}} (uid {{user.id}}, in {{process.working_directory}})', ANY + 'ran whoami, id, uname, hostname or a similar tool. One alone also happens in start scripts; five different ones are the monitor 133025.', ['T1033', 'T1082'])
linux('133028', 5, 'remote-tool', 'jt-web: an application account ran a download, remote access or privilege tool: ' + RAN, 'An account whose audit key is jt_web_app (its application starts helpers) ran curl, ssh, sudo or a similar tool.', ['T1105'])
linux('133039', 13, 'shell-connected', '[HIGH] jt-web: a shell under a web service account opened a connection: ' + RAN, 'bash itself called connect() to an IPv4 or IPv6 address that is not the host itself.', ['T1059.004', 'T1095'])

# ================================================================== Windows, Sysmon 1
RANW = '{{process.parent.executable}} started {{process.executable}} as {{user.name}}'
W133036 = AND(ABS, TEMP)
W133009 = AND(APPSRV, SERVER_CMD, NOT(BUILD))
# RENAMED is not excluded from the rules below it: a program without version information has no
# OriginalFileName, and a negated condition on a missing field never holds. A renamed shell that also
# runs whoami gives two findings.
rule('133006', 13, AND(P1, ABS, ACCOUNT), '[HIGH] jt-web: a web service created or raised a Windows account: ' + RANW, 'A web server, PHP or SQL Server ran a command that creates an account or adds one to a group.', ['T1136.001', 'T1505.003'])
rule('133035', 13, AND(P1, ABS, RENAMED, NOT(ACCOUNT)), '[HIGH] jt-web: a web service started a renamed shell ({{process.pe.original_file_name}}): ' + RANW, 'The version information of the program says cmd or PowerShell, its file name says otherwise.', ['T1036.003', 'T1505.003'])
rule('133003', 13, AND(P1, AS, DISCOVERY, NOT(ACCOUNT)), '[HIGH] jt-web: a web service ran a discovery or download command: ' + RANW, 'A web server or SQL Server ran whoami, net user, certutil, an encoded PowerShell command or the like, directly or through a shell. The approved accounts do not apply here.', ['T1505.003', 'T1059.003', 'T1082'])
T36 = AND(P1, W133036, NOT(ACCOUNT), NOT(AND(AS, DISCOVERY)))
T4 = AND(P1, A, RUNS_SHELL, NOT(TEMP), NOT(DISCOVERY), NOT(ACCOUNT))
T7 = AND(P1, SQL, RUNS_SHELL, NOT(TEMP), NOT(DISCOVERY), NOT(ACCOUNT))
rule('133036', 12, AND(T36, NOT(APP)), '[HIGH] jt-web: a web service started a program from a temporary or upload directory: ' + RANW, 'A program in a directory the service can write to: written first, then started.', ['T1505.003', 'T1105'])
rule('133004', 12, AND(T4, NOT(APP)), '[HIGH] jt-web: a web server started a shell or script host: ' + RANW, 'A shell from a server that normally never starts one (w3wp, nginx, Caddy, Tomcat, ColdFusion). ASP.NET compiling a page (csc.exe) and php-cgi.exe are not shells.', ['T1505.003', 'T1059.003'])
rule('133007', 12, AND(T7, NOT(APP)), '[HIGH] jt-web: SQL Server started a shell (xp_cmdshell or similar): ' + RANW, 'sqlservr.exe started a shell. SQL Agent jobs run under sqlagent.exe and do not match.', ['T1505.001', 'T1059.003'])
rule('133005', 3, AND(P1, APP, OR(AND(ABS, TEMP), AND(AS, RUNS_SHELL)), NOT(ACCOUNT), OR(PHPS, NOT(DISCOVERY))), 'jt-web: a web service with an approved account started a program: ' + RANW, 'The account the service runs as is listed as approved (APPROVED in build_rules.py, the 4.x list jt-web-approved-accounts).')
rule('133008', 11, AND(P1, PHPS, OR(RUNS_SHELL, rex(CMD, N0 + '(cmd|powershell|pwsh|wscript|cscript|mshta|rundll32|regsvr32|bash|sh)' + N1), DISCOVERY), NOT(ACCOUNT), NOT(TEMP)), '[WARN] jt-web: Apache or PHP started a shell or system tool: ' + RANW, 'httpd, php-cgi, php-win or lsphp started a shell or a system tool. With the pack jt-php installed its rule 133160 reports the same start.', ['T1505.003', 'T1059.003'])
rule('133009', 12, AND(P1, W133009), '[HIGH] jt-web: an application server ran an account discovery or download command: ' + RANW, 'java, node, python, ruby or dotnet, running as a server by its command line, ran a command an application has no use for.', ['T1190', 'T1059.003', 'T1033'])
rule('133033', 5, AND(P1, JAVAW, JAVA_SRV, NOT(JENKINS), RUNS_SHELL, NOT(SERVER_CMD)), 'jt-web: a Java application server started a shell: ' + RANW, 'Some Java applications start scripts, so this alone is only something to look at.', ['T1059.003'])
rule('133034', 5, AND(P1, rex(PARENT, path(('php',))), RUNS_SHELL), 'jt-web: php.exe started a shell: ' + RANW, 'PHP on the command line (a scheduled task, a queue worker) started a shell. With the pack jt-php installed its rule 133161 reports the same start.', ['T1059.003'])

# ================================================================== Windows, Sysmon 3 and 11
CONN = AND(dict(win('3', 'sysmon'), **{'network.direction': 'egress'}),
           OR({'user.domain': 'IIS APPPOOL'}, AND({'user.domain': 'NT SERVICE'}, rex('user.name', '(mssql|tomcat|apache|nginx|w3svc).*'))),
           rex('process.executable', path(SHELL + ('certutil', 'bitsadmin'))), NOT({'destination.ip|cidr': ['127.0.0.0/8', '::1/128']}))
rule('133038', 12, CONN, '[HIGH] jt-web: a shell under a web service account opened a connection: {{process.executable}} to {{destination.ip}}:{{destination.port}} as {{user.name}}', 'Sysmon event 3 has no parent process, so the account (an IIS application pool or a service account of SQL Server, Tomcat, Apache or nginx) identifies the web service.', ['T1071.001', 'T1505.003'])
rule('133037', 6, AND(win('11', 'sysmon'), rex('process.executable', path(SERVER)), rex('file.path', '.*[.](aspx?|ashx|asmx|ascx|cshtml|php[0-9]?|phtml|jspx?|war|exe|dll|ps1|bat|cmd|vbs|hta)'), NOT(rex('file.path', '.*\\\\temporary asp[.]net files\\\\.*'))), 'jt-web: a web server wrote a script or program: {{file.path}} by {{process.executable}}', 'Also what a CMS update or a war file being unpacked looks like, so it is only something to look at.', ['T1505.003'])

# ================================================================== Windows, Security 4688
RANS = '{{process.parent.executable}} started {{process.executable}} as {{user.name}}'
rule('133044', 13, AND(S1, ABS, DISCOVERY), '[HIGH] jt-web: a web service ran a discovery or download command (event 4688): ' + RANS + '', 'As 133003, from Security 4688 for hosts without Sysmon. Needs the policy that records command lines.', ['T1505.003', 'T1059.003', 'T1082'])
NOCMD = {CMD + '|exists': False}
T43 = AND(S1, ABS, RUNS_SHELL, OR(NOCMD, NOT(DISCOVERY)))
rule('133043', 12, AND(T43, NOT(APP)), '[HIGH] jt-web: a web service started a shell or script host (event 4688): ' + RANS, 'As 133004 and 133007, from Security 4688 for hosts without Sysmon.', ['T1505.003', 'T1059.003'])
rule('133045', 3, AND(T43, APP), 'jt-web: a web service with an approved account started a shell (event 4688): ' + RANS, 'The account is listed as approved (APPROVED in build_rules.py).')


def flatten(e):
    if isinstance(e, dict) or e[0] == 'not':
        return e
    out = []
    for x in e[1:]:
        x = flatten(x)
        if not isinstance(x, dict) and x[0] == e[0]:
            out.extend(x[1:])
        else:
            out.append(x)
    return (e[0],) + tuple(out)

docs, most = [], 0
for rid, l4, expr, title, desc, tech in RULES:
    sels = {}
    cond = render(flatten(nnf(expr)), sels)
    ops = len(re.findall(r'\b(and|or|not)\b', cond))
    most = max(most, ops)
    assert ops <= 128, '%s: %d logical operators, the detector allows 128' % (rid, ops)
    d = {'metadata': {'title': title, 'author': 'Jason Tools', 'description': desc,
                      'references': ['Migrated from jt-web 4.x rule %s' % rid]},
         'sigma_id': 'jt-web-%s' % rid, 'enabled': True, 'status': 'experimental',
         'level': level(l4), 'logsource': {'product': 'jt-web'}, 'detection': {'condition': cond, **sels}}
    if tech:
        d['mitre'] = mitre(tech)
    d['tags'] = ['jt.rule.%s' % rid, 'jt.pack.jt-web']
    docs.append(d)

HEAD = '''# jt-web rules for Wazuh 5.x, part 3 (beta): a web service starts a program. GENERATED by
# ../build_rules.py, edit that file and not this one.
#   Linux     133014, 133016-133019, 133024, 133026-133029, 133031, 133032, 133039: the action the
#             decoder 60-jt-web-audit.yml settled on; 133025 is a monitor (monitors/jt-web.yml)
#   Windows   133003-133009, 133033-133038 (Sysmon 1, 3, 11), 133043-133045 (Security 4688): events of
#             the standard windows integration, which needs a Wazuh 5.0 agent on the host
# Matching is Lucene regular expressions (|re): case-insensitive through [xX] classes, [\\\\] for a
# backslash, . for a slash. A rule excludes the ones 4.x tried before it on the same event.
# Levels: 4.x 3 -> informational, 5-6 -> low, 7-8 -> medium, 10-12 -> high, 13 -> critical.
'''


class Dumper(yaml.SafeDumper):
    pass


def _str(d, s):
    style = '"' if any(c in s for c in ':#{}[]\'"\\|*&!%@`,?\t') or s != s.strip() else None
    return d.represent_scalar('tag:yaml.org,2002:str', s, style=style)


Dumper.add_representer(str, _str)

with open(OUT, 'w') as fh:
    fh.write(HEAD)
    for d in docs:
        fh.write('\n')
        fh.write(yaml.dump([d], Dumper=Dumper, sort_keys=False, allow_unicode=True, width=10000))
print(len(docs), 'rules', max(len(json.dumps(d)) for d in docs), 'bytes max', most, 'operators max')
