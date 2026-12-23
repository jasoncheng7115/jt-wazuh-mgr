#!/usr/bin/env python3
"""Generate rules/jt-win-attack.yml (next to this file) from readable patterns: python3 build_rules.py

Pattern templates are Lucene regular expressions (what the 5.0 GA detectors run for Sigma |re:
anchored on the whole value, no \\b \\s \\d, no look-around) written in lower case:
  letters outside [...] become [xX]; classes are written with both cases where it matters
  {B}  word start at the beginning of the value or of a top-level alternative: (.*[^A-Za-z0-9_])?
  {E}  word end at the end of the value:                                      ([^A-Za-z0-9_].*)?
  {M}  \\b.*\\b between two words:                                              [^A-Za-z0-9_](.*[^A-Za-z0-9_])?
  {S}  whitespace (space or tab)
  {O}  a Windows option prefix (- / and the like): any character that is not a word character or space
  {D}  an option prefix as a class of its own, - or slash (the class [,-0] holds , - . slash 0): used
       where {O} would also take the space in front of a word
  {P}  what may stand before a PowerShell command: whitespace, a quote, ( ; | { = , ` &
  {Q}  what may stand after it: whitespace, a quote, ( ) ; | $ ` &
  {1}  the program at the start of a command line (quoted or not)
  \\    a literal backslash -> [\\]   (a backslash in the value is matched literally by the detector,
                                     but the value must still be a valid Java regex)
A slash cannot be written at all (the detector's query parser ends the expression there): use . or {O}.
"""
import json
import os
import re
import sys

import yaml

OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'rules', 'jt-win-attack.yml')
W = 'A-Za-z0-9_'
TOK = {'{B}': '(.*[^%s])?' % W, '{E}': '([^%s].*)?' % W, '{M}': '[^%s](.*[^%s])?' % (W, W),
       '{S}': '[^!-~]', '{O}': '[^%s"\']' % W, '{D}': '[,-0]',
       '{P}': '([^!-~]|["\'(;|{=,`&])', '{Q}': '([^!-~]|["\'();|$`&])',
       '{1}': '("[^"]*"|[!#-~][!-~]*)'}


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


def ci_full(values):
    return rx('(%s)' % '|'.join(values))


# ------------------------------------------------------------------ MITRE (classic tactic names)
TECH = {
    'T1490': ('Inhibit System Recovery', ['impact']),
    'T1036': ('Masquerading', ['defense-evasion']),
    'T1070': ('Indicator Removal', ['defense-evasion']),
    'T1070.001': ('Clear Windows Event Logs', ['defense-evasion']),
    'T1562': ('Impair Defenses', ['defense-evasion']),
    'T1562.001': ('Disable or Modify Tools', ['defense-evasion']),
    'T1562.002': ('Disable Windows Event Logging', ['defense-evasion']),
    'T1562.004': ('Disable or Modify System Firewall', ['defense-evasion']),
    'T1562.006': ('Indicator Blocking', ['defense-evasion']),
    'T1003': ('OS Credential Dumping', ['credential-access']),
    'T1003.001': ('LSASS Memory', ['credential-access']),
    'T1218': ('System Binary Proxy Execution', ['defense-evasion']),
    'T1218.004': ('InstallUtil', ['defense-evasion']),
    'T1218.005': ('Mshta', ['defense-evasion']),
    'T1218.007': ('Msiexec', ['defense-evasion']),
    'T1218.009': ('Regsvcs/Regasm', ['defense-evasion']),
    'T1218.010': ('Regsvr32', ['defense-evasion']),
    'T1218.011': ('Rundll32', ['defense-evasion']),
    'T1112': ('Modify Registry', ['defense-evasion']),
    'T1090': ('Proxy', ['command-and-control']),
    'T1204': ('User Execution', ['execution']),
    'T1204.002': ('Malicious File', ['execution']),
    'T1566': ('Phishing', ['initial-access']),
    'T1566.001': ('Spearphishing Attachment', ['initial-access']),
    'T1105': ('Ingress Tool Transfer', ['command-and-control']),
    'T1197': ('BITS Jobs', ['defense-evasion', 'persistence']),
    'T1127': ('Trusted Developer Utilities Proxy Execution', ['defense-evasion']),
    'T1127.001': ('MSBuild', ['defense-evasion']),
    'T1059': ('Command and Scripting Interpreter', ['execution']),
    'T1059.001': ('PowerShell', ['execution']),
    'T1027': ('Obfuscated Files or Information', ['defense-evasion']),
    'T1543': ('Create or Modify System Process', ['persistence', 'privilege-escalation']),
    'T1543.003': ('Windows Service', ['persistence', 'privilege-escalation']),
    'T1569': ('System Services', ['execution']),
    'T1569.002': ('Service Execution', ['execution']),
    'T1055': ('Process Injection', ['defense-evasion', 'privilege-escalation']),
    'T1055.012': ('Process Hollowing', ['defense-evasion', 'privilege-escalation']),
    'T1021': ('Remote Services', ['lateral-movement']),
    'T1021.002': ('SMB/Windows Admin Shares', ['lateral-movement']),
    'T1068': ('Exploitation for Privilege Escalation', ['privilege-escalation']),
    'T1014': ('Rootkit', ['defense-evasion']),
    'T1563': ('Remote Service Session Hijacking', ['lateral-movement']),
    'T1563.002': ('RDP Hijacking', ['lateral-movement']),
    'T1567': ('Exfiltration Over Web Service', ['exfiltration']),
    'T1102': ('Web Service', ['command-and-control']),
    'T1087': ('Account Discovery', ['discovery']),
    'T1082': ('System Information Discovery', ['discovery']),
    'T1016': ('System Network Configuration Discovery', ['discovery']),
}
TACTIC = {'impact': ('TA0040', 'Impact'), 'defense-evasion': ('TA0005', 'Defense Evasion'),
          'credential-access': ('TA0006', 'Credential Access'), 'command-and-control': ('TA0011', 'Command and Control'),
          'execution': ('TA0002', 'Execution'), 'initial-access': ('TA0001', 'Initial Access'),
          'persistence': ('TA0003', 'Persistence'), 'privilege-escalation': ('TA0004', 'Privilege Escalation'),
          'lateral-movement': ('TA0008', 'Lateral Movement'), 'exfiltration': ('TA0010', 'Exfiltration'),
          'discovery': ('TA0007', 'Discovery')}


def mitre(ids):
    tac, tech, sub = [], [], []
    for i in ids:
        for t in TECH[i][1]:
            if TACTIC[t] not in tac:
                tac.append(TACTIC[t])
        if '.' in i:
            sub.append((i, TECH[i][0]))
            p = i.split('.')[0]
            if (p, TECH[p][0]) not in tech:
                tech.append((p, TECH[p][0]))
        elif (i, TECH[i][0]) not in tech:
            tech.append((i, TECH[i][0]))
    m = {'tactic': {'id': [a for a, _ in tac], 'name': [b for _, b in tac]},
         'technique': {'id': [a for a, _ in tech], 'name': [b for _, b in tech]}}
    if sub:
        m['subtechnique'] = {'id': [a for a, _ in sub], 'name': [b for _, b in sub]}
    return m


def level(l4):
    return 'critical' if l4 >= 13 else 'high' if l4 >= 10 else 'medium' if l4 >= 6 else 'low' if l4 >= 4 else 'informational'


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


# ------------------------------------------------------------------ shared selections
WIN = {'wazuh.integration.name': 'windows'}


def sysmon(code):
    return dict(WIN, **{'event.code': code if isinstance(code, str) else code, 'event.dataset': 'sysmon'})


PROC = sysmon('1')


def img(*names):
    return {'process.executable|re': ci_file(names)}


def orig(*names):
    return {'process.pe.original_file_name|re': ci_full([n.replace('.', '[.]') for n in names])}


def cmd(*tmpl):
    return {'process.command_line|re': [rx(t) for t in tmpl] if len(tmpl) > 1 else rx(tmpl[0])}


def tool(name, *args):
    """(main, renamed) conditions: args is the first thing given to the program.

    A regular expression alone cannot say "at the start of the command line" in logtest, which
    searches. So the main rule reads the arguments after the tool's own name, and only when the
    command line does not hold that name (it is chosen by the caller) after the first word."""
    named = ["{B}%s([.]exe)?[\"']?{S}+%s" % (name, a) for a in args]
    first = ['{1}{S}+' + a for a in args]
    return OR(cmd(*named), AND(cmd(*first), NOT(cmd('.*%s.*' % name)))), cmd(*first)


def parent(*names):
    return {'process.parent.executable|re': ci_file(names)}


RULES = []


def rule(rid, l4, group, binaries, expr, title, desc, tech, base=None, excl=True, note=None, skip=()):
    RULES.append(dict(id=rid, l4=l4, group=group, bins=set(binaries) if binaries is not None else None,
                      expr=expr, title=title, desc=desc, tech=tech, base=base, excl=excl, note=note, skip=skip))


# ================================================================== process creation (Sysmon 1)
# ---- inhibit system recovery
# shrinking: any number of bytes or KB, or up to 999 MB (4.x: \d+\s*(b|kb)?|\d{1,3}\s*mb, then the end):
# written as "a number" and not "GB and more, % or 1000 MB and more", which works whether the
# expression is matched on the whole value (detector) or searched (logtest)
VSS = OR(cmd('{B}delete{S}+shadows{E}'),
         AND(cmd("{B}resize{S}+shadowstorage[^%s].*.maxsize=[\"']?[0-9].*" % W),
             NOT(cmd("{B}.*maxsize=[\"']?([0-9]+{S}*(gb|tb|pb|eb|%)|[0-9]{4,}{S}*mb).*".replace('{B}', '')))))
rule('134001', 13, 'proc', ['vssadmin'], AND(img('vssadmin'), VSS),
     '[HIGH] Shadow copies deleted or shrunk with vssadmin, a ransomware step: started by {{process.parent.executable}} as {{user.name}}',
     'vssadmin deletes the shadow copies or shrinks the shadow storage below 1000 MB (which deletes the existing copies), the step ransomware takes before encrypting.',
     ['T1490'])
rule('134002', 13, 'proc', ['vssadmin'], AND(orig('vssadmin.exe'), NOT(img('vssadmin')), VSS),
     '[HIGH] Shadow copies deleted or shrunk with a renamed vssadmin, a ransomware step: {{process.executable}} started by {{process.parent.executable}}',
     'A copy of vssadmin under another name (recognised by the OriginalFileName in its version information) deletes or shrinks the shadow copies.',
     ['T1490', 'T1036'])
rule('134003', 13, 'proc', None,
     cmd("{B}wmic([.]exe)?[\"']?{S}+(.*{S})?[\"']?(win32_)?shadowcopy[\"']?{S}+([^|;&]*{S})?[\"']?delete{E}",
         "{1}{S}+[\"']?(win32_)?shadowcopy[\"']?{S}+([^|;&]*{S})?[\"']?delete{E}",
         '{B}shadowcopy{S}+delete({S}[^|]*)?[|]{S}*wmic.*',
         '.*win32_shadowcopy.*([.]delete[(]|[^%s]delete[(][)]|remove-ciminstance|remove-wmiobject|[|]{S}*(rcim|rwmi)([^%s].*)?).*' % (W, W)),
     '[HIGH] Shadow copies deleted through WMI, a ransomware step: {{process.executable}} started by {{process.parent.executable}}',
     'wmic shadowcopy delete, or PowerShell deleting Win32_ShadowCopy objects (Delete(), Remove-CimInstance, Remove-WmiObject). Listing shadow copies does not match.',
     ['T1490'])
WBA = ('{B}delete{S}+(catalog|systemstatebackup|backup){E}',)
rule('134004', 13, 'proc', ['wbadmin'], AND(img('wbadmin'), cmd(*WBA)),
     '[HIGH] Windows backup catalogue or backups deleted with wbadmin: started by {{process.parent.executable}} as {{user.name}}',
     'wbadmin delete catalog, delete systemstatebackup or delete backup: the backups a recovery would need are gone.',
     ['T1490'])
rule('134005', 13, 'proc', ['wbadmin'], AND(orig('wbadmin.exe'), NOT(img('wbadmin')), cmd(*WBA)),
     '[HIGH] Windows backup catalogue or backups deleted with a renamed wbadmin: {{process.executable}} started by {{process.parent.executable}}',
     'A renamed copy of wbadmin deletes the backup catalogue or backups.',
     ['T1490', 'T1036'])
BCD = ("{B}recoveryenabled{S}+[\"']?(no|off|0|false){E}", "{B}bootstatuspolicy{S}+[\"']?ignoreallfailures{E}")
rule('134006', 13, 'proc', ['bcdedit'], AND(img('bcdedit'), cmd(*BCD)),
     '[HIGH] Windows boot recovery switched off with bcdedit: started by {{process.parent.executable}} as {{user.name}}',
     'bcdedit sets recoveryenabled No or bootstatuspolicy ignoreallfailures, so Windows cannot start its recovery environment.',
     ['T1490'])
rule('134007', 13, 'proc', ['bcdedit'], AND(orig('bcdedit.exe'), NOT(img('bcdedit')), cmd(*BCD)),
     '[HIGH] Windows boot recovery switched off with a renamed bcdedit: {{process.executable}} started by {{process.parent.executable}}',
     'A renamed copy of bcdedit switches off boot recovery.',
     ['T1490', 'T1036'])

# ---- event logs
WEV, WEV2 = tool('wevtutil', "({D}[!-~]+{S}+)*[\"']?((cl|clear-log)[\"']?{S}.*|(sl|set-log)[\"']?{S}"
                 "(.*({S}|[\"']))?{D}e(nabled)?:[\"']?(false|0){E})")
rule('134010', 12, 'proc', ['wevtutil'], AND(img('wevtutil'), WEV),
     '[HIGH] Event log cleared or disabled with wevtutil: started by {{process.parent.executable}} as {{user.name}}',
     'wevtutil cl / clear-log empties a channel (Sysmon, PowerShell, System, ...); sl /e:false switches one off.',
     ['T1070.001', 'T1562.002'])
rule('134011', 12, 'proc', ['wevtutil'], AND(orig('wevtutil.exe'), NOT(img('wevtutil')), WEV2),
     '[HIGH] Event log cleared or disabled with a renamed wevtutil: {{process.executable}} started by {{process.parent.executable}}',
     'A renamed copy of wevtutil clears or disables an event log.',
     ['T1070.001', 'T1036'])
rule('134012', 12, 'proc', None,
     cmd('.*{P}(clear-eventlog|remove-eventlog|clear-winevent)({Q}.*)?', '.*[.]clearlog[(].*'),
     '[HIGH] Event log cleared from PowerShell or .NET: {{process.executable}} started by {{process.parent.executable}}',
     'Clear-EventLog, Remove-EventLog, Clear-WinEvent or EventLogSession.ClearLog in a command line.',
     ['T1070.001'])

# ---- LSASS dumps
rule('134015', 14, 'proc', None,
     cmd("{B}comsvcs([.]dll)?[\"']?([^!-~]|,)+[\"']?(minidump.*|[#]{S}*[+]?0*24{E}|[#]-[0-9]+.*)"),
     '[CRITICAL] Process memory dumped with comsvcs.dll MiniDump, the usual LSASS dump without tools: {{process.executable}} started by {{process.parent.executable}}',
     'rundll32 calls MiniDump in comsvcs.dll (by name or by ordinal 24), the common way to dump LSASS with only Windows binaries. Does not depend on Sysmon event 10.',
     ['T1003.001', 'T1218.011'])
rule('134016', 14, 'proc', None,
     AND(cmd(".*{S}[\"']?lsass([.]exe)?[\"']?({S}.*)?"), cmd('.*{S}{O}m[ap]{E}')),
     '[CRITICAL] Full memory dump of lsass requested (procdump-style -ma): {{process.executable}} started by {{process.parent.executable}}',
     'A command line names lsass and asks for a full (-ma) or mini (-mp) dump, as procdump and its clones do.',
     ['T1003.001'])
rule('134017', 14, 'proc', None,
     cmd("{B}rdrleakdiag([.]exe)?[\"']?{S}.*{O}fullmemdmp{E}"),
     '[CRITICAL] Full process memory dump with rdrleakdiag: {{process.executable}} started by {{process.parent.executable}}',
     'rdrleakdiag /fullmemdmp writes the full memory of a process (often LSASS) to disk.',
     ['T1003.001'])
rule('134018', 12, 'proc', None,
     cmd("{B}sqldumper([.]exe)?[\"']?{S}+[0-9]+{S}+[0-9]+{S}+0x0*1100{E}",
         "{B}createdump([.]exe)?[\"']?{S}(.*{S})?(-u|--full){E}"),
     '[HIGH] Full process memory dump with a signed Microsoft dump tool: {{process.executable}} started by {{process.parent.executable}}',
     'sqldumper with the full-dump flags (0x01100) or the .NET createdump asked for a full dump: signed dump tools used on LSASS.',
     ['T1003.001'])

# ---- security services and monitoring
SVC20 = 'windefend|wdnissvc|wdnisdrv|wdfilter|wdboot|mdcoresvc|mpssvc|wscsvc|securityhealthservice'
SVC21 = 'sysmondrv|wazuhsvc|ossecsvc'


def svc(special, plain):
    """The service has to be the name the command is given. plain holds the names that are ordinary
    words elsewhere (a container called sense): only sc, net and the PowerShell commands count."""
    names = special + '|' + plain
    given = "[\"']?(%s)([\"',;|&)}].*|{S}.*)?" % names
    # sc and net apart from the PowerShell commands: one expression for both had 1,400 automaton
    # states and took 0.6 s of processor time for every rule that holds it
    return ("(.*[^-.%s])?(sc|net1?)([.]exe)?[\"']?{S}+([!-~]+{S}+)?[\"']?(stop|delete)[\"']?{S}+" % W + given,
            "{B}(stop-service|remove-service|spsv)({S}([^;|&\"']|[\"'][!#-&(-~]*[\"'])*)?({S}|,)" + given,
            # further on in a list of names, after a quoted name
            "{B}(stop-service|remove-service|spsv){S}[^;|&]*[\"']{S}*,{S}*" + given,
            "{1}{S}+[\"']?(stop|delete)[\"']?{S}+[\"']?(%s)[\"']?({S}.*)?" % special,
            "{B}(config|set-service({S}+-name)?){S}+[\"']?(%s)[\"']?{S}[^;|&]*(start=|-startuptype({S}|:)){S}*[\"']?disabled.*" % names)


rule('134020', 12, 'proc', None, cmd(*svc(SVC20, 'sense')),
     '[HIGH] Security service stopped, disabled or deleted: {{process.executable}} started by {{process.parent.executable}}',
     'sc / net stop, sc delete, sc config start= disabled, Stop-Service, Set-Service -StartupType Disabled or Remove-Service on Microsoft Defender, Windows Firewall or Security Center services.',
     ['T1562.001'])
rule('134021', 13, 'proc', None,
     cmd(*(svc(SVC21, 'sysmon64|sysmon|eventlog') + ("{B}fltmc([.]exe)?[\"']?{S}+(unload|detach){S}+[\"']?sysmondrv{E}",
                         "{B}sysmon(64)?([.]exe)?[\"']?{S}+-u{E}"))),
     '[HIGH] Monitoring itself stopped, disabled or unloaded (Sysmon, Wazuh agent or EventLog): {{process.executable}} started by {{process.parent.executable}}',
     'Sysmon, its driver, the Wazuh agent or the EventLog service stopped, disabled, deleted or unloaded (sc, net, PowerShell, fltmc unload SysmonDrv, Sysmon64 -u).',
     ['T1562.001', 'T1562.002'])

# ---- Defender exclusions
rule('134030', 12, 'proc', None,
     cmd('{B}(add|set)-mppreference{E}{S}-exclusion(path|process|extension|ipaddress){E}'.replace('{E}{S}', '([^%s].*)?{S}' % W)),
     '[HIGH] Microsoft Defender exclusion added: {{process.executable}} started by {{process.parent.executable}}',
     'Add-MpPreference or Set-MpPreference with -ExclusionPath, -ExclusionProcess, -ExclusionExtension or -ExclusionIpAddress.',
     ['T1562.001'])

# ---- firewall, port forwarding
# The program is not a condition of these three; it only limits which rules they exclude (netsh or
# Set-NetFirewallProfile can stand in a cmd or PowerShell command line).
NETSH = ('netsh', 'cmd', 'powershell', 'pwsh')
rule('134035', 10, 'proc', NETSH,
     cmd('{B}advfirewall{S}+set{S}+[!-~]+{S}+state{S}+off{E}', '{B}firewall{S}+set{S}+opmode{S}+(mode{S}*={S}*)?disable.*'),
     'Windows Firewall switched off with netsh: started by {{process.parent.executable}} as {{user.name}}',
     'netsh advfirewall set <profile> state off, or the legacy netsh firewall set opmode disable.',
     ['T1562.004'])
rule('134036', 10, 'proc', NETSH[1:],
     cmd("{B}set-netfirewallprofile({S}[^;|]*)?{S}-enabled({S}|:)*[\"']?(false|0|[$]false){E}"),
     'Windows Firewall profile switched off from PowerShell: started by {{process.parent.executable}} as {{user.name}}',
     'Set-NetFirewallProfile -Enabled False.',
     ['T1562.004'])
rule('134037', 12, 'proc', NETSH,
     cmd('{B}interface{S}+portproxy{S}+(add|set){S}.*'),
     '[HIGH] Port forwarding set up with netsh portproxy: started by {{process.parent.executable}} as {{user.name}}',
     'netsh interface portproxy add or set: the host now forwards a port, a common pivot.',
     ['T1090'])

# ---- documents starting programs
OFFICE = ('winword', 'excel', 'powerpnt', 'outlook', 'onenote', 'onenotem', 'msaccess', 'mspub', 'acrord32',
          'acrobat', 'foxitpdfreader', 'foxitreader', 'wps', 'et', 'wpp')
SHELLS = ('cmd', 'powershell', 'pwsh', 'wscript', 'cscript', 'mshta', 'rundll32', 'regsvr32', 'certutil',
          'bitsadmin', 'msiexec', 'schtasks', 'wmic', 'msbuild', 'curl')
rule('134040', 12, 'proc', SHELLS, AND(parent(*OFFICE), img(*SHELLS)),
     '[HIGH] Office document or PDF reader started a shell or script host: {{process.parent.executable}} started {{process.executable}} as {{user.name}}',
     'Word, Excel, PowerPoint, Outlook, OneNote, Access, Publisher, Acrobat, Foxit or WPS started cmd, PowerShell, a script host, mshta, rundll32, regsvr32, certutil, bitsadmin, msiexec, schtasks, wmic, MSBuild or curl.',
     ['T1204.002', 'T1566.001'])
rule('134041', 12, 'proc', SHELLS,
     AND(parent(*OFFICE), orig(*[s + ('.dll' if s == 'pwsh' else '.exe') for s in SHELLS])),
     '[HIGH] Office document or PDF reader started a renamed shell or script host: {{process.parent.executable}} started {{process.executable}} ({{process.pe.original_file_name}})',
     'An Office program or PDF reader started a renamed copy of a shell or script host (recognised by its OriginalFileName).',
     ['T1204.002', 'T1036'])

# ---- signed binary proxy execution
REGSVR = OR(cmd(".*{O}i:{S}*[\"']?(https?:..|\\\\\\\\[^\\\\]).*"),
            AND(cmd(".*{O}i:{S}*[\"']?[!#-&(-~].*"), cmd('{B}scrobj([.]dll)?{E}')))
rule('134045', 12, 'proc', ['regsvr32'], AND(img('regsvr32'), REGSVR),
     '[HIGH] regsvr32 running a remote or script component: started by {{process.parent.executable}} as {{user.name}}',
     'regsvr32 /i: with a URL or a network share, or /i: together with scrobj.dll. Registering scrobj.dll alone (a repair of Windows scripting) does not match.',
     ['T1218.010'])
rule('134046', 12, 'proc', ['regsvr32'], AND(orig('regsvr32.exe'), NOT(img('regsvr32')), REGSVR),
     '[HIGH] Renamed regsvr32 running a remote or script component: {{process.executable}} started by {{process.parent.executable}}',
     'A renamed copy of regsvr32 runs a remote or script component.',
     ['T1218.010', 'T1036'])
MSHTA, MSHTA2 = tool('mshta', "[\"']?(https?:..|javascript:|vbscript:|about:).*")
rule('134047', 12, 'proc', ['mshta'], AND(img('mshta'), MSHTA),
     '[HIGH] mshta running remote or inline script: started by {{process.parent.executable}} as {{user.name}}',
     'mshta given a URL or inline javascript:, vbscript: or about: script as the page to open. A URL passed as a parameter to a local page does not match.',
     ['T1218.005'])
rule('134048', 12, 'proc', ['mshta'], AND(orig('mshta.exe'), NOT(img('mshta')), MSHTA2),
     '[HIGH] Renamed mshta running remote or inline script: {{process.executable}} started by {{process.parent.executable}}',
     'A renamed copy of mshta runs remote or inline script.',
     ['T1218.005', 'T1036'])
URLDLL = "{B}url([.]dll)?[\"']?{S}*,{S}*(openurla?|fileprotocolhandler){S}+[\"']?"
RUNEXT = 'exe|com|scr|pif|bat|cmd|ps1|vbs|vbe|js|jse|wsf|wsh|hta|sct|msi|cpl|lnk|url|jar'
INLINE = '(javascript|vbscript):.*'


def rundll(inline):
    return OR(inline, cmd("{B}advpack([.]dll)?[\"']?{S}*,{S}*[#]?registerocx{E}",
                          "{B}pcwutl([.]dll)?[\"']?{S}*,{S}*launchapplication{E}",
                          URLDLL + '(javascript|vbscript|ms-appinstaller|ms-msdt|ms-officecmd|search(-ms)?|shell):.*'),
              AND(cmd(URLDLL + "[^\"]*[.](%s)[\"']?{S}*" % RUNEXT), NOT(cmd(URLDLL + '(https?:|mailto:).*'))))


RUNDLL, RUNDLL2 = [rundll(x) for x in tool('rundll32', "[\"']?" + INLINE)]
rule('134049', 12, 'proc', ['rundll32'], AND(img('rundll32'), RUNDLL),
     '[HIGH] rundll32 used to run script or another program: started by {{process.parent.executable}} as {{user.name}}',
     'rundll32 with inline javascript:, url.dll OpenURL / FileProtocolHandler on a program, a script or an installer protocol (not a web or mail link or a plain document), advpack RegisterOCX or pcwutl LaunchApplication.',
     ['T1218.011'])
rule('134050', 12, 'proc', ['rundll32'], AND(orig('rundll32.exe'), NOT(img('rundll32')), RUNDLL2),
     '[HIGH] Renamed rundll32 used to run script or another program: {{process.executable}} started by {{process.parent.executable}}',
     'A renamed copy of rundll32 runs script or another program.',
     ['T1218.011', 'T1036'])
MSIEXEC = cmd(".*({S}|[\"']|{O}q[nbrf]?[-+!]*){D}(i|package|a|j[mu]?|f[a-z]*|p|update|x|uninstall|t){S}*[\"']?https?:.*",
              ".*({S}|[\"'])(transforms|patch)=[\"']?([^\"'=]*;)?[@|]?https?:.*")
rule('134051', 10, 'proc', ['msiexec'], AND(img('msiexec'), MSIEXEC),
     'msiexec installing a package or applying a transform or patch straight from a URL: started by {{process.parent.executable}} as {{user.name}}',
     'msiexec given an http or https URL as the package (/i, /package, /a, /j, /f, /p, /x) or as the value of TRANSFORMS= or PATCH=. A local package that receives a URL in a property of its own does not match.',
     ['T1218.007', 'T1105'])
rule('134052', 10, 'proc', ['msiexec'], AND(orig('msiexec.exe'), NOT(img('msiexec')), MSIEXEC),
     'Renamed msiexec installing a package or applying a transform or patch straight from a URL: {{process.executable}} started by {{process.parent.executable}}',
     'A renamed copy of msiexec installs a package, or applies a transform or patch, from a URL.',
     ['T1218.007', 'T1036'])
BITS = (".*({S}|[\"']|[.]exe){D}(transfer|addfile|setnotifycmdline){E}",)
rule('134053', 12, 'proc', ['bitsadmin'], AND(img('bitsadmin'), cmd(*BITS)),
     '[HIGH] bitsadmin download or job command: started by {{process.parent.executable}} as {{user.name}}',
     'bitsadmin /transfer or /addfile downloads; /SetNotifyCmdLine runs a program when a job ends (persistence). Windows Update uses the BITS API, not bitsadmin.exe.',
     ['T1197', 'T1105'])
rule('134054', 12, 'proc', ['bitsadmin'], AND(orig('bitsadmin.exe'), NOT(img('bitsadmin')), cmd(*BITS)),
     '[HIGH] Renamed bitsadmin download or job command: {{process.executable}} started by {{process.parent.executable}}',
     'A renamed copy of bitsadmin downloads or sets a job command.',
     ['T1197', 'T1036'])
DOTNET = ('msbuild', 'installutil', 'regasm', 'regsvcs')
USERDIR = ('[A-Za-z]:\\\\(users\\\\public\\\\|users\\\\[^\\\\]+\\\\(appdata\\\\local\\\\temp|appdata\\\\roaming|downloads|desktop)\\\\'
           '|windows\\\\temp\\\\|programdata\\\\[^\\\\"]+[.][A-Za-z0-9][A-Za-z0-9]).*')
# the project, response file or logger given to the tool, or the tool itself in such a folder
CODEARG = ".*({S}[\"']?[@]?|{D}(l|logger|dl|distributedlogger):([!#-&(-:<-~]*,)?[\"']?)"
USERCODE = OR(cmd(CODEARG + USERDIR, CODEARG + '\\\\\\\\[A-Za-z0-9].*'),
              {'process.executable|re': [rx(USERDIR), rx('\\\\\\\\[A-Za-z0-9].*')]})
rule('134055', 12, 'proc', DOTNET, AND(img(*DOTNET), USERCODE),
     '[HIGH] .NET build or registration tool given code from a user-writable folder or share: {{process.executable}} started by {{process.parent.executable}}',
     'MSBuild, InstallUtil, RegAsm or RegSvcs given a file in Public, Temp, Roaming, Downloads, Desktop, Windows\\Temp, the root of ProgramData or a share. Projects under source\\repos or Documents do not match, nor do output, log or package folders given in a property.',
     ['T1127.001', 'T1218.004', 'T1218.009'])
rule('134056', 12, 'proc', DOTNET, AND(orig(*[d + '.exe' for d in DOTNET]), NOT(img(*DOTNET)), USERCODE),
     '[HIGH] Renamed .NET build or registration tool given code from a user-writable folder or share: {{process.executable}} started by {{process.parent.executable}}',
     'A renamed copy of MSBuild, InstallUtil, RegAsm or RegSvcs given a file from a user-writable folder.',
     ['T1127.001', 'T1036'])

# ---- PowerShell
# the programs only limit which rules this one excludes (any program that can be given a PowerShell
# command to start); the program is not a condition
rule('134060', 12, 'proc', SHELLS,
     AND(cmd('.*{P}(iex|invoke-expression)({Q}.*)?'),
         cmd('.*(downloadstring|downloaddata|downloadfile|net[.]webclient).*',
             '.*{P}(invoke-webrequest|iwr|invoke-restmethod|irm|start-bitstransfer)({Q}.*)?')),
     '[HIGH] PowerShell downloading and running code in one command: {{process.executable}} started by {{process.parent.executable}}',
     'IEX (Invoke-Expression) together with a download (DownloadString, Invoke-WebRequest, Net.WebClient, Start-BitsTransfer, ...) in one command line.',
     ['T1059.001', 'T1105'])
ENCOPT = "{S}{D}(e|ec|enc?|enco|encod|encode|encoded|encodedc[a-z]*){S}+[\"']?"
ENC = AND(cmd('.*' + ENCOPT + "[A-Za-z0-9+.-9]{20,}(=*|=*([\"']|{S}).*)"),
          NOT(cmd('.*{S}{D}(f|fi|fil|file|c|com[a-z]*){S}.*' + ENCOPT + '.*')))    # what follows -File or -Command
#                                                                                    belongs to the script
# Management tools that send encoded commands on purpose (4.x CDB list jt-win-attack-encoded-parents):
# add their full path here (any letter case). The shipped entry is a placeholder no program has.
APPROVED = {'process.parent.executable|re': [rx(p.replace('\\', '\\\\').replace('.', '[.]')) for p in
                                             ['C:\\Program Files\\Example Management Agent\\agent.exe']]}
PS_PARENT = parent('powershell', 'pwsh')       # PowerShell starting PowerShell encoded: built-in 92057 (4.x)
rule('134061', 10, 'proc', ['powershell', 'pwsh'], AND(img('powershell', 'pwsh'), ENC, NOT(PS_PARENT)),
     'PowerShell encoded command started by {{process.parent.executable}} as {{user.name}}',
     'PowerShell -EncodedCommand (any accepted abbreviation) started by a parent other than PowerShell: Explorer, Office, a browser, a script host, a service.',
     ['T1059.001', 'T1027'], note='approved')
rule('134062', 10, 'proc', ['powershell', 'pwsh'], AND(orig('powershell.exe', 'pwsh.dll'), NOT(img('powershell', 'pwsh')), ENC, NOT(PS_PARENT)),
     'PowerShell (renamed) encoded command: {{process.executable}} started by {{process.parent.executable}}',
     'A renamed copy of PowerShell runs an encoded command.',
     ['T1059.001', 'T1027', 'T1036'], note='approved')
rule('134063', 3, 'proc', ['powershell', 'pwsh'],
     AND(OR(img('powershell', 'pwsh'), orig('powershell.exe', 'pwsh.dll')), ENC, NOT(PS_PARENT), APPROVED),
     'PowerShell encoded command from an approved management tool: {{process.parent.executable}}',
     'An encoded PowerShell command from a management tool listed as approved in this rule and in 134061 / 134062 (the 4.x list jt-win-attack-encoded-parents).',
     ['T1059.001'], skip=('134061', '134062'))

# ---- tscon
TSCON = AND(cmd('.*{O}dest:.*'), {'user.name|re': rx('system')})
rule('134085', 13, 'proc', ['tscon'], AND(img('tscon'), TSCON),
     '[HIGH] RDP session taken over with tscon as SYSTEM: started by {{process.parent.executable}} as {{user.name}}',
     'tscon /dest: running as SYSTEM connects another user\'s session without their password.',
     ['T1563.002'])
rule('134086', 13, 'proc', ['tscon'], AND(orig('tscon.exe'), NOT(img('tscon')), TSCON),
     '[HIGH] RDP session taken over with a renamed tscon as SYSTEM: {{process.executable}} started by {{process.parent.executable}}',
     'A renamed copy of tscon takes over an RDP session as SYSTEM.',
     ['T1563.002', 'T1036'])

# ---- discovery
DISC = ('whoami', 'nltest', 'net', 'net1', 'quser', 'qwinsta', 'systeminfo', 'ipconfig', 'arp', 'route', 'netstat',
        'tasklist', 'cmdkey', 'klist', 'nslookup', 'dsquery', 'nbtstat')
rule('134095', 3, 'proc', DISC, img(*DISC),
     'Discovery tool run: {{process.executable}} started by {{process.parent.executable}}',
     'One discovery tool started (whoami, nltest, net, quser, systeminfo, ipconfig, arp, route, netstat, tasklist, cmdkey, klist, nslookup, dsquery, nbtstat). Counted by the monitor 134096 (five different tools from one parent in a short time).',
     ['T1087', 'T1082', 'T1016'])

# ================================================================== other Sysmon / Windows events
rule('134013', 10, 'eventlog', None, dict(WIN, **{'event.code': '104', 'event.dataset': 'system'}),
     'Windows event log cleared on {{host.name}}',
     'System event 104: an event log channel was cleared, by any means (the 4.x built-in rule 63104 is level 5).',
     ['T1070.001'], base='none')
rule('134019', 14, 'file', None, AND(sysmon('11'), {'file.path|re': rx('.*\\\\lsass[^\\\\]*[.]dmp')}),
     '[CRITICAL] LSASS memory dump written to disk: {{file.path}} by {{process.executable}}',
     'A dump file named after lsass was created (Task Manager\'s "Create dump file" writes the same shape).',
     ['T1003.001'], base='none')
rule('134025', 8, 'sysmon', None, sysmon('16'),
     'Sysmon configuration changed on {{host.name}}',
     'Sysmon event 16: the configuration was changed. Expected when a configuration is deployed, so medium: on record, not mailed.',
     ['T1562.006'], base='none')
JT = {'wazuh.integration.name': 'jt-win-attack'}
rule('134026', 12, 'sysmon', None, dict(JT, **{'event.code': '4', 'service.state': 'stopped'}),
     '[HIGH] Sysmon service stopped on {{host.name}}',
     'Sysmon event 4 with state Stopped: process creation, network and file events from this host end here.',
     ['T1562.001', 'T1562.006'], base='none')
IMGLOAD = {'error.id|re': rx('image_load')}
rule('134028', 10, 'sysmon', None, AND(dict(JT, **{'event.code': '255'}), NOT(IMGLOAD)),
     'Sysmon driver or service error {{error.id}} on {{host.name}}: {{error.message}}',
     'Sysmon event 255 (driver or service error) other than IMAGE_LOAD.',
     ['T1562.006'], base='none')
RACE = {'error.message|re': rx('failed to find process image name.*')}
rule('134029', 10, 'sysmon', None, AND(dict(JT, **{'event.code': '255'}), IMGLOAD, NOT(RACE)),
     'Sysmon IMAGE_LOAD error on {{host.name}}: {{error.message}}',
     'Sysmon event 255 IMAGE_LOAD with a description other than the benign "Failed to find process image name" race (those are discarded by this integration\'s decoder, as 4.x rule 134027 quieted them).',
     ['T1562.006'], base='none')
rule('134031', 12, 'defender', None,
     AND(dict(WIN, **{'event.code': '5007', 'event.dataset': 'defender'}),
         {'registry.path|re': rx('.*\\\\exclusions\\\\(paths|processes|extensions|ipaddresses)\\\\.*')}),
     '[HIGH] Microsoft Defender exclusion added: {{registry.path}}',
     'Defender event 5007 whose new value is under Exclusions, however the exclusion was made (PowerShell, Group Policy, the Security app, a registry write).',
     ['T1562.001'], base='none')
rule('134032', 12, 'registry', None,
     AND(sysmon('13'), {'registry.path|re': rx('.*\\\\windows defender\\\\exclusions\\\\(paths|processes|extensions|ipaddresses)\\\\.*')}),
     '[HIGH] Microsoft Defender exclusion written to the registry: {{registry.path}} by {{process.executable}}',
     'A registry value written under Windows Defender\\Exclusions (Paths, Processes, Extensions, IpAddresses).',
     ['T1562.001', 'T1112'], base='none')
rule('134065', 12, 'registry', None,
     AND(sysmon('13'), {'registry.path|re': rx('.*\\\\services\\\\[^\\\\]+\\\\imagepath')},
         {'registry.data.strings|re': [rx(t) for t in (
             "{S}*[\"']?(\\\\[?][?]\\\\)?[A-Za-z]:\\\\(users\\\\.*|programdata\\\\[^\\\\\"]+[.](exe|dll|bat|cmd|ps1){E})",
             "{S}*[\"']?(\\\\\\\\[^\\\\?.].*|%comspec%.*)",
             '{S}*("[^"]*|[!#-~]*)\\\\(appdata|temp)\\\\.*',
             '{S}*("([^"]*\\\\)?|([A-Za-z]:\\\\program{S}files({S}[(]x86[)])?\\\\)?([!#-~]*\\\\)?)'
             "(cmd([.]exe)?[\"']?{S}+({D}[!-~]+{S}+)*{D}[ckr].*|(powershell|pwsh|mshta|rundll32|regsvr32|wscript|cscript)[.]exe{E})",
             "{S}*[\"']?(powershell|pwsh|mshta|rundll32|regsvr32|wscript|cscript)[\"']?{S}+({D}|[\"'&]|[A-Za-z]:).*")]}),
     '[HIGH] Service set to run a shell, a script host or a program from a user-writable folder: {{registry.path}} by {{process.executable}}',
     'A service ImagePath set to cmd /c, %COMSPEC%, PowerShell, mshta, rundll32, regsvr32 or a script host, or to a program under Users, Temp, AppData, the root of ProgramData or a share (the program itself, not its arguments): the PsExec and "run as a service" shape.',
     ['T1543.003', 'T1569.002'], base='none')
PIPE = sysmon(['17', '18'])
rule('134070', 12, 'pipe', None,
     AND(PIPE, {'file.name|re': rx('\\\\(msse-[0-9]+-server|msagent_[0-9a-fA-F][0-9a-fA-F]+|postex_(ssh_)?[0-9a-fA-F]{4}|status_[0-9a-fA-F]{2})')}),
     '[HIGH] Named pipe with a Cobalt Strike default name: {{file.name}} by {{process.executable}}',
     'A named pipe created or connected with one of Cobalt Strike\'s default names (MSSE-<n>-server, msagent_, postex_, status_). Only default names: a reconfigured implant is not seen.',
     ['T1055', 'T1021.002'], base='none')
rule('134071', 8, 'pipe', None,
     AND(PIPE, {'file.name|re': rx('\\\\(psexesvc|remcom_|paexec|csexec).*')}),
     'Remote execution service pipe (PsExec or a clone): {{file.name}} by {{process.executable}}',
     'A PsExec, RemCom, PAExec or CSExec service pipe. Administrators use them too, so medium: on record, not mailed.',
     ['T1021.002', 'T1569.002'], base='none')
rule('134075', 12, 'tamper', None, AND(sysmon('25'), {'event.reason|re': rx('image is replaced.*')}),
     '[HIGH] Process image replaced in memory (hollowing or herpaderping): {{process.executable}}',
     'Sysmon event 25: the image of a process was replaced in memory.',
     ['T1055.012'], base='none')
rule('134076', 3, 'tamper', None, AND(sysmon('25'), {'event.reason|re': rx('image is locked for access.*')}),
     'Process image locked for access: {{process.executable}}',
     'Sysmon event 25: a process image was locked for access (seen for ordinary system programs too).',
     ['T1055'], base='none')
DRV = sysmon('6')
UNSIGNED = {'file.code_signature.valid': False}
INVALID = {'file.code_signature.status': 'Valid'}     # Sysmon writes exactly Valid
rule('134080', 12, 'driver', None, AND(DRV, UNSIGNED),
     '[HIGH] Unsigned driver loaded: {{file.path}} {{file.hash.sha256}}',
     'Sysmon event 6: a driver without a signature was loaded.',
     ['T1543.003', 'T1068'], base='none')
rule('134081', 12, 'driver', None, AND(DRV, NOT(INVALID)),
     '[HIGH] Driver with an invalid signature loaded ({{file.code_signature.status}}): {{file.path}} signer {{file.code_signature.subject_name}}',
     'Sysmon event 6: a signed driver whose signature status is not Valid (expired, revoked, ...).',
     ['T1543.003', 'T1068'], base='none')
rule('134082', 12, 'driver', None,
     AND(DRV, {'file.path|re': [rx('[A-Za-z]:\\\\(users|programdata|temp|windows\\\\temp|[$]recycle[.]bin)\\\\.*'), rx('\\\\\\\\[^\\\\].*')]}),
     '[HIGH] Driver loaded from a user-writable folder (bring your own vulnerable driver): {{file.path}} signer {{file.code_signature.subject_name}}',
     'Sysmon event 6: a driver loaded from Users, ProgramData, Temp, Windows\\Temp, the Recycle Bin or a share.',
     ['T1068', 'T1014'], base='none')
DNS = sysmon('22')
rule('134090', 10, 'dns', None,
     AND(DNS, img('rundll32', 'regsvr32', 'mshta', 'certutil', 'bitsadmin', 'msiexec', 'wscript', 'cscript', 'notepad', 'calc')),
     'Signed Windows binary that should not go online resolved {{dns.question.name}}: {{process.executable}}',
     'Sysmon event 22: rundll32, regsvr32, mshta, certutil, bitsadmin, msiexec, wscript, cscript, notepad or calc resolved a name. Often the only network trace of these programs.',
     ['T1218', 'T1105'], base='none')
rule('134091', 8, 'dns', None,
     AND(DNS, {'dns.question.name|re': [rx('(.*[.])?(%s)[.]?' % d) for d in (
         'pastebin[.]com|paste[.]ee|hastebin[.]com|transfer[.]sh|file[.]io|0x0[.]st|temp[.]sh|bashupload[.]com',
         'webhook[.]site|requestbin[.](net|com)|pipedream[.]net|cdn[.]discordapp[.]com|media[.]discordapp[.]net',
         'api[.]telegram[.]org|interact[.]sh|oast[.](pro|live|site|online|fun|me)|oastify[.]com',
         'burpcollaborator[.]net|dnslog[.]cn|ceye[.]io')]},
         NOT(img('chrome', 'msedge', 'msedgewebview2', 'firefox', 'brave', 'opera', 'vivaldi', 'iexplore', 'discord', 'telegram',
                 'thunderbird', 'outlook', 'olk', 'teams', 'ms-teams', 'slack'))),
     'Program other than a browser looked up a paste, file drop or out-of-band service: {{dns.question.name}} by {{process.executable}}',
     'Sysmon event 22: a paste, file drop, webhook, Discord CDN, Telegram bot API or out-of-band testing service resolved by a program that is not a browser or the service\'s own client.',
     ['T1567', 'T1102'], base='none')

# ------------------------------------------------------------------ one finding per event
# 4.x tried siblings by level (high first), then file order, and stopped at the first match. Here
# every rule of a group excludes the rules of the same group that 4.x tried before it and that can
# match the same event (same program, or a rule that looks only at the command line and whose command
# that program can plausibly run).
ORDER = {r['id']: n for n, r in enumerate(RULES)}


def tried_before(a, b):          # does 4.x try a before b
    return (a['l4'], -int(a['id'])) > (b['l4'], -int(b['id']))


# Programs that can plausibly carry the command line of a rule that names no program. Only rules for
# these programs and that rule exclude each other: every exclusion repeats the whole condition, and
# the indexer builds each regular expression again for every rule that holds it (see PORTING.md).
SH = {'cmd', 'powershell', 'pwsh'}
CARRIES = {'134003': SH, '134012': SH, '134015': SH | {'rundll32'}, '134016': SH, '134017': SH, '134018': SH,
           '134020': SH | {'net', 'net1'}, '134021': SH | {'net', 'net1'}, '134030': SH}


def overlap(a, b):
    # Two rules that look only at the command line (no program) are not excluded from each other: one
    # command line would have to hold both techniques, and the conditions would pass the detector's
    # limit of 128 logical operators. A rule for a program excludes the command-line rules 4.x tried
    # before it (rundll32 running comsvcs MiniDump is 134015, not a rundll32 rule).
    if a['bins'] is None and b['bins'] is None:
        return False
    return bool((a['bins'] or CARRIES[a['id']]) & (b['bins'] or CARRIES[b['id']]))


def own(r):
    """The rule's own condition (without exclusions): what another rule has to exclude."""
    return r['expr']


EXTRA_EXCL = {   # pairs outside the generic process group
    '134081': ['134080'], '134082': ['134080', '134081'], '134091': ['134090'],
}
BYID = {r['id']: r for r in RULES}


def full(r):
    parts = [PROC, r['expr']] if r['group'] == 'proc' else [r['expr']]
    ex = []
    if r['group'] == 'proc' and r['excl']:
        for q in RULES:
            if q is not r and q['group'] == 'proc' and q['id'] != '134063' and q['id'] not in r['skip'] \
                    and tried_before(q, r) and overlap(q, r):
                ex.append(q['expr'])
    if r['id'] in ('134061', '134062'):
        ex.append(APPROVED)
    for qid in EXTRA_EXCL.get(r['id'], []):
        ex.append(BYID[qid]['expr'])
    return AND(*(parts + [NOT(e) for e in ex]))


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


docs = []
for r in RULES:
    sels = {}
    cond = render(flatten(nnf(full(r))), sels)
    ops = len(re.findall(r'\b(and|or|not)\b', cond))
    assert ops <= 128, '%s: %d logical operators, the detector allows 128' % (r['id'], ops)
    r['ops'] = ops
    det = dict(sels)
    det['condition'] = cond
    d = {'metadata': {'title': r['title'], 'author': 'Jason Tools', 'description': r['desc'],
                      'references': ['Migrated from jt-win-attack 4.x rule %s' % r['id']]},
         'sigma_id': 'jt-win-attack-%s' % r['id'], 'enabled': True, 'status': 'experimental',
         'level': level(r['l4']), 'logsource': {'product': 'jt-win-attack'},
         'detection': {'condition': cond, **sels}, 'mitre': mitre(r['tech']),
         'tags': ['jt.rule.%s' % r['id'], 'jt.pack.jt-win-attack']}
    docs.append(d)

HEAD = '''# jt-win-attack rules for Wazuh 5.x (Sigma, beta). GENERATED by the port's generator (see PORTING.md):
# edit the generator's readable patterns, not this file. One rule per 4.x rule of level 3 or more,
# tagged jt.rule.<4.x id> and jt.pack.jt-win-attack.
# Almost every rule reads Windows events the STANDARD windows integration decoded (Sysmon, System,
# Defender), selected by wazuh.integration.name: windows plus event.code / event.dataset; only Sysmon
# events 4 and 255 come from this integration's own decoder (their State and ID are not mapped by the
# standard decoder). Matching is Lucene regular expressions (|re): case-insensitive through [xX]
# classes, [\\\\] for a backslash, . for a slash. A rule excludes the rules 4.x tried before it on the
# same event, so one event gives one finding of this pack.
# Levels: 4.x 3 -> informational, 8 -> medium, 10-12 -> high, 13-14 -> critical.
# The 4.x frequency rule 134096 (discovery burst) is the monitor monitors/jt-win-attack.yml.
'''


class Dumper(yaml.SafeDumper):
    pass


def _str(d, s):
    style = '"' if any(c in s for c in ':#{}[]\'"\\|*&!%@`,?\t') or s != s.strip() else None
    return d.represent_scalar('tag:yaml.org,2002:str', s, style=style)


Dumper.add_representer(str, _str)
os.makedirs(os.path.dirname(OUT), exist_ok=True)
with open(OUT, 'w') as fh:
    fh.write(HEAD)
    for d in docs:
        fh.write('\n')
        fh.write(yaml.dump([d], Dumper=Dumper, sort_keys=False, allow_unicode=True, width=10000))
print(len(docs), 'rules', max(len(json.dumps(d)) for d in docs), 'bytes max', max(r['ops'] for r in RULES), 'operators max',
      sorted(((r['ops'], r['id']) for r in RULES), reverse=True)[:5])
