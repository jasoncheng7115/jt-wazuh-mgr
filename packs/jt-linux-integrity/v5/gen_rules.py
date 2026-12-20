"""Generate packs/jt-linux-integrity/v5/rules/jt-linux-integrity.yml from readable patterns.

Regex dialect of |re on 5.0 GA (probed with logtest, see PORTING.md): search semantics (^ and $ anchor),
'.' also matches a newline, classes, groups, ?, *, +, {n}; NO backslash at all, NO '/' character
(even in a class), no lookahead, no (?m). So: '/' is written [^<tab><newline><cr>!-.0-~<space>] (S below), a non-slash
character ([^.-0]|[.0]), a dot [.], a digit [0-9], a newline the real character.
"""
import os
import sys
import yaml

OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'rules', 'jt-linux-integrity.yml')
NL = '\n'
S = '[^\t\n\r!-.0-~ ]'
NS = '([^.-0]|[.0])'
W = 'A-Za-z0-9_'


def rx(p):
    """Readable pattern -> GA dialect: '/' slash, '[^/]' non-slash, '\\.' dot, '\\d' digit."""
    p = p.replace('[^/]', '\0').replace('\\.', '\1').replace('\\d', '\2').replace('/', S)
    p = p.replace('\0', NS).replace('\1', '[.]').replace('\2', '[0-9]')
    assert '\\' not in p and '/' not in p, p
    return p


def bins(names, sbin=True):
    return rx('^(/usr)?/%sbin/(%s)$' % ('s?' if sbin else '', '|'.join(names)))


PKGNAMES = ['dpkg', 'dpkg-divert', 'dpkg-statoverride', 'apt', 'apt-get', 'aptitude', 'rpm', 'dnf', 'dnf5',
            'dnf-automatic', 'yum', 'microdnf', 'zypper', 'apk', 'pacman']
SNAPD = rx('^(/snap/snapd/\\d+)?/usr/lib/snapd/snapd$')
PKG = [bins(PKGNAMES), rx('^/usr/lib/apt/'), SNAPD, rx('^/usr/(libexec|lib/packagekit)/packagekitd$'),
       rx('^/opt/(puppetlabs|chef|saltstack)/')]
SYSTEMD = rx('^(/usr)?/lib/systemd/systemd$')
SYSTEMCTL = rx('^(/usr)?/bin/systemctl$')
PKGRM = [bins(['dpkg', 'dpkg-divert', 'apt', 'apt-get', 'aptitude', 'rpm', 'dnf', 'dnf5', 'dnf-automatic', 'yum',
               'microdnf', 'zypper', 'apk', 'pacman', 'systemctl']), SYSTEMD, rx('^/usr/lib/apt/'), SNAPD,
         rx('^/usr/(libexec|lib/packagekit)/packagekitd$'), rx('^/opt/(puppetlabs|chef|saltstack)/')]
ACCTTOOLS = [bins(['passwd', 'chpasswd', 'chgpasswd', 'chage', 'chsh', 'chfn', 'useradd', 'userdel', 'usermod',
                   'groupadd', 'groupdel', 'groupmod', 'gpasswd', 'grpconv', 'grpunconv', 'pwconv', 'pwunconv',
                   'newusers', 'pwck', 'grpck', 'luseradd', 'luserdel', 'lusermod', 'lgroupadd', 'lgroupdel',
                   'lgroupmod', 'lpasswd', 'lchage', 'lchfn', 'lchsh', 'systemd-sysusers', 'update-passwd', 'sshd',
                   'login', 'su']),
             rx('/sshd-session$'), rx('/gdm-session-worker$'), rx('/cockpit-session$'),
             rx('^/usr/(libexec|lib/accountsservice)/accounts-daemon$')]
ENABLERS = [SYSTEMD, SYSTEMCTL, bins(['dpkg', 'rpm', 'dnf', 'dnf5', 'yum', 'microdnf', 'zypper', 'apk', 'pacman']), SNAPD]

TMP = '([.](dpkg|ucf)-[a-z]+|[.]rpm(new|save|orig)|[~]|[.]sw[a-px])$'
PAMDIR = '/(usr/)?lib(64|32)?/([a-z0-9_]+-linux-gnu[a-z]*/)?security'

# diff patterns (4.x changed_content regexes): an added line is "\n> ..." (the diff starts with a header line)
NAME_NOT_ROOT = ('([^r: \t\n][^: \t\n]*|r([^o: \t\n][^: \t\n]*)?|ro([^o: \t\n][^: \t\n]*)?'
                 '|roo([^t: \t\n][^: \t\n]*)?|root[^: \t\n]+)')
UID0 = [NL + '[>][ \t]*' + NAME_NOT_ROOT + ':[^:\n]*:0:']
PRIVG = [NL + '[>][ \t]*(sudo|wheel|admin|root|docker|lxd|incus-admin|libvirt|kvm|disk|shadow|adm|systemd-journal)'
         ':[^:\n]*:[0-9]+:[^ \t:\n]']
NOPASSWD = []
for end in ('[^%s]' % W, '$'):
    NOPASSWD.append(NL + '[>][ \t]*([^ \t#\n][^\n]*[^%s\n])?NOPASSWD:[ \t]*ALL' % W + end)
    NOPASSWD.append(NL + '[>][ \t]*Defaults([^%s\n#][^\n#]*)?![ \t]*authenticate' % W + end)
BYPASS = []
# '[' and ']' cannot be written (Java, which validates the pattern, opens a nested class on '['): the control
# field "[...]" is matched as [Z-^] (Z [ \\ ] ^), its contents as [^Z-^\n]
for end in ('[^%s]' % W, '$'):
    BYPASS.append(NL + '[>][ \t]*-?auth[ \t]+(sufficient|[Z-^]([^Z-^\n]*[^%sZ-^\n])?(success|default)=done'
                  '([^%sZ-^\n][^Z-^\n]*)?[Z-^])[ \t]+pam_permit[.]so' % (W, W) + end)
    BYPASS.append(NL + '[>][ \t]*([^ \t#\n][^\n]*[^%s\n])?pam_exec[.]so[^%s\n]([^\n]*[^%s\n])?expose_authtok'
                  % (W, W, W) + end)
# a module loaded by absolute path ... and (approximation, no lookahead) the diff adds no module from the PAM
# module directories by absolute path
PAMLINE = NL + '[>][ \t]*-?(auth|account|password|session)[ \t]+([Z-^][^Z-^\n]*[Z-^]|[^ \t\n]+)[ \t]+'
ABSMOD = [PAMLINE + S]
STDMOD = [PAMLINE + rx(PAMDIR + '/')]

SEL = {
    'fim': {'wazuh.integration.name': 'wazuh-fim', 'event.category': 'file'},
    'mod': {'event.action': 'modified'},
    'modadd': {'event.action': ['modified', 'created']},
    'add': {'event.action': 'created'},
    'del': {'event.action': 'deleted'},
    'nowriter': {'process.executable': None},
    'noparent': {'process.parent.executable': None},
    'nodiff': {'file.diff': None},
    'nochg': {'event.changed_fields': None},
    'ident': {'event.changed_fields': ['file.inode', 'file.mtime']},
    'identother': {'event.changed_fields|contains': ['size', 'permission', 'hash', 'uid', 'gid', 'owner', 'group',
                                                     'attributes', 'device']},
    'tmpname': {'file.name|re': TMP},
    'dotname': {'file.name|startswith': '.'},
    'wantsdir': {'file.directory|endswith': ['.wants', '.requires', '.upholds']},
    'pkg': {'process.executable|re': PKG},
    'pkgp': {'process.parent.executable|re': PKG},
    'pkgrm': {'process.executable|re': PKGRM},
    'accttool': {'process.executable|re': ACCTTOOLS},
    'vipw': {'process.executable|re': bins(['vipw', 'vigr'])},
    'visudo': {'process.executable|re': bins(['visudo'])},
    'crontabcmd': {'process.executable|re': bins(['crontab'])},
    'atcmd': {'process.executable|re': bins(['at', 'batch', 'atd'])},
    'systemd': {'process.executable|re': SYSTEMD},
    'systemctl': {'process.executable|re': SYSTEMCTL},
    'enablers': {'process.executable|re': ENABLERS},
    'authselect': {'process.executable|re': bins(['authselect', 'pam-config'])},
    'uid0': {'file.path': '/etc/passwd', 'file.diff|re': UID0},
    'privg': {'file.path': '/etc/group', 'file.diff|re': PRIVG},
    'nopasswd': {'file.diff|re': NOPASSWD},
    'bypass': {'file.diff|re': BYPASS},
    'absmod': {'file.diff|re': ABSMOD},
    'stdmod': {'file.diff|re': STDMOD},
    'readable': {'event.changed_fields': 'file.permissions', 'file.mode|re': '^.{6}r'},
    'snapname': {'file.name|startswith': ['snap-', 'snap.']},
    # paths
    'p_acct': {'file.path': ['/etc/passwd', '/etc/group']},
    'p_shadow': {'file.path': ['/etc/shadow', '/etc/gshadow']},
    'p_acctall': {'file.path': ['/etc/passwd', '/etc/shadow', '/etc/group', '/etc/gshadow']},
    'p_sudofile': {'file.path': ['/etc/sudoers', '/etc/sudo.conf', '/etc/doas.conf']},
    'p_sudoother': {'file.path': ['/etc/sudo.conf', '/etc/doas.conf']},
    'p_sudoers': {'file.path': '/etc/sudoers'},
    'p_sudod': {'file.directory': '/etc/sudoers.d'},
    'p_cronfile': {'file.path': ['/etc/crontab', '/etc/anacrontab', '/etc/cron.allow', '/etc/cron.deny',
                                 '/etc/at.allow', '/etc/at.deny']},
    'p_crondir': {'file.directory': ['/etc/cron.d', '/etc/cron.hourly', '/etc/cron.daily', '/etc/cron.weekly',
                                     '/etc/cron.monthly', '/etc/cron.yearly']},
    'p_spool': {'file.directory': ['/var/spool/cron', '/var/spool/cron/crontabs', '/var/spool/cron/tabs']},
    'p_spoolnot': {'file.name': ['atjobs', 'atspool', 'crontabs', 'tabs']},
    'p_spooltmp': {'file.name|startswith': ['tmp.', '#tmp.', '.']},
    'p_at': {'file.directory': ['/var/spool/cron/atjobs', '/var/spool/at']},
    'p_atnot': {'file.name|startswith': ['.', '=']},
    'p_sdadmin': {'file.path|re': rx('^/(etc/systemd|usr/local/lib/systemd)/(system|user)/[^/]+(/[^/]+)?$')},
    'p_sdlink': {'file.path|re': rx('^(/etc/systemd|/usr/local/lib/systemd|/(usr/)?lib/systemd|/(root|home/[^/]+)'
                                    '/\\.config/systemd)/(system|user)/[^/]+\\.(wants|requires|upholds)/[^/]+$')},
    'p_sdgen': {'file.path|re': rx('^/(etc|usr/local/lib)/systemd/(system|user)-generators/[^/]+$')},
    'p_sdhome': {'file.path|re': rx('^/(root|home/[^/]+)/\\.(config|local/share)/systemd/user/[^/]+(/[^/]+)?$')},
    'p_sdvendor': {'file.path|re': rx('^/(usr/)?lib/systemd/(system|user)(-generators)?/[^/]+(/[^/]+)?$')},
    'p_pam': {'file.path|re': rx('^(/etc/pam\\.conf|/etc/pam\\.d/[^/]+)$')},
    'p_pammod': {'file.path|re': rx('^' + PAMDIR + '/[^/]+$')},
    'p_seccfg': {'file.path|re': rx('^/etc/security/(access\\.conf|access\\.d/[^/]+|group\\.conf|time\\.conf'
                                    '|namespace\\.conf|namespace\\.init|namespace\\.d/[^/]+|pam_env\\.conf'
                                    '|faillock\\.conf|pwquality\\.conf|pwquality\\.conf\\.d/[^/]+|pwhistory\\.conf'
                                    '|sepermit\\.conf|capability\\.conf)$')},
    'p_preload': {'file.path': '/etc/ld.so.preload'},
    'p_ldconf': {'file.path|re': rx('^/etc/ld\\.so\\.conf(\\.d/[^/]+)?$')},
    'p_rootkeys': {'file.path': ['/root/.ssh/authorized_keys', '/root/.ssh/authorized_keys2']},
    'p_keys': {'file.name': ['authorized_keys', 'authorized_keys2']},
    'p_pve': {'file.path|startswith': '/etc/pve/'},
}

# path clauses (already with their own exclusions)
P = {
    'acct': 'p_acct', 'shadow': 'p_shadow',
    'sudo': '(p_sudofile or (p_sudod and not dotname)) and not tmpname',
    'sudodel_other': '(p_sudoother or (p_sudod and not dotname)) and not tmpname',
    'cronsys': '(p_cronfile or (p_crondir and not dotname)) and not tmpname',
    'cronuser': 'p_spool and not p_spoolnot and not p_spooltmp and not tmpname',
    'at': 'p_at and not p_atnot',
    'sdadmin': 'p_sdadmin and not wantsdir and not tmpname',
    'sdlink': 'p_sdlink',
    'sdgen': 'p_sdgen and not tmpname',
    'sdhome': 'p_sdhome and not wantsdir and not tmpname',
    'sdvendor': 'p_sdvendor and not wantsdir and not tmpname',
    'pam': 'p_pam and not tmpname',
    'pammod': 'p_pammod and not tmpname',
    'seccfg': 'p_seccfg and not tmpname',
    'preload': 'p_preload',
    'ldconf': 'p_ldconf and not tmpname',
    'rootkeys': 'p_rootkeys',
    'userkeys': 'p_keys and not p_pve and not p_rootkeys',
}
P['sddel'] = '((p_sdadmin or p_sdvendor or p_sdhome or p_sdgen) and not wantsdir and not tmpname)'
P['pamdel'] = '((p_pam or p_pammod) and not tmpname)'
P['crondel'] = '(((p_cronfile or (p_crondir and not dotname)) or (p_spool and not p_spoolnot and not p_spooltmp)) and not tmpname)'
P['keysdel'] = '(p_keys and not p_pve)'

CHG = '(nochg or identother or not ident)'
KNOWN = 'not nowriter'


def nt(sel, guard):
    """'not sel' that is also true when the field sel reads is missing (a negated selection on a missing
    field never matches on GA)."""
    return '(%s or not %s)' % (guard, sel)


NOTPKG_P = '(noparent or not pkgp)'

# Sections whose shape is: [pre rules (any writer)] -> whodata (W) rule with its expected-writer children
# -> the package manager children -> identical rewrite (quiet) -> W rule; unknown writer: [unknown-pre]
# -> identical rewrite (quiet) -> unknown rule.
# clauses[rule_id] = list of condition strings (OR-ed)
clauses = {}


def add(rid, cond):
    clauses.setdefault(rid, []).append('(%s)' % cond)


def section(path, act, pre=(), unknown_pre=(), w=None, wkids=(), pkg='34', unknown=None, ident=True):
    """pre: [(rid, sel, guard)] tried first for any writer; wkids: [(rid, cond, neg)] children of the W rule
    in 4.x order (neg: what the later siblings add, '' for none); unknown_pre: [(rid, cond, neg)] children of
    the unknown-writer rule tried before the quiet one."""
    base = 'fim and %s and (%s)' % (act, P[path])
    notpre = ''
    for rid, sel, guard in pre:
        add(rid, '%s%s and %s' % (base, notpre, sel))
        notpre += ' and ' + (guard if guard.startswith('(') else nt(sel, guard))
    b = base + notpre
    if w:
        notkid = ''
        for rid, cond, neg in wkids:
            add(rid, '%s and %s%s and %s' % (b, KNOWN, notkid, cond))
            notkid += (' and ' + neg) if neg else ''
        p1, p2 = ('132903', '132904') if pkg == '34' else ('132905', '132906')
        add(p1, '%s and %s%s and pkg' % (b, KNOWN, notkid))
        add(p2, '%s and %s%s and not pkg and pkgp' % (b, KNOWN, notkid))
        add(w, '%s and %s%s and not pkg and %s%s' % (b, KNOWN, notkid, NOTPKG_P, ' and ' + CHG if ident else ''))
    notup = ''
    for rid, cond, neg in unknown_pre:
        add(rid, '%s and nowriter%s and %s' % (b, notup, cond))
        notup += ' and ' + neg
    if unknown:
        add(unknown, '%s and nowriter%s%s' % (b, notup, ' and ' + CHG if ident else ''))


def flat(path, act, rid, kids, other, ident=True):
    """A rule without a whodata split: kids [(rid, cond)] look at the writer; other: the condition of the
    rule itself once no kid matched."""
    base = 'fim and %s and (%s)' % (act, P[path])
    for kid, cond in kids:
        add(kid, '%s and %s' % (base, cond))
    add(rid, '%s and %s%s' % (base, other, ' and ' + CHG if ident else ''))


PKG56 = [('132905', 'pkg'), ('132906', 'not pkg and pkgp')]
NOTPKG56 = '(nowriter or (not pkg and %s))' % NOTPKG_P

# account databases
section('acct', 'modadd', pre=[('132916', 'uid0', 'nodiff')],
        unknown_pre=[('132917', 'privg', '(nodiff or not privg)')], w='132912',
        wkids=[('132915', 'vipw', 'not vipw'), ('132917', 'accttool and privg', ''),
               ('132914', 'accttool and (nodiff or not privg)', 'not accttool')], unknown='132910')
section('shadow', 'modadd', pre=[('132918', 'readable', 'nochg')], w='132913',
        wkids=[('132915', 'vipw', 'not vipw'), ('132914', 'accttool', 'not accttool')], unknown='132911')
add('132919', 'fim and del and p_acctall')
# sudo
section('sudo', 'modadd', pre=[('132921', 'nopasswd', 'nodiff')], w='132922',
        wkids=[('132923', 'visudo', 'not visudo')], pkg='56', unknown='132920')
# cron and at
section('cronsys', 'modadd', w='132931', unknown='132930')
section('cronuser', 'modadd', w='132934', wkids=[('132935', 'crontabcmd', 'not crontabcmd')], unknown='132933')
section('at', 'modadd', w='132938', wkids=[('132939', 'atcmd', 'not atcmd')], unknown='132937', ident=False)
# systemd
SDKIDS = [('132954', 'systemctl', 'not systemctl'), ('132952', 'systemd', 'not systemd')]
section('sdadmin', 'modadd', w='132951', wkids=SDKIDS, unknown_pre=[('132953', 'snapname', 'not snapname')],
        unknown='132950')
flat('sdlink', 'modadd', '132955', [('132956', 'enablers')], '(nowriter or not enablers)')
flat('sdgen', 'modadd', '132957', PKG56, NOTPKG56)
flat('sdhome', 'modadd', '132958', [], 'fim')
section('sdvendor', 'modadd', w='132962', wkids=SDKIDS, unknown='132960')
# PAM
section('pam', 'modadd', pre=[('132971', 'bypass_or_abs', '(nodiff or (not bypass and (stdmod or not absmod)))')], w='132972',
        wkids=[('132973', 'authselect', 'not authselect')], pkg='56', unknown='132970')
section('pammod', 'mod', w='132976', pkg='56', unknown='132974')
section('pammod', 'add', w='132976', pkg='56', unknown='132975', ident=False)
section('seccfg', 'modadd', w='132978', unknown='132977')
# dynamic linker
flat('preload', 'modadd', '132980', PKG56, NOTPKG56)
section('ldconf', 'modadd', w='132983', unknown='132982')
# SSH keys
flat('rootkeys', 'modadd', '132985', PKG56, NOTPKG56)
flat('userkeys', 'modadd', '132986', PKG56, NOTPKG56)
# deletions: the package manager / systemd child 132907, then the rule
for rid, path, pre in (('132924', 'p_sudoers', ''), ('132925', P['sudodel_other'], ''),
                       ('132940', P['crondel'], ''), ('132965', P['sddel'], 'snapname'),
                       ('132979', P['pamdel'], ''), ('132981', 'p_preload', ''),
                       ('132984', P['ldconf'], ''), ('132987', P['keysdel'], '')):
    base = 'fim and del and (%s)' % path
    if pre:
        add('132966', '%s and %s' % (base, pre))
        base += ' and not ' + pre
    add('132907', '%s and pkgrm' % base)
    add(rid, '%s and (nowriter or not pkgrm)' % base)

# (bypass or (absmod and not stdmod)) as one name for the pre-rule of the PAM section
SEL_EXTRA = {}

META = {
    # rid: (level4, title, description, mitre techniques)
    '132910': (6, 'Local account or group database changed: {{file.path}} (writer not recorded: no whodata on this host)',
               'passwd or group added or changed; without whodata Wazuh does not know which program wrote it.', ['T1136.001', 'T1098']),
    '132911': (7, 'Password database changed: {{file.path}} (writer not recorded: no whodata on this host)',
               'shadow or gshadow changed; without whodata the writer is unknown.', ['T1098']),
    '132912': (12, '[HIGH] Account database written directly by {{process.executable}}, not by an account tool: {{file.path}} (login user: {{user.name}})',
               'passwd or group written by a program that is not an account tool, the package manager or configuration management (whodata).', ['T1136.001', 'T1098']),
    '132913': (13, '[HIGH] Password database written directly by {{process.executable}}, not by an account tool: {{file.path}} (login user: {{user.name}})',
               'shadow or gshadow written by a program that is not an account tool, the package manager or configuration management (whodata).', ['T1098']),
    '132914': (3, 'Account database updated by {{process.executable}}: {{file.path}}',
               'The account tools of shadow-utils and libuser, systemd-sysusers, AccountsService and the login services that change an expired password.', []),
    '132915': (8, 'Account database edited by hand through {{process.executable}}: {{file.path}} (login user: {{user.name}})',
               'vipw or vigr.', ['T1098']),
    '132916': (14, '[HIGH] An account with UID 0 other than root appeared in /etc/passwd, a second superuser',
               'The passwd diff adds a line whose UID field is 0 for a name other than root (needs report_changes).', ['T1136.001', 'T1078.003']),
    '132917': (10, '[WARN] Membership of a privileged group changed in /etc/group (sudo, wheel, docker, lxd or similar)',
               'The group diff adds a line naming members of a group that grants root or root-equivalent access; the writer is unknown or an account tool.', ['T1098']),
    '132918': (13, '[HIGH] {{file.path}} is now readable by every account (permissions {{file.mode}}): password hashes exposed',
               'shadow or gshadow permissions changed and others may now read it.', ['T1003.008']),
    '132919': (12, '[HIGH] Account database deleted: {{file.path}}; logins on this host stop working', 'passwd, shadow, group or gshadow deleted.', ['T1531']),
    '132920': (10, '[WARN] sudo configuration changed: {{file.path}} (writer not recorded: no whodata on this host)',
               'sudoers, a sudoers.d drop-in, sudo.conf (loads plugins run as root) or doas.conf added or changed.', ['T1548.003']),
    '132921': (14, '[HIGH] A sudo rule granting every command without a password was added: {{file.path}} process: {{process.executable}}',
               'The diff adds NOPASSWD: ALL (not commented out) or Defaults ... !authenticate.', ['T1548.003']),
    '132922': (12, '[HIGH] sudo configuration written by {{process.executable}}, not by visudo or the package manager: {{file.path}} (login user: {{user.name}})',
               'sudo configuration written by another program (whodata).', ['T1548.003']),
    '132923': (8, 'sudo configuration edited through visudo: {{file.path}} (login user: {{user.name}})', 'visudo.', ['T1548.003']),
    '132924': (10, '[WARN] /etc/sudoers deleted: sudo no longer works on this host', '/etc/sudoers deleted.', ['T1531']),
    '132925': (6, 'sudo drop-in or configuration file removed: {{file.path}}', 'A sudoers.d drop-in, sudo.conf or doas.conf removed.', []),
    '132930': (10, '[WARN] System scheduled task added or changed: {{file.path}} (writer not recorded: no whodata on this host)',
               'crontab, anacrontab, cron.allow / deny, at.allow / deny or a file in cron.d, cron.hourly ... cron.yearly.', ['T1053.003']),
    '132931': (12, '[HIGH] System scheduled task written by {{process.executable}}, not by the package manager: {{file.path}} (login user: {{user.name}})',
               'A system cron file written by a program that is not the package manager (whodata).', ['T1053.003']),
    '132933': (10, '[WARN] User crontab added or changed: {{file.path}} (writer not recorded: no whodata on this host)',
               'A per-user crontab (Debian crontabs/, Red Hat spool/cron/, SUSE tabs/).', ['T1053.003']),
    '132934': (12, '[HIGH] User crontab written directly by {{process.executable}}, bypassing the crontab command: {{file.path}} (login user: {{user.name}})',
               'A per-user crontab written by a program that is not crontab or the package manager (whodata).', ['T1053.003']),
    '132935': (8, 'User crontab replaced through the crontab command: {{file.path}} (login user: {{user.name}})', 'crontab -e / crontab file.', ['T1053.003']),
    '132937': (10, '[WARN] at job queued: {{file.path}}', 'A job file in the at spool.', ['T1053.002']),
    '132938': (12, '[HIGH] at job written directly by {{process.executable}}, bypassing the at command: {{file.path}}', 'An at job file written by another program (whodata).', ['T1053.002']),
    '132939': (8, 'at job queued through {{process.executable}}: {{file.path}} (login user: {{user.name}})', 'at, batch or atd.', ['T1053.002']),
    '132940': (6, 'Scheduled task removed: {{file.path}}', 'A system or user cron file removed (usually cleanup).', []),
    '132950': (10, '[WARN] systemd unit or drop-in added or changed: {{file.path}} (writer not recorded: no whodata on this host)',
               'A unit, timer, socket, path or .d drop-in in /etc/systemd or /usr/local/lib/systemd.', ['T1543.002']),
    '132951': (12, '[HIGH] systemd unit written by {{process.executable}}, not by systemd or the package manager: {{file.path}} (login user: {{user.name}})',
               'An administrator unit written by another program (whodata).', ['T1543.002']),
    '132952': (3, 'systemd unit file written by systemd itself (enable, link or preset): {{file.path}}', 'systemd.', []),
    '132953': (3, 'snap unit added or changed (snap refresh): {{file.path}}', 'snap-<name>-<rev>.mount or snap.<name>.<app>.service, writer unknown.', []),
    '132954': (8, 'systemd unit edited through systemctl: {{file.path}} (login user: {{user.name}})', 'systemctl edit / revert.', ['T1543.002']),
    '132955': (5, 'systemd unit enabled: {{file.path}}', 'An enable link (.wants, .requires, .upholds).', ['T1543.002']),
    '132956': (3, 'systemd unit enabled by {{process.executable}}: {{file.path}}', 'systemd, systemctl, the package manager or snapd.', []),
    '132957': (12, '[HIGH] systemd generator added or changed, it runs as root at every boot: {{file.path}} process: {{process.executable}}',
               'A generator in /etc or /usr/local/lib (packages install theirs under /usr/lib).', ['T1543.002']),
    '132958': (10, '[WARN] User-level systemd unit added or changed in a home directory: {{file.path}} process: {{process.executable}}',
               'A user unit in ~/.config/systemd/user or ~/.local/share/systemd/user.', ['T1543.002']),
    '132960': (5, 'Packaged systemd unit or generator added or changed: {{file.path}} (writer not recorded)', 'A unit or generator under /usr/lib or /lib.', ['T1543.002']),
    '132962': (12, '[HIGH] Packaged systemd unit written by {{process.executable}}, not by the package manager: {{file.path}} (login user: {{user.name}})',
               'A packaged unit written by another program (whodata).', ['T1543.002']),
    '132965': (5, 'systemd unit, drop-in or generator removed: {{file.path}}', 'A unit, drop-in or generator removed.', []),
    '132966': (3, 'snap unit removed (snap refresh or removal): {{file.path}}', 'A snap unit removed.', []),
    '132970': (10, '[WARN] PAM configuration changed: {{file.path}} (writer not recorded: no whodata on this host)', 'pam.conf or a file in pam.d.', ['T1556.003']),
    '132971': (14, '[HIGH] PAM line added that bypasses authentication or captures passwords: {{file.path}} process: {{process.executable}}',
               'The diff adds auth sufficient pam_permit.so (or a [success=done] control on it), pam_exec with expose_authtok, or a module loaded by absolute path from outside the PAM module directories.', ['T1556.003']),
    '132972': (12, '[HIGH] PAM configuration written by {{process.executable}}, not by the package manager: {{file.path}} (login user: {{user.name}})',
               'PAM configuration written by another program (whodata).', ['T1556.003']),
    '132973': (5, 'PAM profile applied through {{process.executable}}: {{file.path}}', 'authselect or pam-config.', []),
    '132974': (7, 'PAM module changed: {{file.path}} (writer not recorded: no whodata on this host)', 'A module in a PAM module directory changed.', ['T1556.003']),
    '132975': (10, '[WARN] New PAM module file: {{file.path}} (writer not recorded: no whodata on this host)', 'A new file in a PAM module directory.', ['T1556.003']),
    '132976': (13, '[HIGH] PAM module written by {{process.executable}}, not by the package manager: {{file.path}} (login user: {{user.name}})',
               'A PAM module written by another program (whodata): the classic credential backdoor.', ['T1556.003']),
    '132977': (7, 'PAM module configuration changed: {{file.path}} (writer not recorded: no whodata on this host)',
               'access.conf, time.conf, group.conf, namespace, pam_env, faillock, pwquality, pwhistory, sepermit or capability configuration.', ['T1556.003']),
    '132978': (10, '[WARN] PAM module configuration written by {{process.executable}}, not by the package manager: {{file.path}} (login user: {{user.name}})',
               'PAM module configuration written by another program (whodata).', ['T1556.003']),
    '132979': (6, 'PAM configuration file or module removed: {{file.path}}', 'pam.conf, a pam.d file or a module removed.', []),
    '132980': (13, '[HIGH] /etc/ld.so.preload created or changed: a library is injected into every program on this host. Process: {{process.executable}}',
               'Every library named in ld.so.preload is loaded into every program: the usual rootkit hook.', ['T1574.006']),
    '132981': (8, '/etc/ld.so.preload removed: check what it preloaded before (the previous findings for this file)', 'ld.so.preload deleted.', ['T1574.006']),
    '132982': (7, 'Library search path changed: {{file.path}} (writer not recorded: no whodata on this host)', 'ld.so.conf or a file in ld.so.conf.d.', ['T1574.006']),
    '132983': (10, '[WARN] Library search path written by {{process.executable}}, not by the package manager: {{file.path}} (login user: {{user.name}})',
               'The library search path written by another program (whodata).', ['T1574.006']),
    '132984': (5, 'Library search path file removed: {{file.path}}', 'ld.so.conf or a file in ld.so.conf.d removed.', []),
    '132985': (12, '[HIGH] SSH key added or changed for root: {{file.path}} process: {{process.executable}}', "root's authorized_keys or authorized_keys2.", ['T1098.004']),
    '132986': (10, '[WARN] SSH authorized_keys added or changed: {{file.path}} process: {{process.executable}}', 'An authorized_keys file of any other account (not /etc/pve).', ['T1098.004']),
    '132987': (7, 'SSH authorized_keys removed: {{file.path}}', 'Removing keys can lock administrators out, or clear a planted key.', ['T1531']),
    '132903': (3, 'Written by the package manager or configuration management ({{process.executable}}): {{file.path}}',
               'Accounts, cron, at, systemd units, ld.so.conf and /etc/security written by the package manager, snapd, PackageKit, Puppet, Chef or Salt.', []),
    '132904': (3, 'Written by {{process.executable}} under the package manager or configuration management ({{process.parent.executable}}): {{file.path}}',
               'A maintainer script writing through the shell.', []),
    '132905': (5, 'Sensitive file written by the package manager or configuration management ({{process.executable}}): {{file.path}}',
               'sudo, PAM, generators, the preload or SSH keys written by the package manager or configuration management.', []),
    '132906': (5, 'Sensitive file written by {{process.executable}} under the package manager or configuration management ({{process.parent.executable}}): {{file.path}}',
               'A maintainer script writing a sensitive file through the shell.', []),
    '132907': (3, 'Removed by the package manager, systemd or configuration management ({{process.executable}}): {{file.path}}', 'Removal by the package manager.', []),
}

TECH = {'T1136.001': ('T1136', 'Create Account', 'Local Account', 'TA0003', 'Persistence'),
        'T1098': ('T1098', 'Account Manipulation', None, 'TA0003', 'Persistence'),
        'T1078.003': ('T1078', 'Valid Accounts', 'Local Accounts', 'TA0004', 'Privilege Escalation'),
        'T1003.008': ('T1003', 'OS Credential Dumping', '/etc/passwd and /etc/shadow', 'TA0006', 'Credential Access'),
        'T1531': ('T1531', 'Account Access Removal', None, 'TA0040', 'Impact'),
        'T1548.003': ('T1548', 'Abuse Elevation Control Mechanism', 'Sudo and Sudo Caching', 'TA0004', 'Privilege Escalation'),
        'T1053.003': ('T1053', 'Scheduled Task/Job', 'Cron', 'TA0003', 'Persistence'),
        'T1053.002': ('T1053', 'Scheduled Task/Job', 'At', 'TA0003', 'Persistence'),
        'T1543.002': ('T1543', 'Create or Modify System Process', 'Systemd Service', 'TA0003', 'Persistence'),
        'T1556.003': ('T1556', 'Modify Authentication Process', 'Pluggable Authentication Modules', 'TA0006', 'Credential Access'),
        'T1574.006': ('T1574', 'Hijack Execution Flow', 'Dynamic Linker Hijacking', 'TA0003', 'Persistence'),
        'T1098.004': ('T1098', 'Account Manipulation', 'SSH Authorized Keys', 'TA0003', 'Persistence')}


def level(n):
    return 'informational' if n <= 4 else 'low' if n <= 6 else 'medium' if n <= 9 else 'high' if n <= 12 else 'critical'


def mitre(ids):
    if not ids:
        return None
    tac, tacn, tech, techn, sub, subn = [], [], [], [], [], []
    for i in ids:
        t, tn, sn, ta, tan = TECH[i]
        if ta not in tac:
            tac.append(ta); tacn.append(tan)
        if t not in tech:
            tech.append(t); techn.append(tn)
        if sn:
            sub.append(i); subn.append(sn)
    m = {'tactic': {'id': tac, 'name': tacn}, 'technique': {'id': tech, 'name': techn}}
    if sub:
        m['subtechnique'] = {'id': sub, 'name': subn}
    return m


def used(cond):
    import re
    return [w for w in re.findall(r'[a-z_0-9]+', cond) if w not in ('and', 'or', 'not')]


def build():
    SEL['bypass_or_abs'] = None  # placeholder, replaced in the condition text
    rules = []
    order = sorted(clauses, key=lambda r: int(r))
    for rid in order:
        lvl, title, desc, tech = META[rid]
        cond = ' or '.join(clauses[rid])
        cond = cond.replace('bypass_or_abs', '(bypass or (absmod and not stdmod))')
        names = []
        for w in used(cond):
            if w not in names:
                names.append(w)
        det = {'condition': cond}
        for n in names:
            det[n] = SEL[n]
        r = {'metadata': {'title': 'Linux integrity: ' + title, 'author': 'Jason Tools', 'description': desc,
                          'references': ['Migrated from jt-linux-integrity 4.x rule %s (level %d)' % (rid, lvl)]},
             'sigma_id': 'jt-linux-integrity-%s' % rid, 'enabled': True, 'status': 'experimental',
             'level': level(lvl), 'logsource': {'product': 'jt-linux-integrity'}, 'detection': det}
        m = mitre(tech)
        if m:
            r['mitre'] = m
        r['tags'] = ['jt.rule.%s' % rid, 'jt.pack.jt-linux-integrity']
        rules.append(r)
    head = ('# jt-linux-integrity for Wazuh 5.x (beta): Sigma rules over the standard wazuh-fim events (5.x and 4.x agents).\n'
            '# One Sigma rule per 4.x rule (level 3 and up); each condition is the 4.x rule tree flattened so that an\n'
            '# event matches at most one rule (the one 4.x would have reported). GENERATED by ../gen_rules.py:\n'
            '# |re uses the GA dialect described in PORTING.md (a class for a slash, no backslash).\n'
            '# Levels: 4.x 3-4 -> informational, 5-6 -> low, 7-9 -> medium, 10-12 -> high, 13-14 -> critical.\n\n')
    with open(OUT, 'w') as fh:
        fh.write(head)
        yaml.safe_dump(rules, fh, sort_keys=False, allow_unicode=True, width=160)
    print(len(rules), 'rules', os.path.getsize(OUT), 'bytes')


if __name__ == '__main__':
    build()
