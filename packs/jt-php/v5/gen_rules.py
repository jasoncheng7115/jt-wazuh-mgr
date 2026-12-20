"""Generate packs/jt-php/v5/rules/jt-php.yml (the enumerated wildcard lists are long)."""
import os
import yaml

OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'rules', 'jt-php.yml')
HEADER = """# jt-php rules for Wazuh 5.x (Sigma, beta). One rule per 4.x rule of level 3 or more, tagged
# jt.rule.<4.x id> and jt.pack.jt-php. Levels: 4.x 3 -> informational, 4-6 -> low, 7-9 -> medium,
# 10-12 -> high. Sigma rules are independent (no if_sid): where a 4.x child rule replaced its parent,
# the parent excludes the child's case, so an event gives one finding. The frequency rules 133128 and
# 133134 are Alerting monitors (monitors/jt-php.yml).
# Sources: this pack's decoders (version check, PHP-FPM syslog / pool / worker output, nginx and
# Apache early memory exhaustion: wazuh.integration.name jt-php) and the standard space (kernel lines
# and the PHP-FPM log file's worker exits: linux; file integrity: wazuh-fim; auditd; Sysmon: windows;
# access logs: apache-http). Sigma on 5.0 GA: no working |re, case sensitive, a value with a newline
# is mis-evaluated: the 4.x regexes became wildcard lists (see PORTING.md for what each one loses).
# The wildcard lists were generated from the 4.x patterns (case variants, setting forms); when
# editing by hand keep each list consistent across the rules that share it (133140-133143 diff lists,
# 133150-133152 upload lists, 133170 / 133171 executable lists).
"""

FAULTS = ['SIGSEGV', 'SIGBUS', 'SIGILL', 'SIGFPE', 'SIGABRT', 'SIGSYS', 'SIGTRAP']
T1190 = {'tactic': {'id': ['TA0001'], 'name': ['Initial Access']},
         'technique': {'id': ['T1190'], 'name': ['Exploit Public-Facing Application']}}
T1499 = {'tactic': {'id': ['TA0040'], 'name': ['Impact']},
         'technique': {'id': ['T1499'], 'name': ['Endpoint Denial of Service']},
         'subtechnique': {'id': ['T1499.004'], 'name': ['Application or System Exploitation']}}
T1505 = {'tactic': {'id': ['TA0003'], 'name': ['Persistence']},
         'technique': {'id': ['T1505'], 'name': ['Server Software Component']},
         'subtechnique': {'id': ['T1505.003'], 'name': ['Web Shell']}}
T1562 = {'tactic': {'id': ['TA0005'], 'name': ['Defense Evasion']},
         'technique': {'id': ['T1562'], 'name': ['Impair Defenses']},
         'subtechnique': {'id': ['T1562.001'], 'name': ['Disable or Modify Tools']}}
WEBSHELL_EXEC_WIN = {'tactic': {'id': ['TA0003', 'TA0002'], 'name': ['Persistence', 'Execution']},
                     'technique': {'id': ['T1505', 'T1059'], 'name': ['Server Software Component', 'Command and Scripting Interpreter']},
                     'subtechnique': {'id': ['T1505.003', 'T1059.003'], 'name': ['Web Shell', 'Windows Command Shell']}}
EXEC_WIN = {'tactic': {'id': ['TA0002'], 'name': ['Execution']},
            'technique': {'id': ['T1059'], 'name': ['Command and Scripting Interpreter']},
            'subtechnique': {'id': ['T1059.003'], 'name': ['Windows Command Shell']}}
WEBSHELL_EXEC_NIX = {'tactic': {'id': ['TA0003', 'TA0002'], 'name': ['Persistence', 'Execution']},
                     'technique': {'id': ['T1505', 'T1059'], 'name': ['Server Software Component', 'Command and Scripting Interpreter']},
                     'subtechnique': {'id': ['T1505.003', 'T1059.004'], 'name': ['Web Shell', 'Unix Shell']}}

rules = []


def rule(rid, level, title, desc, detection, mitre=None, extra_tags=()):
    r = {'metadata': {'title': title, 'author': 'Jason Tools', 'description': desc,
                      'references': ['Migrated from jt-php 4.x rule %s' % rid]},
         'sigma_id': 'jt-php-%s' % rid, 'enabled': True, 'status': 'experimental', 'level': level,
         'logsource': {'product': 'jt-php'}, 'detection': detection}
    if mitre:
        r['mitre'] = mitre
    r['tags'] = ['jt.rule.%s' % rid, 'jt.pack.jt-php'] + list(extra_tags)
    rules.append(r)


def cases(words):
    """lower, UPPER and Capitalized variants (Sigma matching is case sensitive)."""
    out = []
    for w in words:
        for v in (w, w.upper(), w[:1].upper() + w[1:]):
            if v not in out:
                out.append(v)
    return out


JT = {'wazuh.integration.name': 'jt-php'}

# ------------------------------------------------------------------ versions (133102-133114)
NEWCH = ['version-new', 'version-changed']
rule(133102, 'high', 'PHP on {{host.name}} misses a php.net security release: {{message}}',
     'The PHP that serves web requests on this agent (FPM, CGI, mod_php...) is behind the latest security release of its supported branch, and the package follows php.net (deb.sury.org, Remi, FreeBSD, Alpine, Windows builds). New finding or changed (a newer release, a partial update). 4.x level 12, mailed.',
     {'jtint': JT, 'sel': {'event.action': NEWCH, 'event.reason': 'behind_security', 'tags': 'jt-php.sapi-web'},
      'condition': 'jtint and sel'}, T1190)
rule(133103, 'high', 'PHP on {{host.name}} is on a branch php.net no longer fixes: {{message}}',
     'php.net no longer publishes security fixes for this PHP branch, the package follows php.net (it is not a distribution backport) and it serves web requests. 4.x level 12, mailed.',
     {'jtint': JT, 'sel': {'event.action': NEWCH, 'event.reason': 'eol', 'tags': 'jt-php.sapi-web'},
      'condition': 'jtint and sel'}, T1190)
rule(133104, 'medium', 'PHP on {{host.name}} is {{event.reason}}, command line or workstation install: {{message}}',
     'Behind a security release or on an unsupported branch, but only the command line is installed, or the host is a macOS workstation (Homebrew, MAMP): an update to schedule, not an exposed service.',
     {'jtint': JT, 'sel': {'event.action': NEWCH, 'event.reason': ['behind_security', 'eol'],
                           'tags': ['jt-php.sapi-cli', 'jt-php.sapi-desktop']},
      'condition': 'jtint and sel'})
rule(133105, 'medium', 'PHP on {{host.name}} still needs an update: {{message}}',
     'Weekly reminder: the PHP of this agent is still behind a security release or on an unsupported branch.',
     {'jtint': JT, 'sel': {'event.action': 'version-reminder'}, 'condition': 'jtint and sel'})
rule(133106, 'low', 'PHP on {{host.name}} is behind a bug-fix release: {{message}}',
     'The installed PHP is behind the latest release of its branch, but no security release was missed.',
     {'jtint': JT, 'sel': {'event.action': NEWCH, 'event.reason': 'behind'}, 'condition': 'jtint and sel'})
rule(133107, 'informational', 'PHP on {{host.name}} comes from the distribution: {{message}}',
     'Distribution packages (Debian, Ubuntu, RHEL...) keep their version and backport fixes: php.net cannot say whether they are fixed; the distribution advisories and the vulnerability detection can.',
     {'jtint': JT, 'sel': {'event.action': NEWCH, 'event.reason': 'distro'}, 'condition': 'jtint and sel'})
rule(133108, 'low', 'Distribution PHP on {{host.name}} is on an unsupported branch: {{message}}',
     'A distribution PHP package on a branch php.net no longer supports: fixes depend on the distribution\'s own long-term support.',
     {'jtint': JT, 'sel': {'event.action': NEWCH, 'event.reason': 'distro_eol'}, 'condition': 'jtint and sel'})
rule(133109, 'informational', 'PHP on {{host.name}} was updated or removed: {{message}}',
     'A PHP branch that was behind or unsupported was updated or removed.',
     {'jtint': JT, 'sel': {'event.action': 'version-fixed'}, 'condition': 'jtint and sel'})
rule(133110, 'informational', 'php.net release: {{message}}',
     'php.net published a new PHP release (or stopped listing a branch as supported) since the last check.',
     {'jtint': JT, 'sel': {'event.action': 'release'}, 'condition': 'jtint and sel'})
rule(133111, 'low', 'jt-php version check: php.net unreachable ({{error.message}})',
     'The version check could not read php.net\'s release data; the last copy is used for up to 48 hours.',
     {'jtint': JT, 'sel': {'event.action': 'status-failing'}, 'condition': 'jtint and sel'})
rule(133112, 'high', 'jt-php version check stopped: {{message}} ({{error.message}})',
     'No php.net release data for two days or more: PHP versions are not being checked. 4.x level 10, mailed.',
     {'jtint': JT, 'sel': {'event.action': 'status-stale'}, 'condition': 'jtint and sel'})
rule(133113, 'high', 'jt-php version check: package inventory unreadable ({{error.message}})',
     'The package inventory could not be read (4.x: wazuh-db; 5.x: the indexer\'s wazuh-states-inventory-packages): PHP versions are not being checked. 4.x level 10, mailed.',
     {'jtint': JT, 'sel': {'event.action': ['status-wdb_error', 'status-inventory_error']}, 'condition': 'jtint and sel'})
rule(133114, 'informational', 'jt-php version check: {{message}}',
     'php.net release data could be read again.',
     {'jtint': JT, 'sel': {'event.action': 'status-recovered'}, 'condition': 'jtint and sel'})

# ------------------------------------------------------------------ PHP-FPM (133122-133125, 133132, 133133)
STDFPM = {'wazuh.integration.name': 'linux', 'service.type': 'php-fpm', 'event.action': 'stopped'}
rule(133122, 'high', 'PHP-FPM worker crashed with {{event.reason}} (pool {{service.name}}, child {{process.pid}})',
     'A PHP-FPM worker was killed by a fault signal (SIGSEGV, SIGBUS, SIGILL, SIGFPE, SIGABRT, SIGSYS, SIGTRAP): memory corruption, either a bug or an exploit attempt. Read from the standard php-fpm decoder\'s copy of the log file line, or from this pack\'s decoder for the shapes it does not take.',
     {'std': STDFPM, 'own': {'wazuh.integration.name': 'jt-php', 'event.dataset': 'jt-php.fpm', 'tags': 'jt-php.fpm-signal'},
      'fault': {'event.reason': FAULTS}, 'condition': '(std or own) and fault'}, T1190)
rule(133123, 'high', 'PHP-FPM worker crashed with {{event.reason}} (pool {{service.name}}, child {{process.pid}}, syslog)',
     'A PHP-FPM worker was killed by a fault signal, PHP-FPM logging through syslog.',
     {'jtint': JT, 'sel': {'event.dataset': 'jt-php.fpm-syslog', 'tags': 'jt-php.fpm-signal'},
      'fault': {'event.reason': FAULTS}, 'condition': 'jtint and sel and fault'}, T1190)
rule(133124, 'informational', 'PHP-FPM worker ended by {{event.reason}} (pool {{service.name}})',
     'A PHP-FPM worker ended by a signal that is not a fault (SIGTERM, SIGKILL, SIGQUIT: restart, request_terminate_timeout, memory limit).',
     {'std': STDFPM, 'stdsig': {'event.reason': 'SIG*'},
      'own': {'wazuh.integration.name': 'jt-php', 'tags': 'jt-php.fpm-signal'},
      'fault': {'event.reason': FAULTS}, 'oom': {'tags': 'jt-php.early-oom'},
      'condition': '((std and stdsig) or own) and not fault and not oom'})
rule(133125, 'low', 'PHP-FPM pool {{service.name}} reached its process limit; requests are queuing',
     'The pool reached pm.max_children (load, or a flood of slow requests). 4.x reported it once per 10 minutes (ignore 600); 5.x has no ignore, every line is a finding.',
     {'jtint': JT, 'sel': {'tags': 'jt-php.fpm-max-children'},
      'other': {'tags': ['jt-php.fpm-signal', 'jt-php.early-oom']}, 'condition': 'jtint and sel and not other'})
rule(133132, 'medium', 'PHP ran out of memory before any script ran (PHP-FPM pool {{service.name}})',
     'PHP-FPM worker output: "Allowed memory size ... exhausted ... in Unknown on line 0", memory ran out while PHP was still reading the request (headers, POST body, uploads).',
     {'jtint': JT, 'sel': {'event.dataset': 'jt-php.fpm', 'tags': 'jt-php.early-oom'},
      'crash': {'tags': 'jt-php.fpm-signal', 'event.reason': FAULTS}, 'condition': 'jtint and sel and not crash'}, T1499)
rule(133133, 'medium', 'PHP ran out of memory before any script ran (PHP-FPM through syslog)',
     'PHP-FPM through syslog: memory exhausted before any script ran.',
     {'jtint': JT, 'sel': {'event.dataset': 'jt-php.fpm-syslog', 'tags': 'jt-php.early-oom'},
      'crash': {'tags': 'jt-php.fpm-signal', 'event.reason': FAULTS}, 'condition': 'jtint and sel and not crash'}, T1499)
rule(133130, 'medium', 'PHP ran out of memory before any script ran (nginx, client {{source.address}}, {{http.request.method}} {{url.original}})',
     'nginx error log: PHP reported "Allowed memory size ... exhausted ... in Unknown on line 0" through FastCGI, memory ran out while PHP was parsing the request. Ordinary scripts that use too much memory name their own file and line and are not reported here.',
     {'jtint': JT, 'sel': {'event.dataset': 'jt-php.nginx-error', 'tags': 'jt-php.early-oom'}, 'condition': 'jtint and sel'}, T1499)
rule(133131, 'medium', 'PHP ran out of memory before any script ran (Apache, client {{source.address}})',
     'Apache 2.4 error log ([php:error]): memory exhausted before any script ran.',
     {'jtint': JT, 'sel': {'event.dataset': 'jt-php.apache-error', 'tags': 'jt-php.early-oom'}, 'condition': 'jtint and sel'}, T1499)

# ------------------------------------------------------------------ kernel (133126, 133127)
KERN = {'wazuh.integration.name': 'linux', 'event.reason': 'segmentation fault'}
rule(133126, 'high', 'A PHP process segfaulted (kernel): {{process.name}}[{{process.pid}}] in {{file.name}}',
     'The kernel\'s record of a crash of a PHP process (FPM, CGI, LiteSpeed, FrankenPHP), or of a web server with mod_php crashing inside libphp.',
     {'kern': KERN, 'phpproc': {'process.name|startswith': ['php', 'lsphp', 'frankenphp']},
      'phplib': {'file.name': ['libphp*.so', 'php*.so']}, 'condition': 'kern and (phpproc or phplib)'}, T1190)
TRAPS = ['general protection fault', 'trap invalid opcode', 'trap divide error', 'trap stack segment', 'trap int3']
traps = []
for p in ('php', 'lsphp', 'frankenphp'):
    for t in TRAPS:
        traps.append('traps: %s*] %s *' % (p, t))
for p in ('apache2', 'httpd'):
    for t in TRAPS:
        for lib in ('libphp', 'php'):
            traps.append('traps: %s[*] %s * in %s*.so*' % (p, t, lib))
rule(133127, 'high', 'A PHP process was killed by a CPU fault (kernel): {{message}}',
     'General protection fault, invalid opcode, divide error, stack segment or int3 trap in a PHP process, or in Apache / httpd inside libphp: what the kernel prints instead of a segfault line.',
     {'kern': {'wazuh.integration.name': 'linux', 'process.name': 'kernel'}, 'trap': {'message': traps},
      'condition': 'kern and trap'}, T1190)

# ------------------------------------------------------------------ configuration (FIM, 133140-133143)
FIM = {'wazuh.integration.name': 'wazuh-fim'}
CONF = ['/etc/php/*/*.ini', '/etc/php/*/*.conf', '/etc/php.ini', '/etc/php.d/*.ini', '/etc/php-fpm.conf',
        '/etc/php-fpm.d/*.conf', '/etc/opt/remi/php*/*.ini', '/etc/opt/remi/php*/*.conf', '/usr/local/etc/php.ini',
        '/usr/local/etc/php/*.ini', '/usr/local/etc/php-fpm.conf', '/usr/local/etc/php-fpm.d/*.conf']


def setting_forms(name):
    """How an added (or removed) line sets <name>: plain ini, and the FPM pool forms."""
    return ['%s = ' % name, 'php_admin_value[%s] = ' % name, 'php_value[%s] = ' % name,
            'php_admin_flag[%s] = ' % name, 'php_flag[%s] = ' % name]


prepend = []
prepend_off = []
for name in ('auto_prepend_file', 'auto_append_file'):
    for form in setting_forms(name):
        prepend.append('*> %s*' % form)
        for off in ('none', 'None', 'NONE', '""', "''"):
            prepend_off.append('*> %s%s*' % (form, off))
    for start in ('/', '"/', "'/", 'C:', '"C:'):
        prepend.append('*> %s=%s*' % (name, start))
urlinc = []
for form in setting_forms('allow_url_include') + ['allow_url_include=']:
    for val in ('on', 'On', 'ON', '1', 'true', 'True', 'TRUE', 'yes', 'Yes', 'YES'):
        for q in ('', '"'):
            urlinc.append('*> %s%s%s*' % (form, q, val))
restrict = []
for name in ('disable_functions', 'open_basedir', 'security.limit_extensions'):
    for form in setting_forms(name):
        restrict.append('*< %s?*' % form)
rule(133140, 'medium', 'PHP configuration changed: {{file.path}}',
     'php.ini, conf.d or an FPM pool file was created or changed (Debian/Ubuntu /etc/php/<v>/..., RHEL /etc/php.ini /etc/php.d /etc/php-fpm.*, Remi SCL /etc/opt/remi/phpNN, FreeBSD /usr/local/etc/php*).',
     {'fim': FIM, 'act': {'event.action': ['created', 'modified']}, 'conf': {'file.path': CONF},
      'prepend': {'file.diff': prepend}, 'prepend_off': {'file.diff': prepend_off}, 'urlinc': {'file.diff': urlinc},
      'restrict': {'file.diff': restrict}, 'nodiff': {'file.diff': None},
      'condition': 'fim and act and conf and (nodiff or ((not prepend or prepend_off) and not urlinc and not restrict))'}, T1505)
rule(133141, 'low', 'PHP configuration file deleted: {{file.path}}',
     'A php.ini, conf.d or FPM pool file was deleted.',
     {'fim': FIM, 'act': {'event.action': 'deleted'}, 'conf': {'file.path': CONF}, 'condition': 'fim and act and conf'})
rule(133142, 'high', 'PHP configuration now runs a file before or after every script, or includes code from URLs: {{file.path}}',
     'The diff of a PHP configuration file adds auto_prepend_file or auto_append_file with a value (also as php_admin_value[...] in a pool file), or turns allow_url_include on: the classic way to keep a back door that survives deleting the web shell. 4.x level 12, mailed.',
     {'fim': FIM, 'act': {'event.action': ['created', 'modified']}, 'conf': {'file.path': CONF},
      'prepend': {'file.diff': prepend}, 'prepend_off': {'file.diff': prepend_off}, 'urlinc': {'file.diff': urlinc},
      'condition': 'fim and act and conf and ((prepend and not prepend_off) or urlinc)'}, T1505)
rule(133143, 'high', 'A PHP restriction was removed or changed (disable_functions, open_basedir or security.limit_extensions): {{file.path}}',
     'The diff of a PHP configuration file removes or rewrites a line that set disable_functions, open_basedir or FPM\'s security.limit_extensions (which file names may run as PHP).',
     {'fim': FIM, 'act': {'event.action': ['created', 'modified']}, 'conf': {'file.path': CONF},
      'prepend': {'file.diff': prepend}, 'prepend_off': {'file.diff': prepend_off}, 'urlinc': {'file.diff': urlinc},
      'restrict': {'file.diff': restrict},
      'condition': 'fim and act and conf and restrict and (not prepend or prepend_off) and not urlinc'}, T1562)

# ------------------------------------------------------------------ web shells (FIM, 133150-133155)
UPLOAD_DIRS = ['/upload/', '/uploads/', '/user_upload/', '/user_uploads/', '/userupload/', '/useruploads/',
               '/userfiles/', '/image/', '/images/', '/img/', '/media/', '/avatar/', '/avatars/', '/attachment/',
               '/attachments/', '/storage/app/public/', '/public/storage/']
LIBS = ['/vendor/', '/node_modules/', '/3rdparty/', '/libraries/', '/app/code/']
PHPEXT = []
for e in ('php', 'php?', 'phtml', 'pht', 'phar', 'pgif'):
    PHPEXT += ['*.%s' % e, '*.%s.*' % e]
SHARE = ['*/data/*/files/*', '*/data/*/files_versions/*', '*/data/*/files_trashbin/*', '*/data/*/uploads/*',
         '*/data/*/cache/*']
UP = {'updir': {'file.path|contains': UPLOAD_DIRS}, 'updir_sites': {'file.path': '*/sites/*/files/*'},
      'ext': {'file.name': PHPEXT}, 'lib': {'file.path|contains': LIBS}, 'share': {'file.path': SHARE}}


def up(extra):
    d = {'fim': FIM}
    d.update(UP)
    d.update(extra)
    return d


rule(133150, 'high', 'PHP file created in an upload or media directory (possible web shell): {{file.path}}',
     'A file PHP would run (.php, .phtml, .phar, .php5, double extensions such as .php.jpg) was created in a directory that should only hold uploaded data. Library trees (vendor, node_modules, 3rdparty, libraries, app/code) are left out. 4.x level 12, mailed.',
     up({'act': {'event.action': 'created'}, 'condition': 'fim and act and (updir or updir_sites) and ext and not lib and not share'}), T1505)
rule(133151, 'high', 'PHP file changed in an upload or media directory (possible web shell): {{file.path}}',
     'A file PHP would run was changed in an upload or media directory. 4.x level 12, mailed.',
     up({'act': {'event.action': 'modified'}, 'condition': 'fim and act and (updir or updir_sites) and ext and not lib and not share'}), T1505)
rule(133152, 'informational', 'PHP file in a file-sharing user\'s data directory (stored, not executed): {{file.path}}',
     'Nextcloud and ownCloud user data: people store source code there, and the data directory is never executed.',
     up({'act': {'event.action': ['created', 'modified']}, 'condition': 'fim and act and (updir or updir_sites) and ext and not lib and share'}))
USERINI = {'fim': FIM, 'name': {'file.name': '.user.ini'}, 'etc': {'file.path|startswith': '/etc/'},
           'nc': {'file.directory|endswith': ['/nextcloud']}}
rule(133153, 'high', '.user.ini created (per-directory PHP settings, a known persistence method): {{file.path}}',
     'PHP-FPM and CGI read .user.ini in every directory a script runs from, and auto_prepend_file there turns every page into a back door. Nextcloud ships and rewrites its own (left to jt-nextcloud). 4.x level 12, mailed.',
     dict(USERINI, act={'event.action': 'created'}, condition='fim and act and name and not etc and not nc'), T1505)
rule(133154, 'high', '.user.ini changed (per-directory PHP settings): {{file.path}}',
     'A .user.ini outside /etc and outside the Nextcloud directory was changed.',
     dict(USERINI, act={'event.action': 'modified'}, condition='fim and act and name and not etc and not nc'), T1505)
rule(133155, 'high', '.htaccess created or changed in an upload or media directory: {{file.path}}',
     'AddType or SetHandler in an upload directory\'s .htaccess makes an uploaded "image" run as PHP.',
     {'fim': FIM, 'act': {'event.action': ['created', 'modified']}, 'name': {'file.name': '.htaccess'},
      'updir': {'file.path|contains': UPLOAD_DIRS}, 'updir_sites': {'file.path': '*/sites/*/files/*'},
      'lib': {'file.path|contains': LIBS[:4]}, 'condition': 'fim and act and name and (updir or updir_sites) and not lib'}, T1505)

# ------------------------------------------------------------------ Windows (Sysmon 1, 133160, 133161)
SYSMON = {'wazuh.integration.name': 'windows', 'event.dataset': 'sysmon', 'event.code': '1'}
WEBPHP = cases(['php-cgi.exe', 'php-win.exe', 'httpd.exe', 'lsphp.exe'])
SHELLS_W = ['cmd', 'powershell', 'pwsh', 'wscript', 'cscript', 'mshta', 'rundll32', 'regsvr32', 'certutil', 'bitsadmin',
            'whoami', 'net', 'net1', 'nltest', 'systeminfo', 'ipconfig', 'tasklist', 'quser', 'query', 'wmic', 'reg',
            'schtasks', 'sc', 'curl', 'hostname', 'netstat', 'arp', 'route', 'nslookup']
SHELLS_CLI = ['cmd', 'powershell', 'pwsh', 'wscript', 'cscript', 'mshta', 'rundll32', 'regsvr32', 'certutil', 'bitsadmin',
              'whoami', 'net', 'net1', 'nltest', 'systeminfo', 'tasklist', 'wmic', 'schtasks']
rule(133160, 'high', 'The web server\'s PHP started {{process.executable}}: {{process.command_line}}',
     'Sysmon process creation: php-cgi.exe, php-win.exe, httpd.exe (mod_php) or lsphp.exe started a shell, script host or discovery tool: a web shell at work (PHP\'s exec(), system(), shell_exec() and backticks start cmd.exe /c). 4.x level 12, mailed.',
     {'sysmon': SYSMON, 'parent': {'process.parent.name': WEBPHP}, 'child': {'process.name': cases([s + '.exe' for s in SHELLS_W])},
      'condition': 'sysmon and parent and child'}, WEBSHELL_EXEC_WIN)
rule(133161, 'low', 'php.exe started {{process.executable}}: {{process.command_line}}',
     'php.exe is also the command line (composer, artisan, scheduled jobs), which starts git and cmd as a matter of course: recorded, not mailed.',
     {'sysmon': SYSMON, 'parent': {'process.parent.name': cases(['php.exe'])}, 'child': {'process.name': cases([s + '.exe' for s in SHELLS_CLI])},
      'condition': 'sysmon and parent and child'}, EXEC_WIN)

# ------------------------------------------------------------------ Linux auditd (133170, 133171)
AUD = {'wazuh.integration.name': 'auditd', 'rule.name': 'jt_php_exec'}
SHELLS_L = ['bash', 'dash', 'sh', 'zsh', 'ksh', 'busybox', 'id', 'whoami', 'uname', 'hostname', 'ifconfig', 'ip', 'netstat',
            'ss', 'ps', 'w', 'who', 'last', 'nc', 'ncat', 'netcat', 'socat', 'telnet', 'wget', 'curl', 'base64', 'xxd',
            'nslookup', 'dig', 'host', 'getent', 'crontab', 'at', 'nohup', 'setsid', 'chmod', 'chattr', 'useradd',
            'passwd', 'ssh', 'scp']
interp = []
for p in ('python', 'perl', 'ruby'):
    interp += ['*/%s' % p] + ['*/%s%s*' % (p, d) for d in '0123456789']
sendmail = []
for sh in ('sh', 'dash', 'bash', '/bin/sh', '/bin/dash', '/bin/bash', '/usr/bin/sh', '/usr/bin/dash', '/usr/bin/bash'):
    for pre in ('', '/usr/sbin/', '/usr/bin/', '/usr/lib/'):
        sendmail += ['%s -c %ssendmail' % (sh, pre), '%s -c %ssendmail *' % (sh, pre)]
SHELL_SEL = {'process.executable|endswith': ['/' + s for s in SHELLS_L]}
rule(133170, 'informational', 'The web server account ran {{process.executable}}',
     'auditd (the agent group\'s jt-php.rules, key jt_php_exec): a program started by the web server account outside a login session (auid unset: the web server, not a person running sudo -u www-data or its cron jobs).',
     {'aud': AUD, 'shell': SHELL_SEL, 'interp': {'process.executable': interp},
      'condition': 'aud and not shell and not interp'})
rule(133171, 'high', 'The web server account ran {{process.executable}}: {{process.command_line}}',
     'auditd: the web server account started a shell, a downloader, an interpreter or a discovery command, what a web shell runs first. PHP mail() starting "sh -c sendmail ..." (4.x 133172, level 2) is left out. 4.x level 12, mailed.',
     {'aud': AUD, 'shell': SHELL_SEL, 'interp': {'process.executable': interp},
      'mail': {'process.args_count': 3, 'process.command_line': sendmail}, 'nocmd': {'process.command_line': None},
      'condition': 'aud and (shell or interp) and (nocmd or not mail)'}, WEBSHELL_EXEC_NIX)

# ------------------------------------------------------------------ PHP-CGI argument injection (133180, 133181)
WEB = {'wazuh.integration.name': 'apache-http'}
DASH = ['-', '%2d', '%2D', '%ad', '%AD', '%aD', '%Ad']
CGI = cases(['php-cgi', 'php-cgi.exe', 'php', 'php.exe']) + ['php%s' % d for d in '0123456789'] + ['php%s.exe' % d for d in '0123456789']
rule(133180, 'medium', 'PHP-CGI argument injection attempt from {{source.ip}}: {{url.original}}',
     'A query string that starts with a dash, or its encodings (%2d, and the soft hyphen %ad that Windows turns into a dash, CVE-2024-4577), is read by php-cgi as command line options (-d allow_url_include=1, -s for the source). Read from the standard apache-http copy of the access line (combined format, Apache and nginx).',
     {'web': WEB, 'q': {'url.query|startswith': DASH},
      'cgi': {'url.path|endswith': ['/' + c for c in CGI]}, 'ok': {'http.response.status_code|gte': 200},
      'notok': {'http.response.status_code|gte': 300},
      'condition': 'web and q and (not cgi or not ok or notok)'}, T1190)
rule(133181, 'high', 'PHP-CGI argument injection answered {{http.response.status_code}} by php-cgi itself: {{url.original}}',
     'The same request to php-cgi itself was answered 2xx: the interpreter is reachable from the web, the configuration the vulnerability needs. 4.x level 12, mailed.',
     {'web': WEB, 'q': {'url.query|startswith': DASH},
      'cgi': {'url.path|endswith': ['/' + c for c in CGI]}, 'ok': {'http.response.status_code|gte': 200},
      'notok': {'http.response.status_code|gte': 300},
      'condition': 'web and q and cgi and ok and not notok'}, T1190)


class D(yaml.SafeDumper):
    def ignore_aliases(self, data):
        return True


def _str(dumper, s):
    style = "'" if any(c in s for c in ':#{}[]*?|>&!%@`",') or s.strip() != s or s in ('', 'yes', 'no', 'on', 'off') else None
    return dumper.represent_scalar('tag:yaml.org,2002:str', s, style=style)


D.add_representer(str, _str)
with open(OUT, 'w') as fh:
    fh.write(HEADER)
    fh.write(yaml.dump(rules, Dumper=D, sort_keys=False, allow_unicode=True, width=180))
print(len(rules), 'rules')
