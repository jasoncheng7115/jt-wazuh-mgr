# jt-php on Wazuh 5.x (beta): porting notes

Ported from jt-php 1.3.1 (4.x, rules 133100-133199) and tested on the shared **Wazuh 5.0.0 GA** test
machine with `tools/pack5_dev.py all jt-php`: **116/116 cases pass** (96 derived from the 73 cases
of `tests/pack_cases/jt-php.json`: each of the 23 FIM cases twice, as a 4.x agent and as a 5.0 agent
sends it; 20 added for 5.x). 5.x support is beta.

Count: 4.x 46 rules; 39 ported as Sigma rules, 2 as monitors (133128 in two entries, 133134), 2 below level 3 not
ported (133101, 133172), and the level-0 bases 133100, 133120, 133121 became decoder conditions.
Decoders: 5 (`jt-php-versions`, `jt-php-fpm`, `jt-php-fpm-syslog`, `jt-php-fpm-event`,
`jt-php-error`). KVDBs: none (the 4.x pack has no CDB list). `manager.yml` lists
`jt-php-versions.py` as 5.x ready.

## The version check (jt-php-versions.py) on 5.x

The script is dual-mode. With `--wazuh-path /var/wazuh-manager` it finds a 5.x tree
(`bin/wazuh-manager-analysisd`, the same test as `jt5.is_5x`) and runs `main5()`, which uses
`packs5-base/scripts/jt5.py` (installed next to it; in the repository it is found in
`packs5-base/scripts`) for the manager I/O only. The 4.x path is unchanged (two lines added at the
top of `main()` route a 5.x tree away; `tests/test_php_pack.py` passes as before). `main5()` repeats
the 4.x main flow (state, php.net cache and health, `release_events`, `evaluate`) with these I/O
changes, and nothing else:

- **Inventory**: `jt5.inventory(ix, 'packages')` (wazuh-states-inventory-packages) with a
  case-insensitive wildcard `*php*` on `package.name` (verified on GA: `case_insensitive` works on
  that field), then the same `RUNTIME` and version filters as 4.x.
- **Master only**: the indexer inventory is cluster wide; on a worker (`jt5.is_master()` false) the
  script logs one line and exits 0. On 4.x each node handled the agents connected to it.
- **Agent table**: `jt5.agents()` (wazuh-db) gives the address and connection state; never connected
  agents are skipped as in 4.x. If the table cannot be read, the inventory documents alone are used
  (name from the document, address `any`).
- **Events**: `jt5.emit_many('jt-php', [...])`, queue 1, location `jt-php`, as the manager (agent
  000); the message is the same JSON body 4.x wrote after `1:jt-php:`.
- **Inventory unreadable**: status event `state: inventory_error` (4.x `wdb_error`); rule 133113
  takes both.
- Script version 1.0.2 -> 1.1.0 (User-Agent and state file `version`; nothing else changes on 4.x).

Field mapping (4.x syscollector `sys_programs` -> 5.x inventory document):

- `name` -> `package.name`
- `version` -> `package.version`
- `format` -> `package.type` (deb, rpm, brew, ...)
- agent id / name -> `wazuh.agent.id` ("001") / `wazuh.agent.name`
- `os_platform` of the agent table (macOS = darwin = "desktop" install) ->
  `wazuh.agent.host.os.platform` of the document (falls back to the agent table's `os_platform`)
- agent `ip`, `connection_status` -> the wazuh-db agent table through `jt5.agents()` (5.x has no
  `node_name` column, see above)
- `vendor`, `architecture`, `source` exist in 5.x documents but the 4.x script did not use them.

Live check on CT 207 (GA, one Amazon Linux 2023 agent without PHP): `--list` and `--dry-run` with
the framework python ran clean (0 agents with PHP; php.net reachable from the container); the query
and the mapping were exercised against the real documents with a widened name filter (glibc,
openssl, bash: right ids, names, address, platform, `deb/rpm` kind); a real run with php.net made
unreachable (`--source http://127.0.0.1:9/`) handed a `status failing` event to the engine (accepted)
and wrote its state; that exact message is case "the exact message the 5.x script handed to the
engine" in `cases.json`. The state file and the copies were removed afterwards. Unit tests of the
5.x branch: `tests/test_pack5_php.py` (fake jt5 built from the GA document shapes).

## Where the other events come from on 5.0

- **PHP-FPM log file, worker exits** (`child N exited on signal 11 (SIGSEGV ...)`): the 5.0 standard
  space has `decoder/php-fpm/0` (integration linux: `service.type php-fpm`, `service.name` the pool,
  `event.reason` the signal). 133122 / 133124 read that copy. This pack's `decoder/jt-php-fpm/0`
  takes only what the standard decoder leaves out: the pool limit line, worker output with early
  memory exhaustion, and exit lines whose shape the standard check refuses (another level, fractions
  of a second in the time; the standard check is negated exactly). So a normal exit line is not
  indexed twice (case "the same line in this space: not taken").
- **PHP-FPM through syslog** (`php-fpm[812]: [WARNING] ...`): no standard decoder;
  `decoder/jt-php-fpm-syslog/0` (under `jt-syslog`) takes worker exits, the pool limit and early
  memory exhaustion only. Other FPM lines (child started, ready to handle connections) are not taken.
- **nginx / Apache error logs** with "Allowed memory size ... in Unknown on line 0": not decoded by
  the standard space (its nginx integration is disabled by default; Apache error lines stay
  unclassified), so `decoder/jt-php-error/0` (under `jt-core`) takes exactly those lines. jt-web's
  `decoder/jt-web-nginx-crash/0` takes other nginx error lines (worker exits): disjoint, so the two
  sibling decoders never compete.
- **Kernel lines**: the standard `linux` integration (`decoder/linux-kernel/0`) decodes the segfault
  line (`process.name`, `process.pid`, `file.name` the object, `event.reason: segmentation fault`);
  traps lines stay `process.name: kernel` with the text in `message`. 133126 / 133127 read those.
- **File integrity** (133140-133155): standard `wazuh-fim` integration, both shapes (4.x agents:
  queue 8, `decoder/wazuh-fim-legacy/0`, diff from `content_changes`; 5.0 agents: queue 56,
  `decoder/wazuh-fim/0`, diff from `data.file.content_changes`) -> `file.path`, `file.name`,
  `file.directory`, `file.diff`, `event.action` created / modified / deleted.
- **auditd** (133170 / 133171): the standard `auditd` integration decodes the grouped
  SYSCALL + EXECVE + CWD record into one event (`rule.name` = the audit key, `process.executable`,
  `process.command_line` with **hex arguments decoded**, `process.args`, `process.args_count`).
  4.x needed a raw-record regex for the hex-encoded `sh -c sendmail` argument (133172); 5.x reads
  `process.command_line` directly. Not verified: whether a 5.0 agent still groups the records of one
  event (if it sends SYSCALL alone, `process.command_line` is missing and 133171 cannot tell the
  sendmail shell, so it alerts; 133170 / 133171 still work on `process.executable`).
- **Sysmon** (133160 / 133161): standard `windows` integration, `event.dataset: sysmon`,
  `event.code: '1'`, `process.parent.name`, `process.name` (one backslash per separator; the rules
  only use names).
- **Access lines** (133180 / 133181, PHP-CGI argument injection): the standard `apache-http`
  integration (combined format, Apache and nginx) gives `url.query`, `url.path`,
  `http.response.status_code`. jt-web's own access decoder discards untagged lines, and two packs
  decoding the same access line would compete (one decoder per line), so jt-php reads the standard
  copy, as jt-librenms does. IIS W3C lines are not covered (the standard `iis` integration is
  disabled by default; jt-web decodes IIS but does not tag PHP-CGI requests).

`detector.yml` lists `wazuh-events-v5-applications` (own events, access lines) and
`wazuh-events-v5-system-activity` (kernel, standard php-fpm, FIM, auditd, Sysmon).

## Rules: what the Sigma version keeps and loses

Sigma on GA has no working `|re`, is case sensitive, and a value with a newline is mis-evaluated, so
the 4.x pcre2 patterns became enumerated wildcard lists (the lists were generated; see the rule file header):

- **Versions** (133102-133114): exact. `event.action` = `version-<change>` / `release` /
  `status-<state>`, `event.reason` = the status, `tags` = `jt-php.sapi-<sapi>`.
- **FPM** (133122-133125, 133132, 133133): fault signals SIGSEGV, SIGBUS, SIGILL, SIGFPE, SIGABRT,
  SIGSYS, SIGTRAP as in 4.x. 133125 had `ignore="600"`; 5.x has no ignore: every pool-limit line is a
  finding.
- **Kernel** 133126: process name starts with php / lsphp / frankenphp, or the faulting object is
  `libphp*.so` / `php*.so` (from the standard decoder's `file.name`). 133127: `message` wildcards
  `traps: php*] <fault> *` and `traps: apache2|httpd[*] <fault> * in libphp*.so*` for the five trap
  kinds; `php*` may also match a longer name (4.x: `php[\w.@-]*`).
- **Configuration diffs** 133142 / 133143: wildcards on `file.diff` for an added line
  `> auto_prepend_file = ...` / `auto_append_file` (also `php_admin_value[...]`, `php_value[...]`
  and flag forms), unless the value is `none` or empty quotes; `allow_url_include` on / 1 / true /
  yes in three cases, quoted or not; a removed line `< disable_functions = ?` / `open_basedir` /
  `security.limit_extensions` with a value. Lost: settings written without spaces around `=`
  (except `auto_prepend_file=/...`, `="/`, `='/`, `=C:` and `allow_url_include=On`), extra spaces
  or tabs, mixed case such as `oN`; a `none` value elsewhere in the diff hides a real one; a removed
  line with a trailing space after `=` counts as a value. Comment lines (`;`) are never matched, as
  in 4.x.
- **Upload directories** 133150-133155: `file.path|contains` the directory names (upload, uploads,
  user_upload(s), userupload(s), userfiles, image(s), img, media, avatar(s), attachment(s),
  storage/app/public, public/storage) or `*/sites/*/files/*`; PHP extensions by `file.name`
  wildcards (`*.php`, `*.php?`, `*.phtml`, `*.pht`, `*.phar`, `*.pgif`, and each with `.*` after for
  double extensions: wider than 4.x's one extra 1-5 character extension). Libraries excluded by
  `contains` as in 4.x. The Nextcloud data exclusion (133152) uses `*/data/*/files/*` wildcards, so
  `*` may span several directories. `.user.ini`: the Nextcloud exclusion is `file.directory` ending
  in `/nextcloud` (4.x: any directory whose name starts with nextcloud).
- **Windows** 133160 / 133161: `process.parent.name` and `process.name` in lower case, UPPER case and
  Capitalized (Windows names are case-insensitive; other mixed cases are lost). The 4.x rules had to
  hang under the built-in level-0 siblings of 61603 (92025, 92028, 92042, 92069); 5.x has no such
  siblings, the rules are self-contained.
- **auditd** 133171: `process.executable|endswith` the 41 names, interpreters as `*/python`,
  `*/python<digit>*` (also perl, ruby); 133172's sendmail shell is an exclusion on
  `process.args_count: 3` and `process.command_line` (`sh|dash|bash` with or without `/bin/` or
  `/usr/bin/`, `-c`, optional `/usr/sbin/`, `/usr/bin/`, `/usr/lib/`, `sendmail` alone or followed
  by a space), as 4.x.
- **PHP-CGI** 133180 / 133181: `url.query|startswith` `-`, `%2d`, `%2D`, `%ad`, `%AD`, `%aD`, `%Ad`
  (4.x also required a letter after the dash; lost). 133181: `url.path` ends with `/php-cgi`,
  `/php-cgi.exe`, `/php`, `/php.exe`, `/php<digit>`, `/php<digit>.exe` (three cases) and status
  200-299.

Levels: 4.x 3 -> informational, 4-6 -> low, 7-9 -> medium, 10-12 -> high. No login tags (no event of
this pack is a login attempt).

## Monitors (monitors/jt-php.yml)

- 133128, first entry: 3 findings of 133123 / 133126 / 133127 per `host.hostname` in 10 minutes.
- 133128, second entry: 3 findings of 133122 per `wazuh.agent.name` in 10 minutes.
- 133134: 5 findings of 133130-133133 per `host.hostname` in 10 minutes.

4.x counted the rule group on one host. 5.0 has no syslog listener on the manager, so a device that can only send syslog is relayed through a
Linux host with an agent, and every relayed event carries the relay's `wazuh.agent.name`. `host.hostname` (the
syslog header) tells the hosts apart. A line read from the product's own log file names no host; there the decoder sets `host.hostname` from
`wazuh.agent.host.hostname`, else `wazuh.agent.name`, so no event drops out of the grouping (a
composite aggregation silently leaves out documents that miss a field).
133122 is the exception: the standard space decodes PHP-FPM's own log file and gives no `host.hostname`,
so it has its own entry, per agent (that file is always read on the PHP host). A host that logs the same
crashes to both places is counted in each entry on its own, not added up.

Verified on the 5.0.0 GA indexer (2026-12-22) for the first entry of 133128 and for 133134: one device over the
threshold gives one bucket; two devices behind one agent that only reach it together give none (the
grouping by agent mixed them up). The documents were real logtest output with only times, event ids and the counted
field varied; the monitors ran as `_execute?dryrun=true` and everything was deleted afterwards.

## Not ported, and why

- 133101 (current version, level 2) and 133172 (mail() sendmail shell, level 2): below level 3; the
  sendmail shell is an exclusion of 133171.
- The level-0 bases 133100, 133120, 133121: their conditions are in the decoders.
- `ignore="600"` of 133125 (no ignore in 5.x).
- The 4.x cases that expect a built-in or another pack's rule (1010, 1002, 31420, 550, 554, 131779,
  30301 near misses) expect no jt-php finding.
- The active response `nginx-deny-php-cgi` (jt-nginx-deny on 133180 / 133181): 5.x active response is
  a dashboard channel plus a monitor; not part of this port.
- The SCA policies (`agent/jt-php-sca*.yml`, CVE-2026-115560 workaround checks) stay as they are: a
  5.0 agent runs SCA policies delivered with the agent group and the results land in the
  `wazuh-states-sca` index (state, not events); there is no jt-php rule over them. Not verified that
  a group-delivered custom policy still runs on a 5.0 agent.
- The agent side (`agent/agent.conf`, group `php`, `jt-php.rules` for auditd) is unchanged; 5.0
  agents read the same agent.conf through `PUT /groups/php/configuration`. Not verified on a 5.0
  agent: `report_changes` (the diff) for the php.ini watch, and `restrict` (4.x trap 46).

## Cases

`cases.json`: each 4.x case keeps its line (`event`), `location`, the expected rules (`rules`),
`from4x` and the 4.x note with a `[5.x: ...]` remark where the expectation changed. Lines the
standard space decodes (kernel, FPM file exits, auditd, access lines) use `decode: standard`; FIM
cases are built as a 4.x agent (queue 8) and as a 5.0 agent (queue 56) sends them; Sysmon cases are
the event XML a 5.0 agent sends (queue 102, built like tools/pack_sandbox.py `xml()`). `repeat`
cases replay their line once (`monitor` names the 4.x frequency rule). Added for 5.x: the exact
live message of the 5.x script, a full 5.x version event and a removal event with field checks,
`inventory_error`, a branch php.net stopped listing, a spoofed location, the FPM exit shapes (own
decoder vs standard copy), syslog and nginx field checks, LiteSpeed and httpd traps, a 403 to
php-cgi, an interpreter with a version, another audit key, `auto_prepend_file = none`, an image in
uploads.

## Open questions

- No real PHP host on a 5.0 agent yet: the inventory query, PHP-FPM, error and access lines were
  tested with logtest and the real document shapes, not with a PHP server behind a 5.0 agent.
- Whether a 5.0 agent groups auditd records into one event (see above).
- Duplicates: the FPM exit lines, kernel lines and access lines are indexed once (standard); this
  pack's own events are indexed once in applications.
- Detector size: 39 rules (default limit 50 per detector).
