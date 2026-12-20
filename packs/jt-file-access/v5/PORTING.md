# jt-file-access on Wazuh 5.x (beta): porting notes

Ported from jt-file-access 1.0 (4.x) and tested on the shared **5.0.0 GA** test machine with
`tools/pack5_dev.py all jt-file-access`: **81/81 cases pass** (52 derived from
`tests/pack_cases/jt-file-access.json`: its 45 cases and 7 sequences, plus 29 written for 5.x).
Windows and auditd cases are replayed, not skipped: they are normalized by the standard space
(`decode: standard`) or by this pack's decoder, then run through the pack's rules.
5.x support is beta until it has run against real 5.0 agents.

## Where the events come from on 5.0

- **Linux, auditd**: the standard `auditd` integration (`decoder/auditd/0` → `decoder/auditd-syscall/0`,
  index `wazuh-events-v5-system-activity`) decodes the agent's combined audit record (SYSCALL + CWD +
  PATH + PROCTITLE in one line, as the 4.x agent's `log_format audit` sends it). One event per record,
  as in 4.x: the file and the program are in the same event. Fields the rules use:
  - the audit key → `rule.name`. With the enrichment joined without a separator (the shape of the 4.x
    case file, `key="jt_file_read"ARCH=x86_64`) the value is `"jt_file_read"ARCH=x86_64`; with the
    0x1d separator auditd writes, or without enrichment, it is `jt_file_read`. The rules accept
    `jt_file_read`, `"jt_file_read"` and `"jt_file_read"*`.
  - the login uid (auid) → `user.id` / `user.name` (AUID); the uid → `user.effective.id` / `.name`.
    An unset auid (4294967295) leaves `user.id` out.
  - the file → `file.path` (cwd joined with a relative name), `file.directory`, `file.name`,
    `file.mode` (`0100640`, a folder `040750`); cwd → `process.working_directory`; exe →
    `process.executable`, `process.name`; success → `event.outcome` success / failure.
  - the system call → `event.action`: openat `accessed`, chmod / chown family `permission-changed`,
    unlink `deleted`, rename `renamed`, write / truncate `modified`, creat / mkdir `created`,
    symlink `link-created`. **setxattr / removexattr (setfacl), utimensat (touch) and link get no
    action and no `file.*` at all.** CONFIG_CHANGE → `event.code` CONFIG_CHANGE, op=remove_rule
    `config-deleted`, op=del_rule `config-modified`, op=add_rule `config-created`; key in `rule.name`.
  - `event.original` exists but is **not indexed** (`index: false` in the GA template), so no rule
    reads it (a Sigma `|contains` on it passes logtest and never matches in a detector).
- **Windows 4663** (object access): the standard `windows` integration (`windows-event` →
  `windows-security`), index `wazuh-events-v5-system-activity`. It keeps 4663 only for ObjectType
  File or Key (others are discarded); File → `file.path`, Key → `registry.path` and
  `event.category` registry. Fields: `event.code` 4663, `event.category` [file, configuration],
  `user.name` / `user.id` (SubjectUserSid) / `user.domain`, `process.executable` / `process.name`
  (ProcessName), `event.reason` = `Access=<the AccessList rights, translated> AccessMask=0x<hex>
  SubjectLogonId=0x...`. ObjectType itself is not kept (the category says file).
- **Windows 4656 and 4907 are discarded by the standard space** (`decoder/windows-event/0` calls
  `discard_event()` for 4656, 4658, 4660, 4690, 4703, 4907, 5145, 5152, 5156, 5157, 5447). Without
  help a refused open (4.x 133832 / 133837 / 133833) and a changed SACL (133841 / 133842) would never
  reach the indexer. So the pack has **one decoder**, `decoder/jt-file-access-windows/0` (under
  `decoder/jt-core/0`), that takes only 4656 with Audit Failure (Keywords 0x8010000000000000) and
  4907, both with ObjectType File, checked on the raw XML before the event is accepted (so no other
  Windows event is taken from the decoders after it, jt-ioc's for example). It maps the same fields
  the standard decoder would (`event.code`, `event.start` = TimeCreated, `host.name`, `user.*`,
  `file.path`, `process.executable`, `event.action` access-refused / audit-policy-changed,
  `event.outcome`, `event.reason` AccessMask=... for 4656). Integration category system-activity,
  so everything the detector reads is in one index (`detector.yml`). 4656 Audit Success and non-file
  objects stay discarded, as the standard space wants.
  Note for the migration tool (rmig): its windows map lists 4663 as discarded; on GA only 4663 of
  object types other than File and Key is.

## What was ported

- **Decoder**: 1 (above). **KVDBs**: none. **Rules** (`rules/jt-file-access.yml`, 20 Sigma rules,
  generated from readable tables, each tagged `jt.rule.<id>` and `jt.pack.jt-file-access`):
  - Linux: 133800 (read, informational), 133803 (network transfer tool, high), 133814 (scp / sftp /
    sftp-server / rsync, high), 133804 (archiver, medium), 133801 (refused, low), 133810 (write,
    informational), 133812 (permissions, medium), 133811 (deleted or renamed, medium), 133840 (watch
    removed, high).
  - Windows 4663: 133820 (read), 133821 (write), 133822 (delete), 133823 (permissions), 133824
    (network tool), 133825 (copy tool), 133826 (archiver).
  - Windows 4656 / 4907 (this pack's decoder): 133832 (refused, low), 133837 (refused to a system
    account, low: the level 4.x gave every audit failure), 133841 (SACL changed, high), 133842 (SACL
    changed by a system account or a service SID S-1-5-80-*, medium).
- 4.x order kept with `not` conditions (Sigma rules are independent), one finding per event:
  Windows 4663 permissions → delete → read (tools first) → write, as 4.x tried the siblings
  (level 0 quiet rules, then level, then load order); Linux tools before plain read, permissions
  before delete before write.
- **Access mask (Windows)**: 4.x tested hex digits of `AccessMask` with pcre2; here the rules match
  `event.reason` with Sigma `?` wildcards (one character): for each mask length 1-7 the digit in
  question is listed (`*AccessMask=0x?1 *`, ...), lower-case hex as Windows writes it. Read = last
  digit odd (0x1), write = last digit 2/4/6/a/c/e, delete = fifth digit from the end odd (0x10000),
  permissions = fifth digit 4-f (0x40000 / 0x80000). Each pattern exists with and without the
  trailing ` SubjectLogonId` part. The `?` wildcard works on GA (cases 0x3, 0x30000, 0x1f01ff, 0x80,
  0x20, 0x100).
- **Program names (Windows)**: Sigma is case sensitive; each tool is listed lower case, upper case,
  capitalised and in the vendor's spelling (WinSCP.exe, 7zG.exe, CertUtil.exe...). Other mixtures
  (`Curl.EXE`) are not matched (4.x: `(?i)`).
- **Quiet lists** (4.x CDB `jt-file-access-quiet`, `jt-file-access-quiet-accounts`): a Sigma rule
  cannot look up a KVDB and the events are decoded by the standard space, so the lists are inline
  selections named `quiet` (Linux `process.executable`, Windows `user.name`), shipped with the 4.x
  placeholders. The system accounts (SIDs S-1-5-18/19/20) and computer accounts (`user.name` ending in
  `$`) are excluded from every 4663 rule, as 4.x 133834 / 133835.
- Levels: 4.x 3 → informational, 5-6 → low, 7-8 → medium, 10-12 → high.
- Login tags: none (no rule is a login attempt).

## Out of hours, weekends and frequency: monitors

Sigma has no time condition, and the events the rules read are decoded by the standard space, so a
decoder cannot add an "hour" field to them (a second copy decoded by this pack would index every
access twice). **The 4.x `<time>` / `<weekday>` rules are Alerting monitors** (`monitors/jt-file-access.yml`,
14 monitors over this pack's findings, window 5 minutes):

- Linux, grouped by host and login uid (`wazuh.agent.name`, `user.id`): 133805 (a read at night),
  133806 (a read at the weekend), 133807 (40 reads, working hours), 133808 (20 reads at night),
  133816 (20 reads at the weekend), 133815 (10 refused), 133813 (20 deletions).
- Windows, grouped by host and account (`wazuh.agent.name`, `user.name`): 133827, 133828, 133829,
  133830, 133838, 133831 (20 deletions), 133833 (10 refused).
- The time test is in the painless condition: `latest` (newest finding of the group, `@timestamp`
  max) converted with `ZoneId.of('Asia/Taipei')`; night = 20:00-07:00, weekend = Saturday or Sunday
  outside night hours (at night 4.x gave the night rule, loaded first). 4.x used the manager's local
  time; 5.x has no such setting, so the zone is written in each condition: **a site in another zone
  changes it** (DST is handled by ZoneId). The working-hours bulk monitor 133807 excludes night and
  weekend, as in 4.x the night and weekend reads went to 133805 / 133806 and were counted by
  133808 / 133816 instead.
- Checked on GA with the painless execute API (`POST _scripts/painless/_execute`, the exact
  condition sources with `params`): Friday 11:00 / 07:00 → day; Friday 20:30 / 06:59, Saturday
  21:00, Sunday 23:59, Monday 00:00 → night; Saturday 11:00 → weekend; thresholds 1 / 20 / 40, all
  as intended (daytime and off-hours cases both tested).
- Differences: one alert per user and host while the condition holds (4.x: one level 7 alert per
  file read); the bucket is judged by its newest read (a window across 20:00 counts as night);
  windows are 5 minutes instead of 2 (findings are written one or two minutes after the event);
  `ignore=` has no equivalent (Alerting keeps one active alert per bucket instead). Reads by daemons
  without a login uid have no `user.id` and are not counted by the Linux monitors (4.x counted them
  together under auid 4294967295). 4.x 133805 / 133806 also required a regular file
  (`file.mode` 0100...); the monitors count every 133800 finding (folders give none already).
- **Not run end to end**: the brief forbids creating monitors on the shared machine, and an inline
  `_execute?dryrun=true` of a monitor body (and `monrun` of the existing jt-fail2ban monitors) fails
  on GA with `Failed to compile inline script ... using lang [mustache]`: the node's script stats
  show `compilation_limit_triggered` 19,553 (the mustache compilation rate limit, hit by the
  monitors already installed by other packs). See open questions.

## Not ported, and why

- Below level 3: 133809 (folder listing, level 2; excluded from 133800), 133802 / 133834 / 133835 /
  133836 (level 0 quiet rules: they are the `quiet`, `system`, `computer` selections).
- The 4.x cases that expected built-in rules: 80705 (auditd configuration change, two cases) and
  60112 (registry SACL): no finding from this pack on 5.x (the CONFIG_CHANGE event belongs to the
  standard space; 4907 is discarded by the standard space and this pack takes files only).
- The 4.x sandbox quiet-list entries (`/opt/backup/bin/agent`, `svc-backup`) are fixtures of the 4.x
  test, not shipped content: those three cases now expect an ordinary finding, and two 5.x cases
  test the shipped placeholders instead.
- 133812 for setfacl: the standard decoder gives xattr calls neither an action nor the file path, so
  133812 takes them only when the program is an ACL tool (setfacl, setfattr, chacl, attr); an xattr
  change by any other program is 133810 (written). 4.x read the syscall name from the record.
- 133811: 4.x matched `nametype=DELETE` in the record; here `event.action` deleted or renamed (a
  rename shows DELETE for the old name in 4.x too).
- 133840: 4.x matched `op=remove_rule|op=del_rule`; here `config-deleted` or `config-modified`
  (`config-modified` also covers the kernel's `updated_rules`, when the watched folder itself is
  moved or deleted and the watch is gone: wanted).

## Agent side

`agent/agent.conf`, `agent/jt-file-access.rules` and `agent/jt-file-access-sacl.ps1` stay as they are:
a 5.0 agent reads the group's agent.conf (`PUT /groups/file-access/configuration`), the auditd rules and
the SACL are host settings. Windows events still need 4656 / 4663 / 4907 let through the agent's
Security channel query (the script reports it). Not verified with a real 5.0 agent: the shape of its
audit lines (separator, combined records) and its Security channel query defaults.

## Open questions

- **Monitors on GA fail to compile** on the test machine (mustache compilation rate limit:
  `script.max_compilations_rate` is `use-context`, cache 100, 19,553 limit hits). Every bucket-level
  monitor's search is a mustache template compiled at each run; with tens of monitors per minute the
  limit is exhausted and monitors silently produce `input error`. This affects every pack's
  monitors, not only this one; probably `script.context.template.max_compilations_rate` (or the
  script cache size) has to be raised in pack5's SETTINGS_FLOOR. Not changed here.
- The time zone of the time-of-day monitors is fixed per condition (Asia/Taipei): should
  jt-wazuh-mgr fill it in from a setting at install time?
- Quiet lists inline in the rule YAML: a site's edit is overwritten by an update; a KVDB cannot be
  used by Sigma. A site-settings mechanism for 5.x rule values would be needed.
- Volume: every 133800 / 133820 is a finding (informational), as every 4.x access was a level 3
  alert; on 5.x the event itself is indexed anyway, so the informational findings could be dropped
  in favour of dashboards on the events (the monitors would then count events instead).
- Detector size: 20 rules, under the default 50.
