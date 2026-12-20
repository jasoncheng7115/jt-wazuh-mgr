# jt-linux-integrity on Wazuh 5.x (beta): porting notes

Ported from jt-linux-integrity 1.0.1 (4.x) and tested on the shared **5.0.0 GA** test machine with
`tools/pack5_dev.py all jt-linux-integrity`: **325/325 cases pass** (277 derived from
`tests/pack_cases/jt-linux-integrity.json`: the 136 FIM cases, each in both FIM shapes, and the 5 log
lines; 48 written for 5.x). 5.x support is beta until it has run against real 5.0 agents with whodata.

## Where the events come from on 5.0

The pack has **no decoders, KVDBs or monitors** of its own. Every 4.x rule hung off the built-in FIM
rules 550 / 553 / 554; on 5.0 the file integrity events are decoded by the standard **`wazuh-fim`**
integration and the pack's Sigma rules read that output (every rule selects
`wazuh.integration.name: wazuh-fim` and `event.category: file`). `detector.yml`:
`wazuh-events-v5-system-activity` (the integration category of `wazuh-fim`).

Two FIM shapes reach a 5.0 manager, and both are covered by every case (`queue` 8 and 56,
`decode: standard`):

- **5.x agent** (queue 56, location `syscheck`, `{"collector":"file","module":"fim","data":{"event":{...},"file":{...}}}`,
  `decoder/wazuh-fim/0`): `data.event.type` -> `event.action` created / modified / deleted,
  `data.event.changed_fields` -> `event.changed_fields` (the agent's own names: `file.size`,
  `file.permissions`, `file.inode`, `file.mtime`, `file.hash.md5`...), `data.file.permissions` ->
  `file.mode` (a list, `["rw-r--r--"]`), `data.file.content_changes` -> **`file.diff`**,
  `data.file.audit` (whodata) -> the process and user fields below. On a modified event
  `event.reason` is the before / after text (`file.permissions: rw-r----- -> rw-r--r--; ...`),
  otherwise the scan mode.
- **4.x agent** (queue 8, the legacy syscheck JSON, `decoder/wazuh-fim-legacy/0`; 4.14 agents keep
  connecting after the migration): `data.changed_attributes` are translated to the same
  `event.changed_fields` names (`permission` -> `file.permissions`, `inode` -> `file.inode`, `md5` ->
  `file.hash.md5`...), `attributes.perm` -> the one item of `file.mode`, `content_changes` ->
  `file.diff`, `data.audit` -> the same process and user fields; `event.reason` is always the scan
  mode (`whodata`, `realtime`, `scheduled`); `old_attributes` are not mapped.

Both shapes give `file.path`, `file.name`, `file.directory` (the rules use all three).

### whodata and the diff on 5.0 (probed with logtest/normalization, both shapes identical)

- 4.x `process_name` -> `process.executable` (and `process.name`, the basename); `parent_name` ->
  `process.parent.executable`; `audit_name` / `audit_uid` (the login user) -> `user.name` / `user.id`;
  effective user -> `user.effective.*`; real user / group -> `process.real_user.*` /
  `process.real_group.*`; cwd -> `process.working_directory`.
- Scheduled and realtime events have **no** process fields, so "writer known" (4.x
  `<field name="process_name">\S</field>`) is `not process.executable: null`.
- An unset login uid (a daemon, a systemd unit) writes no `user.name` (rule titles then show an empty
  login user, as 4.x did with `$(audit_name)`).
- 4.x `changed_content` -> `file.diff` (same text: `30a31\n> line`).

### Which 4.x distinctions survive

All of them, as conditions of self-contained Sigma rules (one Sigma rule per 4.x rule, its condition
the 4.x tree flattened in the 4.x evaluation order, so one event gives at most one finding of this
pack):

- writer unknown (no whodata) vs written by an unexpected program (whodata) vs the file's own tool
  (passwd / useradd..., vipw, visudo, crontab, at, systemctl, systemd, authselect) vs the package manager
  or configuration management (`process.executable`) vs a maintainer script under it
  (`process.parent.executable`);
- diff content: a second UID 0 account (132916), a privileged group member (132917), NOPASSWD: ALL /
  `Defaults !authenticate` (132921), PAM bypass lines (132971);
- shadow made world-readable (132918: `event.changed_fields` has `file.permissions` and the 7th
  character of `file.mode` is `r`);
- identical rewrites (4.x 132902, level 2): `event.changed_fields` only `file.inode` / `file.mtime`;
  such an event gives no finding of this pack;
- created / modified vs deleted (`event.action`), including the deletion rules and their package
  manager child 132907.

shadow / gshadow never keep diffs: that is the agent side (`nodiff` in `agent/agent.conf`), unchanged;
the rules never read the diff of those files.

## What was ported

- **Rules** (`rules/jt-linux-integrity.yml`, 61 Sigma rules, generated from readable patterns, tagged
  `jt.rule.<id>` and `jt.pack.jt-linux-integrity`): 132903-132907, 132910-132919, 132920-132925,
  132930, 132931, 132933-132935, 132937-132940, 132950-132958, 132960, 132962, 132965, 132966,
  132970-132987. The shared children of 4.x (132903-132907, used under many parents) are one Sigma rule
  each whose condition is the OR of every parent's branch.
- Levels: 4.x 3-4 -> informational, 5-6 -> low, 7-9 -> medium, 10-12 -> high, 13-14 -> critical.
- Login tags: none (no rule of this pack is a login attempt).
- **Not ported, level below 3**: 132900 / 132901 (lock, temporary and inert names: dpkg-new, ucf, rpmnew,
  `~`, swap files, dot files, crontab temporaries, at spool and counter), 132902 (identical rewrite),
  132941 (at job finished), 132964 (unit disabled). Their 4.x purpose was to keep those events away from
  the louder rules; on 5.x the other rules exclude the same names and states, so these events give no
  finding of this pack. **They still give the standard `wazuh-fim` findings** ("File created /
  modified / deleted - <path>", standard space), which another space cannot lower; 4.x lowered the
  built-in 550 / 554 for them.
- **132990** (level 0 over the built-in 2501: a lynis report line that quotes an authentication
  setting is not a failed login). On 5.x these lines are decoded only by the generic `wazuh-core`
  syslog decoder (integration category unclassified, no `event.outcome`), and no standard rule reads a
  generic syslog message as a failed login (searched the standard rules: the only "authentication
  failure" rules are for o365 and auditd ANOM_LOGIN_ACCT). So there is nothing to lower: **not ported**,
  the lynis cases expect no finding. If a later standard integration starts classifying such lines, it
  cannot be lowered from this space either (open question).
- Built-in 550 / 553 / 554 (and 2501 / 5503 in the lynis cases): the standard space's business; the
  cases expect no jt-linux-integrity finding.

## |re on 5.0 GA (probed here, matters for other packs too)

`|re` **does** match on GA, with this dialect (five experiments with logtest/detection, both shapes):

- Search semantics (unanchored; `^` and `$` anchor); `.` also matches a newline; classes, ranges,
  groups, `(?:...)`, `?`, `*`, `+`, `{n}` work; a space or a tab works: the rule is stored and validated with every space
  replaced by `_ws_` (matching is unaffected), so a space must not be a range endpoint (`[ -.]` is
  refused as "Illegal character range"; put the space alone at the end of the class).
- **Any backslash** makes the value never match (`\.`, `\s`, `\n`, `\/`), and so does **any `/`
  character**, even inside a class (`[/]`). No lookahead, no `(?m)`, no POSIX classes, no `&&`, no
  Lucene `~`.
- The pattern is validated with Java regex when the rule is created: `[` inside a class opens a nested
  class (`[[]`, `[^[-^]` are refused: "Unclosed character class").
- So, in this pack: a slash is `[^\t\n\r!-.0-~ ]` (every printable ASCII character except `/`, and
  tab / newline / CR, is excluded; non-ASCII would also match), a non-slash character `([^.-0]|[.0])`, a dot `[.]`, a digit
  `[0-9]`, a newline the real character, `[` / `]` of a PAM control field `[Z-^]` (Z [ \ ] ^) and its
  contents `[^Z-^\n]`, `\b` the class of non-word characters (or the end, `$`, as a second value).
- `rx()` in `gen_rules.py` (which writes `rules/jt-linux-integrity.yml`; edit it, not the YAML) does the translation (readable `/`, `[^/]`, `\.`, `\d`).

## Approximations compared with 4.x

- 132971, third branch (a PAM module loaded by absolute path from outside the module directories): 4.x
  used a negative lookahead per line. Here: the diff adds a PAM line with an absolute module path and
  does **not** add a PAM line whose module is in `/(usr/)?lib(64|32)?/(<triplet>/)?security/`. A diff
  that adds both a planted and a standard absolute-path module is missed (the standard modules are
  normally named without a path).
- 132921 / 132971: an added line is `\n> ...` (Wazuh diffs start with a header line); `\b` before
  NOPASSWD / pam_exec is "the start of the line content or a non-word character".
- The slash class matches a non-ASCII character too (a CJK file name character at a slash position).
- Temporary suffixes use `file.name` (`([.](dpkg|ucf)-[a-z]+|[.]rpm(new|save|orig)|[~]|[.]sw[a-px])$`), as
  4.x did on the whole path.

## Cases

`cases.json`: each 4.x FIM case is built twice, as the 4.x agent's syscheck JSON (exactly as
`tools/pack_sandbox.py` builds it; `mode` whodata when the case has a process) and as the 5.x agent's
FIM message (same path, type, permissions, changed attributes, diff and audit record), `queue` 8 / 56,
`location` syscheck, `decode: standard`; `rules` is the 4.x expectation (empty with a `[5.x: ...]`
note where the 4.x rule is below level 3 or built-in). The 5 log lines (lynis, PAM, su) replay through
the standard space. 5.x-only cases: the maintainer-script branches 132904 / 132906 (no 4.x case),
identical rewrite with whodata, UID 0 names close to root and a UID 0 only in a removed line,
NOPASSWD variants (no space, after a comment line, ALLOWED is not ALL), commented and tabbed PAM lines,
`[success=done]` on pam_permit, a module from /usr/local, deletions by dpkg and snapd, an enable link by a
shell, a path three levels under system/, the at spool, a dot file in cron.d, a new PAM module copied in,
shadow made group-readable, and the whodata field mapping (`fields`) in both shapes.

## Agent side

`agent/agent.conf` (the linux-integrity group: realtime + whodata on the account, sudo, cron, systemd,
PAM, ld.so and SSH key locations, `report_changes` where the rules read the diff, `nodiff` for shadow /
gshadow) is unchanged; 5.0 agents read it through `PUT /groups/linux-integrity/configuration`. Not
verified with a 5.0 Linux agent: that whodata (auditd) still fills `data.file.audit`, and which 4.x FIM
options log a deprecation warning on 5.0 (the standard decoder describes the audit record, so whodata is
expected to work).

## Open questions

- Detector size: 61 rules, over the default 50 rules per detector (the 5.x install raises
  `max_rules_per_detector`).
- The standard `wazuh-fim` rules give a finding for **every** FIM event; with this pack an important
  change gives two findings (the standard one and this pack's). Can the standard FIM rules be disabled
  per site, as 4.x lowered 550 / 554 for the inert files?
- Is the `|re` dialect above also what the real detector query does? Only logtest/detection was probed
  (it validated with Java and behaved like a Lucene regexp over the field).
- Other packs that read FIM events (jt-docker's daemon units, jt-proxmox's /etc/pve, jt-ucs, jt-pbs...)
  give their own finding next to this pack's for the same file, as on 4.x with `with_all_packs`.
