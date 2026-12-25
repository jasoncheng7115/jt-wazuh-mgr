# jt-ai-agent on Wazuh 5.x (beta) - porting notes

Ported by hand from jt-ai-agent 1.7.3 (4.x, rules 133700-133799; inventory script 1.3) and tested on the
shared Wazuh 5.0.0 GA test machine with `tools/pack5_dev.py all jt-ai-agent`: **307/307 cases pass** (281 expect a finding; every one of the 72 Sigma rules has at least one positive case; 1.7.2 added 14 heredoc cases and 1.7.3 twelve, the same as on 4.x)
The patterns are matched against the hook's `run` field when it is there (the command without text only written to a
file), else against `cmd`; 4.x does the same with rule 133788 (level 3), which is the ordinary 133702 (133703 when the command also used ssh) here.

(235 converted one to one from `tests/pack_cases/jt-ai-agent.json`, 8 from its correlation sequences
(their last line alone), 38 near misses written for the 5.x rewrite). 5.x support is beta. The official
migration tool (rmig) translated 12 of 83 items and asked 66 questions; nothing of its output is used.

## What was ported

- **Decoders** (own integration `jt-ai-agent`, category `system-activity`), children of the shared
  `decoder/jt-core/0`:
  - `jt-ai-agent` (`decoders/10-jt-ai-agent.yml`): the hook's audit lines with the `jt-ai-agent: `
    prefix the agent group adds (`out_format`, unchanged); only prefixed lines are taken, as on 4.x. The
    JSON object is parsed and each value read from its own key (field list in the decoder header:
    `gen_ai.agent.name`, `gen_ai.tool.name`, `process.command_line`, `process.working_directory`,
    `process.session_leader.entity_id` for the session, `file.path`, `url.original`, `user.name`,
    `host.hostname`, `destination.address` for the SSH target, `source.ip` for `ssh_from`, ...).
    WCS has no place for arbitrary keys, so `mode`, the browser action and the boolean flags became tags
    (`ai-agent.mode.<mode>`, `ai-agent.browser.<action>`, `ai-agent.redacted`, ...).
  - **Classification in the decoder**: the 4.x rules are a tree of regex rules under 133700, and 4.x
    takes the first child that matches in its own order (level 0 first, then by level, highest first,
    same level in load order) and then that rule's children. The decoder replays exactly that order and
    writes the result as `event.action` (one name per 4.x rule, list in the decoder header), so one line
    gives at most one finding. A 4.x evaluation of the original patterns in this order (Python `re`, done
    while porting) gives the same rule as the 4.x case file for all 209 audit-line cases.
  - **pcre2 -> RE2**: the 4.x patterns are kept as they are (copied by a generator, not retyped), inside
    `regex_match`. RE2 has no look-around: `(?!w1|w2)` became an explicit "end, or anything that does not
    start with w1 or w2" alternation (133726 `/dev/tcp/` not loopback, 133730 `crontab` not `-l`,
    133732 `/var/log/` not `jt-ai-agent`, 133712 / 133716 `of=/dev/` not `null`, `shred /dev/` not
    `null` / `zero` / `shm/`), `(?=...)` a consumed group (133712, 133714, 133715, 133717), the Windows
    recursive delete look-ahead of 133712 / 133716 two alternatives (flag before or after the target),
    and two rules a pair `regex_match AND NOT regex_match` (133711: an SSH key file that is not `.pub`;
    133773: not in a heredoc and not over ssh). 133738 (public address) is `NOT regex_match` of the
    private ranges. Every rewrite was checked against the original pattern on 265 command lines and
    paths (the case file plus edge cases): no difference. A literal backslash is written `\x5c` and a
    quote `\x27`, so the engine's own unescaping cannot change them.
  - `jt-ai-agent-inventory` (`decoders/20-jt-ai-agent-inventory.yml`): the inventory script's events
    (location `jt-ai-agent-inventory`, queue 1, the manager's own agent 000). `event.action`
    `inventory-<event>`; the host the finding is about is `host.name` / `host.id` (the event itself is the
    manager's), the tool `gen_ai.agent.name`, the evidence `event.reason`.
- **Rules** (`rules/jt-ai-agent.yml`, 72 Sigma rules): every single-event 4.x rule of level 3 or more
  (59 on audit lines, 10 on inventory events, 133722 / 133723 on file integrity). They select
  `wazuh.integration.name` and one `event.action`. Titles carry the fields 4.x put in the description.
  - File integrity of the audit itself (133722 added / changed, 133723 deleted): the agent's FIM events
    are decoded by the standard `wazuh-fim` integration (`file.path`, `event.action` created / modified /
    deleted); the rules select `wazuh.integration.name: wazuh-fim`. Sigma matching is case sensitive, so
    the Windows places are listed in lower case (as the 4.x agent stores them) and in their usual
    spelling. In a Sigma value a backslash before `*` escapes it: `...\jt-ai-agent\\*` is a backslash, then
    the wildcard. The FIM cases carry `decode: standard`, queue 8, location `syscheck`.
- **Monitors** (`monitors/jt-ai-agent.yml`, 3): 133746 (four destructive commands in a session in 10
  minutes), 133745 (credentials read, then data sent out, same session, 15 minutes), 133761 (internal or
  admin page, then JavaScript or a password, same session, 15 minutes). They count **events** by
  `event.action`, grouped by `process.session_leader.entity_id`; a line without a session has no bucket
  (4.x: never correlates). Built locally with `lib/pack5.py monitor_body`; not created or dry-run on the
  test machine (`monitors` is outside this port's brief).
- **Manager script** (`scripts/jt-ai-agent-inventory.py`, listed in `manager.yml`): dual mode, see below.
- The agent side (hooks, plugin, group `ai-agent`, logrotate, the config sync) is unchanged.

## 1.7.2: text written with a quoted heredoc

4.x 133786 (level 0, a child of 133725 / 133732 / 133781) takes a match of those rules when the whole
command only writes text to a file: cd / mkdir steps, then one or more `cat > file <<'EOF'`,
`cat <<'EOF' > file` or `tee [-a] file <<'EOF'` blocks (quoted delimiter EOF, EOT, END or PY, so nothing
in the text is expanded), each ending at its delimiter line or at the end of the record (the hook cuts
command lines at 2,000 characters), with nothing after them, into a plain path (no dot segments;
absolute only under /tmp, /var/tmp, /home, /root, /opt, /srv, /Users). Its child 133787 (level 3) is the
record. In the decoder this is one more child check after those three: `event.action`
`heredoc-file-write`, Sigma rule 133787 (informational). The pattern is written without look-around
and back-references (the delimiter list is fixed and "a line that is not the delimiter" is spelled
out per delimiter), so 4.x and 5.x use the same text; it was generated once, not retyped.

Deliberately not taken: a heredoc fed to an interpreter (`python3 - <<'EOF'`, `bash <<'EOF'`) is run,
even when the code only edits a file (three of the five real false positives were of this kind and stay
alerts: a Python string holding "wevtutil cl" or "pastebin.com" cannot be told apart from one passed to
os.system); an unquoted delimiter (`$(...)` in the text is run); running the written file or any other
command in the same call; writing into /etc, cron, systemd or a shell start-up file. On 5.x 133745 is a
monitor counting `file-sharing-service`, so a heredoc that only names a paste service no longer counts
there either (on 4.x 133786 is level 0 and is taken before 133745 for the same reason).

## The inventory script on 5.x

`--wazuh-path /var/wazuh-manager` (a tree with `bin/wazuh-manager-analysisd`) takes the 5.x branch
(`main5`); the 4.x code is untouched (`tests/test_pack_ai_agent.py` passes as before). The 5.x branch
imports `jt5.py` (installed next to the script; in the repository `packs5-base/scripts`).

- **Master only**: the indexer is cluster wide, so a worker exits quietly (4.x: every node, its own
  agents).
- **Agents**: `jt5.agents()` (wazuh-db agent table; no `node_name`), same filter as 4.x (not 000, not
  never connected), groups from the `group` column.
- **Inventory** (one query per kind for all agents, prefiltered with case-insensitive wildcards of the
  same words as the 4.x SQL `LIKE`; the exact matching is the 4.x code):
  - `sys_programs` name / version / format -> `package.name` / `package.version` / `package.type`
    (`wazuh-states-inventory-packages`).
  - `sys_processes` pid / name / cmd / argvs / start_time / utime / stime -> `process.pid` /
    `process.name` / `process.command_line` (the whole command line; `process.args` when there is none) /
    `process.start` (ISO, UTC -> epoch) / `process.utime` / `process.stime`
    (`wazuh-states-inventory-processes`). **5.x has no user of a process** (`euser`): the evidence shows
    `?` and the 4.x rule "uid 100000 and up is an LXC container's process" (Proxmox hosts) cannot apply.
  - `sys_ports` protocol / local_ip / local_port / state / pid / process -> `network.transport` /
    `source.ip[0]` / `source.port` / `interface.state` / `process.pid` / `process.name`
    (`wazuh-states-inventory-ports`; `source` is the local side), read only for hosts that have a
    candidate package or process.
  - `fim_entry` (is the hook there?) -> `wazuh-states-fim-files` `file.path` (term, case insensitive,
    the Linux or the Windows hook by the agent's platform). If that index cannot be read the hook is not
    judged (4.x: the same when the FIM table cannot be read).
  Checked live on CT 207: the wildcard, prefix and case-insensitive term queries, the composite
  aggregation, the agent table (`--list` and `--dry-run` with `--wazuh-path /var/wazuh-manager`).
- **"Last heard from"** (4.x: this node's alerts.json, read incrementally with rotation): the pack's own
  audit events in `wazuh-events-v5-*` (`wazuh.integration.name: jt-ai-agent`,
  `event.dataset: jt-ai-agent.actions`), a composite aggregation by `wazuh.agent.name` and
  `gen_ai.agent.name` with the latest `@timestamp`. State key `events` `{until, since}` instead of
  `alerts`: each run reads from the last `until` minus an hour (late indexing), the first run the last 30
  days. `since` (the start of the gapless reading, used by `silent` and `busy_silent`) is the first run,
  as on 4.x; a failed query leaves the position as it was (the next run fills the gap: the indexer keeps
  the events) and judges nothing silent in that run.
- **Events**: `jt5.emit_many('jt-ai-agent-inventory', ...)`, the same JSON bodies the 4.x script wrote
  after `1:jt-ai-agent-inventory:`; `--dry-run` prints them in that 4.x form. If the inventory cannot be
  read the status event says `state: indexer_error` (4.x `wdb_error`; the rule 133757 does not look at it).
- Unit tests: `tests/test_pack5_ai_agent.py` (fake jt5 and indexer with the shapes seen on CT 207).

## Not ported, and why

- **Level 0-2 rules**: 133700, 133739 (classification only), 133737 (failed call), 133743 (subagent
  start), 133744 (session end), 133701 (reads and searches). Their lines are still decoded, classified
  (`event.action`) and indexed, and the inventory reads them for "last heard from".
- **Frequency and correlation** (133745, 133746, 133761): monitors (above). On 4.x the correlation alert
  replaced the single-event alert of that line; on 5.x the single-event finding stays (133724 / 133725 /
  133759, 133712, 133748 / 133758) and the monitor adds its alert. 133746 also counts destructive
  commands sent over SSH (133716 is a child of 133712 on 4.x).
- `expect_in_description` checks of the 4.x cases (the description text) are not replayed; the titles
  carry the same fields.
- The FIM cases cannot use the 4.x `fim` shortcut: they are written as 5.x syscheck events (queue 8) for
  the standard decoder.

## Open points

- The engine's RE2 and the case file agree on every case; RE2 and pcre2 still differ in corners no case
  covers (`\s` without vertical tab, Unicode case folding).
- `process.session_leader.entity_id` holds the agent session id (WCS has no AI session field); a
  dashboard that expects a process entity there will see a UUID of the AI session.
- The monitors were not created on the test machine; their bodies build locally.
