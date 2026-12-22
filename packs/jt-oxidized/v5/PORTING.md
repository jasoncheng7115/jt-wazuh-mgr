# jt-oxidized on Wazuh 5.x (beta): porting notes

Written together with jt-oxidized 1.0 (4.x) and tested on the shared 5.0.0 GA test machine with
`tools/pack5_dev.py all jt-oxidized`: **31 cases, 0 failed** (29 from tests/pack_cases/jt-oxidized.json
and 2 extra 5.x cases). 5.x support is beta.

## What was ported

- **Integration** `jt-oxidized`, category `applications`.
- **Decoders**
  - `decoder/jt-oxidized-syslog/0` under `decoder/jt-syslog/0`: lines with the program name `oxidized`
    (journal, syslog, and the 4.x agent group's file lines, which get a syslog header from out_format).
  - `decoder/jt-oxidized-file/0` under `decoder/jt-core/0`: Oxidized's log file read without that header,
    SemanticLogger format, only for Oxidized's own loggers (`Oxidized::*`), as in 4.x.
  - `decoder/jt-oxidized/0` (both as parents): reads the SemanticLogger or Ruby Logger header and
    classifies the message. Every line gets an `event.action` (`log` for the rest), so the Sigma rules
    are exclusive without `not` on a missing field (GA trap: `not selection` never holds when the field
    is missing). Field mapping from 4.x:
    - `oxidized.level` (letter) -> `log.level` (trace/debug/info/warning/error/fatal)
    - `oxidized.logger` -> `log.logger`, `oxidized.pid` -> `process.pid`
    - `oxidized.node` (thread "Job '<node>'", status / update lines) -> `service.target.name`
    - `oxidized.target` (before "raised") -> `destination.address`, and `destination.ip` when it is an IP
    - `oxidized.exception` -> `error.type`, `oxidized.error` -> `error.message`
    - `oxidized.crash_file` -> `file.path`, `oxidized.status` -> `event.reason`,
      `oxidized.retry` -> `event.sequence`, `oxidized.hook` -> `rule.name`, `oxidized.hook_event` -> `event.reason`
    - `oxidized.message` -> `message` (the header removed)
    - `oxidized.group` and `oxidized.thread` are not kept (the group stays in `message`).
    - The node entry of a node load error (can hold per-node credentials from the source) is not
      extracted, as in 4.x; it stays in `message`.
- **Rules** (`rules/jt-oxidized.yml`, Sigma, tags `jt.rule.<id>` and `jt.pack.jt-oxidized`): 134201-134205,
  134208, 134209, 134213-134219. Levels: 4.x 3 -> informational, 5 -> low, 7-8 -> medium, 10 -> high.
  134204 keeps MITRE T1557.
- **Monitors** (`monitors/jt-oxidized.yml`): 134220 (3 findings of 134205 for one node in 12 hours,
  grouped by `host.hostname`, location and `service.target.name`), 134221 (6 findings of 134202 for one
  `destination.address` in 12 hours), 134222 (findings of 134205 for at least 10 different nodes in
  30 minutes on one host and location; 4.x `different_field`). The repeat and sequence cases of the 4.x
  file are single cases here with `monitor` set.
  5.0 has no syslog listener on the manager, so a device that can only send syslog is relayed through a
  Linux host with an agent, and every relayed event carries the relay's `wazuh.agent.name`. The monitors
  therefore group by `host.hostname` (the syslog header), not by the agent. A line read from the product's own log file names no host; there the decoder sets `host.hostname` from
  `wazuh.agent.host.hostname`, else `wazuh.agent.name`, so no event drops out of the grouping (a
  composite aggregation silently leaves out documents that miss a field).
  Verified on the 5.0.0 GA indexer (2026-12-22) for all 3 monitors: one device over the
  threshold gives one bucket; two devices behind one agent that only reach it together give none (the
  grouping by agent mixed them up). The documents were real logtest output with only times, event ids and the counted
  field varied; the monitors ran as `_execute?dryrun=true` and everything was deleted afterwards.
- The agent side (`packs/jt-oxidized/agent/agent.conf`, group `oxidized`) is unchanged.
- No login tags: Oxidized is the client logging in to network devices, not a service users log in to;
  the 4.x pack puts no rule in `jt_auth_*` either.

## Not ported, and why

- 134200 (level 0 base) and 134206 (level 2, the retry status line): 5.x indexes every decoded event
  anyway (the retry line is decoded, `event.action: node-retry`).
- `ignore=` of 134220-134222: a monitor has no flood control; it raises its alert on every run while
  the bucket stays over the threshold.
- No CDB lists, FTS, manager scripts, Windows or FIM cases.
- Cases expecting the generic 4.x rule 2501 (other programs, another application's SemanticLogger
  line) are kept with `rules: []`: no jt-oxidized finding.

## Engine notes

- A single quote inside a helper's regex has to be `\\\\x27` in the YAML double-quoted string (the
  expression parser unescapes once more); `\\x27` is refused with "Unexpected token at 0".
- Nothing else was refused.
