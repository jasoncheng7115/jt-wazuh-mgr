# jt-runtime-vuln on Wazuh 5.x (beta)

4.x pack 1.1 (rules 133200-133299, two manager scripts, the CDB list `jt-kev`). Tested on the 5.0.0 GA
test manager (2026-12-20): **58 of 58 cases** pass (`tools/pack5_dev.py all jt-runtime-vuln`), both scripts
ran there once in 5.x mode, `tests/test_pack5_runtime_vuln.py` covers the 5.x branches offline.

## What the 5.0 manager has instead

- **Vulnerability detection** writes `wazuh-states-vulnerabilities-*` and, on each new or resolved
  detection after the first scan of an agent, sends an event to the engine (`module:
  vulnerability-scanner`, decoded by the standard `wazuh-vd` integration: `vulnerability.id / .severity /
  .score.base / .scanner.condition`, `package.*`, `event.action vulnerability-detected | -resolved`).
  Its five standard rules grade by severity: Critical, High, Low each have a rule, and **one rule takes
  every other value: Medium, "-", empty or no severity at all** (checked with the standard rules on GA:
  `-`, `''` and a missing field all give the "Vulnerability detected" medium finding). There is **no KEV
  flag** in the event, the state mapping or the standard rules.
- No analysisd, no CDB lists, no `queue/sockets/queue`, no syscollector tables in wazuh-db: the package
  inventory is `wazuh-states-inventory-packages-*` in the indexer (cluster wide), events go to the engine
  through `jt5.emit()` (queue 1, location as given, agent 000).

## Mapping of the 4.x rules

- **133201** (unscored finding, 4.x level 7 because 23501 left it at level 0): **not ported, covered by
  Wazuh**: the standard wazuh-vd rule `af6e0092` (medium) takes any severity that is not Critical, High or
  Low. Cases keep the standard VD events for `-`, `''` and no severity to show that this pack adds nothing.
- **133200** (any KEV finding, level 12): a Sigma rule cannot look up a list, and a KVDB lookup would need
  this pack's decoder to take the standard VD events a second time. More important, a KVDB is content in
  the Content Manager: only an indexer account that may write it, followed by a promotion of the whole
  space, can change it, so a daily catalogue update would publish everyone's unfinished drafts (the same
  open question as jt-ioc). Measured with the 2026-11-25 catalogue (1,805 CVEs): as KVDB content with the
  4.x label values 116,259 bytes (over the 100,000-byte document limit), with the date added 57,227, with
  `true` 42,787 (about 24 bytes a key, so roughly 4,000 CVEs would fit). **Chosen instead: the manager script
  does the match.** `jt-kev-update.py` keeps the same list file and, on every run, searches
  `wazuh-states-vulnerabilities*` for the listed CVEs (terms query, 1,000 ids per query) and emits one
  `kev_match` event per new agent / CVE / package (at most 200 a run, the rest next run); a match that
  disappears is forgotten, so it is reported again when it comes back. Better than 4.x in one way: a CVE
  that CISA adds later is raised for the agents that already have it (4.x only graded new detections).
  Rule 133200 takes the event unless the severity is Critical (4.x left those to 23506, here to the
  standard critical finding). Delay: the cron interval (6 hours in the manifest; the download stays at
  most once in 20 hours, so a shorter interval only makes the check more frequent).
- **New, 5.x only: 133235** (high) the first run does not replay what is already there (as 4.x), but sends
  one summary of the KEV matches present at that moment (count, agents, first twelve CVEs in `message`);
  nothing when there are none. **133236** (high) the vulnerability state cannot be read (reported when it
  starts failing, again every three days).
- **133210-133234** (version events of jt-runtime-versions.py, KEV list health): one Sigma rule each; the
  4.x siblings under 133210 exclude each other by status, change and host kind, so one event gives one
  finding. 133211 (current, level 2) and 133210 (level 0 base) are not ported: the events are indexed anyway.
- **133250 / 133251** (kernel segfault of Node.js / Python): read from the standard `linux` integration's
  copy of the kernel line (`process.name`, `file.name` = the object it crashed in, `event.reason
  segmentation fault`), so `detector.yml` adds `wazuh-events-v5-system-activity`. Node.js: process `node`,
  `nodejs`, `node??`, `nodejs??`, or a crash in `libnode*.so` or in `node`; Python: `python`, `python2`,
  `python3`, `python2.*`, `python3.*` or `libpython*.so`, and not Node.js (4.x tried 133250 first).
  `node_exporter` is not Node.js (case).
- **133252** (three Node.js crashes in ten minutes): monitor `monitors/jt-runtime-vuln.yml`, findings of
  133250 grouped by `host.hostname`, not by the agent: kernel lines of several hosts can be relayed through one
  agent, and the kernel line always has a syslog header. Verified on the GA indexer (2026-12-22): one host
  with 3 findings gives a bucket, two hosts behind one agent with 3 between them give none.

Levels: 4.x 3 -> informational, 5 -> low, 7-8 -> medium, 10-12 -> high. `alert_by_email` has no
equivalent (5.x has no maild).

## Decoder (decoders/10-jt-runtime.yml)

`decoder/jt-runtime/0` under jt-core takes only events with location `jt-runtime` (as 4.x `<location>`;
the same JSON in an application's log is not taken, case) and maps the 4.x `jt_runtime.*` fields to WCS
(custom fields are refused):

- `event.dataset` jt-runtime.version | .release | .status | .kev | .kev-match; `event.action` = status
  (version), state (status, kev), `release`, `kev-listed`
- `tags` jt-runtime.change.<new|changed|reminder|fixed>, jt-runtime.security.<yes|no>, jt-runtime.eol
- `host.type` (server | desktop), `host.id / .name / .ip` (agent_id, agent_name, agent_ip)
- `service.type` (runtime), `service.name` (label), `service.version` (installed; release: previous),
  `service.target.version` (latest; below_minimum: the minimum), `service.state / .previous.state`
- `package.name / .version / .type / .path` (packages, package_version, packager, location; kev_match:
  package, version, package_type)
- `vulnerability.id` (OpenVPN: CVEs fixed since; kev_match: the CVE), `.severity`, `.score.base`,
  `.description` (the catalogue entry), `.scanner.condition`; `event.reason` (firmware note, MINIMUMS
  reason), `error.message` (detail), `message` (KEV baseline summary)

Not mapped (still in `event.original`): branch, kind, security_releases, missing, since, agent_status,
cve_count, hours, days. Titles therefore say "48 hours or more" / "7 days or more" instead of the count.

## Scripts (dual mode)

Both detect a 5.x tree with `<wazuh>/bin/wazuh-manager-analysisd` (as `jt5.is_5x`) and then go to
`main5()`; the 4.x code is unchanged in behaviour (the only 4.x edits: `report()` takes an optional
`send_fn`, and the row loop of `inventory()` became `runtime_packages()` / `agent_entry()`, shared with 5.x;
the 4.x tests pass). On 5.x both run **on the master only** (`jt5.is_master()`; the inventory and the
vulnerability state are cluster wide) and exit 0 on a worker. Files keep their 4.x places under
`--wazuh-path /var/wazuh-manager`: `etc/lists/jt-kev`, `var/jt-kev.state`, `var/jt-runtime.state`.
`v5/manager.yml` lists both scripts.

- **jt-runtime-versions.py**: 4.x sys_programs -> 5.x inventory: `name -> package.name`, `version ->
  package.version`, `format -> package.type`, `location -> package.path`, agent `wazuh.agent.id`; the
  agent table (`jt5.agents()`: name, ip, os_platform, os_name, connection_status) gives host kind and
  never_connected as in 4.x. The 4.x `LIKE 'node%'...` clauses (SQLite LIKE ignores case) become
  case-insensitive `prefix` queries (node, python3, python@3, "python 3", openvpn) plus `type pypi AND
  name` for MINIMUMS; the same name patterns then pick the runtimes. Events: the same JSON bodies, emitted
  in batches of 200. An unreadable inventory is the 4.x `wdb_error` event with detail "indexer: ...".
  `--dry-run` prints the bodies, `--list` the rows.
- **jt-kev-update.py**: download, guards and health events as 4.x (no ruleset reload: nothing to reload);
  then the KEV match above. `--check` prints the catalogue comparison and the match events without
  writing or sending; `--reload-if-changed` does nothing.

Live run on the GA manager (2026-12-20; copies in a scratch tree under /tmp with a fake engine marker,
removed afterwards; release and catalogue URLs pointed at a closed local port, so nothing was
downloaded): `--list` read the inventory (the only agent, Amazon Linux 2023, has none of these runtimes),
the KEV check read the manager's indexer account from the keystore and searched the vulnerability state
(empty: that agent has no vulnerable package), both scripts emitted their `failing` event (engine answered
200). These events were not indexed because this integration was only in the test space (not promoted to
custom); their exact bodies are cases and decode as expected.

## Open questions

- The VD event and its location/queue were reproduced from the standard decoder; no real VD event was
  available on the test box (no vulnerable package). The KEV path reads the state index, not the events,
  so it does not depend on them.
- `package.type` values on 5.x agents (deb, rpm, pypi, ...) are assumed to be the 4.x `format` values; the
  test agent only has `rpm`.
- KVDB route for a later version: a KEV KVDB with `true` values fits (about 43 KB today) if jt-wazuh-mgr
  someday refreshes Content Manager content on a schedule.
