# jt-alert-digest on Wazuh 5.x (beta): porting notes

Ported from jt-alert-digest 1.16 (4.x) and tested on the shared **5.0.0 GA** test machine.
`tools/pack5_dev.py all jt-alert-digest`: **71/71 cases pass** (69 derived from
`tests/pack_cases/jt-alert-digest.json`, 2 are lines the 5.x script emitted on the GA manager). The script's 5.x mode has unit tests in
`tests/test_pack5_alert_digest.py` (offline, fake jt5 and indexer built from the shapes seen on GA)
and was run once on the GA manager (see "Live check"). 5.x support is beta.

The pack's main part is the script `scripts/jt-alert-digest.py`; the rules only watch the script. One
file serves both versions: when `--wazuh-path` holds `bin/wazuh-manager-analysisd` (the jt5.is_5x test)
the script imports `jt5.py` (installed next to it; in the repository `packs5-base/scripts/`) and takes
the 5.x branch (`run5`). The 4.x code path is unchanged: every 4.x function is kept, the 5.x hooks are
`isinstance(..., FindingSource)` / `V5 is not None` / `JT5 is not None` guards that are never true on
4.x, and the existing 103 tests of `tests/test_alert_digest*.py` pass unchanged.
`v5/manager.yml` lists the script for the 5.x install (copied with jt5.py, cron from the manifest with
`--wazuh-path /var/wazuh-manager`).

## What changed for 5.x (the script)

- **Input: findings instead of alerts.json.** A 5.0 manager has no `alerts.json`. Detections are
  findings in the indexer (`wazuh-findings-v5-*`, data streams, `@timestamp` is `date_nanos`). The
  script reads them with the manager's own indexer account (jt5.Indexer, from the keystore), sorted
  by `@timestamp` (numeric_type date_nanos) then `_id`, with `search_after`, and turns each into an
  alert of the 4.x shape (`jt5.finding_as_alert` plus the fields below), fed to the same `Batch.take`
  as an alerts.json line. Grouping, holds, NEW badges, the daily summary, `daily_groups` and every
  channel are the 4.x code.
- **The read position is a cursor.** `pos = {"v5": 1, "after": [ns, _id], "since": ns, "seen": {_id: ns}}`
  per channel, exactly where 4.x keeps the byte position (mail at the top of the state file, each chat
  or webhook channel under its name). A failed send leaves it alone (the alerts wait), as on 4.x.
- **Findings arrive late.** A finding carries its event's `@timestamp` but is written by its detector
  a minute or two later. The reader stays `findings_settle_minutes` (default 5) behind now, and each
  run also looks `findings_lookback_minutes` (default 60) back before the cursor for qualifying
  findings (at the channel's level) that are not in `seen`; `seen` holds the ids of qualifying
  findings read in that window (at most 5,000; beyond that the window shrinks rather than repeat).
  So a finding that arrives up to an hour late is still sent, once. Findings below the level that
  arrive later than the settle time are not counted in the daily summary (counts only).
- **Mail settings** (5.x has no `<global>` email settings; wazuh-maild was removed): read from
  `etc/jt-packs/jt-alert-digest.conf`. New keys, 5.x only (on 4.x they are still "unknown setting"):
  - `smtp_server` (already a 4.x key: a host, or the full path of a sendmail-like program)
  - `email_from`, `email_to` (comma or space separated), `email_alert_level` (default 12),
    `email_reply_to`, `email_idsname`
  - `findings_settle_minutes` (0-60, default 5), `findings_lookback_minutes` (0-1440, default 60)
  Every other 4.x key works the same. A missing one is reported as on 4.x, with the text
  "no email_from in etc/jt-packs/jt-alert-digest.conf (Wazuh 5.x has no mail settings of its own)".
- **Level**: Sigma severities read back as the top of the 4.x range (jt5.level_number):
  informational 3, low 6, medium 9, high 12, critical 15. With the default level 12, only high and
  critical findings are mailed. There is no `rule.mail` on 5.x, so the level always decides.
- **`exclude_rules`**: findings of the stock 5.x rules have no number; a rule UUID or Sigma id is
  accepted there as well as a 4.x number.
- **`link = auto`** gives no per-group links on 5.x (the 4.x deep link filters `rule.id` in the
  threat-hunting app, which does not fit findings); `dashboard` (foot link) and an explicit `link`
  template still work.
- **Master only.** Findings are cluster wide, so on a 5.x worker the script only runs the analysisd
  watch (node-local) and exits; it reads and sends nothing there (4.x: every node read its own file).
- **Status events** go to the engine (`jt5.emit`, queue 1, location `jt-alert-digest`, agent 000)
  with the same JSON as 4.x (`{"jt_alert_digest":{"event":...}}`); decoded by this integration.
- **Pipeline watch**: 5.x analysisd is `wazuh-manager-analysisd`, found by `/proc/<pid>/cmdline`
  (`comm` is cut to 15 characters: `wazuh-manager-a` is authd, apid and analysisd alike). The notice
  names `/var/wazuh-manager/bin/wazuh-manager-control start` and `logs/wazuh-manager.log`.
  `pipeline_stall_minutes` on 5.x means "no new event in `wazuh-events-v5-*` for N minutes"
  (cluster wide, master only).
- **Agent addresses** (to name a source address): from the wazuh-db agent table (jt5.agents) once per run.

### Field mapping (finding -> the 4.x alert fields the script reads)

- `timestamp` <- `@timestamp`, converted to the 4.x local form `2026-12-20T17:37:30.128+0800`
- `rule.id` <- tag `jt.rule.N` (our packs), else the Sigma id's trailing number, else `wazuh.rule.id` (UUID)
- `rule.level` <- `wazuh.rule.level` (severity word -> 3/6/9/12/15); `rule.description` <- `wazuh.rule.title`
- `rule.groups` <- `wazuh.rule.tags` + `wazuh.integration.name` (+ that name without `jt-`, so
  `daily_groups = modsecurity` still selects jt-modsecurity's findings)
- `rule.mitre.id` / `.tactic` <- `wazuh.rule.mitre.technique.id` / `wazuh.rule.mitre.tactic.name`
- `agent.id` / `.name` <- `wazuh.agent.id` / `.name`; `agent.ip` <- wazuh-db agent table
- `location` <- `wazuh.protocol.location`; `full_log` <- `event.original`, else `message`
- `data.srcip` <- `source.ip`, `data.srcport` <- `source.port`, `data.dstip` / `dstport` <- `destination.*`,
  `data.dstuser` <- `user.name`, `data.url` <- `url.original`, `data.http_status` <- `http.response.status_code`
- `syscheck` (FIM card) <- `file.path`, `event.action`, `file.mode`, `file.owner`, `file.group`,
  `file.size`, `file.hash.sha256`, `event.changed_fields` (for `wazuh-fim` findings)

## What was ported (rules)

- **Decoder** `decoder/jt-alert-digest/0` (under `decoder/jt-core/0`): only location
  `jt-alert-digest` with a JSON object `jt_alert_digest.event` (4.x 131110's location and field).
  `event.action` the event; `service.name` the channel (`mail` when the event has none);
  `service.node.name` the node; `error.type` error_class (crashed: the exception); `error.message`
  the error; `event.reason` the skipped reason or the configuration problem; `service.address` the
  server; `event.outcome` failure (success for recovered); `message` the readable part of the 4.x
  description (pending, minutes, alerts sent late; numbers from the JSON via `to_string`).
- **Rules** (`rules/jt-alert-digest.yml`, 54 Sigma rules): 131111-131116 (mail, or a channel without
  rules of its own) and 1311N1-1311N6 for zulip (12), teams (13), telegram (14), slack (15),
  discord (16), mattermost (17), webhook (18), line (19). 4.x children replaced 131111-131116 for
  their channel; here the generic rule excludes the eight known channels, so an event gives one
  finding. Titles carry `{{service.node.name}}`, `{{service.name}}` and `{{message}}`.
- Levels: 4.x 3 -> informational (recovered), 10 and 12 -> high. On 5.x 131111/131115 (4.x level 10,
  not mailed at the default level 12) read back as 12 and are mailed: a chat channel's failure now
  also reaches the mail, and a mail failure the chat channels.
- No monitors (no frequency or correlation rules), no KVDBs, no login tags.
- 54 rules is above the security analytics default of 50 rules per detector; the jt-wazuh-mgr 5.x
  install raises `max_rules_per_detector` (SETTINGS_FLOOR) before it creates the detector.

## Not ported, and why

- **131100** (the plain text `jt-alert-digest: ERROR ...` line of 1.0-1.3 copies): only this version
  runs on 5.x. Its 4.x case is kept as a case that expects no finding.
- **131110** (level 0 base): its check is the decoder's `check`; an unknown event name decodes but
  gives no finding, as on 4.x.
- The daily summary's agent stops and disconnections came from the 4.x "Agent stopped/disconnected"
  alerts (503/504/506, matched by text); 5.x has no such findings, so that part stays empty.
- 4.x vulnerability alerts (`data.vulnerability`) and container image alerts have no finding
  counterpart on 5.x (vulnerabilities are a state index); those card layouts are unused there.

## Engine notes

- Nothing was refused. The ingest of a JSON line under jt-core needs no syslog header.
- `@timestamp` of a finding is the event's time at the manager, not the time the finding was written;
  there is no ingest-time field in the findings mapping (checked on GA), hence the settle/lookback.

## Live check on the GA manager (2026-12-20)

The script and jt5.py were copied to `/tmp/jtad5/` in the manager container and run with the GA
framework python against a scratch home (`bin/wazuh-manager-analysisd` placeholder, the pack settings,
`var/`), `smtp_server` = a local program that writes the message to a file (no network, no real mail),
`email_alert_level = 3`, `findings_settle_minutes = 0`; the indexer account (keystore), the engine
socket and wazuh-db were the manager's own.

- `--check`: read the indexer (4 findings in the last 24 hours), mail settings from the settings file.
- First run: cursor stored at the newest finding, nothing sent.
- A fail2ban ban line was handed to the engine (jt5.emit); its jt-fail2ban finding (131001,
  informational) came out as one message on the next run (rule 131001, source address, MITRE T1110),
  and was not sent again on the run after.
- A run with an unusable `smtp_server` reported `config_error`, and a forced Zulip failure
  `delivery_failed`, to the engine (accepted, HTTP 200). They are not in the indexer on the test box,
  because this integration is not installed in its custom space (pushing there is off limits for this
  task; events no integration decodes are not indexed). Those exact lines (path sanitised) are the
  last two cases above, and decode and match 131116 / 131121 in the test space.
- The copies were removed afterwards.
