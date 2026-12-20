# jt-yara on Wazuh 5.x (beta): porting notes

Ported from jt-yara 1.1.1 (4.x) and tested on the shared **5.0.0 GA** test machine with
`tools/pack5_dev.py all jt-yara`: **51/51 cases pass** (34 derived from `tests/pack_cases/jt-yara.json`:
20 line cases and the 7 FIM cases replayed twice, once in each agent shape; plus 17 written for
5.x, one of them the exact message the 5.x inventory script emitted on the GA manager). 5.x support is beta until it has run against a real 5.0 agent.

## Where the events come from on 5.0

- **The agent's active-responses.log** (scan results, failures, quarantines, the daily status
  line, weekly rule updates). The agent-side scripts (`agent/jt-yara.sh`, `jt-yara-quarantine.sh`,
  `jt-yara-status.sh`, `jt-yara-update.sh`) write bare lines `wazuh-yara: <LEVEL> - ...` to
  `/var/ossec/logs/active-responses.log`; the group's `agent.conf` reads that file as a syslog
  localfile. The 5.0 GA test agent still uses `/var/ossec/logs/active-responses.log` (its
  events in the indexer carry that `wazuh.protocol.location`), so the agent side is unchanged.
  `decoder/jt-yara/0` (under `decoder/jt-core/0`, no syslog header: the lines have none) takes a
  line only when the location ends with `active-responses.log` and the line starts with
  `wazuh-yara: ` (4.x 133400: the same text in an application log, user input, must not raise a
  match). Nothing in the standard space decodes these lines.
- **The manager inventory check** (`scripts/jt-yara-inventory.py`, 4.x 133441-133449): JSON
  events with location `jt-yara-inventory`, decoded by `decoder/jt-yara-inventory/0` (under
  `decoder/jt-core/0`, as jt-nextcloud-names and jt-ioc's updater). The script has a 5.x mode
  (see "The inventory script on 5.x" below; `manager.yml` declares it).
- **File integrity of the scanner's own files** (4.x 133450 / 133451, children of the built-in
  553 / 550): decoded by the standard `wazuh-fim` integration, rules select
  `wazuh.integration.name: wazuh-fim`. Both agent shapes were replayed (`decode: standard`):
  the 4.14 agent's syscheck JSON (queue 8, `decoder/wazuh-fim-legacy/0`) and the 5.0 agent's
  FIM event (queue 56, `{"collector":"file","module":"fim","data":{...}}`). In both,
  `file.path` is the path and `event.action` is `created` / `modified` / `deleted`.

Integration category `security` (the pack's own events land in `wazuh-events-v5-security`); the
FIM events are in `wazuh-events-v5-system-activity`, so `detector.yml` lists both indices.

## What was ported

- **Decoders**: 2 (`jt-yara`, `jt-yara-inventory`). **KVDBs**: none (the 4.x pack has no CDB
  list). **Monitors**: none (the 4.x pack has no frequency or correlation rule).
- **Rules** (`rules/jt-yara.yml`, 18 Sigma rules, each tagged `jt.rule.<id>` and
  `jt.pack.jt-yara`): 133401, 133402, 133410, 133411, 133412, 133420, 133430, 133431, 133432,
  133433, 133434, 133441, 133442, 133443, 133444, 133449, 133450, 133451.
- Levels: 4.x 3 -> informational, 5 -> low, 7-8 -> medium, 10-12 -> high.
- One finding per event, as in 4.x (Sigma rules are independent, so the decoder or the rule
  excludes what a 4.x child replaced):
  - 133402 (the self-test marker `JT_Wazuh_YARA_Test`) vs 133401: 133401 has `not marker`.
  - 133411 (file name with control characters) and 133412 (rules update failed) were children of
    133410: the decoder sets a different `event.action` (`suspicious-file-name`,
    `rules-update-failed`), 133410 selects only `scan-failed`.
  - The status line's children of 133430 were tried in the 4.x order (level first, then load
    order): 133432 broken, 133431 stale, 133433 20+ failures. The decoder sets exactly one class
    tag in that order (`jt-yara.state-broken`, `jt-yara.state-stale`, `jt-yara.many-failures`,
    `jt-yara.state-ok`); the 4.x pcre2 `^(?:[2-9]\d|\d{3,})$` on the error count is
    `number_gte(parse_long(errors), 20)` in the decoder (Sigma `|re` does not match on GA).
- Login tags: none (no event of this pack is a login attempt).

## Not ported, and why

- **133400 and 133440** (level 0 bases): their checks (location `active-responses.log$`,
  location `jt-yara-inventory`) are the decoders' `check`.
- **The active responses** (4.x `jt-yara` on 550 / 554 and the configured site rules,
  `jt-yara-quarantine` on 133401 / 133402). On 5.x a rule does not trigger an active response:
  responses are sent by Alerting monitors / Security Analytics detector triggers through a
  Notifications channel of type active response, set up in the Dashboard. Not built here; what a
  5.x operator must do:
  1. Keep the agent side as it is: the agent group `yara` (agent.conf, delivered by
     `PUT /groups/yara/configuration`), `jt-yara-install.sh`, the AR scripts in
     `/var/ossec/active-response/bin/` and the daily status / weekly update schedules.
  2. Scan trigger (4.x AR `jt-yara`, location local, on every FIM change of a scanned path): in
     the Dashboard create an active response channel for the command `jt-yara` (executable
     `jt-yara.sh`, run on the agent that sent the event), and a monitor (or a detector trigger)
     over the FIM events of `wazuh-events-v5-system-activity` with `event.action` created or
     modified under the scanned paths (`/var/www`, `/srv/www`, `/usr/share/nginx/html`,
     Z-Push, Zimbra webapps / lib/ext / zimlets-deployed, `/tmp`, `/var/tmp`, `/dev/shm`, plus the
     site's `scan-paths.local`). The script reads the file path from the alert it is given
     (`parameters.alert.syscheck.path` on 4.x); **whether the 5.x channel passes the finding or
     event in a shape the 4.x script understands is not verified** (the script would need
     `file.path` from the 5.x document). This is the main open point of the 5.x port.
  3. Quarantine (4.x AR `jt-yara-quarantine` on 133401 / 133402): a detector trigger on the
     jt-yara findings with `jt.rule.133401` or `jt.rule.133402` that calls a `jt-yara-quarantine`
     channel on the same agent; the script rescans before it moves anything, so a wrong trigger
     cannot move a clean file.
  4. Until both exist, 5.x hosts get no new scan results: the daily status line still arrives (the
     self-test does not need the AR), and the inventory check still reports hosts that stop.
  See also the jt-wazuh-mgr "Active response" tab on 5.x (read-only overview of channels and
  triggers).
- **Windows**: the 4.x pack is Linux only; no eventchannel cases.

## The inventory script on 5.x

`scripts/jt-yara-inventory.py` takes a 5.x branch when `--wazuh-path` is a 5.x tree
(`bin/wazuh-manager-analysisd` exists, the jt5.is_5x test); the 4.x code is unchanged (the diff only
adds lines; `tests/test_pack_yara.py` passes as before). `manager.yml` lists it, so the 5.x install
copies it with `packs5-base/scripts/jt5.py` and its manifest cron line (hourly, `--wazuh-path
/var/wazuh-manager`). What changed:

- **Master only** (`jt5.is_master()`; a worker exits 0 at once): the indexer is cluster wide, so the
  master judges every agent. On 4.x each node judged the agents connected to it (agent table
  `node_name`, which 5.x does not have).
- **Expected hosts**: `jt5.agents()` (wazuh-db agent table): `id`, `name`, `connection_status`,
  `group` (a comma list, e.g. `default` on the GA box; a list is also accepted) -> the same
  `{id, name, node, status, groups}` the 4.x `agents()` gives (node empty). Members of group `yara`
  plus `expected` in `<wazuh>/etc/jt-packs/jt-yara.conf`, connected agents only, as on 4.x.
- **Last status per host**: instead of reading `alerts.json` from an offset, one indexer query per
  run over `wazuh-events-v5-*`: `wazuh.integration.name: jt-yara`, `event.action: status`, last 60
  days, terms on `wazuh.agent.name` with the newest hit (`@timestamp` UTC, `event.original` for
  `state=`, fallback the `jt-yara.state-*` tag). Status events are indexed whatever their finding
  level, so this does not depend on the detector. Merged into the remembered `seen` (newest wins,
  60 days), so an index with shorter retention does not make a host "never reported".
- **since** (when the check began, for "missing"): kept in the state file (first 5.x run), as 4.x
  kept the gapless-reading start; a 5.x state has `"wazuh": 5`, `since`, `seen`, `findings` (no
  alerts.json offset).
- **Events**: `jt5.emit_many('jt-yara-inventory', [json bodies])`, queue 1, agent 000; the JSON body is
  byte for byte the 4.x one (`{"jt_yara_inv":{...}}`, sorted keys). `--dry-run` prints
  `1:jt-yara-inventory:<body>` and keeps no state, `--list` sends nothing, as on 4.x. An error
  (wazuh-db, keystore, indexer, partial answer) emits `event: error` (133449) and exits 2; an engine
  refusal exits 2 without saving the state, so the findings are sent again next run.
- **Live check (CT 207, 2026-12-20)**: script + jt5.py in the manager container's /tmp (removed
  afterwards), run with a scratch `--wazuh-path` tree (a fake `bin/wazuh-manager-analysisd`,
  `expected = <the GA agent>` and a state 40 hours old) under the framework python: `--list` read
  the agent table and the indexer (the jt-fail2ban events of the box gave real buckets for the same
  aggregation: `wazuh.agent.name` is a keyword, top_hits sort works), a real run emitted one
  `missing` event (engine accepted it), a second run sent nothing (no repeat within a day). That
  exact message is a case (`from5x_script`), decoded to 133442. The emitted event was not in the
  indexer: jt-yara is not installed in the box's custom (live) space, so only jt-base saw it
  (unclassified, not indexed); it is indexed once the pack is installed.
- Unit tests: `tests/test_pack5_yara.py` (fake jt5 with the shapes above).

## WCS field choices

- Scan result: `rule.name` (the YARA rule), `file.path` (the scanned path, the rest of the line,
  spaces kept), `event.category` malware + file, `event.type` indicator.
- Failures: `message` (the text after `ERROR - `), `event.outcome` failure.
- Quarantine: `message` (the whole text), `event.action` quarantine-moved / -refused / -kept /
  -failed / quarantine (other, e.g. "refused a malformed request"), `file.path` of the file
  when the line names one, `event.outcome`.
- Status: `event.kind` state, `service.name` yara-x, `service.version` (yr), `rule.ruleset` (the
  rule set name), `rule.version` (the compiled rules' sha256 prefix), `event.reason` (problem,
  absent when `-`), `message` a readable summary built by the decoder ("yr 1.22.1, rules <name>
  (26 days old | age unknown), 143 scans, 0 failures and 0 matches since the last status,
  quarantine yes"; the counts are kept only in this text and in `event.original`: WCS has no
  generic counters), the class in `tags`.
- Update: `rule.ruleset` (the new release), `message` (the text in parentheses).
- Inventory: `event.kind` state, `event.action` inventory-<event>, `host.name` (agent name),
  `agent.id`, `event.reason` (why expected, or the error detail), `message` ("no status for N
  hours (last: ...)" for silent).
- `observer.vendor` VirusTotal, `observer.product` YARA-X, `event.module` yara,
  `event.provider` jt-yara or jt-yara-inventory, `event.dataset` jt-yara.<kind>.

## Cases

`cases.json`: each 4.x line case keeps its line, `location` and expected rule (`rules`, empty
for "none"), `from4x` and the 4.x note. Each 4.x FIM case is replayed in both agent shapes
(`queue` 8 and 56, `decode: standard`); the two cases whose 4.x result was the built-in 550 / 553
(new compiled rules, another file in /usr/local/bin) expect no jt-yara finding. 17 new 5.x cases (one is the 5.x script's live message):
decoded fields of every line kind, a path with spaces, the queue-busy failure, the kept / failed /
malformed quarantine lines, the 19 / 20 / 120 failure boundary, stale with many failures (stale
wins), a non-result INFO line and a truncated status line (no finding), inventory fields.

## Open questions

- The scan and quarantine active responses on 5.x (above): does an active response channel pass
  the finding or the event so that `jt-yara.sh` can read the path, and can it target the agent
  that sent the event (4.x location local)? Needs a test on the GA machine with a 5.0 agent.
- Not verified with a real 5.0 agent: the AR scripts' lines through its localfile (the shape is
  the bare line, the location the file path; the GA agent's own active-responses.log events
  confirm the location).
- 5.0 agent FIM: `realtime="yes" check_all="yes"` in the group's agent.conf loads on 5.0 agents
  (options without effect only give a deprecation warning); not checked on a live 5.0 agent.
- Detector size: 18 rules, under the default 50 per detector.
