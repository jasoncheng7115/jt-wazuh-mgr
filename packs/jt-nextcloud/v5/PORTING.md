# jt-nextcloud on Wazuh 5.x (beta) - porting notes

Ported by hand from jt-nextcloud 1.3.1 (4.x, rules 131700-131799) and tested on the shared Wazuh
5.0.0 GA test machine with `tools/pack5_dev.py all jt-nextcloud`: **200/200 cases pass**
(186 converted one to one from `tests/pack_cases/jt-nextcloud.json`, 11 synthesized near misses,
3 lines of the 5.x names script; 120 expect a finding). Every one of the 53 Sigma rules has at least one positive case. The official
migration tool (rmig) translated 6 of 96 items and sent the rest to recipes; nothing of its output is
used. 5.x support is beta.

## What was ported

- **Decoders** (own integration `jt-nextcloud`, category `applications`), both children of the shared
  `decoder/jt-core/0`:
  - `jt-nextcloud` (`decoders/10-jt-nextcloud.yml`): nextcloud.log and the admin_audit log, one JSON
    object per line, with the `jt-nextcloud: ` prefix the agent group adds, and also without it when the
    line starts with `{"reqId":` (5.0 has no standard Nextcloud integration, so nothing else decodes a
    host that collects nextcloud.log with log_format json; 4.x left that to the built-in rules
    88200-88216). The object is parsed (`parse_json`) and each value read from its own key, so a URL,
    a user agent or a typed account name cannot add or replace a key. On 4.x the prefix and a regex
    were needed to get `srcip`; here `remoteAddr` becomes `source.ip` directly (`::ffff:` removed).
    The 4.x rule tree is a sequence of classification steps: the generic class per Nextcloud level
    (`log-info`, `log-warning`, `log-error`, ...), then each 4.x child rule overrides its parent, so
    every event carries exactly one `event.action`, named after the 4.x rule that reported it (list in
    the decoder header). The pcre2 look-aheads became ordered steps or `regex_not_match` (occ commands
    131745 / 131747 and its children, link permissions 131750 / 131755, group admin 131736-131738,
    apps 131741 / 131742 / 131757). The 4.x back reference of 131763 (`"(old)" to "\1.ext"`) became:
    same folder, and the new file name starts with the old name and a dot and is longer
    (`concat`, `starts_with` with a field as second argument, `string_ne`).
  - `jt-nextcloud-names` (`decoders/20-jt-nextcloud-names.yml`): the status events of the manager
    script jt-nextcloud-names.py (location `jt-nextcloud-names`).
  - The relay check line `{"jt_relay":"stale",...}` (131786) is decoded by `jt-nextcloud`.
- **Rules** (`rules/jt-nextcloud.yml`, 53 Sigma rules): every 4.x single-event rule of level 3 or
  more: 131703-131705, 131710, 131713, 131715, 131718, 131722, 131723, 131725, 131728-131730,
  131732-131744, 131746-131751, 131753, 131755, 131757-131759, 131765, 131766, 131768-131772,
  131779, 131781-131784, 131786-131789. They select `event.module: nextcloud` and one `event.action`
  (plus `user.roles: builtin-administrator` and `network.direction` for the login rules), so they are
  mutually exclusive: one event, one finding.
  - File integrity (131768, 131769, 131779): the agent's FIM events are decoded by the standard
    `wazuh-fim` integration (`file.path`, `file.directory`, `file.name`, `event.action`
    created / modified / deleted); the rules select `wazuh.integration.name: wazuh-fim`, so the pack
    has no FIM decoder (no double indexing). `detector.yml` adds `wazuh-events-v5-system-activity`.
    131779's 4.x `(?i)/nextcloud[^/]*/<entry point>$` became Sigma wildcards on `file.directory`
    (`*/nextcloud*` and not `*/nextcloud*/*`, four spellings of the name, since Sigma matching is
    case sensitive). The FIM cases carry `decode: standard`, queue 8, location `syscheck`; the 4.x
    expectations 550 / 553 / 554 (built-in) expect no finding of this pack.
- **Login tags for jt-account-guard**: `jt.auth.failure` on 131710, `jt.auth.success` on 131770,
  131771, 131772, `jt.auth.lockout` on 131722 and 131787 (the 4.x `jt_auth_*` groups that are ported
  rules). `source.ip` is a plain address; `user.name` is the account, and for a failed login the
  account that was tried, read from the message (Nextcloud writes `--` as the user of a failed
  request; 4.x had no account for 131710). The ECS pair `event.category: authentication` +
  `event.outcome` is set on logins, failures and lockouts.
- **Monitors** (`monitors/jt-nextcloud.yml`, 14): 131711, 131712, 131714, 131756, 131761, 131764,
  131790 (4.x frequency rules), 131726, 131727 (correlation), 131773-131776 (first-time-seen),
  131709 (end-of-life version, 4.x ignore 86400). All count **events** by `event.action`: most 4.x
  frequency rules counted level 1-2 events (deletions, renames, client requests) that give no finding
  on 5.x. The monitors were built with `lib/pack5.py monitor_body` locally but not created or
  dry-run on the test machine (`monitors` is outside this port's brief).
- The agent side (`packs/jt-nextcloud/agent/`, group `nextcloud`, rsyslog relay) is unchanged.

## Not ported, and why

- **Level 0-2 rules**: 131700-131702, 131706, 131707, 131708, 131716, 131717, 131719-131721, 131724,
  131731, 131745, 131752, 131754, 131760, 131762, 131763, 131767, 131777, 131778, 131780, 131785.
  Their events are still classified (`event.action`), indexed, and counted by the monitors where 4.x
  counted them (131760 -> 131761, 131763 -> 131764, 131719 is part of `login-failed`).
- **First-time-seen** (131773-131776, `<fts>` on account + address): 5.x has no first-time-seen.
  They are monitors over 7 days grouped by account and address: one alert when a pair appears, not
  repeated while it keeps appearing, ended after 7 days without it. So "first time in 7 days", not
  "first time ever". A consequence for jt-account-guard: a client request (WebDAV, app password, API)
  from a public address gives no finding on 5.x (4.x: 131775 / 131776 once per pair, tagged
  `jt_auth_success`), so account-guard's "login after spraying" monitors see login page and single
  sign-on successes only. Tagging every client request instead would give one finding per request
  (one server: 166,128 in 40 days).
- **Frequency and correlation** (131711, 131712, 131714, 131726, 131727, 131756, 131761, 131764, 131790):
  monitors (above). 131726 / 131727 cannot read the alert of 131711; they re-check "8 failures from
  the address and a later success" in one 30-minute bucket (4.x: 8 in 10 minutes, then a success within
  30 minutes). 131712 counts all addresses together (grouped by `event.module`, constant).
- **`ignore=`** (131722 2 min, 131723 10 min, 131789 10 min, 131790 1 h, 131726 / 131727, 131709):
  no equivalent in Sigma rules; 131722, 131723 and 131789 give a finding for every line (throttling
  belongs to the dashboard / alerting side). For monitors an active alert is not raised again while the
  bucket still matches.
- **Manager script** jt-nextcloud-names.py: has a 5.x mode since 2026-12-21 (see "Manager script on
  5.x" below; declared in `manager.yml`).
- **Windows / eventchannel cases**: none in this pack.

## WCS field choices

- `message` the Nextcloud message; `log.level` debug / info / warning / error / fatal (level 0-4);
  `event.provider` the Nextcloud app (4.x `app`; admin_audit for the audit log); `event.dataset`
  nextcloud.log, nextcloud.audit, nextcloud.relay, nextcloud.names; `event.id` reqId.
- `source.ip`, `network.direction` internal (10/8, 172.16/12, 192.168/16, 127/8, 100.64/10,
  fc00::/7, fe80::/10) or external (everything else; ::1 too, as on 4.x).
- `user.name` (4.x dstuser), `user.full_name` (the relay's userName, 1.3), `user.roles:
  builtin-administrator` (admin, administrator, root, ncadmin, ncp, any case), `user.target.id`
  (context.uid of a password policy lockout).
- `http.request.method`, `url.original`, `user_agent.original` (not when Nextcloud writes `--`),
  `service.version`, `error.type` / `error.message` (exception), `process.args` (the occ command
  without `occ` and its leading options).
- `tags`: `nextcloud.no-user`, `nextcloud.end-of-life`, `nextcloud.login-page`.
- Relay check: `file.path` the Nextcloud log, `file.target_path` the copy, `event.reason`
  "N seconds behind". Names script: `event.action` names-<event>, `event.reason` detail and last
  success, `file.path` the names file.

## Engine notes (5.0.0 GA)

- `$a != $b` with a field on both sides is refused by the expression parser ("Unexpected token");
  `$a == $b` with two fields and `string_ne($a, $b)` are accepted. `starts_with($a, $b)` and
  `concat($a, 'literal')` take fields as arguments.
- Rule titles must be unique within the draft space (409), so the generic "Nextcloud: {{message}}"
  titles of 4.x got a word each.

## Open questions

- Detector size: 53 rules, more than the default `plugins.security_analytics.max_rules_per_detector`
  (50). Raise the setting or split the pack into two detectors (for example the 3 FIM rules and the 13
  occ / app rules in one).
- The prefix form (`jt-nextcloud: {...}` through out_format) is the 4.x agent's; not verified with a
  5.0 agent (jt-fail2ban showed that 5.0 agents apply a 4.x agent.conf group).
- The first-time-seen monitors read the first 1,000 account and address pairs of a 7-day window per
  run; a large installation needs a shorter window, or Alerting's own deduplication settings checked.
- The end-of-life pattern (32 and older) has to follow Nextcloud's release schedule, as on 4.x.

## Manager script on 5.x (2026-12-21)

`scripts/jt-nextcloud-names.py` runs on 5.x as well (listed in `v5/manager.yml`; the 5.x install
copies it with `packs5-base/scripts/jt5.py` and schedules it with `--wazuh-path /var/wazuh-manager`).
It finds a 5.x tree by `bin/wazuh-manager-analysisd` (the test of `jt5.is_5x`).

- **Unchanged**: the OCS provisioning API calls, the settings file
  (`<wazuh-path>/etc/jt-packs/jt-nextcloud.conf`), the root-only app password file, the names map
  `<wazuh-path>/etc/jt-packs/jt-alert-digest-names.d/nextcloud` (where the 5.x jt-alert-digest reads
  it), the shrink guard, the state file `<wazuh-path>/var/jt-nextcloud-names.state` and the JSON of the
  status events. The 4.x path is unchanged (tests/test_nextcloud_names.py).
- **Changed**: the status events (failed -> 131783, stale -> 131784) go to the engine through
  `jt5.emit('jt-nextcloud-names', ...)` (queue 1, agent 000) instead of the 4.x queue socket; the same
  location and body, so `decoder/jt-nextcloud-names/0` and the two rules apply unchanged. If the
  engine refuses the event the run logs it and keeps the failure in the state, as 4.x does when the
  queue cannot be written.
- **Master only**: jt-alert-digest runs on the 5.x master only (findings are cluster wide), so a 5.x
  worker logs a line and exits 0 without asking Nextcloud; `--check` still works on a worker.
- No syscollector or alerts data is used, so there is no field mapping.
- **Live check** (CT 207, container python, 2026-12-21; the box has no Nextcloud, so only the failing
  paths): not configured -> nothing; `--check` reports the connection problem; a run against an
  unreachable https address sent `failed` (131783); with the last success set three days back,
  `stale` (131784); a plain-http url to another host, `failed` (131783). All three were decoded by the
  installed jt-nextcloud integration (`event.action` names-failed / names-stale, `file.path` the
  names file) and produced their findings. The successful path (names map written) is covered by the
  unit tests with the stand-in OCS server only. The three cases.json lines (`5.x script` in the note)
  are those bodies with the 5.x paths.
