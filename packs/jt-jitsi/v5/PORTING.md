# jt-jitsi on Wazuh 5.x (beta): porting notes

Ported from jt-jitsi 1.2 (4.x, rules 132500-132598, decoder `jt-jitsi`) and tested on the shared
**Wazuh 5.0.0 GA** test machine with `tools/pack5_dev.py all jt-jitsi` (logtest, test space):
**181/181 cases pass** - the 178 cases and 3 sequences of `tests/pack_cases/jt-jitsi.json`
(a sequence is tested on its last line; a repeated line once). 136 cases also check decoded fields
(`event.action`, `source.ip`, `user.name`, `error.code`). 5.x support is beta.

Count: 4.x 91 rules; 64 ported as Sigma rules, 12 as monitors, 15 below level 3 not ported. 4.x has
no CDB list, so there is no KVDB.

## Files

- `decoders/10-jt-jitsi-syslog.yml` - `decoder/jt-jitsi-syslog/0` (child of `jt-syslog`): Prosody
  console sink and the Java components behind a syslog / journald header, Prosody's syslog sink
  (program `prosody`). The program names that take each shape are the 4.x ones (jitsi-*,
  docker-jitsi-meet*, prosody*, jicofo, jvb, jibri, jigasi, jitsi-videobridge, a 12 character
  container id).
- `decoders/20-jt-jitsi-file.yml` - `decoder/jt-jitsi-file/0` (child of `jt-core`): the Java
  components' own log files (`/var/log/jitsi/*.log`, Jibri's `log.0.txt`).
- `decoders/30-jt-jitsi-docker.yml` - `decoder/jt-jitsi-docker/0` (child of `jt-core`): the docker
  json-file log. 4.x could not decode it itself (a child of the built-in `json` decoder breaks every
  other JSON event, trap 27) and matched the built-in `log` field instead; on 5.x `jt-core` parses the
  JSON into `_tmp_json` and this decoder takes only `log` values in Jitsi's own line shapes, so the other
  containers of the same wildcard (Keycloak etc.) stay with their own decoders. The trailing newline
  is dropped.
- `decoders/40-jt-jitsi.yml` - `decoder/jt-jitsi/0` (child of the three): reads the line format and
  classifies the message into `event.action`, one value per 4.x rule (table in the decoder's header).
- `rules/10-jt-jitsi.yml` - 62 rules, each `event.module: jitsi` and one `event.action`.
- `rules/20-jt-jitsi-web.yml` - 132580 and 132582 over the web server access log, decoded by the
  **standard apache-http integration** (`url.path`, `url.query`, `http.response.status_code`); these
  cases use `"decode": "standard"`.
- `monitors/jt-jitsi.yml` - 12 bucket monitors; `detector.yml` - index `wazuh-events-v5-applications`.
- Agent side: the 4.x `agent/agent.conf` (group `jitsi`: docker json-file wildcard and
  `/var/log/nginx/access.log`) is used unchanged.

The decoder YAML was generated from readable regexes (the helper string escaping doubles every
backslash; single quotes inside a pattern are written `\\x27`). When editing a pattern by hand, keep
that escaping.

## How the 4.x semantics were kept

- **The patterns run in the decoder.** Sigma on 5.0 has no working `|re`, is case sensitive and cannot
  match `event.original`; the 4.x rules are regexes over the full line. So `decoder/jt-jitsi/0` runs
  every 4.x `<match>` / `<regex>` (RE2, against the Jitsi line without the syslog header, which is what
  4.x effectively matched) and writes `event.action`; the rules only select the action.
- **One event, one finding.** The classification blocks are ordered so that a later match replaces an
  earlier one exactly where 4.x had a child rule or a higher-level sibling: 132506 over 132505, the JWT
  reasons 132511-132514 / 132519 over 132510, 132529 over 132527 and 132528 over 132529, 132538 over
  132537 (only when 132537 matched), 132576 / 132577 over 132578. The two RE2-incompatible lookaheads
  became this ordering (132578) and a `(?:[^0-9]|$)` end (132506, "13.0.10 is not 13.0.1").
- The 4.x JWT reason rules ended the reason with `(?: |\\n|$)` for the docker shape's `\n`; the
  newline is dropped here, so `(?: |$)`.
- The 4.x old-format JWT decoder (`(?!.* tenant:)`) became a `regex_not_match` on ` tenant:`.
- **Unclassified lines are discarded** in this space (`discard_event()`): 4.x left them at a level 0
  base rule. Level 2 lines that a monitor counts (starts, retries, ICE failures, invalid JIDs,
  logins) keep their action and are indexed.
- Web rules: 4.x hung 132580 on the built-in 5xx rules and 132582 on the built-in 2xx/3xx rules (an
  error answer stayed at the built-in 4xx rule); here the status code is checked directly (502-504,
  below 400). "Optional tenant segment" (`^/(?:[^/?]+/)?http-bind`) is the wildcard pair `/*/http-bind`
  and not `/*/*/http-bind`.

## WCS fields

- `service.name` prosody / jicofo / jvb / jibri / jigasi, `service.type` jitsi, `event.module` jitsi,
  `event.dataset` jitsi.<service>.
- `log.logger` Prosody's log source (session or `<host>:<module>`), `log.level` lower case,
  `log.origin.function` the Java caller, `process.thread.id` the Java thread, `message` the text after
  the level / caller.
- `error.code` / `event.reason`: err and reason of a failed JWT (mod_auth_token, mod_token_verification),
  with `event.category: authentication`, `event.outcome: failure`.
- `source.ip` (and `related.ip`): rate limit, recording rate limit, mod_limits, registration blocklist
  (`::ffff:` removed). As in 4.x it is the address Prosody sees (the web container on docker-jitsi-meet).
- `user.name`, `user.roles`, `event.outcome: success`: a successful XMPP login.
- `service.version`: Prosody's version from its start banner (used in the 132506 title).
- 4.x decoded `jitsi.room` and `jitsi.session`; WCS has no field for them and they were only used in
  the alert text, so they stay in `message`.

## Monitors (4.x rule -> monitor)

`<same_location />` is `host.hostname` + `wazuh.protocol.location` (see below; 132581: `wazuh.agent.name`). Windows as 4.x but at least
5 minutes (detectors write findings a minute or two late), so the two-minute rules are a little more
sensitive.

- Findings: 132518 (JWT failures 132512-132516 / 132519, 8 in 5 min: 4.x `if_matched_group` counted
  every event twice, so its frequency 15 fired on the 8th), 132551 (132550 x3 / 10 min), 132556
  (132555 x3 / 5 min), 132557 (132540 x3 / 10 min), 132581 (132580 x10 / 5 min), 132595 (132594 x10 /
  5 min).
- Events (4.x level 2 lines, no finding): 132507 / 132509 / 132559 (Prosody, Jicofo, videobridge
  started x3 / 10 min; a vulnerable Prosody start has its own action and is not counted, as in 4.x),
  132542 (connect retries x10 / 5 min), 132553 (ICE failures x5 / 10 min), 132597 (invalid JIDs x10 / 5 min).

**Which host is counted (2026-12-22).** 5.0 has no syslog listener on the manager, so a device that can only send syslog is relayed through a
Linux host with an agent, and every relayed event carries the relay's `wazuh.agent.name`. Several Jitsi
servers relayed into one file would have been added up, so 11 of the 12 monitors group by
`host.hostname` (the syslog header) and the location. A line read from the product's own log file names no host; there the decoder sets `host.hostname` from
`wazuh.agent.host.hostname`, else `wazuh.agent.name`, so no event drops out of the grouping (a
composite aggregation silently leaves out documents that miss a field). The
docker shape is handled the same way. **132581** stays on `wazuh.agent.name`: it counts 132580, which reads
the nginx error log decoded by the standard space, and that event has no `host.hostname`; the log is a
local file, so the agent is the web server itself.

Verified on the 5.0.0 GA indexer (2026-12-22) for the 11 changed monitors: one device over the
threshold gives one bucket; two devices behind one agent that only reach it together give none (the
grouping by agent mixed them up). The documents were real logtest output with only times, event ids and the counted
field varied; the monitors ran as `_execute?dryrun=true` and everything was deleted afterwards.

## Not ported, and why

- Level 0-2 (no finding on 5.x, every decoded event is indexed anyway): bases 132500-132504, starts
  132505 / 132508 / 132558, logins 132527 / 132528, 132541, 132552, 132567, 132569, 132596.
- **132569** (finalize-script failure right after the placeholder line, `if_matched_sid` within 30 s,
  level 2): an ordered pair of events; neither Sigma nor a bucket monitor can say "A, then B". So
  132568 (level 4 -> informational) fires after every recording on a Jibri without a finalize script
  (4.x: recorded below the alert level). Configure the finalize script, or disable 132568 there.
- Stack trace / Chrome / X server continuation lines (4.x 132504, level 0) are not decoded in this
  space; the standard syslog integration keeps its copy.
- `ignore=` (132507 / 132509 / 132551 / 132553 / 132557 / 132559: 30 min; 132542 / 132581 / 132595 /
  132597 / 132543: 10 min; 132546: 5 min; 132548: 2 min; 132582: one a day): no equivalent. Rules fire
  on every event, monitors on every run while over the threshold. **132582 gives one finding per
  request with a token** instead of one a day; fix the access log format (the setup guide's redaction
  map) or throttle the channel.
- Login tags: the 4.x pack puts no rule in jt_auth_success / jt_auth_failure / jt_auth_lockout (the
  Prosody lines name no client address and no failure names the account), so there is no jt.auth.* tag.
- Windows eventchannel and FIM cases: none in this pack.

## Open questions

- The docker json-file shape on a 5.0 agent: the agent sends the raw JSON line as in 4.x (assumed,
  as for every other localfile); not verified with a 5.0 agent.
- Detector size: 64 rules, more than the default `plugins.security_analytics.max_rules_per_detector`
  (50). Raise it or split the detector (for example the web and Java component rules in one, the
  Prosody rules in the other).
- `user.roles` gets the Prosody role (`prosody:admin` ...) as written; whether a role should be mapped
  to something shorter is open.
