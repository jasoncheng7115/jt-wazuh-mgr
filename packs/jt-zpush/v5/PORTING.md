# jt-zpush on Wazuh 5.x (beta): porting notes

Ported by hand from jt-zpush 1.3.1 (4.x, rules 132200-132299, 74 rules) and tested on the shared Wazuh
5.0.0 GA test machine with `tools/pack5_dev.py all jt-zpush`: **203/203 cases pass** (194 converted from
`tests/pack_cases/jt-zpush.json`, 9 added for 5.x; 91 expect a finding, 20 also check decoded fields).
Every ported Sigma rule has at least one positive case. 5.x support is beta. The official migration
tool's output (24 rules converted automatically, 35 recipes, 2 open stock references) was read but not
used: it could not keep the injection-proof decoding, the relabelling of mail server refusals or the
correlations.

## What was ported

- **Decoders** (integration `jt-zpush`, category `applications`), under the shared `jt-base` root:
  - `decoder/jt-zpush/0` (parents `jt-core` and `jt-syslog`): z-push.log and autodiscover.log from the
    file, the rsyslog imfile copy with a tag without a colon (`<header> zpush 11/10/2026 ...`), a tag
    with a colon starting zpush / z-push, and Z-Push's own syslog backend (`z-push/core[pid]:`, no Z-Push
    time or pid in the message; the shared syslog decoder does not take a program name with a slash),
    each also in rsyslog's `message repeated N times: [...]` form. It keeps the 1.1 injection fix: the
    fields Z-Push filters (address, HTTP code, device type and id) are read from the end of the request
    summary, the login lazily up to the first `] cmd='`, getUser greedily up to the last ` from='`
    (case 123: a name imitating `from='192.168.0.9' ... httpcode='200'` still decodes 203.0.113.9 and
    401). Every 4.x message decoder and rule pattern became a classification step that writes a
    `zpush.*` tag (RE2, case-insensitive where 4.x was: the injection patterns, the tool user agents, the
    administrator names, the ActiveSync path).
  - `decoder/jt-zpush-access/0` (parent `jt-core`): only the web server access line copied to syslog
    with a tag without a colon (`<header> zpush_access 192.0.2.1 - user [...] "POST
    /Microsoft-Server-ActiveSync?..."`), and only for the ActiveSync and autodiscover URLs. The plain
    access line (the agent reading the access log file) is left to Wazuh's standard `apache-http`
    integration, which decodes it into the same fields (url.path, url.query, http.request.method,
    http.response.status_code, user_agent.original, source.ip; checked on GA, also with the content type
    after the user agent). So this pack does not take plain access lines away from jt-web's
    `jt-web-access` decoder in the shared custom space (jt-web PORTING.md, open question 1).
- **KVDB** `jt-zpush-trusted-addresses` (4.x CDB list, `address_match_key`): placeholder only; the
  decoder looks up the address and its /24, /16, /8 prefixes ending in a dot, as jt-zimbra does. The
  private, loopback and shared ranges the 4.x list shipped with are written into the decoder
  (network.direction internal, tag zpush.trusted-address), plus fc00::/7, fe80::/10 and ::1.
- **Rules** (30 Sigma rules in `rules/`): every 4.x single-event rule of level 3 or more: 132205, 132210,
  132211, 132230, 132231, 132232, 132237, 132240-132252, 132262, 132263, 132270 (also covers 132271),
  132272-132276, 132281, 132282. Where a 4.x rule won over a sibling (level order), the other excludes
  its case: the administrator rules exclude injection-shaped names (132275 / 132276), 132274 / 132276
  exclude the account-name variants 132273 / 132275, 132282 excludes the tool user agents (132281),
  132205 is only the FATAL lines none of 132213 / 132234 / 132253 took.
  Login tags for jt-account-guard: `jt.auth.failure` on 132210 / 132211, `jt.auth.success` on 132262 /
  132263; the decoder sets `source.ip`, `user.name`, `event.category: authentication`, `event.outcome`
  and `event.action: logged-in | authentication-failure` on the request summaries and autodiscover
  failures. As in 4.x the LOGAUTHFAIL and exception lines of the same request are not tagged.
- **Monitors** (`monitors/jt-zpush.yml`, 17, over this pack's events by tag): 132214, 132215, 132216,
  132225, 132217, 132218, 132219, 132220, 132221, 132266 (also 132267), 132268 (also 132269), 132291 (also
  132292), 132293, 132295, 132235, 132236, 132254. The bodies build with `lib/pack5.py monitor_body`, and
  every input query (with the trigger condition as a bucket_selector) ran as a read-only `_search` on the
  GA indexer without a parse or script error (no data, 0 buckets). Only 132225, 132235 and 132236 were run
  against data (next item).
- **Several Z-Push hosts behind one relay (2026-12-22).** 5.0 has no syslog listener on the manager, so a device that can only send syslog is relayed through a
  Linux host with an agent, and every relayed event carries the relay's `wazuh.agent.name`. 132225, 132235, 132236
  and 132254 therefore group by `host.hostname` and the location. The decoder takes the name from the syslog
  header, also for the copies jt-syslog does not decode (tag without a colon, program `z-push/core`). A line read from the product's own log file names no host; there the decoder sets `host.hostname` from
  `wazuh.agent.host.hostname`, else `wazuh.agent.name`, so no event drops out of the grouping (a
  composite aggregation silently leaves out documents that miss a field).
  Verified on the 5.0.0 GA indexer (2026-12-22) for 132225, 132235, 132236 and 132254: one device over the
  threshold gives one bucket; two devices behind one agent that only reach it together give none (the
  grouping by agent mixed them up). The documents were real logtest output with only times, event ids and the counted
  field varied; the monitors ran as `_execute?dryrun=true` and everything was deleted afterwards.
- **4.x 132223** (a 401 summary of a request the mail server refused for another reason: expired token,
  2FA, ActiveSync disabled, Z-Push not in zimbraHttpThrottleSafeIPs, the webservice without rights, is
  not a wrong password): the summary still gives the 132210 finding, but 132214 and 132220 subtract the
  refusals of the same account (the FATAL refusal line, once per request) before comparing with 8.
- The agent side (`packs/jt-zpush/agent/agent.conf`, group `zpush`: multi-line join of the split request
  summary, the ignores) is unchanged.

## Not ported, and why

- **Level 0-2 rules** (132200, 132202, 132203, 132204, 132206, 132207, 132208, 132212, 132213, 132222,
  132229, 132233, 132234, 132253, 132280, 132290, 132294): 5.x indexes every decoded event; their
  classification survives as tags that the monitors count (zpush.success, zpush.backend-refusal,
  zpush.bulk-export, zpush.mail-sent, zpush.service-unavailable, ...). 132280 (not counting ActiveSync
  POSTs as the built-in POST flood 31533) cannot be ported: a pack cannot lower a standard rule; whether
  the standard ruleset has a POST flood rule on 5.0 was not checked.
- **First-time-seen** (132260, 132261, 132264, 132265: the first request of an account with a device or
  without one; 132267 and 132270 also used it): 5.x has none. Reporting every successful request from a
  public address instead would be hundreds of findings a day (manifest note: 117-615 per day on two
  hosts), so these are not ported. Z-Push's own "Linking device ID" line (132240, a finding) is the
  first-seen record of an account and device pair, per Z-Push host instead of per manager; the takeover
  monitors use it. 132270 reports every tool user-agent line (4.x: the first per account and tool), so
  a monitoring script with curl gives a finding each time it runs.
- **132224** (the autodiscover refusal relabelled by process id): the FATAL line has no account and no
  address, so it cannot be subtracted per account or address; refused autodiscover logins count as
  failures for 132217 / 132218.
- **`ignore=`** (132231, 132232, 132250, 132251, 132245, 132262, 132263, 132235, 132236, 132254, 132291-
  132293): no equivalent on rules; they fire on every event (dashboard / alerting throttling has to
  replace it); a bucket monitor keeps one active alert per bucket while it keeps matching.
- **Active response** `block-password-spraying` (firewall-drop on 132215 / 132218): 5.x active response is
  a dashboard channel plus an "Active Response" monitor; not part of this port. The trusted-address
  split (132216 / 132219 without it) is kept so it can be attached to 132215 / 132218 only.

## Differences from 4.x

- The account-takeover monitors cannot require a **public address** for the new device (4.x 132261 /
  132266 / 132267 / 132269 / 132291): the link line has no client address. A new phone set up on the
  office network after three typing errors raises 132266; 132268 / 132269 and 132291 / 132292 became one
  monitor each.
- 132215 / 132218 / 132221 spraying: "eight accounts, or two accounts failing 14 times" (4.x
  `different_user` counted earlier failures that differ from the current one; the 4.x cases fire at 8
  accounts and at the 14th alternating failure). 132225: 20 failures with at least 10 accounts and 10
  addresses on one host.
- 132293 does not check that the failures came before the new device (an empty first/last time would
  skip the bucket); "a login from a spraying address" (4.x group jt_zpush_suspect_login via 132221) is
  not part of it (that one is grouped by address, the download by account).
- `::1` is internal here; 4.x could not list it (a srcip of ::1 matched every IPv4 address).
- Sigma is case-sensitive: 132281 / 132282 on the access log list the usual spellings of the tool names
  and of the ActiveSync / autodiscover paths (4.x matched them case-insensitively). The Z-Push log lines
  are classified in the decoder with RE2 `(?i)`, so they keep the 4.x behaviour.

## WCS field choices

- `user.name`: the login of the request (4.x dstuser); for autodiscover the account named in the
  failure; for a new device the account it is linked to. `user.target.name`: the mailbox, the URL
  account (getUser) of a summary or the part after `#` in the prefix (`[asmith#jdoe]`).
- `source.ip` / `source.address`: the client (`::ffff:` removed); `network.direction` internal/external.
- `device.id`, `device.model.name`: devId, devType; `event.code`: the ActiveSync command (Sync, Ping,
  SendMail, ...); `http.request.method`, `http.response.status_code` (long).
- `error.type`, `error.message`: exception class and text of a FATAL line; `user_agent.original`;
  `source.user.name`: who requested a remote wipe; `event.reason`: `Found <n> changes for folder <f>`
  (bulk download); `log.level`, `process.pid`, `message` (the text after the prefix).
- `event.module: zpush`, `event.dataset: zpush.log | zpush.autodiscover | zpush.access`; every rule and
  monitor selects `event.module: zpush` (the access rules `wazuh.integration.name: apache-http | jt-zpush`).

## Cases

`cases.json`: `from4x` names the 4.x rule and level, `monitor` the 4.x correlation rule a sequence case
belonged to. logtest replays one line: for the 38 sequence cases (4.x `repeat` or several lines) only the
last line is sent, and `rules` is what that line gives alone. Plain access-log cases use
`"decode": "standard"`. The 4.x file has no Windows eventchannel, FIM or base64 cases.

## Open questions

- Not verified with a real 5.0 agent: the multi-line join of the split request summary (agent.conf
  `multiline_regex`) and the syslog copies.
- The monitors read events, so they need this pack's events indexed (they are, in
  `wazuh-events-v5-applications`) but no detector; they were not dry-run against real data.
- Detector size: 30 rules (default limit 50 per detector).
- Several ported packs now hang decoders under `jt-core` that look at `$event.original` first;
  `jt-zpush/0` only accepts lines with a Z-Push level and prefix after a Z-Push timestamp or a zpush /
  z-push program, and `jt-zpush-access/0` only syslog-tagged ActiveSync / autodiscover access lines.

## First-time-seen rules (added in 1.69.0 of jt-wazuh-mgr)

The 4.x rules with `if_fts` (132261, 132260, 132265, 132264) work on 5.x through a manager script, because the engine and the
detectors keep no state: `packs5-base/scripts/jt-first-seen.py` runs on the master every five minutes,
asks the indexer for the keys in this pack's new events (`first-seen.json`), and hands a key it has not
seen before back to the engine, where `decoders/90-jt-zpush-first-seen.yml` and
`rules/90-jt-zpush-first-seen.yml` make it a finding. Differences from 4.x: a finding comes up to five minutes
later; the first run learns the last 30 days silently; a key not seen for 180 days counts as new again;
state is `var/jt-first-seen.json` on the master (hashes only). Notes further up that say these rules are
missing on 5.x describe the port without the script. Generated by `tools/gen_first_seen.py`.
