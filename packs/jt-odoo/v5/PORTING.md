# jt-odoo on Wazuh 5.x (beta): porting notes

Ported from jt-odoo 1.2.1 (4.x, rules 132300-132399, decoders `jt-odoo` / `jt-odoo-syslog`, two CDB
lists) and tested on the shared **Wazuh 5.0.0 GA** test machine with `tools/pack5_dev.py all jt-odoo`
(logtest, test space): **224/224 cases pass** - 212 of the 219 cases of `tests/pack_cases/jt-odoo.json`
(the 7 FIM cases are left out, see below) and 12 cases added for 5.x (the shipped KVDB placeholders and
decoded fields). 5.x support is beta.

Count: 4.x 96 rules; **64 ported as Sigma rules**, **16 as monitors**, 14 below level 3 not ported,
2 first-time-seen rules not ported (132306, 132354). 3 decoders, 2 KVDBs. The engine refused nothing.

## Decoders (integration `jt-odoo`, category `applications`, under the shared `jt-base`)

- `decoder/jt-odoo-file/0` (child of `jt-core`): the Odoo log file. 4.x saw the line after Wazuh's
  pre-decoder had taken the timestamp and the PID; on 5.x the whole record arrives, so this decoder checks
  the full record shape (`YYYY-MM-DD HH:MM:SS,mmm PID LEVEL DBNAME LOGGER: `) and sets `process.pid`.
- `decoder/jt-odoo-syslog/0` (child of `jt-syslog`): the same records through syslog or the journal,
  program name starting with `odoo` (4.x `program_name ^odoo`). The message is the same record as in the
  file, so both feed one decoder.
- `decoder/jt-odoo/0` (child of both): reads level, database, logger and message, then classifies the
  record into `event.action` and `odoo.*` tags with the 4.x regexes (RE2). Field use is listed in the
  decoder's header comment; in short: `log.level`, `log.logger`, `service.target.name` (the database),
  `user.name` [dstuser], `user.id` [odoo.uid], `source.ip` + `network.direction`, the request fields
  (`http.request.method`, `url.*`, `http.response.status_code`), `event.code` (the Odoo model),
  `event.reason` (the method / operation / exported columns / scope / server action / job),
  `package.name` (modules), `event.sequence` (records exported, throttle failures), `service.version`.
  WCS has no field for an Odoo database or model, so these are the nearest keyword fields.
- Lookaheads became separate checks; quotes around a value are read as "any character" (the helper
  strings are single quoted), and a login in the throttle and 2FA-disable lines loses surrounding quotes.
- The agent group (`packs/jt-odoo/agent/agent.conf`) is unchanged; it already drops static files, the bus,
  routine cron lines, system-user deletions and the 19.0 RPC deprecation warning before they are sent.
  Every other Odoo record is indexed (needed by the monitors that read events).

## KVDBs

`jt-odoo-service-accounts` and `jt-odoo-admin-accounts` (the 4.x CDB lists, exact keys only, so no
prefix / CIDR issue). Both ship with the 4.x placeholder key only. The decoder looks the login up
(`in_kvdb`) and sets `odoo.service-account` / `odoo.listed-admin`.

The 4.x case file put example accounts in the lists (`sandbox_lists`); with the shipped placeholders those
cases (23-27, 45) are now ordinary logins and say so in their notes, and new cases log in as
`ADMIN-ACCOUNT-LOGIN` / `SERVICE-ACCOUNT-LOGIN` to test both lookups with the content the pack ships.

## Rules (rules/jt-odoo.yml)

Every 4.x rule of level 3 or more that judges one record is one Sigma rule tagged `jt.rule.<4.x id>` and
`jt.pack.jt-odoo`. One finding per event: where a 4.x child replaced its parent or a higher-level sibling
won, the rule here excludes that case (132313 excludes the administrator, built-in and listed-admin
logins and listed service accounts; 132340 excludes the actions, backups and selector; 132373 / 132374,
132376-132379, 132380 / 132382 / 132384 / 132385 / 132352, 132394 / 132368-132358 / 132343, 132395 /
132396-132398 likewise). Levels: 3-4 informational, 5-6 low, 7-9 medium, 10-12 high.

- **Login tags for jt-account-guard**: 132313, 132314, 132308, 132305, 132309 `jt.auth.success`;
  132315 `jt.auth.failure`; 132320 `jt.auth.lockout` (the rules that carried the 4.x `jt_auth_*` groups;
  132307 had none in 4.x and has none here). The decoder sets `source.ip` (plain), `user.name`,
  `event.category: authentication`, `event.outcome`, `event.action` logged-in / authentication-failure /
  login-throttled.
- **132395-132399 (the web server in front of Odoo)**: 4.x hung them under the built-in web access log
  rules 31100 / 31108. On 5.0 the standard `apache-http` integration decodes the combined format (nginx
  and Apache) into `url.path`, `http.*`, `source.ip`; these rules select `wazuh.integration.name:
  apache-http` and the database manager paths. The cases carry `decode: standard`. The pack has no access
  log decoder, so nothing is indexed twice. Same index category (applications) as the pack's own events.
- **The IPv6 loopback**: 4.x left `::1` out of the private list because a 4.x rule `srcip` of `::1`
  matched every IPv4 address, so a backup from `::1` stopped at 132340 / 132395. Here `::1` is internal:
  cases 143 and 209 now expect 132353 / 132397 (and an `admin` login from `::1` is 132314).
- Sigma on GA: `not (a and not b)` never matches (CLAUDE.md trap 10); 132373 was written that way first
  and failed, now `sel and (system or not big)`.

## Monitors (monitors/jt-odoo.yml)

132316, 132317, 132326 (guessing / spraying / distributed guessing, findings of 132315), 132318, 132319,
132327 (a login right after guessing: they read the **events**, because a login of an ordinary account
from a private address gives no finding, and 4.x counted the listed service accounts too; "after" is
"the latest login is not older than the first failure"), 132323, 132331, 132339, 132342, 132357
(findings), 132328, 132371, 132381, 132388, 132391 (events: their 4.x base was level 1-2).
A 4.x rule without same_* counted per manager; the monitors count per host (`host.hostname`, see below). 4.x `different_*` became
"at least two different values", as in jt-account-guard.

All 16 monitor bodies were executed once as dry runs against the GA indexer
(`POST _plugins/_alerting/monitors/_execute?dryrun=true` with the body, nothing saved): no input or
trigger errors. Of these, only 132388 was run
against data (see below); the others were **not** (no Odoo events or findings on the test machine).

Known differences: 132388 counts every export (4.x only the exports no other export rule had raised);
132391 also counts `/web/database/` 404s (4.x left them out); the guessing in 132318 / 132319 / 132327
is counted over the 15-minute window of the login rule (4.x 5 / 15 / 15 minutes).

**Which host is counted (2026-12-22).** 5.0 has no syslog listener on the manager, so a device that can only send syslog is relayed through a
Linux host with an agent, and every relayed event carries the relay's `wazuh.agent.name`. 132323, 132328, 132371, 132388 and
132381 therefore group by `host.hostname` (the syslog header) instead of the agent. A line read from the product's own log file names no host; there the decoder sets `host.hostname` from
`wazuh.agent.host.hostname`, else `wazuh.agent.name`, so no event drops out of the grouping (a
composite aggregation silently leaves out documents that miss a field).

Verified on the 5.0.0 GA indexer (2026-12-22) for 132323, 132328, 132371, 132381 and 132388: one device over the
threshold gives one bucket; two devices behind one agent that only reach it together give none (the
grouping by agent mixed them up). The documents were real logtest output with only times, event ids and the counted
field varied; the monitors ran as `_execute?dryrun=true` and everything was deleted afterwards.

## Not ported, and why

- **Below level 3** (132300-132304, 132310-132312, 132324, 132325, 132370, 132372, 132375, 132390): 5.x
  indexes every decoded event anyway. 132311 (listed service account, level 0) lives on as the
  exclusion in the success rules.
- **First-time-seen** (`if_fts`): 132306 (first login of an account from an address, level 3) and 132354
  (first backup from an address, level 10). 5.x has no first-time-seen: an ordinary login from a private
  address gives no finding, and every backup from a private address is 132353 (medium). A monitor cannot
  say "never before" over an unbounded history.
- **`ignore=`** (132320 one a minute, 132321 hourly, 132366 every 10 min, 132367 hourly, 132394 daily,
  and the frequency rules): no equivalent in Sigma; the rules fire on every event. Dashboard or Alerting
  throttling has to replace it (a bucket-level monitor keeps one active alert per bucket anyway).
- **FIM cases** (7, the built-in 550 / 553 / 554 for `/etc/odoo/odoo.conf`): not this pack's rules on
  4.x either; on 5.x they are the standard `wazuh-fim` integration's business. Not replayed.
- **The SCA policy** `agent/jt-odoo-sca.yml` and the agent group are agent side and unchanged.

## Open questions

- Detector size: 64 rules, more than the default `plugins.security_analytics.max_rules_per_detector`
  (50). Raise it or split the pack into two detectors (for example logins / 2FA / API keys in one, the
  database manager, modules, configuration, exports and errors in the other).
- The 5.x agent's multi-line handling of the Odoo log (traceback joined with spaces, as the 4.x group's
  `replace="wspace"`) was not checked with a 5.0 agent; the cases are the 4.x joined shapes.
- Volume: every request line that the agent group does not drop is indexed (`event.action:
  http-request`); 132391 needs the 404s. If that is too much, the decoder could discard 2xx GET requests
  of models not used by any rule.
- `event.code` / `event.reason` carry Odoo-specific meanings (model, method, columns); a WCS custom
  field set would be clearer if one is added later.

## First-time-seen rules (added in 1.69.0 of jt-wazuh-mgr)

The 4.x rules with `if_fts` (132306, 132354) work on 5.x through a manager script, because the engine and the
detectors keep no state: `packs5-base/scripts/jt-first-seen.py` runs on the master every five minutes,
asks the indexer for the keys in this pack's new events (`first-seen.json`), and hands a key it has not
seen before back to the engine, where `decoders/90-jt-odoo-first-seen.yml` and
`rules/90-jt-odoo-first-seen.yml` make it a finding. Differences from 4.x: a finding comes up to five minutes
later; the first run learns the last 30 days silently; a key not seen for 180 days counts as new again;
state is `var/jt-first-seen.json` on the master (hashes only). Notes further up that say these rules are
missing on 5.x describe the port without the script. Generated by `tools/gen_first_seen.py`.
