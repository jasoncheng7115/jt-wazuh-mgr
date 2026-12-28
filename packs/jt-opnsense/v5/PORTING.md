# jt-opnsense on Wazuh 5.x (beta) - porting notes

Ported by hand from jt-opnsense 1.2.3 (4.x, rules 131500-131599); the official migration tool's
output (26 integrations, 50 open decisions, 22 recipes) was read but not used. Tested on the shared
Wazuh 5.0.0 GA test machine with `tools/pack5_dev.py all jt-opnsense`: **200/200 cases pass**
(195 converted from `tests/pack_cases/jt-opnsense.json`, 5 added for 5.x; 133 expect a finding).
Every one of the 60 Sigma rules has at least one positive case. 5.x support is beta.

## What was ported

- **Decoders** (own integration `jt-opnsense`, category `network-activity`, so the events go to
  `wazuh-events-v5-network-activity`), all under the shared `jt-base` root. Each takes only the
  shapes its rules read, so other packs' decoders still see every other line of the same program:
  - `jt-opnsense-audit` (child of `jt-syslog`, program `audit`): web interface logins, failures,
    logouts, AuthenticationFactory lines, configuration changes, ControllerRoot lines, firmware
    actions. 4.x hung them under the built-in Solaris BSM decoder (rule 6100, level 0); here only
    OPNsense shapes are taken. **Forged audit lines** (GHSA-jjm2-jg4p-3v9q) are classified first:
    the leftover piece without the script prefix, or a login line with two `' from` clauses, gets
    `event.action: forged-audit-line`, the last (real) address in `source.ip` and no account; the
    4.x pcre2 look-ahead became a `regex_not_match` + `regex_match` pair. Configuration changes are
    classified by page / API path into one `opnsense.config-*` tag per class (the 4.x regexes of
    131522-131557, verbatim in RE2, `(?i)` kept).
  - `jt-opnsense-api`, `jt-opnsense-lockout`, `jt-opnsense-configd`, `jt-opnsense-pkg`,
    `jt-opnsense-dpinger`, `jt-opnsense-openvpn`, `jt-opnsense-kernel` (CARP state and demotion,
    core-dumping signals), `jt-opnsense-strongswan` (charon): children of `jt-syslog`.
    configd and charon lines that no rule or monitor reads are `discard_event()` in this space
    (a busy firewall writes 50,000 configd lines a day, nearly all 4.x level 0).
  - `jt-opnsense-crowdsec` (logrus lines: decisions, overflows, fatal errors; a fatal line only from
    a location containing `crowdsec`), `jt-opnsense-fw-ar` (the plugin's active-responses.log),
    `jt-opnsense-command` (`ossec: output: 'jt-opnsense-pkg-audit' / 'jt-opnsense-version'`, the
    agent group's daily commands), `jt-opnsense-suricata` (eve.json `event_type: alert`): children
    of `jt-core`.
  - Suricata grading (4.x 131599 > 131500 > 131596, tried in that level order) is computed in the
    decoder into one exclusive tag: `suricata.compromise` (plus `suricata.wireguard-p2p` for
    ET 2009205/2009206 on UDP 51820), `suricata.inside-attack`, `suricata.low-priority`.
- **KVDB** `jt-opnsense-service-accounts` (the 4.x CDB list, optional tuning, placeholder key
  only): a listed account's `auth-success` gets the tag `opnsense.listed-account` and 131528 skips it.
- **Rules**: 60 Sigma rules, every 4.x single-event rule of level 3 or more: 131500, 131502,
  131510-131512, 131517, 131519-131528, 131530-131535, 131539, 131541-131545, 131547-131549,
  131551-131555, 131557-131559, 131563, 131566, 131568, 131569, 131571-131579, 131581, 131583,
  131586, 131591, 131592, 131594, 131597, 131599. Where a 4.x child replaced its parent the parent
  excludes the child's case (131521 excludes every classified page, 131522 excludes 131554, 131520
  excludes the console, 131568 excludes revoked certificates, 131591 excludes simulated decisions,
  131599 excludes the WireGuard case, 131502 / 131533 / 131534 / 131535 exclude LDAP filter
  characters). **131564 is merged into 131563**: the two 4.x rules were the same line under the
  built-in 81803 and 81804. Levels: 4.x 3 -> informational, 4-6 -> low, 7-9 -> medium,
  10-13 -> high.
- **Login tags** for jt-account-guard: `jt.auth.success` on 131533, 131534, 131535, 131528;
  `jt.auth.failure` on 131502, 131547, 131510, 131563; `jt.auth.lockout` on 131555 (the 4.x
  `jt_auth_*` rules that are ported; the level 2 ones have no finding). The decoders set
  `source.ip` (plain address, `::ffff:` removed) and `user.name` where the line has them.
- **Monitors** (`monitors/jt-opnsense.yml`, 10): 131503, 131504, 131514, 131518, 131556, 131538,
  131562, 131565, 131584, 131588. 131504 and 131538 ("a login right after repeated failures") use
  the format extension (metrics + condition: failures >= 6 / 8, a login, the login not older than
  the first failure) over events, since private logins of ordinary accounts have no finding.
  131514, 131562, 131588 count level 2 events by tag. Every monitor body was built with
  `lib/pack5.py` and executed inline (`_plugins/_alerting/monitors/_execute?dryrun=true`, nothing
  saved) on the GA indexer without errors. Only 131518 and 131584 were run against data (next item).
- **Several firewalls behind one relay (2026-12-22).** 5.0 has no syslog listener on the manager, so a device that can only send syslog is relayed through a
  Linux host with an agent, and every relayed event carries the relay's `wazuh.agent.name`. 131518 (API key failures) and
  131584 (IPsec authentication failures per connection) would have added the firewalls up, so they group by
  `host.hostname` (the syslog header, present on every OPNsense event) instead. Verified on the 5.0.0 GA indexer (2026-12-22) for both monitors: one device over the
  threshold gives one bucket; two devices behind one agent that only reach it together give none (the
  grouping by agent mixed them up). The documents were real logtest output with only times, event ids and the counted
  field varied; the monitors ran as `_execute?dryrun=true` and everything was deleted afterwards.
- The agent side (`packs/jt-opnsense/agent/agent.conf`, group `opnsense`) is unchanged.

## Not ported, and why

- **Rules below level 3**: 131501, 131537 (private logins), 131505, 131506, 131507, 131509, 131513,
  131515, 131546, 131550, 131560, 131561, 131567, 131582, 131585, 131587, 131593, 131596, 131598.
  Their events are kept (with `event.action` and tags the monitors count), without a finding.
- **Level 0 silencers of built-in rules**: 131570 (dpinger exiting read as syslogd stopping, 1004),
  131595 (rootcheck on the FAT EFI partition, 510). A pack cannot lower a finding of the standard
  space; dpinger "exiting on signal" is not taken by this pack. Bases 131516, 131540, 131580, 131590
  are not needed. 131508 is the KVDB tag above.
- **First-time-seen** (131536 first web login of an account from an address, 131529 first service
  login of an account, 131589 first IPsec remote-access login): 5.x has none. Ordinary accounts from
  private addresses, ordinary SSH / console logins and IPsec user logins now give no finding (the
  4.x level 2 behaviour after the first time). Root and outside addresses still do.
- **`ignore=`** (131503, 131556 five minutes; 131514, 131518, 131584 ten; 131562 one hour; 131565,
  131588): no equivalent; a bucket-level monitor keeps one active alert per bucket.
- **Active response** (block-gui-bruteforce on 131503, opnsense-fw): 5.x active response is a
  dashboard channel plus a monitor; not part of this port. The 4.x note still applies: keep it off
  before OPNsense 26.7.4 (a forged clean failure line can name any address).
- **Built-in behaviour the 4.x pack only relied on**: filterlog (87701 / 87702), OpenVPN 81801 /
  81803 / 81804 for non-OPNsense servers, Suricata 86601 for the ungraded rest. Those cases expect
  no finding of this pack.
- **FIM** (the agent group's configd actions, rc.syshook.d, root's SSH keys; built-in 550): the 4.x
  pack has no rule of its own for it and no FIM case; the standard `wazuh-fim` integration decodes
  those events. No Windows or FIM cases exist in the 4.x case file.

## Cases

From `tests/pack_cases/jt-opnsense.json` (195): repeated 4.x cases are one event here (the
expectation is that line's own finding, the note names the monitor); the five multi-line cases
(14, 15, 16 web interface brute force then a login; 24, 25 SSH failures then a login) test their
last line on its own (131534, none, 131534, 131528, none). fts cases (2, 6, 19) expect no finding.
4.x near misses that end at a built-in rule (81803, 81801, 1004, 87701, 87702, 86601) expect no
finding of this pack. Added for 5.x: the KVDB placeholder tagged as a listed account, root from an
IPv4-mapped outside address (fields), a failure's `source.ip` / `user.name` / `event.outcome`, the
forged line's real sender without an account, and the lockout's `source.ip`.

## Engine notes (5.0.0 GA)

- A single quote inside a regex: `\x27` written so that the engine string holds `\\x27` (in a YAML
  folded scalar `\\x27`, in a YAML double-quoted scalar `\\\\x27`). In the engine string, `\x27`
  alone is refused ("Invalid escape sequence"), and `\\'` ends the string ("Unexpected token").
- Everything else in the 4.x decoders translated to RE2 without loss; the pcre2 look-aheads became
  `regex_not_match` steps or ordered checks.

## WCS field choices

- `user.name`: the OPNsense account (4.x dstuser); `source.user.name`: the impersonating account of a
  configuration change; `process.user.name`: the local user of a change saved by a script, or the OS
  user calling configd.
- `source.ip` / `source.address`, `network.direction` (internal: 10/8, 172.16/12, 192.168/16, 127/8,
  100.64/10, fc00::/7, fe80::/10).
- `url.original` (script, page or API path), `file.path` (the backup file of a configuration change),
  `service.name` (AuthenticationFactory service: WebGui, sshd, login).
- `process.command_line`: the configd action (firmware.update, ids.stop); `event.reason`: the configd
  message, the firmware text, CARP reason, "<duration> <type> on <scope>" of a CrowdSec decision.
- `network.name`: the dpinger gateway or the IPsec connection; `service.previous.state` /
  `service.state`: dpinger alarm or CARP state; `service.id`: CARP vhid; `interface.name`.
- `process.name` / `process.pid` / `process.user.id` / `process.exit_code` (the signal): a crash.
- `package.name` / `package.version`; `vulnerability.description`: the pkg audit summary and list;
  `observer.version`: the OPNsense version.
- Suricata: `rule.name` signature, `rule.id` signature id, `rule.category` class, `event.severity`
  priority, `event.action` allowed / blocked.
- `event.dataset`: opnsense.audit, opnsense.api, opnsense.lockout, opnsense.configd, opnsense.pkg,
  opnsense.dpinger, opnsense.openvpn, opnsense.kernel, opnsense.ipsec, opnsense.crowdsec,
  opnsense.active-response, opnsense.pkg-audit, opnsense.version, suricata.alert;
  `event.module: opnsense`.

## Open questions

- **Suricata and jt-ioc in one space**: jt-ioc's `decoder/jt-ioc-suricata/0` (also a child of
  `jt-core`) accepts every eve.json record and discards the alerts. With both packs in the custom
  space only the first accepting sibling decodes an event, so if jt-ioc's decoder is tried first
  the alerts never reach this pack's grading. Suggested fix in jt-ioc: exclude
  `event_type == 'alert'` in its check (it discards them anyway). Not tested with both packs pushed.
- **Detector size**: 60 rules, more than the default `max_rules_per_detector` (50): split (for
  example Suricata, VPN and host rules in one detector, the audit and configuration rules in the
  other) or raise the setting.
- Double indexing: Suricata alerts and the syslog lines are probably decoded by the standard space
  too; not measured.
- Command output starts with `ossec: output: '<alias>': ` from a 4.x agent and with `wazuh: output: `
  from a 5.0 agent; both are read. The plugin's syslog copy was checked with the 4.x agent's format
  only (the os-wazuh-agent plugin ships a 4.x agent).
- Monitor 131504 / 131538 count a login in the same window as the failures; the order is checked
  with `last_login >= first_fail`, which a failure after the login can also satisfy.

## First-time-seen rules (added in 1.69.0 of jt-wazuh-mgr)

The 4.x rules with `if_fts` (131536, 131529, 131589) work on 5.x through a manager script, because the engine and the
detectors keep no state: `packs5-base/scripts/jt-first-seen.py` runs on the master every five minutes,
asks the indexer for the keys in this pack's new events (`first-seen.json`), and hands a key it has not
seen before back to the engine, where `decoders/90-jt-opnsense-first-seen.yml` and
`rules/90-jt-opnsense-first-seen.yml` make it a finding. Differences from 4.x: a finding comes up to five minutes
later; the first run learns the last 30 days silently; a key not seen for 180 days counts as new again;
state is `var/jt-first-seen.json` on the master (hashes only). Notes further up that say these rules are
missing on 5.x describe the port without the script. Generated by `tools/gen_first_seen.py`.
