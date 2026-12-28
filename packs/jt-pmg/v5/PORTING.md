# jt-pmg on Wazuh 5.x (beta): porting notes

Ported by hand from jt-pmg 1.2.1 (4.x, rules 132400-132499) and tested on the shared Wazuh 5.0.0 GA
test machine with `tools/pack5_dev.py all jt-pmg`: **221/221 cases pass** (216 converted from
`tests/pack_cases/jt-pmg.json`, its 207 cases and 9 sequences; 5 synthesized for 5.x; 124 expect a finding,
23 also check decoded fields). Every one of the 66 Sigma rules has at least one positive case.
5.x support is beta. The official migration tool's output for this pack (34 rules translated, 34 waiting
for decisions, 26 manual recipes) was read but not used: it hangs everything on 4.x stock rules (2501,
31100/31108, 3300-3395, 40700, 525xx) that have no 5.0 equivalent in this space.

`rules/jt-pmg.yml` and `cases.json` were generated from a spec (a one-off script, not shipped); the
generated files are the source now.

## What was ported

- **Decoders** (own integration `jt-pmg`, category `applications`), all under the shared `jt-base` root;
  every pattern is anchored at the start of the message or line, as in 4.x (RE2; the 4.x pcre2
  look-aheads became ordered checks or `regex_not_match`):
  - `jt-pmg` (child of `jt-syslog`): the PMG programs only (pmgdaemon, pmgproxy, pmg-smtp-filter,
    pmgpolicy, pmgmirror, pmg-daily, pmg-hourly, pmgqm, ...). Logins, password changes, tasks (UPID),
    quarantine releases, every pmg-smtp-filter decision line, cluster / LDAP sync, policy daemon, ACME.
    `event.action` names the kind of line; later checks override earlier ones, which keeps the 4.x
    precedence between siblings (a virus scan failure wins over a plain ERROR, 132425 > 132427). The
    outgoing virus / spam rules are found with the KVDB (`kvdb_lookup`), the SpamAssassin tests are
    classified from `hits=` into tags.
  - `jt-pmg-freshclam`, `jt-pmg-systemd` (children of `jt-syslog`): only the freshclam lines and the
    `<unit>.service: Failed with result` lines the rules read, so other packs' decoders still get the rest.
  - `jt-pmg-postfix` (child of `jt-core`, own header like jt-zimbra: the shared syslog decoder does not
    take `postfix/smtpd`): only the lines the 4.x rules read (filter path 127.0.0.1:10023/10024, TLS
    certificate, refusing DNS blocklist answers 127.255.255.x, dnsblog timeouts, daemon crashes, bare
    newlines). 5.0's standard space has no Postfix decoder.
  - `jt-pmg-access` (child of `jt-core`): `/var/log/pmgproxy/pmgproxy.log` only (4.x `<location>` on every
    API rule: `$wazuh.protocol.location`); `event.action` is the part of the API, a "change" is POST, PUT or
    DELETE answered 2xx (4.x `<id>^2</id>`); `tags: pmg-public-source` outside the private ranges of 132473.
- **KVDBs**: `jt-pmg-outbound-rules` (rule name -> `virus` / `spam`, PMG's default names as shipped by 4.x)
  and `jt-pmg-service-accounts` (placeholder only; a listed account gets `tags: pmg-service-account`, which
  132491 excludes, as 4.x 132402 did).
- **Rules**: 66 Sigma rules, every 4.x single-event rule of level 3 or more except the two that need
  first-time-seen (below). Where a 4.x child replaced its parent or a higher sibling was tried first, the
  rule excludes that case (one finding per event): 132404 excludes second-factor, disabled and OpenID
  failures; 132420 excludes heuristics, 132421 the three heuristic classes; 132416 excludes termproxy,
  ACME and update / backup tasks; 132447 excludes outgoing virus / spam; 132439 / 132499 and
  132480 / 132481 are exclusive.
- **Login tags** for jt-account-guard (4.x `jt_auth_*`): `jt.auth.failure` on 132404, 132497, 132408,
  `jt.auth.lockout` on 132495, `jt.auth.success` on 132491. Failures carry `source.ip` (::ffff: removed)
  and `user.name` (with the realm), `event.category: authentication`, `event.outcome`. PMG writes no
  address on a successful login.
- **Monitors** (`monitors/jt-pmg.yml`, 11): 132405, 132496, 132490, 132494, 132429, 132446, 132448,
  132484, 132476, 132478, 132458. 
  5.0 has no syslog listener on the manager, so a device that can only send syslog is relayed through a
  Linux host with an agent, and every relayed event carries the relay's `wazuh.agent.name`. Several gateways behind one relay would have
  been added up, so all 11 group by `host.hostname` (the syslog header, present on every event of this
  pack) instead of the agent. Verified on the 5.0.0 GA indexer (2026-12-22) for all 11 monitors: one device over the
  threshold gives one bucket; two devices behind one agent that only reach it together give none (the
  grouping by agent mixed them up). The documents were real logtest output with only times, event ids and the counted
  field varied; the monitors ran as `_execute?dryrun=true` and everything was deleted afterwards.
- The agent side (`packs/jt-pmg/agent/agent.conf`, group `pmg`, the pmgproxy.log filters) is unchanged.
- No Windows eventchannel or FIM cases exist in this pack.

## Not ported, and why

- Level 0-2 rules (on 5.x every decoded event is indexed anyway): 132400, 132401, 132402, 132403,
  132406, 132410, 132411, 132417, 132422, 132428, 132433, 132442, 132457, 132474, 132475, 132477, 132482,
  132483, 132485, 132488, 132492. The ones that only lowered a built-in 4.x rule (132406 under 2501,
  132433 under 52502, 132485 under 52507, 132488 under 3303, 132482 under 40704) cannot lower anything in
  5.x: those lines belong to the standard space (its own clamav and systemd integrations) or to nobody.
- **First-time-seen** (`if_fts`): 132493 (first login of an account, level 3) and 132437 (first BCC copy to
  an address, level 8). 5.x has no equivalent; an ordinary login and a BCC copy give no finding. 132437 is
  the bigger loss (T1114.003: a new BCC target is how a mail copy rule is abused); the API rule 132462
  (filter rules changed) still fires when someone adds the BCC action.
- **Suppression correlations**: 132492 (superuser renewals within the hour, level 2) and 132474 (further
  public logins from the address within the hour, level 2): 5.x reports every 132491 / 132473.
- `ignore=` (132423, 132424 one a minute; 132427, 132440, 132441, 132444, 132449, 132450, 132451, 132455,
  132456, 132479, 132452-132454, 132459, 132486; the frequency rules): no equivalent; a rule fires on every
  event. Dashboard / Alerting throttling has to replace it.
- **Active response** `block-gui-bruteforce` (firewall-drop on 132405 / 132496): 5.x AR is a dashboard
  channel plus an Active Response monitor; not part of this port.
- Cases 31 and 32 (4.x 132423 / 132424 with the rule names "Outgoing: virus check" and a Chinese name):
  those names came from the 4.x sandbox list; the shipped KVDB has only PMG's defaults, so 5.x expects no
  finding there (the default names are tested in cases 30, 33, 34).

## Monitor approximations

- 132405 / 132496: 4.x tried spraying (different_user) first, so a burst is one or the other. Here 132405
  is "six failures, one account name" (5 min), 132496 "six failures, two or more names" (10 min).
- 132490 / 132494: "a login of an account after three (six) failures of it in 10 minutes" over the events
  (ordinary logins are no finding), order not checked; 132490 stops at five failures because 4.x 132494
  took over after a brute-force alert. 4.x 132494 followed the account named by the brute-force alert
  (grouped by address); here it is grouped by account.
- 132476 / 132478: the SA line and the accept line of the same PMG log ID (`email.local_id`) within five
  minutes, order not checked. 4.x: if a SA line also hit a blocked-DNS-list test, 132479 took the event and
  the correlation could not happen; here both happen.

## WCS field choices

- `user.name`: the account with its realm (root@pam, admin@pmg, someone@example.com@quarantine), or the
  user of a task; `source.ip`: the client (::ffff: removed); `event.reason`: the `msg=` part, a task
  result, the SA result, a DNS list answer.
- `email.local_id`: the PMG log ID of a mail (the ID of the tracking center), or the quarantine ID;
  `email.to.address`, `email.bcc.address`, `email.direction: outbound` (outgoing virus / spam, port 10023).
- `rule.name`: the PMG filter rule that acted (`(rule: <name>)`), and for `virus-detected` the scanner's
  signature name (`rule.ruleset` = the scanner); `file.name`: a removed attachment; `file.path`: the
  quarantine spool file.
- Tasks: `event.code` = UPID task type, `service.target.name` = task ID, `observer.hostname` = node.
- `service.target.name` also holds the cluster peer and the LDAP profile (`server.address` its server);
  `service.name` the failed systemd unit; `dns.question.name` the DNS list; `observer.version` the
  installed ClamAV version of an "outdated" warning.
- Custom fields are refused by the engine, so 4.x `pmg.*` fields became WCS fields or `tags`.

## Open questions

- **Postfix lines with jt-zimbra on the same manager**: jt-zimbra's Postfix decoder (also a child of
  `jt-core`) takes every `postfix/*` line. Which of the two decoders gets a line depends on the order the
  engine tries `jt-core`'s children; this pack's decoder is narrow on purpose, but if jt-zimbra's is tried
  first the PMG Postfix rules (132452-132456, 132486, 132487) do not see the line. Not testable here (each
  push holds one pack).
- The standard space's clamav integration decodes freshclam lines too; this pack's copy (only the problem
  lines) is indexed under `jt-pmg` as well (two documents for those lines).
- The 66 rules need `plugins.security_analytics.max_rules_per_detector` above the default 50
  (jt-wazuh-mgr's installer sets 400).
- The pmgproxy.log and syslog line shapes are the 4.x agent's (agent.conf unchanged); not verified with a
  5.0 agent.

## Installed next to jt-zimbra (2026-12-20, all 26 v5 packs on 5.0.0 GA)

Both packs decode Postfix lines from /var/log/mail.log. jt-pmg's Postfix decoder takes only the lines
its rules need; other Postfix lines on a PMG host can then be decoded by jt-zimbra's broader Postfix
decoder and tagged zimbra.postfix (5.x content applies to every agent of the manager, not per host).
Scoping a pack's decoders to its own hosts (by agent group) is not done in this beta.

## First-time-seen rules (added in 1.69.0 of jt-wazuh-mgr)

The 4.x rules with `if_fts` (132493, 132437) work on 5.x through a manager script, because the engine and the
detectors keep no state: `packs5-base/scripts/jt-first-seen.py` runs on the master every five minutes,
asks the indexer for the keys in this pack's new events (`first-seen.json`), and hands a key it has not
seen before back to the engine, where `decoders/90-jt-pmg-first-seen.yml` and
`rules/90-jt-pmg-first-seen.yml` make it a finding. Differences from 4.x: a finding comes up to five minutes
later; the first run learns the last 30 days silently; a key not seen for 180 days counts as new again;
state is `var/jt-first-seen.json` on the master (hashes only). Notes further up that say these rules are
missing on 5.x describe the port without the script. Generated by `tools/gen_first_seen.py`.
