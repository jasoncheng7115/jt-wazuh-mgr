# jt-vc-portal on Wazuh 5.x (beta): porting notes

Ported from jt-vc-portal 1.2.1 (4.x) and tested on the shared Wazuh 5.0.0 GA test machine with
`tools/pack5_dev.py all jt-vc-portal`: **197 cases, 0 failed** (194 derived from
`tests/pack_cases/jt-vc-portal.json`, 3 new). 5.x support is beta.

## What was ported

- **Decoders** (own integration `jt-vc-portal`, category `applications`), all under the shared `jt-base` root:
  - `decoders/10-jt-vc-portal-audit.yml` - `decoder/jt-vc-portal-audit/0` (child of `jt-core`): the audit
    file, prefixed `jt-vc-portal: ` by the agent group, or bare JSON that starts the way the portal
    writes a record. The JSON is parsed and every value read from its own key; the 4.x "known shape"
    test (start of the record, then `role`, `result` (ok / fail / warn), `ip`, `user_agent` in this
    order) and the sample-data ending `,"demo":true}` are kept.
  - `decoders/20-jt-vc-portal-export.yml` - `decoder/jt-vc-portal-export/0` (child of `jt-core`): the
    portal's export as RFC 5424 syslog (priority optional) and as CEF. CEF extension fields are read
    from the text after the severity only (header escapes `\|`, extension `\=`), as in 4.x.
  - `decoders/40-jt-vc-portal.yml` - `decoder/jt-vc-portal/0` (child of both): maps the values to WCS and
    classifies every record into `event.action`, one value per 4.x rule, in the order of the 4.x rule
    tree (child overrides parent, a higher-level sibling wins), so one record gives at most one finding.
    The portal's own action is kept in `event.code`. Table in the decoder header.
  - `decoders/50-jt-vc-portal-docker.yml` - `decoder/jt-vc-portal-docker/0` (child of `jt-core`): docker
    exec events (docker-listener wodle) that run the portal's emergency tools or name `/var/jaas-data`.
    The 5.0 standard space has no docker integration (a docker event is `unclassified` there, checked
    with `/logtest/normalization`), so this decoder takes only those two kinds of command and leaves every
    other docker event alone.
- **KVDB** `jt-vc-portal-quiet-accounts` (the 4.x CDB list, placeholder key `TEST-ACCOUNT-NAME` only):
  a listed account gets `tags: vc-portal.listed-account`; its private-address sign-ins
  (`listed-sign-in`) and transcript downloads / speaker edits (`listed-account-action`) give no finding,
  monitor 132109 leaves it out. A sign-in from a public address is never quieted (new case).
- **Rules** (`rules/jt-vc-portal.yml`, 43 Sigma rules): every 4.x single-event rule with level >= 3:
  132103, 132104, 132106, 132112, 132115, 132116, 132118, 132120-132124, 132130-132136, 132138-132149,
  132160-132165, 132167, 132168, 132191, 132192, 132195, 132196. Each selects
  `event.module: jt-vc-portal` and one `event.action`; the detail texts (three languages) are matched in
  the decoder with RE2, because `message` is `match_only_text` in the 5.0 index and Sigma `|re` does not
  work.
- **File integrity** (132195 signing key directory, 132196 settings.json): FIM events are decoded by the
  standard `wazuh-fim` integration (`decoder/wazuh-fim-legacy/0` for the 4.x agent's syscheck JSON,
  queue 8, location `syscheck`), which gives `file.path` and `event.action` created / modified / deleted.
  The two rules select `wazuh.integration.name: wazuh-fim` and the paths; `detector.yml` adds
  `wazuh-events-v5-system-activity`. The FIM cases carry `decode: standard`. Path matching uses Sigma
  wildcards (`*jt-vc-portal*/keys/*`, `*jaas-auth*/keys/*`, `*jt-vc-portal*/settings.json`,
  `*jaas*/settings.json`): slightly wider than the 4.x `[^/]*` (the wildcard also crosses `/`, so
  `/opt/jt-vc-portal/old/keys/x` matches too). The near misses of the 4.x cases (keys-old, users.json,
  another product's settings.json, settings.json.bak) still give nothing.
- **Monitors** (`monitors/jt-vc-portal.yml`, 13): 132125, 132150, 132151, 132154, 132155 (findings),
  132152, 132153, 132156 (events: sign-in after failures), 132174-132177 (findings, bulk downloads and
  deletions, jobs `system` / `cli` / `-` excluded), 132109 (events, see below). Every monitor body was
  checked on the GA indexer with `POST _plugins/_alerting/monitors/_execute?dryrun=true` (inline body,
  nothing saved): no input or trigger error. They were **not** run against real events (that needs the
  detector and a 5.0 agent; `detector` / `monitors` are not to be run on the shared machine).
- The agent side (`packs/jt-vc-portal/agent/agent.conf`, group `jt-vc-portal`: the prefixed audit file
  and FIM of keys/ and settings.json) is unchanged.

## Not ported, and why

- Level 0-2 rules: bases 132100, 132101, 132102, 132105; 132110, 132111 (ordinary sign-in), 132114
  (sign-out), 132137 (cosmetic settings), 132166 (transcript jobs), 132169 (transcript opened),
  132170-132172 (meetings), and the tuning rules 132113, 132119, 132180 (listed accounts) and 132190
  (the every-minute transcript worker in docker). On 5.x every decoded event is indexed anyway; the
  decoder still classifies them (`sign-in`, `listed-sign-in`, `meeting-activity`, ...) so the monitors
  can count them. The transcript worker is not taken by this pack at all (nothing to lower).
- **First-time-seen** (`if_fts`, 132117, 132107, 132108, 132109): 5.x has none.
  - 132117 (first sign-in of a pair from a private address, L3): an ordinary account's first sign-in
    from a private address now gives no finding; an administrator's gives 132112 (same level 3).
  - 132107 / 132108 (first public sign-in of a pair, L5 / L8): every public sign-in is 132115 / 132116,
    the levels 4.x gave anyway.
  - 132109 (an account acting from an address it never signed in from, L7): monitor 132109 over events,
    per account and address, 7 day window: at least one action and no sign-in of that pair in the
    window. The memory is the window, not "ever" (a session older than 7 days that acts again also
    alerts, a sign-in more than 7 days ago no longer counts). The per-event finding of such an action
    is that of the action itself (132160 for a download, none for a room). Actions that 4.x kept at
    their own higher level (132131, 132133, 132141, 132142, 132144, 132145, 132138, 132139) are not
    counted.
  - 15 cases expect the finding of the same event without first-time-seen (noted in each case).
- **Correlation** (`frequency`, `if_matched_sid`, `same_field`, `different_field`): monitors (above).
  Differences:
  - 132154 (spraying): 4.x compared each earlier failure with the last one (`different_field`); here at
    least 5 failures from the address and at least 2 account names in the 10 minutes.
  - 132152 / 132153 / 132156 (sign-in after brute force / spraying within an hour): a monitor cannot
    read another monitor's alerts, so it re-counts the failures in a 70 / 75 minute window and requires
    the latest sign-in to be no older than the first failure. The failures need not be within 10 / 15
    minutes of each other.
  - 132155 (stuffing, no `same_` option in 4.x): one bucket per pack (`group_by: event.module`).
  - The correlation cases replay only the last event (stateless logtest) and expect its own finding
    (for example 132120 for the fifth failure); `monitor` names the 4.x rule. 9 cases had several lines
    in one `log`, 91 used `repeat` or `before`; one event is replayed.
- **Active response** (4.x `firewall-drop` on 132150 and 132154, off until enabled): 5.x AR is a dashboard
  channel plus an "Active Response" monitor; not part of this port. `source.ip` is the plain address
  (`::ffff:` removed), as the 4.x decoder made sure.
- The 4.x docker rules hung off the built-in 87907 / 87908; with no docker integration in the 5.0
  standard space those built-in levels do not exist on 5.x (cases expecting 87907 / 87908 now expect no
  finding of this pack). Likewise the built-in FIM 550 / 554 near misses.
- No Windows eventchannel cases exist in this pack; the 10 FIM cases are replayed through the standard
  wazuh-fim decoder.

## WCS field choices

- `event.code`: the portal's action verbatim; `event.action`: the class (see the decoder header).
- `message`: the portal's detail text; `user.name`: actor (4.x `actor`, also on CEF from `suser`);
  `user.full_name`: actor_name; `user.roles`: the portal's role (JSON only); `user_agent.original`.
- `source.ip`: the recorded address without `::ffff:`; `network.direction`: internal (10/8, 172.16/12,
  192.168/16, 127/8, 100.64/10, ::1, fc00::/7, fe80::/10) or external; absent for 0.0.0.0/8, `::` and
  records without an address, exactly the three-way split of the 4.x regexes.
- `event.category` authentication + `event.outcome` success / failure on sign-ins and failures; iam /
  configuration for account and settings records.
- `event.dataset`: jt-vc-portal.audit, .syslog, .cef, .docker; `host.hostname` (syslog);
  `container.name` / `.id` / `.image.name`, `process.command_line` (docker).
- `tags`: vc-portal.listed-account, vc-portal.sample-data, vc-portal.no-prefix.
- All of these are keyword (ip for `source.ip`) in the GA `wazuh-events-v5-applications` and
  `wazuh-findings-v5-applications` templates (checked).

## Engine notes (5.0 GA)

- `not` in a check must be written `NOT` (`not in_cidr(...)` is refused: "Unexpected token").
- A literal backslash in a regex inside a helper string is `\\\\` in a single-quoted YAML scalar
  (the helper unescapes once); the CEF escape class `(?:[^|\\]|\\.)` works that way.
- RE2 lazy quantifiers (`*?`) work in `regex_extract` (CEF `suser=` with a space in the name).

## Open questions

- Login tags: as in 4.x (groups `jtvc_login_*`, not `jt_auth_*`), no rule carries `jt.auth.*`, so
  jt-account-guard's 5.x monitors do not see this portal. The decoder sets `source.ip` and `user.name`, so
  tagging 132120 (failure), 132122 (lockout) and 132115 / 132116 (success) would be a one-line change
  each, if wanted (4.x would need the same change to stay in step).
- Whether the 5.0 agent still has the docker-listener wodle and sends the same `{"integration":"docker",...}`
  JSON (queue 1, location `Wazuh-Docker`) is not verified; the cases use the 4.x agent's shape.
- How a 5.0 manager delivers the portal's UDP syslog / CEF export (with or without the RFC 5424
  priority, location = sender address) is not verified; both forms are accepted.
- Monitor 132109 aggregates 7 days of the pack's events every minute; on a busy portal the interval or
  the window may need to be changed.
- The agent sends the audit file with the 4.x `out_format` prefix; not verified with a 5.0 agent.
