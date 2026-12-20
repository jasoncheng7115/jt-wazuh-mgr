# jt-ipam on Wazuh 5.x (beta): porting notes

Ported from jt-ipam 1.2.1 (4.x, rules 131600-131699) and tested on the shared **Wazuh 5.0.0 GA** test
machine with `tools/pack5_dev.py all jt-ipam` (logtest, test space): **191/191 cases pass** - the 182
cases of `tests/pack_cases/jt-ipam.json`, its 5 sequences (tested on their last line; the count itself
is the monitor 131691) and 4 cases added for 5.x. 5.x support is beta.

Count: 4.x 98 rules; **71 ported as Sigma rules**, **9 as monitors**, 18 below level 3 (bases and
"recorded only" rules) not ported. 4.x has no CDB list, so there is no KVDB. Six decoders. The engine
refused nothing (no limit was hit on the test machine).

## Decoders (own integration `jt-ipam`, category access-management)

- `decoder/jt-ipam-service/0` (child of `decoder/jt-syslog/0`): programs jt-ipam-backend, jt-ipam-sync,
  jt-ipam-backup. Backend JSON is parsed with `parse_json` (request lines: method, path, status,
  client_ip; event lines: the event text); sync lines lose their time and level. 4.x needed its
  decoders under the built-in FreeIPA decoder (which claims every program containing "ipa"); 5.x has
  no such decoder in this space, the program name is enough.
- `decoder/jt-ipam-audit/0` (child of `jt-syslog`): the audit trail as relayed by the setup guide's
  rsyslog (program jt-ipam-audit). The GELF record and its `_diff` (a JSON object in a string) are both
  parsed and every value is read from its own key; 4.x took the first `"username"`, `"host"` ... found
  anywhere in the raw line.
- `decoder/jt-ipam-guacd/0` (child of `jt-syslog`): program guacd; only the syslog copy of guacd's
  messages is classified (the stderr copy starts with `guacd[pid]: INFO:`), as in 4.x.
- `decoder/jt-ipam-backup-unit/0` (child of `jt-syslog`): only systemd lines about
  jt-ipam-backup.service with `status=1/FAILURE` (4.x 131622 was a child of the built-in 40704).
- `decoder/jt-ipam-pgsql/0` (child of `decoder/jt-core/0`): PostgreSQL's log with the Debian / Ubuntu
  default prefix; classes matched on the end of the line, as in 4.x (the user name in the prefix is
  client controlled).
- `decoder/jt-ipam-nginx-upstream/0` (child of `jt-core`): only nginx error lines where the upstream
  failed for one of jt-ipam's own API paths (the 4.x 131684 pattern); input of the monitor 131685.

Every event gets one class, computed in the decoder in the order of the 4.x rule tree (level 0 first,
then higher levels first; a 4.x child that replaced its parent overrides the parent's class). The class
is `event.action` for the journal, guacd, PostgreSQL and nginx lines and a tag `jt-ipam.<class>` for all
of them; audit records keep jt-ipam's own `_action` in `event.action` and `_object_type` in `event.code`.
Each Sigma rule selects one class (plus `event.module` and `event.dataset`), so one event gives at
most one finding, as in 4.x. The private-network test (4.x `<srcip>` lists) and the admin-class /
privileged name tests (4.x case-insensitive `(?i)` regexes) are in the decoders, because Sigma on GA
has no working `|re` and is case sensitive: `network.direction` internal / external,
`user.roles: admin-class`, `destination.user.roles: privileged`.

**Discarded in this space** (4.x level 0, archive only): journal lines without a class (other API
requests, uvicorn's access lines, page-load diagnostics, the anchor heartbeat, integration errors;
about 180,000 a day on one installation), the audit hash chain anchor (131631) and jt-ipam-audit lines
that are not a jt-ipam record, guacd's other messages (131627), other PostgreSQL lines (131686). Lines
the monitors need are kept even when they give no finding: accepted passwords (131608), 403 answers
(131625), session opens (131665, 131663), audit logins (131632), backend-unreachable lines (131684).

## Rules (rules/jt-ipam.yml)

Generated from one table. Levels: 4.x 3 -> informational, 4-6 -> low, 7-9 -> medium, 10-13 -> high.
MITRE as in 4.x (tactics from ATT&CK 20.1, sub-techniques in `subtechnique`).

Login tags for jt-account-guard: **131678, 131679, 131680** `jt.auth.success`, **131633**
`jt.auth.failure`, **131634** `jt.auth.lockout` (4.x groups `jt_auth_*`). They are the audit lines,
which carry both `user.name` and `source.ip` (one copy per login, as in 4.x). 4.x also tagged 131632
(level 2, an ordinary account from a private address): not ported, so such a login gives no
`jt.auth.success` finding; jt-account-guard's monitors do not need private successes from findings.
The journal request rules (131602-131604, 131624) carry no login tag, as in 4.x.

## Monitors (monitors/jt-ipam.yml)

- 131605 / 131606 / 131609: 5 findings of 131604 / 131602 / 131603 per `source.ip` in 5 minutes.
- 131623: events, per `source.ip`, 10 minutes: >= 5 failed logins and a later accepted password.
  4.x: a success within 10 minutes of a 131606 alert; a monitor cannot read another monitor's alerts,
  so it re-counts the failures.
- 131626: events `forbidden` (403), per `source.ip`, >= 10 in 1 minute (4.x window kept; one 403 gives
  no finding).
- 131681: events of the audit trail, per `user.name`, 30 minutes: an `account_locked` and a later
  login (`login_success`, `oidc_login`, `saml_login`).
- 131685: events `backend-unreachable`, per agent and log, >= 40 in 5 minutes.
- 131689: findings of 131688, per agent and log, >= 5 in 5 minutes.
- 131691: events tagged `jt-ipam.session-started` (every session that connected, findings or not), per
  `user.id` (the acting account), 10 minutes: >= 8 sessions and >= 3 different targets
  (`destination.address`: remote host or RustDesk peer). Approximation of 4.x "8 sessions, 7 of them to
  other targets than the last": the near misses of the 4.x sequences (7 hosts; 12 sessions alternating
  between two hosts; 8 hosts by two accounts) stay below the line.

The monitors were not created on the test machine (the brief forbids `monitors` there); their bodies
build with `lib/pack5.py monitor_body`. 4.x `ignore=` (131626, 131685, 131689, 131691) has no
equivalent: a monitor alerts on every run while a bucket is over the line.

## Not ported, and why

- Level 0-2 rules (131600, 131601, 131608, 131610, 131616, 131625, 131627, 131630, 131631, 131632,
  131657, 131663, 131665, 131666, 131682, 131683, 131684, 131686): on 5.x every decoded event is
  indexed anyway. The lines that monitors read are kept (see above); the rest is discarded.
- **131682-131684, jt-ipam's nginx noise in the built-in web rules** (31101, 31120, 31123, 31301): those
  lines are decoded by the standard space (or, for the access log, by jt-web's decoder in the custom
  space), and a pack cannot lower a standard rule from another space. The 4.x cases that expect a
  built-in rule (31101, 31120, 31122, 31301, 40704, 82203, 86601) expect no jt-ipam finding here.
  The 4.x condition `<location>nginx</location>` of 131684 is not kept; the nginx error-line shape and
  the jt-ipam paths select the lines.
- **Active response** (opt-in, on 131605, 131606, 131609): 5.x active response is a dashboard channel
  plus a monitor; not part of this port.
- First-time-seen: 4.x had none for this pack (fts never fired under the FreeIPA decoder).
- Windows eventchannel and FIM cases: none in the 4.x case file.
- `event.start` is what `jt-syslog` reads from the syslog header (RFC 3164 time, no year in the line).

## WCS fields

Journal: `event.dataset` jt-ipam.backend | jt-ipam.sync | jt-ipam.backup, `http.request.method`,
`url.original`, `url.path`, `http.response.status_code`, `source.ip` (client_ip, `::ffff:` removed, the
IPv6 loopback not taken, as in 4.x), `network.direction`, `message`, `log.level`, `log.logger`,
`destination.address` / `destination.ip` (remote host or RustDesk peer), `destination.user.name` (the
account on the remote host), `user.id` (the jt-ipam account id of a console message), `error.code`.
Audit: `event.dataset` jt-ipam.audit, `event.action` (_action), `event.code` (_object_type), `message`
(short_message), `user.id` (_actor_user_id: jt-ipam records the actor's id, not its name),
`http.request.id`, `source.ip`, `network.direction`, `user.name` (the account of an auth record),
`user.target.name` / `user.target.id` (the account an administration record is about),
`destination.user.name` / `destination.address` (console sessions), `event.reason`, `file.path`,
`file.name` (certificate bundle part), `service.target.name` (setting or target, else name or label),
`group.name` (role), `tags`. guacd: `transaction.id` (the connection ID). PostgreSQL: `process.pid`,
`log.level`, `user.name`, `service.target.name` (database). nginx: `source.ip`, `destination.domain`,
`http.request.method`, `url.original`, `url.path`, `error.message`.
Changes from 4.x: a failed database login takes `user.name` from the quoted name in the message (4.x:
the prefix); `jtipam.target` became `destination.address`.

## Cases

`cases.json`: the 4.x cases (`from4x` names the 4.x rule and level, `monitor` the 4.x frequency or
correlation rule of a repeated line or sequence) with field checks on 28 of them, and 4 added for 5.x
(a single sign-on login of an admin-class account from an outside IPv6 address, a jt-ipam-audit line
from another application, a console session from an outside IPv6 address, the chain verification text
from the backend instead of the sync service).

## Open questions

- **Detector size**: 71 rules, more than the default `plugins.security_analytics.max_rules_per_detector`
  (50). Raise it or split into two detectors (for example the audit trail in one, the rest in the other).
- **Sibling decoders in the shared custom space**: `jt-ipam-pgsql` and `jt-ipam-nginx-upstream` hang
  under `jt-core`, and `jt-ipam-backup-unit` takes some systemd lines under `jt-syslog`. Their checks are
  narrow (the PostgreSQL prefix with `[pid]`, nginx upstream errors on jt-ipam paths, one systemd unit),
  but another pack whose decoder also accepts such lines would take them first or lose them. Only
  tested with jt-base and this pack in the space.
- Not verified with a real 5.0 agent: the journal lines (location `journald`), the relayed audit file and
  PostgreSQL's log through the unchanged agent group (`packs/jt-ipam/agent/agent.conf`).
- Volume: about 180,000 journal lines a day on one installation are discarded here; the standard space
  decides on its own copy.
- Monitor approximations: 131691 (distinct targets instead of "different from the last"), 131623 and
  131681 (re-counted, order checked by first/last time only). 131626 keeps the 4.x one-minute window;
  if events reach the index late it may need a longer window.
