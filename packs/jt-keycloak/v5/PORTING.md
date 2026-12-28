# jt-keycloak on Wazuh 5.x (beta): porting notes

Ported by hand from jt-keycloak 1.2.1 (4.x, rules 131300-131399) and tested on the shared Wazuh
5.0.0 GA test machine with `tools/pack5_dev.py all jt-keycloak`: **207/207 cases pass** (160 expect a finding). The official
migration tool's output (29 of 95 rules automatic, the rest recipes) was read but not used: its
decoders keep 4.x pcre2 look-aheads and leave most fields unstored. 5.x support is beta.

## What was ported

- **Decoders** (own integration `jt-keycloak`, category `access-management`), all under the shared
  `jt-base` root:
  - `jt-keycloak-syslog` (child of `decoder/jt-syslog/0`, 4.x shape 1): the journal or syslog with
    program name `keycloak*`, `kc.sh`, `kc`, `java` or a 12 character container id, and a Keycloak
    (Quarkus) log line as the message; stack trace lines only for a program name that says Keycloak.
  - `jt-keycloak-file` (child of `decoder/jt-core/0`, 4.x shape 2): lines of the Keycloak log file.
  - `jt-keycloak-docker` (child of `decoder/jt-core/0`): the docker json-file log, Keycloak and
    Quarkus lines of the `log` field only (not traces, not other containers).
  - `jt-keycloak` (child of the three): every field of the jboss-logging event listener's
    key="value" line, read on its own; classification into `event.dataset`, `event.action`,
    `network.direction` and `keycloak.*` tags (see the decoder header). In the quoted format (the
    default) a field is read only where the closing quote of the field before it stands in front
    (`", key="value"`): text inside another value (a `redirect_uri`, a user name) cannot supply
    `user.name`, `source.ip` or the one-time code marker, because Keycloak writes a quote inside a
    value as `\"` (case 206). `reason` and `redirect_uri` are read to their closing quote, with
    escaped quotes. The unquoted format (quotes set to none) reads to the next comma, as 4.x.
    Stack trace lines are dropped from this space (`discard_event()`; 4.x 131301, level 0).
- **KVDB** `jt-keycloak-service-accounts` (4.x CDB list, rule 131313): ships with the placeholder
  key `SERVICE-ACCOUNT-USER-NAME` only; a listed account's login from a public address gives no
  finding (tag `keycloak.service-account`).
- **Rules**: 76 Sigma rules, every 4.x single-event rule of level 3 or more. Where a 4.x child
  replaced its parent the parent excludes the child's case (131340 / 131341-131357, 131322 / 131306,
  131320 / 131307, 131323 / 131309, 131324 / 131308, 131350 / 131351 / 131358, 131352, 131354,
  131395 / 131369, 131335 / 131336, 131327 / 131313). Admin events are classified by the decoder in
  the 4.x order into one `keycloak.admin.<class>` tag (`other` = 4.x 131303). Server lines get
  `event.action` server-started, server-stopped, uncaught-error, http-error (4.x 131398, level 2, no
  rule), code-reused, code-forged, error.
- **Login tags** for jt-account-guard: `jt.auth.success` on 131311, 131325, 131327;
  `jt.auth.failure` on 131341, 131342, 131344, 131349, 131353; `jt.auth.lockout` on 131343 (the 4.x
  jt_auth_* groups of the ported rules). The decoder sets `source.ip` (plain address, `::ffff:`
  removed), `user.name`, and `event.category: authentication` with `event.outcome` success / failure
  for LOGIN / LOGIN_ERROR, so the ECS-based monitor 132720 sees Keycloak too.
- **Monitors** (`monitors/jt-keycloak.yml`, 7): 131360, 131361, 131362, 131364, 131365, 131366,
  131339. 131361 / 131362 read events (a login from a private address has no finding). Not created
  or dry-run on the test machine (`monitors` is outside this port's brief); the bodies were built
  locally with `lib/pack5.py monitor_body`.
- The agent side (journald localfile, the optional log file or docker json-file localfile in the
  4.x setup steps) is unchanged.

## Not ported, and why

- **Rules below level 3**: 131300-131302 (bases), 131310 and 131312 (logins from a private
  address), 131313 (listed service account; ported as the exclusion in 131327), 131316 (logout),
  131317 (token traffic), 131333 (docker logins), 131345 (routine errors; tag
  `keycloak.routine-error`), 131398 (HTTP status raised on purpose), 131301 (stack traces, dropped).
- **First-time-seen** (131328, 131329: the first login of a user from a private address, level 3):
  5.x has none. A login from a private address gives no finding (except the admin console, 131311);
  every login from a public address does (131325, 131327). Cases 1, 3, 4, 43, 111, 117, 120, 124,
  127, 137, 139 expect no finding.
- **Twins** (131304, 131305, level 2): Keycloak 26 writes UPDATE_CREDENTIAL / REMOVE_CREDENTIAL right
  after the deprecated UPDATE_PASSWORD / UPDATE_TOTP / REMOVE_TOTP for the same change; 4.x kept the
  new event at level 2 by correlation (`if_matched_group`, 10 seconds, same user id). Sigma cannot
  look back, so on Keycloak 26 one credential change gives **two findings** (131322 + 131320, or
  131306 + 131307, or 131314 + 131321). Keycloak 24 / 25 (deprecated only) and Keycloak 27, WebAuthn,
  recovery codes (new only) give one. Cases 143, 145, 148, 151 test the second line alone.
- **The docker json-file shape keeps its smaller 4.x rule set** (131331-131338, 131346, 131347;
  dataset `keycloak.docker`), although 5.x decodes it completely (4.x could not: a child of the
  built-in json decoder breaks every other JSON event). Giving it the full rule set is a one-line
  change in the decoder (drop the `keycloak.docker` dataset step); kept as in 4.x on purpose.
- **Active response** `block-keycloak-bruteforce` (firewall-drop on 131360 / 131365): 5.x active
  response is a dashboard channel plus a monitor; not part of this port.
- **4.x behaviour that changed slightly**:
  - 4.x 131349 (admin-class wrong password) looked for the text `, selected_credential_id=` anywhere
    in the line, so a user name carrying it kept an admin console failure at 131341 (L5); here the
    marker is read from its own place only, so such a line is 131349.
  - 4.x read no level from the log file shape (the pre-decoder took it), so 131399 (other ERROR
    lines) never fired for the file; here it does.
  - 131339 counted over every source of the manager; the monitor counts per agent.
- **4.x cases not replayable**: none; the 4.x case file has no Windows or FIM case.

## Cases

From `tests/pack_cases/jt-keycloak.json` (206 cases): 206 converted plus 1 synthesized (case 206:
escaped key="value" pairs inside a `redirect_uri`). Multi-line and repeated 4.x cases test the last
line on its own (the expectation is that line's single-event finding; the note names the monitor or
the correlation it fed). Lines without a location take `journald`. Case 122 uses the shipped KVDB
placeholder instead of the 4.x sandbox list entry. A few cases also check fields (`source.ip`,
`user.name`, `network.direction`, `user.domain` for the Keycloak 24 shape, `event.dataset`,
`service.version`, `user.id` absent when Keycloak writes null). Every one of the 76 rules has at
least one positive case.

## WCS field choices

- `event.action`: the user event type (LOGIN, LOGIN_ERROR, UPDATE_PASSWORD, ...; Keycloak's own
  upper-case names, so Sigma's case-sensitive matching works) or the admin operation (CREATE,
  UPDATE, DELETE, ACTION); for server lines the class above.
- `event.code`: the admin resource type (REALM, CLIENT, USER, ...); `url.path`: the admin resource
  path (`users/<id>/reset-password`).
- `user.domain`: the realm (realmName; the realmId where Keycloak 24 writes no realmName).
- `service.target.name`: the client (clientId); `user.id`: userId (for admin events the
  administrator); `user.name`: username; `user.target.name`: requested_subject (token exchange);
  `source.user.name`: impersonator.
- `source.ip` / `source.address` / `related.ip`: ipAddress; `network.direction`: internal (10/8,
  172.16/12, 192.168/16, 127/8, 100.64/10, fc00::/7, fe80::/10, the IPv6 loopback, which Java writes
  as 0:0:0:0:0:0:0:1) or external.
- `error.code`: error; `event.reason`: reason (and the code parser message); `url.original`:
  redirect_uri; `error.message`: the text of a server error line.
- `log.level` (lower case), `log.logger`, `process.thread.name`, `service.version` (server start),
  `vulnerability.id` (CVE-2026-18963 on a vulnerable start).
- `event.dataset`: keycloak.event, keycloak.admin, keycloak.server, keycloak.docker;
  `event.module` / `service.name`: keycloak.
- `tags`: keycloak.admin-class, keycloak.admin-console, keycloak.second-step, keycloak.service-account,
  keycloak.crafted-redirect, keycloak.impersonation-exchange, keycloak.routine-error,
  keycloak.credential.<credential_type>, keycloak.vulnerable-cve-2026-18963, keycloak.admin.<class>.
  `num_failures` of a lockout is not stored (no WCS field; it stays in `event.original`).

## Engine notes

- RE2 in helper arguments: a regex backslash is written `\\` and a literal backslash `\\\\`
  (tested: the crafted-redirect backslash case and the escaped-quote case pass). YAML block scalars
  (`>-`) keep both quote kinds without escaping.
- 76 rules are more than the default `plugins.security_analytics.max_rules_per_detector` (50):
  raise it or split the detector (for example the 25 admin and 9 docker rules in a second one).
- The rules and decoders are generated from tables by two small scripts (kept out of the pack);
  edit the YAML by hand if needed, the layout is plain.

## Open questions

- The journald line shape (`<time> <host> keycloak[pid]: <line>`) is the 4.x agent's; not verified
  with a 5.0 agent.
- The two-finding credential change on Keycloak 26 (twins): accept it, or drop UPDATE_CREDENTIAL /
  REMOVE_CREDENTIAL findings when the realm is known to run Keycloak 26 (a site choice).
- Monitors 131361 / 131362 compare the latest login with the first failure (order within the window
  only); 131362 asks for two addresses instead of 4.x "each failure from another address than the
  success".

## First-time-seen rules (added in 1.69.0 of jt-wazuh-mgr)

The 4.x rules with `if_fts` (131328, 131329) work on 5.x through a manager script, because the engine and the
detectors keep no state: `packs5-base/scripts/jt-first-seen.py` runs on the master every five minutes,
asks the indexer for the keys in this pack's new events (`first-seen.json`), and hands a key it has not
seen before back to the engine, where `decoders/90-jt-keycloak-first-seen.yml` and
`rules/90-jt-keycloak-first-seen.yml` make it a finding. Differences from 4.x: a finding comes up to five minutes
later; the first run learns the last 30 days silently; a key not seen for 180 days counts as new again;
state is `var/jt-first-seen.json` on the master (hashes only). Notes further up that say these rules are
missing on 5.x describe the port without the script. Generated by `tools/gen_first_seen.py`.
