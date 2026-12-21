# jt-zimbra on Wazuh 5.x (beta) - porting notes

Ported from jt-zimbra 3.8.2 (4.x; rules 100800-100999 and 133300-133399) by hand: the official
migration tool crashed on this pack, so nothing here comes from its output. Tested on the shared
Wazuh 5.0.0 GA test machine with `tools/pack5_dev.py all jt-zimbra`: **325/325 cases pass**
(307 converted from the 4.x case file, 14 synthesized, 4 lines of the 5.x baseline script; 177 expect a finding). 91 of the 108 rules have a positive case;
the other 17 are one-field selections of the same shape as a tested one (state audit event names
100882-100893, 100902, 100992; auditd keys 100861, 100863, 100864).
5.x support is beta.

## What was ported

- **Decoders** (own integration `jt-zimbra`, category `applications`), all under the shared
  `jt-base` root:
  - `jt-zimbra-log` (children of `jt-core` and `jt-syslog`): audit.log and mailbox.log, from the file
    or the syslog copy (`zimbraLogToSyslog`, `<host> zimbra_audit <line>`). It keeps the 3.3
    injection fixes: every field is read from its own place (thread name skipped, the context walked
    one `key=value;` pair at a time with Zimbra's doubled `;;`, the message after the context), so a
    URL or a user agent cannot set the client address, the account or "this login failed". The 4.x
    pcre2 look-aheads became RE2 alternations ("a key that is not ua") or ordered `regex_not_match`
    steps. Only the copy read from `/opt/zimbra/log/audit.log` / `mailbox.log` counts:
    `event.dataset` is `zimbra.audit` / `zimbra.mailbox` for it and `zimbra.audit-copy` /
    `zimbra.mailbox-copy` for anything else (4.x 100839, 100907, 100834). The decoder classifies
    logins, failures, lockouts, preauth, DelegateAuth, administrative commands (in the 4.x precedence
    100910 > 100911 > 100912 > 100913 > ... > 100908, one `zimbra.change-*` tag per line), SOAP
    reads (the 4.x `zimbra_soap_read` group), Zimbra's own tools (`zimbra.tool`, 100853) and
    delegated sessions.
  - `jt-zimbra-proxy` (child of `jt-core`): nginx.access.log; `event.action` is the request class
    in the 4.x order of the siblings under 100820 (level first, then load order).
  - `jt-zimbra-postfix` (child of `jt-core`, own header: the shared syslog decoder does not take a
    program name with a slash such as `postfix/smtpd`): postscreen, delivery, qmgr, submission,
    reject, postdrop; the CVE-2024-45519 / CVE-2026-73570 address patterns as tags.
  - `jt-zimbra-amavis`, `jt-zimbra-clamd` (amavis scanning directory only), `jt-zimbra-service`
    (opendkim, zimbramon, zmconfigd), `jt-zimbra-egress` (ZIMBRA-EGRESS-DENY kernel lines): children
    of `jt-syslog`.
  - `jt-zimbra-baseline` (location `jt-zimbra-baseline`, the manager script's JSON) and
    `jt-zimbra-state` (`{"zimbra_audit":{...}}` lines of a site's polling scripts).
- **KVDBs**: `jt-zimbra-internal-networks` (4.x `zimbra-internal-networks`; address or prefix ending
  in a dot, looked up for the address and its /24, /16, /8 prefixes like `address_match_key`) and
  `jt-zimbra-service-accounts` (4.x `zimbra-service-accounts`, used for 100974). Both ship with a
  placeholder only; the private ranges the 4.x list carried are written into the decoders.
- **Rules**: 108 Sigma rules, every 4.x single-event rule of level 3 or more that does not need the
  web-file list (see below). Where a 4.x child replaced its parent, or a higher-level sibling was
  tried first, the rule excludes that case (one finding per event): e.g. 100841 excludes the lockout
  record (100856), a locked account (100857) and SMTP AUTH copies (100999); the amavis rules exclude
  the command-injection case 100987; 100824 / 100829 / 100830 are exclusive.
  Rules over events of Wazuh's standard space (no second decoding): 100804 and 100875 (sudo, standard
  `system-auth`), 100860-100865 (standard `auditd`, `rule.name` is the audit key), 100943 and 100961
  (file integrity, standard `wazuh-fim`); `detector.yml` adds `wazuh-events-v5-system-activity`.
  Cross-pack login tags `jt.auth.success` / `jt.auth.failure` / `jt.auth.lockout` (4.x
  `jt_auth_*`) are on the ported login rules.
- **Monitors** (`monitors/jt-zimbra.yml`, 25): 100842, 100859, 100843, 100836, 100844, 100852,
  100972, 100973, 100899, 100925, 100825, 100826, 100923, 100981, 100984 (also 100985), 100968,
  100903, 100905, 100934, 100949, 133361, 133362, 133366, 133368, 100901. Monitors that 4.x fed
  with level 1-2 events (SMTP AUTH copies, reads, sends, postscreen and delivery results) count
  events by tag, not findings. Not created or dry-run on the test machine (`monitors` is outside this
  port's brief).
- The agent side (`packs/jt-zimbra/agent/agent.conf`, group `zimbra`) is unchanged.

## Not ported, and why

- **Rules below level 3**: bases and routine levels 100800, 100801, 100805, 100815, 100817, 100819,
  100820, 100822, 100828, 100834, 100835, 100839, 100840, 100845, 100850, 100853, 100854, 100866-100870,
  100872, 100874, 100876, 100878, 100880, 100894, 100895, 100898, 100909, 100921, 100928, 100929,
  100933, 100944, 100953, 100955, 100965, 100967, 100969, 100970, 100971, 100974, 100983, 100990,
  100999, 133300, 133303, 133367. Their classification survives as `event.action` and tags that the
  monitors count.
- **Lowering built-in rules** (100866-100869 sudo / PAM, 100870 / 100872 / 100874 the "repeat" halves
  of postdrop, PTR and nagios, 100876 / 100877 / 100878 / 100879 Zimbra regenerating its own
  configuration, 100952 lowering ClamAV's 52502): a pack cannot lower a finding of the standard
  space. 100952 is ported as an informational finding of its own; 100877 / 100879 are not ported
  (they would only add a second finding next to the standard FIM one).
- **First-time-seen (`if_fts`)**: 5.x has none.
  - 100811 (first failure of an account/address pair) is folded into 100841 (every failure);
    spraying and distributed guessing (100843 / 100844) are distinct counts in monitors, which is
    what the fts key was for.
  - 100837 (first login of a pair from a public address) fires on **every** login of an ordinary
    account from a public address (4.x 100854 recorded the rest at level 2). On a server with
    Z-Push phones this is hundreds of findings a day; 100852 becomes "three different public
    addresses in an hour" (a roaming phone can reach it).
  - 100838 (first login from a private address) and 100897 (first delegated read from a private
    address): not ported (they would fire on every private login / read). 100896 is folded into
    100855.
- **Correlation of two different events** (`if_matched_sid` / `if_matched_group` with a different
  rule than the one counted): 100846 and 100833 (failures then a success), 100998 (Postfix 3357 then
  a login), 100816 (new public login then a settings change), 100982 (scan then a live JSP), 100867.
  The monitor format has one condition; a two-condition trigger (a bucket-selector over two filter
  sub-aggregations) is needed. 133362 ("a second burst") is approximated by 40 messages in 10 minutes.
- **`ignore=`** (100831 once a day; 100818, 100951, 100962, 100966 every 30 minutes; 100954,
  100956-100959, 100964 hourly; 100871, 100873, 100875 every six hours): no equivalent; these rules
  fire on every event (postdrop and zmstatuslog repeat every second or two minutes). Throttle in
  Alerting / the dashboard.
- **File integrity rules that need the web-file list** (KVDB lookup of `zimbra-webfiles` on
  `syscheck.path`): 100802, 100803, 100806, 100808, 100960 and 100979. FIM events are decoded by the
  standard `wazuh-fim` integration and Sigma cannot look up a KVDB; the standard decoding of a legacy
  4.x-agent FIM event also does not keep the whodata writer (`audit.process.name`), which 100803 /
  100979 need. Porting them would take an own FIM decoder in this integration (double indexing of
  web-root FIM events, the 494-entry list as a KVDB of about 45 KB) and the 5.0 agent's FIM event
  shape; left as an open question. 100800 (the base) is level 1.
- **no_full_log** (100913, 100917, 100919): 5.x has no equivalent. The finding names the attribute,
  but the indexed event (and `event.original`) carries the preauth key / credential value.
- **100963** (agent started or disconnected, built-in 503 / 504): generic, not Zimbra; 5.x agent
  status is not an event of this kind.
- **100926** hangs off any log in 4.x (`<match>` without a decoder); here only syslog lines whose
  program the shared syslog header decoder accepts (kernel lines are).
- **Active response** `block-zimbra-bruteforce` (firewall-drop on 100859 / 100836): 5.x active
  response is a dashboard channel plus a monitor; not part of this port.
- **Manager script** `jt-zimbra-baseline-check.py`: has a 5.x mode since 2026-12-21 (see
  "Manager script on 5.x" below; declared in `manager.yml`).
- **4.x FIM cases** (11 of 12): 236-242 are jt-linux-integrity rules, 244 / 245 need the web-file
  list (100803 / 100802), 246 / 247 are the built-in hash rule 99901. 243 (100943) is a case here,
  through standard decoding (legacy FIM event, queue 8).
- **SCA policy** `agent/jt-zimbra-sca.yml`: an agent-side file, unchanged; not tested on 5.0.

## Cases

From `tests/pack_cases/jt-zimbra.json` (318 cases): 307 converted plus 14 synthesized for rules that
have no 4.x case (auditd keys, state audit, /h/rest, a live GET shell, mobile user agent, listed
export, zmconfigd error, egress filter, deleted log file). Multi-line and repeated 4.x cases test the
last line on its own (the expectation is that line's single-event finding; the note names the
monitor or the correlation it fed). Sudo / PAM / auditd / FIM cases carry `decode: standard`.
The listed-address cases use the shipped KVDB placeholder 192.0.2.255 instead of the 4.x sandbox
list entry, and the service-account cases the placeholder `service-account@example.invalid`.

## WCS field choices

- `user.name`: the account (4.x `dstuser`): who logs in or fails, the account an administrative
  command changed, the mailbox of a SOAP call, the SASL user of a submission.
- `source.user.name`: the administrator (4.x `srcuser`): DelegateAuth and administrative commands
  (context `name=`), the `aname=` of a delegated mailbox session.
- `source.ip` / `source.address`: the client (first `oip=`, or `ip=`), `::ffff:` removed;
  `related.ip` adds the last proxy hop.
- `network.direction`: `internal` (private ranges, or listed in the KVDB; listed addresses also carry
  the tag `zimbra.listed`) or `external`.
- `event.reason`: the audit `error=`, the unknown-account reason, the SoapEngine reason, the amavis
  verdict, the Postfix delivery text. `rule.name`: the amavis detail (virus name, banned part) or the
  ClamAV signature.
- `email.from.address`, `email.to.address` (first recipient), `email.direction` (outbound),
  `email.local_id` (queue id), `source.bytes` (message size from amavis).
- `url.original`, `http.request.method`, `http.response.status_code`, `http.request.referrer`,
  `user_agent.original` (proxy; `url.original` and `user_agent.original` also from the log4j
  thread name and context).
- `service.name` / `service.state` / `service.node.name`, `volume.mount_name` /
  `volume.device_name` (zimbramon), `host.name` / `package.version` (baseline check).
- `event.dataset`: zimbra.audit, zimbra.mailbox (and their -copy), zimbra.proxy, zimbra.postfix,
  zimbra.amavis, zimbra.clamd, zimbra.opendkim, zimbra.zimbramon, zimbra.zmconfigd, zimbra.egress,
  zimbra.baseline, zimbra.state; `event.module`: zimbra.

## Open questions

- 100802 / 100803 / 100806 / 100808 / 100960 / 100979 (web shells written to disk) are the pack's
  most important FIM rules and are not on 5.x yet (see above).
- Volume: 100837 on every public login, and the ignore-throttled rules firing on every event.
- Credentials in indexed events (100913 / 100917 / 100919); a decoder could blank the value with the
  `replace` helper before indexing, not tried.
- Detector size: 108 rules, more than the default `plugins.security_analytics.max_rules_per_detector`
  (50); split into two or three detectors or raise the setting.
- The 4.x agent's syslog copy without a colon (`zimbra_audit 2026-...`) and with one are both
  decoded; the shape a 5.0 agent produces for these files was not checked with a live agent.
- Postfix lines are unclassified in 5.0's standard space, so the built-in 4.x Postfix rules (3302,
  3303, 3332, 3357, 3398, ...) have no 5.x equivalent at all; this pack covers only its own rules.

## Manager script on 5.x (2026-12-21)

`scripts/jt-zimbra-baseline-check.py` runs on 5.x as well (listed in `v5/manager.yml`, so the 5.x
install copies it with `packs5-base/scripts/jt5.py` and schedules it with
`--wazuh-path /var/wazuh-manager`). It finds a 5.x tree by `bin/wazuh-manager-analysisd` (the
test of `jt5.is_5x`) and then changes only the manager I/O; the release logic, the list parsing, the
state file (`<wazuh-path>/var/jt-zimbra-baseline.state`) and the JSON events are the 4.x ones, and the
4.x path is unchanged (tests/test_zimbra_baseline.py).

- **Inventory**: 4.x reads `sys_programs` (name, version) of each agent from wazuh-db, plus
  `agent` (id, name, ip, node_name, connection_status). 5.x reads
  `wazuh-states-inventory-packages*` through `jt5.inventory(ix, 'packages')` with the query
  `prefix package.name zimbra-`: `package.name` -> sys_programs.name, `package.version` ->
  sys_programs.version, `wazuh.agent.id` / `wazuh.agent.name` -> agent id / name; address and
  connection state from `jt5.agents()` (wazuh-db agent table; never_connected skipped as on 4.x;
  agents missing from the table keep the inventory name and address `any`).
- **Master only**: the indexer inventory is cluster wide, so a 5.x worker logs a line and exits 0
  (4.x: each node checks the agents connected to it; the 5.x agent table has no node_name).
- **Events**: `jt5.emit_many('jt-zimbra-baseline', ...)`, queue 1, agent 000: the same location and
  JSON body 4.x wrote after `1:jt-zimbra-baseline:`, so `decoder/jt-zimbra-baseline/0` and rules
  133301-133306 apply unchanged. All events of a run go in one request; if the engine refuses them the
  state is not saved, so the next run sends them again (4.x sends one datagram per event).
- **Inventory failure**: an indexer error (keystore, TLS, HTTP 401, partial answer) is sent as the 4.x
  inventory failure, `state: wdb_error`, with `detail: "indexer: ..."` (133306). No new state name,
  so the 4.x rule set and its test (every state the script sends has a 4.x rule) still hold.
- **The list**: read from `<wazuh-path>/etc/lists/zimbra-webfiles` as on 4.x. The 5.x install does not
  copy CDB lists and 5.x has no `etc/lists`; without the file every run reports 133304 once a day.
  On 5.x the list is only the record of which releases have a baseline (100802, which uses it, is a
  FIM rule not ported here), so a site that wants the check copies its 4.x list (or the
  `jt-zimbra-baseline.sh` output) to that path.
- **Live check** (CT 207, container python, 2026-12-21): with the real indexer and engine, the one
  test agent (no Zimbra) had two of its packages renamed to Zimbra packages in a wrapper; the script
  sent stale (133301), after adding the marker covered/fixed (133302), with the list removed
  list_error (133304) and with a wrong indexer password wdb_error (133306). All four were decoded by
  the installed jt-zimbra integration and each produced its finding (wazuh-findings-v5-*). A second
  run sent nothing. The lines in cases.json (`5.x script` in the note) are those bodies with the
  test agent's name and address replaced.
