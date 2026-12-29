# jt-zimbra on Wazuh 5.x (beta) - porting notes

Ported from jt-zimbra 3.8.2 (4.x; rules 100800-100999 and 133300-133399) by hand: the official
migration tool crashed on this pack, so nothing here comes from its output. Tested on the shared
Wazuh 5.0.0 GA test machine with `tools/pack5_dev.py all jt-zimbra`: **380/380 cases pass**
(307 converted from the 4.x case file, 15 synthesized, 4 lines of the 5.x baseline script, 52 file
integrity cases of the web directories and 2 of Postfix's SASL lines). 97 of the 114 rules have a positive case;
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
  - `jt-zimbra-fim` (child of `jt-core`, since 2026-12-22): file integrity events of the web
    application and Java extension directories, see "Web shells written to disk" below.
  - `jt-zimbra-baseline` (location `jt-zimbra-baseline`, the manager script's JSON) and
    `jt-zimbra-state` (`{"zimbra_audit":{...}}` lines of a site's polling scripts).
- **KVDBs**: `jt-zimbra-internal-networks` (4.x `zimbra-internal-networks`; address or prefix ending
  in a dot, looked up for the address and its /24, /16, /8 prefixes like `address_match_key`) and
  `jt-zimbra-service-accounts` (4.x `zimbra-service-accounts`, used for 100974). Both ship with a
  placeholder only; the private ranges the 4.x list carried are written into the decoders.
  `jt-zimbra-webfiles` (4.x `zimbra-webfiles`) carries the 494 entries of the 4.x list.
- **Rules**: 114 Sigma rules, the 4.x single-event rules of level 3 or more except those listed
  below. Where a 4.x child replaced its parent, or a higher-level sibling was
  tried first, the rule excludes that case (one finding per event): e.g. 100841 excludes the lockout
  record (100856), a locked account (100857) and SMTP AUTH copies (100999); the amavis rules exclude
  the command-injection case 100987; 100824 / 100829 / 100830 are exclusive.
  Rules over events of Wazuh's standard space (no second decoding): 100804 and 100875 (sudo, standard
  `system-auth`), 100860-100865 (standard `auditd`, `rule.name` is the audit key), 100943 and 100961
  (file integrity, standard `wazuh-fim`); `detector.yml` adds `wazuh-events-v5-system-activity`.
  Cross-pack login tags `jt.auth.success` / `jt.auth.failure` / `jt.auth.lockout` (4.x
  `jt_auth_*`) are on the ported login rules.
- **Monitors** (`monitors/jt-zimbra.yml`, 30): 100842, 100859, 100843, 100836, 100844, 100852,
  100972, 100973, 100899, 100925, 100825, 100826, 100923, 100981, 100984 (also 100985), 100968,
  100903, 100905, 100934, 100949, 133361, 133362, 133366, 133368, 100901, and since 2026-12-22 the
  correlations of two different events 100846, 100833, 100998, 100816 and 100982 (see "Two events in
  order" below). Monitors that 4.x fed
  with level 1-2 events (SMTP AUTH copies, reads, sends, postscreen and delivery results) count
  events by tag, not findings.
  100903, 100905 and 133368 count per mail server by `host.hostname`, which the Postfix decoder reads
  from the syslog header of every line, so servers relayed through one syslog host are told apart.
  100901 stays on `wazuh.agent.name`: it counts findings of the state audit's JSON lines, which the
  script writes on the server itself and which carry no host name.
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
- **100867** (a correlation that lowers the PAM noise of the pack's own sudo calls): below level 3.
- **133362** ("a second burst") is approximated by 40 messages in 10 minutes.
- **`ignore=`** (100831 once a day; 100818, 100951, 100962, 100966 every 30 minutes; 100954,
  100956-100959, 100964 hourly; 100871, 100873, 100875 every six hours): no equivalent; these rules
  fire on every event (postdrop and zmstatuslog repeat every second or two minutes). Throttle in
  Alerting / the dashboard.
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
- **4.x FIM cases** (9 of 12): 236-242 are jt-linux-integrity rules, 246 / 247 are the built-in hash
  rule 99901. 243 (100943) is a case here,
  through standard decoding (legacy FIM event, queue 8); 244 / 245 (100803 / 100802) are among the
  `webfile:` cases, through this pack's own decoder.
- **SCA policy** `agent/jt-zimbra-sca.yml`: an agent-side file, unchanged; not tested on 5.0.

## Cases

From `tests/pack_cases/jt-zimbra.json` (318 cases): 307 converted plus 15 synthesized for rules that
have no 4.x case (auditd keys, state audit, /h/rest, a live GET shell, mobile user agent, listed
export, zmconfigd error, egress filter, deleted log file). Multi-line and repeated 4.x cases test the
last line on its own (the expectation is that line's single-event finding; the note names the
monitor or the correlation it fed). Sudo / PAM / auditd / FIM cases carry `decode: standard`.
The listed-address cases use the shipped KVDB placeholder 192.0.2.255 instead of the 4.x sandbox
list entry, and the service-account cases the placeholder `service-account@example.invalid`.

The `webfile:` cases (26 scenarios) replay every scenario in the two shapes a manager receives: the
5.0 agent's (queue 56) and the 4.14 agent's (queue 8).

## Web shells written to disk (100802, 100803, 100806, 100808, 100960, 100979)

A Sigma rule cannot look up a KVDB, and the standard `wazuh-fim` integration knows nothing of this
pack's list. The standard and the custom space each process every event, so
`decoder/jt-zimbra-fim/0` reads the raw file integrity event a second time in the custom space, looks
the path up in the KVDB `jt-zimbra-webfiles` and writes the verdict as one tag; the six rules read
the tag. It competes only with other packs' decoders, never with the standard copy.

- **What it takes**: only events that give a verdict - a jsp, jspx, class, war or jar file under
  `jetty_base/webapps` or `jetty/webapps`, or any file under `lib/ext`, that is not in the list; or a
  listed file whose MD5, SHA1 or SHA256 changed. Everything else (stock files with new permissions,
  owner or time, stock files added or removed, other file types) is not decoded here and is indexed
  once, by the standard space. The double indexing is therefore limited to reported events.
- **One verdict per event**, in the 4.x order: `zimbra.webfile-stock-changed` (100808),
  `-ext-nonstock` (100806), `-mtime-only` (100960), `-nonstock` (100802 without a known writer,
  100803 with one, 100979 when the writer is amavis, cpio, unrar, tar, pax, perl or clam).
- **The writer** (`process.executable`, `user.effective.name`, `user.name` = login name) needs whodata
  on the agent, as on 4.x. Both event shapes keep it here.
- **Every Zimbra upgrade makes the shipped list stale, as on 4.x.** Jar names carry the release, so a
  stale list reports the renamed jars as non-stock (100802 / 100806) and the rewritten stock files as
  changed (100808, expected once per upgrade). The shipped copy is the 4.x one (Zimbra 10.1.20). After
  an upgrade - and on installation, if the servers run another release - run
  `agent/jt-zimbra-baseline.sh` on each mail server and put the merged paths into the KVDB (key = the
  path, value `legit`; 100,000 bytes at most, 494 entries are about 39 KB). Rule 133301 reports a server
  whose release the list on the manager does not cover. Reinstalling or updating the pack restores the
  shipped content, so a site keeps its copy as the resource file
  `<wazuh-path>/var/jt-zimbra/kvdbs/jt-zimbra-webfiles.json` or repeats the step.
- **Order of the packs**: one decoder per space takes an event. jt-malware-hash's file integrity
  decoder takes *every* such event (and drops those without a match), so with that pack in front of
  this one the six rules stay silent. It must come after jt-zimbra in the policy
  (`GENERIC_LAST` in `lib/pack5.py`). In the right order an event this decoder takes is not looked up in
  that pack's local hash list; its rules over the standard copy still apply.

## Two events in order (monitors 100846, 100833, 100998, 100816, 100982)

4.x `if_matched_group` / `if_matched_sid`: the first step is counted and the last occurrence of the
second step must not be earlier than the first occurrence of the first one, so a login *before* the
failures, or an access before the scan, raises nothing. Differences from 4.x:

- The order is checked against the start of the burst, not its last event: a login in the middle of a
  burst counts too. Asking for the failures to be over would miss a cracked account while the attack
  on other accounts goes on.
- **100846** (per address) and **100833** (per account): 12 failures, or 8 accounts from the address
  / 10 addresses for the account, then a login, in 15 minutes. A plain brute force that succeeds
  raises both; on 4.x the higher level won. Logins of Zimbra's own tools do not count.
- **100998**: 8 of Postfix's `SASL ... authentication failed` lines from an address, then a login from it in
  audit.log, in 15 minutes. 4.x needed the 8 within 120 seconds (built-in 3357). The failures come
  from Postfix alone; the decoder gives them `event.action: sasl-failed` and the client address.
  4.x 3.8.5 lowers the alert to level 8 (133308) when saslauthd could not reach mailboxd at that time
  (133307), for example during a restart. That line carries no client address and a monitor groups by
  one field, so 5.x cannot do the same: check for a mailboxd restart before acting on this alert.
- **100982**: 20 answers 404 to one external address, then an answered request for a non-stock public
  JSP, in 10 minutes.
- **100816**: 4.x used first-time-seen; here the first login of the account from that public address
  is the oldest one still in the index within 30 days, and the settings change must follow it within 30
  minutes **from the same address** (4.x compared the account only). For the first 30 days after the
  installation, and with an index retention below 30 days, a regular address looks new (as the empty
  fts store did on 4.x). `zimbra.settings-change` marks the changes: mail filters, identities,
  preferences, password, two-factor, application passwords, recovery address, rights; requests of
  Z-Push (`ua=ZPZB/`) are left out. Only changes of the current and the previous clock hour are
  looked at, so an old change is not reported when its earlier logins leave the 30 days.

**Verified on 2026-12-22** (test machine, dry run of all 30 monitors, no input error): 144 different lines were
decoded by the test space, 310 copies of the output indexed with times in the order of each scenario, and
deleted afterwards. The five monitors alerted on each positive scenario and stayed silent on too few
failures, the success before the burst, another address or account, Z-Push, an internal address, a
change without a login and a login two hours before the change. 100903, 100905 and 133368 alerted for
one of three host names behind one agent, the other two being below the threshold.
**Not verified**: the six web-shell rules through a live detector. Their cases (logtest: this pack's decoder
and the rules) pass in both event shapes; the test machine's custom space was in use by another pack.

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
- `event.dataset`: zimbra.audit, zimbra.mailbox (and their -copy), zimbra.proxy, zimbra.postfix, zimbra.webfile,
  zimbra.amavis, zimbra.clamd, zimbra.opendkim, zimbra.zimbramon, zimbra.zmconfigd, zimbra.egress,
  zimbra.baseline, zimbra.state; `event.module`: zimbra.

## Open questions

- `jt-zimbra-baseline-check.py` could write the KVDB resource file from the merged list, so that a site
  keeps one list; it does not yet.
- Volume: 100837 on every public login, and the ignore-throttled rules firing on every event.
- Credentials in indexed events (100913 / 100917 / 100919); a decoder could blank the value with the
  `replace` helper before indexing, not tried.
- Detector size: 114 rules, more than the default `plugins.security_analytics.max_rules_per_detector`
  (50); jt-wazuh-mgr raises the setting when it installs a pack.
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
  On 5.x that file is the record of which releases have a baseline; the file integrity rules read the
  KVDB `jt-zimbra-webfiles`, which has to be refreshed with the same content. A site
  that wants the check copies its 4.x list (or the `jt-zimbra-baseline.sh` output) to that path.
- **Live check** (CT 207, container python, 2026-12-21): with the real indexer and engine, the one
  test agent (no Zimbra) had two of its packages renamed to Zimbra packages in a wrapper; the script
  sent stale (133301), after adding the marker covered/fixed (133302), with the list removed
  list_error (133304) and with a wrong indexer password wdb_error (133306). All four were decoded by
  the installed jt-zimbra integration and each produced its finding (wazuh-findings-v5-*). A second
  run sent nothing. The lines in cases.json (`5.x script` in the note) are those bodies with the
  test agent's name and address replaced.

## First-time-seen rules (added in 1.69.0 of jt-wazuh-mgr)

The 4.x rules with `if_fts` (100838, 100897) work on 5.x through a manager script, because the engine and the
detectors keep no state: `packs5-base/scripts/jt-first-seen.py` runs on the master every five minutes,
asks the indexer for the keys in this pack's new events (`first-seen.json`), and hands a key it has not
seen before back to the engine, where `decoders/90-jt-zimbra-first-seen.yml` and
`rules/90-jt-zimbra-first-seen.yml` make it a finding. Differences from 4.x: a finding comes up to five minutes
later; the first run learns the last 30 days silently; a key not seen for 180 days counts as new again;
state is `var/jt-first-seen.json` on the master (hashes only). Notes further up that say these rules are
missing on 5.x describe the port without the script. Generated by `tools/gen_first_seen.py`.
