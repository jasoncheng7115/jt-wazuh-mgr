# jt-ucs on Wazuh 5.x (beta): porting notes

Ported from jt-ucs 1.2.1 (4.x, rules 131400-131499, 100 rules) and tested on the shared **Wazuh 5.0.0 GA**
test machine with `tools/pack5_dev.py all jt-ucs` (logtest, test space): **201/201 cases pass** - the 183 cases of
`tests/pack_cases/jt-ucs.json` (a sequence or a repeated case is tested on its last line; the correlation
itself is a monitor) and 18 cases added for 5.x (decoder fields of the lines 4.x correlated, case
variants of the 4.x `(?i)` patterns, near misses of this pack's own decoders). 5.x support is beta.

Count: 4.x 100 rules; **53 ported as Sigma rules**, **14 as monitors**, 33 not ported (28 below level 3,
5 that need state 5.x does not have, below). 8 decoders, 1 KVDB.

## Design

### What this pack decodes, and what it reads from the standard space

The standard 5.0 space already decodes several of the lines 4.x hung its rules under (tested with
`/logtest/normalization`, space standard):

- sshd and PAM session lines (`system-auth`: `user.name`, `source.ip`, `event.action logged-in` /
  `session-started`, `user.effective.name` for `pam_unix(...:session)`),
- systemd unit failures (`linux`, decoder/linux-systemd/0: `service.name samba-ad-dc`,
  `event.reason "service failed with result exit-code"`),
- the Apache access log (`apache-http`: `url.path`, `http.response.status_code`, `http.request.method`,
  `source.ip`),
- file integrity events (`wazuh-fim`, decoder/wazuh-fim-legacy/0: `file.path`, `event.action
  created|modified|deleted`, `event.changed_fields file.hash.md5|...`).

Rules 131445, 131448 (sshd / smbd), 131453-131456 (systemd), 131460, 131463 (web server) and 131458,
131459, 131468 (FIM) select those standard copies (`wazuh.integration.name`), as jt-pbs does for FIM;
their cases carry `decode: standard`, and `detector.yml` adds `wazuh-events-v5-system-activity` and
`-applications`. This pack does not decode sshd, PAM, systemd or access lines itself (one exception:
`decoder/jt-ucs-sshd/0`, below), so it does not take those lines away from other jt- packs that hang
decoders of their own under `jt-syslog` / `jt-core` (jt-ioc's sshd decoder, jt-web's access decoder:
only the first accepting child of a tree gets an event).

Everything else the standard space leaves unclassified, so this pack has its own decoders:

- `decoder/jt-ucs-slapd/0` (jt-syslog, process.name slapd): ACCEPT, BIND, RESULT tag=97, the writes
  (ADD / DEL / MOD / MODRDN), MOD attr= lines with a password attribute, "slapd stopped.". Searches and
  all other slapd lines are discarded in this space (on a busy Primary about 137,000 lines a day).
- `decoder/jt-ucs-dirlog/0` (directory_logger), `decoder/jt-ucs-samba-init/0` (samba-ad-dc init script;
  other lines of the script discarded), `decoder/jt-ucs-ucr/0` (ucr-replog), `decoder/jt-ucs-admindiary/0`
  (ADMINDIARY), `decoder/jt-ucs-samba-audit/0` (samba-audit; replicatedUpdate and dsdbTransaction
  records discarded): all under jt-syslog, each selecting its program name only.
- `decoder/jt-ucs-umc-pam/0` (jt-core): the management console's PAM lines; the syslog tag contains a
  space (`python3 /usr/sbin/univention-management-console-server:`), which the shared header decoder
  does not take, so the header is read here.
- `decoder/jt-ucs-sshd/0` (jt-syslog): only `Accepted password|keyboard-interactive/pam for root` on a
  host listed in the KVDB (131436). With the shipped placeholder it takes no real line.

The 4.x case-insensitive pcre2 patterns (DNs, account names, UCR keys, Samba attribute actions) run in
the decoders in RE2 and become tags (`ucs.*`, listed in each decoder's header comment), because Sigma on
5.0 is case sensitive and `|re` does not match. Lookaheads became separate `regex_not_match` conditions.

### OpenLDAP without the 4.x accumulator

4.x carried the client address (from ACCEPT) and the bound account (from the first BIND) of a slapd
connection to all its later lines; the rules used `$(srcip)` / `$(dstuser)` on the RESULT and write
lines. 5.x decoders keep no state between events, so each line stands alone: the connection id is
`event.id` and the operation number `event.sequence` (the same fields the standard openldap-slapd
decoder uses). Consequences:

- **131401** (bind failed) is a finding on the RESULT line with the host and the connection id, without
  account or address. To see who failed, search the events of the same `host.hostname` and `event.id` (the ACCEPT
  and BIND lines are kept in this space for that reason).
- The per-connection correlations are monitors grouped by `host.hostname` + `event.id`:
  **131403** (BIND of a privileged identity + RESULT err=49), **131407** / **131408** (ACCEPT from an
  external address + RESULT err=0, without / with an admin-class BIND), **131426** / **131427** (MOD dn=
  of a user / privileged user + MOD attr= with a password attribute, grouped also by `event.sequence`,
  4.x `same_id` within 5 s).
- Per-address correlations across connections cannot be built from per-line events:
  **131404** (8 failures from one address in 2 minutes) counts per domain controller instead (findings
  of 131401 per `host.hostname`, 5 minutes); **131465** (failed binds for five different accounts from one
  address) and **131409** (a bind success after three failures from that address) are **not ported**.
- **131402** (a machine account's bind failure, level 3, which in 4.x replaced 131401 to quiet the
  machine password rotation) is not ported: the RESULT line alone cannot tell, so those failures give
  a 131401 finding (measured in 4.x: two a month per DC). The BIND line carries the tag
  `ucs.bind-machine` (4.x 131428) for anyone who wants to exclude them in a monitor.
- Write findings (131411-131424) name the DN and the connection, not the bound account.

### One finding per event

Where a 4.x child replaced its parent (131416 over 131412/131413, 131419 over 131417, 131421 over
131420, 131442/131443 over 131441, 131474-131476 over 131473, 131483 over 131480/131481, 131486 over
131485, 131489 over 131488/131487, 131492/131493 over 131490) or a higher-level sibling was tried first
(Samba directory changes: 131496 and 131498 at level 12, then 131429, then 131497 and 131499 at level 8),
the rule here excludes that case. Tested by the cases (each expects exactly its rule).

## Not ported, and why

- **Level 0-2 rules** (28): 131400, 131406, 131410, 131414, 131415, 131418, 131423, 131425, 131428,
  131430-131432, 131434, 131435, 131440, 131444, 131446, 131447, 131449, 131450, 131457, 131462, 131466,
  131470, 131472, 131478, 131482, 131491. On 5.x every decoded event is indexed anyway, and a rule only
  adds a finding. Several of them lowered a **standard** rule in 4.x (2508 LDAP connections, 5503 / 5557
  pam_unix failures of machine accounts and of domain accounts on listed DCs, 5715 / 5501 / 5502 machine
  account SSH sessions, 550 UCS routine rewrites): a 5.x rule cannot lower a standard rule of another
  space, so those standard findings stay as the standard rule set produces them (cases with
  `decode: standard` expect no jt-ucs finding). The management console's PAM lines, which raised 2501 in
  4.x, stay unclassified in the standard space (no standard finding).
- **131438, 131494** (first login / first logon of an (account, address) pair, `if_fts`): 5.x has no
  first-time-seen. An ordinary account's login stays without a finding (the 4.x level 2 behaviour); the
  admin-class and external-address rules still give one.
- **131402, 131409, 131465**: see "OpenLDAP without the 4.x accumulator".
- `ignore=` (131404, 131409, 131439, 131461, 131464, 131465, 131469, 131471, 131477, 131479, 131495):
  a bucket-level monitor keeps one active alert per bucket while it matches.
- **Active responses** (block-ldap-bruteforce, block-umc-bruteforce, block-samba-auth-bruteforce): 5.x
  active response is a dashboard channel plus a monitor; not part of this port.
- **The KVDB `jt-ucs-dc-hosts`** keeps only 131436. 131449 (domain account local password failures on a
  listed DC recorded only) was level 2 and lowered the standard rule: not ported.

Sigma is case sensitive: 131448 (file share session of Administrator, admin or root, read from the
standard copy's `user.effective.name`) lists the lower-case, capitalised and upper-case spellings;
4.x matched any case.

## Monitors (monitors/jt-ucs.yml)

131403, 131404, 131407, 131408, 131426, 131427 (OpenLDAP), 131439 (console: three PAM failures then a
login of the same account), 131461 (8 findings of 131460 per address), 131464 (three 401s then a POST
200 from one address, events of the standard apache-http copy, since an accepted login from a private
address is no finding), 131469 (findings of 131473-131476 per address, six or more account names),
131471 (20 of them with `service.name NETLOGON`), 131477 (10 of them), 131495 (three failures then a
logon from one address, events), 131479 (one account, 12 or more different `service.target.name` among
KDC tickets in 2 minutes, machine accounts excluded by tag). Windows are at least 5 minutes where the
monitor reads findings (detectors write them a minute or two late); 4.x used 5 s to 2 min for some.
"Three failures, then a success" is `failed >= 3 && ok >= 1 && last_ok >= first_fail`: a success
after the first failure, not necessarily after the third.

**Several domain controllers behind one relay (2026-12-22).** 5.0 has no syslog listener on the manager, so a device that can only send syslog is relayed through a
Linux host with an agent, and every relayed event carries the relay's `wazuh.agent.name`. Connection ids start at
1000 on every slapd, so two controllers behind one agent could have had their connections mixed up. The 7
monitors that grouped by the agent (131403, 131404, 131407, 131408, 131426, 131427, 131439) now group by
`host.hostname` (the syslog header, present on every event they count). Verified on the 5.0.0 GA indexer (2026-12-22) for 131403, 131404, 131407, 131408, 131426, 131427 and 131439: one device over the
threshold gives one bucket; two devices behind one agent that only reach it together give none (the
grouping by agent mixed them up). The documents were real logtest output with only times, event ids and the counted
field varied; the monitors ran as `_execute?dryrun=true` and everything was deleted afterwards.

The other monitors were not run against data. Each monitor's search body (built by lib/pack5.py `monitor_body`) was run as a
plain search against `wazuh-events-v5-*` / `wazuh-findings-v5-*` on the GA indexer and accepted (no
data yet: no UCS agent sends to the test machine).

## Login tags (jt-account-guard)

`jt.auth.failure`: 131460, 131473, 131474, 131476; `jt.auth.lockout`: 131475; `jt.auth.success`:
131436, 131445, 131463, 131487, 131488, 131489 - the 4.x `jt_auth_*` rules that are ported (131462,
131472, 131494 and 131444 were level 2 or `if_fts`). Each finding carries `source.ip` (plain address)
and `user.name`, except 131460 (the web server line has no account, as in 4.x).

## WCS field choices

- slapd: `event.id` connection, `event.sequence` operation, `source.ip` / `source.port` /
  `destination.port` (ACCEPT), `user.id` bind DN and `user.name` its first RDN value (BIND),
  `event.outcome`, `error.code` (RESULT), `user.target.id` / `user.target.name` (users, computers,
  cn=admin) or `group.id` / `group.name` (groups) for a written DN, `destination.domain` for a spoofing
  DNS record.
- Directory logger: `event.id` transaction, `user.id` / `user.name` the modifier, the changed object as
  above.
- Management console: `user.name`, `user.email` (the Kerberos principal), `service.name`.
- UCR: `registry.key` (the variable), `registry.data.strings` (new value), `registry.hive` (layer option),
  `event.reason` "old: <value>". The configuration registry is a registry; ECS has no closer field.
- Samba audit: `source.ip`, `user.name`, `user.domain`, `service.name` (serviceDescription),
  `service.target.name` (ticket SPN), `event.reason` (NTSTATUS / status), `error.code` (statusCode),
  `user.id` (acting SID), `user.target.id` (changed object or group member), `group.id` / `group.name`.
- Admin Diary: `event.action` (the diary event), `user.name`, `user.target.name`, `group.name`,
  `service.type` (UDM module).
- `event.dataset`: ucs.slapd, ucs.directory-logger, ucs.umc-pam, ucs.samba-init, ucs.ucr,
  ucs.admin-diary, ucs.samba-audit, ucs.sshd; `event.module` ucs. Every own-event rule selects on one.

## Cases

From `tests/pack_cases/jt-ucs.json`. Multi-line and repeated 4.x cases test their last line (the line
the 4.x expectation was about); the expected 5.x rule is noted where it differs ("[5.x: ...]" in the
note). 4.x case 97 (listed DC) uses the shipped KVDB placeholder `DC-SHORT-HOSTNAME` as host name,
since the tool pushes the KVDB as shipped. FIM cases (4.x `fim`) are syscheck events (queue 8,
location `syscheck`) decoded by the standard wazuh-fim integration, built in the jt-pbs shape. No
Windows eventchannel cases in this pack.

## Engine notes (GA)

- Push accepted 8 decoders, 1 KVDB, 53 rules without refusal. 53 rules is more than the default
  `plugins.security_analytics.max_rules_per_detector` (50): raise it, or split the detector (for
  example the 17 optional Samba audit rules and the 3 Admin Diary rules in a second one).
- The standard FIM decoder writes `event.changed_fields` as `file.hash.md5` etc. (not the 4.x `md5`).
- parse_json of the Samba line, copying a nested object (`_tmp.r: $_tmp.j.Authentication`) and
  `to_string` of a JSON number work. A JSON `null` (remoteAddress, clientDomain) is guarded with
  `is_string`. The key "KDC Authorization" (with a space) is read with `regex_extract` instead.

## Open questions

- An event this pack decodes is also decoded (or left unclassified) by the standard space; the
  slapd RESULT lines are indexed twice (standard `authentication-failure` plus this pack's copy).
- Cross-pack: if another jt- pack adds a decoder under jt-syslog that takes slapd, ADMINDIARY,
  samba-audit or root SSH lines, whichever is first in the policy wins. Not the case among the ports
  so far, except jt-ioc's sshd decoder for the listed-DC root logins (131436).
- The monitors and a detector over the three indices still have to be created and dry-run with real
  data; the bucket conditions (`admin == 0`, first/last timestamps) were not executed.
- Volume: every ACCEPT, BIND and bind RESULT of slapd is indexed in this space (about 7,000 + 12,600 +
  12,600 a day on one measured Primary) so that the per-connection monitors and investigations work.
- The agent side (`packs/jt-ucs/agent/agent.conf`, group `ucs`, with the out_format program names
  samba-audit, ucr-replog) is unchanged; not verified with a 5.0 agent.

## First-time-seen rules (added in 1.69.0 of jt-wazuh-mgr)

The 4.x rules with `if_fts` (131438, 131494) work on 5.x through a manager script, because the engine and the
detectors keep no state: `packs5-base/scripts/jt-first-seen.py` runs on the master every five minutes,
asks the indexer for the keys in this pack's new events (`first-seen.json`), and hands a key it has not
seen before back to the engine, where `decoders/90-jt-ucs-first-seen.yml` and
`rules/90-jt-ucs-first-seen.yml` make it a finding. Differences from 4.x: a finding comes up to five minutes
later; the first run learns the last 30 days silently; a key not seen for 180 days counts as new again;
state is `var/jt-first-seen.json` on the master (hashes only). Notes further up that say these rules are
missing on 5.x describe the port without the script. Generated by `tools/gen_first_seen.py`.
