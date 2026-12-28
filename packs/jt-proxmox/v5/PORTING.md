# jt-proxmox on Wazuh 5.x (beta): porting notes

Tested on 5.0.0 with `tools/pack5_dev.py all jt-proxmox`: **163 / 163 logtest cases pass**.
The 19 file integrity cases of the 4.x file are not in `cases.json` (see "File integrity").

## What was ported

- **Decoders** (9, own decoders; Wazuh 5.0 ships no Proxmox integration: on rc2 the standard space
  leaves pvedaemon, corosync, jt-pveproxy and Ceph lines at `wazuh-core`, i.e. unclassified and not
  indexed, so there is no double indexing):
  `jt-proxmox-actor` (tasks, logins, guest configuration, passwords, cluster membership: every
  "<user@realm> ..." line of pvedaemon and the CLI tools), `jt-proxmox-authfail` (pvedaemon failed
  logins, replacing the 4.x built-in pvedaemon decoder), `jt-proxmox-token` (pveproxy API token
  failures), `jt-proxmox-ha`, `jt-proxmox-backup`, `jt-proxmox-notify` (notifications not delivered),
  `jt-proxmox-cluster` (corosync, pmxcfs, pve-firewall), `jt-proxmox-api` (pveproxy access log under
  the program name `jt-pveproxy`), `jt-proxmox-ceph` (under `jt-core`: the Ceph line is not syslog).
- **Rules**: 62 Sigma rules, one per 4.x single-event rule of level >= 3, plus `jt-proxmox-87201`
  (tag jt.rule.87201): 4.x relied on the built-in rule 87201 for a failed login, which 5.x does not
  ship. Every rule selects on `event.dataset` (or `wazuh.integration.name: wazuh-fim`), because the
  detector reads the whole system-activity index.
- **Monitors** (8, `monitors/jt-proxmox.yml`): 131202, 131206, 131234, 131236, 131239, 131243, 131267
  and 131270. Windows are 4.x's, but at least 5m (131236 and 131267: 2 minutes in 4.x).
- 131206 and 131270 (success after a burst of failures) read the events and need six failures and a
  success that is not earlier than the first of them. Limits: a sequence of failure, success, five more
  failures still fires, and the six failures may be spread over the whole window. 131270 reads the
  access log (`proxmox.api`, action login), because pvedaemon's success line has no address.
- 131236, 131239 and 131243 group by `host.hostname`, not by agent: hosts behind one syslog relay share
  the relay's agent. Every event they count is a syslog line, so the field is always there. The other
  monitors group by account, address or guest.
- `detector.yml`: wazuh-events-v5-system-activity (the pack's category, and where wazuh-fim lands).
- `agent/agent.conf` of the 4.x pack is used unchanged (out_format `jt-pveproxy:` is still needed:
  the API decoder only takes that program name; a bare access line stays out, as in 4.x).

## Not ported, and why

- Level < 3 (no finding on 5.x; events are indexed anyway): 131201, 131203, 131205, 131209, 131221,
  131242, 131256, 131287, 131292; level 0 bases 131210-131212, 131223, 131230, 131237, 131240, 131246,
  131248, 131250, 131279, 131280, 131290, 131291.
- 131200 and the list `jt-pve-service-accounts`: it only lowered routine logins (level 2, no finding
  on 5.x) to 0. No KVDB.
- 131268, 131288, 131289: first-time-seen (fts) does not exist in 5.x. Every public login is now
  131269 (informational); "first change from an address" is gone.
- Active response `block-login-bruteforce` (firewall-drop on 131267): on 5.x it is a dashboard AR
  channel (`block-ip`) plus an "Active Response" Alerting monitor on the 131267 monitor's output or
  on findings of jt-proxmox-131266; not shippable as pack content yet. `source.ip` is the plain IPv4
  address, as the 4.x decoder made sure.
- 131290 / 131291 / 131292 lowered the built-in FIM rule 550 for pmxcfs churn; standard rules cannot
  be lowered on 5.x. Whether Wazuh's standard FIM detection raises findings for /etc/pve churn is
  not known yet.

## File integrity (131293-131299): written, not verified

The rules read Wazuh's standard `wazuh-fim` events (`file.path`, `event.changed_fields`). No sample
of a 5.x agent's stateless FIM event was available, and `pack5_dev.py` cases need a raw line, so they
are pushed (WCS validation passes) but never matched in a test. "Content changed" (4.x
`changed_fields size|md5|sha1|sha256`) is `event.changed_fields|contains` those words, and an event
**without** `event.changed_fields` still matches, so a wrong guess about the field gives extra
findings rather than none. 131293 (snippets) also fires on a deletion (event type unknown).

## WCS field choices

- Tasks: `event.action` = task type (qmdestroy, vncshell, vzdump ...), `event.type` start/end,
  `orchestrator.resource.id` = the task's object (vmid, disk, pool, daemon; absent for a node shell),
  `user.name` = UPID owner, `service.node.name` = UPID node, `event.reason` = end status,
  `event.outcome` success for OK and "WARNINGS: n".
- Logins: `event.action` login-success / login-failure / second-factor-failure /
  second-factor-lockout, `user.name` = full userid (alice@pve), `source.ip` without ::ffff:.
- HA: `orchestrator.resource.type` node|service, `orchestrator.resource.name`,
  `service.previous.state` / `service.state`.
- Cluster messages: `user.name` actor, `user.target.name` (password change), `orchestrator.resource.id`
  (guest of "update VM"), `orchestrator.resource.name` (node added / removed). The "update VM"
  parameters are not copied into any field (guest descriptions can hold passwords).
- API tokens: `event.action` api-token-failure, `event.reason` = the message, `user.name` = the owner of
  an unknown token (the other two messages name nobody). pveproxy's "invalid ticket" line is not taken.
- Notifications: `event.action` notification-failed, `orchestrator.resource.type` notification-target,
  `orchestrator.resource.name` = the target, `error.message`.
- API: `http.request.method`, `url.original/path/query`, `http.response.status_code`,
  `event.outcome` (2xx success, 4xx/5xx failure), `event.action` = request class (login,
  access-change, api-token-change, second-factor-delete, guest-delete, firewall-change,
  firewall-options-change, storage-upload, cluster-config-change, backup-job-delete, backup-delete,
  guest-agent-exec, guest-password-set, api-change, api-request). The 4.x URL regexes are kept
  verbatim (RE2) in the decoder; rules match the class.
- Ceph: `service.node.name` (mon.pve1), `log.level` (warning, error ...), `message`, `event.code`
  (health check code), `event.action` health-check-failed/update/cleared. `event.start` is not set
  (the "+0800" zone needs a date sample; not tried).
- Datasets: proxmox.task, proxmox.auth, proxmox.cluster, proxmox.ha, proxmox.backup,
  proxmox.corosync, proxmox.pmxcfs, proxmox.firewall, proxmox.api, proxmox.notification, ceph.cluster.

## Hardening carried over / added

- Address first, status second to last (API); UPID fields colon-separated; rhost before the
  account name (failed logins).
- New: a failed-login `msg` that contains " msg=" (an account name typed with spaces) is never
  classified as a second-factor failure or lockout (4.x does the same since 1.3.1).
- 1.3.1: the firewall class takes only the firewall paths of the cluster, a node, a guest or a virtual
  network; raw QEMU arguments and a hookscript count only as an option of "update VM", not inside the
  value of another one. A guest description that ends exactly like a hookscript option cannot be told
  from it, because the log line does not quote values.
- `event.reason` of a task and `error.message` of a notification hold at most 200 characters, because the
  titles show them; the full text is in `message`.
- pmxcfs "[status] notice: received log" (about 20,000 a day per node) is not decoded.

## How the monitors were verified

163 events and their 116 findings, shaped like the logtest output and given times, were indexed on the
test machine, each monitor was run once, and the documents were deleted. Every monitor fired for the
groups it should and for no other, except 131234, which only had to stay silent. Negative cases: one
failure too few, success before the burst, no success, second-factor or token failures instead of
passwords, a burst outside the window, failures split over two addresses, private addresses (131270),
and the count only reached across two hosts of one agent. The two new rules (131235, 131238) were tested
with logtest only, not through engine, detector and finding.

## Open questions

- 62 rules exceed `plugins.security_analytics.max_rules_per_detector` (default 50): the detector
  needs that setting raised (jt-wazuh-mgr does it when it installs the pack). Also `plugins.content_manager.max_rules` (200) is
  shared by all packs.
- FIM rules need a real 5.x FIM event to verify (field names and values of `event.changed_fields`).

## First-time-seen rules (added in 1.69.0 of jt-wazuh-mgr)

The 4.x rules with `if_fts` (131288, 131289) work on 5.x through a manager script, because the engine and the
detectors keep no state: `packs5-base/scripts/jt-first-seen.py` runs on the master every five minutes,
asks the indexer for the keys in this pack's new events (`first-seen.json`), and hands a key it has not
seen before back to the engine, where `decoders/90-jt-proxmox-first-seen.yml` and
`rules/90-jt-proxmox-first-seen.yml` make it a finding. Differences from 4.x: a finding comes up to five minutes
later; the first run learns the last 30 days silently; a key not seen for 180 days counts as new again;
state is `var/jt-first-seen.json` on the master (hashes only). Notes further up that say these rules are
missing on 5.x describe the port without the script. Generated by `tools/gen_first_seen.py`.
