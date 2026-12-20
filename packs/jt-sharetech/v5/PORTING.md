# jt-sharetech on Wazuh 5.x (beta): porting notes

Ported from jt-sharetech 1.0 (4.x, 54 rules) and tested on the shared 5.0.0 GA test machine with
`tools/pack5_dev.py all jt-sharetech`: **52/52 cases pass** (the 44 cases of
`tests/pack_cases/jt-sharetech.json` plus 8 cases for 5.x-specific precedence and near misses).
5.x support is beta.

## What was ported

- **Decoder** (own integration `jt-sharetech`, category `network-activity`), one decoder
  `decoder/jt-sharetech/0` under the shared `decoder/jt-syslog/0`: any program name, the message must
  start with `CEF:0|Sharetech|`. It reads the CEF header and the key=value extension field for field
  like the 4.x `sharetech-cef` decoder (first occurrence of a key; a multi-word value runs to the next
  ` key=`; every key after a space or the header's last `|`). The 4.x lookaheads became
  `(.+?)(?: [A-Za-z][A-Za-z0-9]*=.*)?$` (RE2).
- **Log injection** (4.x 100505): the 4.x back-reference `(src|dst|suser|outcome|act|cs2|cs3|
  SharetechAction|cat)=.*[ |]\1=` is not possible in RE2, so each key is checked on its own; a hit sets
  `error.message` ("outcome= appears twice") and the tag `sharetech.duplicate-key`, and every other
  rule leaves the record alone.
- **Classification in the decoder** (4.x compared signature sets, WAF categories and actions
  case-insensitively with pcre2; Sigma on 5.0 is case-sensitive and `|re` does not match): tags
  `sharetech.internal-source` / `public-source` (4.x `<srcip>` RFC 1918, and outside RFC 1918 and
  127/8), `ips-error-response`, `ips-compromise`, `ips-internal-intrusion`, `ips-cve`, `ips-notice`,
  one exclusive WAF class (`waf-command-injection`, `waf-rce`, `waf-upload`, `waf-sqli`, `waf-xss`,
  `waf-file-inclusion`, `waf-path-traversal`, `waf-csrf`, `waf-numeric-ip`, else `waf-other`, in the
  order 4.x tried them), `waf-logged`, `anomaly-session`, `app-dropped`, `vpn-login`, `vpn-refused`.
- **Rules**: 35 Sigma rules, one per 4.x single-event rule of level 3 or more: 100505, 100506,
  100510, 100512, 100520, 100524, 100525, 100527, 100528, 100530-100541, 100546-100548, 100551,
  100561-100563, 100566, 100567, 100571, 100572, 100576, 100577, 100580. 4.x tried the children of a
  family in level order and the first match won (IPS: 100526 (L0) > 100528 > 100505 > 100527 > 100524 >
  100525 > 100520; configuration: 100505 / 100567 > 100563 > 100562 > 100561 / 100566); every rule here
  excludes what 4.x tried before it, so one event gives one finding.
- **Login tags** for jt-account-guard: 100571, 100580, 100576 `jt.auth.success`; 100572, 100577
  `jt.auth.failure` (`source.ip` plain address, `user.name` the account). Records with a duplicate key
  get no login finding, as in 4.x.
- **Monitors** (`monitors/jt-sharetech.yml`): 100573, 100578, 100581, 100582, 100584, 100590, 100591,
  100592, 100594, 100595. Bodies built locally with `lib/pack5.py monitor_body`; not created or dry-run
  on the test machine (`monitors` is outside the brief, and without a detector of this pack there are
  no findings to count).

## Not ported, and why

- Level 0 rules (bases 100500, 100501, 100509, 100550, 100560, 100565, 100570, 100575, and the
  excluded IPS error response 100526): on 5.x every decoded event is indexed anyway. 100509 existed only
  because the built-in 4.x firewalld rule 40900 took the `FirewallDefense` program first; the 5.x
  decoder recognises the CEF header whatever the program.
- **Traffic records** (program `conntrack`, 4.x level 0 on their own decoder): `discard_event()` in this
  space. They are by far the largest part of the stream and raise nothing; the standard space keeps its
  copy of the syslog line. Remove the discard block to index them with network fields here.
- **Frequency / correlation rules** become monitors (above). Differences, also written into the cases
  (each multi-line 4.x case tests its last line and names the monitor):
  - 4.x windows of one minute (100590, 100591) and two minutes (100594) are five minutes here with the
    4.x counts (detectors write findings late), so they fire a little more easily.
  - 100581 / 100582 ("success right after the brute force rule fired"): a monitor cannot read another
    monitor's alerts, so the bucket re-counts five failures plus a success not older than the first
    failure, within ten minutes.
  - 100584 (`different_srcip`): eight refusals of one account and at least two addresses.
  - 4.x `same_source_ip` did not look at the location; the monitors group by `source.ip` only.
- `ignore=` was not used by this pack. No CDB lists, no FTS, no manager-side scripts, no Windows or FIM
  cases.
- Values without a WCS field and not used by any rule are not stored separately (they stay in
  `event.original`): deviceCustomDate1, cnt, SelectMembers, SharetechUserDefine, the CEF version and
  the CEF severity, LimitValue / ActualValue / Period (folded into `event.reason`).

## WCS field choices

- `event.module` sharetech; `event.dataset` `sharetech.<family>` (protect, ips, waf, anomaly, appctl,
  login, config, vpn, traffic, other); `event.provider` the CEF event name (4.x `event_name`);
  `event.code` the CEF signature id (4.x `event_id`).
- `observer.vendor` ShareTech, `observer.product` / `.version` from the header, `.serial_number`
  (deviceExternalId), `.hostname` (dvchost), `.ip` (SharetechManagementIP), `.ingress.zone`
  (deviceInboundInterface), `observer.type` firewall.
- `source.ip` (src=, or for WAF the address in cs3 Hostname; validated as an address), `source.port`,
  `destination.ip` / `.port` (WAF: split from cs4 DstServer, kept as logged in `destination.address`),
  `source.address` (WAF cs3 as logged), `network.transport` (lower case), `network.direction`.
- `event.action`: act= as logged; WAF: SharetechAction; VPN: the cs2 Event. `event.outcome`
  success / failure (outcome=Success / Fail*, VPN Login / refused). `user.name` suser= (4.x srcuser and
  dstuser).
- `rule.category`: AttackType (protect), ClassName (IPS signature set), cat (WAF attack category),
  AppGroup (application control); `rule.name` the IPS signature; `rule.id` the IPS signature id or the
  WAF rule id; `rule.description` the WAF rule text; `vulnerability.id` the IPS CveEvent;
  `event.severity` the IPS EventLevel; `url.original` the WAF URL (encoded, as logged);
  `network.application` AppName; `service.name` VpnType.
- System events: `event.reason` the cs1 Path, `service.target.type` the cs2 Function,
  `service.target.name` the cs3 Name (`user.target.name` too for SYSTEM_EVENT_ADMIN). Thresholds:
  `event.reason` "Session: 218 over 200 in 120 s".

## Cases

From `tests/pack_cases/jt-sharetech.json`; `location` is a syslog sender address (192.0.2.1). Extra
5.x cases: a login from 127/8 (no finding), an IPv6 public login (100580), an error-response
signature and a lower-case compromise set with a duplicate key (none / 100528, the 4.x precedence),
an internal intrusion set with a CVE (100527 before 100524), VPN events in other letter cases, and a
WAF category without its own rule (100530).

## Open questions

- Double indexing: the syslog line is probably also decoded by the standard space (generic syslog);
  not measured.
- Detector size: 35 rules, under the default `max_rules_per_detector` (50). No detector was created.
- `{{...}}` placeholders of a field the record does not carry (for example `{{destination.address}}`
  on a numeric-host WAF record without cs4) render empty or as written; not checked on a real finding.
- The CEF layout was measured on one NU-8700C, firmware 9.0.3 (as for 4.x).
