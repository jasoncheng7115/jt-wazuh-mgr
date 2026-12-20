# jt-ioc on Wazuh 5.x (beta) - porting notes

Source: jt-ioc 1.5.1 (4.x). Tested on the 5.0.0 GA test machine with
`tools/pack5_dev.py all jt-ioc`: **69/69 cases pass** (all 64 cases of
`tests/pack_cases/jt-ioc.json`, including the 12 Windows ones, plus 5 added for 5.x).
5.x support is beta until it has run against real 5.0 agents.

## Design: lookups in the decoders, one KVDB with the tier in its value

4.x hung CDB lookups under other rule chains (sshd, Sysmon, Suricata, web access logs, generic
JSON under rule 1). A 5.x Sigma rule cannot look anything up and cannot see another space's
decoding, so this integration decodes the address-bearing shapes itself:

- `decoder/jt-ioc-update/0` (jt-core): the updater's own failures (location `jt-ioc` only).
- `decoder/jt-ioc-sshd/0` (jt-syslog): `sshd` / `sshd-session` "Accepted ... for U from A port P".
- `decoder/jt-ioc-suricata/0` (jt-core): eve.json flow / netflow (server = dest_ip) and http / tls
  sessions; alerts and other record types are discarded here.
- `decoder/jt-ioc-json/0` (jt-core): JSON with the 4.x field names (top level or in `data`), not
  Suricata (timestamp + event_type).
- `decoder/jt-ioc-access/0` (jt-core): combined / common format access log lines.
- `decoder/jt-ioc-windows/0` (jt-core): the event XML a 5.x agent sends (same check as the standard
  `decoder/windows-event/0`, `parse_xml(..., windows)`): Sysmon event 3 and Security 4624.
- `decoder/jt-ioc-match/0` (child of all five shape decoders): looks up to five address slots up
  (address, then /24, /16, /8 prefix keys ending in a dot, the 4.x `address_match_key` key format),
  classifies the event by the 4.x rule that would have fired and writes tags `jt-ioc.<class>`,
  `jt-ioc.high` | `jt-ioc.listed`, `jt-ioc.field.<4.x field>` plus `threat.indicator.ip / .type /
  .provider`, `threat.feed.name: jt-ioc`, `related.ip`. **An event with no listed address is
  discarded in this space** (the standard space keeps its copy), so this integration indexes only
  threat-list hits and updater health, not every login, flow and web request a second time.

KVDB **`jt-ioc-threat-ip`** replaces both 4.x lists. The value is `{tier: high|listed, feeds: ...}`:
`kvdb_lookup` returns the object and `$x.tier == 'high'` works, so the tier no longer needs a list of
its own (4.x `address_match_key_value` is inverted, wazuh/wazuh#8269). IPv4-mapped addresses
(`::ffff:a.b.c.d`) are reduced to IPv4 in the decoders, so the 4.x duplicate `::ffff:` keys are gone.
`in_cidr` was not used: it takes literal networks only (IPv4), not a KVDB.

**The shipped KVDB is a sample**: four keys in the RFC 5737 documentation ranges (198.51.100.10 /
.20 / .30 and the prefix 203.0.113.), the same as the 4.x sandbox lists, so the cases run. They never
occur in real traffic. Real content comes from an updater (below).

## The 5.0 GA IoC enrichment (investigated read-only on the test machine, 2026-12-18)

- The indexer holds the CTI indicators in `wazuh-threatintel-enrichments-a` (697,162 documents):
  url_domain 514,372, url_full 105,569, hash_sha256 38,099, **connection 23,968**, hash_md5 9,386,
  hash_sha1 5,767. Providers: circl-osint, cert-polska, threat-fox, tweet-feed, infoblox, phish-tank,
  emerging-threats-open, cisco-talos, eset-malware-ioc, loldrivers, wazuh.
- `connection` indicators are `ip:port` (e.g. a botnet C2 at `x.x.x.x:443`), 23,965 of them from
  ThreatFox. **There is no plain-IP reputation type**: none of jt-ioc's sources (blocklist.de, CINS,
  blocklist.net.ua, ET compromised, Spamhaus DROP, Tor exits) is in it; ThreatFox is jt-ioc's
  optional feed, and only its C2 endpoints are there.
- A policy turns enrichment on by type: the standard policy has
  `enrichments: [geo, connection, url_full, url_domain, hash_md5, hash_sha1, hash_sha256]`; our
  jt-wazuh-mgr policy (as `pack5_dev.py` writes it) has `[]`. The engine writes
  `wazuh.threat.enrichments.*`, and standard rules of product `wazuh-ioc` already raise findings on
  `wazuh.threat.enrichments.indicator.type` (connection: medium; hashes, urls: high).
- Nothing lets a customer add indicators: the Content Manager has no handler for an IoC resource
  (GET `/_plugins/_content_manager/ioc|iocs|enrichments`: no handler), the feed is synced from the
  CTI service, and the official migration tool says the same ("Customers cannot add entries to the
  5.x IoC feeds").
- Decision: the enrichment complements jt-ioc (C2 endpoints by ip:port, domains, hashes) but cannot
  carry jt-ioc's lists or its two-tier grading, so jt-ioc stays a KVDB lookup. Turning `connection`
  on in the jt-wazuh-mgr policy would add the ThreatFox C2 matches for events of this space; not done
  here (the tool's policy has no enrichments, and the standard space already does it for its copy).
- Not verified: the standard-space logtest did not decode a Suricata flow at all (the event stayed
  `wazuh-core`), so the enrichment itself was not seen live in logtest.

## Rules (28)

One Sigma rule per 4.x rule of level 3 or more, selecting on the classification tags (one finding
per event, the high-confidence child replacing its parent as in 4.x):
906050 / 906052 (SSH login, listed / high), 906051 / 906053 (Windows 4624), 906061 (JSON source,
high), 906011 / 906071 (JSON destination), 906021 / 906027 (JSON ip), 906023 (web request),
906044 / 906045 (accepted web write), 906038 / 906039 (combined log accepted write), 906032 / 906033
(Sysmon outbound TCP), 906034 (Sysmon inbound, high), 906035 (Sysmon DNS), 906037 (Sysmon UDP, high),
906054 / 906055 (Suricata TCP flow), 906057 (Suricata UDP flow, high), 906058 / 906059 (Suricata
HTTP / TLS session), 906090-906093 (updater health, by `event.action`).
Levels: 4.x 3 -> informational, 4-5 -> low, 6-8 -> medium, 10-12 -> high, 13-14 -> critical.

**Merged** (the same lookup on another field name; the decoder normalises the field, the name is
kept in the tag `jt-ioc.field.<name>`): 906012-906019 into 906011, 906072-906079 into 906071,
906062-906069 into 906061, 906022 into 906021, 906028 into 906027, 906024-906026 into 906023,
906046 into 906045. This keeps the pack at 28 rules (the draft space allows 200 rules for all packs
together, a detector 50). Cases that expected a merged id say so in their note (906063, 906073,
906017, 906046).

## Monitor

`monitors/jt-ioc.yml`: **906043** (thirty refused web requests in ten minutes from one listed
address), over events with tag `jt-ioc.web-refused`, grouped by `threat.indicator.ip` (remote_addr
when listed, else client_ip), so it also replaces 906042. `ignore="1800"` has no equivalent. Not
created or dry-run on the test machine (`monitors` is outside this brief).

## Not ported, and why

- **Level 2 rules** 906001-906009, 906031, 906036, 906040, 906041, 906056: their events are kept in
  this integration (tagged `jt-ioc.source`, `sysmon-in`, `sysmon-out-udp`, `web-refused`,
  `web-static`, `suricata-flow-udp`) without a finding; the 4.x cases expect no 5.x rule.
- **Logins of other packs (1.5.1: every `authentication_success` / `jt_auth_success` rule).** An
  event is decoded by one decoder branch only; this integration cannot look at an event another
  integration (standard system-auth, jt-pbs, jt-synology, ...) decoded. Covered here: sshd and
  Windows 4624. To restore the rest, each pack's login decoder would need the same lookup (a copy of
  the slot `_tmp.ioc_src` plus the match block), or the engine would need a post-decoding stage for a
  whole policy (a policy has `filters`; whether a filter can call `kvdb_lookup` and write fields was
  not tested, `pack5_dev.py` sends `filters: []`).
- **Generic events from other decoders with a `srcip` / `dstip`** (4.x rules under rule 1 saw any
  decoded event no other chain took): only JSON records are read here.
- **First listed field**: per field group (source, destination, ip, web) 4.x took the first field
  whose lookup matched; here the first field present is looked up. Differs only when one record
  holds two fields of the same group with different addresses.
- **Native IPv6**: not listed in 4.x either.

## Cases

From `tests/pack_cases/jt-ioc.json`. `location` null became `/var/log/auth.log` (sshd) or
`/var/log/app/events.json` (JSON). 4.x near misses that end at a built-in rule (5715, 5760, 31101,
86601, 1002) expect no jt-ioc finding. Repeated cases (50 private logins, 30 / 29 refusals) are one
event here; the refusal count is the monitor's job. The **Windows cases** (Sysmon 3, 4624), which
4.x logtest could not replay, are replayed here as the event XML a 5.x agent sends, built from the
4.x case data the way `tools/pack_sandbox.py` builds it (not yet compared with a real 5.0 agent's
event). Added for 5.x: nested `data.dstip`, source and destination both listed (destination wins), a
source on one feed (indexed, no finding), another address inside the /24 prefix key, and
`sshd-session` (OpenSSH 9.8+). Several cases also check fields (`tags`, `threat.indicator.*`,
`source.ip`, `user.name`, ...), and the near miss checks that nothing of this pack is written.

## A 5.x updater (design; the 4.x `update-threat-ip-list.py` stays 4.x for now)

- Collection, scoring and guards stay as in 4.x (same feeds and terms, MISP warninglist scanner
  removal, exclusions, reserved ranges, the half / triple size guard, never an empty list, a failed
  feed keeps its previous copy). Output becomes KVDB content `{key: {tier, feeds}}` instead of two
  CDB files; no `::ffff:` keys.
- **Size limit, measured on GA: a KVDB document above 100,000 bytes is refused** (HTTP 413, "Request
  body exceeds maximum allowed document size of 100000 bytes"); no cluster setting for it was found.
  With object values a key costs about 59 bytes (measured: 2,600 keys = 152,684 bytes, so about
  1,700 keys per KVDB); with a compact string value (`h:spamhaus_drop` / `l:blocklist_de`) about 35
  (about 2,800). The 1.5 list (106,251 keys, 19,619 high) would need 38 to 63 KVDBs, against 100
  KVDBs per space for every pack together. So
  the updater must shard and/or shrink:
  - shard by first octet into a fixed set (for example 16 KVDBs `jt-ioc-threat-ip-00` ... `-15`, each
    holding a range of first octets, sized from the real distribution); the match decoder then guards
    each lookup with a regex on the first octet. Fixed names, because `kvdb_lookup` takes a literal
    KVDB name;
  - and/or keep only what grades: the high tier (19,619 keys, about 7 KVDBs) plus the listed tier for
    the sources that produce findings (logins, outbound, accepted writes); the single-feed tier is
    mostly scanners that 4.x already records at level 2.
- **Writing**: through the indexer's Content Manager API (`PUT /_plugins/_content_manager/kvdbs/<id>`
  in the draft space, then promote draft -> test -> custom). Promotion moves every pending change of
  the space, not only the KVDBs, so an unattended updater would also publish someone's unfinished
  draft: open question (a KVDB-only promotion, or a dedicated space, would be needed).
- **Credentials**: an indexer account that may write the Content Manager, kept root 600 on the
  manager; the 4.x updater needed none.
- **Health**: on 4.x the updater writes `1:jt-ioc:<line>` to the analysisd queue. On 5.x the
  manager layout is `/var/wazuh-manager/`; whether a local process can still inject an event with a
  chosen location (so `decoder/jt-ioc-update/0` takes it) was not tested. Until then the updater
  could log through syslog with a fixed program name, and the update decoder would take that shape.
- **Freshness** (906091): the KVDB has no timestamp of its own; the updater could write a heartbeat
  key (`jt-ioc-refreshed: <epoch>`), and a scheduled check compare it with now.

## Open questions

- **Decoder order in a combined policy.** `jt-ioc-json` (any JSON with one of 24 address field
  names) and `jt-ioc-access` (any combined-format line) are broad. With all jt- packs in one policy
  an event goes to the first accepting child of jt-core; if jt-ioc's decoder is tried first it takes
  an event another pack should decode (and discards it when no address is listed). How the engine
  orders siblings from different integrations (policy order?) is not known; jt-ioc should come last.
- The policy-level enrichment `connection` for this space (see above).
- Real 5.0 agent events for Sysmon 3 and 4624 (the cases use XML built from the 4.x case data).
- The detector for this integration indexes `wazuh-events-v5-security` (category security), 28
  rules: within the 50-rule default.

## Installed next to other packs (2026-12-20, all 26 v5 packs on 5.0.0 GA)

The engine tries the decoders of a policy in the order of its integrations, and one decoder takes a
line. jt-ioc decodes broad shapes (every web access line, sshd line and JSON record) to look the
addresses up, so placed early it took lines that jt-web, jt-pmg, jt-ucs and jt-vc-portal need.
jt-wazuh-mgr's installer therefore always puts jt-ioc (and jt-docker) at the end of the policy.

The consequence: a line that a product pack decodes is not looked up against the threat lists here.
jt-ioc covers what no other installed pack takes. 4.x had no such limit (rules, not decoders, did the
lookup). Doing the lookup inside each product pack's decoder would lift it; not done in this beta.
The Suricata decoder takes only flow, netflow, http and tls records, so alerts stay for jt-opnsense.
