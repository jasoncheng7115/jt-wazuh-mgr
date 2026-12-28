# jt-ioc on Wazuh 5.x (beta) - porting notes

Source: jt-ioc 1.5.1 (4.x). Tested on the 5.0.0 GA test machine with
`tools/pack5_dev.py all jt-ioc`: **76/76 cases pass** (all 64 cases of
`tests/pack_cases/jt-ioc.json`, including the 12 Windows ones, plus 12 added for 5.x: sharding and
the 5.x updater's health lines).
5.x support is beta until it has run against real 5.0 agents.

## Design: lookups in the decoders, sharded KVDBs with the tier in the value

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
- `decoder/jt-ioc-lookup/0` (child of all five shape decoders): looks up to five address slots up
  (the address, then its /24 and /16 prefix keys ending in a dot, the 4.x `address_match_key` key
  format) in the shard that holds the address's first octet (below).
- `decoder/jt-ioc-match/0` (child of the lookup decoder): grades each slot, classifies the event by
  the 4.x rule that would have fired and writes tags `jt-ioc.<class>`, `jt-ioc.high` | `jt-ioc.listed`,
  `jt-ioc.field.<4.x field>` plus `threat.indicator.ip / .type / .provider`, `threat.feed.name: jt-ioc`,
  `related.ip`. **An event with no listed address is discarded in this space** (the standard space
  keeps its copy), so this integration indexes only threat-list hits and updater health, not every
  login, flow and web request a second time.

### KVDBs (18)

- **`jt-ioc-threat-ip-00` ... `-15`**: the list, split by first octet. A KVDB is refused above
  100,000 bytes and has no prefix lookup, and `kvdb_lookup` takes a literal KVDB name, so the lookup
  decoder has one block per shard and slot (80 blocks, 21.7 KB of the 50,000-byte decoder limit).
  Value: the tier and one letter per feed, `hbc` = high, blocklist_de + cins (`h` high = two
  independent providers or a curated list; `l` listed = everything else; Tor exits are never high on
  their own). This replaces both 4.x lists (4.x `address_match_key_value` is inverted,
  wazuh/wazuh#8269, so the tier needed a second list there). Key `jt-ioc-shard`: the shard number.
- **`jt-ioc-threat-ip-shards`**: first octet -> shard (`"185." -> "07"`). The updater packs the
  octets into the shards by size, so the map changes with the lists; the lookup decoder reads it
  first and only consults that shard. Also `jt-ioc-refreshed` (UTC time of the refresh, read back for
  906091) and `jt-ioc-coverage` (how many keys fit).
- **`jt-ioc-feeds`**: the letters back to names (`"bc" -> "blocklist_de,cins"`) for
  `threat.indicator.provider`.

IPv4-mapped addresses (`::ffff:a.b.c.d`) are reduced to IPv4 in the decoders, so the 4.x duplicate
`::ffff:` keys are gone; /8 prefix keys are not looked up or written (a feed would have to list a
whole /8; none does, Spamhaus DROP's largest is a /12, which becomes /16 keys). `in_cidr` was not
used: it takes literal networks only (IPv4), not a KVDB.

**The shipped KVDBs are a sample**: keys in the RFC 5737 documentation ranges and the RFC 2544
benchmarking range (198.51.100.10 / .20 / .30, the /24 key 203.0.113., the /16 key 198.18.), the same
as the 4.x sandbox lists plus the sharding cases, mapped to shards 00 and 01; shard 02 holds a key of
octet 198 on purpose (the map sends 198 to 00, so it must never match). They never occur in real
traffic. Real content comes from the updater (below).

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

## The 5.x updater (`scripts/update-threat-ip-list.py`, declared in `manager.yml`)

The same script, with a 5.x branch (`main_v5`) when `--wazuh-path` holds
`bin/wazuh-manager-analysisd`; the 4.x path is unchanged (tests/test_ioc_pack.py).

- Collection, scoring and guards stay as on 4.x: same feeds and settings (`etc/jt-packs/jt-ioc.conf`),
  MISP warninglist scanner removal, exclusions, reserved ranges, a failed feed keeps its previous copy,
  the half / triple size guard (against the full list size of the last run, kept in the state file as
  `v5_keys`), never an empty list. Cache and state in `<wazuh>/etc/jt-packs/ioc-cache/` as on 4.x.
- Output: `<wazuh>/var/jt-ioc/kvdbs/<KVDB name>.json` (18 files, each a full KVDB resource in the shape
  of `v5/kvdbs/*.yml`, written atomically: temp file + rename, mode 640), **for jt-wazuh-mgr to
  upload**: the manager's own indexer account can read the Content Manager's index but cannot write it.
  The script never uploads and never reloads anything.
- **What fits (measured).** Every resource stays under 95,000 bytes (the indexer refuses a body above
  100,000; the margin covers the upload request around the resource). A key with its compact value
  costs about 24 bytes, so a shard holds about **4,000 keys** and the 16 shards about **63,000**. A
  near-full shard (4,045 keys, 94,995 bytes, built by `v5_build`) was accepted by the 5.0 GA Content
  Manager and the lookups found a high key at the end of it and a listed key at the start
  (2026-12-21). With object values (`{tier, feeds}`, the first design) a shard held only about 1,700.
- **What is kept.** Keys are ranked: all high-confidence keys first, then listed-only keys by feed
  (Tor exits, ET compromised, blocklist.de, CINS, DShield, matthewroberts, IPsum, blocklist.net.ua last:
  mostly month-old bans), more feeds before fewer, networks before single addresses. The selection
  fills about 98 % of the shards in rank order, octets are packed largest first into the emptiest
  shard, and a shard that still overflows leaves out its lowest-ranked keys.
  Coverage against the last 4.x numbers (1.5 list: 106,251 keys without `::ffff:`, 19,619 high):
  **every high-confidence key and about 60 % of all keys** (a synthetic list of that size and tier mix
  kept 63,471 of 105,595, all 19,597 high). What is left out is the tail of blocklist.net.ua and CINS
  single-feed addresses, which 4.x graded the lowest (906050-style findings for a login from them are
  lost; high-tier findings are not). If high-confidence keys ever do not fit, the updater says so
  (`jt-ioc: ERROR feed: kvdb capacity: ...`, 906092) and writes the rest. `jt-ioc-coverage` in the map
  KVDB holds the numbers of the last run.
- Health through `jt5.emit('jt-ioc', 'jt-ioc: ERROR <kind>: ...')` (agent 000, queue 1), taken by
  `decoder/jt-ioc-update/0` as on 4.x: `failed` -> 906090, `stale` -> 906091, `feed` -> 906092,
  `refused` -> 906093. **Stale** compares `jt-ioc-refreshed` in the KVDB **the indexer holds** (custom
  space, `wazuh-threatintel-kvdbs-a`) with `stale_hours`; before any upload, the time the updater first
  wrote its files counts, so "written but never uploaded" is reported too; at most once every 6 hours.
  The exact lines the 5.x updater emits are cases.
- Master only (the KVDBs are cluster wide): a worker exits quietly; `--reload-if-stale` (the 4.x
  worker cron) is a no-op on 5.x. `--dry-run` builds and logs sizes, writes and emits nothing.
- Unit tests: `tests/test_pack5_ioc.py` (offline: fake jt5, fake downloads, fake indexer answers in the
  GA shape; also checks that the lookup decoder has one block per shard and slot, stays under 50,000
  bytes, and that every KVDB a decoder reads is shipped).
- Live check on CT 207 (2026-12-21), script and jt5.py copied into the manager container, run with
  `/var/wazuh-manager/framework/python/bin/python3 ... --wazuh-path /var/wazuh-manager`:
  - `--skip-download` with small made-up feed files in `ioc-cache/` (that python has no CA store, so
    no download was tried): 8 keys (5 high, a /23 and a /15 of Spamhaus DROP as /24 and /16 keys), the
    18 KVDB files written, the map and the feed names as expected.
  - every feed off: `jt-ioc: ERROR failed: no feed has a usable copy; the KVDB files are unchanged`
    handed to the engine (ingest socket 200); state set to "written 61 h ago": the stale line emitted;
    the manager's own indexer account read `wazuh-threatintel-kvdbs-a` (27 KVDBs in the custom
    space). Both lines are cases. `--reload-if-stale`: no-op. Everything removed afterwards (also
    `/var/wazuh-manager/etc/`, which a 5.0 manager does not have until jt-wazuh-mgr creates it).
  - Not run live: the upload (jt-wazuh-mgr's job) and a download from the real feeds.

## Open questions

- **Uploading the refreshed lists** (jt-wazuh-mgr 1.64.0): the 5.x Rule packs page shows "Upload lists" when
  `var/jt-ioc/kvdbs/*.json` on this manager is newer than its last upload; it checks each file (a KVDB of
  this pack, at most 100,000 bytes), updates those KVDBs in the draft space with the indexer
  administrator's account and promotes **only those KVDBs** (draft -> test -> custom), so no other
  pending draft work is published with them (verified on the GA test box 2026-12-22 with jt-ioc: an
  address added to shard 02 matched after the upload). Upload all files of one run together (the shard map and the shards must match).
- KVDB count: with the 18 KVDBs of this pack, all packs together have 44 KVDBs, under the default
  `plugins.content_manager.max_kvdbs` of 100 in the draft space. More shards would need a bigger lookup
  decoder (one block of about 270 bytes per shard and slot; 32 shards would reach about 43 KB of 50 KB).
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

## Logins of other packs (added in 1.69.0 of jt-wazuh-mgr)

The gap described under "Not ported" is closed by the manager script `packs5-base/scripts/jt-first-seen.py`
(master, every five minutes): it reads the successful logins (`event.category` authentication,
`event.outcome` success) from public addresses that any integration decoded, and hands each account and
address once a day to `decoder/jt-ioc-logins/0`, which looks the address up in the same KVDBs. Listed:
906050 / 906052. Not listed: the event is dropped and nothing is stored. 4.x reported every login; here a
listed address is reported once a day per account.
