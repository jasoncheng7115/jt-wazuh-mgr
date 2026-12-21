# jt-rustdesk on Wazuh 5.x (beta): porting notes

Ported from jt-rustdesk 1.1.1 (4.x) and tested on the shared 5.0.0 GA test machine with
`tools/pack5_dev.py all jt-rustdesk`: **31 cases, 0 failed** (30 derived from
`tests/pack_cases/jt-rustdesk.json`, one 5.x-only case for a GeoIP-known foreign address).
5.x support is beta.

## What was ported

- **Decoder** `decoder/jt-rustdesk/0` (integration `jt-rustdesk`, category `applications`), a child of
  the shared root `decoder/jt-core/0`: hbbs.log / hbbr.log are read as they are (no syslog header).
  The check is the 4.x prematch (timestamp, level, RustDesk's own source paths), so another program
  with the same line shape (`src/app.rs`) is not taken. Every pattern is anchored at the start of the
  message, so the injection cases (relay-failure text or a second `update_pk` inside the client's UUID,
  a forged ` jt_host=` inside the key bytes) behave as in 4.x. RE2 has no lookahead: the 4.x
  `(?!::ffff:)` IPv4 / IPv6 split became "strip an optional `::ffff:`, then `is_ipv4` / `is_ipv6`".
- **Rules** (9 Sigma rules, `rules/jt-rustdesk.yml`): 133603, 133604, 133607, 133608, 133610, 133611,
  133612, 133613, 133615. Where a 4.x sibling or child won, the others exclude that case (133613 leaves
  out "Failed to generate new id" = 4.x child 133614, and the classified actions; 133615 leaves out
  warnings another rule describes).
- **Monitors** (`monitors/jt-rustdesk.yml`): 133602 (30 relayed sessions in 10 min, counts **events**
  with `event.action: relay-session-started`, because the base 133601 is level 2 and has no finding),
  133605 (10 findings of 133604 per source address in 10 min), 133609 (5 findings of 133608 in 15 min).
  4.x counted 133602 and 133609 without a `same_*` option (everything the manager saw); the monitors
  group by `wazuh.agent.name` (the RustDesk server), the same with one server.
- The agent side (`packs/jt-rustdesk/agent/`: group `rustdesk`, the rsyslog relay that appends
  ` jt_host=<name>`, the names script) is unchanged; the relay's host name is decoded into `source.domain`.

## The home-country check on 5.x (decision)

4.x looked the client address up in the CDB list `jt-rustdesk-home` (9,027 octet-prefix keys such as
`1.34.:home`, built daily by the manager script `jt-rustdesk-geo.py` from APNIC's delegated
statistics). That cannot be carried over: 5.x KVDBs have no prefix / CIDR keys and a 100 KB default
limit, and the official migration tool's attempt (one `in_cidr` per key) produced decoders of about
345 KB (limit 50 KB). Collapsing the list gives 727 CIDR blocks, still too many to maintain by hand
in a decoder or a Sigma rule.

**Used instead: the engine's GeoIP lookup.** The 5.0 engine has the decoder helpers `geoip()` and
`asn()` (the standard decoders use them, and the 5.0 GA manager ships GeoLite2 City / ASN data). The
decoder writes `source.geo` and `source.as` for a public client address (`is_public_ip`), and the
rules compare `source.geo.country_iso_code` with a list (`[TW]`, the 4.x default):

- 133607: public IPv4, country in the list -> informational (4.x level 3).
- 133608: public IPv4, country not in the list **or unknown to the database** -> medium (4.x level 7),
  as an address outside the 4.x list was. The documentation ranges of the 4.x cases (198.51.100.x,
  203.0.113.x) are unknown to GeoIP, so they still give 133608; the extra case 8.8.8.8 (US) shows a
  known foreign country.
- Verified in logtest: the helper works in the jt-wazuh-mgr space although its policy has no
  `enrichments` (1.34.20.30 / 1.34.10.20 -> TW, 8.8.8.8 -> US).
- To change the home countries, edit the selection `home` in **both** 133607 and 133608 (ISO codes,
  upper case; Sigma matching is case sensitive). There is no site file for it on 5.x.
- Difference from 4.x: GeoLite2 places an address by where it is used, APNIC by where it is
  registered; for a few ranges (mobile carriers' roaming, cloud providers) the answer can differ.
- If the GeoIP data were missing on a manager, `source.geo` stays absent and every public
  registration becomes 133608 (noisy, but not silent).

## The manager script `jt-rustdesk-geo.py` on 5.x: not needed (decision 2026-12-21)

- On 4.x it builds the CDB list `jt-rustdesk-home` from APNIC's delegated statistics. On 5.x the decoder
  places the client address with the engine's own `geoip()` (above), so there is nothing to build: no
  CDB lists exist, and a KVDB could not hold the list anyway (727 CIDR blocks, no prefix lookup).
- Therefore **no `v5/manager.yml`**: jt-wazuh-mgr does not install the script on 5.x and writes no cron
  line for it.
- Run there anyway (by hand or a copied cron line, `--wazuh-path /var/wazuh-manager`), it logs
  "Wazuh 5.x manager: nothing to do" and exits 0: no download, no files (the 4.x path is unchanged;
  `tests/test_pack5_rustdesk.py`).
- What the site set in `etc/jt-packs/jt-rustdesk.conf` (`countries = ...`) does not carry over: on 5.x
  the home countries are the selection `home` in Sigma rules 133607 and 133608 (see above).

## Not ported, and why

- Level 0-2 rules: 133600 (base), 133601 (relayed session, counted by monitor 133602), 133606
  (registration from an internal address), 133614 (harmless "Failed to generate new id"). On 5.x
  every decoded event is indexed anyway.
- The CDB list `jt-rustdesk-home`, the manager script `jt-rustdesk-geo.py` and its status rules
  133690-133693 (list failing / stale / recovered): not needed with GeoIP. The three geo status cases
  of the 4.x case file are left out.
- The frequency rules are monitors (above), not rules. Cases with `repeat` became one event with
  `monitor` naming the monitor. The monitors were **not** created on the test machine (the brief
  forbids `monitors` on the shared custom space); their bodies were built with `lib/pack5.py
  monitor_body` without error, but never dry-run.
- `no_full_log`: 5.x keeps `event.original` on every event.
- No login tags: the 4.x pack puts no rule in jt_auth_success / jt_auth_failure / jt_auth_lockout
  (the relay key check has no account), so there are no `jt.auth.*` tags.
- Dashboards (`dashboards/*.ndjson`, over `wazuh-alerts-*`): 5.0 has no wazuh-alerts index.

## WCS field choices

- `event.action`: relay-session-started, relay-auth-failed, client-registered, client-address-changed,
  service-started, service-stopped, id-generation-failed. `event.module: rustdesk`,
  `event.dataset: rustdesk.server`.
- `log.level` (lower case), `log.origin.file.name` / `.line` (4.x `rustdesk.level`, `rustdesk.src`).
- `service.name`: hbbr (src/relay_server.rs) or hbbs (src/rendezvous_server.rs, src/peer.rs);
  absent for the shared files (common.rs, libs/hbb_common).
- `device.id`: the client's RustDesk ID (4.x `rustdesk.id`).
- `source.ip` / `.address` / `.port`: the client, `::ffff:` removed; for "IP change" the new address.
  A real IPv6 address also goes to `source.ip` (4.x `rustdesk.ip6`); `network.type` (ipv4 / ipv6) keeps
  the 4.x split (133607 / 133608 for IPv4, 133610 for IPv6).
- `source.geo.*`, `source.as.*`: GeoIP / ASN of a public client address.
- `source.domain`: the host name appended by the pack's relay (4.x `rustdesk.hostname`).
- `event.reason`: why the relay refused a client; `error.message`: the text of an ERROR line.

## Open questions

- IPv6: 4.x could not place IPv6 in a country (the list was IPv4 only), so 133610 stays a plain
  informational record. GeoIP covers IPv6 too; judging IPv6 registrations by country (and IPv6
  internal ranges) would be an improvement, not done to keep the 4.x behaviour.
- Monitors are untested live (see above).
- The 5.0 agent sending these files was not tried (logtest with location and queue 1 only); the
  4.x agent.conf is unchanged.
