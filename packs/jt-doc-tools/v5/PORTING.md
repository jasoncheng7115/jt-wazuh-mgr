# jt-doc-tools on Wazuh 5.x (beta): porting notes

Written together with the 4.x pack jt-doc-tools 1.1 (rules 134400-134499) and tested on the shared Wazuh 5.0.0
test machine with `tools/pack5_dev.py all jt-doc-tools` (logtest, test space): **269 of 269 cases pass**. They are
the single-line, file integrity (each in the shape of a 4.x and of a 5.x agent) and sequence cases of
`tests/pack_cases/jt-doc-tools.json`; a sequence is tested on its last line (the count itself is a monitor). A few
cases are added for 5.x. 5.x support is beta.

Count: 86 rules on 4.x; **62 Sigma rules** and **13 monitors**. Not ported: the four level 0 bases
(134400-134403) and the level 2 rules 134460, 134462, 134480, 134484, 134486, 134488 and 134496, whose events the monitors count. No list, so no KVDB.

## Decoder (integration `jt-doc-tools`, category applications)

`decoder/jt-doc-tools/0` has two parents, because the same record arrives in several forms:

- under `decoder/jt-syslog/0`: `... docs01 jtdt: {...}`, the file written by the rsyslog receiver of the setup steps
  (program name jtdt);
- under `decoder/jt-core/0`: the whole RFC 5424 line with or without the relay's own time and host in front, and
  the JSON body alone, with or without a header. The JSON form names no product, so it is taken only when the
  line starts with the product's five keys in their order (user, ip, event, target, details).

The body is parsed with `parse_json` and every value is read from its own key. A user name or a file name that
contains `"ip":"..."` or `"event":"..."` changes nothing (cases included). A truncated body gets no class.

Every event gets one class, a tag `jt-doc-tools.<class>`, in the order of the 4.x rules (higher levels first).
Each Sigma rule selects one class, so an event gives at most one finding. `event.action` keeps the product's
event name. The fields are listed at the top of the decoder file.

- `source.address` is the product's `ip` as written. `source.ip` is set only when it is an address, without
  `::ffff:` and without IPv6 loopback. The product takes the address from X-Forwarded-For without checking who
  sent the header; do not build an active response on it.
- `user.name` is the acting account. The event 2fa_success carries the account's number, which goes to
  `user.id`.

Events without a class (logout, attempts during a lock, 2fa_success, normal tool use and downloads, MCP calls,
auditor page views and so on) are stored and give no finding. Nothing is discarded: they are the record of who
processed which file.

## Rules (rules/jt-doc-tools.yml)

Levels: 4.x 2-3 -> informational, 5 -> low, 7-8 -> medium, 10-12 -> high. The level 12 rules are 134430 and 134465.

134404 (login accepted) is level 2 on 4.x and is an informational finding here, because jt-account-guard counts
findings. Login tags: 134404 `jt.auth.success`; 134405, 134406, 134415, 134416 `jt.auth.failure`; 134417, 134418
`jt.auth.lockout`.

134470-134476 read the events of the standard `wazuh-fim` integration, so the detector also reads the
system-activity index. The agent group's agent.conf is the same file on both versions.

## Monitors (monitors/jt-doc-tools.yml)

- 134410, 134456: 10 findings of 134405 / 134455 per `source.address` in 5 minutes.
- 134411: findings of 134405 per `source.address` in 30 minutes, 8 or more for at least 3 accounts. 4.x: 7 of the
  8 for another account than the last.
- 134412: 30 findings of 134405 per `host.hostname` in 5 minutes.
- 134413: events per `source.address` in 30 minutes: 10 failures, 8 failures for 3 accounts, or a locked address,
  and a login after the first of them. 4.x waits for the alert 134410, 134411 or 134418; a monitor cannot read
  another monitor's alerts, so it counts again, over 30 minutes instead of 5. High, as 5.x has no mail level.
- 134452: 5 findings of 134451 per `host.hostname` in 30 minutes.
- 134461: 15 events with status 403 per `source.address` in 5 minutes.
- 134463: 10 events with status 5xx per `host.hostname` in 10 minutes.
- 134485, 134487, 134489: 10 requests without a valid token, for another account's files, or for administration pages
  per `source.address` in 5 minutes; 134490: 20 other refused requests per `source.address` in 5 minutes.
- 134497: 10 failed background jobs per `host.hostname` in 10 minutes.

`host.hostname` is the server that runs jt-doc-tools, also when several of them arrive through one relay.
4.x `ignore=` (134452, 134463) has no equivalent: a monitor repeats while the count stays over the line.
Events without an address (`ip` empty) are in no bucket of the monitors that group by address.

The monitors were not created on the test machine (creating them was outside this test), so their counts and time
windows have not run against data there. Their bodies were built with `lib/pack5.py` without errors.

## Differences from 4.x

- The JSON-only form has a source address here (`source.ip`); on 4.x the built-in json decoder reads it and
  the alerts have no srcip.
- Titles leave out counters and minutes (fail_count, lockout_minutes); they are in `message`.
