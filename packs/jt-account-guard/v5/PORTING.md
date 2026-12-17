# jt-account-guard on Wazuh 5.x (beta) - porting notes

Source: jt-account-guard 1.1 (4.x), 17 rules (132701-132706, 132710-132720), one CDB list
(`jt-account-guard-internal-ignore`). Target: Wazuh 5.0.0 GA test machine.

Score: `tools/pack5_dev.py all jt-account-guard` -> **9/9 cases pass** (the pack has no decoders;
every case is decoded by the standard space and checks the fields the monitors read). The
monitors themselves could not be run end to end (see "Verification").

## Summary

- **Every 4.x rule of this pack is a correlation** (frequency, `if_matched_group`,
  `same_source_ip` / `same_user`, `different_location` / `different_user` / `different_srcip`,
  `global_frequency`). 5.0 rules evaluate one event and keep no state, so the pack has
  **no decoders, no KVDBs and no Sigma rules**: `integration.yml` (empty integration, category
  access-management), **17 Alerting monitors** in `monitors/jt-account-guard.yml`, `cases.json`.
- The monitors need a small **extension of the compact monitor format** of `tools/pack5_dev.py`
  (below). The tool as shipped stops on this file with `KeyError: 'count'` rather than building
  weaker monitors. The patch was not applied (tools/ is outside this port).

## How the cross-service tags appear in 5.0

4.x: the packs put the groups `jt_auth_success`, `jt_auth_failure`, `jt_auth_lockout` on the rule
of each login attempt (one copy per attempt, `srcip` a plain address, `dstuser` the account), and
this pack hangs under them with `if_group` / `if_matched_group`.

5.x convention (for every jt- pack's v5 port):

1. **Sigma tag on the login rule**: `jt.auth.success`, `jt.auth.failure` or `jt.auth.lockout`, on
   the one rule that represents the attempt (the rule that carried the 4.x group). The finding
   carries it in `wazuh.rule.tags` (checked on the GA indexer: a finding holds the rule's tags and
   the whole event). jt-librenms already does this.
2. **Fields on the decoded event**: `source.ip` (plain address), `user.name` (the account as the
   product writes it), and the ECS pair `event.category: authentication` + `event.outcome:
   success|failure` (+ `event.action: authentication-failure | logged-in | account-locked` when it
   fits), which is what the standard 5.0 decoders write (system-auth, windows) and what the stock
   rule set (`normalized-authentication`) reads.
3. "Service" = **location** = `wazuh.agent.name` + `wazuh.protocol.location` (host + log file), as
   the 4.x location `(agent) ip->file`.

Two inputs follow from that:

- **findings** (`wazuh-findings-v5-*`, `wazuh.rule.tags`): the cross-service rules over the jt-
  packs (132701-132706, 132718, 132719). Like 4.x, only what the packs chose to tag counts.
  A finding exists only for a ported rule (4.x level >= 3) and only while that pack's detector
  runs. Public successes (4.x level 5) and failures / lockouts are findings; private successes
  (4.x level 2) are not, which these monitors do not need.
- **events** (`wazuh-events-v5-*`, ECS fields): the rules that 4.x hung on built-in rules
  (5710, 5760, 5503 for sshd / PAM; 60122 for Windows 4625) and 132720. Those logins are decoded
  by the standard integrations and raise no jt- finding; 132720 also needs private successes.

Note for the jt- ports: a failure that gives two findings (two Sigma rules matching one event)
would count twice; the ports already keep one finding per event, the tag goes on that one.

## Monitors (4.x rule -> monitor)

Levels: 4.x 10-12 -> high, 13 -> critical. Windows as in 4.x (10 / 15 / 30 minutes).
4.x counted "the current event plus N earlier ones, each different from the current one"; a
monitor sees all documents of a window at once, so `different_*` becomes "at least two different
values in the window" (a missing field is one more value, as 4.x compares an absent dstuser).

- **132701 / 132702** (spraying, findings `jt.auth.failure`, public `source.ip`, 10 min, per
  address): >= 3 / 6 failures, >= 2 account names, >= 2 locations.
- **132703** (distributed guessing, per `user.name`, 15 min): >= 5 failures from public
  addresses, >= 2 addresses, >= 2 locations. Placeholder names (`""`, `-`, `--`) are excluded.
  Difference: 4.x required only the *current* failure to be public and counted earlier internal
  ones; a window has no "current", so only public failures count (case 12 stays a near miss
  whatever the order; a mix of internal failures and one public failure is not reported).
- **132704** (login after spraying, per address, 30 min, critical): a monitor cannot read another
  monitor's alerts, so it re-checks the spraying in the same bucket: >= 3 failures, >= 2 names,
  >= 2 locations, >= 1 `jt.auth.success`, and the latest success is not older than the first
  failure. The spraying is counted over 30 minutes instead of 10.
- **132705** (lockout, then login of the same account elsewhere, per `user.name`, 15 min):
  >= 1 `jt.auth.lockout` (any address or none), >= 1 success from a public address, success not
  older than the lockout, and over (lockouts + public successes) >= 2 locations and >= 2 addresses
  (a lockout without an address counts as another address, as in 4.x case 19).
- **132706** (lockout of an address, then a login from it, per public address, 15 min): >= 1
  lockout, >= 1 success, success not older than the lockout, >= 2 locations.
- **132710 / 132711** (events, system-auth `authentication-failure`, sshd, message phrase
  "invalid user", internal address): >= 10 / 30 on >= 2 locations, 10 min.
- **132712 / 132713**: same for "Failed password" / "Failed keyboard" / "authentication error"
  without "invalid user" (4.x 5760).
- **132714 / 132715**: same for PAM "authentication failure" with an rhost (4.x 5503).
- **132716 / 132717**: events of the standard `windows` integration, `event.code: '4625'`
  (the stock rule set reads 4625 the same way: `wazuh.integration.name: windows`,
  `event.code: '4625'`), internal `source.ip` (from IpAddress).
- **132718 / 132719**: findings `jt.auth.failure` from internal addresses.
- **132720** (events, critical, 30 min, per internal address): >= 10 ECS authentication failures
  on >= 2 locations, then an ECS authentication success (`event.category: authentication`,
  `event.outcome: success`: sshd Accepted, Windows logons, jt- decoders), success not older than
  the first failure.

4.x `jt-account-guard-internal-ignore` (CDB, address_match_key) -> the anchored list
`internal_ignore` in the monitor file (shipped empty, the 4.x placeholder is not needed): one
place, used by every internal monitor; it takes addresses and CIDR ranges (`source.ip` is an ip
field, `terms` accepts CIDR; checked on the GA indexer).

4.x `ignore=` (one alert per 10 / 15 min): not needed. A bucket-level monitor keeps one active
alert per bucket (address or account) while it keeps matching and does not re-alert every
minute. Pairs (132710 at 10, 132711 at 30, ...) are separate monitors: at 30 both are active
(no 5.x child replaces a parent).

What 5.x does better than 4.x:

- The `if_matched_sid` blind spot is gone: 4.x never saw earlier failures of packs that count
  with `if_matched_sid` (Nextcloud, PBS, Synology, LibreNMS, Odoo, AdGuard: "current event only").
  A monitor counts every tagged finding (case 6 fires in 5.x; it was a documented limitation).
- No double counting by rule-tree path (4.x stored a rule once per parent path).
- One indexer for the whole cluster: 4.x counted Windows (worker) and Linux (master) sources on
  two managers separately.
- IPv6 loopback can be excluded (`::1/128`); in 4.x a negated `::1` matched every IPv4 address.

## Monitor format extension (proposed for tools/pack5_dev.py)

Existing entries keep their meaning. New keys:

- `source`: `findings`, `events`, or a list of both.
- `match` values may be `{phrase: text | [texts]}` (`match_phrase`, any of; `message` is
  `match_only_text`) or `{exists: true|false}`.
- `exclude`: like `match`, but `must_not`; an empty list is skipped.
- `metrics`: `{name: spec}`, each spec one of
  `{count: FILTER}`, `{distinct: FIELD | [FIELDS], where: FILTER}` (cardinality of a painless
  join of the fields, a missing field is `''`), `{first: FILTER}` / `{last: FILTER}` (min / max
  `@timestamp`). FILTER: a match-like dict (keys `not <field>` are `must_not`), `{}` for all,
  or a list of dicts (any of them).
- `condition`: painless over the metric names, used instead of `count` / `distinct`.

Each metric becomes a `filter` sub-aggregation of the composite bucket (with a `cardinality`,
`min` or `max` inside); the trigger is the usual bucket-level condition with one `buckets_path`
per metric (`m_<name>._count` or `m_<name>>v`). Drop-in replacement for `monitor_body`
(needs `import re`; `SEVERITY` as in the tool):

```python
INDEX = {'findings': 'wazuh-findings-v5-*', 'events': 'wazuh-events-v5-*'}


def _clause(field, val):
    if isinstance(val, dict) and 'phrase' in val:
        ph = val['phrase'] if isinstance(val['phrase'], list) else [val['phrase']]
        return {'bool': {'should': [{'match_phrase': {field: p}} for p in ph], 'minimum_should_match': 1}}
    if isinstance(val, dict) and 'exists' in val:
        q = {'exists': {'field': field}}
        return q if val['exists'] else {'bool': {'must_not': [q]}}
    return {'terms': {field: val}} if isinstance(val, list) else {'term': {field: val}}


def _filter(spec):
    """match-like dict (or list of them: any) -> query"""
    if isinstance(spec, list):
        return {'bool': {'should': [_filter(s) for s in spec], 'minimum_should_match': 1}}
    must, must_not = [], []
    for k, v in (spec or {}).items():
        if k.startswith('not '):
            must_not.append(_clause(k[4:], v))
        else:
            must.append(_clause(k, v))
    if not must and not must_not:
        return {'match_all': {}}
    return {'bool': {'filter': must, 'must_not': must_not}}


def _combo_script(fields):
    fields = fields if isinstance(fields, list) else [fields]
    parts = ["(doc.containsKey('%s') && doc['%s'].size() > 0 ? doc['%s'].value.toString() : '')" % (f, f, f)
             for f in fields]
    return {'source': " + '|' + ".join(parts), 'lang': 'painless'}


def _metric(name, spec):
    """-> (aggregation name, aggregation body, buckets_path)"""
    agg = 'm_' + name
    if 'count' in spec:
        return agg, {'filter': _filter(spec['count'])}, agg + '._count'
    if 'distinct' in spec:
        return agg, {'filter': _filter(spec.get('where', {})),
                     'aggs': {'v': {'cardinality': {'script': _combo_script(spec['distinct'])}}}}, agg + '>v'
    for kind, fn in (('first', 'min'), ('last', 'max')):
        if kind in spec:
            return agg, {'filter': _filter(spec[kind]), 'aggs': {'v': {fn: {'field': '@timestamp'}}}}, agg + '>v'
    raise ValueError('metric %s: unknown spec %r' % (name, spec))


def monitor_body(pack, m):
    """One monitors/*.yml entry -> an Alerting bucket-level monitor (format of pack5_dev.py, extended)."""
    src = m['source'] if isinstance(m['source'], list) else [m['source']]
    indices = [INDEX[s] for s in src]
    filters = [_clause(f, v) for f, v in m['match'].items()]
    filters.append({'range': {'@timestamp': {'gte': '{{period_end}}||-%s' % m['window'], 'lte': '{{period_end}}',
                                             'format': 'epoch_millis'}}})
    must_not = [_clause(f, v) for f, v in (m.get('exclude') or {}).items() if v != []]
    sources = [{f.replace('.', '_'): {'terms': {'field': f}}} for f in m['group_by']]
    comp = {'composite': {'size': 1000, 'sources': sources}}
    if 'metrics' in m:
        comp['aggregations'], path = {}, {}
        for name, spec in m['metrics'].items():
            agg, body, p = _metric(name, spec)
            comp['aggregations'][agg] = body
            path[name] = p
        script = re.sub(r'\b(%s)\b' % '|'.join(map(re.escape, m['metrics'])), r'params.\1', m['condition'])
        what = m['condition']
    elif 'distinct' in m:
        comp['aggregations'] = {'distinct': {'cardinality': {'field': m['distinct']['field']}}}
        path, script = {'distinct': 'distinct'}, 'params.distinct >= %d' % m['distinct']['gte']
        what = '%d or more different %s' % (m['distinct']['gte'], m['distinct']['field'])
    else:
        path, script = {'count': '_count'}, 'params.count >= %d' % m['count']
        what = '%d or more' % m['count']
    query = {'bool': {'filter': filters}}
    if must_not:
        query['bool']['must_not'] = must_not
    return {
        'type': 'monitor', 'monitor_type': 'bucket_level_monitor', 'enabled': True,
        'name': '[%s] %s %s' % (pack, m['id'], m['title']),
        'schedule': {'period': {'interval': 1, 'unit': 'MINUTES'}},
        'inputs': [{'search': {'indices': indices, 'query': {
            'size': 0, 'query': query, 'aggregations': {'groups': comp}}}}],
        'triggers': [{'bucket_level_trigger': {
            'name': ('%s within %s' % (what, m['window']))[:200], 'severity': SEVERITY[m['level']],
            'condition': {'buckets_path': path, 'parent_bucket_path': 'groups',
                          'script': {'source': script, 'lang': 'painless'}},
            'actions': []}}],
    }
```

The same function builds the existing monitors of the other packs unchanged (no `metrics`, a
single `source`, no `exclude`).

## Verification

Done (read-only, on the GA indexer):

- `pack5_dev.py all`: the empty integration is accepted; 9/9 standard-decoding cases.
- All 17 monitor inputs built with the function above ran as `GET _search` (the trigger condition
  added as an equivalent `bucket_selector`) on `wazuh-findings-v5-*` / `wazuh-events-v5-*`:
  no parse or script error (no matching data, so 0 buckets).
- Probe monitors in the same format over the four fail2ban findings on the machine: CIDR
  `must_not` on `source.ip`, the cardinality script with a missing `user.name` (counted as one
  value), `first` / `last`, a list of filters, `source: [findings, events]`, `phrase` on
  `message`: all behave as described.
- `monrun jt-account-guard`: nothing to run (no monitor of this pack exists; creating them is
  `monitors`, outside this brief). The shared custom space holds no authentication findings or
  events at all (only fail2ban findings), so even created monitors would have nothing to show.

Still to do, in order:

1. Apply the `monitor_body` extension to `tools/pack5_dev.py`, then `monitors jt-account-guard`.
2. Add the `jt.auth.*` tags to the login rules of the v5 ports (on 2026-12-18 only jt-librenms has them;
   jt-adguard, jt-pbs, jt-proxmox, jt-synology, jt-zimbra, jt-modsecurity have v5 ports without
   tags; jt-keycloak, jt-ucs, jt-opnsense, jt-nextcloud, jt-pmg, jt-odoo, jt-zpush, jt-ipam,
   jt-sharetech have 4.x groups and no port yet), push them to custom with their detectors.
3. Send the 4.x sequences of `tests/pack_cases/jt-account-guard.json` from test agents (one
   agent per 4.x host, each line into the file of its 4.x location), wait for the detectors
   (about 1-2 minutes) and run `monrun jt-account-guard`. The built-in sequences (42-49) need only
   the standard integrations: `logger -t sshd` lines on two agents are enough for 132710-132715,
   plus an `Accepted password` line for 132720.

Expected outcome of the 4.x sequences (reasoned from the monitor definitions, not executed):

- Fire as in 4.x: 0, 1, 2, 27, 28, 31, 32 (132701); 7 (132702 and 132701); 8 (132701 only);
  9, 34 (132703); 13, 14, 15, 33 (132704, together with 132701 / 132702); 18, 19, 35 (132705);
  23, 24 (132706; 24 not 132705: same address); 45 (132710); 46 (132711 and 132710);
  47 (132712); 48 (132714); 49 (132720 and 132710); Windows 50 (132716), 51 (132717).
- Stay quiet as in 4.x: 3, 4, 5, 10, 11, 12, 16, 17, 20, 21, 22, 25, 26, 29, 30, 36, 40, 41, 42,
  43, Windows 52.
- Different from 4.x: **6** fires 132701 (4.x could not count the Nextcloud failures:
  if_matched_sid limitation, gone in 5.x). **44** is quiet only after the site lists
  10.0.5.143 in `internal_ignore` (the 4.x case used a sandbox list).
- Not this pack: 37-39 are jt-ioc rules (906050 / 906052) on jt_auth_success; they belong to the
  jt-ioc port.
- Assumptions: the v5 ports decode the same `user.name` as 4.x `dstuser` (4, 9, 18, 24 need the
  Samba AD account to be `alice`, 35 the Zimbra account `user5@example.com`) and tag lockouts
  (Samba, Synology, OPNsense, Zimbra).

## Not ported / not replayable

- No Sigma rule: there is no single-event rule in this pack (all 17 are correlations).
- Cases: the 4.x file has only sequences (53). The jt- pack lines (sequences 0-41) need the other
  packs' v5 decoders and rules and a detector, not available in a logtest of this pack; the three
  Windows sequences (50-52, eventchannel) cannot be replayed by logtest. `cases.json` therefore
  checks the standard decoding of every built-in line shape the event monitors depend on
  (sequences 42-49, plus the `Invalid user` line, the preauth `Connection closed` line, a local
  `su` failure and a pam_faillock lockout as documented negatives).

## Open questions

- Ordering uses `@timestamp`, and a finding's `@timestamp` is the detection time (on the GA
  machine all four findings of one detector run carry the same millisecond), so "success after
  failure" is only known to detector-run granularity (about a minute); within one run the order
  is accepted either way (`>=`). `event.start` would be the log time but not every decoder sets it.
- 132720 counts every ECS authentication failure, and sshd writes two per password attempt (the
  PAM line and "Failed password"), so 5 attempts reach 10. 4.x needed 10 of one kind (one of
  132710-132719 had to fire). Restricting it to the same per-kind filters would need one monitor
  per kind.
- 132710-132715 depend on system-auth's `message` wording ("invalid user", "Failed password",
  "authentication failure"); 4.14 also counted "Connection closed by invalid user" under 5710,
  5.0 decodes it as `connection-closed` (not an authentication event), so it is not counted.
- Built-in lockouts (pam_faillock `account-locked`, Windows 4740) are not lockout inputs; 4.x did
  not use them either. They could be added to 132705 / 132706 as an events input.
- 132716 / 132717: `wazuh.integration.name: windows`, `event.code: '4625'` and `source.ip` from
  IpAddress are read from the standard decoder and the stock rule, not replayed (no eventchannel
  logtest).
- The 4.x 132704 counts the spraying over 10 minutes and then accepts a success for 30; the monitor
  counts both over 30 minutes (a slower spraying, 3 failures in 30 minutes, also qualifies).
