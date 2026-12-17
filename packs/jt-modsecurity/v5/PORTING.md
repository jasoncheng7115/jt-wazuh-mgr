# jt-modsecurity 4.x (1.3) to Wazuh 5.x (beta)

Tested on the shared **5.0.0 GA** test machine with `tools/pack5_dev.py all jt-modsecurity`
(logtest: decoders and rules): **71/71 cases pass**. 49 of them are the 49 cases of
`tests/pack_cases/jt-modsecurity.json`; 22 are added here (16 synthesized jt-waf-mgr records for
rules that had no 4.x case, 5 derived ModSecurity entries for the sibling order and verdict
forgery, 1 unprefixed audit line). Monitors were not created on the test machine (not allowed for
this port); their definitions are in `monitors/jt-modsecurity.yml`.

## What was ported

- **Decoders** (own; the 5.0 catalog has a `modsecurity` integration, disabled and without rules,
  and nothing for jt-crs-update or jt-waf-mgr):
  - `decoder/jt-modsecurity-audit/0` under `decoder/jt-core/0`: the ModSecurity v3 JSON audit line,
    with the agent's `jt-modsecurity: ` prefix (4.x `out_format`, unchanged) or without it (a line
    that starts with `{"transaction":{"client_ip":`). The JSON is parsed with `parse_json`; source,
    destination, method, URI, status, unique ID, libmodsecurity version and CRS version come from
    the parsed object. The verdicts become tags: `modsecurity.inbound-threshold` (949110),
    `outbound-threshold` (959100), `body-error` (200002-200004), `code-injection` (932/933/944),
    plus the engine mode `modsecurity.engine-detection-only | engine-on | engine-other`;
    `event.action` is `detected` / `blocked` for an inbound verdict. The rule IDs are searched as
    `"ruleId":"NNNNNN"` with bare quotes: client text can only appear escaped (`\"ruleId\":...`),
    so a request cannot fake a verdict (case 70). 4.x matched `\bruleId\W+949110\b`, which an
    escaped copy in the matched data could satisfy; this is stricter.
  - `decoder/jt-crs-update/0` under `decoder/jt-syslog/0`: the updater's `INFO|NOTICE|ERROR` lines,
    classified with anchored RE2 into `event.action` (crs-updated, signature-failed, nginx-rejected,
    check-stale, check-failed, major-available, packages-pending, operator-change, info), because
    Sigma string matching on `message` is not reliable on 5.0. `log.level` is the first word.
  - `decoder/jt-waf-mgr/0` under `decoder/jt-syslog/0`: the jt-waf-mgr JSON audit records.
    **5.0 refuses fields outside the WCS schema** (`jt_waf_mgr.kind`, even `labels.kind`:
    "Field ... is not defined in WCS schema"), so the 4.x `jt_waf_mgr.*` fields are mapped to WCS
    (table in the decoder header): action -> `event.action`, result -> `event.outcome`, actor ->
    `user.name`, actor_type -> `user.roles`, src_ip -> `source.ip`, severity -> `log.level`,
    reason/purpose -> `event.reason`, version -> `rule.version`, the blocked ip ->
    `threat.indicator.ip`, source -> `event.provider`, host/path -> `url.domain`/`url.path`,
    channel/error -> `destination.address`/`error.message`, task -> `process.title`, node_id ->
    `observer.name`, audit_id -> `event.sequence`; alert_severity and cause become tags
    `jt-waf-mgr.alert-warning|alert-critical`, `jt-waf-mgr.cause-outside`. An actor name that
    carries `","src_ip":"..."` cannot change `source.ip` (case 41).
- **Rules** (Sigma): 45 single-event rules, every 4.x rule of level 3 or more that is not a
  frequency rule.
  - ModSecurity (`rules/10-jt-modsecurity.yml`): 133501-133506.
  - jt-crs-update: 133521-133528.
  - jt-waf-mgr (`rules/20-jt-waf-mgr.yml`): 133562-133565, 133567, 133569-133581, 133583-133592,
    133594-133596.
  - One event, one finding as in 4.x. Under 133500 4.x tried 133502 (L6, child 133503), 133504 (L5),
    133505 (L5), 133501 (L4), 133506 (L4) in that order; each rule excludes what an earlier one took
    (cases 66-69 cover the overlaps). Under 133560 the named level-12 rules came first, then the
    crit catch-all 133577, then the rest: 133577 excludes the named ones and every rule below level
    12 excludes `log.level: crit`; chain anchors (4.x 133561, level 0, tried first) are excluded
    from 133577. 133594 excludes its child 133595.
  - "Not (a and b and not c)" style conditions were rewritten without a negated group that holds a
    `not` (133505: `outbound and (not inbound or engother or (detonly and internal))`).
  - Levels: 4.x 3-4 informational, 5-6 low, 7-8 medium, 10-12 high.
- **Monitors** (`monitors/jt-modsecurity.yml`): 133510, 133511, 133512 (findings of 133502 /
  133503 / 133504 by `source.ip`), 133566 (findings of 133565 by `source.ip`), 133582 (findings of
  133581 by `user.name`). The 4.x windows of 120 s became 5m (detectors write findings late), so
  a slower burst now counts as well.

## Not ported, and why

- Level 0 / 2 rules: the bases 133500, 133520, 133560, the chain anchor 133561, the successful
  login 133568 and block expired/applied 133593. Every decoded event is indexed anyway; the
  anchors keep their `event.action: audit_anchor`.
- The cross-pack login groups `jt_auth_success` / `jt_auth_failure` / `jt_auth_lockout` (read by
  4.x jt-account-guard): 5.x rules have no groups; the same facts are `event.action`
  (`login`, `login.failed`, `account.locked`), `event.outcome`, `source.ip`, `user.name`.
- `alert_by_email` (133522-133524, 133527): notification is a 5.x monitor / detector action, not
  part of a rule.
- Repeated cases (4.x 10, 11, 12, 33, 40) are tested per event (the finding the monitor counts);
  the counting itself is the monitor's.
- The agent side (`agent/agent.conf` with `out_format`, `jt-crs-update.py`, the CRS key and the
  application exclusions) is unchanged and not part of the 5.x content.

## Engine notes (GA)

- Custom fields are refused at upload (see above); everything had to fit the WCS schema or tags.
- Nested helper calls (`lowercase(regex_extract(...))`) were avoided; two steps through `_tmp`.
- Nothing was refused by a limit: 3 decoders, 45 rules in one integration.

## Open questions

- An audit line is probably also decoded by the standard space (the stock `modsecurity`
  integration if a user enables it), so it may be indexed twice; not measured.
- Does the 5.0 agent still apply `out_format`? The decoder accepts both shapes, so either works.
- The monitors and a detector over `wazuh-events-v5-security` are not created or dry-run yet.
- Findings titles use `{{url.original}}`; a long URI makes a long title (4.x descriptions did the
  same).
