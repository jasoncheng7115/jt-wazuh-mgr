# jt-modsecurity 4.x (1.4) to Wazuh 5.x (beta)

Tested on the shared **5.0.0 GA** test machine with `tools/pack5_dev.py all jt-modsecurity`
(logtest: decoders and rules): **30/30 cases pass**. 24 of them are the 24 cases of
`tests/pack_cases/jt-modsecurity.json`; 6 are added here (5 derived ModSecurity entries for the
sibling order and verdict forgery, 1 unprefixed audit line). Monitors were not created on the test
machine (not allowed for this port); their definitions are in `monitors/jt-modsecurity.yml`.
Up to 1.3 this pack also held the jt-waf-mgr audit trail; it is the pack jt-waf-mgr now.

## What was ported

- **Decoders** (own; the 5.0 catalog has a `modsecurity` integration, disabled and without rules,
  and nothing for jt-crs-update):
  - `decoder/jt-modsecurity-audit/0` under `decoder/jt-core/0`: the ModSecurity v3 JSON audit line,
    with the agent's `jt-modsecurity: ` prefix (4.x `out_format`, unchanged) or without it (a line
    that starts with `{"transaction":{"client_ip":`). The JSON is parsed with `parse_json`; source,
    destination, method, URI, status, unique ID, libmodsecurity version and CRS version come from
    the parsed object. The verdicts become tags: `modsecurity.inbound-threshold` (949110),
    `outbound-threshold` (959100), `body-error` (200002-200004), `code-injection` (932/933/944),
    plus the engine mode `modsecurity.engine-detection-only | engine-on | engine-other`;
    `event.action` is `detected` / `blocked` for an inbound verdict. The rule IDs are searched as
    `"ruleId":"NNNNNN"` with bare quotes: client text can only appear escaped (`\"ruleId\":...`),
    so a request cannot fake a verdict (case 30). 4.x matched `\bruleId\W+949110\b`, which an
    escaped copy in the matched data could satisfy; this is stricter.
  - `decoder/jt-crs-update/0` under `decoder/jt-syslog/0`: the updater's `INFO|NOTICE|ERROR` lines,
    classified with anchored RE2 into `event.action` (crs-updated, signature-failed, nginx-rejected,
    check-stale, check-failed, major-available, packages-pending, operator-change, info), because
    Sigma string matching on `message` is not reliable on 5.0. `log.level` is the first word.
- **Rules** (Sigma): 14 single-event rules, every 4.x rule of level 3 or more that is not a
  frequency rule.
  - ModSecurity (`rules/10-jt-modsecurity.yml`): 133501-133506.
  - jt-crs-update: 133521-133528.
  - One event, one finding as in 4.x. Under 133500 4.x tried 133502 (L6, child 133503), 133504 (L5),
    133505 (L5), 133501 (L4), 133506 (L4) in that order; each rule excludes what an earlier one took
    (cases 26-29 cover the overlaps).
  - "Not (a and b and not c)" style conditions were rewritten without a negated group that holds a
    `not` (133505: `outbound and (not inbound or engother or (detonly and internal))`).
  - Levels: 4.x 3-4 informational, 5-6 low, 7-8 medium, 10-12 high.
- **Monitors** (`monitors/jt-modsecurity.yml`): 133510, 133511, 133512 (findings of 133502 /
  133503 / 133504 by `source.ip`). The 4.x windows of 120 s became 5m (detectors write findings
  late), so a slower burst now counts as well.

## Not ported, and why

- Level 0 rules: the bases 133500 and 133520. Every decoded event is indexed anyway.
- `alert_by_email` (133522-133524, 133527): notification is a 5.x monitor / detector action, not
  part of a rule.
- Repeated cases (4.x 11, 12, 13) are tested per event (the finding the monitor counts);
  the counting itself is the monitor's.
- The agent side (`agent/agent.conf` with `out_format`, `jt-crs-update.py`, the CRS key and the
  application exclusions) is unchanged and not part of the 5.x content.

## Engine notes (GA)

- Fields outside the WCS schema are refused at upload ("Field ... is not defined in WCS schema",
  even `labels.*`); everything had to fit the schema or tags.
- Nested helper calls (`lowercase(regex_extract(...))`) were avoided; two steps through `_tmp`.
- Nothing was refused by a limit: 2 decoders, 14 rules in one integration.

## Open questions

- An audit line is probably also decoded by the standard space (the stock `modsecurity`
  integration if a user enables it), so it may be indexed twice; not measured.
- Does the 5.0 agent still apply `out_format`? The decoder accepts both shapes, so either works.
- The monitors and a detector over `wazuh-events-v5-security` are not created or dry-run yet.
- Findings titles use `{{url.original}}`; a long URI makes a long title (4.x descriptions did the
  same).
