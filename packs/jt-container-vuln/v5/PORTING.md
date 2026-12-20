# jt-container-vuln on Wazuh 5.x (beta): porting notes

Ported from jt-container-vuln 1.0.1 (4.x) and tested on the shared **5.0.0 GA** test machine with
`tools/pack5_dev.py all jt-container-vuln`: **57/57 cases pass** (49 derived from
`tests/pack_cases/jt-container-vuln.json`: 33 scanner lines and the 8 FIM cases, each FIM case in
both the 5.0 agent and the 4.x agent shape; plus 8 written for 5.x). 5.x support is beta until it
has run against a real 5.0 agent.

## Where the events come from on 5.0

- **The scanner's lines.** The agent side is unchanged: `agent/jt-container-vuln.py` (Trivy, systemd
  timer) writes one JSON object per line to `/var/log/jt-container-vuln.json`, the pack's agent
  group reads it with `log_format json` (5.0 agents read the same `agent.conf` through
  `PUT /groups/<g>/configuration`). On GA such a line arrives as queue 1 with
  `wazuh.protocol.location` = the file path and `event.original` = the line. The standard space
  has nothing for it (only `wazuh-core`, tested), so the pack decodes it:
  `decoder/jt-container-vuln/0` under `decoder/jt-core/0`, which has already parsed the line into
  `_tmp_json` (`parse_json`). As the 4.x `<location>` condition of 132800, the decoder takes only a
  location that ends with `jt-container-vuln.json` and a `container_vuln.type` of `image` or
  `status`, so the same object in another log cannot fake or hide a result.
  Not verified with a real 5.0 agent (the location and queue are those of every other localfile).
- **File integrity of the installed scanner** (4.x 132840-132842 on the built-in 550 / 553 / 554):
  decoded by the standard `wazuh-fim` integration, both shapes probed on GA:
  a 5.0 agent (queue 56, `decoder/wazuh-fim/0`) and a 4.14 agent that keeps connecting after the
  migration (queue 8, legacy syscheck JSON, `decoder/wazuh-fim-legacy/0`). Both give
  `event.action` created / modified / deleted and `file.path`. The rules select
  `wazuh.integration.name: wazuh-fim`; every FIM case is replayed in both shapes (`decode: standard`).
- `detector.yml` lists `wazuh-events-v5-security` (this pack's events, integration category
  `security`) and `wazuh-events-v5-system-activity` (the FIM events).

## WCS fields (the engine refuses custom fields)

- `message` = the scanner's `msg` (counts, KEV list and what changed: the summary the 4.x
  descriptions were built from).
- `event.action` = `image-` / `status-` + the scanner's `change` (`new`, `grown`,
  `fix-available`, `reminder`, `rebuilt`, `same`; `new`, `same`, `reminder`, `recovered`, `ok`),
  `-other` for an unknown value. `event.reason` = the change text at the end of `msg` for an image
  ("first scan", "new since last report: CVE-..."), the database time for a status line.
- Status: `error.code` = `problem` (absent for `none`), `error.message` = `error`,
  `event.outcome` success / failure; for `scan_failed` the failed images in `container.image.name`.
- Image: `container.image.name` (reference), `container.image.tag` (only a real tag: a registry
  port is not one), `container.image.hash.all` (image id and repo digest), `container.name`
  (array), `vulnerability.id` (the KEV CVEs, else the CVEs new since the last report; the scanner's
  `,+N` tail of a shortened list is removed), `vulnerability.severity` (Critical / High / Medium /
  Low: the highest count above zero), `vulnerability.enumeration` CVE,
  `vulnerability.scanner.vendor` Trivy, `event.category` vulnerability.
- `observer.vendor` / `observer.product` / `observer.version` (Aqua Security, Trivy, from
  `scanner`), `host.hostname` (`host`), `event.module` jt-container-vuln, `event.dataset`
  jt-container-vuln.image / .status.
- **The counts have no WCS field** (critical, high, fixable_*, kev_count, medium, low ...): the
  numeric conditions of the 4.x rules are tags set by the decoder (`jt-container-vuln.has-kev`,
  `.has-critical`, `.has-fixable-high`, plus `jt-container-vuln.image` / `.status` on every
  event, so a `not` selection on `tags` always has a field to look at). The numbers themselves stay
  in `message` and `event.original`. Not kept in a field either: the image OS, the `top` list of
  the worst CVEs (package, installed and fixed versions, titles), the KEV ransomware list,
  `db_age_hours`, `kev_version`, the scanner script version (all in `event.original`).

## What was ported

- **Decoders**: 1. **KVDBs**: none (no CDB list). **Monitors**: none (the 4.x pack has no
  frequency or correlation rule: repeats are decided by the scanner's own state on the host).
- **Rules** (`rules/jt-container-vuln.yml`, 15 Sigma rules, each tagged `jt.rule.<id>` and
  `jt.pack.jt-container-vuln`):
  - images: 132802 KEV (high; new / grown / fix-available / reminder), 132803 critical without
    KEV (high, same changes), 132804 fixable high only, first scan (low), 132805 rebuilt tag with
    criticals already reported (informational);
  - scanner status: 132821 Docker unreachable, 132822 scanner unavailable, 132823 database missing
    or stale, 132824 image scans failed, 132825 KEV catalogue stale (all high, on new / reminder),
    132826 database update failed but copy fresh (informational), 132827 same problem on the days
    between (medium), 132828 recovered (informational, `error.code: null`);
  - scanner integrity (wazuh-fim): 132840 deleted (high; includes the timer link that
    `systemctl disable` removes), 132841 modified (medium), 132842 created (low).
- The 4.x siblings under 132801 / 132820 were mutually exclusive; the Sigma conditions keep that
  (132803 `not kev`, 132804 `not (kev or critical)`; the change values differ), so one event
  gives at most one finding.
- Levels: 4.x 3 -> informational, 5 -> low, 7 -> medium, 10-12 -> high. KEV (4.x 12) and critical
  (4.x 10) are both `high`; the title and the tags tell them apart.
- `alert_by_email` has no 5.x meaning: mail / chat notification is a matter of the Alerting
  notification channels on the findings (e.g. a monitor on `level: high` findings with
  `jt.pack.jt-container-vuln`); not part of this port.
- Login tags: none (no event of this pack is a login attempt).
- MITRE as 4.x: T1190 + T1210 for KEV / critical, T1190 for fixable high, T1562.001 for the scanner
  integrity rules.

## Not ported, and why

- Below level 3: 132800 (level 0 base: its location and type conditions are the decoder's check),
  132801 (level 2 image summary) and 132820 (level 2 status). On 5.x every decoded line is indexed
  anyway, so a clean or unchanged image is still visible in `wazuh-events-v5-security`, only
  without a finding. The cases expect no finding for them.
- The 4.x `repeat` cases (50 or 30 identical lines) are replayed once: the rules carry no state,
  the repeat behaviour lives in the scanner.
- The near-miss FIM cases (another timer deleted, another file under /usr/local/lib) expected the
  built-in 553 / 550 (and with all packs jt-linux-integrity 132964): on 5.x those are the standard
  space's business; the cases expect no jt-container-vuln finding.
- Windows: none in the 4.x file.

## Agent side

- `agent/agent.conf`, `agent/jt-container-vuln.py`, `agent/jt-container-vuln-install.sh` unchanged.
  The group's `<syscheck>` uses `realtime="yes" check_all="yes"` only, both still accepted by a 5.0
  agent (not verified on a 5.0 agent in this port). The units and the timer link under /etc are
  covered by the default FIM scan, as in 4.x.

## Engine notes (5.0 GA)

- `split($field, ',')` works on a temporary field (used after `regex_extract` with a lazy
  `^(.*?)(?:,[+][0-9]+)?$` to drop the `,+N` tail).
- `is_number(...) AND number_gte(...)` on the parsed JSON numbers works (no `parse_long` needed:
  the JSON already has numbers).
- `container.image.name` is a string on image lines and an array (failed images) on scan_failed
  status lines; both index as keyword.
- No engine refusal and no space limit hit (1 decoder, 15 rules).

## Cases

`cases.json`: each 4.x scanner case keeps its line (`event`; no line here looks like malware, so no
`event_b64`), `location`, the expected rules (`rules`; empty for the 4.x level 2 rules and the
forged location), `from4x` and the 4.x note with a `[5.x: ...]` remark. Each 4.x FIM case became
two cases (`decode: standard`, location `syscheck`, queue 56 = 5.0 agent, queue 8 = 4.x agent).
`fields` checks the WCS mapping on four derived cases. The 8 new 5.x cases: the `,+N` tail of the
KEV and container lists, a registry port that is not a tag, a medium-only image (severity Medium,
no finding), change fix_available -> `image-fix-available`, another record type and another object
in the scanner file (not decoded), a location that only starts with the file name (not decoded),
and the standard space on the same line (wazuh-core only, no finding).

## Open questions

- Not run against a real 5.0 agent yet: the queue / location of a `log_format json` localfile are
  assumed to be those of every other localfile (queue 1, the file path).
- Notification: 4.x mailed 132802, 132803 and 132821-132825 (`alert_by_email`, picked up by
  jt-alert-digest). On 5.x a notification channel / monitor for these findings still has to be
  decided for the whole set of v5 packs.
- If the vulnerability counts should be searchable as numbers on 5.x, the only clean way is the
  dashboard on `event.original` / `message`, or a future WCS field; `event.risk_score` was
  considered and not used (it would misstate what the number is).
