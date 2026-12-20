# jt-zulip on Wazuh 5.x (beta): porting notes

Ported from jt-zulip 1.0 (4.x) and tested on the shared 5.0.0 GA test machine with
`tools/pack5_dev.py all jt-zulip`: **11 cases, 0 failed** (9 from tests/pack_cases/jt-zulip.json and
2 extra 5.x cases). 5.x support is beta.

## What was ported

- **Integration** `jt-zulip`, category `applications` (events go to `wazuh-events-v5-applications`).
- **Decoder** `decoder/jt-zulip/0`, child of the shared root `decoder/jt-core/0` (the line has no syslog
  header, so not under `jt-syslog`). It replaces the 4.x pair jt-zulip / jt-zulip-fields:
  - `log.level`: Zulip's four-letter level as WCS words (DEBG/INFO/WARN/ERR/CRIT -> debug/info/warning/
    error/critical). 4.x `zulip.level` kept the raw letters.
  - `log.logger` (4.x `zulip.logger`), `message` (4.x `zulip.message`, including a traceback joined by
    the agent group's multi-line-regex).
  - `event.action: email-send-failed`, `event.outcome: failure`, `error.message` for
    `zulip.send_email` "Error sending ..." records (new in 5.x, so dashboards can filter undelivered mail).
  - `event.module: zulip`, `event.dataset: zulip.log`, `service.type: zulip`.
  - Not read: the record's own timestamp (the agent's time is used, as in 4.x).
- **Rules** (`rules/jt-zulip.yml`, Sigma, tag `jt.rule.<id>` and `jt.pack.jt-zulip`):
  133903 (medium, e-mail not sent), 133902 (medium, critical error), 133901 (informational, error).
  In 4.x 133903 won over its siblings (same level 7 as 133902 but loaded first; 133901 is level 3), so
  133902 and 133901 exclude the 133903 case: one finding per event (extra case: a CRIT send_email line).
- **Monitors** (`monitors/jt-zulip.yml`): 133904 (5 findings of 133903 in 10 minutes) and 133905
  (20 findings of 133901 in 10 minutes), grouped by `wazuh.agent.name` + `wazuh.protocol.location`
  (4.x `same_location`). The repeat cases of the 4.x file are single cases here with `monitor` set.
  The monitor bodies were built locally with lib/pack5.py; they were not installed on the shared test
  machine (the brief forbids `monitors`), so they are checked for syntax only, not against data.
- The agent side (`packs/jt-zulip/agent/agent.conf`, group `zulip`, multi-line-regex) is unchanged.
- No login tags: the pack has no login rules (no jt_auth_* groups in 4.x).

## Not ported, and why

- 133900 (level 0 base rule): 5.x indexes every decoded event anyway.
- `ignore="3600"` of 133904 / 133905: a monitor has no flood control; it raises its alert on every
  run while the bucket stays over the threshold.
- There were no CDB lists, FTS, if_matched_sid sequences, manager scripts, Windows or FIM cases.

## Engine notes

- Nothing was refused. `starts_with`, `regex_match`, `regex_extract` work as expected on GA;
  Sigma `|startswith` on `message` matches.
