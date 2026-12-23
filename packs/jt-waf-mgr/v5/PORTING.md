# jt-waf-mgr on Wazuh 5.x (beta): porting notes

Written together with jt-waf-mgr 1.0 (4.x) and tested on the shared 5.0.0 GA test machine with
`tools/pack5_dev.py all jt-waf-mgr`: **213 cases, 0 failed** (the same records as
tests/pack_cases/jt-waf-mgr.json). 5.x support is beta.

The records are synthetic. Their shape comes from the event document and the synthetic example lines of
jt-waf-mgr 0.5.60, which that project wrote from its code and unit tests. No case is a record copied from
a running console.

Rules 133560-133596 of jt-modsecurity 1.3 did this work before. Update jt-modsecurity to 1.4 first: two
decoders for the same program name would compete for the same line.

## What was ported

- **Integration** `jt-waf-mgr`, category `security`.
- **Decoder** `decoder/jt-waf-mgr/0` under `decoder/jt-syslog/0`, for the program name `jt-waf-mgr` and a
  JSON object `jt_waf_mgr`. The header of the decoder file lists the field mapping. Conditions without a
  field in the common schema are tags `jt-waf-mgr.<condition>`, set only from the parsed values. Every
  record gets `event.action`, `log.level` and the tag `jt-waf-mgr`, so a `not` in a rule holds (it never
  holds when the field is missing). `src_ip` becomes `source.ip` only when it is an address: records of
  the program itself have null there, and records of the command line have `cli`.
- **Rules** (80, `rules/10-jt-waf-mgr.yml`, Sigma, tags `jt.rule.<id>` and `jt.pack.jt-waf-mgr`). One
  record gives at most one finding. The general rule for `severity: crit` (134707) excludes every action
  with a rule of its own. The specific rules do not depend on the severity, so `account.locked` and
  `backup.failed` get their own finding although the console sends them with `severity: crit`.
- **Login tags** `jt.auth.success` (134721), `jt.auth.failure` (134722), `jt.auth.lockout` (134724).
- **Monitors** (`monitors/jt-waf-mgr.yml`): 134723 (5 findings of 134722 from one `source.ip` in 5
  minutes) and 134733 (3 findings of 134732 for one `user.name` in 10 minutes). They count the address and
  the account as the 4.x rules do. The monitors were not run on a server.
- How the records are collected does not change.

## Not ported, and why

- 134700-134704 and 134785 (level 0-2): 5.x indexes every decoded event anyway.
- 134720 (level 2, sign-in from a private address): decoded, no finding. Only a sign-in from a public
  address (134721) carries `jt.auth.success`.
- `ignore=` of the frequency rules: a monitor raises its alert on every run while the group stays over the
  threshold.

## Engine notes

- There is no helper `string_equal`; two fields are compared with `$user.name == $user.target.name`.
- The engine refuses fields outside the common schema, so `jt_waf_mgr.*` cannot be kept under its own name.
