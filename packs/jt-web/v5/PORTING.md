# jt-web on Wazuh 5.x (beta): porting notes

Ported from jt-web 1.4 (4.x, rules 133000-133099 and the decoder `jt-web-iis-methods`) and tested on
the shared **Wazuh 5.0.0 GA** test machine with `tools/pack5_dev.py all jt-web` (logtest, test
space): **217/217 cases pass** - the 201 cases and 6 sequences of `tests/pack_cases/jt-web.json`
(a sequence is tested on its last line, the burst itself is a monitor) and 10 cases added for 5.x.
5.x support is beta.

Count: 4.x 79 rules; 66 ported as Sigma rules, 8 as monitors, 5 below level 3 not ported. The 4.x list
`jt-web-approved-accounts` is written into the rules (see "Programs started by a web service"): Sigma
cannot look up a KVDB.

## Why the pack decodes the access lines itself

The plan was to read the standard space's copies, as jt-librenms does. On 5.0 GA that is not enough
for jt-web (all tested on the test machine):

- Wazuh's standard `apache-http` integration decodes the combined format (nginx and Apache) into
  `url.*`, `http.*`, `source.ip`, `user_agent.original`, but it **drops the content type** that the
  pack's setup adds as the last quoted field (`$sent_http_content_type`), which 133012/133013 and
  133022/133023 need to tell "the file was served" from "an SPA fallback page".
- It does not take the shape with a vhost and extra size fields (`192.0.2.1 www.example.com - alice
  [...] "PUT ..." 204 0 2590 598 983538 "-" "UA"`): such lines stay unclassified in the standard space.
- The standard `iis` and `nginx` integrations exist but are **disabled** in the standard policy, so IIS
  W3C lines and nginx error-log lines are not decoded at all by default.
- Sigma on GA: `|re` is a Lucene regular expression (no `(?i)`, no look-around, and a value with a
  slash never matches), `event.original` cannot be matched by any modifier, and matching is case
  sensitive. In Sigma values `?` and `*` are wildcards (`status?auto` also matches `statusXauto`).
  The 4.x rules are long case-insensitive URL regexes full of slashes; they cannot be written in Sigma
  without losing most of them.

So the pack has its own decoders, and the regexes run where RE2 is available - in the decoders:

- `decoder/jt-web-access/0` (child of `jt-core`): common and combined format, the optional content
  type, the vhost / extra size fields shape and Apache `vhost_combined` (`vhost:port client ...`).
  Every field after the request line is read in place, quoted fields with their escapes, so a user
  agent cannot shift the status or the content type (better than 4.x, which took the last quoted
  field of the line as the content type).
- `decoder/jt-web-iis/0` (child of `jt-core`): IIS W3C default fields, every method (4.x needed
  `jt-web-iis-methods` because the built-in decoder took GET and POST only), the fields after the URL
  read from the end of the line as in 4.x; IIS 7.5 without `cs(Referer)` too.
- `decoder/jt-web-request/0` (child of both): the 4.x URL and user-agent patterns, RE2,
  case-insensitive where 4.x was (lookaheads became separate `regex_not_match` conditions). Each
  pattern adds a tag `jt-web-*` (list in the decoder's header comment); the content type adds
  `jt-web-content-file|served|html`. **A request with no jt-web tag is discarded in this space**
  (`discard_event()`), so only the requests a jt-web rule or monitor can use are indexed a second time
  (the standard space keeps its own copy of the combined lines; IIS lines get no other copy unless the
  standard `iis` integration is enabled).
- `decoder/jt-web-nginx-crash/0`: only `worker process N exited on signal 4|6|7|8|11` (signal 9 and
  normal exits are not taken), so enabling the standard `nginx` integration does not double the rest.
- `decoder/jt-web-ar/0`: only the lines of `jt-nginx-deny` / `jt-cloudflare-block` in
  `active-responses.log`.
- The kernel's segfault line (133062) is **read from the standard copy**: the standard `linux`
  integration decodes it (`process.name: nginx`, `event.reason: segmentation fault`); case uses
  `decode: standard`. `detector.yml` adds `wazuh-events-v5-system-activity` for it.

The decoder YAML was generated from readable Python regexes (escaping in a helper string: every
backslash doubled; the whole expression a YAML single-quoted scalar). When editing a pattern by hand,
keep that escaping.

- `decoder/jt-web-audit/0` (since 1.4): auditd events with a key of `agent/jt-web.rules`, see below.

## Rules (rules/10-jt-web-requests.yml, rules/20-jt-web-crash-ar.yml)

Each 4.x rule of level 3 or more is one Sigma rule tagged `jt.rule.<4.x id>`; the request rules
select the decoder's tags plus the status code (and the method for 133088). One finding per request:
in 4.x the pack's rules were siblings under 31100 / 31108 (and 31101 / 31516 / 31120), tried by level
then load order, and a child replaced its parent. Here every request rule excludes, with `above_*`
selections, the groups that came first in 4.x:

sensitive file 2xx (133011-13), exploit endpoint 2xx (133021-23), ASP.NET code (133070-71), Windows
traversal (133072-73), CVE scanner (133091-92), SharePoint (133083-84), Exchange (133085-86), Telerik
rau GET (133088), WebDAV script write (133077-78), operating system command (133090, 133097),
sensitive file 4xx (133010), exploit endpoint 4xx/5xx (133020), scanner (133030), short name / ::$DATA (133074-75), script in an upload directory
(133080-82), Telerik refused (133087), ViewState (133089), WebDAV write accepted (133079), IIS logon
failure (133094).

This is a simplification of 4.x where the built-in siblings decided (for example a 4xx `.env` probe
from sqlmap: in 4.x 31516 or 31101 decided whether 133010 or 133030 won; here 133010 always wins).
The standard-space copies never carry the tags, so they give no jt-web finding (tested: cases with
`decode: standard`).

Status scopes as in 4.x: 133010 4xx; 133020 4xx and 5xx (4.x also took a 2xx under 31516 when the
URL was in the built-in list; not kept); 133087 3xx-5xx; 2xx children as in 4.x. 133092: 2xx and
`url.path` not `/`.

Levels: 4.x 3 -> informational, 5-6 -> low, 7-8 -> medium, 10-12 -> high. 133094 carries
`jt.auth.failure`.

## Programs started by a web service (1.4)

**Linux (`decoders/60-jt-web-audit.yml`).** The standard auditd decoder keeps neither `uid`, nor the PATH
records, nor SOCKADDR, so the pack reads the lines with its own keys again. The decoder settles on one
`event.action` per event (later matches win, lowest 4.x level first), and each rule selects one action, so
an event gives one finding. An event no rule needs is discarded in this space. The 4.x look-ahead over the
hexadecimal command line of 133016 became a list of allowed bytes.

**Windows (`rules/30-jt-web-exec.yml`, generated by `build_rules.py`).** The rules read the events of the
standard `windows` integration: Sysmon 1, 3 and 11, Security 4688. That integration decodes the events of
a **5.0 agent** only; a 4.14 agent's Windows events stay unclassified. Change patterns in `build_rules.py`,
run it, and push the pack again.

- `|re` is Lucene: case-insensitive through `[xX]` classes, `[\\]` for a backslash, `.` for a slash.
- **logtest looks for the expression inside the value, the detector compares the whole value** (jt-win-attack
  found the same). The expressions are written for the whole value. A difference that lies only at the end
  of a word (`whoami-page` is not `whoami`) therefore cannot be tested in logtest; the case for csc.exe uses
  another file name than its 4.x twin.
- Order: a rule excludes the ones 4.x tried first. Exception: 133035 (renamed shell) is not excluded from
  133003, because a negated condition on a missing `process.pe.original_file_name` never holds; a renamed
  shell that also runs a discovery command gives two findings.
- 133008 and 133034 report the same event as jt-php's 133160 and 133161 when both packs are installed.
  4.x gives one alert, because there one rule wins; 5.x rules are independent.
- Approved accounts: `APPROVED` in `build_rules.py`, the user name without the domain part
  (`IIS APPPOOL\Example Pool` is `Example Pool`). It exempts 133004, 133007, 133036 and 133043 only.
- 133044 (4688) also takes a discovery program without a recorded command line, by its image path.

## Monitors (monitors/jt-web.yml)

133025 (1.4): five different programs among the findings of 133024 per host and user in 5 minutes. 4.x
counts five events in two minutes; the monitor needs a window of 5 minutes and counts distinct programs.

133040 (6 findings of 133010 per source in 5 minutes), 133041 (133020), 133042 (20 of 133030),
133061 (3 of 133060 per agent and log in 10 minutes), 133076 (6 of 133074), 133095 (8 of 133094),
133096 (5 events tagged `jt-web-aspnet-error` per source in 5 minutes, read from the events index).
133096 is narrower than 4.x: 4.x counted every 500 of the source and fired when the fifth was on an
ASP.NET page; the pack keeps no copy of the other 500s. The monitors were not created on the test
machine (the brief forbids `monitors` there); their bodies build with `tools/pack5_dev.py`'s
`monitor_body`, and every field they use has a mapping in the 5.0 GA findings / events templates.

## Not ported, and why

- 133015 (level 2): an application account starting a program is normal operation.
- 133000, 133001, 133002, 133093 (level 2): they quieted Wazuh's own 31516 / 31101 for internal
  monitoring and the IIS 401.2 challenge. 5.x standard rules cannot be lowered from another space,
  and a level 2 rule raised nothing; those lines are not tagged (cases expect no finding).
- 4.x cases that expect a built-in rule (31101, 31104, 31108, 31516, 657, 1010) expect no jt-web
  finding here; the standard space has its own rules for them.
- The active responses (`jt-nginx-deny` on the agent, `jt-cloudflare-block` on the manager): 5.x
  active response is a dashboard channel plus a monitor; not part of this port. 133050 / 133051 are
  ported for agents that still run those scripts.
- `event.start` is not set from the log's time (the ingestion time is kept).
- The agent side (`packs/jt-web/agent/agent.conf`, group `web`, and the `jt_combined` log format in
  the manifest's setup) is unchanged.

## WCS fields

`source.ip` / `source.address` (client; the first field, or the second for `vhost_combined`),
`destination.domain` / `destination.port` (vhost; IIS: `destination.ip`, `destination.port` =
s-ip, s-port), `user.name`, `http.request.method`, `url.original` (IIS: `stem?query`), `url.path`,
`url.query`, `url.extension`, `http.version`, `http.response.status_code`,
`http.response.body.bytes`, `http.request.referrer`, `user_agent.original` (IIS: `+` as spaces),
`http.response.mime_type` (the logged content type), `tags` (classification),
`event.dataset` `jt-web.access | jt-web.iis | jt-web.nginx-error | jt-web.active-response`,
`event.module` `jt-web`. nginx crash: `process.pid`, `process.thread.id`, `log.level`,
`event.reason` (`signal N`), `message`. Active responses: `process.name`, `message`, `event.action`
(`response-failed`, `refused-cloudflare`, `refused`, `response`), `source.ip`. auditd (`event.dataset`
`jt-web.audit`): `event.action`, `rule.name` (the audit key), `process.name`, `process.executable`,
`process.pid`, `process.parent.pid`, `process.working_directory`, `user.id`, `user.effective.id`,
`file.path` and `file.uid` (the executed file and its owner), `host.hostname`.

## Cases

`cases.json`: the 4.x cases (`from4x` names the 4.x rule and level, `monitor` the 4.x frequency rule),
with field checks on 16 of them, and 10 added for 5.x: Apache `vhost_combined`, case-insensitive paths
(`/.ENV`, IIS `/Web.Config`), an escaped quote in the user agent, an IPv6 client, the common log format,
a WebDAV PROPFIND, and three standard-space copies of classified lines (no jt-web finding).
The Windows cases of 1.4 are event XML with `queue: 102` and `decode: standard`; the command lines are in
base64 (`event_b64`). All 1.4 events are constructed from the field documentation, none was taken from a
server. FIM cases: none in the 4.x file.

## Open questions

- **Sibling decoders in the shared custom space.** `jt-web-access` accepts every common/combined line
  (and `jt-web-iis` every W3C line) and discards the ones it does not tag. If another pack's 5.x port
  adds its own decoder for access lines under `jt-core` (jt-zpush, jt-odoo, jt-ucs, jt-ipam, jt-jitsi,
  jt-php and jt-ioc have access-log cases in 4.x), only one of the two sibling decoders gets each line.
  Either those packs read the standard copies (as jt-librenms does), or they become children of
  `decoder/jt-web-access/0` and the discard moves to the end of a shared pipeline. Decide before
  porting them.
- Volume: every classified request is indexed twice (standard and this pack). Scanners can produce
  many; the untagged majority is not duplicated.
- If the standard `iis` integration is enabled, the classified IIS lines exist twice (standard copy
  untagged, so still one jt-web finding).
- Not verified with a real 5.0 agent: the IIS log through the 5.0 Windows agent, the `jt_combined`
  lines, and whether the 4.x active-response scripts still write `active-responses.log` on a 5.0 agent.
- Detector size: 66 rules. The default limit is 50 per detector; the tool raises it when it installs a pack.
- The 1.4 rules were tested in logtest only, not through a detector with real events of a 5.0 agent, and
  the monitor 133025 was not created on the test machine.
