# Test Plan

[English](TEST-PLAN.md) | [繁體中文](TEST-PLAN-zh-TW.md) | [日本語](TEST-PLAN-ja.md)

What gets verified before a release, at which layer, and — as honestly as it can
be stated — what still is not verified at all.

The plan is layered because the layers catch different mistakes. The automated
suite catches a guard that stopped guarding. The mechanical checks catch a
version badge nobody updated. The scan catches a header that went missing. The
browser checklist catches the things that only exist once a person is looking at
the screen. None of them substitutes for another.

---

## Running everything

```bash
python3 -m unittest discover -s tests     # 455 tests, fully offline
python3 tools/preflight.py                # 21 mechanical pre-release checks

# on a host without a system Flask
python3 -m pip install --no-index --find-links=offline_packages \
        --target=/tmp/vendor flask requests pyyaml
PYTHONPATH=/tmp/vendor python3 -m unittest discover -s tests
```

The suite needs no Wazuh manager: the API layer is mocked and the ruleset
directories are synthetic.

---

## Layer 1 — automated suite

`tests/test_web_ui.py` covers the read paths and the security properties.
`tests/test_ui_operations.py` covers the routes that change something.
`tests/test_soc.py` covers risk scores, monitoring gaps and case work; its queries run against a small
search engine, once as 4.x alerts and once as 5.x findings.

| Area | What is asserted |
|---|---|
| Authentication | Every route in the app's `url_map` is checked for an anonymous caller. Derived from the map, not a hand-written list, so a route added later is covered without anyone remembering. Session expiry returns `session_expired`. |
| Security headers | CSP, `X-Content-Type-Options`, `X-Frame-Options`, referrer policy, no version in `Server`. |
| Supply chain | Every CDN `<script>` and `<link>` carries an SRI hash. |
| CSRF | The login form issues and requires a token. |
| Reflected XSS | Values echoed into the template are escaped. |
| Input validation | Agent IDs, group names, node names, filenames, active-response commands and arguments. Includes `..` as a name, shell metacharacters, over-length values. |
| Destructive routes | Queue DB cleaning, group membership changes and upgrade-file deletion are exercised **along the rejection path only**. A string where a list belongs must not be iterated per character. |
| Path confinement | Group file reads, node file downloads (keyword, never a path), WPK deletion, and pack manifest destinations. |
| Configuration editing | Empty, oversized and malformed bodies are refused; an XML external entity is not resolved. |
| Rules | Hierarchy, listing, content search, filename search, malformed rule files that ElementTree cannot parse. |
| Decoders, CDB lists | Listing, reading, and the CDB write path. |
| Logtest | Request shape and response parsing. |
| Inventory | Cross-agent package search. |
| Cluster | Ruleset reload across nodes; node config diff. CDB list declaration reaching every node: the declaration text itself, the peer write path, a node that accepts a write without applying it, a redundant declaration writing nothing twice, abort-and-roll-back when a node cannot be reached, and the `local_only` override. |
| Packs | Manifest integrity, SHA-256 of every shipped file, rule ID uniqueness, `dest` paths, `packs/INDEX` consistency, script/cron/agent-group installation, and that no pack contains an internal host or address. |
| Pack structure | No pack depends on a rule defined in another pack; no level 0/1 rule under a built-in FIM or Sysmon parent with only "the field exists" as its condition; agent-side `<ignore type="sregex">` patterns use only OS_Match syntax; every setup step is complete in both languages and names a file the pack ships; the Windows portable-detect chains, evaluated against values shaped as analysisd decodes them, end on the expected rule and never on two siblings at once. |
| Pack deployment | A pack whose files were copied in by hand is reported as untracked, not as conflicting with itself; rules in another file still conflict; the pack file viewer refuses anything outside the pack's own folders. |
| Python compatibility | Every source file compiles with warnings as errors (an unknown escape becomes a SyntaxError in a later Python); the page contains no backspace character; the installer never pip-installs into the system Python and both entry points load `vendor/`. |
| Pack update | A scratch catalogue holds one pack in two versions. The plan names what happens to every file (a rule changed, added and dropped, a list added and dropped, a script, agent-group files) without writing anything; the update applies it; a site list is never replaced; a rule or agent-group file edited on the manager is left unless the operator asks, and a backup is kept when it is replaced; a failed ruleset check rolls back files, declarations and the schedule; removing after an update restores the site file the pack first replaced; records written before keep or group hashes existed are handled conservatively. |
| Transport security | Over HTTPS the session cookie is `__Host-jtwm_session`, Secure, host-only and Path=/, whichever way HTTPS was started (files, `--ssl-auto`, the dashboard's certificate) -- checked by starting the server up to the point of listening; over HTTP it is `jtwm_session`, never Flask's shared default name. `--ssl-auto` uses the dashboard's certificate from either YAML spelling and refuses one that would break startup (missing, relative path, key of another certificate); a generated certificate names the host in subjectAltName and its key is private to its owner. |
| Front end | The template's JavaScript parses under `node --check`. The i18n dictionary is embedded and internally consistent. |
| Version comparison | The agent-version comparator, including the pre-release cases. |

**Why the destructive routes are only tested along the rejection path.** Several
of them shell out or delete files once validation passes. A test that drove them
to success would act on whatever machine ran the suite — and on this project that
machine is usually a live Wazuh manager. The guard is the part worth asserting;
the part after the guard is verified by hand, on purpose, in Layer 5.

---

## Layer 2 — mechanical pre-release checks

`tools/preflight.py`, all of which must pass:

1. Version and badges agree with `lib/__init__.py`
2. The version in each README's heading, which is not a badge
3. Both changelogs carry an entry for this version
4. Release notes live only in the changelog, not duplicated into a README
5. One licence, stated the same way everywhere
6. The project name is `jt-wazuh-mgr`, in everything published
7. The icon set exists and is referenced
8. The interface offers its source, as AGPL section 13 requires
9. `github/` mirrors the working tree — every file present in both, not a list
10. No internal host name, address or mail account appears in anything published
11. Pack manifests: hashes, rule IDs, `dest` paths, English descriptions, and that no `if_matched_sid` points at a level 0 parent
12. `packs/INDEX` matches the files on disk
13. The i18n dictionary embedded in `web_ui.py` is current
14. The template's JavaScript parses
15. Every screenshot the READMEs reference exists
16. No shipped CDB list is still a placeholder
17. Counts quoted in the documentation match the source — tests, checks, journeys
18. Every released version has a tag; the one being prepared is a warning, not a failure
19. Every translation of a document links to all its siblings
20. Publishing hygiene — no `wazuh-rules/`, no stray archives, no secrets
21. A pattern duplicated across two packs is identical in both

Check 16 exists because a level 15 rule once shipped pointing at a list holding a
single fabricated hash. It could never fire, and nothing said so.

Checks 17 and 18 were added after a third language was being prepared and the
figures quoted in this very file turned out to be three releases out of date.

---

## Layer 3 — security scan

```bash
PYTHONPATH=/tmp/vendor python3 wazuh_agent_mgr.py --web --host 127.0.0.1 --port 5099 &
/snap/bin/zaproxy -cmd -autorun /absolute/path/to/plan.yaml
```

The plan is ZAP's Automation Framework: a spider, a passive scan, and HTML and
JSON reports. **Absolute paths throughout** — a relative one resolves inside the
snap's own directory, and `Cannot access file` appears only in the log while the
exit code stays 0.

Baseline, measured on this configuration: **2 Medium, 5 Informational, no High
and no Low.** Both Mediums are `unsafe-inline` in the CSP for scripts and styles.
Compare plugin by plugin, not the totals — the same count can hide a swap. Any
new plugin ID blocks the release.

The two informational findings that look alarming are not: the "suspicious
comment" is the word *user*, and the "user controllable HTML element attribute"
is the login form's own fields.

The earlier baseline of **0 FAIL / 8 WARN / 59 PASS** came from `zap-baseline.py`
in the docker image, whose PASS count has no equivalent here. The alert list is
what carries across.

Both Mediums are there because the whole front end is inline inside a Python
string. Removing them means restructuring the template, which is not a
release-time change.

---

## Layer 4 — browser journeys, automated

```bash
tests/e2e/run.sh          # 31 journeys, 205 checks, needs docker
```

`tests/e2e/mock_api.py` serves the real application against a mocked, stateful
Wazuh API, so a journey can act and then assert on the result of its own action.
It starts the app the way production does — `app.run()` alone skips the header
hardening, and the tests would then be measuring a different program. It never
reads the real ruleset: the rules endpoints have their paths hardcoded to
`/var/ossec`, and the machine running these tests is usually a live manager.

`tests/e2e/journeys.js` drives a real browser: login and refusal of anonymous
callers, every tab rendering, filtering through the custom multi-select,
selecting agents, a confirmation dialog, creating a group and seeing it appear,
both cluster nodes with their daemons, rule search by id and by file name, pack
detail disclosing its scheduled job, logs, statistics, users with no credential
on screen, inventory search, translation to zh-TW leaving names and addresses
alone, the language menu (it must open rather than switch, list every language
under its own name and close on Escape), a pack's setup guide with its
agent-side files readable in place, every pack dialog in zh-TW and ja with no
untranslated interface sentence left (the pack's own data excluded), security headers on a real response, and a
final check that nothing
failed quietly — uncaught errors and failed requests both, with an allowance for
the one documented failure (reading a worker log needs the optional SSH setup)
that must still be present. The mocked API reports Wazuh 4.14.8 unless
`E2E_SERVER_VERSION` says otherwise; J18 and J19 run against a 5.x and a 4.x
server.

One thing the journeys had to work around is worth stating: the interface
refreshes on a timer, and a refresh landing between typing into a dialog and
pressing its button repaints the modal. The dialog checked out a moment earlier
and had no button left by the time it was pressed.

### Control tests (since v1.67.0)

```bash
PYTHONPATH=.vendor tests/e2e/controls.sh            # every area, Wazuh 4.x and 5.x, then the coverage report
PYTHONPATH=.vendor tests/e2e/controls.sh nodes      # one area
```

The journeys test whole tasks. The control tests go through every tab and dialog
and operate each button, field, list and link with real mouse and keyboard events:
valid, empty and wrong values, a refused request, a lost connection, an answer
that arrives late, and markup in every value the server returns.
`tests/e2e/controls/coverage.py` finds the controls in the source itself and lists
each one that no test has operated in a version that shows it. The few that cannot
be operated are named with the reason in `exceptions.json`. They run against the
mocked API, so they say nothing about a real manager. See
`tests/e2e/controls/README.md`.

### Load test (since v1.74.0)

```bash
python3 tests/load/ai_scale.py connection.json load --agents 3000 [--major 5]
python3 tests/load/ai_scale.py connection.json run  --agents 3000 [--major 5]
python3 tests/load/ai_scale.py connection.json clean
```

Fills a test indexer with made-up records of 3,000 agents, times every AI response view that reads
the whole site, and fails when an agent is lost on the way. Never point it at a production indexer.
The `scale` area of the control tests does the same for the Agents, Groups and Statistics tabs.
Both use made-up records; a site with thousands of real agents has not been tested.

## Layer 4b — browser checklist, by hand

The automated suite drives Flask routes, not the DOM. Everything below needs a
person and a browser. Run against a manager with at least one agent, in both
languages, since the translation layer rewrites text nodes after render.

**Login** — token expiry hint shown; session countdown appears and decrements;
expiry returns to the login form without a stack trace; wrong credentials fail
cleanly.

**Agents** — list loads; filter by status, OS and group; search; select one, many,
all; restart; delete (both confirmations); upgrade to latest, to a chosen version,
and from an uploaded WPK; upgrade result reporting; agent detail; agent key;
runtime config; queue DB size and clean; active-response command.

**Groups** — create; delete; add and remove agents; remove all; move between
groups; exclusive assignment; view, edit, download and import configuration; file
list.

**Nodes** — list and status; daemon statistics; restart services; reconnect;
reload ruleset; view, edit, validate and download configuration; email alert
settings; upgrade files list, upload and delete; sync status and detail; logs.

**Rules** — all five modes: hierarchy, all rules, decoders, CDB lists, log test.
Search by content and by file name, including a partial name and a name with its
extension. View a file; delete a rule; create, edit and delete a CDB list.

**Packs** — list; detail showing files, scripts, scheduled jobs, agent group and
any node the CDB list could not be declared on;
install; install into a rule ID conflict, then force; remove, confirming replaced
files come back; remove a pack whose files were edited after installation, which
must be refused. Open the setup guide of every pack that has one: each step
readable at a normal size, commands copy, agent files open in place and
download. A pack whose files were copied in by hand shows as installed
(untracked) and installs without a conflict prompt.

**Inventory** — cross-agent package search.

**Statistics** — summary and report.

**API users** — list; create; delete; change roles.

**Logs** — view, filter, download.

**Both languages** — switch to zh-TW on every tab. Watch for English left behind
in JavaScript-generated content, and for over-eager translation of a word that
should have stayed English. `value` and `<option value>` must never change.

**Language menu** — the button opens a menu; each language is listed under its
own name with the current one marked; arrow keys move, Escape closes, a click
outside closes; the login page has the same menu.

**Installer** — on a fresh Ubuntu 24.04 or Debian 12 manager the one-line
installer completes and the service runs; on an existing install the update
keeps `config.yaml`; dependencies are in `/opt/jt-wazuh-mgr/vendor` and nothing
was added to the system Python.

**Offline** — with no route to cdnjs, the configuration editor loses syntax
highlighting but must still load, edit and save.

---

## Layer 5 — deployment

1. Deploy, then read the version back **from the target path itself**. A tar
   extracted without `-C` lands somewhere else, and a version check that reads
   the wrong copy reports success twice.
2. Restart the service and confirm it comes up.
3. On a cluster: sync rules to the worker, reload both nodes, and verify on the
   worker as well. The cluster synchronises `etc/rules` and `etc/lists` but not
   `ossec.conf`, and it does not reload a worker's analysisd.
4. `wazuh-analysisd -t` must be clean, with no new warnings.
5. Confirm a rule that should fire still fires. A list rename or a moved file
   stops nothing: the rule loads and simply never matches. Read the reload
   response — analysisd names the list it could not load and the rule it will
   ignore, as a warning on a reload that otherwise reports success.

---

## Layer 6 — detection rules, on a live manager

The suite checks that pack rules are well formed: they parse, their IDs are
unique, no pack depends on another pack's rules, no level 0 or 1 rule sits under
a built-in parent with nothing but "the field exists" as its condition, and the
agent-side ignore patterns use only the syntax syscheck understands. It cannot
check that a rule fires. That needs a manager, and for file-integrity, auditd and
Sysmon event 29 rules it needs a real event, because `wazuh-logtest` replays one
log line through the decoders and those events never pass through one.

`wazuh-logtest` on 4.14 cannot replay a Windows eventchannel event at all: it
decodes the JSON as plain `json`, so no Windows rule is ever reached, whatever
`log_format` and location are given. Since 1.39.0 the sandbox replays them the
way an agent sends them instead: a case with `"win"` goes to the container's
analysisd queue as queue type `f` with the event's XML, and analysisd's own
`windows_eventchannel` decoder builds `win.system` / `win.eventdata` from it
(verified with event XML exported from a real Windows 11 host). Older Windows
chains are also checked in the suite, against values shaped exactly as
analysisd decodes them (two backslashes per separator), and on a host with a
real event. Rules with `<time>` / `<weekday>` give `expect_by_clock`; the
expectation is chosen from the container's clock.
`tools/win_replay.py` replays a manager's own Windows events (its alerts.json or
archives) the same way, optionally on a copy of that manager's ruleset plus
candidate packs, and lists every event whose verdict differs: on a week of real
Sysmon events (2,086) it reproduced production for all but frequency rules and
a rule changed since.

Before a pack goes near a manager, `tools/pack_sandbox.py` runs it in a
throwaway Wazuh manager container (`up`, `install`, `test`, `down`; it needs
docker and the `wazuh/wazuh-manager` image). `install` fails on any error or
warning from `wazuh-analysisd -t`, because a warning is how analysisd reports a
rule it is ignoring. `test` replays `tests/pack_cases/<pack>.json` through
`wazuh-logtest`: real lines (sanitised) and synthesised ones, a near miss for
every rule that matters, `repeat` for frequency rules, and several lines joined
by a newline for a sequence in one session. Every pack from 1.13.0 on is checked
this way before release. Since 1.14.0 a case can also carry `"fim"` instead of a
log line: the tool sends that syscheck event into the container's own analysisd
queue and judges the alert it writes (the sandbox logs from level 1, so quiet
rules can be named), with optional log lines sent first for a correlation; and
`before` lines can each name their own location, for correlations across hosts,
through one logtest session over its socket. What is still out of reach (the
`ignore` interval, the agent-side `<ignore>` and `out_format`) is checked by
feeding files to the container's own logcollector, or on a host.

Check both sides of every scenario: the rule that should fire, and the near miss
that should not. On a cluster, repeat the Windows scenarios on the worker, which
is usually the node processing Windows agents.

| Pack | Scenario | Expect | How |
|---|---|---|---|
| portable-detect | a program run from `Downloads` | 906100 (6); launched from Explorer 906106 (9) | suite, then a real event |
| portable-detect | a program run from inside a zip opened in Explorer (`Temp\Temp1_x.zip\`) | 906170 (10), **not** 906102 | suite, then a real event |
| portable-detect | a program run from `C:\Users\<u>\Tools\` / from `…\target\debug\` | 906171 (5) / 906172 (0) | suite, then a real event |
| portable-detect | a remote-access product (AnyDesk) run from `Downloads`; the same with its original file name approved | 906175 (12); approved 906140 (3) | suite, then a real event |
| portable-detect | `ngrok.exe` run from `Downloads` | 906176 (12) | suite, then a real event |
| portable-detect | `x.zip:Zone.Identifier` with `ZoneId=3`; the same under `Temp\WinGet\` | 906122 (7); 906123 (0) | suite, then a real event |
| portable-detect | `sftp-server.exe` writes `x.exe` to `Downloads`; PowerShell writes it | 906124 (5); built-in 92203 | suite, then a real event |
| portable-detect | `notepad.exe` copied to `Downloads\test.pdf` | 906183 (10) | real event, Sysmon 15 with the pack's filters |
| portable-detect | the channel watchdog run while nothing started after the agent; run with `-Owners notepad.exe` just after starting Notepad | nothing, and no PowerShell 4100 warning; the agent restarts and 906190 (3) arrives | real event; the task's `LastTaskResult` is 0 |
| portable-detect | an Application event from `jt-channel-watchdog` with type ERROR | 906191 (9) | real event, `eventcreate` |
| portable-detect | a `.json` written to the user Temp; an `.exe` written there | 906167 (0); 92213 (15) still | suite, then a real event |
| portable-detect | a file created in `/root/.ssh` | built-in 554 is written (the 906200 regression) | real event |
| portable-detect | `chmod +x` on a file in a home directory; a 0755 file in `/tmp`; a 0644 `.bin` in `/tmp` | 906201 (8); 906202 (10); nothing from 906204 | real event |
| portable-detect | a binary run from `/tmp`; `bash /tmp/x.sh` with the interpreter rules on | 906211 (12); 906213 (10), not both | real event, auditd |
| malware-hash | a file whose SHA-256 is in the list lands in a monitored directory | 100141 (12) | real event, with a test hash added to the list and the ruleset reloaded |
| zimbra | a listed stock file has its permissions changed; then its contents | nothing; 100808 (13) | real event, a temporary directory and list entry, reverted afterwards |
| ioc | a listed address gets a 404; a POST served 200; static content; an address listed only by a `/16` prefix; an unlisted address | 906040 (5); 906023 (12); 906041 (6); 906040; nothing | wazuh-logtest with a real JSON access line |
| ioc | sshd login success from a listed address; from an unlisted one; a failure from a listed one | 906050 (14); 5715; 5760 | wazuh-logtest |
| ioc | on a worker, the master rewrites the list | one reload within five minutes, then silence | `--reload-if-stale` run by hand three times |
| portable-detect | Defender's update binaries under `C:\Windows\SystemTemp\<GUID>\` running as SYSTEM; the same file name at Medium integrity | 906168 (0); 906104 (10) | suite, with the production events' values |
| portable-detect | a program run from `C:\Windows\Tasks\`; from `spool\drivers\color\` | 906174 (12); Defender blocks the second itself (62123) | real event |
| portable-detect | logged in over SSH as the user: a script uploaded into Temp, a repository cloned there, Add-Type; Add-Type again as SYSTEM | 906128 (10); 906127 (3); 906126 (6); 906129 (6) -- and no 92213 (15) | real event |
| portable-detect | a pytest fixture run from `/tmp/pytest-of-root/...`; the same event with the path changed to `/tmp/x9/` | 906237 (3); 906211 (12) | wazuh-logtest with a real joined audit event |
| portable-detect | a 234-byte `pip` and a 27 KB `wheel` created in `/tmp/tmpXXXX/bin/` | 906238 (3); 906202 (10) | real event (FIM) |
| portable-detect | programs started through WMI (parent WmiPrvSE) from `C:\JtwmRoot\`, the Recycle Bin, `C:\Windows\tracing\`; `ngrok.exe` from the root folder | 906177 (3); 906178 (10); 906174 (12); 906176 (12). Before 3.4 all four ended at the built-in level 0 rule 92069 | real event, after merging the 3.4 Sysmon fragment |
| portable-detect | on a Linux host with the 3.4 auditd file: a program run from `/run/user/0` in a session opened after the rules were loaded; from `/var/crash` | 906211 (12) for both | real event |
| any pack with a list | the list after the nightly update | `.cdb` newer than the text on every node | `ls -l etc/lists` on each node |
| any pack with an active response | enable it, then look at `ossec.conf` on every node; disable it | the marked block on every node and the configuration valid; then the file exactly as before | the pack detail page, then `cat etc/ossec.conf` on each node |

---

## Layer 6b — the pack release gate: installed the way a customer installs

`tools/pack_sandbox.py` copies one pack's files into a throwaway manager. A
customer instead runs the tool's install route on a clean manager, with every
pack, on whatever 4.x release they have, updates from an older release, and
runs a cluster whose worker the setup guides must bring along. None of that
was exercised before a release. `tools/pack_gate.py run` does it in throwaway
`wazuh/wazuh-manager` containers and exits non-zero on any failure:

| Scenario | What it proves |
|---|---|
| fresh-4.12.0, fresh-4.13.1, fresh-4.14.x | Every pack installs through `POST /api/packs/<id>/install` with a real API session; `wazuh-analysisd -t` prints no ERROR or WARNING; every pack is recorded as current; every agent group is registered; every schedule the install reported exists; every script compiles and starts with the manager's system python; every MITRE ID is in that version's database; every `tests/pack_cases/*.json` case passes against the one manager holding all packs. |
| no-cron | On a manager without `/etc/cron.d` (the official container image) an install does not report a schedule it did not write. |
| upgrade | The packs of the previous minor release, installed by that release's tool, update to the working tree through `POST /api/packs/<id>/update`, then the same checks and replay. |
| cluster | A master and a worker: the tool declares lists on the worker over the API; each pack's documented worker steps are carried out as written; the worker loads every list without warnings, holds the scripts and schedules the guides name, and gives the master's replay results. |

Cases that add test-only list entries (`sandbox_lists`) are replayed one pack
at a time with only their own entries loaded; loaded together, one pack's
test addresses become every other pack's threat-list hit. On the worker
those entries are written on the master and copied by the cluster, as a
worker's own etc/lists is overwritten within seconds. A case whose line a
neighbouring pack is meant to take carries `"with_all_packs": {"expect_rule",
"expect_level", "why"}`, which the gate uses and `pack_sandbox.py` ignores. A case that relies on a built-in rule an older manager lacks carries `min_wazuh`, and one whose result differs on an older manager carries `on_older`.
The report is in
`temp/pack-gate/<date>/` (`SUMMARY.md` and one JSON per scenario; `--resume`
skips finished scenarios). A full run takes about two hours on a shared
10-core machine and uses at most four containers.

Run it before every release that changes a pack, the tool's pack routes, or
the supported Wazuh versions:

    python3 tools/pack_gate.py run
    python3 tools/pack_gate.py run --versions 4.14.9 --only jt-zimbra,jt-linux-integrity --skip upgrade,cluster

## What is not covered

Stated plainly, because a test plan that implies more coverage than exists is
worse than a short one.

- **Browser automation covers the main journeys only.** Layer 4 drives a real
  browser through 31 journeys; everything in Layer 4b is still checked by hand.
- **The success paths of destructive routes are not exercised in CI**, for the
  reason given in Layer 1.
- **No load or concurrency testing.** Behaviour with thousands of agents, or with
  two operators editing one configuration, is unmeasured.
- **No upgrade testing across versions.** Installing over an older release is
  verified by hand.
- **The packs' detection rules are not tested against sample logs in the offline
  suite.** They are tested in the sandbox described in Layer 6, which needs docker
  and is run by hand before a release, and the scenarios listed there are verified
  on a manager. A sandbox holds the built-in ruleset and one pack, so a pack that
  passes alone can still be shadowed by another pack or a site rule in place.
