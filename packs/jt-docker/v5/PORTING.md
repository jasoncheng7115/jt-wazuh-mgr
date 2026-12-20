# jt-docker on Wazuh 5.x (beta): porting notes

Ported from jt-docker 1.1 (4.x) and tested on the shared **5.0.0 GA** test machine with
`tools/pack5_dev.py all jt-docker`: **127/127 cases pass** (111 derived from
`tests/pack_cases/jt-docker.json`, the 108 cases and the 3 sequences, plus 16 written for 5.x).
5.x support is beta until it has run against a real 5.0 agent.

## Where the events come from on 5.0, and why the pack decodes them itself

- **Docker API events** (docker-listener wodle). The 5.0 standard space has a `docker` integration
  (`decoder/docker/0`, 15 rules), **disabled by default**. One of its rules ("Command executed inside
  Docker container", medium) fires on **every** `docker exec`, the daemon's own healthchecks included
  (92 % of all exec events at one site), and standard rules cannot be lowered from another space.
  The point of jt-docker is to keep that flood quiet, so the pack has its own decoder
  `decoder/jt-docker-events/0` (under `decoder/jt-core/0`). It writes the same WCS fields as the
  standard decoder (`event.code` = the Action with the trailing space trimmed,
  `orchestrator.resource.type`, `container.id/name/image.name`, `network.name`,
  `process.exit_code`), so dashboards built for either read both. The standard decoder also drops
  what the 4.x rules need (kill signal, network driver type, the reloaded insecure registries,
  docker-listener status messages); this decoder keeps them (`event.reason`, tags, `message`).
  **Keep the standard docker integration disabled** while this pack is installed, otherwise every
  event is indexed twice and every healthcheck is a medium finding again.
- **dockerd / containerd log** through syslog: `decoder/jt-docker-daemon/0` (under
  `decoder/jt-syslog/0`, program `dockerd` or `containerd`, any time zone, as the 4.x third `docker`
  decoder). The standard `containerd-daemon` decoder (disabled) takes only bare UTC containerd lines
  and has no rules; there is no standard dockerd decoder.
- **Posture check** (`agent/jt-docker-posture.sh`, wodle command tag `jt-docker-posture`):
  `decoder/jt-docker-posture/0` (under `decoder/jt-core/0`), only for location
  `command_jt-docker-posture`, as in 4.x.
- **File integrity of the daemon configuration**: decoded by the standard `wazuh-fim` integration
  (`decoder/wazuh-fim-legacy/0` takes the 4.x agent's syscheck JSON: `file.path`, `event.action`
  created / modified / deleted, the diff in `file.diff`). The rules select
  `wazuh.integration.name: wazuh-fim`; the FIM cases use `decode: standard` (queue 8, location
  `syscheck`), so they were **replayed**, not skipped.
- auditd (4.x 132650, a level 2 lowering of the built-in 80710 for dockerd's veth records): the
  auditd record belongs to the standard auditd integration; not ported (see below).

Integration category `system-activity` (like the standard docker integration); the wazuh-fim events
land in the same index, so `detector.yml` lists only `wazuh-events-v5-system-activity`.

## What was ported

- **Decoders**: 3 (`jt-docker-events`, `jt-docker-daemon`, `jt-docker-posture`). **KVDBs**: none
  (the 4.x pack has no CDB list). **Monitors**: none (the only 4.x frequency rules, 132602 and
  132615, were level 2 quieting rules, see below).
- **The 4.x patterns run in the decoders**, as RE2 rewrites of the pcre2 rules (Sigma on 5.0 has no
  working `|re` and is case sensitive). Each decoder sets exactly **one** classification tag
  (`jt-docker.*`, listed in each decoder's header comment) in the order the 4.x siblings were tried
  (level first, then load order), guarded by `not_exists($_dk.c)`; so one event gives one finding,
  as in 4.x. Examples of the order: a container event of a miner image (132627) wins over every exec
  rule; the level 12 exec rules (download-and-run, reverse shell, escape, miner) are tried before
  the quiet healthcheck class, so a probe-shaped command piped into a shell still alerts.
- Lookaheads rewritten without lookahead:
  - 132601 (healthcheck): the curl/wget branch allowed `://` only right before the loopback host
    (`(?!://)` at every argument character). Here the argument run is a small automaton that never
    contains `://` (after `:` one `/` may follow, never two), with `${VAR:-default}` expansions
    atomic as in 4.x. Tested: a second external URL before or after the loopback one is not a
    healthcheck; `-H Host:app.example.com` is.
  - 132622 (insecure registries other than loopback): a prefix trie of the loopback forms
    (`127.`, `localhost` and `::1` / `[::1]` followed by `:`, `"` or `/`).
  - 132640 / 132641: the `host="tcp://..."` value at the end of the line is extracted, then
    checked against the loopback pattern.
  - 132642 `(?!/)` and 132645 / 132683 `29.8.[01](?!\d)`: character classes.
- **Rules** (`rules/jt-docker.yml`, 47 Sigma rules, each tagged `jt.rule.<id>` and
  `jt.pack.jt-docker`):
  - docker exec: 132603, 132604, 132605, 132606, 132607, 132608, 132609, 132610;
  - other Docker API events: 132620, 132621, 132622, 132623, 132624, 132625, 132626, 132627, 132628,
    132629;
  - dockerd log: 132640, 132641, 132642, 132643, 132644, 132645;
  - file integrity: 132660, 132661, 132662, 132663;
  - posture: 132682, 132683, 132684, 132685, 132686, 132687, 132688, 132689, 132690;
  - **Wazuh 4.x built-in rules the pack relied on** (as jt-proxmox did with 87201), tagged with the
    built-in id: 87907 (any other docker exec), 87908 (bash / sh / dash shell), 87924 (kill / die that
    is not routine), 87928 (network connect), 87932 (pull), 87901 (create), 86003, 86004, 86005,
    86006 (dockerd errors and fatal lines). In 4.x the pack's rules were children of these; with
    the standard docker integration disabled nothing else would report them.
  - The 4.x 1.1 compatibility parents 132611-132614 (for managers before 4.14, which read
    `docker.status`) have no 5.x meaning: their behaviour is the built-in rules above.
- Levels: 4.x 3-4 -> informational, 5-6 -> low, 7-8 -> medium, 10-12 -> high.
- Login tags: none (no event of this pack is a login attempt).
- 132662 (a daemon configuration diff adds `tcp://`): 4.x `(?m)^>.*tcp://` on the diff. On 5.0 GA
  a Sigma value containing a newline is mis-evaluated (tested: `"*\n>*tcp://*"` matched a diff
  whose `tcp://` is only in a removed line, and a longer newline value matched every event, even
  without `file.diff`), so the rule uses `file.diff: "*> *tcp://*"` (a `> ` before `tcp://`;
  wildcard segments are ordered, tested). Approximation: a removed line with `tcp://` in a later
  hunk than an added line also matches. 132660 / 132661 use `(nodiff or not tcp)` because a
  negated selection on a missing field never matches (tested, as 4.x trap 3).

## Not ported, and why

- Below level 3: 132601 (healthchecks, level 1; tagged `jt-docker.exec-healthcheck`, no finding),
  132602 / 132615 (same command repeated in the same container within an hour, level 2), 132650
  (auditd veth), 132680 / 132681 (level 0 bases), the built-in 86001 / 86002 (info / warning).
- **132602 / 132615, repeat quieting**: needs per-event correlation, which 5.x rules do not have,
  and a monitor cannot suppress findings. Every non-healthcheck exec of a poller is now an
  informational 87907 finding (4.x: one level 3 per poller per hour). The cases expect 87907 for
  the repeats.
- **132650** lowered the standard-ruleset 80710 (promiscuous mode) for dockerd's veth records;
  5.x standard rules cannot be lowered from another space. Whether 5.0's auditd integration raises a
  finding for these records is the standard space's business (cases 77, 78 expect no jt-docker
  finding).
- **First time seen (fts)** of the posture rules 132682-132690: 5.x has none. Every posture run
  (hourly) gives the finding again while the container runs (the case "same posture again" now
  expects 132684 a second time). Options for later: let the posture script report only changes
  (needs a state file on the agent), or deduplicate in the dashboard / alerting.
- The other Wazuh 4.x built-in docker rules (destroy, export, commit, copy, pause, volume and secret
  removal...) were never part of the pack; their 5.x equivalents are in the disabled standard docker
  integration (see open questions).
- Windows eventchannel cases: none in the 4.x file. FIM cases: all replayed (see above); the two
  `with_all_packs` variants (jt-linux-integrity 132950) are not relevant on 5.x.

## WCS field choices

- Docker events: `event.code` (Action, trimmed), `event.action` `exec-start` for an exec,
  `event.category` / `event.type` process / start, `process.command_line` (the command after
  `exec_start: `), `orchestrator.resource.type`, `container.id` (Actor.ID; for a network event the
  attached container), `container.name`, `container.image.name` (container events: the image;
  image events: the reference or sha256 id), `network.name`, `process.exit_code` (long),
  `event.reason` (`signal N` of a kill; `insecure registries [...]` of a reload), `host.name` (the
  daemon of a reload), `message` (docker-listener status), `event.dataset` `jt-docker.events`.
- dockerd log: `log.level`, `message` (the msg text), `error.message` (`error-response=` or
  `error=`), `url.original` (`tcp://...` of a listener without `--tlsverify`), `service.name` /
  `service.version` (the "Docker daemon" start line), `event.dataset` `jt-docker.daemon`; the
  syslog header fields from `jt-syslog` (`host.hostname`, `process.name`, `process.pid`).
- Posture: `container.name`, `container.image.name`, `message` (the whole line without the
  prefix: flags and binds), `service.version` (daemon line), `event.kind` `state`,
  `event.dataset` `jt-docker.posture`.
- `tags`: the classification (`jt-docker.*`).

## Engine notes (5.0 GA)

- Helper string arguments unescape backslashes once: a regex backslash is written `\\`, a single
  quote `\\x27`. The decoder YAML was generated from readable patterns with that escaping; when
  editing a pattern by hand, keep it. `contains()` takes a literal (no `\x27`), so a pattern with a
  quote uses `regex_match`.
- A field whose JSON key has a hyphen (`insecure-registries`) is readable as
  `$_tmp_json.docker.Actor.Attributes.insecure-registries`; the key with a space (`"Wodle event"`)
  is not, so that status line is matched on `event.original` (only when the docker object has no
  Type and no Action, so a label cannot fake it).
- In a check, `AND` binds tighter than `OR`: every classification condition is parenthesised.
- `file.diff: null` matches an event without a diff.

## Cases

`cases.json`: each 4.x case keeps its line (`event`, or `event_b64` for the 9 lines a virus scanner
flags, never written in clear), `location`, the expected rules (`rules`), `from4x` and the 4.x note
with a `[5.x: ...]` remark where the expectation changed (level < 3 rules, the repeat rules, fts,
the standard auditd / FIM rules). Sequences and `repeat` cases replay their last line once. FIM
cases are built as 4.x agent syscheck events (`queue` 8, `decode: standard`). 16 new 5.x cases:
WCS field checks for each decoder, the healthcheck automaton (IPv6 loopback, an extra external URL,
a colon in an argument), the trimmed trailing space, exit code and signal fields, three
insecure-registry shapes, 29.8.1 vs 29.8.10, a containerd fatal line, the posture daemon version,
and one standard-space copy (no jt-docker finding).

## Open questions

- Not verified with a real 5.0 agent: that the docker-listener wodle still sends the same JSON
  (the standard decoder's description says so), the location the wodle command gives the posture
  output (`command_jt-docker-posture` assumed, as in 4.x), and dockerd lines through a 5.0 agent's
  journald input (only the syslog shape is decoded).
- Should the pack also cover what the disabled standard docker integration reports (container
  destroyed, filesystem exported, image committed, files copied, secret / volume removed, pause),
  so that it can stay disabled without losing those? Not done: they were never jt-docker rules.
- An event this pack decodes may also be decoded by the standard space (generic syslog for the
  dockerd lines), and so indexed twice; not measured.
- Posture findings repeat every hour (no fts); for privileged or socket-mounting containers that is
  one high finding per container per hour.
- 87907 for every non-healthcheck exec: keep it informational, or drop it and rely on the indexed
  events?
- Detector size: 47 rules, under the default 50 rules per detector.
