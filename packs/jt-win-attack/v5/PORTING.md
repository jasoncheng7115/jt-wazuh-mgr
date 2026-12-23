# jt-win-attack on Wazuh 5.x (beta)

Source: jt-win-attack 1.0.1 (4.x, rules 134000-134099). Tested on the 5.0.0 GA test machine with
`tools/pack5_dev.py all jt-win-attack`: **200/200 cases pass** (190 of the 193 cases of
`tests/pack_cases/jt-win-attack.json`, the four earlier events of the burst case as cases of their
own, and 6 added for 5.x). 5.x support is beta until it has run against real 5.0 agents.

## Design: rules over the standard windows integration

The 4.x rules sit on Windows events Wazuh decodes itself (Sysmon, System, Defender). On 5.x a 5.0
agent sends the native event XML and the **standard** `windows` integration decodes it
(`decoder/windows-event/0` -> `windows-sysmon` / `windows-eventlog` / `windows-defender`). The Sigma
rules of this pack run over that output: every rule selects `wazuh.integration.name: windows` plus
`event.code` and `event.dataset`, so it never matches another integration's events.

Exception, `decoder/jt-win-attack-sysmon/0` (child of jt-core): Sysmon events **4** and **255** only.
The standard decoder drops the fields the 4.x rules need (event 4 State: started and stopped are the
same event; event 255 ID). This decoder writes `service.state` (lower case), `error.id`,
`error.message`, and discards what no rule reads (Sysmon starting, and the IMAGE_LOAD "Failed to find
process image name" race that 4.x rule 134027 quieted at level 2). The standard space still indexes its
own copy. The check accepts only Sysmon 4 / 255, so the decoder does not take events another pack
decodes (jt-ioc reads Sysmon 3 and Security 4624; jt-portable-detect only its watchdog's events).

### Field mapping found on GA (normalization output of the 4.x case events)

One backslash per path separator (4.x win.eventdata had two).

- Sysmon 1: Image -> `process.executable` (+ `process.name`), OriginalFileName ->
  `process.pe.original_file_name` ("-" stays "-"), CommandLine -> `process.command_line` (+
  `process.args`), ParentImage -> `process.parent.executable`, ParentProcessGuid ->
  `process.parent.entity_id`, ProcessGuid -> `process.entity_id`, User -> `user.domain` / `user.name`,
  Hashes -> `process.hash.*`. **IntegrityLevel is not mapped** (see 134085).
- Sysmon 11: TargetFilename -> `file.path` / `file.name`, Image -> `process.executable`.
- Sysmon 13: TargetObject -> `registry.path` (+ hive / key / value), Details -> `registry.data.strings`.
- Sysmon 6: ImageLoaded -> `file.path`, Signed -> `file.code_signature.valid` (boolean),
  SignatureStatus -> `file.code_signature.status`, Signature -> `file.code_signature.subject_name`.
- Sysmon 17 / 18: PipeName -> `file.name`. Sysmon 25: Type -> `event.reason`.
- Sysmon 22: QueryName -> `dns.question.name`, Image -> `process.executable`.
- Sysmon 16: only `event.code` / `message` (the configuration path and hash are not mapped).
- Sysmon 4: State **not mapped**; Sysmon 255: Description -> `process.pe.description`, ID **not
  mapped** (hence this pack's decoder).
- System 104: `event.code` 104, `event.dataset` system, `event.action` security-log-cleared; the
  cleared channel and SubjectUserName are not mapped.
- Defender 5007: New Value -> `registry.path` (the part before " = ") and `registry.value`.
- `event.original` is stored with `index: false` in wazuh-events-v5-*: a Sigma rule on it works in
  logtest but never in a detector, so no rule uses it.

### Matching: Lucene regular expressions

The 4.x rules are case-insensitive pcre2 (`(?i)`, `\b`, `\s`, look-aheads). On 5.0 GA, Sigma `|re` on a
keyword field **does** match (brief and CLAUDE.md say it never does: that was rc2, or `message`, which
is a text field). The stock 5.0 Windows rules use it the same way: Lucene regular expressions with
`[xX]` classes and `.*` at both ends. Measured on GA with probe rules (logtest):

- No `(?i)`, no `\b \s \d`, no look-around: case-insensitivity is written as classes (`[vV][sS]...`),
  `\b` as `(.*[^A-Za-z0-9_])?` / `([^A-Za-z0-9_].*)?`.
- A backslash in the value is matched literally (the detector escapes it), but the value must still be
  a valid Java regex when uploaded: a literal backslash is written `[\\]` (`\U...` would be refused),
  and `\.` does not mean a dot (write `[.]`).
- A **slash cannot be written** (not even `[/]`): the expression ends there and nothing matches. URLs
  are `https?:..`. An option prefix (`/` or `-`) is the range `[,-0]` (`{D}`: comma, dash, dot, slash,
  zero) where the word must be an option, otherwise "a character that is not a word character or a
  quote" (`{O}`).
- **Spaces are rewritten**: the detection output shows a space in the expression as `_ws_`, and a
  negated class with a space (`[^ ]`) matched a space. So no expression here contains a space or a
  tab: whitespace is `[^!-~]` (any character outside printable ASCII), a run of printable
  characters is `[!-~]+`. The stock rules avoid spaces too.
- `@ # & ~ < >` are operators (`v@` matched): written in classes (`[#]`).
- One regex value may be at most 1000 characters (upload refused): long alternations are a list.
- `|contains` / `|endswith` / plain values are case-sensitive; `|cased` is refused.
- **logtest searches, the detector (presumably) matches the whole value.** In logtest `delete`
  matched "vssadmin.exe delete shadows ..." and `.*quie` matched "... /quiet", so the logtest
  evaluator finds the expression anywhere; the stock rules are written for whole-value matching
  (`process.args|re: ".[hH]"` means the argument "/h", nothing else), as Lucene does. The patterns
  here are written for whole-value matching and checked to give the same answer on every case under
  both readings: where 4.x relied on an end anchor for a near miss (vssadmin shrinking to 20GB), the
  rule uses an exclusion instead (`not maxsize=<n>GB / TB / % / 1000+ MB`). In logtest the word
  boundaries at the very start and end are therefore not tested. A condition on "the first argument"
  (`tool()` in build_rules.py: 134010, 134011, 134047-134050) reads what follows the name of the tool,
  and only when the command line does not hold that name (or the copy is renamed) what follows the
  first word. Three 4.x near misses that only the start of the value separates are not in
  `cases.json`, because logtest would report them; the expressions were checked offline with
  whole-value matching on all 200 cases and on those three. Not checked with a real detector
  (the brief forbids creating one on the shared box).

`build_rules.py` holds the patterns in a readable form (lower case, `{B}` `{E}` `{M}` `{S}` `{O}`
tokens) and writes `rules/jt-win-attack.yml`; edit it and run `python3 build_rules.py`, not the YAML.

### One finding per event

4.x tried the sibling rules by level (high first), then in file order, and stopped at the first
match. Here every process-creation rule excludes the rules 4.x tried before it that can match the
same event (the same program, or a rule that looks only at the command line), with the negation
pushed down to single selections (`not (a and b)` -> `not a or not b`; on rc2 a negated group that
held another negation never matched, CLAUDE.md 5.x trap 10). Rules that look only at the command line
and the program rules exclude each other only for the programs they can plausibly run in (the
`binaries` argument of `rule()` and the table `CARRIES`: shells, plus netsh for 134035-134037, rundll32
for 134015, net for 134020 / 134021), because excluding all of them would pass the detector's limit of
**128 logical operators per condition** and repeat every expression in dozens of rules (see Limits). Two
rules that look only at the command line do not exclude each other. An event that fits two such rules
outside those programs gives two findings; none is lost. Examples: the renamed-binary twins (134002, 134005, ...) fire only when
the program is not the original name, 134095 (discovery tool) only when no command-line rule matched
(`net stop WinDefend` is 134020), 134081 not for unsigned drivers (134080), 134082 only for validly
signed ones, 134091 not for the programs of 134090.

## What was ported

59 Sigma rules (every 4.x rule of level 3 or more), 1 decoder, 1 monitor, no KVDB.
Levels: 4.x 3 -> informational, 8 -> medium, 10-12 -> high, 13-14 -> critical.

- 134001-134007 shadow copies, backup catalogue, boot recovery; 134010-134013 event logs;
  134015-134019 LSASS dumps; 134020 / 134021 security services and monitoring; 134025 / 134026 /
  134028 / 134029 Sysmon itself; 134030-134032 Defender exclusions; 134035-134037 firewall and
  portproxy; 134040 / 134041 Office starting a shell; 134045-134056 signed binary proxy execution;
  134060-134063 PowerShell; 134065 service ImagePath; 134070 / 134071 pipes; 134075 / 134076
  tampering; 134080-134082 drivers; 134085 / 134086 tscon; 134090 / 134091 DNS; 134095 discovery tool.
- **134096** (five different discovery tools from one parent within two minutes, 4.x frequency rule
  with same_field / different_field) is the Alerting monitor `monitors/jt-win-attack.yml`: findings of
  134095 grouped by `wazuh.agent.name` and `process.parent.entity_id`, 5 or more different
  `process.executable`, window 5 minutes (detectors write findings late). "Each different from the one
  before" became "five different tools". The monitor was built with lib/pack5.py and not run here
  (the brief forbids creating monitors on the shared box); `process.parent.entity_id` and
  `process.executable` are not yet mapped in the findings index until a finding carries them.
- **CDB list jt-win-attack-encoded-parents** (approved parents of encoded PowerShell, 134063): Sigma
  cannot look up a KVDB, and a decoder for Sysmon 1 would take every process event from other packs.
  The list is inline: `APPROVED` in build_rules.py (any letter case, single backslashes), used by
  134061 / 134062 (excluded) and 134063 (informational). The shipped entry is the 4.x placeholder.
  The 4.x "every backslash doubled" key rule does not exist here.

## Behaviour differences from 4.x

- **Built-in parents gone.** 4.x hung the process rules under 61603 and the level 0 siblings 92025,
  92028, 92042, 92069 (trap 18); 5.x rules are self-contained, so WMI-, netsh- or script-started
  programs are seen anyway. The 4.x built-in rules that took an event first (92057 PowerShell
  encoded by PowerShell, 92007, 92307, 62154, 63104 / 63105) belong to the standard space: their 5.x
  stock rules write their own findings, next to this pack's. To keep 4.x behaviour, 134061 / 134062
  exclude a PowerShell parent (4.x 92057 took those first). The stock 5.0 content already covers
  several of these techniques (the migration tool counted 40 of the 61 rules as covered by technique),
  so some events give a stock finding and a jt-win-attack finding.
- **tscon 134085 / 134086:** IntegrityLevel is not mapped; "as SYSTEM" is `user.name` SYSTEM.
- **134013 / 134025** titles cannot name the cleared channel, the user or the configuration file
  (not mapped).
- **Slashes, option prefixes, whitespace:** `[/-]x` became `[,-0]x` or "a character that is not a word
  character or a quote, then x"; `https?://` became `https?:` (and any two characters); base64
  `[a-z0-9+/]{20,}` (134061) became `[A-Za-z0-9+.-9]{20,}` (also takes a dot); `\s` became
  "a character outside printable ASCII" (also matches non-ASCII letters). A little broader than 4.x,
  never narrower. Values longer than 4096 characters are not indexed (keyword ignore_above), so a
  longer command line matches nothing.
- **Stopping a service (134020 / 134021):** sc and net may be followed by any one word before the verb
  (4.x: only a `\\host` after sc).
- **Driver signature:** 134081 tests `file.code_signature.status` against exactly `Valid` (what Sysmon
  writes), not case-insensitively.
- **134027** (level 2) is not ported; its events are discarded by this pack's decoder, and 4.x's side
  effect (keeping them away from 61643) has no 5.x counterpart.
- **4.14 agents:** a 4.14 Windows agent sends the event as JSON (`{"Message": ..., "Event": "<Event
  ...>"}`); on GA that shape is not decoded by the standard windows integration (normalization ends at
  wazuh-core / unclassified, probed with the case XML), so these rules see only 5.0 agents. Not checked
  with a real 4.14 agent connected to a 5.0 manager.

## Agent side

Unchanged: `agent/sysmon-jt-win-attack.xml` (optional Sysmon fragment) is what several rules need on
any version. The pack has no agent group or agent.conf.

## Limits

59 rules is more than the detector default of 50 rules: jt-wazuh-mgr's installer raises
max_rules_per_detector. The largest rule body is about 17 KB (limit 50 KB), the most logical
operators in one condition 105 (limit 128), the longest regex value under 1000 characters
(build_rules.py checks the last two).

**Cost of the expressions.** The detector compiles every regular expression once for each rule it is
used in, when the rules are written and again when they are searched. Compiled once per use with
Lucene 9.12.3 on a development machine, this file takes about 9 s of CPU (118 different expressions, 539
uses). Two expressions with many alternatives between two `.*` once took it to 40 s. After changing a
pattern, look at an expression that combines a long list of programs, a list of names and free text
between them: splitting it into a list of simpler ones is much cheaper. Not measured on a real
detector.

## Cases

Built from the 4.x "win" cases as the event XML a 5.x agent sends (the same XML tools/pack_sandbox.py
builds; not yet compared with a real 5.0 agent's event): `decode: standard`, queue 102, location
EventChannel, except Sysmon 4 / 255 which go through this integration's decoder. Cases whose 4.x
command line was in data_b64 keep the whole XML in `event_b64`. Near misses and events that ended at a
4.x built-in rule expect no finding of this pack. The burst case is five cases (each a 134095
finding; the burst itself is the monitor). The three Sysmon 4 / 255 events this pack's decoder drops
also check `wazuh.space.event_discarded` (logtest still evaluates the rules on a discarded event).
Added for 5.x: upper-case path and command line, an upper-case dump file name, PowerShell started by
PowerShell with an encoded command (4.x 92057: no finding here), `net stop WinDefend` (134020, not the
discovery rule), Word starting PowerShell that downloads and runs code (134040 only, not also 134060),
and shadow storage of exactly 1000 MB (no finding).
With 1.0.1 came 69 cases: quoted programs and arguments, the argument forms of msiexec, and near misses
where a word of the rule stands in another place of the command line (a property value, a path, a URL, a
commit message). Titles name the program, its parent and the account, not the command line, as in 4.x.
