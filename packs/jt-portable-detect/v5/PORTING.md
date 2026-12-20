# jt-portable-detect on Wazuh 5.x (beta): porting notes

Ported from jt-portable-detect 3.7.1 (4.x) and tested on the shared **5.0.0 GA** test machine with
`tools/pack5_dev.py all jt-portable-detect`: **159/159 cases pass** (128 derived from
`tests/pack_cases/jt-portable-detect.json`: the 120 cases, of them 84 Windows, 19 file integrity,
17 auditd, with 8 file integrity cases replayed a second time as 5.0 agent events; plus 31 written
for 5.x). 5.x support is beta until it has run against real 5.0 agents.

## Where the events come from on 5.0

The 4.x pack had (almost) no decoders: its rules sat on Wazuh's own eventchannel, syscheck and
audit decoding. On 5.0 those events are decoded by **standard-space integrations**, and this pack's
Sigma rules read that output (the rules select `wazuh.integration.name`):

- `windows` (decoders windows-event, windows-sysmon, windows-applocker, windows-defender): Sysmon
  events 1, 11, 15, 22, 29, AppLocker 8003 / 8004 / 8006 / 8007, Defender 1121 / 1122. The 5.0 agent
  sends the native event XML; the cases are that XML, built from the 4.x case data as
  `tools/pack_sandbox.py` builds it (queue 102, location `EventChannel`).
- `wazuh-fim`: file integrity, both the 4.14 agent's legacy syscheck JSON (queue 8,
  `decoder/wazuh-fim-legacy/0`) and the 5.0 agent's event (queue 56, `decoder/wazuh-fim/0`).
- `auditd`: the merged SYSCALL / EXECVE / CWD / PATH line (queue 1).
- **one decoder of its own**, `decoder/jt-portable-watchdog/0` (under `decoder/jt-core/0`), for the
  Application log events of `agent/jt-channel-watchdog.ps1` (906190-906192): the standard windows
  decoder maps neither the provider nor the text of an Application event, and `event.original` is
  not visible to Sigma (tested: `event.original|contains` never matches), so on standard output
  the watchdog's event 100 could not be told from any other program's event 100. The decoder's
  check names the provider (`<Provider Name='jt-channel-watchdog'`, either quote), so it takes no
  other Windows event from another pack (one decoder takes a line, CLAUDE.md 5.x trap 13); it
  writes `event.code`, `host.name`, `log.level` (2 error, 3 warning), `message` (the text),
  `event.provider`, `event.dataset` `jt-portable-detect.watchdog`.

Every standard event the rules read lands in `wazuh-events-v5-system-activity` (integration
category system-activity), and so do this integration's watchdog events: `detector.yml` lists only
that index.

### Field mapping found on GA (probed with /logtest/normalization)

- Sysmon 1: `process.executable` (Image), `process.parent.executable`, `process.command_line`,
  `process.args`, `process.pe.original_file_name` ("-" stays "-"), `process.pe.product`,
  `process.pe.description`, `process.pe.company`, `process.hash.sha256` (only when Sysmon hashes
  with SHA256), `user.name` / `user.domain`, `host.name`. **IntegrityLevel** only inside
  `event.reason` = `IntegrityLevel=<x> LogonId=<y> ...`, and only when the event has a LogonId
  (every real Sysmon 1 has; the 4.x cases had none, so the converter adds `LogonId`).
- Sysmon 11 / 29: `file.path` (TargetFilename), `process.executable` (Image). Sysmon 15: the same
  and `event.reason` = Contents (the Zone.Identifier text). Sysmon 22: `dns.question.name`,
  `process.executable`.
- AppLocker: `event.code`, `event.dataset` `applocker` (8003 / 8004) or
  `microsoft-windows-applocker/msi and script` (8006 / 8007, the standard AppLocker decoder takes
  only the EXE and DLL channel); **no file path or user** (they are in UserData, which the
  standard decoder does not map). The 5.x titles therefore name the host only.
- Defender 1121 / 1122: `rule.id` (the ASR rule GUID), `file.path` (Path), `process.executable`.
- FIM: `file.path`, `file.mode` (list of permission strings, e.g. `rwxr-xr-x`), `file.size`,
  `file.owner`, `file.hash.sha256`, `event.action` created / modified / deleted,
  `event.changed_fields` (`file.permissions`, ...; the same for both agent generations),
  whodata in `process.executable` / `user.*` (legacy agent).
- auditd execve line: `process.executable` (exe), `process.args` and `process.command_line` (the
  EXECVE argv), `rule.name` (the audit key; on a real line the key is followed by the 0x1d group
  separator, which the 4.x case lines had lost, so the converter puts it back), `user.id`.
  **The PATH records are not mapped** on an execve line (standard decoder description), so 4.x
  `audit.file.name` is replaced by the executable or any argument.

## The 5.0 GA Sigma engine (tested here, beyond CLAUDE.md 5.x traps)

- **`|re` works on GA** (rc2 trap 4 is out of date) and is a **Lucene** regular expression with
  partial-match semantics: no `(?i)`, no lookahead, no backreference, `&` is intersection, `^` and
  `$` only at the very start and end (`A$|^B` never matches; alternations go in a group), and **no
  backslash escape outside a character class**: `\\.`, `\\s`, `\\x5c`, `\\\\` outside a class all
  failed. Inside a class `[\\]` (two backslashes in the YAML value) is a literal backslash and
  `[^\\]` "anything but a backslash". Everything literal that is special is written as a class
  (`[.]`, `[$]`, `[(]`).
- Matching is case sensitive (`contains`, wildcards, `|re`). Windows paths and names are not, so
  **every letter of a Windows pattern is a class** (`[uU][sS][eE][rR][sS]`): the 4.x `(?i)`
  behaviour is kept, a lower- or upper-case path still matches (5.x cases).
- Limits: a regular expression may be **1000 characters**, a condition **4096 characters** and
  **128 logical operators**. The generator splits long regexes on their widest alternation (a list
  of regexes is their OR) and merges selections on the same field.
- Wildcards: `?` and `*` work, `*` crosses backslashes; a backslash before `*` escapes it, so a
  path wildcard is written `C:\Users\\*` (`C:\Users\*` never matches).
- **A `/` inside a `|re` value breaks the whole rule** (Lucene regexes are written between slashes;
  every Linux rule whose condition held one never matched, not even its positive parts). Linux
  paths are matched with `startswith` / `endswith` / wildcards instead, and the few regexes use a
  "punctuation" class (`[^-a-zA-Z0-9_ .]`) where 4.x had a `/`, or match `file.name` /
  `file.directory`. A `-` at the end of a class (`[0-9.-]`) did not work either; it goes first.
- `event.original` cannot be matched from Sigma at all.
- A negated selection on a missing field never matches (CLAUDE.md trap 15): NOT on the optional
  fields `process.pe.product`, `process.pe.description`, `process.hash.sha256`, `event.reason`,
  `rule.name` is written `(field: null OR NOT selection)`.

## How the rule tree was ported: `build_rules.py`

The 4.x pack is a rule tree: location rules under Sysmon event 1, the remote access / tunnel /
dual-use rules (906175, 906176, 906179, 906152, 906156, 906154, 906155) under every location rule,
the approved-tool lowering (906140-906142, 906144, 906145) under those, level 0 exclusions
silencing their parent, siblings tried level first. A Sigma rule is independent, so
**`build_rules.py` declares the 4.x tree once and derives each rule's condition as the path to that
node**: its own condition, not the earlier siblings', not its children's (negations pushed down to
the selections, common terms factored out). So one event gives at most one finding, the same one as
in 4.x. `rules/jt-portable-detect.yml` is generated: edit `build_rules.py` and run it
(`python3 packs/jt-portable-detect/v5/build_rules.py`); it refuses a rule over the GA limits.

## What was ported (82 Sigma rules, 1 decoder, 3 monitors, no KVDB)

- Sysmon 1, locations: 906100-906106, 906170, 906171, 906173, 906174, 906177, 906178, 906157,
  906158; exclusions 906107, 906108, 906109, 906168, 906169, 906172 (level 0: conditions only).
- Remote access, tunnels, dual-use: 906175, 906176, 906179, 906152, 906156, 906154, 906155; the
  approved-tool rules 906140, 906141, 906142, 906144, 906145; rundll32 / regsvr32: 906114-906116;
  WinRAR CVE-2023-38831: 906185.
- Sysmon 11: 906117, 906118, 906124, 906125-906129, 906138, 906159, 906164, and **the Wazuh 4.x
  built-in Sysmon file-creation rules the pack tuned**, tagged with the built-in id: 92200, 92201,
  92203, 92204, 92205, 92207, 92213, 92217 (with 92216, level 0, as a condition). Wazuh 5.0 has no
  standard rule for executables dropped in Temp, Users\Public or the Windows folder (the standard
  space has 14 Windows rules, none on Sysmon 11), and the pack's exclusions (906160-906167,
  906136, 906137) only make sense against them; as jt-docker did for the built-in docker rules.
  Not ported from that built-in file: 92202, 92206, 92208-92212, 92214, 92215, 92218-92227 (not part
  of what this pack tuned; a 5.x port of the built-in Sysmon detections belongs elsewhere).
- Sysmon 15: 906121, 906122 (exclusion 906123). Sysmon 29: 906181-906184. Sysmon 22: 906153.
- AppLocker 906110-906113, Defender ASR 906186 / 906187, channel watchdog 906190-906192.
- File integrity (Linux / macOS): 906201-906207, 906214, 906215, 906238 with the exclusions 906220,
  906221, 906222, 906224, 906232, 906233, 906234, 906239. **906234 keeps the 4.x list of build /
  test toolchain scratch directories word for word** (the `BUILD_TMP` list, the same list as 906237
  and jt-zimbra 100810; keep them identical).
- auditd: 906210, 906211, 906213, 906235, 906236, 906237 (exclusions 906230, 906231).
- **Monitors** (`monitors/jt-portable-detect.yml`): 906150 (5 x 906100 on one host in 10 minutes),
  906151 (5 x 906101), 906212 (6 x 906210). They count findings whose final rule is the counted one,
  as 4.x if_matched_sid counts only events that ended there (an approved tool never counts).
  Checked on GA with an unsaved `POST _plugins/_alerting/monitors/_execute?dryrun=true` of each
  body (compiles and runs; no findings of this pack exist there, the pack was not installed in the
  custom space).
- Levels: 4.x 3-4 informational, 5-6 low, 7-9 medium, 10-12 high, 13-15 critical (92213 is the only
  critical).
- Login tags: none (no event of this pack is a login attempt).

## Approved tools (4.x CDB lists): no KVDB

`lists/jt-approved-portable` (OriginalFileName or full path) and `lists/jt-approved-portable-hash`
(`SHA256=<hash>`) were CDB lookups in the rules. A KVDB lookup exists only in decoders, and these
rules run over standard-space events, which no decoder of this pack sees. So the generator reads the
two 4.x list files and writes their values into the `approved_name`, `approved_path` and
`approved_hash` selections (exact, case-sensitive match, as CDB match_key was). **To approve a tool
on 5.x: add it to the 4.x list file and run `build_rules.py` again**, then reinstall the pack. The
hash list ships only its placeholder, so `approved_hash` holds a value that never occurs. Size: far
below the KVDB 100 KB limit anyway.

## Differences from 4.x (each covered by a case where possible)

- **906126 / 906129 (PowerShell Add-Type)**: 4.x required the folder and the DLL to have the same
  8-character name (`Temp\5vcfss1u\5vcfss1u.dll`, a backreference). Lucene has none, so any
  8-character folder with an 8-character DLL written by csc / PowerShell is the Add-Type shape
  (level low instead of the 92213 critical). The 4.x near-miss case `abcdefgh\12345678.dll` now
  expects 906126.
- **4.x `\b` word boundaries** (906175 product names, 906152, 906114) are written as "start or a
  non-word character before, end or a non-word character after".
- **906144 / 906145** (an approved remote access / tunnel / dual-use tool, informational): derived
  from the tree their condition is over the 128-operator limit, so they are written as "a G rule
  matches, in any location the G rules hang under, and the tool is approved". An approved tool in
  a path a level 0 exclusion silences (WinGet staging, Defender staging, ...) gives an
  informational finding instead of none, and one that also matches 906185 / 906114 / 906115 gives
  two findings.
- **906213 / 906230 / 906231 / 906236 / 906237 (auditd)**: 4.x read `audit.execve.a0`, `a1` and the
  PATH record `audit.file.name`; 5.0 maps neither the PATH record nor argument positions on an
  execve line. 906213 matches `process.command_line` starting "interpreter /tmp/..." (a0 then a1),
  the exclusions match the executable or any argument. An execve line whose argument list was
  split by auditd (aN_len) has no command line on 5.x.
- **Linux paths without regex slashes**: 4.x `[^/]+` (one segment) became a wildcard (`/home/*/*`, which
  also accepts deeper paths) or a "punctuation" class, and the case-insensitive Downloads / Desktop /
  Documents of 906205-906207 are listed as Downloads, downloads and DOWNLOADS (Linux and macOS
  folder names are case sensitive in practice).
- **Built-in level 0 siblings of Sysmon 1** (92025, 92028, 92042, 92069, trap 18) do not exist on
  5.x: every Sysmon 1 event reaches the location rules, so the WMI cases need nothing special.
- **AppLocker** findings have no file path or user in the title (not mapped by the standard
  decoder); the path is in the indexed event's `event.original`.
- **Defender ASR**: the GUID list matches upper or lower case, with or without braces.

## Not ported, and why

- Below level 3: 906180 (Sysmon 29 base, level 1), 906132 (inventory summary, level 2) and every
  level 0 exclusion (they are conditions of the rules they silenced).
- **906130, 906131, 906134, 906135 (periodic inventory NDJSON)**: they read the output of a site
  inventory script the pack does not ship (no case in 4.x either). A 5.x port needs a decoder for
  that JSON (`jt_portable.*` fields); not written without a real sample.
- **Frequency rules** 906150, 906151, 906212: monitors (above).
- **906160-906167, 906136, 906137, 906165** (exclusions of the Wazuh built-ins): conditions of the
  ported built-ins.
- The 4.x cases expecting a Wazuh built-in rule that is not ported (554 FIM file added, 92601
  auditd) expect no finding of this pack; the standard `wazuh-fim` / `auditd` rules are the
  standard space's business.
- The `with_all_packs` variant (jt-win-attack 134095) is not relevant here.

## Agent side

Unchanged: `agent/agent.conf` (5.0 agents read it through `PUT /groups/<g>/configuration`),
`agent/sysmon-jt-portable.xml`, `agent/jt-portable.rules` (auditd) and
`agent/jt-channel-watchdog.ps1`. Not verified on a real 5.0 agent: whether the FIM options
`recursion_level`, `realtime` and the `<ignore type="sregex">` lines still apply (CLAUDE.md: 4.x
FIM options without effect load with a deprecation warning), whether the 5.0 Windows agent still
needs the channel watchdog (the watchdog restarts the service `WazuhSvc`; check the 5.0 agent's
service name before relying on it), and whether the 5.0 logcollector still merges an audit event's
records into one line (the standard decoder's description says it does).

## Cases

`cases.json`: each 4.x case keeps its data, rebuilt as the event a 5.0 manager receives (Windows
event XML, legacy syscheck JSON, audit line), with `rules` the expected 4.x ids on 5.x, `from4x`
the 4.x expectation and the 4.x note, with a `[5.x: ...]` remark where the expectation changed
(rules not ported, the monitor, the Add-Type backreference). Eight file integrity cases are replayed
a second time as 5.0 agent events (`[5.0 agent event shape]`). The 31 5.x cases (`from4x: 5.x`)
cover case insensitivity, UNC, Outlook, Fonts, WinRAR CVE-2023-38831, double extension, dual-use
tools by version information, remote access by product name, Sysmon 22 and 29, AppLocker, Defender
ASR, built-ins 92205, 92207, 92217 and their exclusions, and negatives. The Windows cases use XML
built from the 4.x case data, not yet compared with a real 5.0 agent's events.

## Open questions

- A real 5.0 Windows agent's Sysmon / AppLocker / Defender XML and a real 5.0 audit line should be
  replayed once before this leaves beta (attribute quoting, the 0x1d separator, LogonId).
- jt-win-attack and jt-malware-hash also read Sysmon events. Because this pack reads standard
  output (plus a decoder only for its own watchdog), it takes no Windows event from them.
- Rule count: 82 rules in one detector (GA default 50 per detector; the tool raises
  `max_rules_per_detector`).
