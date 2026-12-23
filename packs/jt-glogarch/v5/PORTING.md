# jt-glogarch on Wazuh 5.x (beta): porting notes

Written together with jt-glogarch 1.0 (4.x) and tested on the shared 5.0.0 GA test machine with
`tools/pack5_dev.py all jt-glogarch`: **164 cases, 0 failed**. They are the 140 cases and 2 sequences of
tests/pack_cases/jt-glogarch.json; each of the 22 file integrity cases is there twice, as a 4.x and as a
5.x agent sends it. The monitors and the detector were **not** run on the test machine. 5.x support is
beta.

The log lines were written by jt-glogarch's own logging configuration (structlog) with invented values;
the access log lines follow the format of its web server. None is from a running server.

## What was ported

- **Integration** `jt-glogarch`, category `applications`.
- **Decoder** `decoder/jt-glogarch/0` under `decoder/jt-syslog/0`, only for the program names `glogarch`
  and `jt-glogarch`. Lines are accepted with ANSI colour codes, with the codes written as `#033[..m`, and
  without. Every line gets an `event.action` (`log` for the rest), so the rules exclude each other without
  `not`. Field mapping from 4.x:
  - `glogarch.level` -> `log.level`, `glogarch.event` -> `message` (event text only),
    `glogarch.error` -> `error.message`, `glogarch.path` -> `file.path`
  - `glogarch.archive_id`, `.index`, `.index_set`, `.schedule`, `.channel`, `.server` ->
    `service.target.name`, with the kind in `service.target.type`
  - `glogarch.reason`, `.missing`, `.deleted`, `.skipped`, `.available_mb`, `.remaining_months`,
    `.action` -> `event.reason`
  - `glogarch.ip` (sender of a rejected UDP packet, can be forged) -> `source.address`, not `source.ip`
  - `dstuser` -> `user.name` and `glogarch.roles` -> `user.roles`, only for the refused Graylog role
  - `srcip` -> `source.ip`, `glogarch.method` -> `http.request.method`, `url` -> `url.original` and
    `url.path`, `glogarch.status` -> `http.response.status_code`
- **Rules** (`rules/*.yml`, Sigma, tags `jt.rule.<id>` and `jt.pack.jt-glogarch`): 134501, 134510-134516,
  134520-134528, 134530-134536, 134540, 134541, 134551, 134553, 134556, 134558, 134559, 134580,
  134582-134588. Levels: 4.x 3 -> informational, 4-5 -> low, 7-8 -> medium, 10-12 -> high.
- **File integrity** (134580, 134582-134588) reads events of the standard `wazuh-fim` integration, so the
  detector also reads `wazuh-events-v5-system-activity` (`detector.yml`).
- **Monitors** (`monitors/jt-glogarch.yml`): 134517, 134552, 134555, 134557 and 134560 count by
  `host.hostname` (the host in the syslog header) and the source address or location. 134581 is one alert
  for all program files changed on one agent; file integrity events come from the agent of the host
  itself, so it groups by `wazuh.agent.name`.
- The agent side (`packs/jt-glogarch/agent/agent.conf`, group `glogarch`) is unchanged.
- No login tags (`jt.auth.*`), as in 4.x: the access log has an address but no user, the line about a
  refused role a user but no address.

## Not ported, and why

- 134500 (level 0), 134554 (level 2, login request) and 134589 (level 2, archive file written or
  deleted): 5.x indexes every decoded event anyway. 134555 counts the login request events directly.
- `ignore=` of 134517 and 134581: a monitor raises its alert on every run while the bucket stays over the
  threshold.
- Cases of other programs that expect a built-in 4.x rule are kept with `rules: []`: no finding of this
  pack.

## Engine notes

- A decoder may not be larger than 50,000 bytes ("Request body exceeds maximum allowed size"). Several
  keys that lead to the same field are therefore read by one expression with alternatives.
- RE2 has no atomic groups: the expression that walks over the pairs lets each kind of value start and end
  in only one way (quoted string, list, or text without white space, quote and "="), so it cannot stop
  inside a value.
- In the YAML double-quoted string a quote is `\\\\x27`, a backslash `\\\\x5c`, the escape character
  `\\\\x1b`; a literal `[` is written `[[]`.
