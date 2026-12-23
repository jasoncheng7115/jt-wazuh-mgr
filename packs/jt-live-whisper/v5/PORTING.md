# jt-live-whisper on Wazuh 5.x (beta): porting notes

Written together with jt-live-whisper 1.0 (4.x) and tested on the shared 5.0.0 GA test machine with
`tools/pack5_dev.py all jt-live-whisper`: **136 of 136 cases pass**. 5.x support is beta.

## What was ported

- **Integration** `jt-live-whisper`, category `applications`.
- **Decoders**, all three under `decoder/jt-syslog/0` and told apart by the program name the agent group
  writes in front of each line (out_format):
  - `decoder/jt-live-whisper-api/0`, program `jt-live-whisper-api`: the JSON lines of
    `api_data/api.log`. The object is parsed and every value is read by its key; nothing is taken from
    the text of the line. Field mapping from 4.x:
    - `client_ip` -> `source.ip` (without a `::ffff:` prefix)
    - `method`, `path`, `status`, `request_id` -> `http.request.method`, `url.path`,
      `http.response.status_code`, `http.request.id`
    - `job_id` -> `transaction.id`, `code` -> `error.code`, `level` -> `log.level`
    - `task`, `stage`, `reason`, `last_reason` -> `event.reason`
    - `host` (rejected source), `url_host` (webhook) -> `url.domain`
    - other keys (`external_ref`, `details`, `client`, sizes and times) are not kept as fields; they stay
      in `message`.
  - `decoder/jt-whisper-server/0`, program `jt-whisper-server`: the remote-update lines of the GPU
    server. Every pattern covers the whole line; a line that does not fit gets `event.action: other` and
    no other field. `jtlw.remote` -> `source.address`, `jtlw.to_version` -> `service.version`,
    `jtlw.refused` -> `error.code`, `jtlw.abandoned` and `jtlw.when` -> `event.reason`.
  - Every line gets exactly one `event.action`, so the Sigma rules are exclusive without `not`.
  - `decoder/jt-live-whisper-webui/0`, program `jt-live-whisper-webui`: the JSON lines of
    `audit/webui.log` (product 2.36.0 or later), read the same way. `client_ip` -> `source.ip` (left out when
    it is not an address), `role` -> `user.roles`, `path`, `status` -> `url.path`,
    `http.response.status_code`, `item`, `reason` -> `event.reason`. `file`, `size_bytes`, `source` and
    `value` stay in `message`.
- **Rules** (`rules/jt-live-whisper.yml`, Sigma, tags `jt.rule.<id>` and `jt.pack.jt-live-whisper`), 32:
  134602, 134603, 134605, 134607, 134608, 134615-134617, 134620, 134625-134627, 134629, 134631, 134635,
  134639, 134641, 134643-134646, 134649, 134651, 134652, 134655, 134656, 134670-134675. Levels: 4.x 3 -> informational, 4-5 -> low, 7-8 -> medium,
  10-12 -> high (monitors only).
- **Monitors** (`monitors/jt-live-whisper.yml`), 15: 134604, 134606, 134621, 134628, 134630, 134632,
  134636, 134640, 134642 and 134653 count findings; 134611, 134613 and 134648 count decoded events, because
  the 4.x rules they count (134610, 134612, 134647) are level 2 and not ported. 134637 and 134638 (password
  accepted after many wrong ones) look at the decoded events of 30 minutes: at least 10 wrong passwords and
  a login that is not older than the first of them. 4.x needs the 10 wrong ones within 5 minutes; the
  monitor accepts them spread over 30. All group by `host.hostname` (the syslog header the agent group
  writes), plus the client address where 4.x used one. The repeat cases of the 4.x file are single cases here with
  `monitor` set.
  The monitors were built with the installer's builder but not created or run on the test machine.
- **Detector**: the log sources of the pack's own integration and `system-activity` (file integrity).
- The agent side (`packs/jt-live-whisper/agent/agent.conf`, group `live-whisper`) is unchanged.
- No login tags: the API log names neither the key nor an account, and the WebUI log names a role
  (admin or read) but no account; the 4.x pack puts no rule in `jt_auth_*` either.

## Not ported, and why

- 134600, 134601, 134633 and 134650 (level 0 bases): the decoders replace them.
- 134610, 134612, 134634 and 134647 (level 2: one result downloaded, one job deleted, a WebUI login, one
  file read): 5.x indexes every decoded event anyway (`event.action: job-result-download`, `job-delete`,
  `webui-login`, `webui-open`, `webui-file-read`).
- `ignore=` of the frequency rules: a monitor has no flood control; it raises its alert on every run while
  the bucket stays over the threshold.
- No CDB lists, FTS, manager scripts or Windows cases.

## Engine notes

- `|re` breaks when the value contains `/`, so the file rules use wildcards on `file.path`.
- No condition negates a group that contains another negation.
- The decoder's temporary object `_lw` is deleted at the end, so no working field is indexed.
