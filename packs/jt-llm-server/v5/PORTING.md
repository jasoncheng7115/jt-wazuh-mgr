# jt-llm-server on Wazuh 5.x (beta): porting notes

Written together with jt-llm-server 1.0 (4.x) and tested on the shared 5.0.0 GA test machine with
`tools/pack5_dev.py all jt-llm-server`: 207 of 207 cases pass. The cases are those of
tests/pack_cases/jt-llm-server.json. 5.x support is beta.

No real log samples were available for either edition. The line shapes come from source code,
documentation and issue reports: Ollama 0.40.25 (server/routes.go, envconfig, Gin's logger), vLLM
0.35.0, LiteLLM 1.114.2 (litellm/_logging.py), Strata 0.2.38 (github.com/Niko1221/Strata), the
kernel's mm/oom_kill.c, NVIDIA's Xid documentation and systemd. The access line of Strata is assumed to
be the standard one of Python's http.server; that Strata prints it is not confirmed.

## What was ported

- **Integration** `jt-llm-server`, category `applications`. `detector.yml` adds the system-activity
  index, for the two file integrity rules.
- **Decoders**, all under `decoder/jt-syslog/0`, exclusive by program name:
  `10-jt-llm-ollama` (ollama), `20-jt-llm-vllm` (vllm), `30-jt-llm-litellm` (litellm; json_logs are parsed
  as JSON), `40-jt-llm-strata` (strata), `50-jt-llm-systemd` (systemd, only lines that begin with one of
  our unit names), `60-jt-llm-kernel` (kernel, only the OOM killer ending an LLM process, and NVIDIA
  Xid lines).
  Each puts exactly one `event.action` on an event, in the order the 4.x rules are tried, so the rules
  need no `not`. The table of actions is in the header of each file. Field mapping:
  - `llm.client` -> `source.address`; `srcip` -> `source.ip` (`::ffff:` removed, IPv6 loopback left out);
    public or not -> `network.direction` (`external` / `internal`)
  - `llm.method` -> `http.request.method`, `llm.path` -> `url.original` (and `url.path` without the
    query), `llm.status` -> `http.response.status_code`
  - `llm.message` -> `message`, `llm.level` -> `log.level`, `llm.source` -> `log.origin.file.name`
  - `llm.model` -> `service.target.name`, `llm.error` -> `error.message`
  - `llm.unit` -> `service.name`, `llm.result` -> `event.reason`
  - `llm.process` / `llm.pid` -> `process.name` / `process.pid` (the process the kernel ended)
  - `gpu.pci` -> `device.id`, `gpu.xid` -> `error.code`, `gpu.message` -> `error.message`
- **Rules** (`rules/jt-llm-server.yml`, Sigma, tags `jt.rule.<id>` and `jt.pack.jt-llm-server`): every 4.x
  rule of level 3 or more that is not a frequency rule. 134844 (the same Ollama message printed by the
  model process) is part of 134843. Levels: 3 -> informational, 5 -> low, 7-8 -> medium, 10 -> high.
- **Monitors** (`monitors/jt-llm-server.yml`): 134811, 134813, 134815, 134857, 134873, 134883, grouped by
  `host.hostname` or by the client address. 134811 counts over 5 minutes (4.x: 2). 134813 counts events,
  because one failed request gives no finding. 134815 is one bucket per host and address and hour.
  **The monitors were not run on the test machine**; only their files were checked by the tools.
- The agent side (`agent/agent.conf`, group `llm-server`) is unchanged.
- No login tags: an API key carries no account name (as in 4.x).

## Prompts, answers and keys

- Lines that carry prompts or answers (vLLM `Received request`, `Generated response`,
  `response_body=`) and debug lines of Ollama, vLLM and LiteLLM are discarded
  (`wazuh.space.event_discarded`), as are health and metrics polls. A prompt with line breaks reaches the
  journal as several lines and only the first is recognised, so the logging options should stay off.
- vLLM's `non-default args` line and Ollama's `server config` line can hold keys or proxy
  credentials. They are only tested for the options the rules need; `message` and `event.original` are
  then replaced by a fixed text.

## Not ported, and why

- Level 0 to 2 rules (134800 to 134807, 134812, 134850, 134871, 134875): 5.x indexes every decoded event;
  they have an `event.action` instead (`request-failed`, `key-refused`, `service-changed`,
  `main-process-exited`).
- `ignore=`: neither rules nor monitors have it. A finding is made for every matching line, and a
  monitor alerts on every run while a bucket is over its line.
- Cases that expect a generic 4.x rule (550, 554, 5108 and others) are kept with `rules: []`. Repeat and
  sequence cases are single cases here, with `monitor` set where a monitor does the counting.

## Engine notes

- `number_gte` / `number_lt` / `number_eq` are the comparison helpers.
- A decoder title with a colon has to be quoted in YAML.
- A fixed text in a `map` is written without inner quotes: `'text'` keeps the quotes in the value.
- A decoder may overwrite `event.original`; the cases check that the fixed text is there.
- The shared test indexer refused requests for lack of heap during the push
  (`circuit_breaking_exception`); the refused requests were repeated. This is not caused by the pack.
