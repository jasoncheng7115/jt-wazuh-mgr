# jt-fail2ban on Wazuh 5.x (beta): porting notes

Tested on 5.0.0 with `tools/pack5_dev.py all jt-fail2ban`: **112 / 112 logtest cases pass**.

## What is ported

- **Decoders** (6): the two header decoders `jt-fail2ban-file` (fail2ban.log as fail2ban writes it) and
  `jt-fail2ban-syslog` (the same line through syslog), `jt-fail2ban` (the message),
  `jt-fail2ban-systemd` (the service unit), `jt-fail2ban-health` (the liveness check) and
  `jt-fail2ban-waf-block` (the reverse proxy blocker, program `jt-waf-block`).
- **Rules** (33): every 4.x single-event rule of level 3 or higher.
- **Monitors** (8, the 4.x frequency rules): 131010, 131011, 131016, 131017, 131018, 131019, 131021
  and 131024.
- `agent/agent.conf` of the 4.x pack is used unchanged.

## Liveness check (131071, 131072, 131073)

The agent runs the 4.x command. A 4.x agent sends `ossec: output: 'fail2ban-health': <line>`, a 5.0
agent `wazuh: output: 'fail2ban-health': <line>` (captured from the logcollector of a 5.0.0 agent: one
event per line). The decoder takes both. The text is in `message`, `event.dataset` is
`fail2ban.health` and `event.action` one of `health-not-running` (131072), `health-no-jail` (131073),
`health-error` (131071), `health-status` (no finding).

Wazuh's own `wazuh-command-monitoring` integration also decodes the 5.0 form, so in the standard space
the same line is indexed a second time (category system-activity). No finding of this pack comes from it.

An agent that stops sending the check gives no event, so nothing here notices it (same as 4.x).

## Reverse proxy blocks (131075, 131077)

`event.dataset` is `fail2ban.waf-block`, `event.action` `proxy-ban` / `proxy-unban` (not `ban`, so the
monitors that count bans do not count the same ban twice), `event.outcome` success / failure,
`source.ip` the blocked address, `rule.name` the jail, `event.reason` the error.

## Monitors: one host is `host.hostname`, not the agent

Devices behind one syslog relay share the relay's agent, so the monitors group by `host.hostname` (and
131016 / 131017 count its different values). It is set on every event they count:

- syslog lines: the host name in the line;
- `fail2ban.log` itself has no host name: the agent's host name, or the agent's name without one.

If both the file and the syslog copy of one host are collected and the two names differ (short name
against full name), the host counts as two. Collect only one of them.

## Not ported, and why

- Level below 3 (no finding on 5.x, the events are indexed anyway): 131000, 131003, 131004, 131005,
  131006, 131008, 131009, 131014, 131020, 131022, 131023, 131031, 131032, 131035, 131043, 131045,
  131070, 131074, 131076. 131021 and 131024 read those events directly.
- Active response: on 5.x it is a notification channel plus a monitor, not pack content yet.

## What was verified, and how

- Rules: logtest only (positive and negative cases).
- Monitors: 109 events and their 85 findings, shaped like the logtest output and given times, were
  indexed on the test machine, each monitor was run once, and the documents were deleted. Every monitor
  fired for the groups it should and for no other. Negative cases: one below the threshold, the count
  only reached across two hosts of one agent, bans plus proxy bans.
- Not run in this version: the new liveness and proxy rules through engine, detector and finding.
