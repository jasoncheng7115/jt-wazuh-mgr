# jt-syslog-relay on Wazuh 5.x (beta)

## Ported

- **Decoders**: `decoder/jt-syslog-relay/0` (the relay's events and test records, under the shared syslog
  header decoder) and `decoder/jt-syslog-relay-json/0` (JSON records behind the relay's header that no other
  pack takes; tried last, see `GENERIC_LAST` in `lib/pack5.py`).
- The shared root decoder (`packs5-base`) now also parses a JSON body behind a syslog header without a program
  name, so every pack that reads JSON records works for a device behind the relay too.
- **Rules**: 134301-134308, one finding per event (`event.action` is exclusive).

## Not ported, and why

- 134300 (level 0 base): 5.x indexes every decoded event.
- `<client_buffer>` in the group's agent.conf: 5.0 accepts and ignores it (`verify-agent-conf`: "no longer used
  and will be ignored").

## Differences from 4.x

- Fields: `relay.device` -> `service.target.name`, `relay.ip` -> `source.address`, `relay.test_id` ->
  `event.id`, `relay.proto` -> `network.transport`, `relay.minutes` / `relay.free` / `relay.devices` ->
  `event.reason`.
- A device's text record that no decoder knows is not indexed on 5.x unless the policy indexes unclassified
  events; the Syslog relay page says so when a test line is not decoded.
- Wazuh 5.0 ships its integrations for devices switched off (Fortinet, Cisco, Juniper, Sophos, SonicWall and
  others). The Syslog relay page names the one a line needs and can switch it on.
- FortiGate and Sophos XG records are written without the relay's header on 5.x, Cisco ASA records with ` : `
  after the name; the 5.x decoders read only those forms. Download the script again after upgrading to 5.x.

## Verified on 5.0.0 with a real agent

Joining the group restarts the agent within 20 seconds, and it reads a new device file within a minute.
A FortiGate and a Cisco ASA record written in the 5.x form were decoded and indexed.
