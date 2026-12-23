# jt-openvpn on Wazuh 5.x (beta): porting notes

Written together with jt-openvpn 1.0 (4.x) and tested on the shared 5.0.0 GA test machine with
`tools/pack5_dev.py all jt-openvpn`: **155 cases, 0 failed**. The cases come from tests/pack_cases/jt-openvpn.json
(each distinct line once) plus one 5.x case. 5.x support is beta.

No line from a real server was available for either edition. The line shapes follow the OpenVPN source code
(release/2.4 to 2.6 and master). The texts of OpenVPN Access Server come from the vendor's page on login
errors; the layout of its log line is not documented, and what precedes the text in the cases is made up.

## What was ported

- **Integration** `jt-openvpn`, category `applications`. `detector.yml` adds the system-activity index for
  the file rules. The standard space of 5.0.0 has no OpenVPN decoder.
- **Decoders** under `decoder/jt-syslog/0`, separated by program name:
  - `decoder/jt-openvpn/0`: `openvpn*`, `ovpn.*`, `ovpn-*`. Not OPNsense's instances
    (`openvpn_server<N>`, `openvpn_client<N>`), OPNsense's login scripts and LDAP plugin lines.
  - `decoder/jt-openvpn-as/0`: `openvpnas`, `ovpn-as` (the name the agent group gives to openvpnas.log).
  - Only lines with a syslog header are read. Log files get one from the agent group's `out_format`.
- **Fields**: `srcip` -> `source.ip` (`::ffff:` removed), `source.port`; `srcuser` / `dstuser` ->
  `user.name`; `openvpn.tunnel_ip` -> `client.nat.ip`; PAM's reason -> `event.reason`; certificate error ->
  `error.message`; public or private address -> `network.direction` (`external` / `internal`).
  `event.outcome` is set for login attempts.
- **`event.action`** holds one value per line, `log` for lines without a meaning for the pack:
  login, login-unproven, session, session-unproven, password-accepted, login-refused,
  login-refused-unproven, pam-refused, auth-failed-sent, identity-changed, ccd-refused, client-disabled,
  no-password, session-replaced, cert-refused, cert-refused-unproven, cert-revoked, crl-missing, ca-expired,
  own-cert-invalid, handshake-failed, wrap-failed, packet-dropped, tls-error, connect-limit, started,
  stopped, fatal, pool-exhausted, max-clients, route-failed, bad-source-address, script-refused,
  script-error, management, management-remote, management-refused, weak-setting, protection-off;
  Access Server: as-login-refused, as-access-denied, as-otp-refused, as-locked-out, as-auth-problem,
  as-session, as-tls-error.
- **Rules** (`rules/jt-openvpn.yml`, Sigma): 45. Levels: 4.x 3-4 -> informational, 5 -> low, 7-8 -> medium,
  10 -> high. Tags `jt.auth.success` on 134910, `jt.auth.failure` on 134920 and 134927.
- **Monitors** (`monitors/jt-openvpn.yml`): 134916, 134917, 134918, 134922, 134931, 134943, 134951, 134953,
  134955, 134963, 134984, grouped by `host.hostname` and the address or account. The monitors were not run on the test machine; only the request bodies were built with `lib/pack5.py`
- The agent side (`agent/agent.conf`, group `openvpn`) is unchanged.

## Client-chosen text

The client chooses its name and certificate subject. Name and address are read from the beginning of the
line only, and the message is recognised at the beginning of the text after them. When the rest of a line
with a client name holds a second `/address:port `, neither name nor address is taken, the action is one of
the `-unproven` ones, and the monitors do not count the line. The cases marked "forged" test this.

## Differences from 4.x

- 134910 is a finding here (informational) for logins from public addresses only. In 4.x it is level 2 and
  silent. Logins from private addresses are in the events.
- 134916 is a monitor over 7 days: "first login from this address in 7 days", not "first ever".
- 134913 (session of a login just rejected, level 2) needs the earlier line; here the session is 134912.
- 134917 needs three different addresses; 4.x counts logins from addresses other than the current one.
- A name with spaces and the `udp4:` prefix of OpenVPN 2.7 are read in every line. In 4.x the built-in
  decoder has to be avoided for that with a program name of its own.
- A certificate subject that imitates another message is 134940 with the real address. In 4.x the built-in
  decoder cannot be trusted with such a line, and it is 134941 without an address.
- `ignore=` does not exist here. A monitor alerts for as long as its window holds enough events.

## Not ported, and why

- Rules below level 3 (134900, 134901, 134911, 134913, 134915, 134924, 134950, 134952, 134954, 134958,
  134967, 134968, 134970, 134990): every decoded event is indexed and can be found by `event.action`.

## Order of the integrations

jt-opnsense's decoder `decoder/jt-opnsense-openvpn/0` also accepts `VERIFY ERROR: depth=` lines of the
program name `openvpn`. A line goes to the first decoder that accepts it, so with both packs installed and
jt-opnsense first, rejected certificates of a general OpenVPN server become findings of jt-opnsense. Either
jt-openvpn comes first, or jt-opnsense restricts that branch to its own instances.

## Engine notes

- A single quote in a helper's regex is `\\\\x27` in a YAML double-quoted string and `\\x27` in a folded
  check block. The engine has no lookahead; the decoder uses several steps instead.
