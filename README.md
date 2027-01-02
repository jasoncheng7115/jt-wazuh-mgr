# jt-wazuh-mgr v1.78.0

[English](README.md) | [繁體中文](README-zh-TW.md) | [日本語](README-ja.md)

A powerful web-based management tool for Wazuh agents in cluster environments.

> **Purpose**: This tool is designed to supplement the Wazuh Dashboard by providing missing or inconvenient management features. It is **NOT** intended to replace the Wazuh Dashboard, but to complement it.

> **Recommended**: Use the Web UI as the primary interface — it's the main feature of this tool with full functionality.

![Version](https://img.shields.io/badge/version-1.78.0-blue)
![Python](https://img.shields.io/badge/python-3.8+-green)
![License](https://img.shields.io/badge/license-AGPL--3.0-orange)
![Languages](https://img.shields.io/badge/UI-English%20%7C%20%E7%B9%81%E9%AB%94%E4%B8%AD%E6%96%87%20%7C%20%E6%97%A5%E6%9C%AC%E8%AA%9E-blueviolet)

🌐 **Project site:** https://jasoncheng7115.github.io/jt-wazuh-mgr/

---

## ⚡ One-line Install / Upgrade / Uninstall

Run as **root** on your Wazuh Manager (Master node in cluster mode):

```bash
# Install
curl -fsSL https://raw.githubusercontent.com/jasoncheng7115/jt-wazuh-mgr/main/install.sh | sudo bash

# Upgrade (re-run the installer; your config.yaml is preserved)
curl -fsSL https://raw.githubusercontent.com/jasoncheng7115/jt-wazuh-mgr/main/install.sh | sudo bash

# Uninstall
curl -fsSL https://raw.githubusercontent.com/jasoncheng7115/jt-wazuh-mgr/main/uninstall.sh | sudo bash
```

The installer downloads the app to `/opt/jt-wazuh-mgr`, installs Python dependencies, and registers + starts a `systemd` service (`jt-wazuh-mgr`). After installation, open **https://YOUR_WAZUH_MANAGER_IP:5000** and log in with your Wazuh API credentials.

> Already installed? You can also upgrade/uninstall locally:
> ```bash
> curl -fsSL https://raw.githubusercontent.com/jasoncheng7115/jt-wazuh-mgr/main/install.sh | sudo bash   # upgrade
> sudo bash /opt/jt-wazuh-mgr/uninstall.sh                                                                # uninstall
> ```

### 📦 Offline install / upgrade (no internet on the manager)

On a machine **with** internet access, download the release and the Python wheels for the **manager's** Python version (`/usr/bin/python3 -V` on the manager; `3.9` below):

```bash
VER=X.Y.Z    # a release tag from https://github.com/jasoncheng7115/jt-wazuh-mgr/releases, without the "v"
curl -fsSLO https://github.com/jasoncheng7115/jt-wazuh-mgr/archive/refs/tags/v$VER.tar.gz
tar xzf v$VER.tar.gz
docker run --rm -v "$PWD":/w -w /w python:3.9-slim \
    pip download --only-binary=:all: -r jt-wazuh-mgr-$VER/requirements.txt -d jt-wazuh-mgr-$VER/wheels
tar czf jt-wazuh-mgr-$VER-offline.tar.gz jt-wazuh-mgr-$VER
```

Copy the archive to the manager, then as root (the same two commands install and upgrade; `config.yaml` is kept):

```bash
tar xzf /root/jt-wazuh-mgr-X.Y.Z-offline.tar.gz -C /root
bash /root/jt-wazuh-mgr-X.Y.Z/install.sh --offline
grep __version__ /opt/jt-wazuh-mgr/lib/__init__.py && systemctl is-active jt-wazuh-mgr
```

`--offline` never touches the network and does not need pip on the manager. The full procedure (without Docker, backup and rollback, manual steps for v1.19.0 and earlier, wheels that do not match): **[Offline install & upgrade](https://jasoncheng7115.github.io/jt-wazuh-mgr/offline-install.html)**.

---

## Features

### Language
- **English / Traditional Chinese (繁體中文) / Japanese (日本語)**, chosen from the language menu in the header, where each language is listed under its own name; the preference is saved per browser.

### Agent Management
- View all agents with real-time status
- Advanced filtering (status, group, node, OS, version, IP, name, sync)
- **Convenient multi-select** for batch operations
- **Distribution bar**: visual statistics bar showing agent distribution by status, OS, version, group, node, or sync status
  - Click on segments to filter agents
  - Animated transitions when switching views
- **Auto-refresh stats**: top statistics refresh every 10 seconds with slide animation
- **Group operations**: add to / remove from group, merge into another group, keep in a specific group only, rename group, **import from CSV** (with preview), **export to CSV**
- Batch operations: restart, reconnect, delete, upgrade
- **Move to Node** (planned): migrate agents to a specific node via HAProxy integration (under development)
- Health check and duplicate agent detection (CLI: `agent health`, `agent duplicate --by=ip|name`)
- **Queue DB size check**: monitor agent queue database usage with batch clean support
- Agent upgrade with real-time progress tracking, and a list of what became of every upgrade started here: upgraded, still on the old version, or did not come back (also on 5.x)

### Cluster Support
- Full master/worker cluster support
- Node service status monitoring
- **Edit ossec.conf** for master and worker nodes
- **Restart services** on any node
- **Download cluster.key** from the master node
- **WPK file management**: upload and delete WPK upgrade files
- **Sync status checking** between master and workers (Rules, Decoders, Groups, Keys, Lists, SCA), including a view of files that differ between nodes
- SSH remote management for worker nodes
- **Agent routing through HAProxy**: choose the node each group or single agent connects to, and whether it uses another node or waits while that node is down. The page makes the setup script for the HAProxy host, sends changes without a restart, and shows which node each agent is on (4.x)
- **Email Alerts management**: form-based management of `<email_alerts>` rules in `ossec.conf` — add/edit/delete without manual XML editing, one-click sync to all worker nodes, auto-backup before every change

### Statistics & Reports
- Statistics by status, group, node, OS, version, network segment
- Sortable columns in all statistics tables
- Export to JSON/CSV

### Rules Viewer
- **Browse all rules** in a sortable, searchable, paginated table; filter by level range, file, and type (Custom/Built-in)
- **Rule hierarchy visualization** as a collapsible tree (parent/child via `if_sid`, `if_matched_sid`)
- Click any Rule ID to jump to its hierarchy view; expand to view full rule XML with syntax highlighting
- **Decoder hierarchy** in the same view: root decoders with the decoders below them, searchable by decoder or file name
- **CDB lists of any size**: entries are shown by page, searched in keys and values, and added, changed or deleted one at a time

### Risk, Monitoring Gaps and Cases
- **Risk score (0-100) for every host and account**, so it is clear what to look at first. A program computes it from the alerts of the last days by fixed rules, not a language model: level, age, whether the rule is usual on that host, earlier analyses, internet exposure, CISA KEV vulnerabilities and the importance you set. Each score lists the rules behind it and how it changed
- **Monitoring gaps**: logs that stopped or shrank compared with the same hours of the previous days, events lost by full queues, logs that still arrive but no longer alert, agents that are away, manager nodes that stopped writing, outdated threat lists, undelivered alert mails. Checked every hour
- **Case handling**: owner, priority, stage, deadlines to take and to close a case, tasks (some required before closing), notes, a result when closing, and how long it all took. Cases are grouped by a program or opened by hand
- **Response plans**: what is always done when a case of a certain kind opens: tasks, notes, owner, priority, a notification, the AI investigation, or a proposal to block outside addresses. A plan changes no host by itself; a person approves every block (Wazuh 4.x)
- **Blast radius**: for one host, which accounts signed in to it, which hosts were reached from it and where else those accounts were used in 30 days. With jt-ipam connected (optional), also its names, the ports opened from outside and its virtual machine
- **Customers**: give each customer, department or site its agent groups, show one alone on every page above, and make a security report for it. This sorts what is shown; it does not limit who sees what
- **Model evaluation**: twelve made-up incidents with known answers show how well a language model judges before you rely on it
- Measured with 3,000 agents on both Wazuh 4.x and 5.x (beta) records

### Unusual Behaviour, Attack Paths, Threat Hunting and Rule Tuning
- **Unusual behaviour**: every account and internal address is compared with the 14 days before: a new country, network, address or host, an unusual hour, many hosts, many failures, a program run with sudo for the first time, confidential files copied a few at a time. Each finding shows what was seen, what is usual and the alerts behind it
- **Attackers**: outside addresses that act alike as one group, what they try and whether they change it after a refusal. The local model says what they are after and may propose blocks; a person approves each one, or, when you turn it on, attacks the model is sure of are blocked for a while automatically (Wazuh 4.x)
- **Attack paths**: unusual alerts on several hosts, put in order when a login or a shared source connects them, with their ATT&CK stages. An address, account or host can be traced by hand
- **Threat hunting**: 17 hunts once a day and on request (stolen credentials, security tools switched off, cleared logs and more). The model can suggest hunts, or look into an idea of yours; it only reads
- **Indicators in past records**: paste an advisory; its addresses, domains, file hashes and e-mail addresses are searched in the records you keep, once or every day. No model is needed and nothing is sent outside
- **Rule tuning**: which rules take the most attention without telling anything new, what their alerts have in common, and an exception to review and copy. It changes no rule by itself, and says why when an exception would be wrong
- **ATT&CK coverage**: for the systems your agents run, which attack techniques a loaded rule would notice, which rules exist only on paper because no logs of their kind arrive, and which techniques no rule names. Shows when one of the rule packs would help

### AI Chat
- **AI chat**: ask about alerts, vulnerabilities, inventory and Wazuh's own state in plain language; the tools are read-only and every query is listed. An answer can become a dashboard, an alert, a comparison with an earlier period, a block list, a case, a printable report or a scheduled question. Works with OpenAI-compatible servers and the Claude API (not yet tested against the real service)

### Rule Packs
- **Catalogue of detection rule series** maintained by Jason Tools, installable from the UI
- Each pack bundles rules, decoders and CDB lists behind a manifest; open one to see the files it installs, where they go, and which rule IDs it claims
- Install is guarded: **rule-ID conflict detection**, backup of anything overwritten, `wazuh-analysisd -t` validation, and **full rollback if any step fails**
- The list shows **the version installed on this Wazuh manager next to the version this jt-wazuh-mgr ships**, marks the packs that can be updated, and counts them; a manager that already has a newer version is not offered a downgrade
- **Update** an installed pack when a new release brings a newer version. A plan comes first: what happens to every file (added, updated, removed, or left because you changed it), then the update runs with the same backup, validation and rollback. Lists the site maintains (approved tools, internal networks, lists an updater fills) are never replaced, new files reach agent groups that already exist, and the agent-side steps added since your version are listed
- Removal restores replaced files, **refuses to discard rule files you edited**, and keeps the lists the site maintains
- **Setup guide** for packs that depend on configuration the manager cannot apply (Sysmon filters, auditd, agent groups, syslog forwarding): numbered steps, copyable commands, a way to check each one, and the agent-side files to view or download
- A pack whose files were copied in by hand is recognised as **installed but untracked**, instead of being reported as conflicting with itself
- **Active Response tab:** one page that shows what is protected (a card per response in plain words: what sets it off, what it does, for how long, on which host, how often it fired), which addresses are blocked right now with the time left, blocks and quarantined files a day, and the latest actions. Blocks by jt-waf-mgr and YARA quarantines are included; with the AI read-only indexer connection the history covers every cluster node. "Never blocked" keeps the exceptions (a vulnerability scanner, monitoring) in one list: every node's `white_list` and the AI's never-block list, with a note
- **"Syslog relay" tab, for devices that cannot run an agent** (firewalls, switches, NAS): one Linux host with a Wazuh agent receives their syslog, writes one file per device, and the agent sends the records to the manager. The page keeps the device list (address, name, line format), makes the script that sets up rsyslog, the file rotation and a check every five minutes, and shows for each device whether its records arrive. A test record can be sent for every device and looked up by its ID, and a device's log line can be tried before anything is set up: what the relay will write, and whether Wazuh recognises it. A device that stops sending, an unknown sender and a filling disk raise alerts. Wazuh 5.x no longer receives syslog itself, so there a relay is the way to collect it; the page can also switch on the Wazuh 5.x integration a device needs (they are shipped switched off)
- **Active response, opt-in:** a pack can offer responses (for example, block the source of a brute force). None is enabled by installing; each states what it blocks, where, and the risk. Enabling writes a marked block into `ossec.conf` on every cluster node, validates each node and rolls every node back if one rejects it; disabling restores the file exactly. The page shows each node's `white_list` and which managers still need a restart
- **Quiet on a fresh install:** no pack needs a site list to stop flooding. A successful login alerts only when it matters (built-in administrator, public address, right after failures, or an account seen from an address for the first time); allowlists are optional tuning
- **Account security across services:** packs tag every login attempt the same way, so one address spraying the SSO, the mail server and Nextcloud at once, or logging in right after it, is one alert rather than three unrelated ones; mail accounts get takeover chains (a new-address login followed by forwarding, password or 2FA changes), SMTP/ActiveSync spraying and mailbox harvesting
- **A Wazuh dashboard for every pack** (Explore → Dashboards): alert counts, levels over time, top rules, agents, source addresses and accounts, and the latest alerts, filtered to the pack's own rule IDs. Import it from the pack dialog with a dashboard user, or download the file and import it under Saved objects (works offline)
- Ships with 46 packs: vulnerabilities Wazuh grades too low or not at all (CISA KEV findings raised to level 12, unscored findings no longer silent) and Node.js / Python versions checked against nodejs.org and python.org, cross-service account security, web probes and exposure (sensitive files and exploit endpoints, and whether one was served; Apache, nginx and IIS, with IIS and ASP.NET attack shapes), PHP (hosts missing a php.net security release or on an unsupported branch, without waiting for a CVE feed; worker crashes, configuration back doors, web shells in upload directories, commands started by PHP), Linux host integrity (accounts, sudo, every scheduled-task location, systemd, PAM, preload, SSH keys), vulnerabilities in the images of running Docker containers (Trivy, daily, with CISA KEV), portable-executable detection (Windows/Linux/macOS), IP threat intelligence, malware hash matching, a readable alert digest by mail, Zimbra, Z-Push, Proxmox VE and Ceph, Proxmox Backup Server, Proxmox Mail Gateway, OPNsense, ShareTech firewalls, ModSecurity WAF audit logs, OpenVPN, servers running language models (Ollama, vLLM, LiteLLM, Strata), jt-doc-tools, jt-glogarch, jt-live-whisper, jt-waf-mgr, Zenarmor, AdGuard Home, fail2ban, Keycloak, Univention Corporate Server / Samba AD, Nextcloud, LibreNMS, Oxidized, Synology DSM, Odoo, Jitsi Meet, Zulip (e-mail it could not send), Docker, RustDesk servers, jt-ipam and jt-vc-portal, YARA-X scanning of the files FIM reports on web and temporary paths with quarantine and a daily health line per host, an access trail for confidential folders (who read, changed or deleted which file, with which program; Linux auditd and Windows object access auditing), Windows attack techniques Sysmon and Defender show but Wazuh's own rules leave silent (shadow copy deletion, event log clearing, LSASS dumps, security tools stopped, Defender exclusions, LOLBin proxy execution, Office starting a shell, default C2 pipe names, unsigned drivers, discovery bursts), Wazuh's own health (important agents offline, agents silent for a day, event queues overflowing), plus an audit trail of what AI coding agents (Claude Code, Codex, opencode, Gemini CLI, Cursor, GitHub Copilot) do on a host, and the syslog relay hosts of the page above. Each one is checked against the vendor's documentation, the product's source code for the exact log lines, its security advisories (including CISA KEV) and MITRE ATT&CK, and is tested case by case in a throwaway Wazuh manager container

### Security
- Input validation for all parameters; command-injection and path-traversal protection
- Secure file-upload handling
- **Complete logging & audit** of operations
- **API user management**: create, modify, and manage Wazuh API users and roles
- Brute-force protection (IP lockout: 3 failed logins = 30-minute lockout)
- See [SECURITY.md](SECURITY.md) for the security policy and hardening notes
- See [TEST-PLAN.md](TEST-PLAN.md) for what is verified before a release, and what is not

## Screenshots

| | |
|---|---|
| Login | ![Login](screenshots/1_login.png) |
| Agent List | ![Agents](screenshots/2_agents.png) |
| Agent Actions & Queue DB | ![Agent Actions](screenshots/3_selected_action_queuedb.png) |
| Groups | ![Groups](screenshots/4_groups.png) |
| Nodes | ![Nodes](screenshots/5_nodes.png) |
| Agent routing (HAProxy) | ![Agent routing (HAProxy)](screenshots/32_agent_routing.png) |
| WPK Files Management | ![WPK Files](screenshots/6_nodes_wpkfiles.png) |
| Rules Viewer | ![Rules](screenshots/7_rule.png) |
| API Users | ![API Users](screenshots/8_apiusers.png) |
| Logs Viewer | ![Logs](screenshots/9_logs.png) |
| Edit ossec.conf | ![Edit Config](screenshots/10_node_editconfig.png) |
| Agent Upgrade | ![Upgrade 1](screenshots/11_upgrade_agent_1.png) ![Upgrade 2](screenshots/11.5_upgrade_agent_2.png) ![Upgrade 3](screenshots/12_upgrade_agent_3.png) |
| Agent Detail | ![Agent Detail](screenshots/13_agent_detail.png) |
| Inventory (search across every agent) | ![Inventory](screenshots/14_inventory.png) |
| Syslog relay (devices that cannot run an agent) | ![Syslog relay](screenshots/22_syslog_relay.png) |
| Risk of hosts and accounts | ![Risk](screenshots/23_risk.png) |
| Monitoring gaps | ![Monitoring gaps](screenshots/24_monitoring_gaps.png) |
| Unusual behaviour | ![Unusual behaviour](screenshots/26_unusual_behaviour.png) |
| Attackers | ![Attackers](screenshots/36_attackers.png) |
| Attack paths | ![Attack paths](screenshots/27_attack_paths.png) |
| Threat hunting | ![Threat hunting](screenshots/28_threat_hunting.png) |
| Rule tuning | ![Rule tuning](screenshots/29_rule_tuning.png) |
| ATT&CK coverage | ![ATT&CK coverage](screenshots/31_attack_coverage.png) |
| Indicators in past records | ![Indicators in past records](screenshots/30_indicators.png) |
| Handling a case | ![Case](screenshots/25_case.png) |
| Customers | ![Customers](screenshots/33_customers.png) |
| Blast radius | ![Blast radius](screenshots/34_blast_radius.png) |
| Response plan | ![Response plan](screenshots/35_response_plan.png) |
| Rule Packs | ![Rule Packs](screenshots/15_rule_packs.png) |
| Rule Pack Detail | ![Rule Pack Detail](screenshots/16_rule_pack_detail.png) |
| Rules by File Name | ![Rules by file](screenshots/17_rules_by_file.png) |
| Statistics | ![Statistics](screenshots/18_statistics.png) |

## Quick Start

### Requirements
- Python 3.8+
- Wazuh Manager 4.x (tested with 4.14.7 to 4.14.10), or **Wazuh 5.0 (beta)**: see below
- The installer puts the Python dependencies in `/opt/jt-wazuh-mgr/vendor`, not in the system Python. That works where pip into the system is refused (Ubuntu 24.04, Debian 12) and survives an OS upgrade that changes the Python version
- **Must be installed on the Wazuh Manager** (for cluster mode, install on the Master node)

### Wazuh 5.0 (beta)
Connecting to a Wazuh 5.0 manager works and is marked **beta** until 5.0 has been in use for a while. The server version is read when you log in and the interface follows it:
- **Works on 5.0:** agents, groups, nodes (daemon states, logs, configuration in `/etc/wazuh-manager/wazuh-manager.conf`), API users, statistics; new on 5.0: **enrollment tokens** (create, list, revoke), **reload** agents or the manager, **on-demand vulnerability scans**.
- **Inventory:** 5.0 keeps it in the Wazuh indexer only; the Inventory tab reads `wazuh-states-inventory-*` through the read-only indexer connection (`/etc/jt-wazuh-mgr/indexer-ai.json`). 4.x still uses the API.
- **Rules on 5.0 live in the indexer:** the Rules tab lists the Sigma rules and decoders there, and the log test runs against the space you choose. All rule packs have 5.x content (beta) and are installed, updated and removed from the Rule packs tab; that needs the login of an indexer administrator each time, which is used once and never stored. The few rules a pack does not carry over are listed in its `v5/PORTING.md`. Wazuh 5.0 cannot tell that something is seen for the first time; a small script on the master node adds that for the packs that need it.
- **AI response and AI chat** work on 5.0: they read findings (`wazuh-findings-v5-*`) and events (`wazuh-events-v5-*`).
- **Not on 5.0:** CDB lists, e-mail alerts, agent reconnect (all removed from Wazuh) and blocking an address from this tool. Active response is set up in the Wazuh Dashboard on 5.0; here it is view only.
- Checked against the 5.0.0 API specification and a 5.0.0 single-node manager with an agent enrolled by token.

### Install

Use the [one-line installer](#-one-line-install--upgrade--uninstall) above, or run manually after cloning:

```bash
python3 -m pip install --target vendor -r requirements.txt
./wazuh_agent_mgr.py --web --ssl-auto
```

Open **https://YOUR_WAZUH_MANAGER_IP:5000** and log in with your Wazuh API credentials.

> **Note**: Log in with an API user of the tool's own (log in once as `wazuh` and create one on the **API Users** tab, or use `create_api_user.py`), or with `wazuh`. Avoid `wazuh-wui`: it is the dashboard's account, and when its tokens are revoked on the dashboard's side this tool is logged out too. The passwords of the default accounts are in `wazuh-install-files.tar` (created during installation) or in your installation records.
>
> `--ssl-auto` serves the Wazuh dashboard's certificate when the dashboard runs on the same host, and otherwise generates a self-signed one.

### Other Options

```bash
# Custom port
./wazuh_agent_mgr.py --web --port 8443 --ssl-auto

# Custom SSL certificate
./wazuh_agent_mgr.py --web --ssl-cert /path/to/cert.pem --ssl-key /path/to/key.pem
```

### systemd Service

The installer registers and starts a systemd service automatically. Management commands:

```bash
systemctl status jt-wazuh-mgr       # Check status
systemctl restart jt-wazuh-mgr      # Restart service
journalctl -u jt-wazuh-mgr -f       # View logs
```

## CLI Usage

```bash
# List all agents
./wazuh_agent_mgr.py agent list

# Filter agents
./wazuh_agent_mgr.py agent list --status=Active --group=production

# Quick status queries
./wazuh_agent_mgr.py agent disconnected
./wazuh_agent_mgr.py agent pending

# Group management
./wazuh_agent_mgr.py group list
./wazuh_agent_mgr.py group add-agent webservers 001 002 003

# Node management
./wazuh_agent_mgr.py node list
./wazuh_agent_mgr.py node reconnect 001 002

# Statistics
./wazuh_agent_mgr.py stats report
```

### Output Formats

Supports three output formats: `table` (default), `json`, `csv`.

```bash
./wazuh_agent_mgr.py agent list --format=json
./wazuh_agent_mgr.py agent list --format=csv > agents.csv
./wazuh_agent_mgr.py stats report --format=json > report.json
```

### Dry-Run Mode

All write operations support `--dry-run` to preview actions without executing:

```bash
./wazuh_agent_mgr.py agent delete 001 --dry-run
# Output: [DRY-RUN] Would execute: /var/ossec/bin/manage_agents -r 001
```

## Configuration

`config.yaml` (a template is included; **no credentials are required for Web UI mode**):

```yaml
wazuh_path: /var/ossec

# API settings
# Web UI mode: username/password NOT required (users log in via the browser)
# CLI mode: username/password REQUIRED for commands like ./wazuh_agent_mgr.py agent list
api:
  enabled: false           # set to true for CLI mode
  host: localhost
  port: 55000
  username: wazuh          # only for CLI mode
  password: ""             # only for CLI mode, see wazuh-install-files.tar
  verify_ssl: false

# Web UI settings
web:
  session_timeout: 120     # minutes
  trusted_proxies: []    # reverse proxies on other hosts whose X-Forwarded-For is believed

# Optional: SSH for remote worker node management
# ssh:
#   enabled: true
#   key_file: /root/.ssh/wazuh_cluster_key
#   nodes:
#     worker01:
#       host: 192.168.1.100
#       port: 22
#       user: root
```

### Web UI vs CLI Configuration

| Setting | Web UI | CLI |
|---------|--------|-----|
| `api.enabled` | Not required | `true` |
| `api.username` | Not required (login via browser) | Required |
| `api.password` | Not required (login via browser) | Required |
| `ssh.*` | Optional (for remote node management) | Optional |

## Internationalization (i18n)

The UI ships in English and translates to Traditional Chinese and Japanese
entirely on the client side. UI strings live in `lib/i18n_engine.js`, which is
embedded into `lib/web_ui.py` by `tools/build_i18n.py`. To extend or edit
translations:

```bash
# edit lib/i18n_engine.js, then re-embed into web_ui.py
python3 tools/build_i18n.py
```

Adding a language means adding its key to `I18N` and `I18N_PATTERNS` and a code
to `SUPPORTED`; nothing else in the engine is language-specific.

## Tech Stack

- **Backend**: Python, Flask
- **Frontend**: Vanilla JavaScript, CSS (no framework)
- **Wazuh Integration**: CLI commands + REST API

## Disclaimer

This software is provided "as is" without warranty of any kind, express or implied. The author is not responsible for any damages or losses arising from the use of this software. Use at your own risk.

Before performing any operations (especially delete, restart, or upgrade), it is strongly recommended to:
- Use `--dry-run` mode to preview actions
- Back up important configurations
- Test in a non-production environment first

## License

Licensed under the [GNU Affero General Public License v3.0](LICENSE).

## Author

Jason Cheng (Jason Tools)
