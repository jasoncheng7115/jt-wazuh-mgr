# Changelog

All notable changes to **jt-wazuh-mgr** are documented here.

[English](CHANGELOG.md) | [繁體中文](CHANGELOG-zh-TW.md) | [日本語](CHANGELOG-ja.md)

## v1.78.0 (2027-01-02)

**Fixed**

- Wazuh 5.x (beta): when the page loaded slowly, the distribution list on the Agents tab could stay on "Node" or "Sync", which 5.x does not have. It now switches to a choice the server supports.

**Rule pack jt-ai-agent 1.7.6**

- "Ran a network scanner" (133768) is no longer raised when an AI agent only searches for a scanner's name or installs it. (A search text that is itself written like a command line can still raise it.) A scanner started with its full path, or through a command such as `timeout`, is recognized.

## v1.77.0 (2027-01-02)

**What became of the agent upgrades you started**

- The Agents tab has a new button, "Upgrades started here". It lists the latest upgrade of every agent started in this tool in the last 30 days and compares it with what the manager says now: upgraded, still waiting, still on the old version, or **did not come back**. For the last two it says where to look on the host. It works on Wazuh 4.x and 5.x (beta); 5.x itself keeps no upgrade results at all.
- Monitoring gaps: an agent that was last heard when its upgrade started now says so.
- On 5.x this list opens after you start an upgrade.
- "Not clear from the version" is said when the version proves nothing: the agent had it before, or the version before could not be read.
- An agent that changed its version, but not to the one you asked for, is shown as "Another version than asked for".
- An upgrade answer that arrives late no longer replaces a dialog you opened meanwhile, such as an editor with unsaved text.
- When a WPK file is chosen, "Force upgrade" is switched off: it never had an effect on a file.

**Wazuh 5.x (beta)**

- The Node and Sync columns, their filters, the two charts and the two export columns are no longer shown. Wazuh 5.0 does not report either value, so they were always empty.

**Fixed**

- Opening the configuration of two nodes quickly after each other could show one file while Save wrote to the other node. The file opened last now stays. The same holds for the agent.conf of groups.
- Upgrade Progress also shows the agents whose upgrade was refused, and a slow answer no longer puts the results of one batch into the dialog of the next.

**Rule pack jt-yara 1.2.1**

- When the disk of a host fills up during a scan, the files are now scanned again later. Until now some of them could be counted as scanned without a result.

## v1.76.0 (2027-01-02)

**Attackers can now be blocked without waiting for approval.** It is off by default and has its own switch under AI response, Settings. Wazuh 4.x only, because Wazuh 5.0 has no active-response API.

- Blocked automatically: addresses in the Attackers view that the program saw attacking and that the model calls an attack with **high** confidence, if they were seen in the last two hours. Everything else stays a proposal that a person approves.
- Never blocked: addresses people signed in from in the last 14 days, your own addresses, the never-block list, private addresses and content delivery networks. What a person rejected is not blocked for 7 days.
- The block is set on the host the address attacked most, with the longest timed command your manager has that lasts at most a day, and it lifts itself. Who comes back after that is blocked again.
- New setting: how many attackers are blocked in an hour (10). It is separate from the limit for incidents.
- Every automatic block is in the audit log and sent to your notification channels, and so is one that could not be sent. It needs the service account for automatic blocks. If that account cannot sign in, you are told (at most every 6 hours) and the blocks wait for approval.
- The Attackers view says when automatic blocking is on, and when the service account is missing or cannot sign in.
- While it is on, the details of a group say for every address whether it is blocked at the next run, and if not, why: for example the model is not sure enough, somebody signs in from there, it has not been seen for two hours, or the limit of the hour is reached.

**Unsaved text in an editor is no longer lost by accident**

- While you edit ossec.conf, the agent.conf of a group or a CDB list, Cancel, the cross and Esc now ask before your changes are discarded. Closing the browser tab or being signed out warns you too.
- Reloading the ruleset while ossec.conf is being edited now shows its warnings below the editor. They used to replace the whole window, and the unsaved text was gone.

**Fixed**

- When the model named the network of an address it had been shown (for example a /24), the page warned about a made-up address. Networks that hold an address of the data are no longer reported, unless they are very large (wider than /16, for IPv6 /32) or not written as a network (for example 192.0.2.7/24). This applies to incidents and to attackers.

**Rule pack jt-yara 1.2.0**

- Scanning no longer stops the agent from reporting when many files change at once. The agent used to wait for each scan before it did anything else. Now the file only goes into a queue, and one background process scans everything waiting together.
- A file whose owner, permissions or time changed, but not its contents, is no longer scanned. When the alert does not show that the contents are the same, the file is still scanned. Restarting Zimbra's mailboxd, for example, resets the owner of about 5,000 files.
- After updating the pack, run `jt-yara-install.sh` again on every host that scans, to put the new script in place. The agent does not need a restart.

## v1.75.0 (2026-12-31)

**The local AI now looks at who attacks from the internet.** Until now it only read incidents of level 10 or 12 and up. Attacks from the internet are mostly low-level alerts from many addresses, so it never saw them.

**Attackers** (new view in the AI response tab, Wazuh 4.x and 5.x beta)

- Outside addresses that act alike become one group, even when a tool keeps changing its address. For each group you see what it tries, how fast, on which sites, how much was refused and whether an attack request was answered.
- It shows when requests were changed after a refusal, when somebody looks for AI servers (model lists, MCP, Ollama and similar), and when a request holds text written for an AI that reads the logs.
- The local model reads the groups, highest score first, and says what they are after, what they may try next and what to check. It gets the log lines as data only and never chooses an address or a query itself.
- When the model is sure enough, it proposes temporary blocks (Wazuh 4.x). **Nothing is blocked until a person approves it**, also when automatic blocking is on for incidents. Addresses people sign in from, your own addresses and the never-block list are left out.
- Set a group aside with a reason, or open a case from it. The AI chat can answer "who is attacking us?". A message is sent when blocks wait for approval or when something may have got through.
- New setting: how many groups the model reads by itself in an hour (4; 0 = only when asked). It needs automatic analysis to be on.

**What it cannot do:** logs do not show whether an AI is behind an attack, so the program only says "adapts". Requests that raised no alert are not seen.

## v1.74.1 (2026-12-31)

**A stopped part of Wazuh no longer goes unnoticed.** This release updates the rule pack jt-wazuh-health; in the program itself only one message changed.

**jt-wazuh-health 1.1.0**

- Every 15 minutes each node now checks that its own Wazuh daemons are running, for example the one that receives the agents' events, the database, the cluster connection and the API. If one has stopped, you get a level 12 alert that says which daemon, on which node, and what no longer works. It reminds you every day and tells you when the daemon runs again.
- A restart is not reported: a missing daemon is looked at again for two minutes first. Daemons that are off on purpose can be listed in the settings file (`ignore_daemons`).
- The part that evaluates the rules (analysisd) cannot be reported this way, because the alert itself needs it. The jt-alert-digest pack watches that one and mails without it, so install both.
- Works on Wazuh 4.x and 5.x (beta). After the update, copy the script to every worker again; on 5.x too.

**Fixed**

- On Wazuh 5.x, installing jt-wazuh-health or jt-alert-digest said that their scripts belong on the master only. On the workers they watch the daemons of that node, so the message now says to copy them there as well.

## v1.74.0 (2026-12-31)

**For larger sites, and for more than one customer.** The AI response views were measured with 3,000 agents, and what was cut short without a word is now complete. New views sort everything by customer, say what else is in reach of a host, and run the same first steps for every case.

**New: customers**

- AI response, Customers: give each customer (or department, or site) its agent groups or agent names. Incidents, cases, risk, monitoring gaps, attack paths and the patch plan can then show one customer alone, and a security report can be made for one customer over 7, 30 or 90 days.
- This sorts what is shown. It does not limit who sees what: everyone who signs in sees every customer.

**New: response plans**

- What is always done when a case of a certain kind opens: add tasks and notes, give it to someone, set the priority, send a notification, start the AI investigation, or propose to block the outside addresses. Examples are included, and a plan shows which past cases it would have fitted before you turn it on.
- A plan changes no host by itself. A person approves every proposed block, on Wazuh 4.x only.

**New: blast radius**

- For any host: which accounts signed in to it, which hosts were reached from it, and where else those accounts were used in 30 days. With jt-ipam connected (optional), also its names, the ports opened to it from outside and its virtual machine.
- It shows what was recorded. A path that nobody used in 30 days does not appear.

**New: model evaluation**

- AI settings: twelve made-up incidents with known answers go through the same steps as a real analysis. The result says how many answers were right, whether an attack was called harmless, and how long an answer takes. It also compares earlier verdicts with what people decided when they closed the case.

**Changed: many agents**

- Cases: a rule that fires on more than 50 agents now brings all of them into the case, not only the first 50. An outside address that attacks every host is no longer taken for something normal.
- Patch plan: every agent is read; before, large sites lost the last ones without a message. The page shows the most serious rows first, and the search, the filters and the export cover the whole plan.
- Incidents: the page says how many are not listed.
- Agents: after ticking a whole page, one button selects every agent that matches the filter.
- Unusual behaviour is computed several times faster.

## v1.73.0 (2026-12-31)

**Choose which node each agent connects to.** In a cluster, HAProxy can now send each group, or a single agent, to the node you pick.

**Before you update**

- Nothing changes until you set it up. Agents have to point at HAProxy instead of a manager before the rules have any effect.
- Agents registered with a fixed address cannot go through HAProxy, on 4.x and 5.x alike: the manager sees the address of HAProxy and refuses them. The page lists them; register them again with the address "any" first.
- Do not use it together with the HAProxy helper that is built into Wazuh 4.x: both would change where agents go.

**New: agent routing**

- Nodes tab, Agent routing: rules for groups and single agents. For each, choose what happens while its node is down: use another node and return when it is back, or do not connect.
- A setup script for the HAProxy host. It runs as a service of its own and leaves an existing haproxy.cfg alone. HAProxy 2.5 or later is needed.
- Changes are sent to the running HAProxy without a restart, over a connection that needs a certificate made for it. If HAProxy restarts, the rules are sent again within about a minute.
- On 4.x the agents that change node are asked to reconnect, and the page shows where each agent is. On 5.x (beta) the next request of an agent already follows the new rule; HAProxy needs a certificate the agents trust, and the page cannot show the node of an agent.
- More than one HAProxy can be listed; all get the same rules. A shared address between them (keepalived, for example) is not set up by the script.
- Tested with HAProxy in containers. The setup script has not been run on a host with systemd yet, so try it on a test host first.

**New: files copied a few at a time**

- Unusual behaviour (AI response) now counts the confidential files an account reads over seven days. It reports an account that read at least 60 different files on three or more days and more than three times as many as in the week before. The rules of jt-file-access only see many reads within two minutes.
- Needs the pack jt-file-access and at least 14 days of alerts. Accounts on Linux are counted per host. Works on 4.x and 5.x (beta).

**New: similar cases closed earlier**

- A case now lists earlier cases like it that a person closed, with the result, the reason and what they have in common: the same rule on the same agent, or a shared source address, account or file. The answer is kept when new alerts open a case again.
- The AI analysis and the AI chat get the same list, as a hint and not as proof. Cases closed automatically are never used.

**Changed: patch plan**

- A vulnerable package whose program listens on the network now comes one priority earlier, as on an exposed host. The row shows the port, and there is a filter for these rows. The inventory of listening ports is used; libraries such as OpenSSL are not matched to the programs that load them.

**Changed: two people editing the same settings**

- When someone else saved the same text after you opened it, saving now stops and asks, instead of overwriting their change without a word. This covers agent.conf of a group, ossec.conf of a node, the e-mail alert rules and CDB lists.

**Changed: inventory**

- Inventory: a search with thousands of results appears much sooner. Rows are drawn in parts as you scroll, and sorting still covers all of them. Pages in Chinese and Japanese draw large tables several times faster.

**New: three jt-ucs rules on Wazuh 5.x (beta)**

- Rule pack jt-ucs on Wazuh 5.x (beta) reports refused LDAP logins with the account and the source address, as on 4.x. Three missing rules now exist: machine accounts (131402), a login accepted after repeated refusals (131409) and one address trying several accounts (131465). A script on the manager joins the log lines; the pack's installation schedules it.

**Fixed**

- On Wazuh 5.x (beta) the patch plan and the AI chat's vulnerability search always came back empty, because 5.0 stores the agent under another name in these records.

**Changed: rule pack jt-ai-agent 1.7.5**

- A command that only prints the word "crontab" in a message no longer raises "set up persistence" (133730).

## v1.72.0 (2026-12-30)

**Which attack techniques would be noticed here?** The new view ATT&CK coverage answers it from the loaded rules and the alerts. This version also stops file integrity alerts from carrying the contents of service and cron files, which often hold passwords and API keys.

**Please note before updating**

- On the Rule packs tab, update jt-linux-integrity (1.0.2), jt-docker (1.1.2) and jt-zimbra (3.8.6), then restart the agents of their groups: file integrity settings apply only after a restart.
- A group file you changed yourself is not replaced. Set `report_changes="no"` on its cron and systemd entries by hand.
- Alerts and archives written before the update still hold the old contents. If a password or key appeared in one, change it.
- Agents keep the copies they saved earlier. Each pack's setup guide has the command that deletes them.

**New: ATT&CK coverage**

- AI response tab, ATT&CK coverage: every technique that concerns the systems your agents run gets one of four results. Seen: a rule for it raised an alert in 30 days. Rule ready: a rule is loaded and its logs arrive. On paper only: a rule is loaded, but nothing from its rule file raised an alert, so its logs may be missing. No rule: no loaded rule names it.
- A chart per tactic, search by technique or rule, the rules behind each result, and the rule packs that would help. A program computes it once a day; no language model is needed. It is a list of what to look at next, not a measure of security.
- On Wazuh 5.x (beta) only an administrator can read the rules, so the page asks for one once. The password is not stored.
- The AI chat can answer questions about it.

**Fixed**

- AI settings: saving the keys of MISP, Cortex or NVD, or the passwords of a notification channel, also wrote them to the AI audit trail, which everyone who signs in can read. They are masked now, and entries written earlier are cleaned when the service starts. If people who should not know these keys can sign in, change them.
- jt-linux-integrity 1.0.2, jt-zimbra 3.8.6: a changed systemd unit or cron file put its changed lines into the alert, so a password in an `Environment=` line or a cron command reached the alerts, the archives and the notifications. The alert now names the file and, where the host records it, who wrote it. No rule read those lines, so nothing is detected less.
- jt-docker 1.1.2: the same for Docker's systemd overrides, `/etc/default/docker`, `/etc/containerd` and the other files in `/etc/docker`. Only `daemon.json` keeps its changed lines. A TCP listener added in one of the other files is now reported at level 8 by the file change and level 5 when Docker starts listening, no longer at level 12 (132662).

## v1.71.1 (2026-12-30)

**Corrections to two rule packs, found in daily use.** The program itself is unchanged.

**Please note before updating**

- Update the packs jt-zimbra (3.8.5) and jt-docker (1.1.1) on the Rule packs tab afterwards. In a cluster, reload the ruleset on all nodes.

**Fixed**

- jt-zimbra 3.8.5: the size and the number of messages in the mail queue report were read the wrong way round. One large message could raise "queue holds 100 messages" (100957, 100958), and a long queue of small messages could stay silent. Corrected for Wazuh 4.x and 5.x (beta).
- jt-zimbra 3.8.5 (4.x only): while Zimbra's mailbox service restarts, every SMTP login fails, also with the right password. A host that then logged in normally was reported at level 14 as a guessed password (100998). With such an outage in the same time the alert is now level 8 (133308). Wazuh 5.x cannot make this distinction yet; the pack's notes for 5.x say so.
- jt-docker 1.1.1: files that vanish because a container is removed during the rootkit scan are level 3 (132651), no longer "Possible kernel level rootkit" at level 11. Files outside the container layers, volumes included, keep level 11.

## v1.71.0 (2026-12-29)

**An advisory names addresses, domains and file hashes: have they been here?** The Threat hunting view searches your past records for them, and keeps looking if you want. No language model is needed, and nothing is sent outside.

**Please note before updating**

- The search needs the read-only indexer connection (AI settings). On Wazuh 4.x it reads the alerts, so what no rule raised is not found. On 5.x (beta) it reads every decoded event.
- No pack was changed.

**New: Have these been here?**

- Paste a report, a mail or a list. Addresses, small networks, domains, file hashes and e-mail addresses are taken out of the text, also when they are written as `example[.]com` or `hxxp://`. File names, private names and the hash of an empty file are left out and listed as such.
- For each one found: how many records, on which hosts, the first and the last time, which rules reported it, and in how many records the address was the destination, that is, a host here connected to it.
- The search runs in the background, a little at a time, so that a small indexer keeps enough memory for its other work. 400 indicators over 30 days took a little more than a minute at a site with 4 million alerts a week.
- A list can be kept for 90 days. New records are then searched once a day. What turns up is marked as new and sent through the notification channels that are set up.
- Findings can be marked as checked; they return when the indicator is seen again.

**Improved**

- Some tables showed a wrong column title for the person who did something (Chinese and Japanese).

## v1.70.0 (2026-12-29)

**Which rules take your attention every day without telling you anything new.** The AI response tab has a new view, Rule tuning. A program with fixed rules computes it; no language model is needed. It changes no rule by itself.

**Please note before updating**

- The view needs the read-only indexer connection (AI settings). Nothing else changes, and no pack was changed.

**New: Rule tuning**

- Once a day, the alerts of the last 7 days are counted for each rule and weighted by level. Rules that fire often, on several days, are listed with their share of the attention.
- For each of them the program works out what the alerts have in common: the host, the source, the account, and the program, file or query. When that explains most of the alerts, it writes an exception you can review and copy: a child rule for Wazuh 4.x, or a filter for the Sigma rule on 5.x (beta).
- Alerts matched by the exception can stay as records (level 3) or not be written at all (level 0).
- **When no exception is offered, the view says why:** most sources are on the internet, the alerts have nothing in common, a rule for something serious is explained by its host alone, or a case with this rule is open or something real was found behind it in the last 30 days.
- A rule that is right as it is can be left off the list for some days, with a reason.
- The AI chat can read these results as well.

**Fixed**

- The "Records" button in some dialogs was hard to read in the dark theme.

## v1.69.0 (2026-12-29)

**What behaved differently from before, what may be one intrusion over several hosts, and what nobody has looked at yet.** Three additions to the AI response tab. They are computed by a program with fixed rules; only new hunt ideas and hunts from your own idea need a language model. On Wazuh 5.x (beta), the "first time seen" rules now work.

**Please note before updating**

- The three new views need the read-only indexer connection (AI settings). With fewer than 5 days of alerts in the indexer, nothing is called new.
- On 5.x, install the packs again (Update) to get the "first time seen" rules. Their script runs on the master node; its first run learns the known accounts and addresses from the last 30 days without reporting them.
- The jt-ai-agent hook changed. Update it on the hosts where AI agents run.

**New: Unusual behaviour**

- The last 24 hours of every account and internal address are compared with the 14 days before: logins from a new country, network or address, to a new host, to many hosts, at an unusual hour, after a long absence, many failures, or a program run with sudo for the first time.
- Every finding shows what was seen, what is usual, and the alerts behind it. What is normal here can be marked as such for some days.

**New: Attack paths**

- Unusual alerts on several hosts are put in order when a login or a shared source connects them. Ways that were used before connect nothing, so an administrator's workstation does not link everything.
- Each path shows its hosts, steps and ATT&CK stages. An address, account or host can also be traced by hand. A path says what may belong together, not that an attack took place.

**New: Threat hunting**

- 17 hunts run once a day and on request, for example stolen credentials, security tools switched off, cleared logs and new ways to come back. A hunt says so when no host sends the records it needs.
- The model can suggest hunts that fit your site, or you describe an idea and it looks into it. It only reads.
- Hits can be marked as checked; they return only from another host or with another value.

**Wazuh 5.x (beta)**

- **"First time seen" rules** (21 rules in 10 packs, for example the first login of an account from an address, or the first copy of mail to a new address). Wazuh 5.0 has no such function; a script on the master node finds what is new and hands it back to the engine.
- **jt-ioc checks the logins of every pack** against its threat lists, not only SSH and Windows logins.

**Changed**

- Risk scores also count unusual behaviour.
- The AI chat has three new read-only tools: `unusual_behavior`, `attack_paths` and `hunt_results`.
- Before text goes to a model, and in the jt-ai-agent 1.7.4 hook, more secrets are removed: product headers that name a ticket, token, key or session, tokens in variables of any name, and passwords a command replaces by a mask.

**Fixed**

- A very long line could hold up the removal of secrets for minutes, in the AI functions and in the jt-ai-agent hook.

## v1.68.0 (2026-12-27)

**Which host needs attention first, what is not being monitored, and who is working on what.** Three additions to the AI response tab. The scores and checks are computed by a program with fixed rules; none of them needs a language model.

**Please note before updating**

- Risk scores and monitoring gaps need the read-only indexer connection (AI settings).
- Logs that stopped are recognised after 3 days of readings. To have the logs read every hour, create the AI service account under Settings; without it they are read only when someone presses "Check again".
- Open cases from an earlier version get their deadlines counted from the update, so none is overdue at once.

**New: Risk**

- A score from 0 to 100 for every host and account, with the change over 24 hours and a 30-day curve.
- What counts: the alert level, how long ago, whether the rule is usual on that host, earlier AI analyses, internet-facing hosts, vulnerabilities on CISA KEV that can be patched, several ATT&CK tactics in one day, and an account seen on several hosts. Closed incidents and known benign activity do not count.
- Every score lists the rules behind it and their share. You can set how important a host or account is, open a case from it, or ask the AI chat about it.

**New: Monitoring gaps**

- On 4.x the agents' own collector statistics are read every hour; on 5.x (beta) the events in the indexer. Each log is compared with the same hours of the previous days, so a host that sleeps at night is not reported.
- Also found: events an agent could not send, full agent queues, logs that still arrive but no longer alert, disconnected and never connected agents, manager nodes that write no alerts, outdated threat lists, undelivered alert mails, failing AI analyses, and responses that were not carried out.
- A finding can be marked as expected for some days. A check that could not run is named, so an incomplete list is not read as "no gaps".

**New: handling cases**

- Owner, priority (from the alert level until someone sets it), stage, tasks, notes and the history of a case. A task can be required before closing.
- Deadlines to take and to close a case per priority, with an optional notification when one passes (off by default).
- Closing asks for a result: real incident, false alarm, authorised activity, duplicate, or could not be determined.
- Cases can be opened by hand. The page shows how many are open, without an owner or past a deadline, and how long taking and closing usually take.

**AI chat**

- Three new read-only tools: `risk_ranking`, `monitoring_gaps` and `cases`. The model explains the computed results; it does not compute scores of its own.

## v1.67.0 (2026-12-26)

**Every page, button and field was operated in a real browser on Wazuh 4.x and 5.x, and what did not work was repaired.** Four packs are updated.

**Before you update**

- **`web.trusted_proxies` (new setting).** The client address in `X-Forwarded-For` is now believed only when the request comes from this host or from an address listed there. If a reverse proxy on another host stands in front of jt-wazuh-mgr, add its address to `config.yaml`; until then all its users appear under the address of the proxy, in the log and for the login limit.

**Changed**

- **agent.conf is checked before it is saved.** The Wazuh manager's own `verify-agent-conf` reads the text first. What Wazuh refuses is not saved, and the reason is shown. Where the tool is missing, the check is skipped.
- **Dry Run also covers the group configuration and the node configuration.** Both were really saved before, although Dry Run was on.
- **Installing a pack when a cluster node cannot be reached** asks whether to install on this node only. Before, the message named a request parameter the page could not send.

**Fixed: pages that showed something wrong**

- A late answer from the server was written into another dialog, conversation or table that had been opened in the meantime (packs, relays, AI chat, groups, agents, inventory, rules).
- A lost connection left an endless "Loading", an empty list or a success message. It is now named, and typed values stay.
- Names, file names and error texts from the server were in places inserted as HTML instead of text. They are now always shown as text.
- Closing a question also closed the dialog behind it, or lost what had been typed there.
- One click too many started an installation, an update or a dashboard import twice.
- When the Wazuh API no longer accepted a session, the page could reload in a circle. It now asks for a new login and says why.
- Agents: installing a WPK file, registering agents, the results of an upgrade and the action bar. On Wazuh 5.x, buttons for functions 5.x does not have are no longer offered, not even briefly while the page loads.
- Inventory: more than 300 agents, and versions sorted by number (1.9 before 1.10).
- Many messages of the server had no zh-TW and ja text.

**Fixed: AI chat and AI response**

- When the connection broke before the server took a question, the question was gone. It goes back into the box.
- Follow-up questions of an investigation were missing from its report; an exported case contained buttons that do nothing in a file.
- Small pieces of a streamed answer were held back with servers that do not send the answer in chunks.
- A known benign rule with an empty rule or agent field was stored as "any". `*` has to be typed for that.
- A changed mail server no longer receives the password saved for the old one.
- Field names such as `agent.name` were offered as domains for a block list.

**Fixed: Wazuh 5.x (beta)**

- **Removing a pack that was cut off half way** answered "Removed" the next time, while the rules of the pack stayed active. The next attempt now finishes the removal. Tried on a real 5.0 server.
- A promotion is tried again when the 5.0 server still lists what was deleted a moment ago.

**Packs**

- **jt-doc-tools 1.1**: the events jt-doc-tools writes from version 1.17.88: refused access to pages, files and the API, a changed login method, export and import of settings, changed stamp images, failed jobs and backups, product updates.
- **jt-waf-mgr 1.1**: all audit actions of jt-waf-mgr 0.5.61, among them refused, revoked and wrongly used API tokens and background jobs that cannot start.
- **jt-ai-agent 1.7.3**: fewer false alerts. Text that a command only writes to a file is no longer read as a command, and a local command on the line after `ssh` is not taken for one sent to the other host. Update the hook on the hosts for this.
- **jt-ioc 1.6**: IPsum level 3 (addresses on at least three of about 30 public blacklists) is a new source, on by default. It adds to the general list only; `ipsum = no` switches it off.

**Tests**

- The new control tests (`tests/e2e/controls.sh`) find every button, field and link in the source, operate it with real mouse and keyboard events against a simulated Wazuh 4.x and 5.x server, and report what no test has reached.

## v1.66.0 (2026-12-23)

**Six new packs (46 in total), AI chat answers that can be worked with, and the Claude API as an AI service.** All new packs have content for Wazuh 4.x and 5.x (beta).

- **New pack jt-llm-server 1.0** (rules 134800-134899): servers that run language models: Ollama, vLLM, LiteLLM and Strata. Refused and failed requests, requests and changes from public addresses, changed models, keys and settings, start options that reduce protection, a stopped engine or service, memory shortage and NVIDIA driver errors (Xid). It does not read prompts or answers.
- **New pack jt-openvpn 1.0** (rules 134900-134999): OpenVPN servers on Linux and the login errors of OpenVPN Access Server. Logins and refused logins with the client address, password guessing and a login after it, one certificate or account used by several devices, rejected and revoked certificates, weak settings and changes under `/etc/openvpn`.
- **New packs for four of the author's own tools**: jt-doc-tools 1.0 (rules 134400-134499), jt-glogarch 1.0 (134500-134599), jt-live-whisper 1.0 (134600-134699) and jt-waf-mgr 1.0 (134700-134799).
- **jt-web 1.4: web shells seen by what they start.** A web, application or SQL Server service (IIS, nginx, Apache, PHP, Tomcat, Node.js and others) that starts a shell or a system tool, from Sysmon or Security 4688 on Windows and from auditd on Linux, plus known web shell files and requests. The list `jt-web-approved-accounts` names accounts that do this on purpose. Three setup steps are new. Code that runs inside the web server process and starts nothing is not seen.
- **jt-modsecurity 1.4: its jt-waf-mgr rules moved to the new pack jt-waf-mgr** and cover all audited actions now. If you use jt-waf-mgr: update jt-modsecurity first, check on every node that the old decoder and rule file are gone (a file changed on site is kept and has to be removed by hand), then install jt-waf-mgr. Between the two steps its events raise no alert. Site rules that refer to 133560-133596 need the new numbers.
- **AI chat: do something with an answer.** Create a dashboard in Wazuh Dashboard, make an alert from a search, mark a finding as a false positive, compare with an earlier period, save the search, export a block list for a firewall, send the conclusion to colleagues or save the chat as a case. Dashboards, alerts, saved searches and comparisons are built from the searches the server recorded with the answer, not from the model's text; in the other dialogs you pick from a list and confirm. What is created in the indexer or the Dashboard uses the account typed into the dialog, for that request only.
- **AI chat: reports.** A summary report of a chat (one web page that prints well; numbers that are not in the data are listed at the top), a shift handover written from the chats of a shift, and scheduled questions whose answer is sent by e-mail and to the notification channels.
- **AI chat: long conversations and context window.** Older messages can be compressed into a summary instead of being left out (off by default), and a check compares the context window of the server with the one configured and says where to change it.
- **AI chat: graphs from the indexer's data.** Who connected to whom, and which process started which. The indexer counts every node and line; the model only asks for the graph.
- **AI chat: query strings are checked before they run.** Forms that OpenSearch answers with a wrong number instead of an error are rewritten or refused with an explanation, for example `a OR b AND c`, or `>=` on a text field.
- **AI chat: web searches are listed with their words and the number of pages found**, like every other request the model made.
- **AI response: known benign rules show when they expire**, and the expiry can be changed. A rule made from the AI chat can be accepted for a limited time only.
- **Claude API as an AI service**, beside servers that speak the OpenAI API. It is outside the private network, so it needs the same explicit consent as any external service. Tested against a simulated API only, not yet against the real one.
- **Fixed: alert descriptions that showed variable names instead of values.** Wazuh writes a description longer than 1,023 characters without filling in any variable, which happened with long command lines. jt-win-attack 1.0.1, jt-proxmox 1.3.1, jt-portable-detect 3.7.2, jt-php 1.3.3 and jt-zimbra 3.8.4 no longer put command lines there; the full command stays in its own field. Some rules of other packs show a URL or a whole message and can still reach that length.
- **Fixed: quoted commands on Windows** were missed by some rules of jt-win-attack, and words that only appeared somewhere in a command line raised alerts. The rules now check where a word stands. jt-proxmox reports files copied out of a container and files downloaded from a backup.
- **Fixed (5.x beta): a pack that failed to install blocked every pack after it.** Its half-made integration stayed in the draft space, and each later promotion was refused. A failed installation is now taken back; if it was an update, the version in use keeps running and the message says that the pack has to be installed again. Two rules with the same title, which the 5.0 server refuses, are found before anything is changed.
- **jt-librenms 1.2.3**: command injection in the SNMP capture request (131985) keeps level 12 beside jt-web 1.4, whose new general rule would have reported it at level 7 or 8.
- **Wazuh 5.x (beta)**: jt-openvpn is placed before jt-opnsense, which accepts some of the same lines, and jt-account-guard 1.1.1 names the new jt-waf-mgr rules.
- The new packs for language model servers and OpenVPN were written from the products' source code and documentation, without log lines of a real installation. Their notes say what is not covered.

## v1.65.0 (2026-12-22)

- **New page "Syslog relay" and pack jt-syslog-relay 1.0** (rules 134300-134399, Wazuh 4.x and 5.x beta): collect syslog from devices that cannot run an agent. One Linux host receives it with rsyslog, writes one file per device, and its Wazuh agent sends the records on. A Wazuh 5.x manager no longer receives syslog itself, so on 5.x such a host is needed. The page keeps the list of devices, makes one install script from it, adds the agent to the group that reads the files, and shows per device what the agent read and what reached the manager.
- **The relay script tests every part**: `install`, `check`, `test`, `status` and `uninstall`. `check` names the part that fails (rsyslog, port, firewall, file, agent). `test` sends one record per device through the relay and prints an ID; looking that ID up on the page shows whether it arrived. JSON bodies and lines without a syslog header are handled. UDP and TCP, no TLS.
- **Test a line before setting anything up**: paste a line as the device sends it and see what the relay writes, whether Wazuh decodes it and which rule it raises. If another format would be decoded, the page says so.
- **Wazuh 5.x (beta): its own integrations for devices are switched off as shipped** (Fortinet, Cisco, Juniper, Sophos, SonicWall and others), and records no decoder takes are not stored. The page names the integration a line needs and switches it on with the indexer administrator's account.
- **CDB lists of any size**: a list opens one page of 100 entries at a time, read on the server, instead of being loaded into one text box. Search in keys, values or both; add, change or delete a single entry. The dialog can be closed at any moment. Verified with 300,000 entries. Before, a list with several hundred thousand entries made the browser stop answering. Small lists can still be edited as text.
- **Decoder hierarchy** beside the rule hierarchy: root decoders with the decoders below them, several definitions of one name shown as one node, search by decoder name or file name, and the definition on a click.
- **The same on Wazuh 5.x (beta)**: decoders as a hierarchy, the text of any decoder, rule or key-value database, and the entries of a key-value database by page and with search (view only).
- **Fixed: installing a pack on a cluster could be undone by a slow worker.** Declaring a large list on a worker can take longer than the ten seconds the Wazuh API waits; the request is now tried again before the installation is rolled back.
- **Fixed: opening a decoder by name** listed other decoders too (wrong parameter of the Wazuh API).
- **Alerts about the relay**: a device that stopped sending (level 7) and sends again (3), every device silent (10), an unlisted sender (5), the disk filling up (8), the relay installed (3) or removed (5). The agent stays connected when a device stops sending, so Wazuh alone does not show this.
- **Wazuh 5.x (beta): rules that were still missing** in jt-zimbra (changed and new web files against the baseline list, web shells; a successful login after failed ones), jt-proxmox (invalid API tokens, notifications that cannot be delivered, a login after failed ones), jt-fail2ban (fail2ban not running, blocks at the reverse proxy), jt-synology and jt-librenms (a successful login after failed ones). Each pack's `v5/PORTING.md` lists what is ported and which rules have no 5.x equivalent.
- **Wazuh 5.x (beta): counting per device.** Monitors that count events of one host now group by the host name in the record instead of the agent, so two devices behind one relay are no longer counted together.
- **Wazuh 5.x (beta): shared decoders.** JSON behind a syslog header is now parsed, and installing or updating a pack also updates the shared decoders an earlier version installed.
- **Wazuh 5.x (beta): several packs together.** One pack decodes a record. The installer now puts jt-malware-hash behind jt-zimbra, so both keep their file-integrity records, and jt-ioc also fills in the user name of generic JSON records. Known limit, now in the pack's notes: with jt-web installed, access logs in the combined format go to jt-web, and jt-ioc's rules 906038/906039 do not fire for them.
- **Fixed (5.x): command output of 5.0 agents.** A 5.0 agent starts it with `wazuh: output:`, a 4.x agent with `ossec: output:`; jt-opnsense and jt-pbs read only the second.
- **5.x content has its own revision** (`1.4.1-5x.1`): packs changed only for 5.x show an update on 5.x managers and none on 4.x.

## v1.64.0 (2026-12-22)

- **New pack jt-oxidized 1.0** (rules 134200-134299, Wazuh 4.x and 5.x beta): Oxidized network-device configuration backups. Its own decoder takes Oxidized's lines away from Wazuh's generic rule 2501, which used to report every failed device login as an authentication failure. Each failed attempt is level 3. Repeated failures are raised: one node given up 3 times in 12 hours (7), repeated SSH login failures to one device (8), 10 nodes given up within 30 minutes (10). A changed SSH host key is level 8, and Oxidized crashing is level 10. It reads both log formats (SemanticLogger since 0.31, Ruby Logger before), from the journal/syslog or from `/var/log/oxidized/oxidized.log`. Only the SSH login failure line comes from a live server; the other shapes follow Oxidized's source, as the pack notes say.
- **jt-ai-agent 1.7.2**: a command that only writes a file from a quoted heredoc (`cat > f <<'EOF'`, `tee`, after `cd`/`mkdir` at most) is no longer read as clearing logs or exfiltrating data because of the text it writes: new rules 133786/133787 (level 3). A heredoc fed to an interpreter (`python3 - <<EOF`, `bash <<EOF`) still alerts, since it runs. The same change is in the 5.x decoder.
- **Wazuh 5.x (beta): uploading refreshed lists.** A 5.0 manager's own indexer account cannot write the Content Manager, so the 5.x updaters write their KVDBs to `<wazuh>/var/<pack>/kvdbs/*.json`. The 5.x Rule packs page now shows "Upload lists" when those files are newer than the last upload. It checks each file (a KVDB of that pack, at most 100,000 bytes), updates those KVDBs with the indexer administrator's account and promotes only them, so nothing else pending in the draft space is published along with them. Verified on 5.0.0 GA.
- **jt-ioc 1.5.2 (4.x)**: after each list reload the updater checks that analysisd is still running; if not, it starts the stopped daemons (`wazuh-control start`) and reports it (rule 906091, level 10). On a busy 4.14 manager analysisd ended silently right after this reload three times (12 to 58 minutes without alerts each time).
- **jt-ioc 1.5.2 on 5.x**: the updater has a 5.x mode. The threat list is split into 16 KVDBs by first octet plus a shard map and a feed-name table (about 63,000 addresses fit, every high-confidence one kept, about 60% of the 4.x list). The decoder looks up full addresses, /24 and /16.
- **5.x modes for the remaining manager scripts**: jt-zimbra 3.8.3 (baseline check reads the package inventory from the indexer), jt-nextcloud 1.3.2 (names map), jt-rustdesk 1.1.2 (its geo list is not needed on 5.x: the engine's GeoIP is used). `v5/manager.yml` may list the list files a script reads; the 5.x install copies them once and keeps a site's copy.
- Decided: an event that Wazuh's own 5.x rules and one of our packs both report keeps both findings (the pack's carries its 4.x level).
- `tools/win_replay.py --rules <file>` adds a site rule file to the replay, for checking a tuning change against real Windows events.

## v1.63.0 (2026-12-20)

**Wazuh 5.0 (beta): all 38 rule packs now have 5.x content.** New in this release: jt-portable-detect, jt-win-attack, jt-file-access, jt-linux-integrity, jt-yara, jt-container-vuln, jt-alert-digest, jt-wazuh-health, jt-php, jt-runtime-vuln, jt-ai-agent and jt-malware-hash (1,447 log-test cases, all passing on 5.0.0 GA). Across the 38 packs, 5,402 cases pass.

- **Windows, file integrity and auditd**: on 5.0 these events are decoded by Wazuh's own integrations (windows, wazuh-fim, auditd) into ECS fields, and the packs' Sigma rules read that output. The Windows cases replay the event XML a 5.0 agent sends; every file-integrity case is replayed twice, as a 4.14 agent's syscheck event and as a 5.0 agent's FIM event. jt-portable-detect, jt-win-attack, jt-linux-integrity and jt-php generate their rules from the 4.x rule tree (`v5/build_rules.py`, `gen_rules.py`), so one event gives the same single finding as on 4.x.
- **Manager-side scripts on 5.x**: a 5.0 manager has no analysisd queue socket, no alerts.json and no syscollector tables. The new `packs5-base/scripts/jt5.py` hands events to the engine (`engine-ingest-http.sock`, `/events/enriched`), reads the indexer as the manager itself (its keystore account), and reads the agent table. The scripts of jt-alert-digest, jt-wazuh-health, jt-php, jt-runtime-vuln, jt-ai-agent, jt-yara and jt-malware-hash use it when `--wazuh-path` is a 5.x tree and run on the master only; on 4.x they behave as before (their 4.x tests pass unchanged). Installing a pack on 5.x now also copies the scripts listed in its `v5/manager.yml` and jt5.py to `/var/wazuh-manager/etc/jt-packs/bin/` and schedules them; removing the pack removes them.
- **jt-alert-digest on 5.x** reads findings (`wazuh-findings-v5-*`) with a cursor per channel; mail settings, which 5.x no longer has in the manager configuration, go in `jt-alert-digest.conf` (`smtp_server`, `email_from`, `email_to`, `email_alert_level`).
- **jt-malware-hash on 5.x**: a 5.0 KVDB holds about 1,100 hashes (100 KB, not adjustable), so the big hash lists cannot move. File-integrity and Sysmon hashes are matched by Wazuh's built-in threat-intelligence enrichment (about 54,000 hashes), and the keyless feeds it lacks (signature-base, LOLDrivers' vulnerable drivers) go in sharded KVDBs; uploading the updater's KVDB files from jt-wazuh-mgr is not built yet.
- **jt-runtime-vuln on 5.x**: 5.0's vulnerability scanner has no KEV flag, so the KEV check compares CISA's list with the vulnerability state and reports each new agent and CVE. Unscored vulnerabilities need no rule of ours: Wazuh's own rule reports them.
- **Installer**: with all packs installed there are about 300 monitors, more than OpenSearch's default mustache template cache (100) and compile rate (75 per 5 minutes): every monitor run failed with "Failed to compile inline script". The 5.x install now raises `script.context.template.cache_max_size` and `max_compilations_rate` (only up, never down). It also raises `search.query.max_query_string_length` (32,000 by default) to 200,000: with all packs installed, some detectors' rules turn into longer Lucene query strings, the detector rejected them every minute and those rules never matched. Checked on the GA test box with all 38 packs installed together by the installer and real events sent through the engine: the regular-expression rules of jt-linux-integrity, jt-portable-detect and jt-win-attack raise their findings in the detector itself, not only in the log test.
- Known limits, in each pack's PORTING.md: Windows events from agents still on 4.14 are not decoded by 5.0's Windows integration (upgrade the Windows agents); `event.original` is not indexed, so no rule matches on it; off-hours rules of jt-file-access are monitors with the time zone written in (Asia/Taipei); some events give a finding from Wazuh's own rules as well as ours; 5.x active response is not rule-driven, so jt-yara's scan-on-change needs a Dashboard channel and a monitor.
- Pack versions with a 5.x mode in their scripts (4.x unchanged): jt-yara 1.1.2, jt-runtime-vuln 1.1.1, jt-ai-agent 1.7.1, jt-alert-digest 1.16.1, jt-wazuh-health 1.0.1, jt-malware-hash 1.7.1, jt-php 1.3.2.

## v1.62.0 (2026-12-20)

**Wazuh 5.0 (beta): 26 of the 38 rule packs now have 5.x content.** New in this release: jt-keycloak, jt-nextcloud, jt-zpush, jt-ucs, jt-opnsense, jt-pmg, jt-jitsi, jt-odoo, jt-ipam, jt-vc-portal, jt-rustdesk, jt-zulip, jt-sharetech and jt-docker (2,242 log-test cases, all passing on 5.0.0 GA). Across the 26 packs, 3,955 cases pass.

- Login rules carry the jt.auth.success / failure / lockout tags, so jt-account-guard's 5.x monitors correlate logins across these services too.
- **All 26 installed together**: every pack's cases were replayed with all of them installed through jt-wazuh-mgr's own installer. The 5.0 engine tries decoders in the order of the policy's integrations and one decoder takes a line, so the installer now always puts the broad packs (jt-docker, jt-ioc) last; jt-ioc's Suricata decoder takes only flow, netflow, http and tls records; 95 rules of jt-synology, jt-fail2ban, jt-rustdesk and jt-adguard that matched only common fields now match only events their own pack decoded (an SSH login on another host no longer matched a Synology rule).
- Known limits, in each pack's PORTING.md: 5.x has no first-time-seen and no ignore= windows, so some first logins are no longer reported and some repeats are reported each time; a line a product pack decodes is not looked up by jt-ioc; with jt-pmg and jt-zimbra both installed, some Postfix lines on a PMG host are tagged as Zimbra's. jt-rustdesk uses the engine's GeoIP for the home country instead of the APNIC list.
- Not yet on 5.x: the Windows and file-integrity packs (jt-portable-detect, jt-win-attack, jt-file-access, jt-linux-integrity, jt-yara) and the packs built on manager-side scripts (jt-alert-digest, jt-wazuh-health, jt-php, jt-runtime-vuln, jt-container-vuln, jt-ai-agent, jt-malware-hash).

## v1.61.2 (2026-12-19)

- The header keeps the words on the figures (agents, connected, disconnected, pending), the API state and the buttons whenever they fit. Before, any window between 761 and 1,400 px wide lost them, even a desktop at 1,230 px with room to spare. Now the bar is measured and words go one step at a time only when it does not fit: the button words first (the icons stay), then the API state becomes a dot, then the figure labels.

## v1.61.1 (2026-12-18)

- **jt-portable-detect 3.7.1**: new rule 906138 (level 3) for Chromium-based browsers (Edge, Chrome, Brave, Vivaldi) writing their component and extension lists as `metadata.json<GUID>.tmp` in their own `Temp\scoped_dir<n>_<n>\(component|extensions)_crx_cache\`. Wazuh's rule 92213 reads ".json" as ".js" (its extension match has no end anchor) and keeps ".tmp", so every browser update was a level 15 alert: all 15 level-15 alerts of rule 92213 in a week on a live estate were this. Both the writer and the exact path shape must match; another program or another file name there still gives 92213. Four new Windows cases.

## v1.61.0 (2026-12-18)

**Patch plan** (AI response tab, and the AI chat): which hosts are missing patches, what to update first, how, and whether it was done.

- One row per agent and package that Wazuh found vulnerable **and that already has a fixed version** (the vulnerability state says "Package less than X"; X is the version to reach). CVEs whose distribution has no fix yet are counted, not listed: there is nothing to install.
- In priority order: **1** a CVE on CISA's Known Exploited Vulnerabilities list (the jt-kev list of the jt-runtime-vuln pack on the manager, else the AI's CVE lookup) or Critical on an internet-facing host; **2** Critical, or High on an internet-facing host; **3** High; **4** the rest. Each priority has days to do it in (7, 14, 30, 90 by default, adjustable); rows past them are overdue. Internet-facing hosts are named by agent name, ID or group.
- Each row has the installed version, the version to reach, the CVEs (KEV ones marked) and a suggested command for its kind of package (apt, dnf, pip, npm, snap, Windows Update, macOS, applications); kernels say to reboot and remove old ones, and fixes published only in Ubuntu Pro (ESM) are marked. Nothing is installed from jt-wazuh-mgr.
- Tracking: the plan is read again every hour (no model involved, about 5 seconds on 190,000 vulnerability rows); a row that disappears because the package was updated moves to "Updated", one whose agent stopped reporting is told apart. Export as CSV.
- AI chat: the new tool `patch_plan` answers "what should we patch", "software risk" and "which hosts are missing patches" from the same plan, with the commands.
- Tests: `tests/test_ai_patch.py`; browser journey J28 (28 journeys, 171 checks).

## v1.60.1 (2026-12-18)

- The bundled mcp_wazuh is updated from 1.3.8 to **1.4.0** (taken unchanged from jasontools-mcp, commit 2cb7b9a): Wazuh 5.0 support (beta) with 4.x unchanged; on 5.x an agent address resolves to its agent ID, a numeric rule ID also matches the end of a Sigma rule ID, and the top rules list includes the Sigma rule ID. The 23 tools in AI chat and on `/mcp` are the same.

## v1.60.0 (2026-12-18)

**Wazuh 5.0 (beta): the Rules, Rule packs and Active Response tabs work on a 5.x server**, next to 4.x, which is unchanged. Checked against a 5.0.0 GA single-node manager with an agent.

- **Rule packs on 5.x**: the tab opens on the Wazuh 5.x packs (a selector switches between the 4.x and 5.x catalogues). Each pack lists its decoders, Sigma rules, key-value databases and Alerting monitors, with its porting notes. Installing connects to the indexer as an administrator (the password goes with each request and is not stored) and goes through the Content Manager: draft, test, then the custom space, a detector per pack and its monitors. Update and remove work the same way.
- **12 packs have 5.x content** (beta): jt-fail2ban, jt-adguard, jt-librenms, jt-pbs, jt-proxmox, jt-synology, jt-zenarmor and, new in this release, **jt-zimbra** (108 rules, 25 monitors), **jt-web** (35 rules, 7 monitors), **jt-modsecurity** (45 rules, 5 monitors), **jt-ioc** (28 rules) and **jt-account-guard** (17 cross-service monitors). Every pack replays its log-test cases on 5.0.0 GA: 1,713 cases, all pass. What does not carry over to 5.x (first-time-seen, two-event correlations, ignore windows, manager-side scripts, Windows and file-integrity cases) is listed in each pack's PORTING.md.
- **Rules on 5.x**: browse the decoders, rules, key-value databases and integrations of each space (standard, custom, test, draft) with search and paging, open any item, and run a **log test** of one line (which decoder took it, which rules matched).
- **Active Response on 5.x**: 5.0 runs a response through a notification channel of type active_response, sent to by a detector or an Alerting monitor. The tab shows the channels (command, where, for how long), what sends to them and the recent runs; channels are set up in the Wazuh dashboard.
- **AI response and AI chat on 5.x**: 5.0 has no `wazuh-alerts-*` index. Queries for alerts are translated to `wazuh-findings-v5-*` (fields, levels, rule IDs through the `jt.rule.<id>` tags), so analysis, cases and questions work on findings; the page says where 5.x answers differ.
- Engine helpers follow the 5.0 GA names (renamed after rc1, wazuh/wazuh#41150), so the packs load on GA.
- Installing 5.x packs: the installer raises the Alerting monitor limit (10 on a fresh 5.0) with the others, waits out the name of an integration it has just deleted, promotes the draft to test whole (a partial promotion left same-named copies and the engine refused it), and says clearly when the draft was reset while the packs are still in use.
- The 5.x pack catalogue is read in about half a second (the C YAML loader, cached per pack).
- Tests: `tests/test_ai_v5.py` (against a real 5.0 finding) and `tests/test_pack5_views.py`; browser journey J18 now checks the 5.x Rules, Rule packs and Active Response views (27 journeys, 163 checks).

## v1.59.2 (2026-12-17)

- Active Response tab, **Never blocked (exceptions)**: one list of addresses or networks (up to a /16) that no automatic response blocks, for example your own vulnerability scanner. Each entry goes into the `white_list` of every manager node (written and validated on every node, all put back if one rejects it) and into the AI's never-block list, with a note, who added it and when. A banner offers to restart the managers, which the change needs.
- Active Response tab: cards read more easily (source and state on top, the title, two or three lines of summary with the full text on hover, one footer line with how long, where and how often); blocked addresses show the time left at the top. An action that a host's agent read twice (the same syslog line from two files) is shown and counted once.
- Inventory: column headings in words and in the interface language (the field name is in the tooltip and the CSV); the loading and "nothing matched" rows span the whole table, here and in every other table where the hand-written width had drifted (decoders, CDB lists, rule packs).
- The tab bar no longer shows a small vertical scroll bar.
- Inventory: ID and agent are separate columns; the headings follow the category as soon as it is chosen; a search without text asks first, and the search stops once 5,000 rows are found instead of reading every agent; "results truncated" and the other notes are translated.
- Decoder details: a header with the name, state, parent (a link) and file, then each option with its label in words, patterns in a code box with their type, and the extracted fields as tags.

## v1.59.1 (2026-12-17)

- The login page shows its error messages in the interface language (wrong password with the attempts left, IP locked, cannot connect, timeout, certificate error). They are built on the server with numbers in them and had no translation; `tests/test_login_i18n.py` checks every one.

## v1.59.0 (2026-12-17)

**Active Response tab**: what is protected, what is blocked right now and what the responses did, on one page. A customer asked for automatic detection and response that can be seen at a glance.

- Five figures at the top: responses switched on (and how many more a pack offers), addresses blocked now, blocks in the period, files quarantined, and whether AI auto-block is on (and whether it can actually block: it needs the AI service account).
- **Blocked right now**: each address with why it was blocked, where, since when and the time left on a bar. Blocks by jt-waf-mgr at the reverse proxy count too.
- **Activity**: blocks, WAF blocks and quarantined files a day, for 24 hours, 7 or 30 days.
- **What is protected**: one card per response in plain words (what sets it off, what it does, for how long, on which host, how often it fired), grouped as malware, password guessing and spread inside the network; responses a rule pack offers but that are off are listed with a button to the pack. Site responses written by hand (a YARA scan, a threat-feed block) get a readable title.
- **Recent actions**: blocked, unblocked, blocked at the WAF, quarantined, with the address or file and the reason; filter by action.
- History comes from the indexer when the AI read-only connection is set up (every node), otherwise from this node's alerts. The configuration view stays under "Technical details".
- Tabs are a little narrower below 1600 px so the new tab fits.
- Tests: `tests/test_ar_dashboard.py`; browser journey J27 checks the tab in English, Chinese and Japanese (27 journeys, 156 checks).

## v1.58.0 (2026-12-17)

**Wazuh 5.0 GA support (beta)**, next to 4.x. Checked against the 5.0.0 API specification (92 operations removed, 10 added) and a 5.0.0 single-node manager with an agent enrolled by token.

- The server version is read at login and decides what the interface offers; a "Wazuh 5.0.0 · beta" mark sits in the header. Nothing changes on a 4.x manager.
- New on 5.0: **enrollment tokens** (create with address, lifetime, uses, description and embedded CA; the token text is shown once; list, revoke, remove dead ones), **reload** selected agents (they re-read their configuration without restarting), **reload the manager** daemons on every node (agents stay connected), **on-demand vulnerability scans**.
- Paths follow the version: 5.0 keeps the configuration in `/etc/wazuh-manager/wazuh-manager.conf`, groups in `/etc/wazuh-manager/shared` and the rest under `/var/wazuh-manager`.
- Nodes: 5.0 reports each daemon as an object; it now reads as running, starting or stopped. Daemon statistics use the renamed `wazuh-manager-*` daemons.
- Inventory: 5.0 keeps it in the indexer only. On 5.0 the Inventory tab reads `wazuh-states-inventory-*` through the read-only indexer connection (one query instead of one API call per agent); a plain number among ports or processes still means that port or pid. 4.x keeps the API.
- Not offered on 5.0 because 5.0 removed them: reconnect, active response, e-mail alerts, an agent's running configuration, rules, decoders, CDB lists, log test and 4.x rule packs (the routes answer 501 and say why).
- AI: on 5.0 the chat, investigations and the MCP endpoint do not offer the tools whose endpoints 5.0 removed; the manager log tool reads `/cluster/{node}/logs`; no response is proposed or sent (5.0 removed `PUT /active-response`). The AI tabs say that incidents and cases stay empty on 5.0 for now: they read `wazuh-alerts-*`, which 5.0 replaced with `wazuh-findings-v5-*`.
- Fixed on 4.x too: validating a worker's configuration asked for `/cluster/{node}/configuration/validation`, which never existed; it now uses `/cluster/configuration/validation?nodes_list=` (in 4.14 and 5.0). Daemon statistics use the per-node cluster endpoint on the master too.
- Fixed on 4.x too: the statistics summary read 0 agents, because 4.14 and 5.0 nest the counts under `connection`. Node reconnect is refused on 5.x with a clear message.
- Tests: 5.x unit tests (`tests/test_wazuh5.py`), and the browser journeys' 5.x mock answers like 5.0 GA with a new journey for the 5.x additions (26 journeys, 145 checks).

## v1.57.4 (2026-12-16)

- Group files (merged.mg, ar.conf) and decoder files open in the same viewer as agent.conf, with line numbers and XML colours; agent.conf in the group's file list opens its own viewer and editor.
- AI case: "What these incidents have in common" (was "Shared entities") with a line on why incidents were grouped; a file hash shows the file name with the hash shortened (whole on hover).
- AI response tab: a short explanation of alert → incident → case at the top; the case table column is "Incident count".
- Investigation reports: the suggested follow-up questions are taken out of the report and shown as buttons that carry the question to the AI chat tab; "Export report" saves the case dialog as an HTML file (prints to PDF) or the report as Markdown.
- Report reading: section headings follow the interface language (also in older reports), the summary is bullet points, inline code is text in another colour instead of boxes, and numbers no longer break in the middle.
- Header on tablets (761-1400 px) stays on one line: the figures keep their colours (labels in the tooltip), buttons show their icons, the API state is a dot.

## v1.57.3 (2026-12-16)

- iPad / iPhone: tapping a drop-down opened the native picker and the page's own list at once. Touch screens now use the native picker only; mouse and keyboard keep the page's list.
- AI cases table: each row has a Details button (like the rest of the tool) instead of a link on the case number; the headers no longer repeat "Case", the time columns are "First alert" / "Last alert" (they were translated as mail sender / recipient), and the level column is "Highest level".
- Node tab: the cluster.key download works. Wazuh 4.x keeps the cluster key in ossec.conf (`<cluster><key>`), not in a cluster.key file, so the download always said "not found".
- Viewing a group file (merged.mg, agent.conf) or a decoder file no longer shows `&lt;` for `<`: the text was escaped twice.
- Rules (All rules) and Decoders: every row has a Details button, so it is plain where to tap on a touch screen.
- Decoder details: names and values line up, a pattern shows as the pattern with its type instead of a JSON string, and child decoders open with a tap.
- AI settings, audit log: each entry is written out (a chat tool call as tool, query and time range; other entries as "name value") instead of raw JSON.
- Agents table: status, version, node and sync no longer break over two lines.
- Header on tablets (about 1000-1400 px): the bar wraps instead of squeezing the figures and the title; the tabs scroll sideways instead of wrapping their labels.
- Statistics: each breakdown is a card with a bar in every row, and status, OS and agent version also get a ring chart.
- AI reports read better: spacing for headings, lists and tables, smaller inline code, a bold line on its own becomes a heading, and investigations write their section headings in the answer language.

## v1.57.2 (2026-12-16)

- Back button: each tab is a browser history entry (`#agents`, `#rules`, ...), so Back returns to the previous tab instead of the login page; opening the login page with a live session goes straight back to the app.
- AI case dialog: closing it while an investigation runs stops its refresh; before, the investigation could appear later over another dialog (a decoder, a CDB list).
- AI case time line: a sortable table in time order (alert times with a +0800 offset were sorted as text against UTC analysis times); columns no longer wrap letter by letter; analyses and responses show the agent name; responses are described in words, not JSON.
- A running investigation lists each tool call in words (tool name, query, time range, settings) instead of raw JSON.
- Inventory search: a plain number among ports or processes now matches that port (local or remote) or pid only; searching 3306 no longer lists port 33306 or pid 3306746.
- Tables without their own sorting (CDB lists, decoders, nodes, rule packs, API users, inventory, tables in dialogs) sort by clicking a header.
- CDB lists: list names look like links; opening a list shows a loading spinner at once (a list can hold a million entries); the count column is called "筆數" in Chinese.
- Rule pack Details no longer repeat the whole setup guide (that is what the Setup guide button opens); they point to it. The two dialogs have distinct titles.
- The "exclusive group" confirmation is translated.

## v1.57.1 (2026-12-15)

- Agents tab export (CSV / TSV / JSON) now applies the Sync filter and searches the sync state, like the table; before, an export after filtering by sync state held every agent.
- README: duplicate agent detection is a command-line feature (`agent health`, `agent duplicate --by=ip|name`); the web interface does not have it.

## v1.57.0 (2026-12-14)

- **Known benign activity** (AI settings > Known benign activity): rules for activity your administrators know and accept, so the AI stops calling it suspicious. A rule names a Wazuh rule and an agent (or * for any), an optional condition in the alert query language (for example `data.srcip:"x" AND data.dstport:51820`) and a reason. Without a condition the whole incident is known benign; with one, each incident is counted again as "its alerts AND NOT the condition": nothing left means it is known benign, something left means the incident is what is left (the list shows how many were set aside). A count that fails leaves the incident as it was; at most 50 counts a run. Conditions that match everything, have unbalanced brackets or quotes, start a term with a wildcard or hold control characters are refused. Known benign incidents are not analysed automatically and make no cases; an analysis reads only the alerts that are left and says which rules applied. The incident list has a Known benign status, a "+N known" count and a button that opens the rule dialog with the incident's common values to click into a condition, and a Test button shows how many alerts of the last 24 hours a rule sets aside.
- **Own public addresses**: up to 100 networks (IPv4 no wider than /16, IPv6 no wider than /32) that count as internal: never looked up in MISP or Cortex, never sent to a web search, never proposed or run as a block, and they link no cases.
- The AI chat and investigations are told the own addresses and the rules with their reasons (at most 40 rules, 6,000 characters): matching activity is "known and accepted", other activity of the same address is judged as usual, and the AI may not invent rules. Numbers in that text count as checked.
- **Secrets are masked before anything goes to an LLM**: passwords, tokens and keys in log text (query strings, `--password`, `Authorization`, `name=value` including prefixed names such as `zulip_api_key=`, JSON values, URLs with a password, well-known token shapes) become `***` in the analysis evidence, chat tool results and investigations. Windows message codes and yes/no values are kept.
- **Number checks**: a count the indexer answers without a number is an error, never 0; a grouped result that reached its limit (top values, aggregate) is marked partial and the answer gets a note.
- **Retention**: a chat search whose range is older than the oldest alert the indexer still holds says so next to its dashboard link (the link would open an empty page, or show only part of the range). The oldest alert is read at most every 10 minutes.

## v1.56.0 (2026-12-13)

- **Model tiers for automatic analyses** (off by default): AI settings > Automatic analysis gets a second-tier model, a stronger and slower LLM server. An automatic analysis with low confidence, a doubtful verdict or a malicious verdict is analysed again with it; incidents at or above a level (default 12) go to it straight away. Only the second tier's result is acted on (automatic block) and notified, and what the first analysis proposed but the second did not is withdrawn. Partial evidence and failed analyses are not sent up: a bigger model sees the same missing data. Second-tier analyses count toward the hourly limit and show as "Automatic, second tier".
- **One waiting proposal per action**: when an analysis proposes the same block or quarantine that is already waiting for a decision, the waiting proposal moves to the newer analysis (with its reason) instead of a second copy being added; its expiry does not change.

## v1.55.0 (2026-12-13)

- **CVE records** (off by default, from jt-glogarch 1.40.1): the AI chat and investigations get a `cve_lookup` tool, and the analysis of a vulnerability incident looks up its CVE ids. Three official sources: NVD (description, CVSS, CWE, affected products), the CISA KEV catalog (exploited in the wild, date added, required action; cached six hours, the last catalog kept when a download fails) and Microsoft's update guide (KB and fixed build). Only the CVE id is sent; NVD is asked one request at a time and once more after a timeout; a source that fails is reported as not answered, never as "no such CVE". Call records keep the id, sources, score, KEV and links, not the text. Settings: AI settings > CVE records, with an optional NVD API key and a Test button.
- Case titles drop the random number of a build tool's temporary file copy (jt-zbr-ai.jar10404145223386861949.jar reads jt-zbr-ai.jar).

## v1.54.2 (2026-12-13)

- Case titles are readable: the most serious rule's description, the agents, and what links the incidents (file names when they share file content, never the file hashes). Titles of open cases are rewritten on the next grouping.
- Zulip notifications no longer show raw `&#35;` and `&#58;`: Zulip does not render HTML entities, so formatting is broken with look-alike characters and zero-width spaces instead (the method of the jt-alert-digest pack); times and addresses stay as they are.

## v1.54.1 (2026-12-13)

- Notification settings saved before 1.54.0 had no daily summary time and no case level, so no summary was sent and every case would have been notified: the defaults (08:30, level 10) now apply to settings that do not have these keys yet.

## v1.54.0 (2026-12-13)

jt-wazuh-mgr takes over the notifications SOCtalk sent:

- **A new case**, or a closed case that new alerts opened again, at or above a level (default 10) is sent to the notification channels, with its shared entities and incidents.
- **A response the agent did not carry out** (no report, refused, or a block not lifted after its timeout) is sent as soon as the verification sees it.
- **A daily AI summary** (default 08:30, empty for none): analyses of the last 24 hours by verdict, open and new cases, responses waiting for approval, responses sent and those with problems, investigations, and the open cases with the highest level. The numbers are counted by the program.
- Cortex: requests without a body no longer carry a JSON content type (Cortex answered them with HTTP 400, so lookups and the Test button failed).

## v1.53.1 (2026-12-13)

- AI chat number check, from jt-glogarch 1.40.0: IPv4 addresses in an answer are checked like numbers; numbers and addresses taken from the earlier turns of the conversation are no longer flagged; an answer with numbers whose queries all failed now says so ("every query for it failed") instead of "no data was queried". Investigations treat it the same way.

## v1.53.0 (2026-12-13)

AI SOC, phase 1 (jt-wazuh-mgr takes over from a separate SOCtalk deployment):

- **Responses are verified on the agent.** After a block or quarantine is sent, the agent's own active-response report says what happened: "Ran on the agent", "Lifted at its timeout", "Refused on the agent", "No report from the agent", or "Not lifted after its timeout". Checked every five minutes for eight days, with a "Check now" button; problems go to the AI audit log.
- **Cases.** Incidents that, within two hours, share a source address and an account, or a file hash seen at level 10 or above, are grouped by a program (not the model) into one case. Shared addresses alone, routine file changes and entities seen in a large part of all incidents do not link. A case has one time line of its alerts, AI analyses and responses; a closed case stays closed unless new alerts arrive after its closing.
- **Investigations.** On a case, the AI uses the read-only tools of the AI chat to decide what to look up next, within a round limit (default 8) and the site's token limits, and writes a report with a time line, affected hosts and accounts, evidence for and against, what is still unknown and recommended actions; a second call gives the verdict. Every tool call is kept, numbers are checked against the queries, and an investigation never closes or blocks anything.
- **Investigation playbooks in the rule packs.** A pack's manifest can list what its authors would check (`investigation.steps`): jt-account-guard, jt-zimbra and jt-win-attack have them. Both the incident analysis and the investigation give them to the model.
- **MISP and Cortex** (off by default): the incident analysis looks up an external source address, and the AI chat and investigations can look up any public address, hash or domain (`intel_lookup`), instead of the model judging from memory. MISP gives events, threat levels, tags and warninglists; Cortex runs the chosen lookup analyzers (Scan analyzers are refused). Self-signed certificates can be pinned by fingerprint; only public values leave the site; results are cached six hours, Cortex has a daily cap, and every lookup is audited.

## v1.52.0 (2026-12-12)

Fixes from an external review of the AI incident response (every finding is now a regression test):

- **Automatic closing is off by default**, and safer when turned on: only an analysis on complete evidence can close an incident, and the incident's source addresses, accounts and highest level at that moment are kept. Automatic analysis checks a closed incident's new alerts on every run and opens it again (and analyses it) when they bring a new source address, a new account or a higher level. A person closing an incident keeps the same record.
- **Automatic blocks keep their 24-hour limit.** The automatic path now applies the shorter limit when it picks the command and when it checks it; before, a manager with only longer timed commands could have had them used automatically.
- **Fail closed on the agent list**: a block is checked against every agent's address; when that list cannot be read, or comes back with fewer agents than Wazuh reports, the block is not sent.
- **A response counts as done only when Wazuh confirms it was sent to that agent** (an empty or unexpected answer is a failure, with the answer kept); the status now reads "Sent to the agent", which is what Wazuh confirms.
- **Partial indexer answers are refused**: a search or count that timed out or had failed shards answers HTTP 200 with lower numbers; the tool now treats it as a failed query. An analysis with any failed evidence query says so, never has high confidence, closes nothing and proposes no response.
- A block is proposed only when the incident has a single source address; with several, one verdict for the whole incident does not say which address to block.
- The automatic response runs when the analysis finishes, however long the model takes, and the proposals are stored before the analysis reads as done.
- Two administrators deciding the same proposal: the second one is told it was already decided (a rejection no longer reports success after someone else approved).
- **AI chat answers are checked against the queries**: an answer with numbers but no data query, numbers that are in no query result, and failed queries (not the same as "nothing found") are noted under the answer and kept with it.
- Source code scanning scope for third-party SAST: settings for SonarQube, Semgrep, Snyk Code, Bandit, CodeQL and GitHub linguist, and a section in SECURITY.md; a test keeps them on one list.

## v1.51.0 (2026-12-11)

- **jt-web 1.3: Microsoft IIS.** Wazuh's built-in IIS decoder only reads GET and POST; a new decoder reads every other method (PUT, DELETE, OPTIONS, HEAD and the WebDAV methods) into the same web rules. New IIS and ASP.NET detections (133070-133096): code injected into the URL (ASP.NET/VB, process starts; L10, L12 when answered), traversal into Windows system paths (WinSxS, System32, web.config), short-name and alternate-stream probes, script uploads by PUT/MOVE/COPY or into upload and App_Data folders, SharePoint ToolPane and Exchange ProxyShell/ProxyNotShell request shapes, Telerik upload handlers, oversized ViewState in the URL, scanners whose user agent names a CVE, failed Windows logons over HTTP (401.1) and bursts of 500 errors on ASP.NET handlers. The sensitive-file rules also know IIS files (web.config, appsettings.json, App_Data, trace.axd, elmah.axd) and IIS log lines. The agent group reads `C:\inetpub\logs\LogFiles\W3SVC*\*ex*.log` on Windows. Exploits of recent CVEs are visible only where the URL shows them: a WAF or IDS in front of IIS remains the real control.
- **AI chat web search** (off by default): through the site's own mcp_searxng server, for CVEs, advisories, versions and errors newer than the model. A search that holds an internal or reserved address, an agent's name or address, a host or mailbox of the internal domains, or a blocked word is refused before anything is sent; at most a set number of searches per question and two pages per site. Offered only in the interactive chat (never over MCP or in incident analysis); the model is told to cite each fact's address and never describe a CVE from memory. Only page titles and addresses are kept with the answer.
- The page footer is gone; the source offer the AGPL requires is now the version link in the header (and the licence line in Settings > About).
- The AI response filter row keeps each label with its control when the row wraps.
- mcp_wazuh: numeric arguments it leaves open are capped at 1000; a test checks the bundled file's own version against its manifest.

## v1.50.1 (2026-12-11)

- v1.50.0 did not publish lib/vendor/ (the bundled mcp_wazuh): the repository's ignore rule for installed dependencies also matched it, so a new install stopped at downloading it. The rule now covers only the top-level vendor/ directory, and the release checks make sure every file install.sh downloads is in the repository.

## v1.50.0 (2026-12-10)

- **New pack jt-win-attack 1.0 (134000-134099)**: Windows attack techniques that Sysmon and Defender record but Wazuh's own rules leave at level 0 or never see: shadow copy and backup deletion, boot recovery turned off (L13), event logs cleared (L12, System 104 raised to L10), LSASS dumps by comsvcs, procdump, rdrleakdiag or a written lsass*.dmp (L14), Defender, firewall, Sysmon, the Wazuh agent or the EventLog service stopped or deleted (L12-L13), Sysmon reconfigured or stopped, Defender exclusions added, the firewall turned off or a portproxy added, Office or a PDF reader starting a shell, LOLBin proxy execution (regsvr32, mshta, rundll32, msiexec, bitsadmin, MSBuild and friends), PowerShell download-and-run and encoded commands, services pointing at a shell or a user folder, Cobalt Strike and PsExec pipe names, process tampering, unsigned drivers, tscon session hijacking, LOLBins resolving names, and a burst of five different discovery tools from one parent in two minutes. The frequent harmless Sysmon "Failed to find process image name" error drops to level 2 and no longer raises 61643. Includes an optional Sysmon fragment for the events these rules need. Tested on 121 cases.
- **New pack jt-wazuh-health 1.0 (134100-134199)**: an agent that disconnects raised one level-3/5 alert and then nothing, however long it stayed away. Now a manager script (every 15 minutes, each node) reports important hosts you list offline for 30 minutes (L10, mailed, then every few hours), any host offline a day (L7, then daily), the host coming back, agents that never connected, two agent IDs with the same name, and an agent whose event queue overflows five times in an hour (L10).
- **jt-alert-digest 1.16**: when this node's analysis engine (wazuh-analysisd) is not running, no rule can say so; the digest now checks on every run and, after two runs in a row, mails and posts to every configured channel directly, hourly while it lasts and once more when alerts are written again (optional: pipeline_stall_minutes for "no new alert for N minutes").
- jt-portable-detect 3.7: rundll32 or regsvr32 loading a DLL from a user-writable folder or a share, and files written to the user's own Startup folder (906114-906118); the allowlist comment now says that Windows path keys need doubled backslashes.
- jt-opnsense 1.2.3: the worm P2P signatures 2009205/2009206 on WireGuard traffic (UDP 51820) drop to level 3 (131574); on one site they were 55,000 alerts a week that buried the real 131599 alerts.
- **AI response**: an analysis now also reads what happened on the same agent in the 30 minutes before and after the incident, the same rule on other agents, the same file or program elsewhere, and earlier verdicts for the rule. An analysis that says benign with high confidence closes the incident as a false positive (setting, on by default, for 7 days): it leaves the open list and automatic analysis skips it; a later malicious or suspicious analysis opens it again. Incidents can be closed and reopened by hand, and the list filters by status, agent and AI opinion, with the agent ID in its own column.
- **Analysis streams**: while an analysis runs, its window shows each evidence query, then the model's thinking and answer as they are written.
- **mcp_wazuh included**: the owner's mcp_wazuh 1.3.8 (MIT, jasoncheng7115/jasontools-mcp) is kept unmodified in lib/vendor and its 23 read-only tools are offered by the AI chat and the MCP endpoint, run with the caller's own Wazuh API token and the read-only indexer account. Every release checks that it is the newest published version.
- LLM server settings: the model is chosen from a list read from the server; with a context window of 0 the window the server reports is shown beside it; new "max output tokens" (0 = automatic). The notification link to jt-wazuh-mgr is filled with this site's address when empty. The AI chat's input bar wraps instead of overlapping when its column is narrow.

## v1.49.0 (2026-12-10)

- **AI chat preview pane.** HTML pages, Mermaid diagrams, SVG and Markdown in an answer can be shown in a pane beside the conversation: updated while the answer is written, the last one opened when it is done; drag to resize, enlarge, open in a new tab or download. The preview runs in an isolated frame (CSP sandbox: no network, no access to this page or your sign-in); Mermaid and Chart.js are served by this tool, not a CDN. In the light theme a dark page the model wrote is turned light. A diagram Mermaid cannot draw says so and can be sent back to the model to fix.
- **Chart ideas.** Below "Ask next", an answer lists one or two "Draw it as a chart" suggestions; choosing one asks the model to draw it (in the colours of your current theme).
- **Timeline.** A table of timed events in an answer can be shown as a timeline.
- **MCP endpoint (off by default).** `POST /mcp` lets Claude Desktop, opencode, Open WebUI and other MCP clients use the same read-only tools as the AI chat. Each client signs in with its own Wazuh API user (Basic user:password, or Bearer with a Wazuh API token) and Wazuh's permissions for that user apply; every call is written to the AI audit log; requests and failed sign-ins are rate limited. Turned on in the AI chat section of the AI settings, with a client configuration example.
- New "AI chat" section in the AI settings: tool rounds per answer, longest time range, how long conversations are kept and the Wazuh dashboard address (settings that existed in v1.48.0 without a screen).
- The SBOM lists Mermaid 11.4.1 and Chart.js 4.4.1.

## v1.48.0 (2026-12-10)

- **AI chat, rebuilt after the same author's Graylog archive tool (jt-glogarch).** The "AI" tab is now two tabs: **AI response** (incidents, analyses, proposed responses, settings) and **AI chat**. The chat has jt-glogarch's layout and controls: a conversation list grouped by day with search, pins (up to 5) and a fold-away side, rename and Markdown download, a status bar (AI on, the model, private or external LLM, your account, where answers come from), prompt ideas, examples (including today's level 12+ incidents), Ctrl/⌘+Enter, and a "show thinking" switch.
- **Answers stream as they are written**, with the model's thinking, the current step and each lookup's time and count; the thread follows the newest text unless you scroll up. A question runs on the server and outlives the page: leave and come back and it picks the answer up; Stop ends it; an unanswered question can be answered again.
- **Every answer keeps what the AI looked up** (tool, Lucene query, absolute time range, count), with **Open in Wazuh Dashboard** for alert searches, copy buttons for code, tables (also as Markdown) and queries, and 2-3 follow-up questions.
- **More data behind the answers, still read-only.** Alerts are searched with Lucene queries as in the dashboard (count, top values with a second field, grouping by up to 3 fields with first/last seen and distinct counts, alerts over time with a split, field discovery with "which field holds this word", samples, patterns); vulnerabilities and inventory (packages, processes, ports, users, services...); and **the Wazuh API with your own token, GET only** (agents, agent detail with FIM/rootcheck scans and SCA scores, groups, rules, decoders, cluster and daemons, SCA checks, the FIM database, manager logs); plus this tool's AI analyses and proposals.
- **Wrong arguments are fixed, not refused.** An argument a tool does not take is ignored and said; times in any common form (24h, last 7 days, yesterday, ISO without Z) are read; intervals are normalised and widened when they would make too many buckets; alias field names (srcip, agent, level...) are mapped. A search that finds nothing says why (no such field, the value written in another case, nothing in this range but some in 30 days) with a query that finds something and its count. A result too large for the model is kept and read on with read_result.
- AI response tab: the incidents, analyses, proposals and audit tables look and sort like the agents table (sortable heads, level pills, filled verdict badges, search box); settings are folding sections with aligned fields; **token usage has a 30-day chart** by purpose and bars by purpose, server and user; calmer colours in the dark theme.
- New settings: tool rounds per answer, longest search range, chat retention (pinned conversations stay) and the Wazuh Dashboard address for links.

## v1.47.0 (2026-12-10)

- **AI, automatic analysis and narrow automatic blocking** (both off by default, under AI settings). Turned on, new incidents at or above a level are analysed in the background, one at a time, at most a set number an hour, and not again within 12 hours. Automatic blocking is narrower still: only an analysis that says malicious with high confidence, only the incident's external source address, through the same policy guard as an approval, with the manager's timed active-response command (it lifts itself), at most a set number an hour. Quarantine is never automatic; everything else stays a proposal for a person, and the notification channels say which happened.
- **Service account for automatic blocks.** Nobody is signed in when an automatic block runs, so it uses a Wazuh API account (jtwm-ai-response) whose only role allows active-response:command and agent:read on agents. An administrator creates, recreates or removes it from the AI settings with their own session; the password is random and kept in /etc/jt-wazuh-mgr/ai-service.json (root, 0600). Verified against a Wazuh 4.14.10 API: it can read agents and run an active response, and is denied group changes and security reads.

## v1.46.0 (2026-12-10)

- **AI notifications on many channels.** When the AI needs a person (a proposed response waiting for approval, or an analysis with the verdicts you pick, malicious by default), a message goes to every enabled channel: e-mail (SMTP with STARTTLS or TLS), Telegram, Discord, Slack, Mattermost, Microsoft Teams (Workflows), Nextcloud Talk, Zulip, LINE (Messaging API) and a webhook with an HMAC-SHA256 signature over the timestamp and body. Each channel is set up and tested on its own under AI settings, in English, Traditional Chinese or Japanese. Secrets are stored with the other AI settings (root, 0600), masked on the page, never follow a changed server address, and are removed from error messages. Log text in a message cannot start formatting, links or mentions on any channel (Telegram and LINE plain text, Slack escaped, Mattermost and Talk without a working @ or <, Discord with mentions off, Zulip entities, escaped HTML mail). Sending runs in the background; results go to the AI audit log.

## v1.45.0 (2026-12-10)

- **AI, proposed responses with approval.** An analysis may now propose an immediate response, chosen by the model only from what the evidence makes possible: block the incident's external source address on the agent, or quarantine a file that YARA matched (jt-yara). The address or file always comes from the evidence, never from text the model wrote, and only when the verdict is malicious or suspicious. Proposals appear under "Proposed responses" on the AI tab and in the analysis; nothing runs until a person approves it, and an approved response runs through the Wazuh API with that person's own session (Wazuh RBAC applies). Blocks use only active-response commands that have a timeout (firewall-drop / netsh), so they lift themselves; a command without a timeout is never used. Quarantine runs jt-yara-quarantine, which scans the file again and moves it only if the same rule matches. Refused at proposal and again at approval: private, loopback, link-local and reserved addresses, Cloudflare, the agents' own addresses and a never-block list (AI settings). Undecided proposals expire after 24 hours; every decision is in the AI audit log.

## v1.44.0 (2026-12-10)

- **AI chat.** Ask questions about this site's alerts, vulnerabilities and installed software in plain language; the answer is built from exact counts and searches on the Wazuh indexer. The model has six read-only tools (count alerts, top values with an optional second breakdown, alerts over time, example alerts, vulnerabilities, installed packages) and never writes a query: every argument is checked (fields from a list, times in a fixed form, lengths capped) and turned into a search here, limited to wazuh-alerts-*, wazuh-states-vulnerabilities-* and wazuh-states-inventory-packages-*. Tool results go back to the model as data, never as instructions. At most 12 searches per answer; an answer cut off at the length limit is continued once. Answers render as Markdown (escaped first, then only a fixed set of tags), list the searches used, and offer follow-up questions. A question runs in the background with progress; conversations belong to the user who asked. Turned on separately under AI settings ("Turn AI chat on") and counted against the token limits.

## v1.43.1 (2026-12-10)

- AI tab: the drop-downs and tables use the site's styles (no wrapped headers or buttons); the incident list's time column is "Last alert".
- Header: the API status, account and session time sit together in one compact block; in Traditional Chinese the agent count reads 代理端.
- AI answers in Traditional Chinese use 站台 rather than the mainland 站點.
- An analysis address that is not a number now gets the login check first, like every other route.

## v1.43.0 (2026-12-10)

- **AI, part 2: analysis of incidents (advisory).** The AI tab lists incidents, the alerts of one rule on one agent at or above a chosen level in the last 6 hours to 7 days, with the AI's latest opinion. "Analyse" collects FIXED evidence from the indexer (the incident's breakdown by address, account, file and process, including who wrote a file when the agent records it; what the main source address and account did on every agent and whether they logged in successfully; the other alerts on the agent; this rule's history on the agent over 7 days; active responses already run against the address; up to 8 example alerts) and asks the default (or chosen) LLM server for a verdict (malicious, suspicious, benign, unclear), a confidence, key findings, recommended actions and when it would be harmless. The model chooses no queries and changes nothing. Log text is passed as data, never as instructions; an address in the answer that the evidence does not contain is flagged. Example alerts are sent to the model but not stored. An analysis runs in the background (a local model can take minutes), at most two at a time, and counts against the token limits.
- **Site notes for the AI** (AI settings): what is normal at this site (own software and where it is deployed, scanners, maintenance windows, service accounts). Every analysis reads them; they never overrule the evidence.
- Answers in Traditional Chinese follow Taiwan usage; simplified characters a model slips in are turned back.

## v1.42.0 (2026-12-09)

- **AI, part 1: the foundations.** A new AI tab, off by default. It holds the LLM servers (any OpenAI-compatible server: Ollama, llama.cpp, vLLM, LM Studio), with a test that lists the server's models, reads its context window and where that figure comes from, and times one short answer; token limits for the site, each user and each server, per UTC day and month; token usage; and an AI audit trail. Settings are kept in `/etc/jt-wazuh-mgr/ai.json` (root, mode 600), outside the application directory and config.yaml. API keys never leave the server. An LLM outside the private network is refused unless it is explicitly allowed, after a confirmation that alert data will be sent there; link-local, multicast and unspecified addresses are always refused, also when a host name resolves to one.
- **Indexer connection for the AI.** On a cluster each node keeps only its own agents' alerts, so the AI reads from the Wazuh indexer through a read-only account (read on wazuh-alerts-*, wazuh-archives-* and wazuh-states-* only) whose connection goes in `/etc/jt-wazuh-mgr/indexer-ai.json` (root, mode 600). The client also refuses anything but searches and counts on those index families, whatever the account may do. The AI tab shows the account, the alerts of the last 24 hours and the newest alert's time.
- Analysis of incidents, proposed responses and an AI chat come in the next releases; nothing reads alerts yet.

## v1.41.1 (2026-12-07)

- **Rule Packs: Update all.** When packs have a newer version, an Update all button lists every one of them first (files that change, agent groups that get new files and so restart their agent once, files changed on this manager, which are kept, new agent-side steps), then updates them one after another with progress and offers one ruleset reload at the end. A pack that needs a decision (a rule ID conflict, unreachable cluster nodes) is reported and left for its own Update button.
- The header is about half as tall: the agent figures, the account and the buttons each lay out on one line.

## v1.41.0 (2026-12-07)

- **New pack jt-zulip 1.0** (rules 133900-133999): errors in the Zulip server log, above all e-mail it could not send. Zulip writes one error per missed-message notification, password reset or invitation the mail server refused, and drops the mail; the line only reached the generic rule 2501 as a "user authentication failure". 133903 (level 7) is one e-mail that could not be sent and 133904 (level 10) five in ten minutes; 133901 (level 3) is any other error, 133905 (level 10) twenty in ten minutes, 133902 (level 7) a critical error. The pack's agent group joins tracebacks to their record.
- **jt-proxmox 1.3**: API token failures (131235, level 5; eight in two minutes on one node 131236, level 10), which only the generic rule 2501 reported, and notifications that could not be delivered (131238, level 7; three in an hour 131239, level 10). From pve-manager 9.3 notifications are sent by pve-notify-worker, which no rule covered.

## v1.40.5 (2026-12-07)

- Traditional Chinese wording: 靜默 (mainland usage) is replaced on the project site, in the Chinese test plan and change log, and in pack text (jt-zimbra 3.8.2, jt-portable-detect 3.6.4 and jt-zenarmor 1.6.1; comments, notes and the summary only, no rule changed). The wording test now covers every Pages file and this term.

## v1.40.4 (2026-11-30)

- **jt-nextcloud 1.3.1**: alerts name the account, the app and the client. When the password policy app disables an account after too many failed logins, 131787 (level 10) names the account, the address and the client: a desktop Talk client with an old password locked its owner out in one second, and the alerts only said "8 failed logins". An account disabled with no administrator is 131788 (level 10). Failed logins name the client. "Detected downgrade attempt" — the code and the installed version differ, for example when PHP-FPM opcache keeps serving the old code after an automatic upgrade, so every request fails — is 131789 (level 12, once per 10 minutes); the site was down for six hours with only level 5 errors. Any one app logging 20 errors in 10 minutes is 131790 (level 10), naming the app.

## v1.40.3 (2026-11-27)

- **jt-portable-detect 3.6.3**: the channel watchdog could leave the Wazuh agent stopped. When the agent took longer to exit than `Restart-Service` waits (about 40 s on a Windows 11 host after boot), the restart threw after the agent had already stopped, and every later run saw no agent process and exited, so the host stayed without an agent until someone noticed (once for nine days). The watchdog now waits for the old agent to exit and retries the start, and starts the agent whenever it finds the service stopped while set to start automatically (new rule 906192, level 10). To stop the agent on purpose, set the service to Manual or Disabled. Hosts that already run the watchdog need the new file copied over their local copy (new deployment step).

## v1.40.2 (2026-11-22)

- **jt-yara 1.1.1**: the agent group yara reads active-responses.log itself, and jt-yara-install.sh warns when the agent does not read it. A domain controller whose ossec.conf lacked that file installed and scanned normally, but nothing it wrote reached the manager; the inventory showed it as never reporting.

## v1.40.1 (2026-11-22)

- **jt-yara 1.1**: weekly rules update on every host (`jt-yara-update`): the latest YARA-Forge release, once it is three days old, is downloaded, checked against the SHA-256 digest GitHub publishes for the asset, compiled with the test rule and installed only if it compiles and passes the self-test (133434); a failure keeps the previous rules (133412). The install fetches the latest release when no rules are given; `--no-auto-update` and `jt-yara-update --zip` for hosts without Internet access; Python is used where curl is missing. Tested end to end in a container, including a real download of the 20261115 release (5,084 rules).

## v1.40.0 (2026-11-22)

- New pack **jt-yara 1.0** (rules 133400-133499): YARA-X scanning of the files that file integrity monitoring reports on web, application and temporary paths, through an active response, with quarantine on hosts that allow it (the result must name exactly the scanned path, and the quarantine rescans before it moves anything). New: every host sends a daily status line (yr version, rules and their age, scans, failures and matches, quarantine) after a self-test scan of a marker rule, so a scanner that is gone, crashes on the CPU or runs 30-day-old rules is reported (133430-133433); `jt-yara-inventory.py` on the manager reports hosts that should scan (agent group yara, or `expected` in jt-yara.conf) but never reported (133442) or stopped (133441); the group watches the scanner's own files with FIM (133450, 133451); `jt-yara-install.sh` installs or updates a host. A site's own web roots go in `scan-paths.local` instead of the script. The agent scripts are tested end to end in a Debian container.
- Dashboards: a manifest can ask for a status table, one row per agent with the fields of its latest alert in a rule group (`dashboard.status_table`); jt-yara uses it for the scanner status of every host.

## v1.39.4 (2026-11-21)

- Avast (macOS) still quarantined `tests/pack_cases/jt-docker.json`: ten more test lines are stored as `"log_b64"` — download-and-run command lines (`curl … | sh`, a base64-decoded script piped to a shell, `wget` then run from /tmp), container escapes (`nsenter` into PID 1, mounting the host disk and `chroot`), and miner image and domain names, in jt-docker, jt-ai-agent and jt-adguard. The guard test covers these too.

## v1.39.3 (2026-11-21)

- Antivirus quarantine of the repository: Windows Defender flagged `tests/pack_cases/jt-docker.json` as PotentialRisk.PUA/BAT.BitCoinMin for a miner command line in a test log line. Case files may now give a line as `"log_b64"` (also in `"before"`), decoded by pack_sandbox and the release gate; the four lines with a miner command line, reverse shells and shadow copy deletion are stored that way, and a test fails if such text appears in plain text again.

## v1.39.2 (2026-11-21)

- Every Windows rule in the packs now has sandbox cases through the manager's own eventchannel decoder: jt-ioc (Sysmon 3 in and out, DNS, UDP, the high-confidence lists, logons from listed addresses), jt-account-guard (an internal address failing Windows logons on several hosts, 132716 / 132717, never tested before), jt-malware-hash (Sysmon 1, 6, 7, 15, 23, 29, a vulnerable driver, and a host whose four-hash format the list does not carry), jt-php (PHP started a shell).
- Sandbox: a `"win"` case can name an agent (`"agent": ["001", "win-a"]`), which makes several simulated Windows hosts for `<different_location />` rules; `"expect_any"` accepts the expected rule from any event of a sequence (analysisd's threads do not keep their order); `isolate` also moves a 10.x source address.
- Found while doing so: on the site this was developed on, jt-malware-hash's Windows rules have never been able to match. The list keys must have the shape of the hosts' Sysmon `Hashes` field (`sysmon_hashes`); it was not set, and the hosts compute four hashes while the keyless feeds mostly publish SHA256 only. Documented in the pack's setup; the fix is a site decision (Sysmon HashAlgorithms).

## v1.39.1 (2026-11-21)

- **jt-portable-detect 3.6.2**: tunnelling tools without version information were never reported at level 12. Rules 906176 (ngrok, frp, chisel, cloudflared, ligolo... by file name), 906179 (remote access tools by file name) and 906152 (renamed tunnels by command line) excluded approved tools with `not_match_key` on OriginalFileName, and a list condition on a missing field never matches. Sysmon writes OriginalFileName as `-` for a program without version information, which Wazuh treats as no field, and most of these tools are Go binaries without version information, so they stopped at the location rule (906100 / 906106, level 6 / 9). The six rules no longer read the approved list; new 906144 / 906145 lower an approved tool to level 3 afterwards. Found by replaying Sysmon events through the manager's own decoder; jt-portable-detect now has 65 Windows sandbox cases, and a week of real Sysmon events gives the same verdicts as before.

## v1.39.0 (2026-11-21)

- New pack **jt-file-access 1.0** (rules 133800-133899): who read, changed or deleted the files in confidential folders, with which program and when. Linux uses auditd watches (template `agent/jt-file-access.rules`, keys `jt_file_read` / `jt_file_write`); Windows uses object access auditing (4663, 4656, 4907) with `agent/jt-file-access-sacl.ps1`, which sets a folder's SACL and the File System audit subcategory and checks that the agent passes the events (the Wazuh default excludes 4656 and 4663). Every access is a level 3 alert; out of hours and weekends level 7; network transfer tools level 12; SSH, SFTP, rsync or robocopy copies level 10; archivers level 8; bulk reads (40 in two minutes, 20 out of hours or at the weekend) level 10 / 12; mass deletion level 12; permission changes level 8; refused opens and bursts of them; removal of the audit watches or a changed SACL level 10. Windows system and computer accounts are not alerted (Windows servicing alone opened audited files 34,000 times a day on a test host); quiet lists for backup jobs.
- Sandbox and release gate: Windows eventchannel events are replayed the way an agent sends them (queue type `f` with the event XML, decoded by the manager's own `windows_eventchannel` decoder), so Windows rules get real sandbox cases (`"win"`); checked with event XML exported from a Windows 11 host. `expect_by_clock` for rules with `<time>` / `<weekday>`, and `isolate` for Windows cases that use frequency rules. New `tools/win_replay.py` replays a manager's own Windows events (alerts.json or archives) on a copy of its ruleset plus candidate packs and lists every changed verdict; a week of real Sysmon events (2,086) matched production except frequency rules and one rule changed since, and adding jt-file-access changed none.

## v1.38.7 (2026-11-20)

- jt-ai-agent 1.7 (inventory 1.3): rule 133785 (L8) finds an AI agent process that keeps working (a minute or more of CPU time between two inventory runs) while no audit line comes from it, such as a session started before the hook was installed (an agent reads its managed settings only at start-up); one had been running unaudited for 18 days. Rule 133784 (L5) reports Antigravity CLI (agy), which took over Gemini CLI for individual users in 2026 and has only user and project hooks, which cannot be enforced.

## v1.38.6 (2026-11-20)

- jt-web 1.2.1: rule 133030 (a vulnerability scanner) looks for the tool's name in the user agent only (the field after the status, sizes and referer). It matched any quoted field, so a WebDAV upload of a blog page named "...-openvas-9.html" read as a scanner.

## v1.38.5 (2026-11-19)

- jt-ai-agent 1.6.4: shred counts as a destructive command (133712, 133716) only on a device (/dev/sdb, /dev/nvme0n1; not /dev/null, /dev/zero or files in /dev/shm). `shred -u` of a file is a secure delete, which careful agents do with keys and samples they no longer need; on 2026-11-19 it raised two level 12 alerts for another project's agent cleaning up its samples on the reverse proxy.

## v1.38.4 (2026-11-19)

- jt-zpush 1.3.1: rules 132281 (ActiveSync from a scripting or attack tool) and 132282 (an "iPhone" without an Apple user agent) take the user agent as the field after the status, size and referer. With a log format that adds the content type as a last quoted field (jt-web's jt_combined), 132282 fired for every real iPhone and iPad (about 2,000 level 7 alerts a day on one site) and 132281 never fired.
- jt-web 1.2: nginx worker crashes. The error-log line "worker process N exited on signal 11" stayed at built-in 31300 (level 0) and the kernel segfault line at 1010 (level 5); a crashing worker is the most common sign of a memory-corruption bug being exploited (nginx 1.30.7 / 1.31.9 fixed ten on 2026-11-18). New rules 133060 (level 10), 133061 (three within ten minutes, level 12), 133062 (kernel segfault in nginx, level 10).
- Pack gate: the old release's tree is unpacked under the report directory instead of /tmp, where its Python files raised file integrity alerts.

## v1.38.3 (2026-11-18)

- jt-ai-agent 1.6.3: the hook records what ssh runs on the other host (jt_ai.remote_cmd, secrets removed), and rule 133716 (a destructive command sent to another host, L12) looks only at that part. A line such as `ssh host 'systemctl start x'; shred -u key` shreds a local file and is now 133712 (L10) instead of a remote destructive command (seen on 2026-11-18 when another project's agent tidied up a key after starting a service on the reverse proxy).

## v1.38.2 (2026-11-18)

- jt-ai-agent 1.6.2 (Windows, BETA): the installer takes -Agents (set up only the named agents, e.g. -Agents copilot) and -Prompts off|local|wazuh (the prompt setting on a host the Wazuh manager does not deliver it to); new jt-ai-agent-uninstall.ps1 (takes only the jt-ai-agent hooks out of each agent's settings, keeps backups and, unless -RemoveLogs, the logs) and jt-ai-agent-check.ps1 (a report of what is installed and recorded). The setup guide notes that VS Code's GitHub Copilot loads the same machine-wide policy hooks as Copilot CLI and the VS Code enterprise policies that go with them.

## v1.38.1 (2026-11-17)

- jt-ai-agent 1.6.1: the installed hooks (/usr/local/lib/jt-ai-agent, C:\Program Files\jt-ai-agent) ignore the JT_AI_AGENT_LOG, JT_AI_AGENT_PROMPT_LOG and JT_AI_AGENT_CONFIG test variables. The hook runs as the user, who could otherwise turn prompt recording off or send the audit elsewhere without anything being logged (reported by a reader of the blog draft). The Windows hook and installer take the ProgramData and Program Files folders from Windows instead of the environment. The macOS step for prompts names the newsyslog file for prompts.log.

## v1.38.0 (2026-11-17)

- **jt-ai-agent 1.6: users' prompts can be recorded, off unless the server turns it on.** The new pack setting
  "prompts" (off / local / wazuh) lives in the agent group's `jt-ai-agent.conf`; `local` keeps the prompt, secrets
  removed, on the host only (Wazuh gets its length and a hash), `wazuh` also sends the first 2,000 characters.
  A root cron job (launchd on macOS, a scheduled task on Windows) copies the setting for the users' hooks and records
  each change. Claude Code, Codex, Gemini CLI and Copilot; Cursor's prompt hook can block prompts and is left out.
  Rules 133777 (a prompt, L3), 133778 (a password or token pasted into a prompt, L8), 133779 (setting changed, L5).
- **Pack settings in jt-wazuh-mgr:** a pack can declare settings in its manifest; the pack window shows them and
  "Save settings" rewrites the agent group's file on the manager (comments kept, choices checked, logged), and the
  manager delivers it to the group. `POST /api/packs/<id>/settings`.
- **jt-ai-agent on Windows (BETA):** a PowerShell hook (`jt-ai-agent-hook.ps1`, Windows PowerShell 5.1 only) and an
  installer (`jt-ai-agent-install.ps1`, `-TestRoot` to try it out) for Claude Code, Codex, Gemini CLI, Cursor and
  Copilot. The log is append-only for users. Tested on Windows 11 with each agent's documented hook input, not yet
  inside real agent sessions on Windows. New rules 133780-133783 (tampering, event logs / Defender / firewall /
  backups turned off, persistence, accounts); 133712, 133715 and 133721-133723 also read Windows commands and paths;
  the inventory looks for the Windows hook on Windows hosts. Lines carry `platform` (the Python hook too), shown on
  the dashboard.
- **Pack release gate much faster** (83 → 53 minutes, measured while other jobs shared the machine): the upgrade and the cluster master compare their ruleset with the fresh install's (every rule, decoder and list file, and ossec.conf's ruleset section) and take its replay where they are the same, replaying only the packs whose files differ; the worker replays in full alongside the fresh install, and the logtest threads follow the CPUs.

## v1.37.3 (2026-11-16)

- jt-ai-agent 1.5.4: v1.37.2 shipped rule 133776 and the inventory 1.1 under the version number 1.5.3, which
  v1.37.1 had already used for different content, so a manager with 1.5.3 installed was not offered the update.
  The same content is now 1.5.4.

## v1.37.2 (2026-11-16)

- jt-ai-agent 1.5.3 (inventory 1.1): a person who uses only Gemini CLI and turns its hook off was not
  noticed, since the hook check runs when an audited session starts. The inventory now remembers, from the
  manager node's alerts, when each agent was last heard from on each host; a Gemini CLI, Claude Code or Codex
  process started in the last 24 hours on a host in the group, with the hook installed, that has sent nothing
  since it started is rule 133776 (level 7). Long-running idle servers (opencode serve) and the Cursor app are
  not judged. The setup guide's Gemini step no longer says that system settings override everything.
- Traditional Chinese wording in rule-file comments (jt-portable-detect 3.6.1, jt-zimbra 3.8.1, no rule
  changed); the wording test now reads every text file in the packs, comments included.

## v1.37.1 (2026-11-16)

- jt-ai-agent 1.5.3: Gemini CLI merges `hooksConfig.disabled` from the user's and the project's settings into
  the system list, so a user can turn the audit hook off with `/hooks disable`. At every audited session start
  the hook now reads those two files and reports which one turns it off (rule 133775, level 10); nothing else
  from the file is recorded, since it can hold MCP servers' tokens. The setup guide now says that GitHub does not
  document whether VS Code's agent mode reads `policy.d` and how to check it.
- Traditional Chinese wording: 前綴 is now 前置字串 (text) or 前置碼 (address prefixes) in every pack's notes and
  setup steps and the documents; a new test keeps mainland terms out of the shipped Chinese text.
- A comment in the jt-ai-agent hook no longer names an internal host.

## v1.37.0 (2026-11-16)

- Pack dashboards: a chart beside the tables (2026-11-16, owner: "too few charts, mostly tables"). Every
  pack's "Top agents" table has a bar chart beside it, and a pack's manifest can ask for one beside any
  field table (`"chart": "bar"` or `"pie"`, a donut with a legend); jt-ai-agent has them for AI agents,
  events, tools, hosts, accounts, SSH destinations and MCP servers. A click on a bar, slice or legend entry
  adds that value as a dashboard filter. "Top rules" spans the full width.
- The sortable Vega tables can have their columns dragged wider or narrower by the grips between the
  headers. Vega keeps no state, so the widths return to the defaults when the panel draws again.
- jt-ai-agent 1.5.2: opencode's MCP calls are recognised (opencode names them `<server>_<tool>`; the hook
  reads the server names from opencode's configuration and records `mcp__<server>__<tool>`), opencode 2.x
  Code Mode scripts are recorded by length only (rule 133774), and the description in "Top rules" is the
  one for that row's AI agent.
- An SBOM: `sbom.cdx.json` (CycloneDX 1.5) at the top of the tree lists the Python packages at the
  tested versions with their hashes, CodeMirror from cdnjs with its SRI hashes and the Trivy image of
  jt-container-vuln; `tools/make_sbom.py` regenerates it and a test fails when it is stale.

## v1.36.4 (2026-11-16)

- jt-ai-agent 1.5.1: rule 133720 (level 12, tampering with the audit) matched any shell command that
  mentioned `/var/ossec/etc`, so an agent writing documentation in a heredoc, creating another file there
  or administering a manager over SSH raised a level 12 alert (seen in production on the first day).
  Shell changes to this host's `ossec.conf`, `local_internal_options.conf` or `client.keys` are now
  rule 133773 (level 10), outside heredocs and not over ssh; the Edit and Write tools on those files stay
  133721 (level 12).

## v1.36.3 (2026-11-15)

- Traditional Chinese wording: 點擊 (mainland usage) is now 點選 throughout the interface, the pack
  dashboards' hints and the changelog.

## v1.36.2 (2026-11-15)

- Pack dashboards: the sortable Vega tables now look like the dashboard's own data tables (its font,
  14 px text, 34 px rows with a line under each, a bold header over a dark line, the row under the
  pointer shaded).

## v1.36.1 (2026-11-15)

- **Pack dashboards: the tables for pack-specific fields sort and filter.** "Top rules" with the extra
  column (jt-ai-agent) and every table on a field under `data.*` were Vega views that could neither sort
  nor filter. They now sort by any column when its header is clicked (again: the other way round, an
  arrow shows which), and a click on a rule or a value adds it as a dashboard filter. They stay Vega,
  because a standard table on a field that no alert has carried yet shows an error instead of an empty
  table. Verified in OpenSearch Dashboards 2.19.6.
- jt-ai-agent dashboard: clearer field names (the account running the agent, the original user before
  sudo, the Cursor login), and the latest-alerts table no longer shows `data.jt_ai.host` (the agent name
  is the host; the field is still in the expanded alert).

## v1.36.0 (2026-11-15)

- **jt-ai-agent 1.5: browser automation.** Claude Code and the other agents drive browsers through MCP
  servers (Claude in Chrome, Playwright MCP, Chrome DevTools MCP, Puppeteer MCP). The hook now records
  the action (navigate, click, type, fill, screenshot, read, evaluate, upload, network, console, tabs),
  the address, the tab and the element; what was typed or filled in and the JavaScript only by length.
  Rules: JavaScript in a page and reading the browser's network requests or cookies (L6), a password or
  one-time-code field (L5), a local file uploaded through the browser (L8, and the end of the
  credentials-then-upload sequence at L13), an internal or administration page opened (L4) followed by
  JavaScript or a password in the same session (L8).
- **jt-ai-agent 1.5: more behaviour.** An agent changing its own MCP servers (L8), reading a browser's
  cookies or saved passwords (L10), network scanners (L6), cryptocurrency miners (L10), CI/CD pipeline
  changes (L5), screen capture or clipboard reads from a shell (L5), a new git remote or a push to an
  address given on the command line (L6); the Wazuh agent's own configuration counts as the audit
  itself (L12), and an agent starting Claude Code with all permission prompts off is caught like the
  other agents. The dashboard counts browser actions.

## v1.35.2 (2026-11-15)

- **jt-rustdesk 1.1.1: the name relay starts on Ubuntu.** As shipped in 1.1 it did not: rsyslog's AppArmor
  profile refused the lookup table under `/etc/jt-rustdesk/` (it is now
  `/etc/rsyslog.d/jt-rustdesk-names.json`), `imfile` was not loaded (the relay file loads it now), and the
  copy asked for a root owner, which rsyslog running as `syslog` cannot set. The setup step stops when
  rsyslog's configuration check prints an error.

## v1.35.1 (2026-11-15)

- **jt-ai-agent 1.4.1: inventory fixes from the first production run.** Listening ports were never matched
  to their process (wazuh-db names the column `PID` in `sys_ports`), so a model server on the network was
  reported as local; a Proxmox host lists the processes of its unprivileged LXC containers as its own, and
  those (users 100000 and up) are now skipped; Ollama's own `llama-server` runner is no longer reported as
  a separate llama.cpp server; vLLM's engine process (`VLLM::EngineCore`) is recognised.

## v1.35.0 (2026-11-15)

- **jt-ai-agent 1.4: sequences within one session.** Reading credentials (private keys, cloud and
  registry credentials, `.env`) and then uploading a file or using a tunnel or file-sharing service
  within 15 minutes is level 13 (133745), the shape of exfiltration by a prompt-injected agent; four or
  more destructive commands within ten minutes is level 12 (133746), a runaway session. More tunnel
  services are recognised (localhost.run, serveo, pinggy, bore, localtunnel).
- **jt-ai-agent 1.4: inventory of what the audit does not cover.** `jt-ai-agent-inventory.py` runs every
  six hours on every manager node and reads what syscollector already collects (packages, running
  processes, listening ports) and the file integrity database: a coding agent on a host outside the
  `ai-agent` group (133751, L8), a host in the group without the hook (133752, L7), Aider, which has no
  hook mechanism (133753, L5), and local model servers (Ollama, llama.cpp, vLLM, LM Studio, LocalAI):
  running (133754, L3) or listening on a non-loopback address (133755, L8), since Ollama and llama.cpp's
  server have no authentication by default. Each finding is reported once, reminded weekly and reported
  again when it is gone. It only reads wazuh-db and needs no Internet access.
- With `daily_groups = ai_agent` in `jt-alert-digest.conf` the daily summary gets one part for AI agents.

## v1.34.0 (2026-11-15)

- **jt-ai-agent 1.3: six AI coding agents.** Besides Claude Code, the hook now audits Codex (managed
  hooks in `/etc/codex/requirements.toml`), opencode (a system plugin), Gemini CLI (system settings
  `/etc/gemini-cli/settings.json`), Cursor (enterprise hooks `/etc/cursor/hooks.json`) and GitHub Copilot
  (policy hooks `/etc/github-copilot/policy.d/`, for Copilot CLI and VS Code agent mode on the Copilot
  harness), on Linux and macOS. Their tool names are mapped to Claude Code's, so one rule set covers them
  all and `jt_ai.agent` says which agent it was. Cursor's "before" hooks block a call when the answer is
  not what they expect, so Cursor is recorded right after each call, refused ones included; Copilot
  denies a call when a hook fails, so its command always ends in `exit 0`. The hook still never blocks.
- **jt-ai-agent: more behaviour and more context.** Each line now says who is behind the agent (the
  user before sudo, the login user, the SSH source) and which git project and branch it works in;
  permission requests, failed calls, subagent starts and session ends are recorded; MCP calls are split
  into server and tool. New rules: uploading a local file with curl or wget, file-sharing and tunnel
  services, raw sockets, cloud and package-registry credentials and other agents' login files, `.env`
  files, persistence (cron, systemd, shell start-up files, authorized_keys), clearing history or logs
  and turning off auditing or a security control (L12), accounts and privileges, `--no-verify`, a
  session driven over SSH from a public address, an agent changing VS Code settings or its auto-approve
  key (CVE-2025-53773), and starting Gemini, Copilot or Cursor with confirmations off. 137 sandbox cases.
- **jt-ai-agent dashboard:** the latest-alerts table shows agent, host, user, tool, command and path as
  columns, and there are statistics for the event, tool, command, project, MCP server and the person
  behind sudo, and a "top rules" table with the agent as a column.
- **Source location maps.** The dashboards of the 25 packs whose alerts carry a source address gain a
  map of where the public addresses come from (Wazuh's GeoLocation, a Vega map so that it draws next to
  the other Vega panels) and a table of the top source countries.
- **Active response overview** (Nodes tab, "Active Response"): every command and active response
  configured on each node (packs' and the site's own) with the problems found (a command the node does
  not define, rules that are not loaded, a response that can never fire, a timeout on a command that
  cannot be undone, a missing script), whether a restart is still pending after a change, the runs of
  the last 1 to 168 hours and the addresses still blocked.
- **jt-fail2ban 1.4: block at the reverse proxy.** `jt-waf-block`, an optional fail2ban action for
  services behind a proxy managed by jt-waf-mgr: the ban goes to jt-waf-mgr's temporary IP block API and
  lands on the proxy's nginx deny list, where the attacker's traffic actually arrives. Private and
  documentation addresses are never sent; the API token is read from a root-only file. Rules
  131074-131077 report blocks, lifted blocks and failures.
- **jt-modsecurity 1.3:** decoder and rules for the audit records of jt-waf-mgr (133560-133596):
  integrity failures, changes outside its workflow, failed logins and locked accounts, API tokens,
  refused or failed actions, a Core Rule Set release that fails its signature check, and its temporary
  IP blocks.
- **jt-nextcloud 1.3:** user names next to the UUIDs of LDAP accounts (the relay adds each user's display
  name, read with `occ user:list` on the Nextcloud host).
- **jt-rustdesk 1.1:** host names next to RustDesk IDs (from a names file or the hbbs note column, read
  from the end of the line only so that a client cannot inject one).
- **jt-zimbra 3.8 / jt-portable-detect 3.6:** the executable-file-in-a-temporary-directory rules
  (100807, 100809, 100810) applied to every agent and never belonged in a Zimbra pack; they are now
  906215, 906214 and 906234 in jt-portable-detect. Install jt-portable-detect 3.6 before updating
  jt-zimbra.
- The pack sandbox can check decoded fields (`expect_fields`).

## v1.33.2 (2026-11-11)

- **Every drop-down uses the site's own list.** The browser's native pop-up is replaced by a list in the
  style of the agent filters (dark and light themes, a check mark on the current choice). The `<select>`
  stays in place, so values, layout and change handlers are unchanged; mouse, touch and keyboard (arrows,
  Enter, Escape, first letter) all open and drive the new list, including drop-downs created later.
- **One menu open at a time.** Opening the language, theme, export, filter or any drop-down menu closes
  the others (the language menu stayed open when the theme menu was opened).
- **CDB lists show their entry count.** Counted from the list files on the manager's disk (the Wazuh API
  has no count, and `/lists` returns every entry), cached by size and modification time, and filled in
  after the table is shown, so a million-entry list does not slow the tab down.
- Four buttons gained the icon they were missing (Import in "Import all dashboards", Go to Node
  Management, a group file's View, a Close); a test now flags text buttons without an icon.
- **Wazuh 5.x (beta) groundwork.** The agent list works on 5.x (its API refuses two 4.x-only fields; the
  request is retried without them). Rule packs for 5.x run in the indexer's Content Manager as Sigma rules
  plus a detector and alerting monitors; the backend (`/api/packs5`: catalogue, status, install, remove)
  and seven ported packs (fail2ban, zenarmor, librenms, proxmox, pbs, synology, adguard) ship in this
  release, tested against Wazuh 5.0.0-rc2. The Rule Packs tab for 5.x follows in a later release.
  `install.sh` now fetches `lib/pack5.py` and `packs5-base/`.

## v1.33.1 (2026-11-09)

- **jt-modsecurity 1.2: exclusions for common applications.** A new web-server file,
  `agent/jt-modsecurity-app-exclusions.conf` (delivered with the `modsecurity` agent group),
  holds the false positives met in production behind CRS 4, each reduced to one path and one
  rule or argument. The Zimbra web client: SOAP sent as JSON is parsed as JSON, the write
  endpoints whose bodies people compose (SaveDraft, SendMsg, appointments, tasks, contacts,
  signatures, filters, preferences) are scored but not blocked, because a normal HTML draft
  scored 35 and was refused with "CSFE_SVC_ERROR 403"; REST `/home/` paths. Exchange
  ActiveSync's WBXML content type, only on its path and without dropping CRS's default list.
  Zulip message text, Nextcloud's task-processing poll, Keycloak `redirect_uri`, Cloudflare's
  `/cdn-cgi/rum` beacon and MCP clients' `toolUseId` argument name. A new setup step shows
  where to include it. Tested on its own (engine On, no site exclusions) with 21 cases: each
  exclusion is needed, and path traversal, script injection and wrong content types on other
  paths are still blocked.
- Checked against Wazuh 4.14.10 (pack release gate: fresh install, upgrade and cluster, all
  cases passing).

## v1.33.0 (2026-11-06)

- **New pack jt-ai-agent 1.0 (rules 133700-133799): an audit trail of AI coding agents.** A
  Claude Code hook (`agent/jt-ai-agent-hook.py`, PreToolUse and SessionStart) writes one JSON
  line per tool call to `/var/log/jt-ai-agent/actions.log`: who (OS user, session, subagent),
  where (host, working directory, permission mode) and what (the shell command, the file path,
  the address of a web fetch, the SSH destination). Never file contents, command output or
  prompts; passwords, tokens and keys in command lines are replaced with `***` before anything
  is written (checked against 72,000 real agent commands). The hook never blocks or changes a
  call. Every command, file change, web fetch, MCP call, subagent and session is stored at
  level 3; destructive commands are level 10 (level 12 when sent to another host over SSH),
  reading private keys or credential files level 9, download-and-run level 8, an agent
  changing its own permissions or hooks level 10, a session with all permission prompts off
  level 8, and tampering with the audit itself (its log, its hook, the managed settings,
  `disableAllHooks`) level 12, also through file integrity. Made mandatory through
  `/etc/claude-code/managed-settings.json`. 54 sandbox cases.
- **New pack jt-rustdesk 1.0 (rules 133600-133699): RustDesk servers (hbbs / hbbr).** Relay
  sessions and bursts of them, relay requests without the server key (level 5 from a public
  address, 10 when repeated), client registrations graded by where they come from: private,
  a public address of a home country (level 3) or abroad (level 7, five within 15 minutes
  level 10), with the home countries kept by `jt-rustdesk-geo.py` from the registry's
  delegated statistics (Taiwan by default, `etc/jt-packs/jt-rustdesk.conf`). The decoders
  read the server's own log format, so a host that already collects the logs needs no change.
- **jt-zimbra 3.7: unusual outgoing mail (133360-133368).** Every message amavis marks as
  outgoing from a local origin is recorded at level 3 (sender, first recipient, size); one
  account sending 20 outgoing messages within 10 minutes is level 10 and a second burst level
  12; one message to 20 or more recipients level 8, 50 or more level 10; messages of 10 MB or
  more level 5, three from one account within 10 minutes level 10; 20 outgoing messages
  bounced by outside servers within 10 minutes level 10. Thresholds were set from two months
  of real mail. Also fixed: amavis lines with the after-queue origin `ORIGINATING_POST`
  (Zimbra 10) were not decoded, so blocked outgoing viruses and spam in them were not
  reported, and an infected local message could be reported as inbound.
- **jt-alert-digest 1.15: daily_groups.** `daily_groups = modsecurity` in
  `etc/jt-packs/jt-alert-digest.conf` adds a part to the daily summary for that rule group,
  whatever the alert levels: alerts per rule, the most frequent sources and targets, and how
  many came from internal addresses. For a WAF it is one summary a day instead of a message
  per attack. Without the setting the summary is unchanged.
- **Pack dashboards: one card per count** (all 33 packs). The description has a row of its
  own; all alerts, levels 7-11 and levels 12 and up are separate cards with large numbers that
  scale with the card, still clickable to filter, beside the level distribution. Re-import the
  dashboards (Rule Packs tab, Import all dashboards) to get the new layout.
- **Import all dashboards:** the form is locked while the import runs, the progress list
  follows the newest line, and the certificate option and the overwrite note are worded more
  plainly.

## v1.32.3 (2026-11-01)

- **jt-nextcloud 1.2.5: Nextcloud alerts reach the Wazuh dashboard.** Every line of
  Nextcloud's audit log (and some lines of nextcloud.log) carries the object
  `"data":{"app":...}`. Wazuh decodes it as `data.data`, which the Wazuh alerts index
  template maps as a keyword, so the indexer refused every such alert ("failed to parse
  field [data.data]"): on one manager 22,779 in a week. They were in alerts.json and the
  mail, never in the dashboard. Changing the index would touch Wazuh's own indices, so
  the pack does not: a new rsyslog relay on the Nextcloud host
  (`agent/jt-nextcloud-relay.conf`) copies the two logs to `/var/log/jt-nextcloud/` with
  that key renamed to `context` (a text replacement that cannot match inside a JSON
  string), and the agent group reads the copies. **Set the relay up on every Nextcloud
  host before updating the pack** (new setup step 4), or the host sends no Nextcloud log
  until it is. A cron check (`jt-nextcloud-relay-check.sh`) writes a line into the copy
  when rsyslog stops: rule 131786, level 10, mailed. No rule used `data.data`; all 180
  cases pass on Wazuh 4.14.9, the existing ones now in the relayed shape.
- **jt-nextcloud: the optional account-names step now lists the worker commands.** On a
  cluster each node mails with its own names file, but the step only said in prose to copy
  the script, schedule, settings and password file to each worker. It now gives the `scp`
  and `ssh` lines (found by the release gate's cluster scenario).

## v1.32.2 (2026-11-01)

- **Pack dashboards: clickable counts and a better layout** (all 31 packs). The three
  numbers of the Alerts panel (all alerts, levels 7-11, level 12 and up) are now
  clickable: a click adds that filter to the whole dashboard, with a readable label.
  The panel is Vega (Vega-Lite cannot call `opensearchDashboardsAddFilter` on a
  click). The first row is three equal panels and taller, so a long pack description
  is no longer cut; the Top rules table gives the description the room (rule 90 px,
  alerts 100 px, level 70 px, through the table's stored column widths) and the
  agents table is narrower. Verified on OpenSearch Dashboards 2.19.6 (the Wazuh
  4.14.9 dashboard): widths applied, the click adds the filter and every panel
  follows it. Import again from the Rule packs tab to get them.
- **jt-nextcloud 1.2.4:** deprecation notices from Nextcloud apps (for example the
  Assistant app's notifier on every notifications poll, 21,256 level 3 alerts in a week
  on one server) drop to level 2 (131785).

## v1.32.1 (2026-11-01)

- **Import all dashboards shows its progress.** The dialog imports one pack per request
  and shows a progress bar, the pack being imported ("Importing jt-web (5 of 31)") and
  each result as it arrives. A wrong address, a refused login or a missing
  `wazuh-alerts-*` index pattern stops it at the first pack (the per-pack route marks
  those errors with `scope: login`); one pack failing does not stop the others; Close
  stops the loop. The password stays in the browser function and is cleared when it
  ends.
- **jt-modsecurity 1.1.1:** rule 133527 (libmodsecurity3 / nginx updates pending) is
  mailed. nginx is usually held on a ModSecurity host, so this notice is how its
  security updates get noticed.

## v1.32.0 (2026-11-01)

- **jt-modsecurity 1.1: the Core Rule Set keeps itself current.** `agent/jt-crs-update.py`
  runs daily on the web server: it takes the newest CRS release of the major version in
  use once it has been out for 7 days, applies it only when the `.asc` is a valid
  signature by the CRS release key (pinned primary fingerprint, key shipped with the
  pack), unpacks it next to the current version, switches the `crs` symlink, runs
  `nginx -t`, reloads and checks the error log, and puts the previous version back on any
  failure. Tarballs with paths outside their directory, another version inside or a bad
  signature are refused. A new major version and pending libmodsecurity3/nginx updates
  are reported, never installed. Rules 133520-133528 grade the outcomes (signature
  failure L12, refused update or 14 days without a successful check L10). The pack now
  has an agent group `modsecurity` that carries the log collection and the updater.

## v1.31.0 (2026-10-31)

- **New pack jt-modsecurity 1.0 (rules 133500-133599): the ModSecurity v3 JSON audit
  log.** In detection-only mode a WAF is invisible to Wazuh (the nginx connector logs
  its warnings at info level and the built-in rules only see blocked requests). The
  pack reads the audit log, collected with a `jt-modsecurity: ` prefix so that the
  client address becomes srcip (read from the start of the object, where a request
  cannot forge it), and reports the Core Rule Set's verdict instead of every rule hit:
  over the anomaly threshold from a public address (level 6), command/PHP/Java
  injection that reached the application (level 8), internal addresses (level 4),
  blocked requests (level 5), leaking responses (959100, level 5), body errors
  (level 4), and repeats from one address within two minutes (level 10). Below-threshold
  entries stay at a level-0 base rule. 14 cases from de-identified real entries,
  including a URI that tries to plant a second client_ip.
- **jt-alert-digest 1.14.1:** the Zulip log line said "as 0 messages" since 1.13 even
  though every message was delivered (the count was taken after the send queue had
  been emptied).

## v1.30.0 (2026-10-31)

- **jt-alert-digest 1.14: account names instead of ids.** Nextcloud connected to an
  LDAP directory names users by their internal id (the directory's entryUUID), and
  Windows events sometimes name an account only by SID. An optional names map
  (`jt-alert-digest-names` and the files in `jt-alert-digest-names.d/`, `id: name`
  per line, root-owned, not writable by others) makes every channel show
  "name (3094106c…)" or "name (…-1104)" for such a value. Only whole values and
  standalone UUID/SID tokens are replaced, names are escaped like any alert text, file
  paths and the raw log keep the id, the webhook adds `account_name` and keeps the raw
  value, and without a map the output is byte-identical to before.
- **jt-nextcloud 1.2.3: `jt-nextcloud-names.py`** fills that map daily from Nextcloud's
  user provisioning API (display name and e-mail per id) with an administrator's app
  password kept in a root-only file. A failed run keeps the previous map; rules 131783
  (update failed, level 5) and 131784 (no update for 3 days, level 7). Without its
  settings file it does nothing.

## v1.29.0 (2026-10-30)

- **Pack dashboards in English and Chinese.** Each pack ships `<id>.ndjson` (English)
  and `<id>.zh-TW.ndjson` (Chinese) instead of one dashboard whose every label carried
  both languages. Importing from the tool takes the one of the interface language
  (Japanese gets English); both share their object ids, so importing the other
  language replaces the first in place.
- **The alert counts are coloured by meaning:** all alerts in blue, levels 7-11 in
  amber and 12 and above in red when there are any, green when there are none.
  Checked on OpenSearch Dashboards 2.19.6.

## v1.28.0 (2026-10-30)

- **Import all dashboards at once.** The Rule packs tab has an Import all dashboards
  button: one dashboard login imports the dashboard of every installed pack and reports
  each pack's result, with a link to the dashboard list. Importing again still replaces
  them in place.
- Light theme: the header has a soft blue wash and each figure its own tint (total
  blue, connected green, disconnected red, pending amber); the header buttons are tinted
  too. Every pair keeps a contrast of at least 4.5; the dark theme is unchanged.

## v1.27.0 (2026-10-30)

- **A Wazuh dashboard for every pack.** Each of the 30 packs ships
  `dashboards/<id>.ndjson`: alert counts, levels over time, top rules, agents, source
  addresses and accounts, pack-specific fields, and the latest alerts, filtered to the
  pack's own rule IDs (rule.id is a keyword, so a plain range would also take ids such
  as 10051; the filter matches the numeric range exactly). Import it from the pack
  dialog (a dashboard user, not the Wazuh API account; the global tenant when
  multitenancy is on; the password is not stored), or download the file and import it
  under Dashboards Management, Saved objects. Importing again replaces the objects in
  place; Remove deletes them. Checked on OpenSearch Dashboards 2.19.6, the version
  Wazuh 4.14.9 ships: all 30 import without errors and render without panel errors,
  empty and with 29,000 alerts built from the pack test cases.
  `tools/build_pack_dashboards.py` regenerates them; a test fails when one is stale.

## v1.26.0 (2026-10-29)

- **New pack jt-sharetech 1.0: ShareTech NU series firewalls** (CEF syslog: firewall
  protection, IPS, WAF, thresholds, application control, administrator logins,
  configuration changes, SSL VPN). Built from a site's 2025 rules and real NU-8700C
  records, and fixes what kept them quiet: the WAF category rules compared a field that
  does not exist; every firewall-protection record was taken by Wazuh's built-in
  firewalld rule (the program name FirewallDefense starts with "Firewalld"); IPS
  EventLevel is 20 on every record, so every IPS event was level 10; WAF records carry
  the client in cs3, not src=. Levels now follow the direction of the traffic, and a
  login name typed as "x outcome=Success" is reported as log injection instead of
  turning a failure into a success. It keeps the original file names, decoder name and
  rule IDs, so installing replaces the old files in place.
- **jt-linux-integrity 1.0.1:** lynis audit reports in syslog ("Logging failed login
  attempts", "authentication errors") no longer raise 2501 as failed logins.
- **Every pack's deployment guide rewritten** to short, ordered steps with a check for
  each required one; background moved to the notes. Several were wrong and are fixed
  (for example, group assignments without -q were cancelled by agent_groups'
  confirmation prompt when pasted). Packs that need the Internet now have a step for a
  manager or hosts without it, and the offline install page has a table of what each
  pack needs.
- **Site options that survive pack updates:** /var/ossec/etc/jt-packs/<pack>.cron.local
  ("<script>: <options>", NAME=value) is applied whenever the tool writes a pack's
  schedule; the file the tool rewrites on every update no longer has to be edited.
  A Rewrite schedule button in the pack dialog applies it at once.
- **CDB lists tab showed no lists** on a manager with a large list: it asked the API for
  every list's content, the request timed out, and the failure was shown as "no lists".
  It now reads the names only, and API failures on the lists and decoders tabs are
  reported. Decoders show their parent and open a detail view with their definition.
- Light theme: the yellow buttons are brighter with darker text. About 40 interface
  strings that stayed English in Chinese and Japanese are translated, and a browser
  journey checks every pack dialog in both languages.

## v1.25.1 (2026-10-28)

- **jt-alert-digest 1.13.1: two faults in the new channels, found by testing against a
  real Mattermost server and the platforms' published formats.** Mattermost's incoming
  webhooks are Slack-compatible: the server itself turned `<!channel>`, `<!here>` and
  `<!all>` in alert text into live mentions, after the digest had escaped the text, so
  an attacker who can put words into a log line could notify a whole channel. No `<`
  now reaches Mattermost. Slack headers could be two characters over Slack's limit of
  150 (the shortening added its ellipsis beyond the limit), and Slack refuses the
  whole message for that, so alerts with long titles never reached Slack.
- How each channel has been verified so far: Mattermost end to end on a real server;
  Teams cards against Microsoft's Adaptive Card schema; Slack, Discord, Telegram and
  LINE messages against each platform's documented limits. Teams, Slack, Discord,
  Telegram and LINE have not been posted to the real services yet: after setting one
  up, run `--test <channel>` once.

## v1.25.0 (2026-10-28)

- **jt-alert-digest 1.13: seven more channels.** Besides mail and Zulip, the digest can
  now post to Microsoft Teams (a Workflows webhook, as Adaptive Cards), Telegram (a bot),
  Slack and Mattermost (incoming webhooks), Discord (a channel webhook, one embed per
  group in the level's colour), LINE (Messaging API push) and a generic webhook (a
  documented JSON document, optionally signed with HMAC-SHA256, for a SOAR, a ticket
  queue or a script). Each channel is switched on only by its own settings, keeps its
  own position in the alert file, repeat hold and outbox, so an outage of one never
  loses or repeats another's messages, and reports its own failures (rules
  131131-131196). Per channel, `<name>_level` sets its own threshold, for example a
  phone channel for level 14 only. Alert text is attacker-influenced, so each channel
  is escaped for what its platform acts on (no @channel, mentions or links can be
  formed); webhook addresses, tokens and keys are read only from root-owned 600 files
  and never through a symbolic link, which from this version also applies to the mail
  password and Zulip key files. LINE counts every push against a monthly quota, per
  recipient, so each run sends at most one request.
- The release gate accepts either outcome for a case that depends on a neighbouring
  pack when `--only` left that pack out, instead of failing it.
- **jt-zimbra 3.6: a configuration assessment for Zimbra servers.** A new SCA policy
  delivered with the zimbra agent group checks the settings that decide whether a web
  shell can land, survive and escalate: nothing world-writable under the web
  applications, the public directory and lib/ext immutable, auditd running (without it
  file integrity monitoring silently loses who wrote a file), the admin port 7071 and
  mailbox port 8443 not listening on every interface, pax installed (CVE-2022-41352),
  no unrestricted sudo for the zimbra account, and /tmp mounted noexec. It replaces a
  site-made policy whose sudo check flagged Zimbra's own rules and whose web-shell check
  flagged every upgrade. Most checks run a command, which an agent does for a
  manager-delivered policy only with sca.remote_commands=1: without it they are
  skipped and the report still looks complete, as the old policy's did. The setup
  guide says to set it on the Zimbra servers only. Verified on Zimbra 10.1.20 and
  10.1.21 agents: all nine checks matched each host's real state.
- A test now covers every SCA policy a pack ships: it parses, its check ids are unique
  and inside the pack's ID blocks, and its text is English.

## v1.24.0 (2026-10-28)

Found by installing every pack on a clean three-node cluster the way a customer would,
and by a new release gate that does the same in throwaway managers.

- **Installing on a cluster no longer reports success it did not have.** When the API
  call that lists the cluster nodes failed (an API user without cluster read rights,
  or the API briefly unreachable), the tool fell back to a lone "manager", skipped every
  worker and said the install succeeded; on the test cluster each worker then ignored
  50 rules whose lists were never declared there. It now reads this manager's own
  ossec.conf: with the cluster enabled it also asks the cluster daemon
  (cluster_control -l), and stops with an error when neither names the nodes.
  Enabling an active response had the same fault and the same fix.
- **A ruleset reload checks that analysisd is still running on every node.** On a
  4.14.7 worker, analysisd crashed during a hot reload (segfault) while the reload had
  been accepted, and nothing said the node had stopped analysing events. Five seconds
  after a reload the tool reads each node's daemon status and reports a node whose
  analysisd is not running as failed.
- **Schedules that were not written are no longer reported as scheduled.** The official
  wazuh-manager container image has no /etc/cron.d: the install said "scheduled" and a
  threat feed silently never updated. The result now says what was not scheduled and
  the crontab line to add. On a cluster, install and update results name the nodes that
  still need a pack's scripts and schedules, which the cluster does not copy.
- **Pack release gate** (tools/pack_gate.py): every pack installed through the tool's
  own routes on clean 4.12.0, 4.13.1 and 4.14 managers, an update from the previous
  release, and a master and worker set up by following the guides, with every test case
  replayed; see TEST-PLAN, layer 6b. What it found:
  - jt-docker 1.1: with jt-linux-integrity installed, the level 12 alert for a Docker API
    opened on TCP never fired (a higher-level sibling won); docker rules now also work
    before 4.14, where the built-in rules read docker.status.
  - jt-nextcloud 1.2.2: 12 detections (deletions, renames, ransomware-like extensions,
    link counts) never matched before 4.14, whose JSON decoder leaves user unmapped.
  - jt-portable-detect 3.5.1, jt-container-vuln 1.0.1: one rule each fixed for older
    managers and for a neighbouring pack. jt-vc-portal 1.2.1 states that its docker
    rules need 4.14.

## v1.23.2 (2026-10-26)

- **jt-opnsense 1.2.2: the daily pkg audit alert names the vulnerable packages.** Rule
  131578 used to say only "N problems in M packages", so reading it meant logging in to
  the firewall. The agent group's command now folds pkg's report into one line (the
  logcollector runs commands through /bin/sh), and the alert reads "N problems in M
  packages: openvpn-2.7.7; openssl35-3.5.9 (C CVEs)", still once a day per firewall. The
  "OPNsense:" prefix is gone because pfSense hosts can use the same command and rule. An
  agent still on the old command decodes as before. The sandbox tool can now check
  substrings of the rendered description.

## v1.23.1 (2026-10-26)

- **jt-runtime-vuln 1.1: OpenVPN versions.** OpenVPN shipped CVE fixes in nearly every
  2.6 and 2.7 release of 2026, including an authentication bypass through a NUL byte in a
  certificate subject (CVE-2026-84790, fixed in 2.7.8), and firewall distributions ship
  their own builds that lag behind. The version check now compares OpenVPN (FreeBSD,
  OPNsense and pfSense packages, Windows installs) with the latest release of its branch
  on GitHub and the supported branches on community.openvpn.net: a server or firewall
  behind a release whose notes name CVEs is level 12 and mailed (133233, with the CVEs
  fixed since), an end-of-life branch level 12 (133234), desktops level 7, distribution
  packages reported once. Firewalls get a note that the fix arrives with the firmware.

## v1.23.0 (2026-10-26)

- **jt-zimbra 3.5: a stale web-file baseline is now an alert.** jt-zimbra treats any
  change to a jar or JSP that is not in the stock-file baseline as a likely web shell
  (100802, level 14). Zimbra renames version-stamped jars on every upgrade, so a
  baseline left at the previous release turns every routine permission change into a
  level 14, and a real web shell would hide in that noise. On a site one server ran
  10.1.21 for eight weeks against a 10.1.20 baseline. A manager-side check, every six
  hours on each cluster node, compares each agent's Zimbra release (from its package
  inventory) with the releases the baseline covers: not covered is level 10 and mailed
  (133301), repeated weekly; covered again level 3. A new generator,
  jt-zimbra-baseline.sh, builds the list from the package database instead of the
  files on disk, leaves out packaged files that fail package verification, and writes a
  release marker, so a web shell present while the list is made is not blessed.
- **Packs can declare a second rule ID block.** rule_id_range may be a list of ranges;
  jt-zimbra uses 100800-100999 and 133300-133399. preflight checks every rule is in a
  declared block and no blocks overlap.
- **jt-alert-digest 1.12.1** files jt-runtime-vuln and the new baseline reports under the
  host they name.

## v1.22.3 (2026-10-25)

- **jt-php 1.3.1: correction.** The configuration assessment and the v1.21.1 notes gave
  CVE-2026-115560 a CVSS score of 9.2. php.net has not published one: its notice of
  2026-10-23 says the issue needs an unusual combination (session.serialize_handler set
  to php_binary or php_serialize and switched to php with ini_set() before
  session_start(), with upload progress on) and that the full advisory follows with the
  next release. The score is removed; the workaround must be set in php.ini or the FPM
  pool, since ini_set() and .user.ini come too late.

## v1.22.2 (2026-10-25)

- **jt-php 1.3, jt-librenms 1.2.2: file integrity that recorded nothing.** Both agent
  groups limited a directory with restrict="\.ini$|\.conf$" and restrict="\.php$".
  restrict is matched like an sregex ignore, where only ^ $ | ! are special, so the
  backslash is a literal character and no file was ever recorded (measured on 4.14.9:
  /opt/librenms/html and /etc/php held 0 entries). Worse, by listing /etc/php the php
  group took that directory out of a broader /etc watch, so php.ini and the FPM pools
  were less watched with the pack than without it. The patterns are now ".ini$|.conf$"
  and ".php$", and a test rejects a backslash or bracket in any restrict.

## v1.22.1 (2026-10-25)

- **jt-malware-hash 1.7: hash feeds that need no key.** abuse.ch stopped serving its
  keyless MalwareBazaar and ThreatFox exports on 2026-10-22 (HTTP 410), and the updater
  had failed every run since, unnoticed: the failure alert was level 5 and the stale
  alert came only after 72 hours. Without an Auth-Key the pack now reads Neo23x0
  signature-base (Detection Rule License 1.1), the CIRCL OSINT MISP feed (incrementally,
  to_ids SHA256 only) and LOLDrivers, on by default, and merges them into the installed
  list without removing anything, so a list built from MalwareBazaar keeps its hashes.
  abuse.ch is used only with a key, at its per-key v2 addresses, and the key is sent
  only to abuse.ch. A 410 is reported as a refusal. The list's age resets only when a
  feed was actually read; a stale list (36 hours by default, was 72) and a refusal are
  now mailed. 20 new tests.

## v1.22.0 (2026-10-24)

- **Blocking at the edge, opt-in: jt-web 1.1 and jt-php 1.2.** Two new active-response
  scripts. jt-nginx-deny (on the web host, Python standard library only) keeps an
  http-level nginx deny list, so no site's configuration has to change; nginx checks the
  address after realip, so sites behind Cloudflare are blocked by the visitor's address.
  Every change runs nginx -t first and puts the list back byte-identical if it fails.
  jt-cloudflare-block (on the managers, so the API token never sits on the web host)
  creates Cloudflare IP Access Rules carrying its own note and only ever removes those.
  Both refuse private, reserved and Cloudflare addresses and anything in an allowlist,
  and stop blocking altogether if the allowlist does not parse. Offered responses: served
  sensitive files, probing for known vulnerable endpoints, scanners (jt-web) and PHP-CGI
  argument injection (jt-php), all with a 24-hour timeout. New rules 133050 (L10, a block
  or unblock failed) and 133051 (L7, an alert's source is a Cloudflare address, so that
  site does not restore the client address). Nothing blocks until a response is switched
  on. 66 new tests; checked end to end against nginx 1.30.5.

## v1.21.1 (2026-10-24)

- **jt-php 1.1: CVE-2026-115560.** On 2026-10-23 php.net disclosed a second session RCE
  (CVSS 9.2) that the releases of 2026-10-21 do not fix: with session upload progress on
  (the default), an application that changes session.serialize_handler at run time can
  be made to run attacker code. The workaround is session.upload_progress.enabled = 0.
  The php agent group now delivers configuration assessment policies, one per layout
  (Debian and Ubuntu, RHEL, FreeBSD), that report on every host whether the feature is
  off and whether the serialize handler is php_binary or php_serialize; a failed check
  raises the built-in SCA alerts. A new setup step gives the commands. Tested in a
  throwaway manager before and after the workaround.

## v1.21.0 (2026-10-23)

- **New pack jt-runtime-vuln 1.0 (133200-133299): vulnerabilities Wazuh grades too low
  or not at all, and Node.js / Python versions.** Wazuh's vulnerability alerts grade a
  finding only by CVSS severity: a CVE in CISA's Known Exploited Vulnerabilities
  catalogue rated High is level 10 and never mailed, and a finding the feed has not
  scored yet ("-") matches no rule and produces no alert at all; on one manager that was
  2,265 CVEs on 43 agents, among them both PHP RCEs of 2026-10-21. Any KEV finding is now
  level 12 and mailed (list jt-kev, kept daily from CISA by jt-kev-update.py), and an
  unscored one level 7. A manager-side check, every six hours on every cluster node,
  compares each agent's Node.js with nodejs.org's release index (security flag per
  release) and Python with python.org's release cycle (security-only branches) a day after
  the release, without waiting for the CVE feed, which a day after Node.js's 2026-10-21
  security release held none of its ten CVEs: Node.js on a server behind a security
  release or on an end-of-life line is level 12 and mailed, Python level 10, desktops
  level 7; distribution packages are reported once. pip-installed certifi, pip, uv and
  sigstore below the versions that drop the compromised emSign CA are level 10 and mailed.
  Node.js segfaults are level 10, three in 10 minutes level 12.

## v1.20.4 (2026-10-23)

- **certifi 2026.10.19.** The bundled certifi drops "emSign ECC Root CA - G3", under which
  a compromised intermediate CA could issue certificates for any domain (October 2026);
  requirements.txt now asks for certifi 2026.10.19 or later, so new installs and offline
  bundles get it. The interface talks to the local Wazuh API, but requests falls back to
  certifi whenever certificate checking is on and no CA file is set. Update the operating
  system's ca-certificates package as well: Ubuntu 20260816ubuntu0.x and Debian 13
  20250419+deb13u1 remove the same root.

## v1.20.3 (2026-10-22)

- **Light theme, softer.** The page is a muted grey and the panels off-white instead of
  white, with tables, stat boxes and code areas a step darker, so long sessions are easier
  on the eyes; no large surface is pure white any more. Action buttons are solid colour
  blocks again, each in its usual colour but in deeper shades with white text (amber keeps
  dark text); disabled ones are a pale tint of their colour with a grey label. Every pair
  is at least 4.5:1 and tested. Toolbar controls in a row now share one height (36 px) in
  both themes; the Register Agents button was a small chip next to full-size controls.

## v1.20.2 (2026-10-22)

- **Light theme, second pass.** Calmer and readable: a neutral grey page with white,
  bordered panels; one blue accent; secondary buttons as outline buttons with coloured
  labels (the Groups tab no longer shows eight solid colour blocks per row), solid colour
  only for a toolbar's or dialog's main action; the Login button is dark blue with white
  text; soft status pills with dark text; plain tabs with an underline; grey table
  headers; disabled buttons grey instead of faded. Every changed text/fill pair is at least
  4.5:1 and a test checks all of them. The dark theme is unchanged. The language and theme
  menus show a larger drawn arrow instead of a 9-pixel text triangle.
- **jt-php 1.0.2:** PHP on a macOS workstation (Homebrew, MAMP) is treated as a
  developer's tool: an outdated or unsupported version there is level 7, not level 12.

## v1.20.1 (2026-10-22)

- **jt-php 1.0.1: version alerts now reach the console.** 1.0 wrote each finding into
  analysisd's queue as if the agent had sent it ("[id] (name) ip->jt-php"); a test
  manager without agents accepted that, but analysisd drops such events as soon as any
  agent is registered, so on a real manager the first run produced no alert. The events
  are now the manager's own, every description starts with the host's name, and
  **jt-alert-digest 1.12** files these alerts under the host they are about.

## v1.20.0 (2026-10-22)

- **New pack jt-php 1.0 (133100-133199).** On 2026-10-21 php.net fixed two unauthenticated
  remote code execution flaws in PHP's request handling (CVE-2026-109618/109619, CVSS 9.2);
  a day later Wazuh's vulnerability feed still did not list them. A manager-side script,
  run every six hours on every cluster node, compares the PHP that syscollector found on
  each agent with php.net's release list and reports, attributed to the agent: behind a
  security release of a supported branch, or on a branch php.net no longer fixes, level 12
  and mailed, reminded weekly, reported again when a newer release appears and as fixed
  when updated. Packages that carry php.net's versions (deb.sury.org, Remi, FreeBSD,
  Alpine, Homebrew, Windows) are compared with php.net; distribution packages that
  backport fixes (Debian, Ubuntu, RHEL) are reported once at level 3, or 5 on a branch
  php.net no longer supports; command-line-only installs are level 7. Also: PHP-FPM
  workers killed by SIGSEGV and similar faults (PHP-FPM's log had no decoder), the
  kernel's segfault and CPU-fault lines for PHP processes, memory exhausted "in Unknown on
  line 0" (before any script ran), with bursts at level 12; php.ini and FPM pool diffs
  that add auto_prepend_file or allow_url_include (level 12) or remove disable_functions,
  open_basedir or security.limit_extensions (level 10); PHP files, .user.ini and .htaccess
  in upload and media directories; shells and discovery tools started by php-cgi.exe
  (Sysmon) or by the web server account (optional auditd rules); PHP-CGI argument
  injection including the soft-hyphen form of CVE-2024-4577.
- **Light theme.** A Theme menu next to the language menu, on the login page too, switches
  between the dark theme (unchanged, the default), a light theme and following the
  system setting. The choice is kept in the browser and applied before the page is drawn,
  so a light page never flashes dark; open configuration editors switch with it. Light
  text meets WCAG AA contrast on its backgrounds (a test enforces 4.5:1). On screens
  760 px wide or narrower the header, statistics and tabs now wrap instead of pushing the
  language, settings and logout buttons off-screen.
- **Offline install and upgrade.** install.sh --offline installs or upgrades from an
  extracted release with its Python wheels next to it (or --wheels DIR), without network
  access and without pip on the manager; the new environment is checked before it replaces
  the old one. New pages on the project site (English, 繁體中文, 日本語) describe preparing
  the bundle, installing, upgrading, rolling back and mismatched wheels; the README links
  them. The installer now also fetches every icon the interface uses, not only the logo.

## v1.19.0 (2026-10-22)

- **jt-account-guard 1.1: an internal machine guessing logins on many hosts.** The
  existing rules ignore internal addresses; new rules count them across hosts, because a
  compromised machine trying passwords on its neighbours stays under every per-host
  brute-force rule. On one network a misconfigured tool made 8,856 failed SSH logins on
  seven servers in a week, never more than six per server in two minutes, and nothing
  above level 5 was raised. Ten failures on other hosts within ten minutes is level 11,
  thirty level 12, a successful login from that address afterwards level 13. SSH, PAM,
  pack-tagged services and Windows logons are counted; Windows failures through the
  authentication_failed group, so that the built-in 60204 and 40111 keep working. Relay
  addresses (reverse proxies, NAT, servers that check passwords against the directory) go
  in a new list that ships empty. Two opt-in active responses block the address on every
  Linux agent (firewall-drop) and every Windows agent (netsh) for 30 minutes.
- **jt-alert-digest 1.11:** a source address in a message names its agent, as
  192.0.2.10 (web1), learnt from the alert lines the digest already reads.

## v1.18.0 (2026-10-20)

- **New pack jt-web 1.0 (133000-133099): web probes and exposure.** Wazuh's own web rules
  (31100-31170, 31500-31540) keep the attack signatures; this pack adds what they leave
  out, on the combined log format. Requests for sensitive files (.env, .git, .svn, cloud
  and registry credentials, private keys, database dumps, site archives) and for known
  exploit endpoints and web shells are level 6, six from one source in five minutes level
  10. An answer 2xx is level 10, and level 12 when the server logs the response content
  type and it is not HTML; an HTML answer is an SPA or CMS fallback and drops to level 3.
  Vulnerability scanner user agents are level 6. Internal monitoring (server-status from
  loopback or private addresses, certificate and uptime checks answered 4xx) is level 2.
  WebDAV paths are never probes: sync clients upload .git folders and .env files. The
  agent group web reads every access and error log under /var/log/apache2, /var/log/httpd
  and /var/log/nginx; the default agent configuration reads only access.log.

## v1.17.1 (2026-10-20)

- **jt-alert-digest 1.10: the daily summary no longer lists restarted agents as stopped.**
  Agent starts were recognised only as rule 503. A site rule that takes that event over
  hid every start, so 43 agents restarted on purpose appeared as "stopped and did not
  start again"; a new agent's first start (501) was not counted either. Starts, stops and
  disconnections are now recognised by the event text, whatever rule carries them.
- **The Zulip daily summary is laid out like the alert cards**: a green bar (red when a
  channel is failing), a status table, alert counts by level and the most frequent rules as
  lines that wrap, and a long list of agents collapsed. It was a code block that had to be
  scrolled sideways on a phone. The mail version is unchanged.

## v1.17.0 (2026-10-19)

- **New pack jt-linux-integrity 1.0 (132900-132999): Linux host integrity, for every
  host.** The account files (passwd, shadow, group, gshadow), sudo, every place a
  scheduled task can live (`/etc/crontab`, anacrontab, `cron.d` to `cron.yearly`, user
  crontabs, at jobs, systemd timers), systemd units, drop-ins, generators and enable links,
  PAM configuration and modules, `ld.so.preload` and `ld.so.conf`, and SSH
  `authorized_keys`, including deletions. Levels follow who wrote the file: an editor, a
  shell or a script is high (12-13), the file's own tool (passwd, useradd, visudo,
  crontab) lower, the package manager or configuration management 3-5, and an unknown
  writer (no whodata on the host) in between. A UID 0 account other than root, a
  `NOPASSWD: ALL` or `!authenticate` sudo rule, and `pam_permit`/`pam_exec
  expose_authtok` are level 14. Lock, temporary and backup files of the account tools,
  package leftovers and identical rewrites are level 2. **Shadow files are never diffed**,
  so no password hash can reach an alert; a test checks every shipped agent group.
  Before this, `/etc/shadow` changes were the same level 7 as any file in `/etc`, and
  `/etc/crontab` or a deleted sudoers file was not covered at all.
- **jt-zimbra 3.4:** the generic host rules 100936-100942 (sudo, cron, systemd, PAM,
  authorized_keys), which fired on every host although they lived in a Zimbra pack, are
  removed; jt-linux-integrity replaces them. Install it together with the update to keep
  that coverage. A site rule that refers to those IDs is reported by `analysisd -t` as a
  warning and dropped.

## v1.16.6 (2026-10-19)

- **jt-alert-digest 1.9: a coloured bar above each Zulip card's title.** A row of squares
  in the level's colour (red 14+, orange 12-13, yellow 10-11, blue below). Zulip has no
  headings or larger text, so the bar is what makes the start of each alert stand out.

## v1.16.5 (2026-10-19)

- **Updating a pack no longer raises a false "scheduled task modified" alert.** The tool
  rewrote the pack's `/etc/cron.d/jt-<pack>` on every update even when nothing in it had
  changed. Only the file's modification time moved, but file integrity monitoring on
  `/etc/cron.d` reported it as a modified scheduled task (jt-zimbra 100940, level 13),
  once per update. An unchanged schedule is now left alone.

## v1.16.4 (2026-10-19)

- **jt-alert-digest 1.8.1: no backslashes in Zulip posts.** Zulip does not honour
  backslash escapes, so a log line showed as `sshd\[4242\]` and a field as `user\_name`.
  Alert text is now made inert without them: asterisks and backticks become look-alike
  characters, and a zero-width space splits link syntax, mentions, LaTeX and
  strike-through. Alert text still cannot mention anyone or hide a link.

## v1.16.3 (2026-10-19)

- **jt-alert-digest 1.8: Zulip posts are cards laid out for a phone.** The title line, then a
  two-column table of the short values: host, address, time, the rule (linked to the
  dashboard), MITRE and short decoded fields such as a source address or an account.
  Zulip never wraps a table cell, so any value wider than a phone's column (about 28
  characters, 20 in code) is put in a quoted block under the table, where it wraps. The
  collapsed log is now wrapped text instead of a code block, which had to be scrolled
  sideways.

## v1.16.2 (2026-10-19)

- **jt-alert-digest 1.7: Zulip posts are laid out in Zulip's own markdown.** A coloured
  mark per level (red 14+, orange 12-13, yellow 10-11), the title in bold, then host,
  address, rule (linked to the dashboard), time and MITRE on one line. Decoded fields are a
  quoted block of bold labels, with paths and hashes as code; the raw log is collapsed in a
  spoiler, or shown as a quote when nothing else was decoded. 1.5 and 1.6 used `_x_` for
  italics, which Zulip shows with the underscores; the code block of fields scrolled
  sideways on long lines. Container image groups are titled by what the images share
  instead of "Container image ...". `--test zulip` includes an invented alert to show the
  layout. Messages also read "1 alert", "1 rule" in the singular.

## v1.16.1 (2026-10-18)

- **Pack schedules name the system `python3`.** The tool wrote whichever interpreter was
  running it into `/etc/cron.d/jt-<pack>`. Run from Wazuh's framework python (for example
  by an update script), that interpreter went into the schedule, and it has no CA
  certificates: the digest's Zulip posts failed certificate verification until the
  schedule was put back. `/usr/bin/python3` is used when it exists; the running
  interpreter only when it does not.
- **jt-alert-digest 1.6.1:** certificate checks load the system CA bundle when the
  interpreter's own store is empty, so the digest also works on Wazuh's framework python.

## v1.16.0 (2026-10-18)

- **New pack jt-container-vuln 1.0 (132800-132899): vulnerabilities inside Docker
  containers.** Wazuh's vulnerability detection only reads the host's own packages, so the
  software inside container images (an SSO server, a web portal) was never checked. Once a
  day, at a random time in a night window, each host saves the images of its running
  containers and scans them with a pinned Trivy image (by digest). Trivy runs with no
  network, no capabilities, a read-only root, resource limits and **no Docker socket**:
  mounting the socket read-only would still let it control the daemon. One alert per image:
  a CVE in CISA's known-exploited catalogue at level 12, a critical CVE at level 10, both
  mailed even with `email_alert_level` 12; fixable high CVEs at level 5 on the first scan.
  The scanner keeps its own state and reports an image again only when it changes: new
  critical or KEV CVEs, a fix released for a reported one, or weekly while a KEV or fixable
  critical CVE remains. Docker unreachable, scanner missing, a vulnerability database older
  than 48 hours, failed image scans and a stale KEV catalogue are level 10 alerts; removing
  or disabling the scanner is caught by file integrity monitoring. Linux kernel header
  packages (1,028 of 1,281 CVEs in one image) are ignored. Installs per host with
  `jt-container-vuln-install.sh` (systemd timer, or cron).
- **jt-alert-digest 1.6:** container image results are listed one line per image instead
  of three samples and "N more", in mail and in Zulip.

## v1.15.1 (2026-10-18)

- **jt-alert-digest 1.5: alerts can also go to Zulip.** Optional, set in the site's
  `jt-alert-digest.conf` (server, bot e-mail, stream, topic, and a key file that must be
  root-owned with mode 600). Zulip gets the same groups, repeat hold and daily summary
  as the mail, as Zulip markdown split under the message limit; alert text cannot
  mention anyone or hide a link. The two channels are independent: either one failing
  neither loses nor repeats the other's messages. A Zulip failure becomes an alert
  (131121-131126): a refused key or a bot that may not post is a level-12 configuration
  problem, an unreachable server is level 10 and level 12 after two hours. `--check`
  tests the login and whether the bot may post to the stream; `--test zulip` posts one
  message. When Zulip is first configured it starts at the end of the alert file rather
  than posting the backlog; delivery to Zulip is at-least-once; `max_per_hour` applies
  to mail only. Without any `zulip_` setting nothing changes.

## v1.15.0 (2026-10-15)

Account security, with mail first.

- **jt-zimbra 3.3: the decoders could be fed.** Zimbra copies the request URL and the
  client's user agent into its log lines, and 3.2 took the first `oip=`, `ua=` or
  `account=` it found. A crafted request could set the source address (and aim the
  opt-in brute-force response at anyone), turn a successful login into a failed one
  for another account, or silence a login entirely. Every regex is now anchored and
  reads the context field by field. Also new: password spraying over SMTP AUTH followed
  by a login from the same address (level 14), second-factor failures, and the
  takeover chain after a first login from a new public address now includes password
  changes, 2FA being switched off, app passwords and recovery-address changes. The web
  client's own whole-mailbox export (`/home/<account>/?fmt=tgz`) is now caught, and a
  failed login is no longer reported twice.
- **jt-zpush 1.3:** mailbox harvesting read from Z-Push's own count of items waiting to
  download (a new device pulling 5,000 or more right after a suspicious login is level
  13); bursts of mail sent through ActiveSync; a new public device right after rejected
  logins (level 12); three new devices for one account in 15 minutes; device removal,
  remote wipe and one account managing another's devices through the webservice.
- **jt-account-guard 1.0 (new):** account security across services. Packs now tag one
  event per login attempt with `jt_auth_success`, `jt_auth_failure` or `jt_auth_lockout`
  (not Wazuh's `authentication_success`, which would raise every night-time login to
  level 9), and this pack correlates them: one public address failing on several
  services and accounts (10/12), a login from an address that was just doing that (13),
  one account failing on several services from several addresses (10), and a login
  elsewhere right after an account or address was locked out (12). jt-ioc now also
  checks these logins against its threat lists. Twelve packs carry the tags (x.y.1).
- **Three packs got in each other's way**, found by installing all of them in one
  manager: the Zimbra proxy decoder took IPv6 lines of every other web server's access
  log, a Zimbra rule for any authorized_keys file overrode jt-proxmox's own, and
  LibreNMS claimed `/api/v1`, which jt-ipam and many other applications use.
- `tools/pack_sandbox.py`: `sandbox_packs` installs the packs a correlation pack needs
  into the same container; FIM cases can carry `tags`.

## v1.14.1 (2026-10-11)

- **Rule packs: a filter bar.** Type part of a name, an id or a description, or a rule
  ID (the pack whose range holds it is shown), and choose all, update available,
  installed or not installed. The status line says how many are shown.
- **Rule packs: tidier actions.** The buttons sit in two equal columns: Details and
  Setup guide on the first row, Update and Remove (or Install) on the second. The
  version headers no longer wrap.
- **The language button lines up with Settings and Logout again.** Its menu arrow had
  become a third row under the label; it now sits next to it.

## v1.14.0 (2026-10-11)

- **The pack list shows both versions.** Next to each pack: the version installed on
  this Wazuh manager and the version this jt-wazuh-mgr ships. A pack with a newer
  version here says "Update available" and the list counts them; the detail view
  names both versions with an Update button. Versions compare by number (3.10 is
  newer than 3.9, 1.2 equals 1.2.0), so a manager that already has a newer version
  is no longer offered a "downgrade update". Files copied in by hand show the version
  they match.
- **Every pack strengthened from primary sources**, and one new pack, **jt-docker**
  (23 packs). Each pack was checked against the vendor's documentation, the
  product's source code for the exact log lines, its security advisories and CVEs
  (including CISA KEV) and MITRE ATT&CK, and every rule has a case and a near miss
  in a throwaway Wazuh manager. Highlights:
  - **jt-alert-digest 1.4:** 1.3 dropped the day's backlog at midnight (the rotated
    file's tail was never read) and stalled for good above 5,000 pending alerts; it
    now follows rotation, reads only complete lines and sends a large backlog in
    parts. Recipients come only from `<global>`. Optional STARTTLS, AUTH and port in
    the site conf file; Windows and vulnerability alerts show their fields; repeats
    within the hour are held and summarised, never dropped; a daily summary; failures
    alert once per state change (131111-131116).
  - **jt-zpush 1.2 (security fix):** a login name could carry its own `from=`, and
    1.1 read that one, so the opt-in firewall response could be steered to block
    any address. Trusted fields are now read from the end of the line. Backend 401s
    that are not wrong passwords no longer count as failures.
  - **jt-ioc 1.5:** a high-confidence list (two independent sources, or a curated
    one) next to the full list; a dead feed, research scanners and non-exit Tor relays
    removed; Suricata flows checked; feeds with commercial restrictions off by default.
    On this site: 11,915 alerts in five days become about 100.
  - **jt-malware-hash 1.6:** Sysmon hash matching (process, image load, driver,
    download, file write, delete), a Windows FIM group, a site IOC list, an allowlist,
    vulnerable drivers, Suricata file hashes, and alerts when the update fails or the
    list goes stale.
  - **jt-portable-detect 3.5:** on Linux a built-in rule took every Python execution
    first, so scripts run from temporary places were never seen; RMM tools by the
    LOLRMM catalogue, renamed tunnel tools, tunnel DNS, WinRAR CVE-2025-8088 /
    CVE-2025-6218, Defender ASR; an AppLocker flood removed.
  - **jt-zimbra 3.2:** SMTP command injection (CVE-2026-73570, CVE-2024-45519),
    administrative changes in audit.log, PAM and sudoers changes, JSP shells outside
    `/public/`; level-0 rules no longer hide a known malware hash in Zimbra paths.
  - **jt-ucs 1.2:** the Samba JSON audit path never matched; now ADIDNS wildcard/WPAD
    records, LDAP and Samba spraying, AdminSDHolder/DCShadow/delegation/GPO changes,
    Kerberoasting, a Zerologon-style burst and secret/CA file changes.
  - **jt-opnsense 1.2:** Suricata alerts graded inside the pack, NAT and filter changes,
    logging tampering, LDAP filter injection (CVE-2026-34578), audit-log forgery
    (GHSA-jjm2-jg4p-3v9q), daily `pkg audit`.
  - **jt-proxmox 1.2:** `/etc/pve` file-integrity noise from about 2,500 alerts a day
    to about one, security files watched, hookscripts and raw QEMU args, second factor,
    password changes, cluster membership, destructive tasks.
  - **jt-keycloak 1.2, jt-pbs 1.2, jt-pmg 1.2, jt-synology 1.2, jt-nextcloud 1.2,
    jt-adguard 1.4, jt-zenarmor 1.6, jt-librenms 1.2, jt-odoo 1.2, jt-jitsi 1.2,
    jt-fail2ban 1.3, jt-ipam 1.2, jt-vc-portal 1.2:** rules that could never fire are
    fixed (unblocked Zenarmor threats, Synology account protection, PMG quarantine
    release before 8.1.7, Jitsi token failures, phpIPAM login failures, Keycloak
    credential removal, PBS failed logins over syslog, Nextcloud 35 WebDAV brute
    force), and each gains the attacks its advisories describe (token replay,
    protected-backup removal, snapshot deletion, BCC rules, exports, module uploads).
  - **jt-docker 1.0 (new):** healthcheck execs (92% of `docker exec` alerts here) drop
    below alerting; shells, secret dumps, downloads, reverse shells, escapes and miners
    inside containers alert; a TCP API without TLS, runc's breakout messages and
    `daemon.json` changes alert; an optional posture check reports privileged
    containers and host mounts once each.
- **Upgrading packs:** jt-alert-digest no longer mails the recipients of `<reports>`
  and sends a daily summary; reload the ruleset on every node. A site that grades
  Suricata with its own rules should retire them when installing jt-opnsense 1.2.
  abuse.ch sources (ThreatFox, Feodo, and MalwareBazaar for jt-malware-hash) are free
  for non-profit use only; check the terms for a company. A response enabled before
  the update keeps its old rule list until it is switched off and on.
- **MITRE ids:** five ids the Wazuh 4.14.7 database does not know (every alert of such
  a rule logs a warning) were replaced; a test now checks every id against that database.
- **Sandbox:** `tools/pack_sandbox.py` now tests file-integrity rules (a case sends a
  syscheck event into the sandbox's analysisd), correlations across hosts (a location
  per event) and log lines that must precede a file change.

## v1.13.1 (2026-10-11)

Every pack is now quiet and useful on a fresh install, with its shipped lists
left empty. A successful login is no longer an alert by itself: an ordinary
account logging in from a private address is recorded at level 2. What still
alerts is a login by the product's built-in administrator, a login from a
public address, a login right after repeated failures, and, where the pack's
own decoder allows it, the first time an account is seen from an address. The
site lists that used to be needed (service accounts, resolvers, domain
controllers) are optional tuning now. Measured on this site's data, for example:

- **jt-synology 1.1:** a storage plugin's polling, 49,000 alerts a day, becomes
  five first-seen alerts in total, without listing the account.
- **jt-proxmox 1.1:** a monitoring account's 20,880 logins a day no longer
  alert; root logins stay visible; a login after six failures for the same
  account is level 12.
- **jt-zimbra 3.1:** mailed alerts from logins and delegated reading go from
  about 2.5 a day to none; a rule that mistook phones changing mobile
  addresses for a stolen account is fixed.
- **jt-ucs 1.1:** domain controllers are recognised by their machine accounts,
  so the DC list is no longer needed; about 4,600 fewer alerts a day.
- **jt-zenarmor 1.5:** resolvers and mail filters are recognised from the DNS
  record itself, so their lookups no longer look like a client beaconing.
  All correlation windows fit what analysisd actually remembers (15 minutes).
- **jt-pmg, jt-keycloak, jt-opnsense, jt-odoo, jt-nextcloud, jt-ipam, jt-pbs,
  jt-adguard, jt-librenms, jt-jitsi, jt-zpush, jt-vc-portal** follow the same
  rules; jt-vc-portal now reads its audit file through its own decoder, which
  also brings the client address and an opt-in active response.
- **jt-portable-detect 3.4.1:** a comment no longer uses a real user name.
- **jt-malware-hash 1.5: it no longer hides built-in alerts.** 1.4 still had four rules
  between a built-in rule and its alert: one silenced VirusTotal's "No positives found",
  one dropped every osquery result that carried a sha256 column, and two took any JSON
  event with a sha256 field. Each lookup is now one rule that matches only a listed hash.
  The updater labels entries with the signature name (1.4 stored the MIME type), never
  lists the hash of empty content, and refuses a list that suddenly triples.
- `tools/pack_sandbox.py` fails an install on any analysisd warning (a warning
  is how analysisd reports a rule it ignores), waits until logtest answers, and
  runs multi-line sequences.

## v1.13.0 (2026-10-11)

- **Active response, offered by a pack and switched on by you.** A pack can now
  describe responses, such as blocking the source of a brute force. Installing
  the pack enables none of them. The pack detail lists each one: what it blocks
  and where, the rules that trigger it, the block time and the risk. Enable
  writes a marked `<active-response>` block into `ossec.conf` on every cluster
  node and checks each node's configuration; if one node rejects it, every node
  is put back. Disable restores the file exactly, and removing the pack takes
  its responses out too. It refuses a rule the manager has not loaded, a
  command a node does not define, a node it cannot read (unless you choose this
  manager only) and a block time outside 60 seconds to 7 days. The page shows
  each node's `white_list` and which managers still need a restart.
- **Fourteen new packs:** jt-proxmox (Proxmox VE and Ceph), jt-pbs (Proxmox
  Backup Server), jt-pmg (Proxmox Mail Gateway), jt-keycloak, jt-ucs
  (Univention Corporate Server and Samba AD), jt-opnsense (the firewall's own
  logins, configuration changes, VPN and CARP), jt-ipam, jt-nextcloud,
  jt-librenms, jt-synology (DSM syslog), jt-odoo, jt-zpush (Z-Push ActiveSync),
  jt-jitsi (Jitsi Meet) and jt-vc-portal. Each has a setup guide and, where
  blocking makes sense, an opt-in active response whose risks are stated.
- **jt-zimbra 3.0.** 2.9 used decoders it did not ship, so on a clean manager
  the whole ruleset refused to load; they are shipped now. The client address
  is the first `oip` entry, not the proxy in front of it. Rules that could never
  fire are fixed (`<action>` is an exact match), Zimbra's own sudo, su and
  postdrop noise is quieted (measured on 41 days: about 104,800 alerts a day
  down to about 1,700), and MTA, amavis/ClamAV and service rules are added.
- **jt-zenarmor 1.4.** One alert per blocked threat instead of three copies of
  it, with the blocked name in the description, and resolvers and mail filters
  told apart from clients (measured: 6,459 alerts in 7.5 days down to 73).
- **jt-adguard 1.2.** A threat lookup whose name contained a word like "error"
  was taken by a generic built-in rule and never graded, and the decoder also
  took AdGuard Home's service log; both fixed. The first lookup of a threat
  domain by a client is graded higher, and the service log's logins are covered.
- **Packs are tested in a throwaway manager.** `tools/pack_sandbox.py` runs a
  pack in a Wazuh manager container against its case file in
  `tests/pack_cases/` (real, sanitised lines and synthesised ones, with near
  misses for every rule that matters). A new test refuses any decoder that is a
  child of the built-in `json` decoder: one such decoder stops field decoding
  for every JSON event on the manager (verified on 4.14.7).

## v1.12.2 (2026-10-10)

- **A site override of a pack rule is no longer a conflict.** `overwrite="yes"`
  is how Wazuh lets a site change the level or wording of a rule defined in
  another file, and it is how a site is expected to tune a pack. Rule ID
  conflict detection counted those overrides as collisions, so installing or
  updating a pack the site had tuned that way was refused. Overrides are now
  left out of the conflicts. The pack detail and the update plan list them
  separately: they stay in effect, because the overriding file loads later.
  Found while recording a manager whose tuning file re-levels a rule of
  jt-zimbra.

## v1.12.1 (2026-10-10)

Found while recording our own manager's hand-copied packs through Install, so
that they can be updated:

- **Installing over a pack's own files made them "originals".** A file already
  in place with exactly the pack's content was backed up as the file the pack
  replaced. A later removal then restored it instead of removing it. Identical
  files, and identical scripts, are now taken as the pack's own.
- **An agent group that already existed recorded nothing,** so the next update
  showed every one of its files as changed on this manager. Files identical to
  the pack's are now recorded as the pack's; anything else still counts as the
  site's.
- **jt-alert-digest 1.3:** the dashboard link at the foot of each message is
  read from `etc/jt-packs/jt-alert-digest.conf` (`dashboard = URL`). Installing
  or updating a pack rewrites its cron entry from the manifest, so a
  `--dashboard` added to that line by hand was lost; the installer never writes
  this file. The setup guide gains that step and now names the cron file the
  installer actually writes, `/etc/cron.d/jt-jt-alert-digest`.

## v1.12.0 (2026-10-10)

- **Update an installed rule pack.** A new release brings a newer catalogue,
  but installed packs stayed at their old version, and the only way forward
  was to remove and install again. That had three faults. Removal refused, and
  with force deleted, the lists a site fills in itself: approved tools, internal
  networks, or the IOC list an updater rewrites every night. An agent group
  that already existed was never touched, so files added to it never reached
  the agents; jt-portable-detect 3.2's channel watchdog was one. And nothing
  said which agent-side step was new. Now the Rule Packs tab offers **Update**
  beside an outdated pack:
  - A **plan** comes first and writes nothing. Each file is judged against what
    the pack wrote when it installed it and what is on disk now, and shown as
    added, updated, removed, replacing a file of the same name, or changed on
    this manager.
  - A file **changed on this manager** (a tuned rule, an edited agent.conf) is
    left as it is, unless the operator ticks the option to replace it. A backup
    is kept when it is replaced.
  - Files the manifest marks as **site data** (`keep`) are never replaced once
    they exist: the approval lists, the Zimbra baseline and networks, and the
    lists the IOC and malware-hash updaters fill.
  - **Agent-group files** the pack added since are put into the existing group,
    and files it changed are updated if nobody edited them.
  - CDB lists are declared or undeclared on every node, the schedule is
    rewritten, and `wazuh-analysisd -t` validates the result. **Any failure
    rolls back** the files, the declarations and the schedule.
  - The **agent-side steps** added since the installed version are listed with
    the result (setup steps can now say `since`), and the result offers to
    reload the ruleset on every node.
- **Removal keeps site data.** A list marked `keep` that the site has changed is
  left in place instead of blocking the removal, and a forced removal no longer
  deletes it. This also applies to packs installed before this release; the
  catalogue says which lists are site data. Removing a pack after an update
  still restores the file it replaced when it was first installed.
- The browser test suite has a 22nd journey for the update. Its mock manager
  now writes cron entries into its scratch tree: before, a journey installing a
  pack with an updater would have written into the real `/etc/cron.d`.

## v1.11.5 (2026-10-09)

**jt-portable-detect 3.4.** Every change was checked with real events on Windows
and Linux hosts.

- **Programs started through WMI raised none of the pack's location rules.**
  The built-in `0800-sysmon_id_1.xml` attaches level 0 rules to every process
  creation with `<if_group>sysmon_event1</if_group>`. The broadest of them,
  92069, matches any process whose parent is WmiPrvSE. These rules are siblings
  of everything under 61603, and when one matched first the event stopped at
  level 0. In testing, four programs started through WMI from Temp-like places
  raised nothing. Starting a dropped program through WMI is a common way to run
  something on another host. Every process-creation rule in the pack now also
  hangs off 92069, 92025, 92028 and 92042, and a test fails if a new one does
  not.
- **New: a program run from a folder of its own at the root of C: or D:**
  (`C:\Tools\`) is level 3 (906177). Level 3 only, because `C:\Python312`,
  `C:\msys64` and `C:\tools` have the same shape. A remote-access or tunnelling
  tool run from there still rises to level 12. **A program run from the Recycle
  Bin** is level 10 (906178).
- **Sysmon fragment:** process-creation filters for those places and for the
  user-writable folders inside `C:\Windows` (906174). With an include-mode
  configuration, 906174 could not see anything before. Merge the fragment
  again on hosts that already have an earlier one.
- **auditd file:** watches `/var/crash`, which is world-writable on Ubuntu and
  Debian, and `/run/user`, the per-login tmpfs mounted without noexec. A session
  mounted after the rules were loaded is covered. `/dev/mqueue` and `/run/lock`
  need no watch, because both are mounted noexec. Copy the file again on hosts
  that already have it.

## v1.11.4 (2026-10-09)

**jt-portable-detect 3.3**, tuned from four days of production alerts. Every
change below was checked with a real event on a host, or with wazuh-logtest for
the audit case, together with a near miss that must still alert.

- **The built-in rule 92213 raised 137 level 15 alerts in four days.** Level 15
  is the highest level Wazuh has. Three ordinary writers accounted for about
  fifty of them, and each now has its own rule:
  - git checking out a repository into Temp is level 3 (906127). Running
    anything from that checkout is still caught by 906102.
  - A script or executable uploaded over SSH into Temp is level 10 (906128),
    the same level as 906181.
  - PowerShell Add-Type running as SYSTEM compiles into `C:\Windows\SystemTemp`.
    It is now level 6 (906129), the same as for a user.
- **906126 (Add-Type) missed current .NET Framework**, which compiles in a
  subdirectory of the same name (`Temp\1sqktor0\1sqktor0.dll`). Those compiles
  stayed at level 15. 906125 (NSIS) now matches NSIS's exact temporary
  directory: `ns`, a letter, then one to four hex digits.
- **906168 (Defender update staging) missed three current shapes**, which caused
  five level 10s in a week: `C:\Windows\SystemTemp`, a GUID followed directly
  by `MpCommU`, and the `mpam-*` update packages. The rule now also requires
  System integrity. `C:\Windows\Temp` is writable by ordinary users, so a file
  with the right name there used to be enough to be silenced.
- **New: running a program from a user-writable folder inside `C:\Windows`** is
  level 12 (906174). This covers Tasks, tracing, `spool\drivers\color` and the
  rest of the published AppLocker-bypass list. The approval list does not lower
  it.
- **Linux:** execution from a build or test tool's own temporary directory is
  now level 3 (906237). It uses the same directory list as 906234. One host's
  test suite had produced all 96 of 906211's level 12s in four days. The `pip`
  and `wheel` entry points of a Python virtual environment created in a
  temporary directory are now level 3 when they are a few hundred bytes
  (906238). A real program under those names stays at level 10.

## v1.11.3 (2026-10-08)

- **"Connection Lost" right after opening the Wazuh dashboard.** Chrome and
  Edge keep "proceed anyway" for a self-signed certificate per host, not per
  port, and drop it as soon as they see a valid certificate on that host
  (Chromium `content/browser/ssl/ssl_manager.cc`). With the dashboard on the
  same manager, signed by a CA the browser trusts, opening it cancelled the
  exception this tool depended on. From then on every request failed in the
  TLS handshake and the page showed *Connection Lost*. The tool's log stayed
  empty, because no request arrived. `--ssl-auto` now serves the dashboard's
  own certificate when the dashboard runs on the same host. It reads the path
  from `opensearch_dashboards.yml`, since the file names differ between Wazuh
  versions, and checks that the certificate and key load. Otherwise it
  generates a self-signed certificate as before. Explicit `--ssl-cert` /
  `--ssl-key` still take precedence.
- **Security: the session cookie was not marked Secure under `--ssl-auto`.**
  Secure depended on `WEB_SSL_CERT` being set in the environment, so the
  documented way to run served HTTPS with a cookie that the browser would also
  send over plain HTTP. That cookie carries the Wazuh API token, signed but not
  encrypted, and a browser sends it to every port of the host. Whenever HTTPS
  is on, the cookie is now Secure and named `__Host-jtwm_session`, so nothing
  else on the host can set or widen it. Over HTTP it is `jtwm_session`, no
  longer Flask's shared default `session`. Everyone logs in again once after
  the upgrade.
- Generated certificates now name the host in subjectAltName. Browsers ignore
  the CN, so the earlier ones failed the name check even after being accepted.
  An existing generated certificate without one is replaced at startup. The key
  is written with mode 0600.
- Docs: a troubleshooting entry for this symptom in three languages. The
  README now recommends logging in with an API user of the tool's own rather
  than the dashboard's `wazuh-wui`. SECURITY no longer claims the token is kept
  server-side.

## v1.11.2 (2026-10-07)

- **jt-portable-detect 3.2: Windows event channels that stop without a word.**
  The Wazuh agent subscribes to each event channel once, when it starts, and
  never again. Microsoft Defender deletes and re-creates its channel with
  `wevtutil` every time its engine starts: at boot, seconds after the agent, and
  at every platform update. From then on the agent has either logged
  `Could not EvtSubscribe() ... returned (15007)` or holds a subscription that
  delivers nothing, and the manager shows no error. On two Windows hosts,
  Defender events had stopped reaching the manager for more than two weeks
  while each host kept writing about 60 a day locally. The pack now ships
  `agent/jt-channel-watchdog.ps1`, a scheduled task that runs at startup and
  every 15 minutes. When Defender or Sysmon started after the agent, it
  restarts the agent and reports the restart as rule 906190 (906191 if the
  restart failed). Sysmon re-creates its channel the same way when it is
  upgraded. The deployment guide has the commands. The task runs a local copy
  of the script, not the file in the agent's shared directory, because the
  manager can replace that file. An upstream report of the same silent stop
  (wazuh/wazuh-agent#11) was closed as not planned.
- Tests: shipped PowerShell scripts must be ASCII. Windows PowerShell 5.1 reads
  a script without a byte-order mark in the system code page, so a non-ASCII
  character would decode differently on Chinese and English Windows.

## v1.11.1 (2026-10-06)

- **jt-ioc 1.4**: 906032 (a Windows process connecting out to a listed address,
  level 13) now requires TCP. Its first night produced seven alerts, all from a
  Taiwanese earthquake early-warning client exchanging UDP with peers on home
  connections that the feeds had listed. UDP to a listed address is recorded by
  906036 at level 6.
- **jt-portable-detect 3.1**: two more fixed shapes under the built-in rule 92213
  (level 15). An NSIS installer unpacking its plug-ins into `Temp\nsXXXX.tmp`
  is level 3 (906125); PowerShell Add-Type compiling an eight-character DLL into
  Temp is level 6 (906126), visible but not mailed, since malicious PowerShell
  uses Add-Type too.
- **jt-zimbra 2.9**: 100940 and 100941 (a cron entry or systemd unit changed,
  level 13) no longer alert on a deletion. About half of their level 13s were
  deletions; the built-in rule 553 still records them at level 7.

## v1.11.0 (2026-10-06)

- **jt-ioc 1.3: threat intelligence now checks the events where it matters.**
  Every rule hung off built-in rule 1, the generic syslog template, so only
  events that happened to pass through it were compared with the list: sshd
  and Windows events never were. In practice the pack matched one thing, web
  requests by remote_addr, and that produced 29,845 level 12 alerts in a week
  on one reverse proxy — 98.5 per cent of every logged public address, nearly
  all scanners getting a 404, because the list's 261,000 addresses are mostly
  whole scanner ranges. Now:
  - a **successful login** from a listed address is level 14 (906050/906051,
    attached to every `authentication_success` rule);
  - a **Windows process connecting out** to a listed address is level 13 (906032,
    attached to Sysmon event 3; its old version named fields that do not exist);
  - a web request from a listed address that was **refused** is level 5 and does
    not mail (906040); static content is level 6 (906041); thirty refusals from
    one address in ten minutes raise 906043 at level 10; dynamic content served
    to a listed address stays level 12.
  Verified with wazuh-logtest, nine cases including the near misses.

- **Network entries in the list can finally match.** `address_match_key` looks an
  address up whole and then at its octet-boundary prefixes (`203.0.113.`); it
  never looks up a CIDR key, so the 1,276 networks the list held were dead. The
  updater now expands each one to the keys Wazuh does look up. Verified live: an
  address present only through the prefix `106.12.` matches.

- **The lists are recompiled when they change.** Both updaters (jt-ioc, jt-malware-
  hash) now reload the ruleset after writing, which recompiles the CDB; before,
  the compiled list lagged the text by most of a day. A cluster worker receives
  the list but is not reloaded by the master, so the IOC updater gains a
  `--reload-if-stale` mode for workers: it reloads once when any list's text has
  changed since its last reload. (Comparing text with `.cdb` does not work: the
  cluster copies the compiled file too, and an undeclared list is never compiled,
  which would reload every five minutes.)

- Group-attached rules live in `zz-906050-jason_tools_ioc_late.xml`: `<if_group>`
  only attaches to rules already loaded, and `01-906000-...` sorts before the
  built-in Windows files ("Group 'sysmon_event3' was not found ... will be
  ignored"). A new test requires any pack file using `<if_group>` to load after
  the built-in ruleset, unless the group comes from the pack's own earlier rules.

- Cloudflare's edge ranges are never listed: a request through the CDN carries
  the edge's address in the proxy field, and a feed listing an edge flagged every
  visitor behind it.

## v1.10.2 (2026-10-05)

- **Long values in the alert digest wrap inside the card.** A Suricata alert's
  only field was its whole EVE JSON line, and with the table's automatic layout
  an unbroken token widens the column past the card: `word-break` in a cell is
  ignored there. The field table now uses a fixed layout, so any value wraps.
- **IDS alerts are summarised instead of dumped**: signature, source and
  destination with ports and protocol, action and category, and the interface.
  jt-alert-digest 1.2.

## v1.10.1 (2026-10-05)

- **The alert digest says which host each group is about.** The agent name sat
  in small grey capitals inside the level line, with no address, and a reader
  could not tell which machine a message concerned. Each group now carries a
  Host line with the agent name set apart, its address and its agent ID, and
  the summary at the top lists the hosts by name. jt-alert-digest 1.1.

- **jt-zimbra 2.8: 100807 and 100809 no longer alert on a deletion.** They ask
  whether attacker tooling appeared in a temporary directory, and a file going
  away is not that. Measured: a test script deleting its own scratch files at
  the end produced two level 12 messages. The deletion is still recorded by the
  built-in rule 553 at level 7.

- **The test suite no longer writes into /etc/cron.d.** The pack installer's
  cron directory was fixed inside the application, so every run of the suite
  wrote a real root cron entry on the machine running it and removed it a
  second later — which that machine's own file integrity monitoring reported,
  correctly, as level 13 persistence. The directory is now a module setting the
  tests point at a scratch directory, and a test asserts the host's
  `/etc/cron.d` is left alone.

## v1.10.0 (2026-10-05)

- **The installer no longer pip-installs into the system Python.** On Ubuntu
  24.04 and Debian 12, `pip install` into the system is refused outright
  (PEP 668), so the one-line installer stopped halfway there. Where it did
  work, it put Flask under `/usr/local/lib/python3.10`, which Python 3.12 does
  not read: upgrading the OS from 22.04 to 24.04 left the service unable to
  start, and only after the next reboot, because the running process still had
  the old interpreter. Dependencies now go into `/opt/jt-wazuh-mgr/vendor` with
  `pip --target`, built in a fresh directory and swapped in only once it
  imports, and the program puts that directory on its own path. Verified that
  packages built for 3.10 still load under 3.12, each falling back to its pure
  Python code.

- **Two syntax highlighters in the interface had never worked.** Their regular
  expressions sat in a normal (not raw) Python string, so `\b` reached the
  browser as a backspace rather than a word boundary, and `\\[^u]` as a literal
  bracket. The JSON viewer never coloured `true`, `false` or `null`, and the log
  viewer never coloured addresses. Python 3.12 also warns about the other
  escapes in those lines and a later release makes them errors, which would
  have stopped the service from starting. A test now compiles every source file
  with warnings as errors, and another checks that the page contains no
  backspace characters.

- **The language button is a menu.** It used to step to the next language on
  each click, so reaching your own meant passing through one you might not
  read. It now lists English, 繁體中文 and 日本語, each under its own name.

- **Rule packs carry a setup guide.** Several packs depend on configuration the
  manager cannot apply: Sysmon filters, auditd, assigning agents to a group,
  syslog forwarding from a firewall. Each step now says where it happens,
  whether it is required, the commands to run, how to check it worked, and
  shows the agent-side file it needs, to read in place or download. The pack
  detail is set at a size meant to be read, and the long notes are shorter.

- **A pack whose files were copied in by hand is recognised.** Our own manager
  ran all eight packs, installed before the tool kept install records; the
  catalogue reported none installed and listed each pack's own rule IDs as
  conflicts with itself. A pack's own files are no longer conflicts, and a
  pack whose files are in place without a record is shown as installed but
  untracked; installing it records it.

- **jt-portable-detect 3.0. Rule 906200 silenced built-in file integrity alerts
  for a month.** It was a level 1, no_log child of the built-in rules 550, 553
  and 554, matching any path under `/tmp`, `/home`, `/root` and a few more, and
  its comment said level 1 rather than 0 kept it from hiding anything. That
  holds for correlation and not for alerting: Wazuh reports the deepest rule
  that matched, so every event none of its children claimed ended at level 1
  and was never written. Measured thirty days after it shipped, no built-in
  file integrity alert had been written for any of those paths on any agent; a
  change to `/root/.ssh/known_hosts` on a production host was in the agent's
  database and in no alert. The rule is retired, every Linux rule now carries
  its own path condition, and noise that came from monitoring a path is ignored
  on the agent, which also keeps it out of the size-capped database.

- Also in 3.0, on Linux: 906204 (3,006 alerts in thirty days, all wrong) asks
  for an added file with the execute bit in a home directory; 906230 and 906231
  read the staged script's path rather than the interpreter's, so they can
  finally match a scriptlet; 906213 no longer competes with 906211 for the same
  record; Playwright's and Puppeteer's browsers and self-updating CLIs running
  from their own versioned directories are recorded at level 3 (971 level 10
  alerts and 181 level 12 correlations in thirty days, all of them these); and
  debconf's configuration scripts in `/tmp` are level 3 too.

- On Windows: running a program directly from inside an archive; programs run
  from a folder of one's own in the profile, from OneDrive's redirected
  Desktop, Documents and Downloads, and from `C:\Windows\SystemTemp`;
  executables written into a download location by anything other than
  PowerShell — sftp, SMB, a copy from USB, the delivery path actually used in
  our estate, and silent until now; portable remote-access tools (recognised by
  the product name inside the file) and tunnelling tools run from those
  places, at level 12; and, with Sysmon 15, executable content saved under a
  name that is not an executable's. The download-mark rules matched the wrong
  one of the two events Sysmon writes, so 906122 could never fire; they now
  read the `Zone.Identifier` record. AppLocker events are collected by the
  pack's group, and rules 906110 and 906111 had never seen one.

- Rule 906167 corrects the built-in rule 92213, whose extension match has no
  end anchor: `.json` counts as `.js`. 82 per cent of its level 15 alerts over
  thirty days were not executables.

- **jt-malware-hash 1.3.** Its level 1 "base" rules matched almost every event
  of their kind and could silence the built-in detections beside them, the
  same mistake as 906200. The file integrity lookup read a field name that does
  not exist on the rule side, so it had never run; it now hangs directly off
  the built-in rules. The Sysmon lookups are removed: two hung off the wrong
  events, and Sysmon prints its hashes as one combined string that a CDB lookup
  cannot match. jt-portable-detect no longer depends on a rule in this pack;
  update both together.

- **jt-zimbra 2.7: rule 100808 can finally fire.** It reports a stock Zimbra
  file whose contents were rewritten, at level 13, and it never had: its sibling
  100800 claimed every event in the web directories first, and 100800's child
  100801 settled every stock-file change at level 0. 100801 now takes only
  changes that leave the contents alone; 100808, now a child of 100800, takes
  the rest, in `lib/ext` as well. Verified with a real file-integrity event: a
  permission change is silent, a content change raises 100808. Every Zimbra
  upgrade rewrites stock files, so expect a batch of these afterwards and
  regenerate the baseline.

- syscheck `<ignore type="sregex">` takes OS_Match, whose only special
  characters are `^ $ | !`. Patterns in the packs' agent configuration that
  used brackets, parentheses or backslashes looked for those characters
  literally. They are rewritten, and a test keeps them that way.

- Tested with Wazuh 4.14.8: its API is identical to 4.14.7's, operation for
  operation, and none of the packs' rule IDs collide with the 4,515 rules it
  ships. The browser tests now run against a mocked 4.14.8 and cover the
  language menu and the setup guide (21 journeys).

- preflight's documented-count check read "check 1, 2 and 12" as a claim that
  there are 12 checks. Item numbers are no longer counted.

## v1.9.0 (2026-09-16)

- **New pack: jt-alert-digest.** The mail channel on a Wazuh manager usually
  already exists and already works. What stops it being useful is the format:
  `wazuh-maild` sends the raw `full_log` followed by every decoded field printed
  a second time, and concatenates an hour's alerts into one message. Measured on
  a live manager, one message ran to seventeen notifications and several thousand
  lines, and the single genuine detection in it sat underneath fourteen alerts
  from a build host. The pack groups alerts that share a rule and an agent,
  prints the few fields that identify what happened, and sends one message per
  run; the same seventeen notifications become about forty lines.

- It has no configuration of its own. `smtp_server`, `email_from`, `email_to`
  and `email_alert_level` are read from the manager's `ossec.conf`, where they
  are already set for `wazuh-maild`, so the two cannot drift apart.

- The message is HTML with a plain text alternative. That is not decoration: the
  first version aligned its fields with spaces, every mail client rewrapped the
  long lines and destroyed the alignment, and it was no easier to read than what
  it replaced. The subject line is held to plain ASCII for the same class of
  reason — one non-ASCII character turns it into a MIME encoded word, which some
  clients show to the reader verbatim.

- Rule 131100 exists because a notifier cannot announce its own failure by mail.
  Failures are written into the manager's event queue instead, which puts them in
  the console where someone is already looking.

- **jt-zimbra 2.6 carries a fix that has been live on our own manager since
  v1.7.2 but was never brought back into the pack.** Rule 100807 was one rule
  covering every extension from `jsp` to `elf`, and it did not look at the file
  mode; over fifteen days on a development host it produced 6,133 alerts at level
  12, of which 5,538 were `.py` files, most of them source code with no execute
  bit that could never have been run. It is now split by whether the extension
  needs that bit: 100807 keeps the web application artefacts, which a container
  loads regardless of mode, and 100809 takes the scripts and binaries and
  requires the execute bit. Verified: a `.py` at 0755 matches 100809, the same
  file at 0644 is silent.

- **Build and test toolchain scratch directories are excluded**, by rule 906234
  in jt-portable-detect and rule 100810 in jt-zimbra. Measured on a shared build
  host, one day produced 399 alerts at level 12 from that machine alone, 91 per
  cent of every alert at level 12 or above across the estate, burying the 36
  genuine detections — a scanner probing a reverse proxy for exposed
  configuration files — underneath them.

- Be clear about what that rule cannot do. That host had 116 such directories
  holding 131,953 files, with names chosen by whoever wrote each CI script, so a
  list of prefixes will never keep up. The rule covers the toolchain conventions
  that are stable across sites; site paths belong in the reserved 906225-906229
  range. On a build host the better fix is upstream of the rules entirely: an
  excluded path costs no alert but still costs a file integrity entry, and that
  database has a global limit.

- **A twenty-first pre-release check.** The build scratch pattern is duplicated
  in two packs, because packs install independently and neither can rely on the
  other's rules being present. The duplication is acceptable; the duplication
  drifting apart silently is not, so preflight now fails if the copies differ.

## v1.8.0 (2026-09-14)

- **Japanese, throughout.** The interface, both READMEs' worth of documentation,
  the security policy, the test plan, the whole changelog, the project pages and
  the troubleshooting pages are now available in 日本語 alongside English and
  繁體中文. The installer picks the troubleshooting page by the machine's
  language, so a Japanese-language system is linked to the Japanese page.

- The interface translates 629 strings and 111 interpolated patterns per
  language. The engine turned out to need almost no change — `I18N[lang]` was
  already keyed by language — so what changed is the toggle, which now cycles
  EN → 中文 → 日本語 and shows the language it will switch to.

- **Seven translation patterns could never have matched anything.** Reading the
  block line by line to translate it showed seven regex literals written with a
  doubled backslash: `\\d` in a JavaScript regex matches a backslash followed by
  the letter d, not a digit. They had been dead since they were written, in the
  rule-pack and ruleset-reload area. Nothing catches this — the file parses, the
  entry loads, and the string simply stays in English. A test does now.

- **Two new tests and two new pre-release checks, all of which failed first
  time.** The languages must translate the same set of keys, or a missing key
  shows through as English in the middle of a translated page. Documents must
  link to every translation of themselves, found by looking at what exists rather
  than from a list someone has to extend.

- **What the new checks found, beyond the seven dead patterns.** The old product
  name survived in `SECURITY.md` and in both changelog headers, a fortnight after
  the rename, because the name check named five files rather than looking at
  everything published; it now looks at everything. `SECURITY.md` still declared
  1.4.x as the supported version. The project pages claimed 163 tests, 62 browser
  checks, seventeen journeys and sixteen mechanical checks — all four figures
  three or more releases out of date. The test plan's own numbered list of those
  checks stopped at eleven.

## v1.7.5 (2026-09-14)

- **A searchable troubleshooting page for installs and upgrades, and an
  installer that points at it.** The script runs under `set -e`, so the first
  command that fails ends the run — often after its own error has scrolled past.
  What a person saw was a prompt and no explanation.

- The installer now traps that failure, prints the line number and exit code,
  and gives the address of the page covering it. It also notices the case it
  could not before: `systemctl start` returns success as soon as the unit is
  launched, so a service that starts and immediately dies was reported as a
  finished install. It now waits, checks, and shows the last fifteen log lines.

- **The link is chosen by the machine's language.** A Chinese-language system
  gets the Chinese page, everything else gets English. Because
  `curl ... | sudo bash` usually resets the environment, the locale is read from
  the shell variables first and from `/etc/locale.conf` or `/etc/default/locale`
  second — the latter is what survives sudo.

- The page answers what the installer actually does and where it actually
  breaks: `externally-managed-environment` on Debian 12 and Ubuntu 23.04 and
  later, `pip` missing or unable to reach PyPI, downloads blocked on an isolated
  manager, the service failing to start, upgrades that appear to change nothing,
  and a full offline install and upgrade procedure. It has a contents list, a
  search box that reads whole answers rather than just headings — people paste
  the error text they were given — and a link to the other language.

- Two answers document behaviour rather than a fault, because knowing is the
  fix: `config.yaml` is never overwritten, and the service unit is rewritten on
  every run, so a customised unit belongs in a systemd drop-in that upgrades
  cannot touch.

## v1.7.4 (2026-09-09)

- **The pack's own file monitoring was breaking the file integrity monitoring
  around it, and that turned out to matter more than the alerts it produced.**
  Measured on a build host: `/tmp` held 104,019 files, against Wazuh's default
  limit of 100,000 for the whole FIM database. The agent log filled with
  "Reached maximum files limit monitored" and "Real-time inotify kernel queue is
  full. Some events may be lost." The consequence is not noise — `/etc`, `/bin`,
  `/usr/bin` and `/root/.ssh` stop being monitored reliably, and nothing says so
  except those two warnings.

  The agent configuration now limits recursion to depth 2 under the temporary
  directories: 104,019 files becomes 2,021, and the shape the pack looks for —
  an installer unpacking to `/tmp/<something>/setup` — still sits at depth 2.
  Everything that produced false alerts on that host was at depth 3 or deeper.

- **A file syscheck could not hash is no longer treated as an executable.**
  The same host produced 3,755 alerts at level 10 in five days, 2,791 of them in
  one day, and 3,496 of them — 93 per cent — shared one shape: mode `rwxrwxrwx`,
  a non-zero size, and the SHA-256 of no content at all. That is a symlink. A
  symlink's mode is always 0777, so every one of them looks executable to a rule
  that reads the mode, and pytest alone contributed 1,957 by rewriting its
  `pytest-current` links on each run.

  This is the `/dev/shm` lesson from a different direction: the first time the
  mode bit was real and meant nothing, this time it belongs to a link rather
  than to a file. The hash is the honest test — a program has content, and Wazuh
  could hash it.

- Also excluded: git hook samples, which every repository ships at mode 0755 and
  which contributed 194 alerts, and asset file types (colour profiles, fonts,
  web assets) added to the existing non-executable extension list.

- The trade-off is stated in the rule, as it is for `/dev/shm`: a symlink in a
  temporary directory pointing at a payload kept outside every monitored path
  lands in this exclusion. Execution is still caught by rule 906211, which
  auditd backs with evidence a file mode cannot fake.

## v1.7.3 (2026-09-08)

- **The Linux execution rules have data for the first time, and a claim made in
  v1.7.1 turned out to be wrong.** Both came from the same exercise: putting the
  pack's audit rules on a host that had auditd, and then watching a real event
  go through.

- **What was actually missing was one file.** The two hosts in the pack's agent
  group could not produce execution events — one has been disconnected since
  February, the other has no audit daemon — while the two hosts that do run
  auditd were not in that group. They did not need to be: their existing group
  already ships `/var/log/audit/audit.log`, and the manager rules key on the
  audit key, not on group membership. Installing the pack's rules file into
  `/etc/audit/rules.d/` was the whole remedy, and rule 906211 fired at level 12
  on the next execution from `/tmp`.

- **Correction to v1.7.1.** That release recorded that `audit.exe` and
  `audit.execve.*` can never appear in the same event, and rewrote a rule around
  it. The real event disproves it: one alert carried `exe`, `key` and `uid` from
  the SYSCALL record, `execve.a0` and `a1` from the EXECVE record, and
  `file.name`, `file.inode` and `file.mode` from the PATH record. Wazuh
  assembles them. The mistake was the method — `wazuh-logtest` replays a single
  line, so it can only ever show one record's fields, and no conclusion about
  which fields co-occur can be drawn from it. The rule itself still works and is
  unchanged; only its stated reasoning was wrong.

- **Execution alerts now name the file, not the interpreter.** A watch on
  `/tmp -p x` fires on the path, but `audit.exe` holds the image that ran: a
  script with a shebang reports `/usr/bin/dash`, so the alert said a shell had
  executed from a temporary filesystem and told the reader nothing.
  `audit.file.name` is the file that matched. Both are in the alert now, file
  first — verified on a live agent, where the same probe went from
  `- /usr/bin/dash uid: 0` to
  `- /tmp/jt-portable-probe2.sh via /usr/bin/dash uid: 0`.

## v1.7.2 (2026-09-08)

- **Three sources of false alerts, each measured against 47 days of production
  data rather than guessed at.** Reviewing what the pack had actually produced
  turned out to be more valuable than the coverage added in v1.7.1, which the
  same review showed would fire almost never in that estate.

- **Windows: WinGet and DISM were alerting at level 10.** Of 37 alerts for
  execution from the user Temp directory, four were WinGet staging packages it
  was installing and three were `DismHost.exe`, a Windows servicing component.
  A level 10 rule that is wrong about Microsoft's own tooling teaches people
  that level 10 means nothing — the lesson this pack already recorded for its
  file rules, reappearing on the execution side. Both exclusions match the path
  shape those tools generate, never a filename: a binary named `DismHost.exe`
  outside a servicing GUID directory still alerts.

- **The inventory reported package manager caches as unsigned executables.**
  A quarter of that rule's volume — 53 of 221 alerts — was `uv`: bundled CPython
  interpreters and unpacked wheel caches, unsigned because Python distributions
  are, not because someone brought a tool in. The pack already excluded exactly
  these paths, but only under the file integrity rules; the inventory rule was
  never added to that exclusion. The same shape of mistake as the Linux
  execution rules in v1.7.1, which had no exclusions while the file rules had
  four: an exclusion that exists but is not attached to every parent that
  produces the false alert.

- Verified on a live 4.14.7 manager. The inventory exclusion was confirmed with
  `wazuh-logtest`, including that Ventoy — a genuine portable tool in the same
  directory tree — still reports, and that a hash-versus-signature mismatch
  still reports at level 12. The Windows patterns were checked against the exact
  paths taken from production alerts.

- Worth recording: a child rule keeps working when its parent is replaced by an
  `overwrite="yes"` rule in a later-loading file. This estate downgrades the
  inventory rule that way, and the new exclusion attaches to the replacement
  correctly. Confirmed by test, not assumed.

## v1.7.1 (2026-09-08)

- **Portable-executable detection now asks whether a program ran, not only
  where a file sits.** Six changes to the pack, each of them fixing something
  that was measurably wrong rather than adding coverage for its own sake.

- **Windows: five paths a portable program runs from were not being seen.**
  The rule for user directories listed `Public` as its third path segment,
  which describes `C:\Users\<user>\Public\` — not a directory Windows has.
  The real shared folder, `C:\Users\Public\`, sits one segment higher and was
  therefore missed entirely; the branch had been matching nothing since it was
  written. Also added: the user profile root, the system Temp directory,
  ProgramData, and execution straight from a network share. That last one
  matters most — every rule in the section began `^[A-Z]:`, so a UNC path had
  no rule that could match it, and running a tool from a share is one of the
  ordinary ways a portable program arrives.

- **Windows: a new rule reads how the program was launched.** A file sitting in
  Downloads says nothing about use; a process whose parent is `explorer.exe`
  was double-clicked by a person. That is the question this pack exists to
  answer, and until now nothing asked it.

- **Linux: the execution rules had no exclusions at all**, while the
  file-based rules had four. Ansible stages every module it runs into a
  temporary directory and executes it there, so one playbook run produced one
  level 10 alert per task; Salt, Chef, Puppet, cloud-init and RPM post-install
  scriptlets have the same shape. Two exclusions now cover them, matched on the
  staging paths those tools generate rather than on a process name an attacker
  would choose. `/dev/shm` is deliberately left out: no configuration manager
  stages work there.

- **Linux: scripts run through an interpreter were invisible.** A `-p x` audit
  watch fires on execute access to a file, so `bash /tmp/tool.sh` never
  triggered it — the program executed is `/bin/bash`, and the script is only
  read. A large share of portable tooling is a script. The new rule reads the
  interpreter's arguments instead of its path.

- **A correlation rule that could never fire has been corrected.** The repeat-
  execution rule carried `same_source_ip`, which requires a field auditd events
  do not have: these are local process executions with no network peer. Wazuh's
  own two auditd rule files use that condition zero times, and this pack's
  Windows equivalents do not use it either.

- Verified on a live 4.14.7 manager. `wazuh-analysisd -t` loads the ruleset
  cleanly; `wazuh-logtest` confirms the Linux rules scenario by scenario,
  including the cases that must *not* match. The Windows patterns were checked
  against real field values taken from production, which carry two backslashes
  per separator.

- Recorded while doing this, because it cost a rewrite: `audit.exe` and
  `audit.execve.*` never appear in the same event. auditd emits a SYSCALL
  record and an EXECVE record per execution, Wazuh decodes them as two
  independent events, and nothing joins them — so a rule naming a field from
  each loads without complaint and never fires.

## v1.7.0 (2026-09-05)

- **The tool now works against Wazuh 4.x and 5.x, and decides which by asking.**
  The server version is read once when the connection is made — over
  `/cluster/nodes`, falling back to `/cluster/local/info` and then to
  `/manager/info`, which is 4.x only and therefore cannot be the one tried
  first — and turned into a table of features the routes consult.

  This is not a 4-versus-5 switch. Each feature carries the version it was
  added in or removed in, so a future release means adding a bound rather than
  hunting for scattered checks.

- **Why it was needed.** Wazuh 5.0-beta5 removes 21 of the 49 API endpoints this
  tool calls. Checked against the published spec: 150 endpoints become 73, and
  `/rules`, `/decoders`, `/lists`, `/logtest`, every `/manager/*` route,
  `/syscollector/*` and `/active-response` are all gone. In the source tree
  `etc/rules` no longer exists, `analysisd` is replaced by an engine whose
  ruleset is YAML rather than XML, and CDB lists become a key-value database.

- **What a 5.x server sees.** The rules, rule packs and inventory tabs are
  hidden, because everything behind them was removed; the agent, group, node,
  user, statistics and log tabs stay. A route whose feature is gone answers 501
  naming the server version and what is missing, rather than passing on a 404
  from an endpoint that no longer exists — which would read as a bug in this
  tool rather than a difference between server versions.

- **An unreadable version enables everything.** A tool that quietly disables
  features because it could not parse a string is harder to diagnose than one
  that tries and reports the real error. Sessions created before this release
  keep working for the same reason.

- Verified against a live 4.14.7 manager: detected `4.14.7`, eleven features
  available and one — a 5.x-only endpoint — correctly not. The 5.x behaviour is
  covered by a second mock server in the browser journeys, which is the only way
  to exercise it without a 5.x server to point at.

- 178 tests and 81 browser checks across 19 journeys, twelve of the tests
  covering the version layer, including one derived from the application's own
  route map so a route added later cannot quietly skip the guard.

## v1.6.21 (2026-09-04)

- **The /dev/shm change is now verified end to end, on the live engine.**
  Temporarily monitoring `/dev/shm` on a manager and creating two files settled
  it: `jt_probe_kdevtmpfsi` raised rule 906203 at level 6, and
  `jt_probe_mailbox_0_shm` raised nothing at all, suppressed by 906224 as
  intended. The configuration was reverted afterwards.

  This mattered because the rule could not be checked any other way.
  `wazuh-logtest` replays log lines through decoders; a file integrity event is
  produced inside the manager and never passes through one, so it decodes as
  generic JSON and reaches no rule. Waiting for the real events to recur would
  not have proved anything either — see below.

- **A correction to the v1.6.20 note.** It described 53 false alerts "over a
  week", which reads as a steady drip. They arrived in a single four-hour burst
  on one host, with nothing in the seven days either side. The fix is unchanged
  and the reasoning is stronger without the volume argument: every one of the 53
  was wrong, and file integrity monitoring structurally cannot tell an ELF from
  a shared memory segment, whatever the rate. The burst shape is what an
  application restart looks like, so it recurs.

- **The READMEs no longer carry release notes.** The English one had a "What's
  New" section listing 1.6.1 while the badge above it said 1.6.19 — a second
  place to record releases is a second place to forget. A pre-release check now
  fails if such a section comes back. The changelog is the one place, and the
  READMEs link to it.

## v1.6.20 (2026-09-04)

- **The Linux side of portable-executable detection had a level 12 rule that was
  wrong every time it fired.** Rule 906203 alerted on any file with the execute
  bit appearing under `/dev/shm`. On a live estate it produced 53 alerts in a
  single four-hour burst on one host and nothing in the seven days either side.
  Every one of the 53 was a POSIX shared memory object — segments, mutexes and
  event objects that a mail application creates at mode 0777, which is normal
  for `shm_open()`. The burst shape matters: this is what a host looks like when
  an application restarts, or when file integrity monitoring first sees the
  directory, so it recurs rather than being a one-off.

  The rule was right about the mode and wrong about what it meant. File
  integrity monitoring reports a path, a mode, a size and hashes; it never sees
  the file's magic bytes, so it cannot tell an ELF binary from a shared memory
  segment. It is now a level 6 that describes what it actually knows, and rule
  906224 excludes the IPC naming conventions. Verified against all 53 real
  paths, and against `kdevtmpfsi`, `xmrig` and five other names a dropper
  would plausibly use, which still alert.

  Execution from `/dev/shm` remains level 12 as rule 906211, because auditd
  proves a program ran rather than that a file appeared.

- **The pack now ships the agent-side collection its Linux rules depend on.**
  It had none. The audit rules file referenced in the comments did not exist, so
  rules 906210 and 906211 could never fire, and the file rules relied on
  monitoring nobody had configured.

  Added: an agent group `portable-detect` with file integrity monitoring of
  `/tmp`, `/var/tmp` and `/dev/shm` in real time, the user download directories
  on the scheduled scan, and the audit log; plus `jt-portable.rules` for auditd,
  which now rides along in the group directory so it reaches the agents rather
  than sitting on the manager. `/home` watching ships commented out, with the
  reason stated: it is accurate and noisy, and that trade is the operator's.

- **Rule 906212**: a program that runs once from `/tmp` may be an installer; one
  that runs six times in ten minutes is living somewhere nothing should live.

- A pack's agent group can now carry files beyond `agent.conf`, listed under
  `agent_group.files`. Names are validated, existing files are never
  overwritten, and a rolled-back install takes them with it.

- The pre-release check for agent configurations was rejecting valid files:
  `agent.conf` is a fragment and several `<agent_config>` blocks with different
  `os` attributes is its normal shape. It now parses it as one.

- Verified on a live 4.14.7 cluster: `wazuh-analysisd -t` clean, both nodes
  reloaded with no warnings and holding the same file, and each scenario checked
  with `wazuh-logtest` on the master and again on the worker — including a
  negative case that must not match the pack.

## v1.6.19 (2026-09-01)

- **Relicensed to AGPL-3.0.** The project was Apache-2.0, which permits closed
  derivatives. GPL-3 would stop those being distributed, but this is a hosted
  admin console, and the GPL's obligations trigger on distribution: running a
  modified copy as a service for other people is not distribution. AGPL section
  13 closes that, and the interface now carries the source offer it requires.

- **Browser journeys, automated.** `tests/e2e/run.sh` runs 17 journeys and 65
  checks in a real browser against a mocked, stateful Wazuh API. The unit tests
  reach Flask routes and can only check that the front end parses; everything a
  person does -- switching a tab, ticking rows, confirming a dialog, reading a
  table -- ran code nothing tested.

  The harness starts the application the way production does. An early version
  called `app.run()` directly, which skips the header hardening, and a check
  promptly reported the `Server` header advertising werkzeug's version. That was
  the harness measuring a different program from the one that ships, and it is
  the reason the startup path is now shared.

  One finding about the interface came out of writing them: it refreshes on a
  timer, and a refresh landing between typing into a dialog and pressing its
  button repaints the modal. The dialog checked out a moment earlier and had no
  button left when pressed.

- **Five more pre-release checks**, all of which failed the first time they ran:

  The README heading carries the version, and nothing had been looking at it --
  it still said v1.6.0, nine releases later, while the badge below it was
  correct. One licence, stated the same way everywhere, rather than AGPL in the
  badge and Apache in seven pack manifests. The project name is `jt-wazuh-mgr`,
  lower case, in one form rather than three. The icon set exists and is
  referenced. The interface offers its source, which under AGPL is a licence
  term rather than a nicety.

- **A project icon.** The mark until now was the author's company logo. This one
  is the project's own: a manager holding a cluster of agents, drawn to survive
  16 pixels, shipped as SVG, PNG at six sizes, and a multi-size `.ico`.

- **The project pages say what the project does.** Rule packs were not mentioned
  at all, and they are the part of this tool that Wazuh has no answer for.
  Added: the seven packs and what each detects; what a cluster synchronises and
  what it leaves to you; and what is verified before a release, including what
  is not.

- The published name is now `jt-wazuh-mgr` everywhere, including the interface.

## v1.6.18 (2026-09-01)

- **The ruleset reload now shows what analysisd warned about.** Reloading with a
  CDB list a node cannot load returns this:

  ```
  error: 0   message: "ok"
  data: ["List 'etc/lists/x' could not be loaded. Rule '199990' will be ignored."]
  ```

  A successful reload, carrying the news that a rule has just been switched off.
  The per-node reload read only `failed_items`, so it reported a clean success
  and dropped the warning. It is now returned and shown in a dialog rather than a
  toast, because a rule that loads and can never match is worth stopping for.

  This was measured, not assumed: on the production cluster a probe rule reading
  an undeclared list produced exactly that warning on the worker, matched nothing,
  and began matching the moment the declaration was added.

- **The cluster-wide reload no longer lists the plain success sentence as a
  warning.** It showed "Ruleset reload request sent successfully." in the warnings
  column of every node on every clean reload, which teaches people to skim past
  the column a real warning would appear in.

- The v1.6.17 note said an undeclared list is ignored "with no error at load and
  no warning on reload". The first half is right and the second is not: analysisd
  warns, on an otherwise successful reload. Corrected here, in the test plan and
  in the code comments. It is the reason this release exists — the information was
  always there, and the tool was throwing it away.

## v1.6.17 (2026-09-01)

- **A pack that ships a CDB list is now declared on every cluster node, not just
  the one running the tool.** The cluster synchronises `etc/rules`, `etc/decoders`
  and `etc/lists`, but `ossec.conf` is in its own `excluded_files`, alongside
  `ar.conf`. So the rules and the list arrived on every worker while the `<list>`
  declaration they depend on stayed behind on the master — and a rule whose list
  is undeclared loads but can never match. analysisd does say so, but as a warning
  on an otherwise **successful** reload: never an error, never blocking anything,
  and easy to miss. Workers are where agent events are processed, so on a
  master-plus-workers cluster the detection simply did not run.

  Four of the seven packs ship a CDB list and were affected: `jt-ioc`,
  `jt-malware-hash`, `jt-portable-detect` and `jt-zimbra`.

  The declaration now goes out over the Wazuh API
  (`PUT /cluster/{node_id}/configuration`), which needs no setup. If that fails,
  it falls back to SSH using the same optional per-node configuration the node
  configuration editor already uses. Each write is then **read back**, because a
  200 means the upload was accepted, not that the file holds what was sent.

- **What happens when a worker cannot be reached is now a decision, not a
  default.** The install aborts and rolls back, naming the node, its address and
  the reason, and saying what to do: configure SSH for that node, or add the
  `<list>` entries to its `ossec.conf` by hand and reload. To install on this
  node alone, repeat the request with `local_only`.

  Choosing that records the nodes that are short in the pack's installed state,
  and the pack detail shows it every time it is opened. A warning shown once at
  install time is gone by the time anyone wonders why the worker is not alerting.

- Removing a pack now withdraws the declaration from the other nodes too, and
  logs any node it could not reach rather than leaving it silently declared.

- 13 more tests, 159 in total, covering the declaration text itself, the peer
  write path, a node that accepts a write without applying it, a redundant
  declaration writing nothing a second time, the abort-and-roll-back path, and
  `local_only`.

## v1.6.16 (2026-09-01)

- **Three input-validation gaps, found by writing the tests that were missing.**
  Of 82 routes, 45 had no test of any kind. Writing them turned up three real
  faults, all in the routes that change something:

  `..` was a valid group and node name. The pattern behind both validators
  permits `.`, so a name made only of dots matched it, and those names are
  interpolated into API URLs and into paths. Both validators now reject `.`,
  `..`, and any name containing `..`.

  The two group membership routes forwarded whatever agent IDs they were given,
  without validation, although a correct helper for exactly this had existed and
  was already used by six other routes.

  Worst of the three: queue DB cleaning iterated `agent_ids` directly. A string
  is iterable, so `{"agent_ids": "001"}` became `['0', '0', '1']` — three IDs
  that each pass validation — and the route deletes queue DB files and restarts
  every ID it is given. Agent `0` is the manager. All four routes now use the
  shared helper, which requires a non-empty list.

- **A second test module, `tests/test_ui_operations.py`, covering the routes that
  change something.** 20 tests over group, node, agent, pack and configuration
  operations: unsafe names, path traversal, non-list bodies, XML external
  entities, and the file-download route that takes a keyword rather than a path.

  Destructive routes are exercised along the rejection path only. Several of them
  shell out or delete files once validation passes, and the machine running these
  tests is usually a live manager. The guard is what is worth asserting.

  The authentication test now derives its route list from the app's own
  `url_map` rather than a hand-written list of eight, so a route added later is
  covered without anyone remembering to add a test. The suite is 146 tests.

- **A test plan, in both languages** ([TEST-PLAN.md](TEST-PLAN.md)), covering all
  five layers — automated suite, mechanical checks, security scan, browser
  checklist, deployment — and stating plainly what is still not covered: no
  DOM-level automation, no load testing, no cross-version upgrade testing, and
  detection rules verified by hand rather than in CI.

- **The IOC pack's IP list is renamed `jason_tools_threat_ip`.** It was
  `jason_tools_blacklist`. The word carries a racial connotation that has nothing
  to do with what the file holds, and a list of addresses seen in threat feeds is
  described perfectly well without it. The updater is renamed to match, and all
  30 rule references move with it.

  Renaming a CDB list is not a text substitution, because the cluster synchronises
  `etc/lists` but not `ossec.conf`. Each node needs its own `<list>` declaration,
  and a rule pointing at an undeclared list is ignored **silently** — no error at
  load, no warning on reload, just a rule that never fires. Both declarations are
  deliberately left in place for now; the old list is removed only once the new
  name has been running long enough to trust.

- **Two threat feeds are back after being dropped by accident.** Rewriting the
  updater in v1.6.14 silently lost three of the original sources, and the list
  fell from 259,839 entries to 220,957 — a 15% loss of coverage that nothing
  reported, because a shorter list is still a valid list. Tor exit nodes and the
  matthewroberts threat list are restored; the third, maltrail, is genuinely gone
  upstream. The list is back to 247,383 entries.

  The updater already refuses to install a list that has shrunk by more than
  half. That threshold was too generous to catch this, and the check only ever
  compares against the previous run, so a loss that arrives in the same change
  that rewrites the script cannot be caught by the script. The feeds are now
  listed one per line with the count each contributes, so a missing one is
  visible when reading the file rather than only when counting the output.

- **Zimbra rule 100990 is removed rather than repaired.** It matched a hash list
  that shipped with a single placeholder entry, so a level 15 rule had never
  fired and never could. Inspecting it turned up two further faults: it read a
  field named `sha256`, while a file integrity event carries `syscheck.sha256_after`,
  and the jt-malware-hash pack's rule 100141 already does this exact job against
  a list of roughly 1.1 million hashes rebuilt nightly. Install that pack for
  hash matching on file integrity events.

- **The approved-portable-executable allowlist now ships genuinely empty.** It
  contained one fabricated entry, which made the list look populated while
  approving nothing. Empty is the correct default for an allowlist. The file now
  documents the key format instead — the whole `hashes` field including the
  `SHA256=` prefix, as Sysmon reports it, which is not obvious and was previously
  conveyed only by the shape of a fake entry.

- A pre-release check now fails on any CDB list that still contains a placeholder,
  so a rule cannot again be published pointing at a list that cannot match.

## v1.6.15 (2026-09-01)

- **Portable-executable detection: tuned against a week of live traffic.** The
  pack's own rules turned out to be fine — verified end to end by running a
  binary from Downloads and from Temp on a real host, which produced rules 906100
  and 906102 as intended. They had been silent for a week because nothing on that
  estate runs portable executables, which is a different thing from being broken.

  What was broken, and what was noisy, were both elsewhere. Rules 906120, 906121
  and 906122 could never fire: the first keyed on a syscheck path no agent
  monitors, the other two on a Sysmon event the deployed configuration does not
  emit. And Wazuh's own Sysmon file-creation rules produced 4,245 alerts in seven
  days, of which essentially all were noise:

  | rule | level | 7 days | what it actually was |
  |---|---|---|---|
  | 92205 | 9 | 3,122 | PowerShell probing its own execution policy |
  | 92217 | 6 | 799 | .NET native image generation |
  | 92200 | 6 | 278 | a Windows pool-tag dump, written twice each time |
  | 92213 | **15** | 33 | browser updaters unpacking their own downloads |
  | 92207 | 12 | 5 | the Chrome installer writing a Public shortcut |

  Rules 906160-906166 suppress exactly those, each tied to a specific path or
  filename rather than to "this process is trusted", since an attacker chooses
  the process name. Verified live: eight PowerShell script executions during the
  measurement window produced no alerts at all, against roughly one every two
  minutes before.

  A level 15 rule that is wrong every time is worse than no rule, because it
  teaches people that level 15 means nothing.

- 906120 is gone rather than rewritten. Wazuh's rules 92200-92217 already detect
  executables landing in user directories, and anything we add under the same
  group is a sibling that is never reached once one of them matches — confirmed
  by creating a file on a live host and watching rule 92203 take it.

## v1.6.14 (2026-09-01)

- **Packs now install what they need to actually work.** Until now a pack put
  rules, decoders and lists on the manager and stopped there, which quietly meant
  several of them did nothing at all. jt-ioc shipped thirty rules matching a CDB
  list nobody filled. jt-fail2ban's rules cannot see a log the agent never reads.
  A pack is now allowed to carry two more things:

  **An updater and its schedule.** jt-ioc and jt-malware-hash each ship a rewritten
  updater, installed to `etc/jt-packs/bin/` and scheduled through `/etc/cron.d`.
  Both are standard library only, so a manager needs no pip packages, and both use
  absolute paths throughout: the job they replace used relative paths, cron ran it
  without a `cd`, and it failed silently for ten and a half months while the list
  it feeds sat frozen. Both refuse to install a list that has lost more than half
  its entries, because a feed changing format looks exactly like the threat
  landscape improving.

  **An agent group.** jt-fail2ban and jt-zimbra carry the collection their rules
  depend on. An existing group of the same name is never overwritten -- agents may
  be assigned to it and it may hold settings the pack knows nothing about.

  Installing an executable that runs as root on a schedule is a privileged act, so
  it is declared in the manifest, shown in the detail dialog before installing,
  reported in the result, and removed again on uninstall.

- The dead maltrail feed was dropped rather than left to log a 404 forever, and
  reserved and well-known public addresses are now excluded whatever a feed says.

## v1.6.13 (2026-08-31)

- **fail2ban log collection decoupled from the Zimbra group.** The pack was
  already standalone, but the localfile entry that feeds it had been added to the
  Zimbra agent group, which quietly made "we monitor fail2ban" mean "we monitor
  fail2ban on mail servers". fail2ban runs on web servers, jump hosts and
  anything else facing the internet; collection now lives in a group of its own,
  to be assigned to any agent running it regardless of what else that host does.

## v1.6.12 (2026-08-31)

- **New pack: fail2ban.** Wazuh ships no decoder and no rules for fail2ban at
  all, which was confirmed rather than assumed: every real log line fed to
  `wazuh-logtest` came back "No decoder matched". Two mail servers had been
  banning attackers for months with nothing recording it.

  A ban and the unban that ends it are both reported, because the pair is what
  makes an incident readable afterwards. A ban of an RFC 1918 address is graded
  above a ban of an external one: an outside address failing authentication is
  the internet being the internet, an inside host doing it is either a client
  left with a stale password or a machine working through a credential list.
  Correlation escalates a source that keeps earning bans, and treats an internal
  host doing so as a possible compromise.

  The address is decoded into `srcip`, so these events correlate with the rest of
  the ruleset and are usable by an active response command.

- The pre-release privacy check now recognises CIDR notation. An address with a
  `/nn` suffix is a range definition, not a host, and a rule that classifies
  RFC 1918 sources has to name those ranges to do its job.

## v1.6.11 (2026-08-31)

- **Every screenshot recaptured against a mocked API.** The published images were
  taken from a live console and carried a complete inventory of the network they
  came from: forty-one agent names, their addresses, operating systems and agent
  versions, the cluster node names, the manager's hostname in the address bar and
  the operator's login. They are now generated by a headless browser against a
  fully mocked Wazuh API, so the data is invented — and chosen to illustrate what
  each screen is for, which a real console does less well.

  Three separate leaks only showed up on inspecting the rendered images rather
  than the code: the local node is labelled with the host's own name, the
  ossec.conf viewer reads the real file from disk, and the log viewer shows
  whatever the application last wrote. Screenshots cannot be checked by grep, so
  they are reviewed by eye before publishing; the release checklist now says so.

- Nine screens that had never been documented are included: the upgrade flow,
  inventory search, rule packs and their detail view, rules listed by file name,
  and statistics. The GitHub Pages gallery lists all nineteen.

## v1.6.10 (2026-08-31)

- **`tools/preflight.py`: the release checklist now runs itself.** Every check in
  it exists because something was missed at least once. The version badge in both
  READMEs and on the Pages site had sat at 1.6.0 for nine releases while the
  checklist plainly said to update it, and a decoder comment carrying a real
  hostname and client address had already shipped in a published pack despite a
  written rule against exactly that. Both are now caught mechanically.

  It verifies version and badge consistency, a changelog entry for the current
  version, that `github/` has not drifted from the working tree, that nothing
  published names a private address or internal host, pack manifest hashes and
  rule-ID ranges, `INDEX` consistency, English-only rule descriptions, that the
  i18n dictionary is actually embedded, that the template JavaScript parses, that
  every screenshot the READMEs reference exists, and that no correlation rule
  hangs off a level-0 parent — which never fires.

- The privacy pattern is pinned by tests, because a check that silently stops
  matching fails open. Those tests also cover the case that first broke it:
  a Zimbra jar named `10.1.20.1762506875` is a version, not an address.

- Fixed what the new checks found: stale version badges, a real hostname and
  client IP in the AdGuard decoder comment, an internal hostname in a source
  comment, and `install.sh`/`uninstall.sh` still carrying the pre-rename product
  name in the working tree.

## v1.6.9 (2026-08-31)

- **The rule hierarchy search accepts a file name.** Until now it took a rule ID
  and nothing else, which answers "what is related to this rule" but not "what
  does this file actually contain" — the question being asked when reviewing a
  pack or auditing a single ruleset file. Any non-numeric query is now treated as
  a file-name fragment: `zenarmor`, `ZENARMOR`, `zenarmor-rule` and
  `zenarmor-rule.xml` all find the same file, and matching files appear as tree
  roots with their rules nested beneath by parent-child relationship.

  A query that could not be a file name — anything with a path separator, or
  longer than 64 characters — is refused rather than searched. The value is only
  ever substring-matched against names already read from disk, so it never
  reaches the filesystem itself.

## v1.6.8 (2026-08-31)

- **AdGuard: a filter-evasion block alerts, and persistence is summarised.** The
  bypass rule keeps its level 3 — a block is a control that fired, and the
  operator wants to see each one. The volume behind it is real, four Apple and
  Chrome devices produced 152 blocks in a single day for the same five
  encrypted-DNS endpoints, so a new correlation rule reports once an hour per
  client instead of leaving that pattern to be spotted by eye.

## v1.6.7 (2026-08-31)

- **Pack names and descriptions follow the reader's language.** The Rule Packs
  table and its detail dialog rendered `name_zh` and `summary_zh`
  unconditionally, so an English-speaking operator opened the tab and found the
  entire pack catalogue written in Chinese. Both now select by the current UI
  language, matching the fix already applied to the pack notes. Found by looking
  at the screenshots rather than the code.

- Screenshots added for the Inventory and Rule Packs tabs, which had shipped
  undocumented since 1.5.0 and 1.6.0. They are captured against a mocked Wazuh
  API rather than a live one, so the published images carry demonstration
  hostnames and addresses instead of anything real.

## v1.6.6 (2026-08-30)

- **Zimbra baseline rebuilt from live servers.** `zimbra-webfiles` is the list
  that tells the FIM rules which files are stock. It had drifted: measured
  against the previous seven days of alerts, 78% of the Zimbra file-integrity
  false positives are eliminated by the new baseline plus one new suppression.

  Two real gaps were behind them. The baseline held no entries at all for
  `/opt/zimbra/lib/ext`, where rule 100806 fires at level 15 — so every stock
  extension jar, 34 of them, was one modification away from a CRITICAL alert
  claiming the mail server's passwords were being stolen. And the baseline was
  built from `*.jar` only, while 100806 alerts on *any* file in that directory,
  so the `.wsdl`, `.xsd` and `.properties` files shipped alongside were
  unaccounted for.

  Every file added was checked before being trusted: ownership, modification
  time against the recorded upgrade dates, and for the one JSP, an identical
  SHA256 on both servers plus a scan for web-shell indicators.

- **Package-manager transient files no longer alert.** dpkg, ucf and rpm write
  new content to a `.dpkg-new`-style name and rename it into place seconds
  later. Those names can never appear in a baseline, and the file that actually
  gets installed still alerts under its final name. Suppressed across the Zimbra
  FIM rules and the persistence rules, which also settles the level-13
  "scheduled task modified" alert that `apt-compat.dpkg-new` was raising on
  every host.

- The Zimbra pack notes now carry the correct regeneration command, and say
  plainly that the baseline must be rebuilt after every upgrade — a Zimbra
  upgrade replaces version-stamped jars, and each new filename is unknown to
  the old baseline.

## v1.6.5 (2026-08-30)

- **New pack: AdGuard Home.** A decoder and rules for AdGuard's query log,
  covering rule IDs 130900-130999.

  This pack is the attribution layer for every DNS-based detection. A recursive
  resolver or a firewall only ever sees the resolver's own address as the source
  of a query, so a malicious lookup cannot be traced back to a host. Measured on
  a live network: 17% of DNS traffic reached the resolver through AdGuard and was
  therefore unattributable, including the one client generating the most
  suspicious activity — it never appeared in the resolver's log at all.

  Ordinary ad and tracker blocking stays silent. Only two things surface
  directly: a lookup blocked by a threat-oriented filter list, and a lookup
  blocked by a filter-evasion list such as DoH or Private Relay. Volume from a
  single client is left to correlation, since one blocked lookup means nothing
  and four hundred of them means a host worth examining.

- The base rule sits at level 2 rather than level 0, and the pack notes say why:
  `if_matched_sid` does not fire against a level 0 rule at all. Measured
  directly — 45 matching events never triggered the frequency rule until the
  level changed. Level 2 is still below the alert threshold, so it stays silent
  while remaining available for correlation. Every existing correlation rule in
  the other packs was audited against this; all 35 were already sound.

## v1.6.4 (2026-08-30)

- **Packs now state what they need in order to work.** Several shipped rules
  could never fire, and nothing said so: 906121 and 906122 need Sysmon event ID
  15, 906142 and 100990 match against CDB lists that ship containing only a
  placeholder line, and 906120 needs syscheck to watch `C:\Users`. A dashboard
  showing those rules installed looked like coverage that did not exist. Each
  manifest now marks these as prerequisites.

- **Pack notes are shown in the reader's language.** The detail panel only ever
  rendered `notes_zh`, so an English-speaking operator saw Chinese or nothing.
  Every manifest now carries an English `notes` list as well, and the panel picks
  whichever matches the current UI language.

- **Zenarmor: parked-domain matches drop to level 0.** The category turned out to
  be badly over-eager — one client produced roughly 2,900 alerts in a day, 88% of
  the pack's entire volume, all for a CDN-fronted application backend whose apex
  domain simply has no A record. Real DGA activity is already covered by
  Zenarmor's own Botnet DGA Domains tag, so nothing is lost.

## v1.6.3 (2026-08-30)

- **Rule descriptions are now English across every pack.** 128 of the 179 shipped
  rules described themselves in Traditional Chinese, which made the alert text
  unreadable for anyone outside the author's own console — and these packs are
  published for general use. Every description is now English, with the
  `$(field)` placeholders and the `[CRITICAL]` / `[HIGH]` / `[WARN]` prefixes
  unchanged, so existing dashboards and downstream parsers keep working.

  Punctuation is half-width throughout; the full-width colons and em-dashes that
  had crept in are gone.

- Pack versions bumped accordingly: jt-zimbra 2.1, jt-portable-detect 1.3,
  jt-zenarmor 1.2. The bilingual `name_zh` / `summary_zh` / `notes_zh` fields in
  each manifest are unaffected — those are deliberately dual-language, and the UI
  still shows Chinese pack names and notes.

## v1.6.2 (2026-08-30)

- **Zenarmor pack reworked against live traffic.** The first version keyed every
  classification on `security_tags`, which turned out to leave real signals on the
  floor: Zenarmor emits `security_tags` and `category` *alternately* — when one is
  present the other is null — so half the risk events fell through to level 0 and
  alerted on nothing. Both fields are now matched.

  Content classifications are graded as the weak signals they are: Proxy and
  Parked Domains sit at level 5 and 3, because `is_blocked` mostly means a
  browsing-policy block rather than a threat. Genuine threat tags keep the
  original grading, and a second correlation rule catches a host that keeps
  retrying malicious connections even while they are being blocked.

- Short tokens in the tag patterns are now anchored on word boundaries. Without
  them `Tor` matched `Torrent` under case-insensitive matching, which would have
  reported ordinary peer-to-peer traffic as anonymiser use.

## v1.6.1 (2026-08-30)

- **New pack: Zenarmor (OPNsense).** A decoder and severity-graded rules for
  Zenarmor NGFW events forwarded by syslog, covering rule IDs 130800-130899.

  Alerting is graded by threat class *and* by whether the firewall actually
  blocked the connection, with the deliberate choice that **an unblocked malicious
  connection outranks a blocked one** — if it was not blocked, the session was
  established and the host may already be compromised. Malware, botnet, C2 and
  ransomware traffic that got through raises level 12; the same traffic blocked
  raises level 7. Phishing, cryptomining and DGA follow at 10 and 5. Hacking
  tools, proxies, Tor and known-compromised hosts sit at 7. Six unblocked
  malicious connections from one internal host within five minutes raise level 13.

  The pack deliberately ships **no catch-all rule**: unclassified traffic stays at
  level 0 and does not alert, so normal browsing cannot flood the console. Routine
  policy blocks are best read in Zenarmor's own reporting rather than duplicated
  into Wazuh.

- Packs may now ship decoders as a first-class file type, installed to
  `etc/decoders/` with the same backup, validation and rollback as rules and lists.
- The shipped pack catalogue is now covered by tests: manifest hashes, install
  destinations, XML validity, rule-ID uniqueness across packs, and `INDEX`
  consistency are all verified, so a rule edit that forgets to refresh its
  manifest hash fails the build instead of surfacing at uninstall time.

## v1.6.0 (2026-08-30)

- **New Rule Packs tab.** A catalogue of the detection rule series maintained by
  Jason Tools, presented as a package manager rather than another read-only view
  of the Rules tab — installing and removing rules is a lifecycle operation with
  its own state, so it lives in its own tab.

  Each pack bundles rules, decoders and CDB lists behind a manifest. You can open
  a pack to see exactly which files it installs, where they go, which rule IDs it
  claims, and any notes on what it needs to work. Installing is deliberately
  cautious: rule-ID conflicts with already-installed rules are detected and
  refused unless forced, every file that would be overwritten is backed up first,
  the ruleset is validated with `wazuh-analysisd -t` afterwards, and **any failure
  rolls the whole install back** — files, list declarations and all. Nothing is
  left half-applied.

  Removal restores whatever the pack replaced. If you edited an installed file,
  removal stops and tells you which ones rather than silently discarding your work.

  Four packs ship initially: portable-executable detection (Windows/Linux/macOS),
  IP threat intelligence, malware hash matching, and a Zimbra detection suite.

- Pack paths honour `wazuh_path` from `config.yaml` instead of assuming `/var/ossec`.
- `install.sh` now fetches the pack catalogue.

## v1.5.2 (2026-08-29)

- **Node config drift detection.** `ossec.conf` is the one thing a Wazuh cluster
  does *not* synchronise, so a worker can quietly be missing a `<list>`
  declaration and ignore every rule that uses it — with nothing in Wazuh
  surfacing the drift. `GET /api/nodes/config-diff` reads each node's
  configuration through the API and compares the sections that actually change
  detection (`ruleset`, `wodle`, `syscheck`, `rootcheck`, `localfile`,
  `active-response`, `command`) against the master, reporting what is missing on
  a node and what only exists there. A **Config Diff** button was added to the
  Nodes tab.
  The comparison is semantic rather than textual, so comments and formatting do
  not produce noise. Run against a live cluster it immediately found four real
  drifts, including a worker missing every active-response command and running
  FIM without `realtime`.

## v1.5.1 (2026-08-29)

- **Reload the ruleset across the whole cluster from the Rules tab.** Editing rules
  on the master does not make them active on the workers: the cluster syncs the
  files, but each node's `analysisd` keeps its own in-memory ruleset until it is
  told to reload. A rule fix can therefore look live while the node that actually
  processes those agents still runs the old rules — which is exactly what happened
  on a production cluster: a corrected rule kept firing false positives for four
  hours because only the master had reloaded.
  `POST /api/cluster/reload-ruleset` now reloads every node in one call
  (`PUT /cluster/analysisd/reload` with no `nodes_list`), falling back to
  `PUT /manager/analysisd/reload` on a standalone manager, and reports the result
  and any ruleset warnings per node. Verified against `analysisd` directly: it is a
  hot reload, the process is not restarted.

## v1.5.0 (2026-08-26)

Eleven capabilities the Wazuh Dashboard either lacks or buries, chosen by auditing
all 150 endpoints of the 4.14.7 API against what this tool already used.

**New Inventory tab**
- `GET /api/inventory/search` queries one syscollector category across every agent
  in parallel and returns a single table: packages, open ports, processes,
  services, local users, hotfixes, network interfaces, OS, browser extensions.
  Answers "which agents have this package / this port open", which the Dashboard's
  per-agent inventory cannot. Results export to CSV.

**Rules tab becomes a ruleset workbench**
- **Log Test** — paste a log line and see the rule and decoder it matches, the
  extracted fields and analysisd's messages (`PUT /logtest`).
- **Decoders** — browse and search decoders, view their XML.
- **CDB Lists** — list, create, edit and delete CDB lists.

**Safer configuration changes**
- **Validate** `ossec.conf` before restarting a node.
- **Reload Ruleset** applies rule changes without restarting the manager.

**Agents**
- **Custom WPK upgrade** — upgrade from a WPK already on the manager, the only
  path that works on an air-gapped install.
- **Active Response** — run a command on the selected agents.
- **Register Agents** — pre-register by name and get IDs and keys back.
- **Running Config** — the configuration an agent actually applied, so a group
  `agent.conf` change can be confirmed on the agent itself.
- **Agent Key** — retrieve an enrollment key for re-registering a broken agent.

**Nodes / Groups**
- **Health** — analysisd / remoted / wazuh-db counters per node.
- **Files** — browse and view every file in a group directory, not just agent.conf.

**Also**
- 127 new zh-TW dictionary entries and 57 new patterns covering all of the above.
- The test suite grows to 85 tests.
- OWASP ZAP baseline unchanged from 1.4.3: 0 failures, 8 warnings, 59 passes.

## v1.4.3 (2026-08-26)

**Security hardening** (verified with an OWASP ZAP baseline scan: 12 warnings -> 8,
0 failures; the remaining Mediums are the inherent `unsafe-inline` CSP entries):

- **Security response headers** on every response: `Content-Security-Policy`,
  `X-Content-Type-Options`, `X-Frame-Options: DENY`, `Referrer-Policy`,
  `Permissions-Policy`, `Cross-Origin-Opener-Policy`,
  `Cross-Origin-Resource-Policy`, `Cache-Control: no-store`, and HSTS when
  running over HTTPS.
- **Subresource Integrity** for the CodeMirror assets loaded from cdnjs. They were
  fetched with no integrity check, so a compromised CDN response would have run
  arbitrary JavaScript inside a console that holds a Wazuh API token.
- **CSRF token on the login form.** The JSON API is covered by `SameSite=Lax`, but
  the login form itself had no token.
- **The WSGI server no longer advertises its version** in the `Server` header.

**Rules tab**

- **New: keyword search across the full XML of every rule** (`GET /api/rules/search`),
  with multiple space-separated keywords and an all/any selector. The table filter
  only ever saw id/level/description/file/groups, so terms inside `<field>`,
  `<regex>`, `<decoded_as>` or `<options>` were unfindable. Because it greps raw
  text it also finds rules in files the XML parser rejects.
- **Fixed: the hierarchy view could not scroll.** It had no sizing of its own, so
  `.rules-content`'s `flex:1; overflow:auto` never applied and a tall rule tree was
  clipped by the panel with no scrollbar.

**Agents tab**

- **New: an Exit Selection button** next to the selection count, to clear a batch
  selection without unticking each row.

**Translation**

- Much wider zh-TW coverage, found by scanning every user-visible string in the
  template against the dictionary: the whole agent upgrade flow (dialog, options,
  progress table, status values, summary counts), the confirmation prompts, and
  modal titles that carry a value. 40+ dictionary entries and 38 regex patterns
  added, including "Found N related rules".
- The "Upgrade to manager version" label was restructured so its text node no
  longer includes a trailing `(`, which had made it untranslatable.

**Tests**

- **The project now has a test suite** (`tests/test_web_ui.py`, 46 tests): run it with
  `python3 -m unittest discover -s tests`. It runs fully offline -- the Wazuh API is
  mocked and the ruleset is faked -- and covers authentication, request validation,
  the rule endpoints, security headers, CSRF, reflected-XSS escaping, SRI, the
  version comparator, and translation consistency.

## v1.4.2 (2026-08-24)

- **Rules tab now reports unparseable rule files.** `parse_rule_file()` swallowed
  XML errors, so rules in a malformed file were silently missing from the tab with
  no indication anything was wrong. `GET /api/rules` now returns a `parse_errors`
  list, and the tab shows a warning linking to a modal naming each file and the
  parser's reason. (Wazuh 4.14.7 itself ships one such file:
  `0910-ms-exchange-proxylogon_rules.xml`, whose `pcre2` regex contains `\<` and
  `\>`; ElementTree rejects it at line 57, hiding its rules.)
  Parse failures are also logged at WARNING instead of DEBUG.

## v1.4.1 (2026-08-24)

Maintenance release. Verified against **Wazuh 4.14.7** — no API or CLI changes were
required; every endpoint and path the tool uses is still present and non-deprecated.

- **Fixed: rule hierarchy could crash the Rules tab.** `find_children()` recursed
  without a depth limit, so a long `if_group` / `if_sid` chain raised
  `RecursionError: maximum recursion depth exceeded` and the request failed with a
  500. Descent is now capped (and the truncation is logged).
- **Fixed: requests without a JSON body returned 500.** `request.get_json()` raises
  a werkzeug `BadRequest` when the caller sends no body or a non-JSON
  `Content-Type`; the generic handler in each route reported that as a server
  error. 20 routes now use `get_json(silent=True)`.
- **Added: input validation on bulk agent actions.** `restart`, `reconnect`,
  `delete` and `upgrade` now reject a missing or empty `agent_ids`, and validate
  every ID, instead of calling the Wazuh API with an empty list.
- **Added: `POST /api/groups` validates the group name** (the `DELETE` route
  already did), so a malformed or missing name is a 400 rather than a group
  literally named `None`.
- **Fixed: version comparison was defined three times**, and the definition that
  actually won at runtime differed from the one written first. Consolidated into a
  single numeric comparator, so `4.14.7` correctly ranks above `4.9.0`.
- **Removed dead code:** the `wazuh-user` CLI fallback for listing roles (Wazuh
  ships no such binary — RBAC is API-only), plus five unused imports.
- zh-TW strings added for the new validation messages.

## v1.4.0 (2026-06-11)
- **Bilingual UI (English / 繁體中文)**: one-click language toggle in the header; the choice is remembered per browser. Translations are applied entirely on the client side (text nodes + `placeholder`/`title`), with a `MutationObserver` keeping dynamically-rendered content translated. UI strings live in `lib/i18n_engine.js` and are embedded into `lib/web_ui.py` by `tools/build_i18n.py`.
- **Standalone repository**: project renamed from `jt_wazuh_agent_mgr` to **`jt-wazuh-mgr`** and split out into its own repo `jasoncheng7115/jt-wazuh-mgr`. Install path is now `/opt/jt-wazuh-mgr` and the systemd service is `jt-wazuh-mgr`.
- **One-line install / upgrade / uninstall**: hardened `install.sh` (idempotent update mode) plus a new `uninstall.sh` for clean removal.
- **License**: relicensed under **Apache-2.0**.

## v1.3.136 (2026-03-18)
- **Browse All Rules**: new "All Rules" mode in the Rules tab
  - Sortable, paginated table listing all rules (built-in + custom)
  - Search across Rule ID, level, description, file, and groups
  - Filters: level range (min/max), file, type (Custom/Built-in)
  - Click any Rule ID to jump to hierarchy view
  - New API endpoint `GET /api/rules`

## v1.3.135 (2026-02-25)
- **Email Alerts save validation**: validates rule IDs, groups, and levels exist in the Wazuh ruleset before saving
- **Multi-ossec_config support**: fixed email alerts sync for configs with multiple `<ossec_config>` sections (common on worker nodes)

## v1.3.134 (2026-02-24)
- **Email Alerts visual management**: form-based management of `<email_alerts>` rules in ossec.conf on the master node
- **Sync to all workers**: one-click sync of email alerts configuration to all worker nodes (with auto-backup)
- Only modifies `<email_alerts>` blocks — other config content, comments and formatting are preserved

## v1.3.133 (2026-02-23)
- **Extended web session**: session timeout now defaults to 2 hours (configurable via `web.session_timeout`)
- **Auto JWT token renewal**: automatically re-authenticates before token expiry — no re-login needed during a session
- **SSH Setup Guide in Settings**: quick access to the SSH configuration tutorial

## v1.3.131 (2026-02-22)
- **Batch clean Queue DB**: select agents and batch-delete queue DB files with automatic agent restart
- **Precise node targeting**: only connects to nodes that actually have queue DB files
- **Detailed results display**: modal shows per-agent, per-node deletion results and restart status
- **Installer improvements**: auto-install systemd service and start on install, auto-restart on update, self-updating `install.sh`

## v1.3.10x (2026-01-04)
- **Distribution bar**: new visual statistics bar above the agent list (status, OS, version, group, node, sync status); click segments to quick-filter; left-to-right and slide-in animations
- **Auto-refresh stats**: top statistics auto-refresh every 10 seconds
- Various distribution-bar styling, alignment and animation fixes

## v1.3.3x (2026-01-02)
- **New Rules tab**: rule hierarchy viewer — search by Rule ID, parent/child relationships (`if_sid`, `if_matched_sid`), collapsible tree, XML syntax highlighting, Expand/Collapse All
- Supports built-in (`/var/ossec/ruleset/rules/`) and custom rules (`/var/ossec/etc/rules/`)

## v1.3.2x (2025-01-01)
- **Security hardening**: input validators (`validate_node_name`, `validate_agent_id`, `validate_group_name`, `validate_username`), path whitelist (`validate_path`, `ALLOWED_PATHS`), shell-arg escaping (`safe_shell_arg` / `shlex.quote`), log sanitization, `secure_filename()` for uploads, `ALLOWED_SYNC_ITEMS` whitelist against path traversal
- **Sortable statistics columns** and semantic version sorting
- **Sync Status** styling and loading indicators; **Favicon** + `/images/` static route

## v1.2.x
- Agent upgrade feature, upgrade files management, and upgrade progress tracking

## v1.1.x (2024-12-31)
- **Agent table column customization** (show/hide columns, saved in localStorage)
- **Queue DB multi-node support** via SSH; node download/restart over SSH
- **Responsive width**; unified 24-hour time format; sync filter fixes

## v1.0.8x – v1.0.9x (2024-12-31)
- SSH remote management for worker nodes (read/save ossec.conf, restart services, download cluster.key)
- SSH Setup Guide with copy-to-clipboard; Settings modal (API connection, SSH status, About)
- Numerous fixes to node detection, version parsing, and JavaScript regex escaping

> For the complete, fine-grained history prior to 1.4.0, see the project's earlier release notes.
