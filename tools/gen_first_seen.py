#!/usr/bin/env python3
"""Write the Wazuh 5.x "first time seen" content of the packs from one table.

    python3 tools/gen_first_seen.py            # say what is out of date (exit 1)
    python3 tools/gen_first_seen.py --write    # write the files

For each pack in RULES:
    packs/<pack>/v5/first-seen.json                     definitions for packs5-base/scripts/jt-first-seen.py
    packs/<pack>/v5/decoders/90-<pack>-first-seen.yml   the decoder of the script's event
    packs/<pack>/v5/rules/90-<pack>-first-seen.yml      one Sigma rule per 4.x if_fts rule

Every pack has its own decoder because a detector only reads the events of its pack's integration.
Change the table here, not the generated files (tests/test_first_seen.py compares them).
"""

import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TACTIC = {'access': ('TA0001', 'Initial Access'), 'collect': ('TA0009', 'Collection')}
MITRE = {'T1078': ('access', 'Valid Accounts'), 'T1133': ('access', 'External Remote Services'),
         'T1005': ('collect', 'Data from Local System'), 'T1114': ('collect', 'Email Collection')}
SUB = {'T1078.002': 'Domain Accounts', 'T1114.002': 'Remote Email Collection',
       'T1114.003': 'Email Forwarding Rule'}
WORD = ((13, 'critical'), (10, 'high'), (7, 'medium'), (5, 'low'), (0, 'informational'))
ZP = {'set': 'account-device', 'key': ['user.name', 'device.id'],
      'keep': ['source.ip', 'device.model.name', 'http.request.method', 'event.code']}

# id (4.x), level (4.x), title, what (sentence for the rule), mitre, match, exclude, key, keep
RULES = {
    'jt-keycloak': [
        dict(id=131328, level=3, title='Keycloak: first login of {{user.name}} from {{source.ip}} ({{service.target.name}})',
             what='First login of an account from this private address, any realm but master and any client but the admin console.',
             mitre=['T1078'], key=['user.name', 'source.ip'], keep=['service.target.name', 'user.domain'],
             match={'event.dataset': 'keycloak.event', 'event.action': 'LOGIN', 'network.direction': 'internal'},
             exclude={'tags': 'keycloak.admin-class'}),
        dict(id=131329, level=3, title='Keycloak: first master realm login of {{user.name}} from {{source.ip}} through {{service.target.name}}',
             what='First login of an account to the master realm from this private address, through a client other than the admin console.',
             mitre=['T1078'], key=['user.name', 'source.ip'], keep=['service.target.name', 'user.domain'],
             match={'event.dataset': 'keycloak.event', 'event.action': 'LOGIN', 'network.direction': 'internal',
                    'tags': 'keycloak.admin-class'},
             exclude={'service.target.name': 'security-admin-console'})],
    'jt-odoo': [
        dict(id=132306, level=3, title='Odoo: first login of {{user.name}} from {{source.ip}}',
             what='First login of an ordinary account from this private address.',
             mitre=['T1078'], key=['user.name', 'source.ip'], keep=['service.target.name'],
             match={'event.dataset': 'odoo.log', 'event.action': 'logged-in', 'network.direction': 'internal'},
             exclude={'tags': ['odoo.service-account', 'odoo.admin', 'odoo.builtin-account', 'odoo.listed-admin']}),
        dict(id=132354, level=10, title='[WARN] Odoo: first database backup through the database manager from {{source.ip}}',
             what='First database backup requested through the database manager from this private address. The request itself is also reported by 132353 (medium).',
             mitre=['T1005'], key=['source.ip'], keep=['service.target.name', 'url.path'],
             match={'event.dataset': 'odoo.log', 'event.action': 'http-request', 'http.request.method': 'POST',
                    'url.path': '/web/database/backup', 'network.direction': 'internal'})],
    'jt-opnsense': [
        dict(id=131536, level=3, title='OPNsense: first web interface login of {{user.name}} from {{source.ip}}',
             what='First web interface login of an account other than root from this private address.',
             mitre=['T1078'], key=['user.name', 'source.ip', 'host.hostname'],
             match={'event.dataset': 'opnsense.audit', 'event.action': 'gui-login', 'network.direction': 'internal'},
             exclude={'user.name': 'root'}),
        dict(id=131529, level=3, title='OPNsense: first login of {{user.name}} on {{host.hostname}} (service {{service.name}})',
             what='First login of an account other than root through a service other than the web interface (SSH with a password, the console, IPsec). These lines carry no address.',
             mitre=['T1078'], key=['user.name', 'host.hostname'], keep=['service.name'],
             match={'event.dataset': 'opnsense.audit', 'event.action': 'auth-success'},
             exclude={'user.name': 'root', 'tags': ['opnsense.webgui-service', 'opnsense.listed-account']}),
        dict(id=131589, level=3, title='IPsec: first remote access login of {{user.name}} on {{host.hostname}}',
             what='First IPsec remote access login of an account on this firewall.',
             mitre=['T1078', 'T1133'], key=['user.name', 'host.hostname'], keep=['network.name'],
             match={'event.dataset': 'opnsense.ipsec', 'event.action': 'ipsec-user-login'})],
    'jt-pbs': [
        dict(id=131808, level=3, title='Proxmox Backup Server: first login of {{user.name}} on {{host.hostname}}',
             what='First login of an account other than root@, admin@ and administrator@ on this server.',
             mitre=['T1078'], key=['user.name', 'wazuh.agent.name', 'host.hostname'],
             match={'event.dataset': 'pbs.auth', 'event.action': 'login', 'event.outcome': 'success'},
             exclude={'user.name': {'like': ['root@*', 'admin@*', 'administrator@*']}})],
    'jt-pmg': [
        dict(id=132493, level=3, title='PMG: first login of {{user.name}} on {{host.hostname}}',
             what='First login of an account of a realm other than pam and quarantine on this gateway.',
             mitre=['T1078'], key=['user.name', 'host.hostname'],
             match={'event.dataset': 'pmg.syslog', 'event.action': 'logged-in', 'event.outcome': 'success'},
             exclude={'user.name': {'like': ['*@pam', '*@quarantine']}}),
        dict(id=132437, level=8, title='PMG: mail is being copied (BCC) to {{email.bcc.address}} for the first time, by rule {{rule.name}}',
             what='The gateway copies mail to an address it never copied to before: a new BCC target in a mail filter rule is how a copy of the mail is taken out.',
             mitre=['T1114.003'], key=['email.bcc.address', 'host.hostname'], keep=['rule.name'],
             match={'event.dataset': 'pmg.syslog', 'event.action': 'mail-bcc'})],
    'jt-proxmox': [
        dict(id=131288, level=3, title='Proxmox VE API: {{user.name}} made a change from {{source.ip}} for the first time',
             what='First successful change request (POST, PUT, DELETE) of an account other than root@pam from this address.',
             mitre=['T1078'], key=['user.name', 'source.ip'], keep=['http.request.method', 'url.path'],
             match={'event.dataset': 'proxmox.api', 'event.outcome': 'success',
                    'http.request.method': ['POST', 'PUT', 'DELETE']},
             exclude={'user.name': ['root@pam', '-']}),
        dict(id=131289, level=5, title='Proxmox VE API: root@pam made a change from {{source.ip}} for the first time',
             what='First successful change request (POST, PUT, DELETE) of root@pam from this address.',
             mitre=['T1078'], key=['user.name', 'source.ip'], keep=['http.request.method', 'url.path'],
             match={'event.dataset': 'proxmox.api', 'event.outcome': 'success', 'user.name': 'root@pam',
                    'http.request.method': ['POST', 'PUT', 'DELETE']})],
    'jt-synology': [
        dict(id=132033, level=3, title='Synology DSM: first login of {{user.name}} from {{source.ip}} to {{network.application}}',
             what='First login of an ordinary account from this private address to this service.',
             mitre=['T1078'], key=['user.name', 'source.ip', 'network.application', 'host.hostname'],
             match={'event.module': 'synology', 'event.action': ['signed-in', 'logged-in'], 'network.direction': 'internal'},
             exclude={'user.roles': ['service-account', 'administrator', 'builtin-administrator'],
                      'network.application': {'like': ['SSH', 'Telnet']}})],
    'jt-ucs': [
        dict(id=131438, level=3, title="UCS management console: first login of '{{user.name}}' on {{host.hostname}}",
             what='First login of an ordinary account to the management console of this server.',
             mitre=['T1078.002'], key=['user.name', 'host.hostname'],
             match={'event.dataset': 'ucs.umc-pam', 'event.action': 'umc-login'},
             exclude={'tags': 'ucs.admin-class', 'user.name': ['join-backup', 'join-slave']}),
        dict(id=131494, level=3, title="Samba AD: first logon of '{{user.name}}' from {{source.ip}} ({{service.name}})",
             what='First successful logon of an ordinary account from this address. Logons from outside addresses and of administrator names have rules of their own.',
             mitre=['T1078.002'], key=['user.name', 'source.ip'], keep=['service.name'],
             match={'event.dataset': 'ucs.samba-audit', 'event.action': 'logged-in', 'event.outcome': 'success'},
             exclude={'tags': ['ucs.admin-class', 'ucs.external-address', 'ucs.machine-account']})],
    'jt-zimbra': [
        dict(id=100838, level=3, title='Zimbra: first login of {{user.name}} from the private address {{source.ip}}',
             what='First login of an ordinary account from this private address.',
             mitre=['T1078'], key=['user.name', 'source.ip'], keep=['network.protocol'],
             match={'event.module': 'zimbra', 'tags': 'zimbra.login', 'network.direction': 'internal'},
             exclude={'tags': ['zimbra.admin-class', 'zimbra.service-account'], 'event.action': 'AdminAuth'}),
        dict(id=100897, level=5, title="A Zimbra administrator is reading another account's mailbox, first time from this address: {{source.user.name}} reading {{user.name}} from {{source.ip}}",
             what='First time this administrator reads this mailbox in a delegated session from this private address.',
             mitre=['T1114.002'], key=['source.user.name', 'user.name', 'source.ip'], keep=['event.action'],
             match={'event.module': 'zimbra', 'tags': 'zimbra.delegated-read', 'network.direction': 'internal'})],
    'jt-zpush': [
        dict(ZP, id=132261, level=5, title='Z-Push: first request of {{user.name}} with device {{device.id}} ({{device.model.name}}) from the public address {{source.ip}}',
             what='First successful request of an account with this device, from a public address.', mitre=['T1078'],
             match={'event.dataset': 'zpush.log', 'tags': 'zpush.success', 'event.action': 'logged-in', 'network.direction': 'external', 'device.id': {'like': ['?*']}},
             exclude={'device.id': 'webservice'}),
        dict(ZP, id=132260, level=3, title='Z-Push: first request of {{user.name}} with device {{device.id}} ({{device.model.name}}) from {{source.ip}}',
             what='First successful request of an account with this device, from a private address.', mitre=['T1078'],
             match={'event.dataset': 'zpush.log', 'tags': 'zpush.success', 'event.action': 'logged-in', 'network.direction': 'internal', 'device.id': {'like': ['?*']}},
             exclude={'device.id': 'webservice'}),
        dict(ZP, id=132265, level=5, title='Z-Push: first request of {{user.name}} without a phone or tablet from the public address {{source.ip}}',
             what='First successful request of an account without a device ID (or with the web service one), from a public address.', mitre=['T1078'],
             match={'event.dataset': 'zpush.log', 'tags': 'zpush.success', 'event.action': 'logged-in', 'network.direction': 'external'},
             exclude={'tags': 'zpush.device'}),
        dict(ZP, id=132264, level=3, title='Z-Push: first request of {{user.name}} without a phone or tablet from {{source.ip}}',
             what='First successful request of an account without a device ID (or with the web service one), from a private address.', mitre=['T1078'],
             match={'event.dataset': 'zpush.log', 'tags': 'zpush.success', 'event.action': 'logged-in', 'network.direction': 'internal'},
             exclude={'tags': 'zpush.device'})],
}

# jt-ioc: not a first-seen rule but the same machinery. 4.x looked the client of every pack's login up
# (906050-906053); a 5.x decoder sees only its own events. So the script hands every login from a public
# address, once a day per account and address, to decoder/jt-ioc-logins/0, which does the lookup and
# drops the event unless the address is listed. sshd and Windows logons are read by jt-ioc itself.
PRIVATE = ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '127.0.0.0/8', '100.64.0.0/10', '169.254.0.0/16',
           'fc00::/7', 'fe80::/10']
LOOKUPS = {'jt-ioc': [
    dict(id=906050, repeat_days=1, key=['source.ip', 'user.name'],
         keep=['wazuh.integration.name', 'wazuh.protocol.location'],
         match={'event.category': 'authentication', 'event.outcome': 'success'},
         exclude={'source.ip': PRIVATE, 'process.name': ['sshd', 'sshd-session'], 'event.code': '4624',
                  'wazuh.integration.name': 'jt-ioc'})]}


def fields_of(rules):
    out = []
    for r in rules:
        for f in r['key'] + r.get('keep', []):
            if f not in out and f not in ('host.hostname', 'wazuh.agent.name'):
                out.append(f)
    return sorted(out)


def category(pack):
    with open(os.path.join(ROOT, 'packs', pack, 'v5', 'integration.yml'), encoding='utf-8') as fh:
        for line in fh:
            if line.startswith('category:'):
                return line.split(':', 1)[1].strip()
    raise SystemExit('%s: no category' % pack)


def definition(pack, rules, index=None):
    doc = {'pack': pack, 'index': index or 'wazuh-events-v5-' + category(pack), 'rules': []}
    for r in rules:
        doc['rules'].append({k: (str(r[k]) if k == 'id' else r[k])
                             for k in ('id', 'set', 'repeat_days', 'match', 'exclude', 'key', 'keep') if r.get(k)})
    return json.dumps(doc, indent=1, ensure_ascii=False) + '\n'


def decoder(pack, rules):
    q = lambda s: '"%s"' % s
    out = ['# Generated by tools/gen_first_seen.py: change the table there, not this file.',
           '# "First time seen" events that packs5-base/scripts/jt-first-seen.py hands to the engine as the',
           "# manager's own (location jt-first-seen) for this pack: {\"jt_first_seen\":{\"pack\",\"rule\",...}}.",
           '# event.code is the 4.x rule number. No event.category, event.outcome or network.direction, so that',
           '# no other rule or monitor takes the event for a second login.',
           'name: decoder/%s-first-seen/0' % pack, 'enabled: true', 'metadata:',
           '  title: %s first time seen' % pack, '  author: Jason Tools',
           '  description: Accounts, addresses and devices this pack has not seen before, as found by jt-first-seen.py.',
           '  references:', '    - https://github.com/jasoncheng7115/jt-wazuh-mgr', 'parents:', '  - decoder/jt-core/0',
           'check: ' + q("$wazuh.protocol.location == 'jt-first-seen' AND $_tmp_json.jt_first_seen.pack == '%s' AND is_string($_tmp_json.jt_first_seen.rule)" % pack),
           'normalize:', '  - map:', '      - event.kind: event', '      - event.module: %s' % pack,
           '      - event.provider: jt-first-seen', '      - event.dataset: %s.first-seen' % pack,
           '      - event.action: first-seen', '      - event.code: $_tmp_json.jt_first_seen.rule',
           "      - message: \"concat('first seen by rule ', $_tmp_json.jt_first_seen.rule)\""]
    for f in ['host.hostname'] + fields_of(rules):
        src = '$_tmp_json.jt_first_seen.' + f.replace('.', '_')
        cond = 'is_string(%s)' % src
        if f == 'source.ip':
            cond += " AND regex_match(%s, '^[0-9A-Fa-f:.]+$')" % src
        if f == 'event.action' or f == 'event.code':
            out += ['  - check: ' + q(cond), '    map:', '      - event.reason: %s' % src]
            continue
        out += ['  - check: ' + q(cond), '    map:', '      - %s: %s' % (f, src)]
        if f == 'source.ip':
            out += ['      - related.ip: array_append(%s)' % src]
        if f in ('user.name', 'source.user.name'):
            out += ['      - related.user: array_append(%s)' % src]
    return '\n'.join(out) + '\n'


def rule(pack, r):
    j = lambda s: json.dumps(s, ensure_ascii=False)
    subs = [m for m in r['mitre'] if '.' in m]
    techs = [m.split('.')[0] for m in r['mitre']]
    tactics = sorted({TACTIC[MITRE[t][0]] for t in techs})
    word = next(w for n, w in WORD if r['level'] >= n)
    out = ['- metadata:', '    title: ' + j(r['title']), '    author: Jason Tools', '    description: ' + j(r['what']),
           '    references:', '    - Migrated from %s 4.x rule %s (level %d)' % (pack, r['id'], r['level']),
           '  sigma_id: %s-%s' % (pack, r['id']), '  enabled: true', '  status: experimental', '  level: ' + word,
           '  logsource:', '    product: ' + pack, '  detection:', '    condition: sel', '    sel:',
           '      event.provider: jt-first-seen', "      event.code: '%s'" % r['id'],
           '      event.module: ' + pack, '  mitre:', '    tactic:',
           '      id: [%s]' % ', '.join(a for a, _b in tactics), '      name: [%s]' % ', '.join(b for _a, b in tactics),
           '    technique:', '      id: [%s]' % ', '.join(techs),
           '      name: [%s]' % ', '.join(MITRE[t][1] for t in techs)]
    if subs:
        out += ['    subtechnique:', '      id: [%s]' % ', '.join(subs), '      name: [%s]' % ', '.join(SUB[s] for s in subs)]
    out += ['  tags:', '  - jt.rule.%s' % r['id'], '  - jt.pack.' + pack]
    return '\n'.join(out)


def rules_file(pack, rules):
    head = ('# Generated by tools/gen_first_seen.py: change the table there, not this file.\n'
            '# The 4.x if_fts rules of this pack. packs5-base/scripts/jt-first-seen.py (on the master, every five\n'
            '# minutes) finds what is new; these rules turn its events into findings. The rules carry no\n'
            '# jt.auth.success tag: the login itself has been counted already.\n')
    return head + '\n'.join(rule(pack, r) for r in rules) + '\n'


def files():
    out = {}
    for pack, rules in RULES.items():
        base = os.path.join('packs', pack, 'v5')
        out[os.path.join(base, 'first-seen.json')] = definition(pack, rules)
        out[os.path.join(base, 'decoders', '90-%s-first-seen.yml' % pack)] = decoder(pack, rules)
        out[os.path.join(base, 'rules', '90-%s-first-seen.yml' % pack)] = rules_file(pack, rules)
    for pack, rules in LOOKUPS.items():
        out[os.path.join('packs', pack, 'v5', 'first-seen.json')] = definition(pack, rules, 'wazuh-events-v5-')
    return out


def main():
    write, bad = '--write' in sys.argv[1:], 0
    for rel, text in files().items():
        path = os.path.join(ROOT, rel)
        try:
            with open(path, encoding='utf-8') as fh:
                same = fh.read() == text
        except OSError:
            same = False
        if same:
            continue
        if write:
            with open(path, 'w', encoding='utf-8') as fh:
                fh.write(text)
        else:
            bad += 1
        print('%s %s' % ('wrote' if write else 'out of date:', rel))
    return 1 if bad else 0


if __name__ == '__main__':
    sys.exit(main())
