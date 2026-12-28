"""Active response tab and dialogs: two managers with their own ossec.conf, several days of alerts, and on
5.x an indexer with response channels. No manager is ever restarted: that call is answered here."""
import gzip
import io
import json
import os
import re
import sys
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import packs_shared                                                                  # noqa: E402

ODD = '<b>x</b>\'"&'
COMMANDS = '''  <command>
    <name>restart-wazuh</name>
    <executable>restart-wazuh</executable>
  </command>
  <command>
    <name>no-such-file</name>
    <executable>no-such-file</executable>
    <timeout_allowed>yes</timeout_allowed>
  </command>
'''
RESPONSES = '''  <active-response>
    <command>firewall-drop</command>
    <location>local</location>
    <rules_id>906052,906039</rules_id>
    <timeout>86400</timeout>
  </active-response>
  <active-response>
    <command>restart-wazuh</command>
    <location>defined-agent</location>
    <agent_id>001</agent_id>
    <rules_group>ossec</rules_group>
    <timeout>60</timeout>
  </active-response>
  <active-response>
    <command>my-&lt;b&gt;script</command>
    <location>somewhere</location>
  </active-response>
  <active-response>
    <command>no-such-file</command>
    <location>server</location>
    <level>12</level>
  </active-response>
  <active-response>
    <disabled>yes</disabled>
    <command>firewall-drop</command>
    <location>all</location>
    <level>15</level>
  </active-response>
  <!-- jt-wazuh-mgr active-response jt-fail2ban/share-repeat-offender begin -->
  <active-response>
    <command>firewall-drop</command>
    <location>all</location>
    <rules_id>131010,131017</rules_id>
    <timeout>3600</timeout>
  </active-response>
  <!-- jt-wazuh-mgr active-response jt-fail2ban/share-repeat-offender end -->
'''


def alerts():
    """[(minutes ago, alert)]: every kind of action, and the days before."""
    def ar(minutes, ip, agent, trigger, desc, command='add', program='active-response/bin/firewall-drop', rule='651'):
        return minutes, {
            'agent': agent, 'rule': {'id': rule, 'level': 3, 'description': 'Host Blocked by %s Active Response' % os.path.basename(program),
                                     'groups': ['ossec', 'active_response']},
            'data': {'command': command, 'parameters': {'program': program, 'alert': {
                'rule': {'id': trigger, 'description': desc}, 'data': {'srcip': ip}}}}}
    web, db = {'id': '001', 'name': 'web-01'}, {'id': '002', 'name': 'db-01'}
    return [
        ar(2860, '203.0.113.50', db, '906052', 'two days ago'),     # inside 48 hours at any time of day
        ar(1800, '203.0.113.30', web, '906052', 'yesterday'),
        ar(180, '192.0.2.11', db, '906039', 'A listed address was served'),
        ar(120, '192.0.2.11', db, '906039', 'A listed address was served', 'delete', rule='652'),
        ar(50, None, {'id': '003', 'name': 'mail-01'}, '502', 'Manager started', program='restart-wazuh', rule='657'),
        (40, {'agent': web, 'rule': {'id': '133420', 'level': 12, 'description': 'YARA moved a file', 'groups': ['yara']},
              'data': {'yara': {'message': 'moved /var/www/<b>shell</b>.php to /var/ossec/quarantine/1'}}}),
        (39, {'agent': web, 'rule': {'id': '133421', 'level': 12, 'description': 'YARA could not move a file', 'groups': ['yara']},
              'data': {'yara': {'file': '/srv/upload/two.bin', 'message': 'busy'}}}),
        (20, {'agent': {'id': '006', 'name': 'proxy-01'},
              'rule': {'id': '134782', 'level': 5, 'description': 'The WAF blocked an address', 'groups': ['jt_waf_mgr']},
              'data': {'jt_waf_mgr': {'ip': '198.51.100.30', 'ttl': '86400', 'source': 'review',
                                      'reason': 'Scans for exposed files: /.env, /.git/config <b>x</b>'}}}),
        ar(10, '192.0.2.10', web, '131010', 'fail2ban banned it 4 times'),
        ar(5, ODD, {'id': '001', 'name': ODD}, '906052', ODD),
    ]


def install(mock, web_ui):
    from lib import pack5
    base = mock.WORKDIR
    conf = os.path.join(base, 'etc/ossec.conf')
    started, sent = {}, []

    def write_alerts():
        by_file, now = {}, datetime.now(timezone.utc)
        for minutes, doc in alerts():
            t = now - timedelta(minutes=minutes)
            local = t.astimezone()
            today = local.date() == datetime.now().date()
            path = 'alerts.json' if today else local.strftime('%Y/%b/ossec-alerts-%d.json.gz')
            by_file.setdefault(path, []).append(json.dumps(dict(doc, timestamp=t.strftime('%Y-%m-%dT%H:%M:%S.000+0000'))) + '\n')
        for path, lines in by_file.items():
            path = os.path.join(base, 'logs/alerts', path)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with (gzip.open if path.endswith('.gz') else io.open)(path, 'at', encoding='utf-8') as fh:
                fh.write(''.join(lines))

    def restarted(node):
        started[node] = datetime.now(timezone.utc).isoformat()
        return node

    with io.open(conf, encoding='utf-8') as fh:
        text = fh.read()
    mock.STATE['peer_conf']['node-02'] = text.replace('  <ruleset>', RESPONSES.split('  <active-response>\n    <command>restart')[0] + '  <ruleset>', 1)
    text = text.replace('  <ruleset>', COMMANDS + RESPONSES + '  <ruleset>', 1).replace(
        '    <white_list>127.0.0.1</white_list>\n',
        '    <white_list>127.0.0.1</white_list>\n    <white_list>^localhost.localdomain$</white_list>\n', 1)
    with io.open(conf, 'w', encoding='utf-8') as fh:
        fh.write(text)
    for pid in ('jt-fail2ban', 'jt-proxmox', 'jt-web'):
        with io.open(os.path.join(base, 'etc/jt-packs/%s.json' % pid), 'w', encoding='utf-8') as fh:
            json.dump({'id': pid, 'version': '1.0', 'files': [], 'scripts': []}, fh)
    write_alerts()
    peers = {'down': False}
    mock.Cfg.get_ssh_config_for_node = lambda self, *a, **kw: None
    for n in ('node-01', 'node-02'):
        restarted(n)

    real, real_raw = web_ui.WazuhAPISession.request, web_ui.WazuhAPISession.request_raw

    def request(self, method, endpoint, data=None, params=None):
        if '/daemons/stats' in endpoint and not mock.FIVE:
            node = 'node-01' if endpoint.startswith('/manager') else endpoint.split('/')[2]
            return {'error': 0, 'data': {'affected_items': [{'name': 'wazuh-analysisd', 'uptime': started[node]}], 'failed_items': []}}
        if re.match(r'/cluster/[^/]+/configuration/validation$', endpoint):
            return {'error': 1, 'message': '404: Not Found'}        # no such endpoint in any Wazuh: it is /cluster/configuration/validation
        if (method, endpoint) == ('PUT', '/active-response') and not mock.FIVE:
            sent.append({'data': data, 'params': params})
            return {'error': 0, 'data': {'affected_items': params['agents_list'].split(','), 'failed_items': []}}
        return real(self, method, endpoint, data=data, params=params)

    def request_raw(self, method, endpoint, *a, **kw):
        if peers['down'] and endpoint.startswith('/cluster/node-02/configuration'):
            return False, 'Wazuh API error: %s is not reachable' % ODD
        return real_raw(self, method, endpoint, *a, **kw)
    web_ui.WazuhAPISession.request, web_ui.WazuhAPISession.request_raw = request, request_raw

    def peer(on):
        peers['down'] = not on

    def touch(_):
        os.utime(conf)

    def local_conf(_):
        with io.open(conf, encoding='utf-8') as fh:
            return re.findall(r'<white_list>(.*?)</white_list>', fh.read())

    sets = {'peer': peer, 'touch': touch, 'white_list': local_conf, 'sent': lambda _: sent}
    if mock.FIVE:
        ix = packs_shared.Indexer5(pack5)

        def channel(cid, name, on=True, desc='', **ar):
            return {'config_id': cid, 'config': {'name': name, 'description': desc, 'is_enabled': on, 'active_response': dict(
                {'executable': 'firewall-drop', 'location': 'all', 'type': 'stateful', 'stateful_timeout': 3600}, **ar)}}
        ix.channels = [channel('ch-1', 'Block 1 h', desc='Blocks ' + ODD),
                       channel('ch-2', ODD, on=False, executable='run-' + ODD, location='defined-agent', agent_id='001', type='stateless')]
        ix.detectors['d1'] = {'name': 'jt-fail2ban', 'triggers': [
            {'name': 'high ' + ODD, 'severity': '1', 'tags': [], 'ids': [], 'actions': [{'destination_id': 'ch-1'}]}]}
        ix.monitors['m1'] = {'name': '[jt-web] scans', 'triggers': [
            {'bucket_level_trigger': {'name': 'many', 'actions': [{'destination_id': 'ch-1'}]}}]}
        rows = [{'@timestamp': (datetime.now(timezone.utc) - timedelta(minutes=5)).isoformat(),
                 'wazuh': {'agent': {'name': ODD}}, 'source': {'ip': '192.0.2.10'}}]

        def history(on):
            ix.history = rows if on else []
        history(True)
        every = ix.channels

        def channels(on):
            ix.channels = every if on else []
        sets.update(history=history, fail=lambda v: ix.fail.update(v), down=lambda v: ix.down.update(v),
                    channels=channels)
    packs_shared.faults(web_ui, sets)

    inner = web_ui.create_app

    def create_app(*a, **kw):
        app = inner(*a, **kw)
        from flask import jsonify, request as req

        @app.before_request
        def e2e_no_restart():
            m = re.match(r'/api/nodes/([^/]+)/restart$', req.path)
            if m and req.method == 'POST':
                return jsonify({'success': True, 'message': 'restarted', 'node': restarted(m.group(1))})
            return None
        return app
    web_ui.create_app = create_app
