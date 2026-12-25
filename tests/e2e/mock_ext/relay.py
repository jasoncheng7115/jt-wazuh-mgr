"""Syslog relay tab: the rule pack can be missing or installed, and on 5.x an indexer answers what arrived."""
import io
import json
import os
import re
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import packs_shared                                                                  # noqa: E402

PREFIX = '/var/log/jt-syslog-relay/'


def install(mock, web_ui):
    from lib import pack5

    def pack(on):
        """The pack jt-syslog-relay with its agent group."""
        state = os.path.join(mock.WORKDIR, 'etc/jt-packs/jt-syslog-relay.json')
        groups = mock.STATE['groups']
        groups.pop('syslog-relay', None)
        for a in mock.AGENTS:
            if 'syslog-relay' in a[7]:
                a[7].remove('syslog-relay')
        if os.path.exists(state):
            os.unlink(state)
        if on:
            groups['syslog-relay'] = 0
            with io.open(state, 'w', encoding='utf-8') as fh:
                json.dump({'id': 'jt-syslog-relay', 'version': '1.0', 'files': [], 'scripts': []}, fh)
        return bool(on)

    def alert_name(name):
        """One more alert of the relay about a device, with a name of the test's choice."""
        with io.open(os.path.join(mock.WORKDIR, 'logs/alerts/alerts.json'), 'a', encoding='utf-8') as fh:
            fh.write(json.dumps({
                'timestamp': time.strftime('%Y-%m-%dT%H:%M:%S.000+0000', time.gmtime()), 'agent': {'id': '011'},
                'rule': {'id': '134303', 'level': 5}, 'location': PREFIX + '_relay.log',
                'data': {'relay': {'event': name, 'device': name, 'ip': name}}}) + '\n')

    sets = {'pack': pack, 'alert_name': alert_name}
    if mock.SERVER_VERSION.startswith('5'):
        ix = packs_shared.Indexer5(pack5)
        ix.spaces['standard']['integrations']['std-asa'] = {'id': 'std-asa', 'enabled': False, 'metadata': {'title': 'cisco-asa'}}
        now = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())

        def own(action, device, extra):
            return {'_source': dict({
                '@timestamp': now, 'wazuh': {'agent': {'id': '011'}, 'protocol': {'location': PREFIX + '_relay.log'}},
                'event': {'action': action}, 'service': {'target': {'name': device}}, 'source': {'address': '192.0.2.2'}}, **extra)}
        ix.events['activity'] = {'aggregations': {
            'files': {'buckets': [{'key': PREFIX + n + '.log', 'doc_count': c, 'last': {'value_as_string': now}}
                                  for n, c in (('fw-hq', 4210), ('sw-core', 12))]},
            'own': {'newest': {'hits': {'hits': [own('silent', 'sw-core', {}), own('unlisted', '<b>x</b>', {})]}}}}}
        ix.events['test'] = {'hits': {'hits': [own('test', 'fw-hq', {
            'network': {'transport': 'udp'}, 'event': {'action': 'test', 'id': '9LXVFUGD'}})]}}

        def logtest(body):
            asa = re.search(r'^\w{3} [ \d]\d [\d:]{8} \S+ ?:? ?%ASA-', body['event'])
            on = ix.spaces['standard']['integrations']['std-asa']['enabled']
            if body['space'] != 'standard' or not asa or not on:
                return {'normalization': {'output': None}, 'detection': {'status': 'skipped'}}
            return {'normalization': {'output': {
                'wazuh': {'integration': {'name': 'cisco-asa'}}, 'source': {'ip': '198.51.100.7'}, 'event': {'action': '<b>deny</b>'}}},
                'detection': {'status': 'success', 'matches': [
                    {'rule': {'title': 'Denied <b>x</b>', 'level': 'medium', 'tags': ['jt.rule.4386']}, 'matched_conditions': []}]}}
        ix.logtest = logtest

        found = ix.events['test']

        def arrived(on):
            ix.events['test'] = found if on else {}

        sets.update(arrived=arrived, fail=lambda v: ix.fail.update(v), down=lambda v: ix.down.update(v))
    packs_shared.faults(web_ui, sets)
