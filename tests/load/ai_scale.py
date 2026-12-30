#!/usr/bin/env python3
"""How the AI response views behave with thousands of agents.

Fills a TEST indexer with made-up alerts, vulnerabilities and inventory of N agents, then times every
view that reads the whole site and checks that no agent is lost on the way.

    ai_scale.py CONNECTION.json load  [--agents 3000] [--per-agent 200] [--days 15] [--major 5]
    ai_scale.py CONNECTION.json run   [--agents 3000] [--major 5]
    ai_scale.py CONNECTION.json clean

CONNECTION.json: {"url", "username", "password", "ca"}. The account must be able to create and delete the
indices jtload-*. Never point it at a production indexer.
--major 5 writes and reads the records in the form of Wazuh 5.x; the indexer must then be one of Wazuh 5.x,
because the field types are taken from its own index template for findings.
JT_LOAD_INSECURE=1 skips the TLS check (a test box reached through a tunnel).
"""
import argparse
import datetime
import json
import os
import random
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, ROOT)
# Names of their own: nothing of the test ever mixes with Wazuh's indices, and no index template applies.
A, V, P, N, O = ['jtload-' + x for x in ('alerts', 'vulnerabilities', 'ports', 'networks', 'system')]
REAL = (('wazuh-alerts-', A), ('wazuh-states-vulnerabilities', V), ('wazuh-states-inventory-ports', P),
        ('wazuh-states-inventory-networks', N), ('wazuh-states-inventory-system', O), ('wazuh-findings-v5', A), ('wazuh-events-v5', A))
KEYWORDS = {'dynamic_templates': [{'s': {'match_mapping_type': 'string', 'mapping': {'type': 'keyword', 'ignore_above': 1024}}}]}
RULES = [('5715', 3, 'sshd: authentication success.', ['syslog', 'sshd', 'authentication_success', 'jt_auth_success'], 'T1078', 'Initial Access'),
         ('5710', 5, 'sshd: attempt to login using a non-existent user', ['syslog', 'sshd', 'authentication_failed', 'jt_auth_failure'], 'T1110.001', 'Credential Access'),
         ('550', 7, 'Integrity checksum changed.', ['ossec', 'syscheck'], 'T1565.001', 'Impact'),
         ('554', 5, 'File added to the system.', ['ossec', 'syscheck'], '', ''),
         ('5402', 3, 'Successful sudo to ROOT executed.', ['syslog', 'sudo'], 'T1548.003', 'Privilege Escalation'),
         ('31101', 5, 'Web server 400 error code.', ['web', 'accesslog'], '', ''),
         ('31151', 10, 'Multiple web server 400 error codes from same source ip.', ['web', 'web_scan'], 'T1595.002', 'Reconnaissance'),
         ('92052', 4, 'Windows command prompt started by an abnormal process', ['sysmon'], 'T1059.003', 'Execution'),
         ('132950', 10, '[WARN] systemd unit or drop-in added or changed', ['jt_linux_integrity'], 'T1543.002', 'Persistence'),
         ('23505', 10, 'A high severity vulnerability affects a package', ['vulnerability-detector'], '', '')]


def iso(t):
    return datetime.datetime.fromtimestamp(t, datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%S.') + '000+0000'


def name(n):
    return 'host-%05d' % n


def aid(n):
    return '%03d' % n


def alert(rnd, now, n, rule, t, src='', user=''):
    rid, level, desc, groups, tid, tactic = rule
    d = {'timestamp': iso(t), '@timestamp': iso(t), 'agent': {'id': aid(n), 'name': name(n), 'ip': '10.%d.%d.%d' % (n >> 16, n >> 8 & 255, n & 255)},
         'manager': {'name': 'node-%02d' % (n % 4)}, 'cluster': {'node': 'node-%02d' % (n % 4), 'name': 'load'},
         'rule': {'id': rid, 'level': level, 'description': desc, 'groups': groups, 'firedtimes': 1, 'mail': False},
         'decoder': {'name': 'sshd' if rid.startswith('57') else 'syslog'}, 'location': '/var/log/auth.log', 'id': '%.6f' % (t + rnd.random())}
    if tid:
        d['rule']['mitre'] = {'id': [tid], 'tactic': [tactic], 'technique': ['x']}
    if 'syscheck' in groups:
        d['syscheck'] = {'path': '/etc/app/%d.conf' % rnd.randrange(40), 'event': 'modified', 'sha256_after': '%064x' % rnd.getrandbits(200)}
        d['location'] = 'syscheck'
    if src:
        d['data'] = {'srcip': src, 'dstuser': user}
    elif rid in ('5715', '5710', '31101', '31151'):
        d['data'] = {'srcip': '10.200.%d.%d' % (n % 4, rnd.randrange(60)), 'dstuser': 'user%d' % rnd.randrange(300)}
    return d


def five(index, d):
    """The record as Wazuh 5.x stores it."""
    if index != A:
        d['wazuh'] = {'agent': d.pop('agent')}
        return d
    from lib import ai_v5
    out = {}
    for k4, k5 in list(ai_v5.ALSO.items()) + list(ai_v5.FIELD_MAP.items()):
        v = ai_v5._get(d, k4)
        if v not in (None, ''):
            ai_v5._set(out, k5, v)
    rule = out['wazuh']['rule']
    rule.update(level=ai_v5.severities(d['rule']['level'], d['rule']['level'])[0], tags=['jt.rule.' + d['rule']['id']] + d['rule']['groups'],
                sigma_id='load-' + d['rule']['id'])
    out['message'] = d['rule']['description']
    if d['rule']['id'] in ('5715', '5710', '5712'):       # what the views of logins look for
        out.setdefault('event', {}).update(category=['authentication'], outcome='success' if d['rule']['id'] == '5715' else 'failure')
    return out


def documents(agents, per, days):
    rnd, now = random.Random(7), time.time()
    for n in range(1, agents + 1):
        for _ in range(per):
            r = rnd.choices(RULES, weights=[30, 12, 6, 8, 20, 10, .3, 6, .3, .5])[0]
            yield A, alert(rnd, now, n, r, now - rnd.random() ** 1.3 * days * 86400)
        # an outbreak: one address tries every host, and gets into each tenth
        if n % 5 == 0:
            t = now - 3 * 3600 + n
            for k in range(6):
                yield A, alert(rnd, now, n, ('5712', 10, 'sshd: brute force trying to get access to the system.', ['syslog', 'sshd', 'authentication_failures'], 'T1110', 'Credential Access'), t + k, '203.0.113.66', 'admin')
            if n % 10 == 0:
                yield A, alert(rnd, now, n, RULES[0], t + 30, '203.0.113.66', 'admin')
                yield A, alert(rnd, now, n, RULES[8], t + 90)
        for k in range(25):
            pkg = 'pkg-%03d' % rnd.randrange(400)
            for c in range(rnd.choice((1, 1, 2, 5))):
                yield V, {'agent': {'id': aid(n), 'name': name(n), 'type': 'wazuh', 'version': 'v4.14.10'},
                          'host': {'os': {'platform': 'ubuntu', 'name': 'Ubuntu', 'full': 'Ubuntu 24.04', 'version': '24.04'}},
                          'package': {'name': pkg, 'version': '1.%d' % (k % 3), 'type': 'deb', 'architecture': 'amd64'},
                          'vulnerability': {'id': 'CVE-2026-%d' % (10000 + int(pkg[4:]) * 7 + c), 'severity': ('Critical', 'High', 'Medium', 'Low')[c % 4],
                                            'score': {'base': 9.8 - c, 'version': '3.1'}, 'detected_at': iso(now - 86400 * rnd.randrange(1, 60))[:19] + '.000Z',
                                            'published_at': iso(now - 86400 * 90)[:19] + '.000Z', 'under_evaluation': False,
                                            'scanner': {'condition': 'Package less than 2.%d' % (c + 1), 'reference': 'https://example.com', 'source': 'Canonical Security Tracker', 'vendor': 'Wazuh'}}}
        for port, prog in ((22, 'sshd'), (443, 'nginx')):
            yield P, {'agent': {'id': aid(n), 'name': name(n)}, 'source': {'ip': '0.0.0.0', 'port': port}, 'destination': {'ip': '0.0.0.0', 'port': 0},
                      'network': {'transport': 'tcp'}, 'process': {'name': prog, 'pid': 7}, 'interface': {'state': 'listening'}}
        yield N, {'agent': {'id': aid(n), 'name': name(n)}, 'network': {'ip': '10.%d.%d.%d' % (n >> 16, n >> 8 & 255, n & 255), 'type': 'ipv4'}, 'interface': {'name': 'eth0'}}
        yield O, {'agent': {'id': aid(n), 'name': name(n)}, 'host': {'hostname': name(n), 'os': {'platform': 'ubuntu', 'name': 'Ubuntu', 'version': '24.04'}}}


class Es:
    def __init__(self, conn):
        import requests
        self.c, self.s = conn, requests.Session()
        self.s.auth = (conn['username'], conn['password'])
        self.s.verify = False if os.environ.get('JT_LOAD_INSECURE') else (conn.get('ca') or True)

    def __call__(self, method, path, body=None, raw=None):
        r = self.s.request(method, self.c['url'].rstrip('/') + path, json=body, data=raw, timeout=300,
                           headers={'Content-Type': 'application/x-ndjson'} if raw is not None else None)
        if r.status_code >= 300 and not (method == 'DELETE' and r.status_code == 404):
            raise SystemExit('%s %s: HTTP %d %s' % (method, path, r.status_code, r.text[:600]))
        return r.json()


def load(es, a):
    clean(es)
    maps = {A: {'timestamp': {'type': 'date'}, '@timestamp': {'type': 'date'}, 'agent': {'properties': {'ip': {'type': 'keyword'}}}, 'rule': {'properties': {'level': {'type': 'long'}}}},
            V: {'vulnerability': {'properties': {'detected_at': {'type': 'date'}, 'published_at': {'type': 'date'}, 'score': {'properties': {'base': {'type': 'float'}}}}}},
            P: {'source': {'properties': {'ip': {'type': 'ip'}, 'port': {'type': 'long'}}}, 'destination': {'properties': {'ip': {'type': 'ip'}}}},
            N: {'network': {'properties': {'ip': {'type': 'ip'}}}}, O: {}}
    for index, props in maps.items():
        settings, mappings = {'number_of_shards': 1, 'number_of_replicas': 0, 'refresh_interval': '-1'}, dict(KEYWORDS, properties=props)
        if a.major == 5 and index == A:
            mappings = es('GET', '/_index_template/wazuh-findings-v5-security-template')['index_templates'][0]['index_template']['template']['mappings']
            settings['mapping.total_fields.limit'] = 20000
        es('PUT', '/' + index, {'settings': settings, 'mappings': mappings})
    lines, n, t0 = [], 0, time.time()

    def flush():
        r = es('POST', '/_bulk', raw='\n'.join(lines).encode() + b'\n')
        if r.get('errors'):
            raise SystemExit(json.dumps([i for i in r['items'] if i['index'].get('error')][:2])[:900])
        lines.clear()
    for index, doc in documents(a.agents, a.per_agent, a.days):
        lines += ['{"index":{"_index":"%s"}}' % index, json.dumps(five(index, doc) if a.major == 5 else doc)]
        n += 1
        if len(lines) >= 10000:
            flush()
    if lines:
        flush()
    es('POST', '/%s/_refresh' % ','.join(maps))
    print('%d documents of %d agents in %.0f s' % (n, a.agents, time.time() - t0))


def clean(es):
    for i in (A, V, P, N, O):
        es('DELETE', '/' + i)


def run(es, a):
    os.environ.update(JTWM_AI_DATA=tempfile.mkdtemp(prefix='jt-scale-'), JTWM_WAZUH_MAJOR=str(a.major))
    from lib import ai_behavior, ai_cases, ai_chain, ai_coverage, ai_customers, ai_health, ai_hunt, ai_indexer, ai_patch, ai_risk, ai_store, ai_tuning
    ai_indexer.load_conn = lambda *x: es.c
    import requests
    post = requests.post

    def redirected(url, **k):
        base, index, op = url.rsplit('/', 2)
        return post('/'.join((base, next(mine for real, mine in REAL if index.startswith(real)), op)),
                    **(dict(k, verify=False) if os.environ.get('JT_LOAD_INSECURE') else k))
    requests.post = redirected
    ai_indexer.TIMEOUT = 300
    agents = [{'id': aid(n), 'name': name(n), 'status': 'active' if n % 50 else 'disconnected', 'group': 'default,site%d' % (n % 20), 'version': 'v4.14.10', 'os': 'Ubuntu 24.04', 'ip': ''} for n in range(1, a.agents + 1)]
    sizes, real = [], ai_indexer.request

    def request(*x, **k):
        t = time.time()
        d = real(*x, **k)
        sizes.append((time.time() - t, len(json.dumps(d))))
        return d
    ai_indexer.request = request

    def timed(label, fn):
        sizes.clear()
        t = time.time()
        try:
            out = fn()
            err = ''
        except Exception as e:
            out, err = None, '%s: %s' % (type(e).__name__, str(e)[:300])
        dt = time.time() - t
        print('%-28s %7.1f s  indexer %6.1f s in %3d queries, largest answer %6.1f MB  %s' % (
            label, dt, sum(s for s, _ in sizes), len(sizes), max([b for _, b in sizes] or [0]) / 1e6, err or ''))
        sys.stdout.flush()
        return out
    names = {x['name'] for x in agents}
    lost = []

    def expect(label, got, want):
        print('%-28s %s: %s of %s' % ('', label, got, want))
        if got != want:
            lost.append(label)
    settings = ai_store.load_settings()
    hit, inside = a.agents // 5, a.agents // 10

    inc = timed('incidents', lambda: ai_cases.incidents_with_entities(24, 7)) or []
    expect('hosts of the outbreak', len({i['agent_id'] for i in inc if i['rule_id'] == '5712'}), hit)
    groups = timed('grouping', lambda: ai_cases.group(inc)) or []
    expect('hosts in its case', max([len({m['agent_id'] for m in g['members']}) for g in groups if any(m['rule_id'] == '5712' for m in g['members'])] or [0]), hit)
    timed('cases', lambda: ai_cases.refresh())
    timed('cases, second time', lambda: ai_cases.refresh())
    risk = timed('risk', lambda: ai_risk.compute(settings)) or []
    expect('hosts of the outbreak with a score', len({r['name'] for r in risk if r.get('kind') == 'agent' and int(r['name'][5:]) % 5 == 0}), hit)
    odd = timed('unusual behavior', lambda: ai_behavior.compute(settings)) or {}
    if odd.get('learning') or not odd.get('rows'):          # the outbreak logs in from an address nobody used before
        lost.append('unusual behavior finds nothing')
    data = timed('attack paths, reading', lambda: ai_chain.collect(settings)) or {}
    timed('attack paths, following', lambda: ai_chain.paths(data))
    timed('hunts', lambda: ai_hunt.run())
    names_of = timed('gaps, alerts per agent', lambda: ai_health.by_index(ai_health.ALERTS, time.time(), 'timestamp', 'agent.name', 'location')) or {}
    expect('agents looked at', len({k[0] for k in names_of} & (names | {x['id'] for x in agents})), a.agents)
    plan = timed('patch plan', lambda: ai_patch.collect()) or {}
    expect('agents to patch', len({r.get('agent_id') or r.get('agent') for r in plan.get('items') or []}), a.agents)
    timed('patch plan, storing', lambda: ai_patch.store(plan))
    timed('patch plan, the page', lambda: ai_patch.view(settings))
    timed('coverage', lambda: ai_coverage.fired(time.time()))
    timed('rule tuning', lambda: ai_tuning.compute(settings))
    settings['customers'] = [{'name': 'site%d' % i, 'groups': ['site%d' % i], 'agents': []} for i in range(20)]
    over = timed('customers', lambda: ai_customers.overview(settings, agents)) or {}
    expect('agents of customers', sum(r['count'] for r in over.get('rows') or []), a.agents)
    timed('customer report', lambda: ai_customers.report('site1', 30, settings, agents))
    print('lost: %s' % (', '.join(lost) or 'nothing'))
    return 1 if lost else 0


if __name__ == '__main__':
    p = argparse.ArgumentParser()
    p.add_argument('conn')
    p.add_argument('what', choices=('load', 'run', 'clean'))
    p.add_argument('--agents', type=int, default=3000)
    p.add_argument('--per-agent', type=int, default=200)
    p.add_argument('--days', type=int, default=15)
    p.add_argument('--major', type=int, default=4, choices=(4, 5))
    args = p.parse_args()
    with open(args.conn, encoding='utf-8') as fh:
        client = Es(json.load(fh))
    sys.exit({'load': load, 'run': run, 'clean': lambda e, a: clean(e)}[args.what](client, args) or 0)
