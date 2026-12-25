"""What the control tests of the Inventory tab need on top of the mock: one inventory, served as a 4.x
manager does (/syscollector/{agent}/{kind}, search= in any field) and as the 5.x indexer does
(wazuh-states-inventory-*, with the refusals of OpenSearch).

GET /__inventory sets switches: ?fail=003:text (this agent answers an error), ?refuse=text (the indexer
refuses), ?conn=off (no indexer connection), ?many=700 (packages per agent), ?agents=350 (more agents),
?get=queries.
"""
import fnmatch
import json
import os

ODD = '<b>x</b>\'"&'
SW, QUERIES = {}, []

PORTS = {'001': [(443, 'tcp', '192.0.2.11', 'listening', 'nginx', 3306), (33306, 'tcp', '192.0.2.11', 'listening', 'proxy', 41)],
         '002': [(3306, 'tcp', '192.0.2.12', 'listening', 'mariadbd', 392), (22, 'tcp', '192.0.2.12', 'listening', 'sshd', 80)],
         '007': [(3306, 'tcp', '192.0.2.17', 'listening', 'mysqld', 12)]}
PROCESSES = {'001': [('nginx', 443, 1, 'S', 'nginx: master ' + ODD), ('worker', 4431, 443, 'S', 'nginx: worker')],
             '002': [('mariadbd', 392, 1, 'S', '/usr/sbin/mariadbd')]}
SERVICES = {'004': [('Spooler', 'RUNNING', 'AUTO_START', 'Print, "queue"\nsecond line'), ('Themes', 'STOPPED', 'DISABLED', '')]}
USERS = {'001': [('root', 0, '/root', '/bin/bash'), ('www-data', 33, '/var/www', '/usr/sbin/nologin')], '002': [('root', 0, '/root', '/bin/sh')]}
HOTFIXES = {'004': ['KB5000001', 'KB5000002'], '005': ['KB5000001']}
NETIFACE = {'001': [('eth0', '02:00:00:00:00:01', 'up', 1500, 'ethernet')], '002': [('ens18', '02:00:00:00:00:02', 'up', 9000, 'ethernet')]}
EXTENSIONS = {'008': [('Ad blocker', 'chrome', '1.10', 1), ('Notes', 'firefox', '1.9', 0)]}


def install(mock, web_ui):
    from lib import ai_indexer
    packages = dict(mock.PACKAGES, **{'003': [('postfix ' + ODD, '1.10', 'amd64', '', 'deb')], '007': [('openssl', '1.1.1', 'x86_64', 'Rocky', 'rpm')]})

    def agents():
        extra = int(SW.get('agents') or 0)
        rows = [a for a in mock.AGENTS if a[0] not in mock.STATE['deleted']]
        return rows + [('%03d' % n, 'extra-%d' % n, '10.0.9.1', 'active', 'Debian', '12', 'v4.14.8', ['default'], 'node-01')
                       for n in range(100, 100 + extra)]

    def table(kind, aid):
        """[(4.x item, 5.x document)] of one agent."""
        out = []
        rows = packages.get(aid, [])
        if kind == 'packages' and SW.get('many'):
            rows = [('pkg-%04d' % n, '1.%d' % n, 'amd64', 'Example', 'deb') for n in range(int(SW['many']))]
        if kind == 'packages':
            for n, v, a, ven, f in rows:
                out.append(({'name': n, 'version': v, 'architecture': a, 'vendor': ven, 'format': f},
                            {'package': {'name': n, 'version': v, 'architecture': a, 'vendor': ven, 'type': f}}))
        elif kind == 'ports':
            for p, proto, ip, st, proc, pid in PORTS.get(aid, []):
                out.append(({'local': {'port': p, 'ip': ip}, 'remote': {'port': 0, 'ip': '0.0.0.0'}, 'protocol': proto, 'state': st, 'process': proc, 'pid': pid},
                            {'source': {'port': p, 'ip': [ip]}, 'destination': {'port': 0, 'ip': '0.0.0.0'}, 'network': {'transport': proto},
                             'interface': {'state': st}, 'process': {'name': proc, 'pid': pid}}))
        elif kind == 'processes':
            for n, pid, pp, st, cmd in PROCESSES.get(aid, []):
                out.append(({'name': n, 'pid': str(pid), 'ppid': pp, 'state': st, 'cmd': cmd},
                            {'process': {'name': n, 'pid': pid, 'parent': {'pid': pp}, 'state': st, 'command_line': cmd}}))
        elif kind == 'services':
            for n, st, start, d in SERVICES.get(aid, []):
                out.append(({'name': n, 'state': st, 'start_type': start, 'description': d},
                            {'service': {'name': n, 'state': st, 'start_type': start, 'description': d}}))
        elif kind == 'users':
            for n, i, home, sh in USERS.get(aid, []):
                out.append(({'user_name': n, 'user_id': i, 'user_home': home, 'user_shell': sh},
                            {'user': {'name': n, 'id': str(i), 'home': home, 'shell': sh}}))
        elif kind == 'hotfixes':
            out = [({'hotfix': k}, {'package': {'hotfix': {'name': k}}}) for k in HOTFIXES.get(aid, [])]
        elif kind in ('netiface', 'interfaces'):
            for n, mac, st, mtu, t in NETIFACE.get(aid, []):
                out.append(({'name': n, 'mac': mac, 'state': st, 'mtu': mtu, 'type': t},
                            {'interface': {'name': n, 'state': st, 'mtu': mtu, 'type': t}, 'host': {'mac': mac}}))
        elif kind in ('os', 'system'):
            for a in agents():
                if a[0] == aid:
                    out.append(({'os': {'name': a[4], 'version': a[5]}, 'architecture': 'x86_64', 'hostname': a[1]},
                                {'host': {'os': {'name': a[4], 'version': a[5]}, 'architecture': 'x86_64', 'hostname': a[1]}}))
        elif kind in ('browser_extensions', 'browser-extensions'):
            for n, b, v, on in EXTENSIONS.get(aid, []):
                out.append(({'name': n, 'browser_name': b, 'version': v, 'enabled': on},
                            {'package': {'name': n, 'version': v, 'enabled': bool(on)}, 'browser': {'name': b}}))
        else:
            raise AssertionError('no such inventory: ' + kind)
        return out

    session = web_ui.WazuhAPISession
    before = session.request

    def request(self, method, endpoint, data=None, params=None, **kw):
        ep, p = endpoint.split('?')[0], params or {}
        if ep == '/agents' and method == 'GET' and SW.get('agents') and not p.get('agents_list'):
            rows = [mock.agent_item(a) for a in agents()]
            if p.get('status'):
                rows = [r for r in rows if r['status'] == p['status']]
            out = mock.items(rows[:int(p.get('limit') or 500)])
            out['data']['total_affected_items'] = len(rows)
            return out
        if ep.startswith('/syscollector/') and not mock.FIVE:
            _, _, aid, kind = ep.split('/')
            QUERIES.append('%s %s %s' % (aid, kind, p.get('search') or ''))
            bad, _, why = SW.get('fail', '').partition(':')
            if bad == aid:
                return {'title': 'Error', 'detail': why, 'error': 2000}
            rows = [x for x, _doc in table(kind, aid)]
            if p.get('search'):
                rows = [r for r in rows if p['search'].lower() in json.dumps(r, ensure_ascii=False).replace('\\"', '"').lower()]
            out = mock.items(rows[:int(p.get('limit') or 500)])
            out['data']['total_affected_items'] = len(rows)
            return out
        return before(self, method, endpoint, data=data, params=params, **kw)

    session.request = request

    # --- the indexer of a 5.x server
    conn = os.path.join(os.environ['JTWM_AI_DIR'], 'indexer-ai.json')

    def connect(on):
        if on:
            with open(conn, 'w', encoding='utf-8') as fh:
                json.dump({'url': 'https://indexer.example.com:9200', 'username': 'reader', 'password': 'x'}, fh)
        elif os.path.exists(conn):
            os.remove(conn)

    def values(doc, field):
        for part in field.split('.'):
            doc = doc.get(part) if isinstance(doc, dict) else None
        return [] if doc is None else doc if isinstance(doc, list) else [doc]

    def fits(doc, q):
        (kind, arg), = q.items()
        if kind == 'bool':
            should = [fits(doc, s) for s in arg.get('should', [])]          # every clause is read, as OpenSearch does
            return all(fits(doc, s) for s in arg.get('filter', []) + arg.get('must', [])) and (not should or any(should))
        (field, want), = arg.items()
        got = values(doc, field)
        if kind == 'terms':
            return any(v in want for v in got)
        if kind == 'term':
            return want in got
        if kind == 'match':                       # with lenient, a text that is no address matches no address field
            return str(want['query']) in [str(v) for v in got]
        if kind == 'wildcard':
            if field.endswith('.ip'):             # the answer of OpenSearch 2.19
                raise ai_indexer.IndexerError('Indexer answered HTTP 400: Can only use wildcard queries on keyword and text fields - '
                                              'not on [%s] which is of type [ip]' % field)
            pat = want['value'].lower().replace('\\*', '[*]').replace('\\?', '[?]').replace('\\\\', '\\')
            return any(fnmatch.fnmatchcase(str(v).lower(), pat) for v in got)
        raise AssertionError('query clause ' + kind)

    def indexer(index, op, body=None, params=None, conn=None):
        ai_indexer._check(index, op)
        if 'inventory' not in index:
            return {'count': 0, 'hits': {'total': {'value': 0}, 'hits': []}, 'aggregations': {}}
        kind = index[len('wazuh-states-inventory-'):].rstrip('*')
        QUERIES.append('%s %s' % (kind, json.dumps(body['query'])))
        if SW.get('refuse'):
            raise ai_indexer.IndexerError(SW['refuse'])
        docs = [dict(doc, wazuh={'agent': {'id': a[0], 'name': a[1]}}, checksum={'hash': 'x'}, state={'modified_at': 'x'})
                for a in agents() if a[0] != '000' for _item, doc in table(kind, a[0])]
        docs = [d for d in docs if fits(d, body['query'])]
        return {'hits': {'total': {'value': len(docs)}, 'hits': [{'_source': d} for d in docs[:body['size']]]}}

    if mock.FIVE:
        ai_indexer.request = indexer
        connect(True)

    real_create = web_ui.create_app

    def create_app(*args, **kw):
        from flask import jsonify, request as rq
        app = real_create(*args, **kw)

        def board():
            out = {}
            for key, value in rq.args.items():
                if key == 'reset':
                    SW.clear()
                    del QUERIES[:]
                    if mock.FIVE:
                        connect(True)
                elif key == 'get':
                    out['queries'], QUERIES[:] = list(QUERIES), []
                elif key == 'conn':
                    connect(value != 'off')
                else:
                    SW[key] = value
            return jsonify(out)
        app.add_url_rule('/__inventory', 'e2e_inventory_board', board)
        return app

    web_ui.create_app = create_app
