"""Rule packs on Wazuh 5.x (beta).

On 5.x the ruleset lives in the indexer: decoders, KVDBs and Sigma rules are documents managed through
the Content Manager API (/_plugins/_content_manager/...), promoted draft -> test -> custom; detection
runs in the indexer's Security Analytics detectors, and the 4.x frequency rules become Alerting
bucket-level monitors. A pack's 5.x content is in packs/<id>/v5/ (see tools/pack5_dev.py for the
layout); the root and syslog-header decoders every pack hangs under are the integration "jt-base" in
packs5-base/.

The draft space may hold the site's own unfinished work, so nothing here resets a space: a pack's
resources are created next to whatever is there, and each promotion carries only the changes that
belong to the pack (plus the policy, which a promotion always copies whole). The installed version is
written into the integration's metadata.documentation, so the indexer itself says what is installed.
"""

import json
import os
import re
import time

import yaml

from . import __version__

CM = '/_plugins/_content_manager'
SA = '/_plugins/_security_analytics'
ALERTING = '/_plugins/_alerting'
BASE_TITLE = 'jt-base'
ROOT_DECODER = 'decoder/jt-core/0'
MARK = 'jt-wazuh-mgr pack'
SEVERITY = {'critical': '1', 'high': '2', 'medium': '3', 'low': '4', 'informational': '5'}
# Security Analytics and the Content Manager ship with limits sized for a handful of user rules.
SETTINGS_FLOOR = {
    'plugins.content_manager.max_rules': 4000,
    'plugins.content_manager.max_decoders': 1000,
    'plugins.security_analytics.max_rules_per_detector': 400,
    'plugins.security_analytics.max_detectors': 60,
    'plugins.alerting.monitor.max_monitors': 500,     # 5.0 GA ships 10; the packs have about 130
}
# Every monitor renders its search through a mustache template each minute. OpenSearch keeps 100
# compiled templates and allows 75 compilations per 5 minutes in that context: with all packs (about
# 300 monitors on the GA test box) the cache thrashes and every run fails with "Failed to compile
# inline script ... using lang [mustache]" (compilation_limit_triggered in _nodes/stats/script).
# Affix settings: they are not listed in include_defaults, so set them unless already higher.
# The detector turns its rules into Lucene query strings, and with the packs' long case-insensitive
# regular expressions some go past OpenSearch's 32,000-character limit: the detector then logs
# "Query string length exceeds max allowed length 32000" every minute and its rules stop matching
# (seen on the GA test box with all 38 packs; jt-portable-detect 906100 gave no finding until raised).
SCRIPT_FLOOR = {
    'script.context.template.cache_max_size': 2000,
    'script.context.template.max_compilations_rate': (2000, '5m'),
    'search.query.max_query_string_length': 200000,
}


class Pack5Error(Exception):
    pass


# --- reading the packs on disk ------------------------------------------------------------------

# libyaml's loader when the wheel has it: the pure-Python one needs seconds for a few hundred files
_LOADER = getattr(yaml, 'CSafeLoader', yaml.SafeLoader)


def _docs(directory):
    out = []
    for name in sorted(os.listdir(directory)) if os.path.isdir(directory) else []:
        if name.endswith(('.yml', '.yaml')):
            with open(os.path.join(directory, name), encoding='utf-8') as fh:
                for doc in yaml.load_all(fh, Loader=_LOADER):
                    if doc:
                        out.extend(doc if isinstance(doc, list) else [doc])
    return out


def load(directory):
    """One integration directory (a pack's v5/ or packs5-base/)."""
    with open(os.path.join(directory, 'integration.yml'), encoding='utf-8') as fh:
        integ = yaml.load(fh, Loader=_LOADER)
    det = {}
    if os.path.exists(os.path.join(directory, 'detector.yml')):
        with open(os.path.join(directory, 'detector.yml'), encoding='utf-8') as fh:
            det = yaml.load(fh, Loader=_LOADER) or {}
    return {'integration': integ, 'decoders': _docs(os.path.join(directory, 'decoders')),
            'kvdbs': _docs(os.path.join(directory, 'kvdbs')), 'rules': _docs(os.path.join(directory, 'rules')),
            'monitors': _docs(os.path.join(directory, 'monitors')), 'detector': det}


_CATALOG_CACHE = {}


def _tree_stamp(path):
    """(file count, newest mtime) of a directory tree: changes when any file is added, removed or edited."""
    n, newest = 0, 0.0
    for root, _dirs, files in os.walk(path):
        for f in files:
            try:
                newest = max(newest, os.stat(os.path.join(root, f)).st_mtime)
            except OSError:
                continue
            n += 1
    return n, newest


def version_of(manifest):
    """The version of a pack's 5.x content: the pack's version, plus "-5x.N" for the N-th change that only
    concerned 5.x (manifest "v5_revision"), so that 4.x managers are not offered an update without content."""
    rev = manifest.get('v5_revision')
    return '%s%s' % (manifest.get('version', ''), '-5x.%d' % rev if rev else '')


def catalog(packs_dir):
    """Packs that have 5.x content, with what a person needs to choose them.

    Parsing every pack's YAML takes seconds, so each pack's counts are kept until its v5 tree changes."""
    out = []
    for pid in sorted(os.listdir(packs_dir)):
        v5 = os.path.join(packs_dir, pid, 'v5')
        mf = os.path.join(packs_dir, pid, 'manifest.json')
        if not (os.path.isfile(os.path.join(v5, 'integration.yml')) and os.path.isfile(mf)):
            continue
        with open(mf, encoding='utf-8') as fh:
            m = json.load(fh)
        stamp = _tree_stamp(v5)
        hit = _CATALOG_CACHE.get(v5)
        if hit and hit[0] == stamp:
            c = hit[1]
        else:
            full = load(v5)
            c = {k: [None] * len(full[k]) for k in ('decoders', 'rules', 'monitors', 'kvdbs')}
            _CATALOG_CACHE[v5] = (stamp, c)
        out.append({'id': pid, 'name': m.get('name', pid), 'name_zh': m.get('name_zh', ''),
                    'summary': m.get('summary', ''), 'summary_zh': m.get('summary_zh', ''),
                    'version': version_of(m), 'beta': True,
                    'decoders': len(c['decoders']), 'rules': len(c['rules']), 'monitors': len(c['monitors']),
                    'kvdbs': len(c['kvdbs']), 'rules_only': not c['decoders'],
                    'agent_group': bool(m.get('agent_group')),
                    'notes_file': os.path.isfile(os.path.join(v5, 'PORTING.md'))})
    return out


# --- the indexer ----------------------------------------------------------------------------------

class Indexer:
    """Minimal client for the Wazuh 5.x indexer. The credentials are used for this request only."""

    def __init__(self, url, username, password, verify=True, http=None):
        if http is None:
            import requests as http
        self.url = url.rstrip('/')
        self.auth = (username, password)
        self.verify = verify
        self.http = http

    def call(self, method, path, body=None, ok=(200, 201)):
        r = self.http.request(method, self.url + path, auth=self.auth, verify=self.verify, timeout=120,
                              json=body, headers={'Content-Type': 'application/json'})
        try:
            data = r.json()
        except ValueError:
            data = {'raw': r.text[:500]}
        if r.status_code not in ok:
            msg = data.get('message') if isinstance(data, dict) else None
            if isinstance(data, dict) and isinstance(data.get('error'), dict):
                msg = data['error'].get('reason') or msg
            raise Pack5Error('%s %s: HTTP %s %s' % (method, path.split('?')[0], r.status_code, msg or data))
        return data

    def search(self, index, query, size=500, source=None):
        body = {'size': size, 'query': query}
        if source:
            body['_source'] = source
        return self.call('POST', '/%s/_search' % index, body, ok=(200, 404)).get('hits', {}).get('hits', [])


def _space_docs(ix, kind, space, query=None):
    q = {'bool': {'filter': [{'term': {'space.name': space}}] + ([query] if query else [])}}
    return [h['_source'].get('document', {}) for h in ix.search('wazuh-threatintel-%s-a' % kind, q)]


def integration(ix, title, space):
    for d in _space_docs(ix, 'integrations', space, {'match_phrase': {'document.metadata.title': title}}):
        if (d.get('metadata') or {}).get('title') == title:
            return d
    return None


def policy(ix, space):
    docs = _space_docs(ix, 'policies', space)
    return docs[0] if docs else {}


# --- status ---------------------------------------------------------------------------------------

def status(ix, packs_dir):
    """Which packs are installed (custom space), at which version, with detector and monitors."""
    installed = {}
    for d in _space_docs(ix, 'integrations', 'custom'):
        doc = (d.get('metadata') or {}).get('documentation') or ''
        if doc.startswith(MARK):
            installed[d['metadata']['title']] = doc.split()[3] if len(doc.split()) > 3 else ''
    dets = _detectors(ix)
    mons = _monitor_names(ix)
    out = {}
    for p in catalog(packs_dir):
        pid = p['id']
        out[pid] = {'installed_version': installed.get(pid), 'detector': pid in dets,
                    'monitors': len([n for n in mons if n.startswith('[%s] ' % pid)])}
    return out


def _detectors(ix):
    res = ix.call('POST', SA + '/detectors/_search', {'size': 500, 'query': {'match_all': {}}}, ok=(200, 404))
    return {h['_source'].get('name'): h['_id'] for h in (res.get('hits') or {}).get('hits', [])}


def _monitor_names(ix):
    res = ix.call('POST', ALERTING + '/monitors/_search', {'size': 1000, 'query': {'match_all': {}}}, ok=(200, 404))
    return {h['_source'].get('name', ''): h['_id'] for h in (res.get('hits') or {}).get('hits', [])
            if h['_source'].get('name')}


# --- install / update -----------------------------------------------------------------------------

def _delete_integration_draft(ix, title, log):
    """Remove an integration and everything under it from the draft space; returns the removed ids."""
    integ = integration(ix, title, 'draft')
    if not integ:
        return set()
    gone = set()
    for kind, key in (('rules', 'rules'), ('decoders', 'decoders'), ('kvdbs', 'kvdbs')):
        for rid in integ.get(key) or []:
            ix.call('DELETE', '%s/%s/%s' % (CM, kind, rid), ok=(200, 404))
            gone.add(rid)
    ix.call('DELETE', '%s/integrations/%s' % (CM, integ['id']), ok=(200, 404))
    gone.add(integ['id'])
    log.append('draft: removed %s (%d resources)' % (title, len(gone) - 1))
    return gone


DELETE_SETTLE = 20      # seconds; the Content Manager keeps a deleted integration's name for a moment


def _create_integration(ix, integ):
    """POST an integration; right after deleting the old one, 5.0 still answers 409 for its name for a while."""
    deadline = time.time() + DELETE_SETTLE
    while True:
        try:
            return ix.call('POST', CM + '/integrations', {'resource': integ})['message']
        except Pack5Error as e:
            if 'HTTP 409' not in str(e) or time.time() >= deadline:
                raise
            time.sleep(1)


def _create(ix, content, version, pack_id, log):
    """Create an integration with its KVDBs, decoders and rules in draft; returns (id, ids, decoder ids by name)."""
    integ = dict(content['integration'])
    meta = dict(integ.get('metadata') or {})
    meta['documentation'] = '%s %s %s (Wazuh 5.x beta, jt-wazuh-mgr %s)' % (MARK, pack_id, version, __version__)
    integ['metadata'] = meta
    title = meta['title']
    iid = _create_integration(ix, integ)
    ids, names = {iid}, {}
    for k in content['kvdbs']:
        ids.add(ix.call('POST', CM + '/kvdbs', {'integration': iid, 'resource': k})['message'])
    for d in content['decoders']:
        did = ix.call('POST', CM + '/decoders', {'integration': iid, 'resource': d})['message']
        ids.add(did)
        names[d['name']] = did
    for r in content['rules']:
        r = dict(r)
        r['logsource'] = dict(r.get('logsource') or {}, product=title)
        ids.add(ix.call('POST', CM + '/rules', {'integration': iid, 'resource': r})['message'])
    log.append('draft: created %s (%d decoders, %d kvdbs, %d rules)' % (
        title, len(content['decoders']), len(content['kvdbs']), len(content['rules'])))
    return iid, ids, names


def _update_base(ix, base, log):
    """Bring the shared decoders of an earlier jt-wazuh-mgr up to date, in place (their ids stay, so the
    packs under them are not affected). Returns the ids changed."""
    have = {d.get('name'): d for d in _space_docs(ix, 'decoders', 'draft')}
    changed = set()
    for d in base['decoders']:
        old = have.get(d['name'])
        if not old or all(old.get(k) == v for k, v in d.items() if k != 'metadata'):
            continue
        ix.call('PUT', '%s/decoders/%s' % (CM, old['id']), {'resource': d})
        changed.add(old['id'])
        log.append('draft: updated the shared decoder %s' % d['name'])
    return changed


def _promote(ix, space, ids, log):
    """Promote a space to the next one: draft -> test in full, test -> custom only what touches ids.

    The test space is the staging copy of the draft. Promoting only part of it leaves test with older
    copies (other UUIDs, same names) and the 5.0 engine then refuses the import ("already exists",
    "does not exist"), so draft goes to test whole. Nothing reaches custom unasked."""
    for wait in (1, 3, None):
        preview = ix.call('GET', CM + '/promote?space=' + space)
        changes = preview.get('changes') or (preview.get('message') or {}).get('changes') or {}
        mine = {k: [c for c in v if k == 'policy' or space == 'draft' or c.get('id') in ids] for k, v in changes.items()}
        if not any(mine[k] for k in mine if k != 'policy'):
            return
        try:
            ix.call('POST', CM + '/promote', {'space': space, 'changes': mine})
            break
        except Pack5Error as e:      # the preview can still list what was deleted a moment ago
            if wait is None or 'does not match the content of the spaces' not in str(e):
                raise
            time.sleep(wait)
    log.append('promoted %s -> %s (%d changes)' % (space, 'test' if space == 'draft' else 'custom',
                                                    sum(len(v) for k, v in mine.items() if k != 'policy')))


def _ensure_settings(ix, log):
    cur = ix.call('GET', '/_cluster/settings?include_defaults=true&flat_settings=true')
    merged = {}
    for part in ('defaults', 'persistent', 'transient'):
        merged.update(cur.get(part) or {})
    raise_ = {k: v for k, v in SETTINGS_FLOOR.items() if k in merged and int(merged[k]) < v}
    for k, want in SCRIPT_FLOOR.items():
        have = str(merged.get(k) or '')
        if isinstance(want, tuple):
            n = int(have.split('/')[0]) if re.match(r'^\d+/', have) else 0
            if n < want[0] and have != 'unlimited':
                raise_[k] = '%d/%s' % want
        elif not have.isdigit() or int(have) < want:
            raise_[k] = want
    if raise_:
        ix.call('PUT', '/_cluster/settings', {'persistent': raise_})
        log.append('raised limits: %s' % ', '.join('%s=%s' % kv for kv in sorted(raise_.items())))


def _detector(ix, pack_id, content, log):
    title = content['integration']['metadata']['title']
    q = {'bool': {'filter': [{'match_phrase': {'document.logsource.product': title}}, {'term': {'space.name': 'custom'}}]}}
    rule_ids = [h['_source']['document']['id'] for h in ix.search('wazuh-threatintel-rules-a', q, source=['document.id'])]
    if not rule_ids:
        return
    indices = content['detector'].get('indices') or ['wazuh-events-v5-%s' % content['integration']['category']]
    det = {'type': 'detector', 'name': title, 'detector_type': title, 'enabled': True,
           'schedule': {'period': {'interval': 1, 'unit': 'MINUTES'}},
           'inputs': [{'detector_input': {'description': '%s %s (Wazuh 5.x beta)' % (MARK, pack_id),
                                          'indices': indices, 'custom_rules': [{'id': i} for i in rule_ids],
                                          'pre_packaged_rules': []}}], 'triggers': []}
    ix.call('POST', SA + '/detectors', det)
    log.append('detector %s: %d rules over %s' % (title, len(rule_ids), ', '.join(indices)))


# Alerting bucket-level monitors from a pack's monitors/*.yml (the 4.x frequency and correlation
# rules). Besides count / distinct a monitor may give `exclude`, `metrics` (count, distinct over one or
# more fields, first / last time of a filtered subset) and a painless `condition` over them (needed by
# jt-account-guard's cross-service rules); a FILTER is a match-like dict, `not <field>` keys are
# must_not, a list means any of them.
INDEX = {'findings': 'wazuh-findings-v5-*', 'events': 'wazuh-events-v5-*'}


def _clause(field, val):
    if isinstance(val, dict) and 'phrase' in val:
        ph = val['phrase'] if isinstance(val['phrase'], list) else [val['phrase']]
        return {'bool': {'should': [{'match_phrase': {field: p}} for p in ph], 'minimum_should_match': 1}}
    if isinstance(val, dict) and 'exists' in val:
        q = {'exists': {'field': field}}
        return q if val['exists'] else {'bool': {'must_not': [q]}}
    return {'terms': {field: val}} if isinstance(val, list) else {'term': {field: val}}


def _filter(spec):
    """match-like dict (or list of them: any) -> query"""
    if isinstance(spec, list):
        return {'bool': {'should': [_filter(s) for s in spec], 'minimum_should_match': 1}}
    must, must_not = [], []
    for k, v in (spec or {}).items():
        if k.startswith('not '):
            must_not.append(_clause(k[4:], v))
        else:
            must.append(_clause(k, v))
    if not must and not must_not:
        return {'match_all': {}}
    return {'bool': {'filter': must, 'must_not': must_not}}


def _combo_script(fields):
    fields = fields if isinstance(fields, list) else [fields]
    parts = ["(doc.containsKey('%s') && doc['%s'].size() > 0 ? doc['%s'].value.toString() : '')" % (f, f, f)
             for f in fields]
    return {'source': " + '|' + ".join(parts), 'lang': 'painless'}


def _metric(name, spec):
    """-> (aggregation name, aggregation body, buckets_path)"""
    agg = 'm_' + name
    if 'count' in spec:
        return agg, {'filter': _filter(spec['count'])}, agg + '._count'
    if 'distinct' in spec:
        return agg, {'filter': _filter(spec.get('where', {})),
                     'aggs': {'v': {'cardinality': {'script': _combo_script(spec['distinct'])}}}}, agg + '>v'
    for kind, fn in (('first', 'min'), ('last', 'max')):
        if kind in spec:
            return agg, {'filter': _filter(spec[kind]), 'aggs': {'v': {fn: {'field': '@timestamp'}}}}, agg + '>v'
    raise ValueError('metric %s: unknown spec %r' % (name, spec))


def monitor_body(pack_id, m):
    """One monitors/*.yml entry -> an Alerting bucket-level monitor (format of pack5_dev.py, extended)."""
    src = m['source'] if isinstance(m['source'], list) else [m['source']]
    indices = [INDEX[s] for s in src]
    filters = [_clause(f, v) for f, v in m['match'].items()]
    filters.append({'range': {'@timestamp': {'gte': '{{period_end}}||-%s' % m['window'], 'lte': '{{period_end}}',
                                             'format': 'epoch_millis'}}})
    must_not = [_clause(f, v) for f, v in (m.get('exclude') or {}).items() if v != []]
    sources = [{f.replace('.', '_'): {'terms': {'field': f}}} for f in m['group_by']]
    comp = {'composite': {'size': 1000, 'sources': sources}}
    if 'metrics' in m:
        comp['aggregations'], path = {}, {}
        for name, spec in m['metrics'].items():
            agg, body, p = _metric(name, spec)
            comp['aggregations'][agg] = body
            path[name] = p
        script = re.sub(r'\b(%s)\b' % '|'.join(map(re.escape, m['metrics'])), r'params.\1', m['condition'])
        what = m['condition']
    elif 'distinct' in m:
        comp['aggregations'] = {'distinct': {'cardinality': {'field': m['distinct']['field']}}}
        path, script = {'distinct': 'distinct'}, 'params.distinct >= %d' % m['distinct']['gte']
        what = '%d or more different %s' % (m['distinct']['gte'], m['distinct']['field'])
    else:
        path, script = {'count': '_count'}, 'params.count >= %d' % m['count']
        what = '%d or more' % m['count']
    query = {'bool': {'filter': filters}}
    if must_not:
        query['bool']['must_not'] = must_not
    return {
        'type': 'monitor', 'monitor_type': 'bucket_level_monitor', 'enabled': True,
        'name': '[%s] %s %s' % (pack_id, m['id'], m['title']),
        'schedule': {'period': {'interval': 1, 'unit': 'MINUTES'}},
        'inputs': [{'search': {'indices': indices, 'query': {
            'size': 0, 'query': query, 'aggregations': {'groups': comp}}}}],
        'triggers': [{'bucket_level_trigger': {
            'name': ('%s within %s' % (what, m['window']))[:200], 'severity': SEVERITY[m['level']],
            'condition': {'buckets_path': path, 'parent_bucket_path': 'groups',
                          'script': {'source': script, 'lang': 'painless'}},
            'actions': []}}],
    }


def _monitors(ix, pack_id, content, log, remove_only=False):
    for name, mid in _monitor_names(ix).items():
        if name.startswith('[%s] ' % pack_id):
            ix.call('DELETE', '%s/monitors/%s' % (ALERTING, mid), ok=(200, 404))
    if remove_only:
        return
    for m in content['monitors']:
        ix.call('POST', ALERTING + '/monitors', monitor_body(pack_id, m))
    if content['monitors']:
        log.append('monitors: %d' % len(content['monitors']))


def _delete_detector(ix, title):
    did = _detectors(ix).get(title)
    if did:
        ix.call('DELETE', '%s/detectors/%s' % (SA, did), ok=(200, 404))


# The engine tries the decoders of a policy in the order of its integrations, and one decoder takes a
# line: a pack that decodes broad shapes for its own purpose (every web access, sshd and JSON line for
# the threat lists; every Docker event) would take lines a product pack needs (checked on 5.0.0 GA with
# all 26 packs: jt-ioc first took jt-web's, jt-pmg's and jt-vc-portal's lines). These go last, and
# jt-syslog-relay after them: it keeps the JSON records behind a relay that nobody else took.
# jt-malware-hash goes after the product packs (its file integrity decoder would take jt-zimbra's web
# files) and before jt-ioc, whose decoder takes every Windows event, the Sysmon hashes included.
GENERIC_LAST = ('jt-docker', 'jt-malware-hash', 'jt-ioc', 'jt-syslog-relay')
# (first, then): packs whose decoders accept some of the same lines; the first one's is the exact one
ORDER_PAIRS = (('jt-openvpn', 'jt-opnsense'),)


def _ordered(ix, ids):
    """Integration ids with the broad packs moved to the end (others keep their order)."""
    titles = {d.get('id'): (d.get('metadata') or {}).get('title') for d in _space_docs(ix, 'integrations', 'draft')}
    rank = {t: n for n, t in enumerate(GENERIC_LAST)}
    head = [i for i in ids if titles.get(i) not in rank]
    for first, then in ORDER_PAIRS:
        at = {titles.get(i): n for n, i in enumerate(head)}
        if first in at and then in at and at[first] > at[then]:
            head.insert(at[then], head.pop(at[first]))
    tail = sorted((i for i in ids if titles.get(i) in rank), key=lambda i: rank[titles[i]])
    return head + tail


def _check_titles(pack_id, content):
    """Rule titles are unique within a space: a pack that repeats one stops half way (HTTP 409)."""
    seen = set()
    for r in content['rules']:
        t = (r.get('metadata') or {}).get('title') or r.get('title') or ''
        if t in seen:
            raise Pack5Error('%s has two rules named "%s"; nothing was changed' % (pack_id, t))
        seen.add(t)


def _undo(ix, title, pack_id, content, in_use, log):
    """After a failed installation: take the half-made integration out of draft and test again, because
    one that custom does not have makes every later promotion fail, whichever pack it is for."""
    try:
        gone = _delete_integration_draft(ix, title, log)
        if gone:
            _promote(ix, 'draft', gone, log)
        if in_use:
            _detector(ix, pack_id, content, log)    # the version in use lost its detector above
    except (Pack5Error, OSError) as e:
        return ' Cleaning up failed as well: %s' % str(e)[:200]
    if in_use:
        return (' The installed version keeps working, but it is no longer in the draft space: install '
                'this pack again before you install or remove another one.')
    return ' Nothing of the pack was left behind.'


DRAFT_RESET = ('the draft space no longer has the jt-wazuh-mgr content that is in use (custom); it looks reset. '
               'Bring the draft back in step with custom first, or remove the jt- integrations from custom, then ')


def _resources(integ):
    """The ids of an integration and of everything under it."""
    return {integ['id']}.union(*(integ.get(k) or [] for k in ('rules', 'decoders', 'kvdbs'))) if integ else set()


def install(ix, packs_dir, base_dir, pack_id, version):
    """Install or update one pack. Returns the list of steps taken; raises Pack5Error on the first failure."""
    v5 = os.path.join(packs_dir, pack_id, 'v5')
    if not os.path.isfile(os.path.join(v5, 'integration.yml')):
        raise Pack5Error('%s has no Wazuh 5.x content' % pack_id)
    content, base = load(v5), load(base_dir)
    title = content['integration']['metadata']['title']
    _check_titles(pack_id, content)
    log = []
    _ensure_settings(ix, log)

    pol = policy(ix, 'draft')
    base_integ = integration(ix, BASE_TITLE, 'draft')
    root = pol.get('root_decoder') or ''
    touched = set()
    if not base_integ and integration(ix, BASE_TITLE, 'custom'):
        # the draft was reset (it comes back empty) while custom still has the packs: new copies would
        # collide with them by name when promoted, and the engine's error does not say why
        raise Pack5Error(DRAFT_RESET + 'install again')
    if not base_integ:
        bid, bids, bnames = _create(ix, base, version, BASE_TITLE, log)
        touched |= bids
        root_id = bnames[ROOT_DECODER]
    else:
        bid = base_integ['id']
        root_id = next((d['id'] for d in _space_docs(ix, 'decoders', 'draft', {'match_phrase': {'document.name': ROOT_DECODER}})
                        if d.get('name') == ROOT_DECODER), None)
        touched |= _update_base(ix, base, log)
        if not integration(ix, BASE_TITLE, 'custom'):
            # an earlier first installation failed before it reached custom: the base still has to go there
            touched |= {bid} | set(base_integ.get('decoders') or []) | set(base_integ.get('kvdbs') or [])
    if root and root != root_id:
        raise Pack5Error('the custom space already has a root decoder of its own (%s); jt-wazuh-mgr packs need '
                         'their root %s, so they cannot be installed next to it in this beta' % (root, ROOT_DECODER))

    _delete_detector(ix, title)                     # promotions refuse to leave a detector without rules
    touched |= _delete_integration_draft(ix, title, log)
    # the copy in use (custom) goes too, even when the draft no longer has it: its removal must be
    # promoted with the new copy, or custom ends up with two integrations of the same name
    old = integration(ix, title, 'custom')
    touched |= _resources(old)
    try:
        iid, ids, _ = _create(ix, content, version, pack_id, log)
        touched |= ids

        pol = policy(ix, 'draft')
        order = _ordered(ix, [i for i in (pol.get('integrations') or []) if i != bid])
        meta = dict(pol.get('metadata') or {})
        for k, v in (('author', 'jt-wazuh-mgr'), ('description', 'Custom content'), ('documentation', ''),
                     ('references', ['https://github.com/jasoncheng7115/jt-wazuh-mgr'])):
            meta.setdefault(k, v)
        ix.call('PUT', CM + '/policy/draft', {'resource': {
            'metadata': meta, 'root_decoder': root_id, 'integrations': [bid] + order,
            'filters': pol.get('filters') or [], 'enrichments': pol.get('enrichments') or [], 'enabled': True,
            'index_unclassified_events': bool(pol.get('index_unclassified_events', False)),
            'index_discarded_events': bool(pol.get('index_discarded_events', False))}})

        _promote(ix, 'draft', touched, log)
        _promote(ix, 'test', touched, log)
    except (Pack5Error, OSError) as e:
        said = str(e) if isinstance(e, Pack5Error) else 'Could not reach the indexer: %s.' % type(e).__name__
        raise Pack5Error(said + _undo(ix, title, pack_id, content, old, log))
    _detector(ix, pack_id, content, log)
    _monitors(ix, pack_id, content, log)
    return log


def remove(ix, packs_dir, pack_id):
    v5 = os.path.join(packs_dir, pack_id, 'v5')
    content = load(v5)
    title = content['integration']['metadata']['title']
    log = []
    _monitors(ix, pack_id, content, log, remove_only=True)
    _delete_detector(ix, title)
    gone = _delete_integration_draft(ix, title, log)
    # a removal cut off half way has taken it out of the draft only: what custom still has goes now
    left = _resources(integration(ix, title, 'custom'))
    if left and not gone and not integration(ix, BASE_TITLE, 'draft'):
        raise Pack5Error(DRAFT_RESET + 'remove again')
    gone |= left
    if gone:
        _promote(ix, 'draft', gone, log)
        _promote(ix, 'test', gone, log)
    log.append('removed %s' % pack_id)
    return log


# --- list (KVDB) content refreshed by a pack's updater on the manager -------------------------------
# A 5.x updater (jt-malware-hash, jt-ioc, ...) cannot write the Content Manager: the manager's own
# indexer account has no content_manager permissions. It writes each refreshed KVDB as a full resource
# (the shape of the pack's v5/kvdbs/*.yml) to <home>/var/<pack>/kvdbs/<title>.json; jt-wazuh-mgr uploads
# them with the indexer administrator's account. Only those KVDBs are promoted (draft -> test -> custom):
# an update keeps the KVDB's id, so promoting it alone does not leave same-named copies behind, and
# nobody else's pending draft work is published with it.

KVDB_MAX_BYTES = 100000      # the 5.0 engine refuses a bigger KVDB (HTTP 413); not adjustable


def kvdb_title(resource):
    return ((resource or {}).get('metadata') or {}).get('title') or ''


def pending_kvdbs(home, packs_dir, pack_id):
    """The refreshed KVDB files an updater left for this pack: [(path, resource, problem)].
    problem is '' when the file can be uploaded."""
    directory = os.path.join(home, 'var', pack_id, 'kvdbs')
    if not os.path.isdir(directory):
        return []
    allowed = {kvdb_title(k) for k in load(os.path.join(packs_dir, pack_id, 'v5'))['kvdbs']}
    out = []
    for name in sorted(os.listdir(directory)):
        if not name.endswith('.json'):
            continue
        path = os.path.join(directory, name)
        try:
            with open(path, encoding='utf-8') as fh:
                res = json.load(fh)
        except (OSError, ValueError) as e:
            out.append((path, None, 'unreadable: %s' % e))
            continue
        title, problem = kvdb_title(res), ''
        if title not in allowed:
            problem = 'not a KVDB of this pack (%s)' % (title or 'no metadata.title')
        elif not isinstance(res.get('content'), dict):
            problem = 'no content'
        elif len(json.dumps(res, separators=(', ', ': ')).encode('utf-8')) > KVDB_MAX_BYTES:
            problem = 'larger than %d bytes' % KVDB_MAX_BYTES
        out.append((path, res, problem))
    return out


def _promote_only(ix, space, ids, log):
    preview = ix.call('GET', CM + '/promote?space=' + space)
    changes = preview.get('changes') or (preview.get('message') or {}).get('changes') or {}
    mine = {k: [c for c in v if c.get('id') in ids] for k, v in changes.items() if k != 'policy'}
    if not any(mine.values()):
        return 0
    mine['policy'] = []
    ix.call('POST', CM + '/promote', {'space': space, 'changes': mine})
    n = sum(len(v) for v in mine.values())
    log.append('promoted %s -> %s (%d KVDB)' % (space, 'test' if space == 'draft' else 'custom', n))
    return n


def upload_kvdbs(ix, packs_dir, pack_id, resources):
    """Replace the content of this pack's KVDBs (already installed) with refreshed resources."""
    title = load(os.path.join(packs_dir, pack_id, 'v5'))['integration']['metadata']['title']
    if not integration(ix, title, 'custom'):
        raise Pack5Error('%s is not installed (no integration in the custom space)' % pack_id)
    log, ids = [], set()
    for res in resources:
        name = kvdb_title(res)
        docs = [d for d in _space_docs(ix, 'kvdbs', 'draft', {'match_phrase': {'document.metadata.title': name}})
                if kvdb_title(d) == name]
        if len(docs) != 1:
            raise Pack5Error('KVDB %s: %d copies in the draft space, expected one; reinstall the pack' % (name, len(docs)))
        ix.call('PUT', CM + '/kvdbs/' + docs[0]['id'], {'resource': res})
        ids.add(docs[0]['id'])
        log.append('draft: %s updated (%d keys)' % (name, len(res.get('content') or {})))
    if ids:
        _promote_only(ix, 'draft', ids, log)
        _promote_only(ix, 'test', ids, log)
    return log


# --- browsing the 5.x ruleset and log test (the Rules tab on a 5.x server) -------------------------

BROWSE_KINDS = ('integrations', 'decoders', 'rules', 'kvdbs')
BROWSE_SPACES = ('standard', 'custom', 'test', 'draft')


def browse(ix, kind, space, text='', offset=0, size=100):
    """One page of a space's content (the Content Manager keeps it in wazuh-threatintel-<kind>-a)."""
    if kind not in BROWSE_KINDS or space not in BROWSE_SPACES:
        raise Pack5Error('Unknown kind or space')
    filt = [{'term': {'space.name': space}}]
    if text:
        filt.append({'multi_match': {'query': text, 'type': 'phrase_prefix', 'lenient': True,
                                     'fields': ['document.metadata.title', 'document.name', 'document.sigma_id',
                                                'document.tags', 'document.metadata.description']}})
    # a key-value database can be large: its text is not sent here (kvdb_entries pages through it)
    body = {'size': max(1, min(int(size), 200)), 'from': max(0, int(offset)), 'track_total_hits': True,
            '_source': {'includes': ['document'] if kind == 'kvdbs' else ['document', 'yaml']},
            'query': {'bool': {'filter': filt}}, 'sort': [{'document.metadata.title': {'order': 'asc', 'unmapped_type': 'keyword'}}]}
    res = ix.call('POST', '/wazuh-threatintel-%s-a/_search' % kind, body, ok=(200, 404))
    hits = (res.get('hits') or {})
    rows = []
    for h in hits.get('hits') or []:
        src = h.get('_source') or {}
        d = src.get('document') or {}
        md = d.get('metadata') or {}
        row = {'id': d.get('id') or h.get('_id'), 'title': md.get('title') or d.get('name') or '',
               'description': (md.get('description') or '')[:400], 'enabled': d.get('enabled', True),
               'author': md.get('author') or '', 'yaml': (src.get('yaml') or '')[:200000]}
        if kind == 'decoders':
            row.update(name=d.get('name') or '', parents=d.get('parents') or [])
        elif kind == 'rules':
            row.update(level=d.get('level') or '', sigma_id=d.get('sigma_id') or '', status=d.get('status') or '',
                       tags=d.get('tags') or [], product=(d.get('logsource') or {}).get('product') or '')
        elif kind == 'integrations':
            row.update(category=d.get('category') or '', decoders=len(d.get('decoders') or []),
                       rules=len(d.get('rules') or []), kvdbs=len(d.get('kvdbs') or []))
        elif kind == 'kvdbs':
            content = d.get('content')
            row.update(entries=len(content) if isinstance(content, (dict, list)) else None)
        rows.append(row)
    total = hits.get('total') or {}
    return {'rows': rows, 'total': total.get('value', len(rows)) if isinstance(total, dict) else total,
            'offset': offset, 'kind': kind, 'space': space}


def rule_list(ix):
    """What every rule of the running spaces is about, without its text: for the ATT&CK coverage."""
    fields = ['document.' + f for f in ('id', 'sigma_id', 'enabled', 'tags', 'mitre', 'logsource.product')]
    res = ix.call('POST', '/wazuh-threatintel-rules-a/_search', {
        'size': 10000, '_source': {'includes': fields}, 'query': {'bool': {'filter': [{'terms': {'space.name': ['standard', 'custom']}}]}}})
    return [(h.get('_source') or {}).get('document') or {} for h in (res.get('hits') or {}).get('hits') or []]


def _document(ix, kind, space, doc_id, fields):
    if kind not in BROWSE_KINDS or space not in BROWSE_SPACES or not doc_id:
        raise Pack5Error('Unknown kind or space')
    res = ix.call('POST', '/wazuh-threatintel-%s-a/_search' % kind,
                  {'size': 1, '_source': fields, 'query': {'bool': {'filter': [
                      {'term': {'space.name': space}}, {'term': {'document.id': doc_id}}]}}}, ok=(200, 404))
    hits = ((res.get('hits') or {}).get('hits')) or []
    if not hits:
        raise Pack5Error('This item is no longer in the space; load the list again')
    return hits[0].get('_source') or {}


def item(ix, kind, space, doc_id):
    """One document as text."""
    src = _document(ix, kind, space, doc_id, ['yaml', 'document.name', 'document.metadata.title'])
    d = src.get('document') or {}
    return {'title': (d.get('metadata') or {}).get('title') or d.get('name') or doc_id, 'yaml': (src.get('yaml') or '')[:200000]}


def decoder_parents(ix, space):
    """Every decoder of a space: name, parents, title. The hierarchy needs all of them at once."""
    if space not in BROWSE_SPACES:
        raise Pack5Error('Unknown kind or space')
    rows, after = [], None
    while True:
        body = {'size': 1000, '_source': ['document.id', 'document.name', 'document.parents', 'document.enabled',
                                          'document.metadata.title'],
                'query': {'bool': {'filter': [{'term': {'space.name': space}}]}}, 'sort': [{'document.id': 'asc'}]}
        if after:
            body['search_after'] = after
        res = ix.call('POST', '/wazuh-threatintel-decoders-a/_search', body, ok=(200, 404))
        hits = ((res.get('hits') or {}).get('hits')) or []
        for h in hits:
            d = (h.get('_source') or {}).get('document') or {}
            parents = d.get('parents') or []
            rows.append({'id': d.get('id') or h.get('_id'), 'name': d.get('name') or '',
                         'parents': [parents] if isinstance(parents, str) else list(parents),
                         'title': (d.get('metadata') or {}).get('title') or '', 'enabled': d.get('enabled', True)})
        after = hits[-1].get('sort') if hits else None
        if len(hits) < 1000 or not after or len(rows) >= 20000:
            return rows


def kvdb_entries(ix, space, doc_id, text='', field='both', offset=0, limit=100):
    """One page of a key-value database, in the shape of cdblist.page."""
    if field not in ('both', 'key', 'value'):
        raise Pack5Error('Unknown search field')
    content = (_document(ix, 'kvdbs', space, doc_id, ['document.content']).get('document') or {}).get('content') or {}
    pairs = content.items() if isinstance(content, dict) else enumerate(content)
    entries, low = len(content), text.lower()
    rows = [{'key': str(k), 'value': v if isinstance(v, str) else json.dumps(v, ensure_ascii=False)} for k, v in pairs]
    if low:
        rows = [r for r in rows if (field != 'value' and low in r['key'].lower()) or
                (field != 'key' and low in r['value'].lower())]
    offset, limit = max(0, offset), max(1, min(limit, 500))
    return {'rows': rows[offset:offset + limit], 'total': len(rows), 'entries': entries, 'complete': True,
            'offset': offset, 'limit': limit}


def logtest(ix, event, location, space='standard', queue=1):
    """Decode one log line with a space's decoders and run its rules (the 5.x log test)."""
    if space not in BROWSE_SPACES:
        raise Pack5Error('Unknown space')
    if not event or len(event) > 64000:
        raise Pack5Error('Enter one log line (at most 64,000 characters)')
    body = {'space': space, 'queue': int(queue or 1), 'location': location or 'jt-wazuh-mgr',
            'event': event, 'trace_level': 'NONE'}
    r = ix.call('POST', CM + '/logtest', body, ok=(200, 400))
    msg = r.get('message') if isinstance(r, dict) else None
    if not isinstance(msg, dict):
        raise Pack5Error('The log test answered: %s' % (str(msg or r)[:300]))
    norm = msg.get('normalization') or {}
    det = msg.get('detection') or {}
    # detection runs the rules of one integration: the one whose decoder took the line
    out = norm.get('output') if isinstance(norm, dict) else None
    title = ((out or {}).get('wazuh') or {}).get('integration', {}).get('name') if isinstance(out, dict) else None
    if title and isinstance(det, dict) and det.get('status') == 'skipped':
        integ = integration(ix, title, space)
        if integ and integ.get('id'):
            r2 = ix.call('POST', CM + '/logtest', dict(body, integration=integ['id']), ok=(200, 400))
            m2 = r2.get('message') if isinstance(r2, dict) else None
            if isinstance(m2, dict):
                det = m2.get('detection') or det
    matches = []
    for m in (det.get('matches') or det.get('rules') or []) if isinstance(det, dict) else []:
        rule = m.get('rule') if isinstance(m, dict) else None
        rule = rule or m
        if isinstance(rule, dict):
            matches.append({'title': rule.get('title') or (rule.get('metadata') or {}).get('title') or '',
                            'level': rule.get('level') or '', 'sigma_id': rule.get('sigma_id') or '',
                            'id': rule.get('id') or '', 'tags': rule.get('tags') or [],
                            'conditions': (m.get('matched_conditions') or []) if isinstance(m, dict) else []})
    return {'output': out, 'integration': title, 'detection': {k: v for k, v in det.items() if k != 'matches'}
            if isinstance(det, dict) else det, 'matches': matches}


def decode_line(ix, event, location):
    """The log test in the custom space, then in the standard space; the answer of the space that
    recognised the line, or None. The catch-all integrations of both spaces do not count."""
    for space in ('custom', 'standard'):
        r = logtest(ix, event, location, space=space)
        if r['integration'] and r['integration'] not in ('jt-base', 'wazuh-core'):
            return dict(r, space=space)
    return None


def standard_enabled(ix, name):
    """Whether one of Wazuh's own integrations is switched on; None when there is no such integration."""
    integ = integration(ix, name, 'standard')
    return None if integ is None else bool(integ.get('enabled', True))


def enable_standard(ix, name):
    integ = integration(ix, name, 'standard')
    if integ is None:
        raise Pack5Error('Wazuh has no integration called %s' % name)
    ix.call('PUT', CM + '/integrations/' + integ['id'], {'resource': {'enabled': True}})


# --- active response on 5.x (beta) ------------------------------------------------------------------
# 5.0 removed PUT /active-response. A response is a Notifications channel of type active_response
# (executable, location local / defined-agent / all, stateless or stateful with a timeout) that a
# detector trigger or an Alerting monitor sends to; the indexer queues the request in the
# wazuh-active-responses data stream and the manager hands it to the agents (checked on 5.0.0 GA).

def ar_overview(ix, history=100):
    res = ix.call('GET', '/_plugins/_notifications/configs?config_type=active_response&max_items=500', ok=(200, 404))
    channels = []
    for c in res.get('config_list') or []:
        cfg = c.get('config') or {}
        ar = cfg.get('active_response') or {}
        channels.append({'id': c.get('config_id'), 'name': cfg.get('name') or '', 'description': cfg.get('description') or '',
                         'enabled': cfg.get('is_enabled', False), 'executable': ar.get('executable') or '',
                         'location': ar.get('location') or '', 'agent_id': ar.get('agent_id') or '',
                         'type': ar.get('type') or '', 'timeout': ar.get('stateful_timeout'),
                         'extra_args': ar.get('extra_args') or '', 'used_by': []})
    by_id = {c['id']: c for c in channels}
    det = ix.call('POST', SA + '/detectors/_search', {'size': 500, 'query': {'match_all': {}}}, ok=(200, 404))
    for h in (det.get('hits') or {}).get('hits') or []:
        d = (h.get('_source') or {}).get('detector') or h.get('_source') or {}
        for t in d.get('triggers') or []:
            for a in t.get('actions') or []:
                ch = by_id.get(a.get('destination_id'))
                if ch:
                    ch['used_by'].append({'kind': 'detector', 'name': d.get('name') or '', 'trigger': t.get('name') or '',
                                          'severity': t.get('severity'), 'tags': t.get('tags') or [], 'ids': t.get('ids') or []})
    mon = ix.call('POST', ALERTING + '/monitors/_search', {'size': 500, 'query': {'match_all': {}}}, ok=(200, 404))
    for h in (mon.get('hits') or {}).get('hits') or []:
        m = (h.get('_source') or {}).get('monitor') or h.get('_source') or {}
        for t in m.get('triggers') or []:
            body = next(iter(t.values())) if isinstance(t, dict) and len(t) == 1 else t
            for a in (body or {}).get('actions') or []:
                ch = by_id.get(a.get('destination_id'))
                if ch:
                    ch['used_by'].append({'kind': 'monitor', 'name': m.get('name') or '', 'trigger': (body or {}).get('name') or ''})
    hist = ix.call('POST', '/wazuh-active-responses*/_search',
                   {'size': max(1, min(int(history), 500)), 'sort': [{'@timestamp': {'order': 'desc', 'unmapped_type': 'date'}}]},
                   ok=(200, 404))
    rows = [h.get('_source') or {} for h in (hist.get('hits') or {}).get('hits') or []]
    return {'channels': channels, 'history': rows}
