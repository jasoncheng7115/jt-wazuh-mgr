# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Jason Cheng (Jason Tools)
"""Threat intelligence lookups for the AI: the site's MISP and Cortex (both off by default).

The model never decides whether an address or a hash is known bad from memory: the analysis and
the investigation ask these, by program, and give the answers to the model as evidence.

* MISP (read-only key): attributes with that value (event, threat level, tags, to_ids) and the
  warninglists that match it (a value on a warninglist is a known benign/common one). Self-signed
  certificates are pinned by their SHA-256 fingerprint instead of turning checks off.
* Cortex (key with read + analyze): the configured analyzers for the value's type; the verdict is
  the most severe taxonomy level of their reports. Only lookup analyzers are allowed: a *Scan*
  analyzer submits the value or file to a third party and is refused. A daily cap protects the
  analyzers' own quotas.

What is sent out: public addresses only (never private, loopback, reserved or this site's
agents), file hashes, and domains outside the site's internal domains. Results are cached
(CACHE_HOURS) so a busy incident does not repeat the same lookups. Every lookup is audited.
"""
from __future__ import annotations

import ipaddress
import json
import re
import time

import requests
from requests.adapters import HTTPAdapter

MASK = '********'
CACHE_HOURS = 6
TIMEOUT = 20
DEFAULT_ANALYZERS = ['AbuseIPDB_1_0', 'AbuseFinder_3_0', 'VirusTotal_GetReport_3_1']
DEFAULTS = {
    'misp': {'enabled': False, 'url': '', 'api_key': '', 'fingerprint': '', 'verify_ssl': True},
    'cortex': {'enabled': False, 'url': '', 'api_key': '', 'fingerprint': '', 'verify_ssl': True,
               'analyzers': list(DEFAULT_ANALYZERS), 'max_per_day': 200, 'wait_seconds': 60},
}
_HASH = re.compile(r'^(?:[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64})$')
_DOMAIN = re.compile(r'^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$', re.I)
_FP = re.compile(r'^[0-9A-Fa-f:]{64,95}$')


class IntelError(Exception):
    pass


# ---- settings ------------------------------------------------------------------------------

def _url(v: str, what: str) -> str:
    v = str(v or '').strip().rstrip('/')
    if v and not re.match(r'^https?://[A-Za-z0-9.\[\]:-]+(/\S*)?$', v):
        raise ValueError('The %s address must start with http:// or https://' % what)
    return v[:300]


def clean(new: dict, old: dict | None) -> dict:
    """The intel settings to store. A masked key keeps the stored one only for the same address."""
    old = old if isinstance(old, dict) else {}
    out = {}
    for name in ('misp', 'cortex'):
        cur = dict(DEFAULTS[name])
        cur.update(old.get(name) or {})
        given = (new or {}).get(name)
        if not isinstance(given, dict):
            out[name] = cur
            continue
        url = _url(given.get('url', cur['url']), name.upper() if name == 'misp' else 'Cortex')
        if name == 'cortex' and url and not url.endswith('/api'):
            url += '/api'          # Cortex answers its API under /api only
        key = str(given.get('api_key') or '')
        if key == MASK:
            key = cur.get('api_key', '') if url == cur.get('url') else ''
        fp = str(given.get('fingerprint') or '').strip().upper().replace(' ', '')
        if fp and not _FP.match(fp):
            raise ValueError('The certificate fingerprint must be a SHA-256 fingerprint (64 hex digits)')
        item = {'enabled': bool(given.get('enabled')), 'url': url, 'api_key': key[:200], 'fingerprint': fp,
                'verify_ssl': given.get('verify_ssl') is not False}
        if name == 'cortex':
            names = given.get('analyzers', cur.get('analyzers'))
            if isinstance(names, str):
                names = re.split(r'[\s,]+', names)
            names = [str(n).strip() for n in names or [] if re.match(r'^[A-Za-z0-9_.-]{1,80}$', str(n).strip())]
            bad = [n for n in names if 'scan' in n.lower()]
            if bad:
                raise ValueError('Scan analyzers send the value or file to a third party and are not allowed: %s'
                                 % ', '.join(bad))
            item['analyzers'] = names[:20]
            for k, lo, hi, d in (('max_per_day', 0, 5000, 200), ('wait_seconds', 10, 300, 60)):
                try:
                    item[k] = max(lo, min(hi, int(given.get(k, cur.get(k, d)))))
                except (TypeError, ValueError):
                    item[k] = d
        if item['enabled'] and not (item['url'] and item['api_key']):
            raise ValueError('Give the %s address and API key before turning it on' % ('MISP' if name == 'misp' else 'Cortex'))
        out[name] = item
    return out


def public(intel: dict | None) -> dict:
    out = {}
    for name in ('misp', 'cortex'):
        cur = dict(DEFAULTS[name])
        cur.update((intel or {}).get(name) or {})
        cur['api_key'] = MASK if cur.get('api_key') else ''
        out[name] = cur
    return out


def enabled(settings: dict) -> bool:
    i = (settings or {}).get('intel') or {}
    return bool((i.get('misp') or {}).get('enabled') or (i.get('cortex') or {}).get('enabled'))


# ---- what may be looked up -----------------------------------------------------------------

def kind_of(value: str) -> str | None:
    v = str(value or '').strip()
    try:
        ipaddress.ip_address(v)
        return 'ip'
    except ValueError:
        pass
    if _HASH.match(v):
        return 'hash'
    if _DOMAIN.match(v):
        return 'domain'
    return None


def refusal(value: str, settings: dict, own_addresses=()) -> str | None:
    """Why this value may not be sent to the intel services, or None."""
    v = str(value or '').strip()
    k = kind_of(v)
    if not k:
        return 'only an IP address, a file hash (MD5, SHA-1, SHA-256) or a domain can be looked up'
    if k == 'ip':
        ip = ipaddress.ip_address(v)
        if not ip.is_global or ip.is_multicast or ip.is_reserved:
            return 'private and reserved addresses are never sent out'
        if v in {str(x) for x in own_addresses or ()}:
            return "this is one of the site's own addresses"
        from . import ai_known
        if ai_known.is_own(v, settings):
            return "this is one of the site's own public addresses"
    if k == 'domain':
        low = v.lower()
        for d in ((settings or {}).get('websearch') or {}).get('internal_domains') or []:
            if low == d or low.endswith('.' + d):
                return 'domains of the site are never sent out'
    return None


# ---- HTTP with an optional pinned certificate ----------------------------------------------

class _Pinned(HTTPAdapter):
    def __init__(self, fingerprint: str, **kw):
        self._fp = fingerprint.replace(':', '').lower()
        super().__init__(**kw)

    def init_poolmanager(self, *a, **kw):
        kw['assert_fingerprint'] = self._fp
        return super().init_poolmanager(*a, **kw)


def _session(cfg: dict):
    s = requests.Session()
    verify = cfg.get('verify_ssl', True)
    if cfg.get('fingerprint') and str(cfg.get('url', '')).startswith('https://'):
        s.mount('https://', _Pinned(cfg['fingerprint']))
        verify = False                   # the pinned fingerprint is the check
    return s, verify


def _call(cfg: dict, method: str, path: str, body=None, auth_header='Authorization', bearer=False, timeout=TIMEOUT):
    s, verify = _session(cfg)
    h = {'Accept': 'application/json', auth_header: ('Bearer ' + cfg['api_key']) if bearer else cfg['api_key']}
    if body is not None:          # Cortex refuses a JSON content type with no body (GET)
        h['Content-Type'] = 'application/json'
    try:
        r = s.request(method, cfg['url'] + path, headers=h, data=json.dumps(body) if body is not None else None,
                      verify=verify, timeout=timeout, allow_redirects=False)
    except requests.exceptions.SSLError as e:
        raise IntelError('TLS check failed (certificate or fingerprint): %s' % str(e)[:160])
    except requests.RequestException as e:
        raise IntelError('cannot reach %s (%s)' % (cfg['url'], type(e).__name__))
    if r.status_code in (401, 403):
        raise IntelError('the service refused the API key (HTTP %d)' % r.status_code)
    if r.status_code >= 300:
        raise IntelError('HTTP %d: %s' % (r.status_code, r.text[:200]))
    try:
        return r.json()
    except ValueError:
        raise IntelError('the answer is not JSON')


# ---- MISP ------------------------------------------------------------------------------------

def misp_lookup(cfg: dict, value: str) -> dict:
    d = _call(cfg, 'POST', '/attributes/restSearch',
              {'returnFormat': 'json', 'value': value, 'limit': 20, 'includeEventTags': True, 'deleted': False})
    attrs = ((d.get('response') or {}).get('Attribute') if isinstance(d, dict) else None) or []
    hits, events = [], set()
    for a in attrs[:20]:
        ev = a.get('Event') or {}
        events.add(str(a.get('event_id')))
        hits.append({'event_id': a.get('event_id'), 'event': str(ev.get('info') or '')[:160],
                     'threat_level': {'1': 'high', '2': 'medium', '3': 'low', '4': 'undefined'}.get(str(ev.get('threat_level_id')), ''),
                     'category': a.get('category'), 'type': a.get('type'), 'to_ids': bool(a.get('to_ids')),
                     'date': ev.get('date') or '',
                     'tags': sorted({t.get('name') for t in (a.get('Tag') or []) + (ev.get('Tag') or []) if t.get('name')})[:10]})
    warn = []
    try:
        w = _call(cfg, 'POST', '/warninglists/checkValue', [value])
        for _v, lists in (w.items() if isinstance(w, dict) else []):
            warn += [str(x.get('name'))[:120] for x in lists or [] if isinstance(x, dict)]
    except IntelError:
        pass
    return {'source': 'MISP', 'matches': len(attrs), 'events': len(events - {'None'}), 'hits': hits,
            'warninglists': warn[:10],
            'meaning': ('on a MISP warninglist (common or benign values)' if warn else
                        'in MISP threat data' if attrs else 'not in MISP')}


# ---- Cortex ----------------------------------------------------------------------------------

LEVELS = ('info', 'safe', 'suspicious', 'malicious')


def _cortex_type(kind: str, value: str) -> str:
    return {'ip': 'ip', 'hash': 'hash', 'domain': 'domain'}.get(kind, kind)


def cortex_analyze(cfg: dict, value: str, kind: str) -> dict:
    dtype = _cortex_type(kind, value)
    available = _call(cfg, 'GET', '/analyzer/type/%s' % dtype, bearer=True)
    wanted = set(cfg.get('analyzers') or DEFAULT_ANALYZERS)
    results, worst = [], None
    for an in available if isinstance(available, list) else []:
        name = str(an.get('name') or '')
        if name not in wanted or 'scan' in name.lower():
            continue
        job = _call(cfg, 'POST', '/analyzer/%s/run' % an.get('id'),
                    {'data': value, 'dataType': dtype, 'tlp': 2, 'pap': 2, 'message': 'jt-wazuh-mgr'}, bearer=True)
        rep = _call(cfg, 'GET', '/job/%s/waitreport?atMost=%dsecond' % (job.get('id'), int(cfg.get('wait_seconds') or 60)),
                    bearer=True, timeout=int(cfg.get('wait_seconds') or 60) + 15)
        taxes = (((rep.get('report') or {}).get('summary') or {}).get('taxonomies') or []) if isinstance(rep, dict) else []
        lv = [str(t.get('level') or '').lower() for t in taxes]
        top = max((x for x in lv if x in LEVELS), key=LEVELS.index, default=None)
        if top and (worst is None or LEVELS.index(top) > LEVELS.index(worst)):
            worst = top
        results.append({'analyzer': name, 'status': rep.get('status') if isinstance(rep, dict) else '',
                        'level': top, 'taxonomies': [{'namespace': t.get('namespace'), 'predicate': t.get('predicate'),
                                                      'value': str(t.get('value'))[:80], 'level': t.get('level')}
                                                     for t in taxes[:6]]})
    return {'source': 'Cortex', 'verdict': worst or 'no verdict', 'analyzers': results,
            'meaning': 'the most severe level the analyzers gave: info < safe < suspicious < malicious'}


# ---- lookups with cache, quota and audit -----------------------------------------------------

def _cache_get(kind: str, value: str):
    from . import ai_store
    rows = ai_store._read('SELECT ts, result FROM intel_cache WHERE kind=? AND value=?', (kind, value))
    if rows and time.time() - float(rows[0][0]) < CACHE_HOURS * 3600:
        try:
            return json.loads(rows[0][1])
        except ValueError:
            return None
    return None


def _cache_put(kind: str, value: str, result: dict) -> None:
    from . import ai_store
    ai_store._write('INSERT OR REPLACE INTO intel_cache (kind, value, ts, result) VALUES (?,?,?,?)',
                    (kind, value, time.time(), json.dumps(result, ensure_ascii=False, default=str)[:20000]))


def cached_bad(values) -> dict:
    """{value: why} of the values an earlier Cortex lookup called malicious, whatever its age within a week. Asks nobody."""
    from . import ai_store
    want, out = set(values), {}
    for v, text in ai_store._read("SELECT value, result FROM intel_cache WHERE kind='cortex' AND ts>?", (time.time() - 7 * 86400,)):
        if v not in want:
            continue
        try:
            d = json.loads(text)
        except ValueError:
            continue
        if d.get('verdict') == 'malicious':
            out[v] = ', '.join('%s %s: %s' % (x.get('namespace'), x.get('predicate'), x.get('value')) for a in d.get('analyzers') or []
                               for x in a.get('taxonomies') or [] if x.get('level') == 'malicious')[:200] or 'malicious'
    return out


def cortex_runs_today() -> int:
    from . import ai_store
    start = time.mktime(time.localtime()[:3] + (0, 0, 0, 0, 0, -1))
    return int((ai_store._read("SELECT COUNT(*) FROM intel_cache WHERE kind='cortex' AND ts>=?", (start,)) or [[0]])[0][0])


def lookup(settings: dict, value: str, user: str = 'ai', own_addresses=()) -> dict:
    """{value, kind, misp?, cortex?, errors[]} or {refused}. Never raises for a service error."""
    value = str(value or '').strip()
    why = refusal(value, settings, own_addresses)
    if why:
        return {'value': value, 'refused': why}
    from . import ai_store
    kind = kind_of(value)
    intel = (settings or {}).get('intel') or {}
    out = {'value': value, 'kind': kind, 'errors': []}
    m = dict(DEFAULTS['misp']); m.update(intel.get('misp') or {})
    if m.get('enabled') and m.get('url') and m.get('api_key'):
        got = _cache_get('misp', value)
        if got is None:
            try:
                got = misp_lookup(m, value)
                _cache_put('misp', value, got)
                ai_store.audit(user, 'intel_lookup', {'service': 'misp', 'value': value, 'matches': got.get('matches')})
            except IntelError as e:
                out['errors'].append('MISP: %s' % e)
        if got is not None:
            out['misp'] = got
    c = dict(DEFAULTS['cortex']); c.update(intel.get('cortex') or {})
    if c.get('enabled') and c.get('url') and c.get('api_key') and kind in ('ip', 'hash', 'domain'):
        got = _cache_get('cortex', value)
        if got is None:
            if cortex_runs_today() >= int(c.get('max_per_day') or 0):
                out['errors'].append('Cortex: the daily limit of lookups is used up')
            else:
                try:
                    got = cortex_analyze(c, value, kind)
                    _cache_put('cortex', value, got)
                    ai_store.audit(user, 'intel_lookup', {'service': 'cortex', 'value': value, 'verdict': got.get('verdict')})
                except IntelError as e:
                    out['errors'].append('Cortex: %s' % e)
        if got is not None:
            out['cortex'] = got
    if 'misp' not in out and 'cortex' not in out and not out['errors']:
        out['errors'].append('no intel service is turned on')
    return out


def probe(cfg_name: str, cfg: dict) -> dict:
    """The Test button: one harmless request, no lookup."""
    t0 = time.monotonic()
    if cfg_name == 'misp':
        d = _call(cfg, 'GET', '/servers/getVersion')
        return {'ok': True, 'version': (d or {}).get('version', ''), 'elapsed_ms': int((time.monotonic() - t0) * 1000)}
    d = _call(cfg, 'GET', '/analyzer', bearer=True)
    names = sorted(str(a.get('name')) for a in d) if isinstance(d, list) else []
    return {'ok': True, 'analyzers': names, 'elapsed_ms': int((time.monotonic() - t0) * 1000)}
