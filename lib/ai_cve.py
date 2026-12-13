# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Jason Cheng (Jason Tools)
"""CVE lookup for the AI, off by default (settings `cve_lookup.enabled`).

A model cannot know a CVE published after it was trained, and a web search for a fresh CVE id mostly
returns aggregator pages. The authoritative records are three public APIs, each asked for ONE CVE id:

- NVD CVE API 2.0: description, CVSS, CWE, affected products (CPE), references, CISA's KEV fields.
- CISA Known Exploited Vulnerabilities catalog (one JSON file, about 2 MB): exploited in the wild,
  date added, due date, required action, ransomware use. Downloaded at most every KEV_TTL seconds
  and kept in memory; a failed download keeps the last catalog and says how old it is.
- Microsoft Security Response Center update guide API: title, severity, exploited / publicly
  disclosed, and per product the KB article and the fixed build.

Only a CVE id leaves (CVE_RE), so nothing internal can go out with it; the URLs are fixed. NVD is
asked one request at a time and once more after a timeout (parallel requests were measured
timing out). A source that fails is reported as not answered, never as "no such CVE": only when
every source answered and none knows the id is it called unknown.
"""
from __future__ import annotations

import json
import re
import threading
import time

import requests

MASK = '********'
CVE_RE = re.compile(r'^CVE-\d{4}-\d{4,8}$')
MAX_IDS = 5
NVD_URL = 'https://services.nvd.nist.gov/rest/json/cves/2.0'
KEV_URL = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json'
MSRC_URL = 'https://api.msrc.microsoft.com/sug/v2.0/en-US'
NVD_PAGE = 'https://nvd.nist.gov/vuln/detail/'
MSRC_PAGE = 'https://msrc.microsoft.com/update-guide/vulnerability/'
KEV_PAGE = 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog'
SOURCES = ('nvd', 'kev', 'msrc')
MAX_BYTES = {'nvd': 5_000_000, 'kev': 25_000_000, 'msrc': 3_000_000}
KEV_TTL = 6 * 3600
MAX_REFS = 10
MAX_PRODUCTS = 25
TEXT_MAX = 1500
DEFAULTS = {'enabled': False, 'nvd': True, 'kev': True, 'msrc': True, 'nvd_api_key': '', 'timeout_seconds': 20,
            'verify_ssl': True}
_kev = {'at': 0.0, 'by_id': None, 'version': '', 'error': ''}
_kev_lock = threading.Lock()
_nvd_lock = threading.Lock()


class CveError(Exception):
    """A source could not answer."""


# ---- settings ------------------------------------------------------------------------------

def clean(new: dict, old: dict | None) -> dict:
    """The stored settings; a masked NVD key keeps the stored one, `nvd_api_key_clear` removes it."""
    cur = dict(DEFAULTS)
    cur.update(old or {})
    new = new if isinstance(new, dict) else {}
    out = {'enabled': bool(new.get('enabled', cur['enabled']))}
    for s in SOURCES:
        out[s] = bool(new.get(s, cur[s]))
    key = str(new.get('nvd_api_key', MASK) or '')
    out['nvd_api_key'] = '' if new.get('nvd_api_key_clear') else (cur.get('nvd_api_key', '') if key == MASK else key.strip()[:100])
    try:
        out['timeout_seconds'] = max(5, min(120, int(new.get('timeout_seconds', cur['timeout_seconds']))))
    except (TypeError, ValueError):
        out['timeout_seconds'] = 20
    out['verify_ssl'] = new.get('verify_ssl', cur['verify_ssl']) is not False
    if out['enabled'] and not any(out[s] for s in SOURCES):
        raise ValueError('Turn on at least one source (NVD, CISA KEV or Microsoft) before turning the CVE lookup on')
    return out


def public(cfg: dict | None) -> dict:
    out = dict(DEFAULTS)
    out.update(cfg or {})
    out['nvd_api_key'] = MASK if out.get('nvd_api_key') else ''
    return out


def ready(cfg: dict | None) -> bool:
    cfg = cfg or {}
    return bool(cfg.get('enabled') and any(cfg.get(s) for s in SOURCES))


def normalize_ids(raw) -> tuple:
    """(valid ids upper-cased and de-duplicated, refused inputs). Accepts a list or a text."""
    items = raw if isinstance(raw, list) else re.split(r'[\s,;]+', str(raw or ''))
    ok, bad = [], []
    for x in items:
        s = str(x or '').strip().upper()
        if not s:
            continue
        if CVE_RE.match(s):
            if s not in ok:
                ok.append(s)
        else:
            bad.append(s[:40])
    return ok, bad


def _clip(s, n=TEXT_MAX) -> str:
    s = re.sub(r'<[^>]+>', ' ', str(s or ''))           # MSRC descriptions are HTML
    s = re.sub(r'\s+', ' ', s).strip()
    return s if len(s) <= n else s[:n - 1] + '…'


def _get_json(cfg: dict, src: str, url: str, params=None, headers=None):
    t = float(max(5, min(int(cfg.get('timeout_seconds') or 20), 120)))
    h = {'Accept': 'application/json', 'User-Agent': 'jt-wazuh-mgr'}
    h.update(headers or {})
    try:
        r = requests.get(url, params=params, headers=h, timeout=(min(t, 10.0), t), verify=cfg.get('verify_ssl', True),
                         allow_redirects=False, stream=True)
        if r.status_code == 404:
            r.close()
            return None
        if r.status_code in (403, 429):
            r.close()
            raise CveError('%s refused the request (HTTP %d, rate limit)' % (src.upper(), r.status_code))
        if r.status_code >= 400:
            r.close()
            raise CveError('%s answered HTTP %d' % (src.upper(), r.status_code))
        buf = bytearray()
        for chunk in r.iter_content(65536):
            buf += chunk
            if len(buf) > MAX_BYTES[src]:
                r.close()
                raise CveError('%s answer is too large' % src.upper())
    except requests.Timeout as e:
        raise CveError('%s did not answer in time' % src.upper()) from e
    except requests.RequestException as e:
        raise CveError('%s could not be reached: %s' % (src.upper(), type(e).__name__)) from e
    try:
        return json.loads(bytes(buf))
    except ValueError as e:
        raise CveError('%s answer is not JSON' % src.upper()) from e


# ---- NVD -------------------------------------------------------------------------------------

def _nvd_products(conf, desc: str = '') -> list:
    """'vendor product version (range)' per vulnerable CPE match, the products the description names first."""
    out = []
    for c in conf or []:
        for node in (c or {}).get('nodes') or []:
            for m in node.get('cpeMatch') or []:
                if not m.get('vulnerable'):
                    continue
                parts = str(m.get('criteria') or '').split(':')
                if len(parts) < 6:
                    continue
                name = ('%s %s' % (parts[3], parts[4])).replace('_', ' ')
                ver = parts[5] if parts[5] not in ('*', '-') else ''
                rng = []
                for k, op in (('versionStartIncluding', '>='), ('versionStartExcluding', '>'),
                              ('versionEndIncluding', '<='), ('versionEndExcluding', '<')):
                    if m.get(k):
                        rng.append('%s %s' % (op, m[k]))
                s = name + ((' ' + ver) if ver else '') + ((' (%s)' % ', '.join(rng)) if rng else '')
                if s not in out:
                    out.append(s)
    words = set(re.findall(r'[a-z0-9]{3,}', desc.lower()))
    named = [p for p in out if words & set(re.findall(r'[a-z0-9]{3,}', p.split(' (')[0].lower()))]
    return named + [p for p in out if p not in named]


def parse_nvd(data: dict, cve: str) -> dict:
    vulns = (data or {}).get('vulnerabilities') or []
    if not vulns:
        return {'found': False}
    v = (vulns[0] or {}).get('cve') or {}
    desc = next((d.get('value') for d in v.get('descriptions') or [] if d.get('lang') == 'en'), '')
    cvss = []
    for key, ver in (('cvssMetricV40', '4.0'), ('cvssMetricV31', '3.1'), ('cvssMetricV30', '3.0'), ('cvssMetricV2', '2.0')):
        for m in (v.get('metrics') or {}).get(key) or []:
            d = m.get('cvssData') or {}
            cvss.append({'version': ver, 'score': d.get('baseScore'), 'severity': d.get('baseSeverity') or m.get('baseSeverity'),
                         'vector': d.get('vectorString'),
                         'by': 'NVD' if m.get('type') == 'Primary'
                         else (str(m.get('source'))[:60] if '@' in str(m.get('source') or '') else 'secondary')})
    cwe = sorted({d.get('value') for w in v.get('weaknesses') or [] for d in w.get('description') or []
                  if str(d.get('value') or '').startswith('CWE-')})
    prods = _nvd_products(v.get('configurations'), desc)
    out = {'found': True, 'url': NVD_PAGE + cve, 'published': v.get('published'), 'last_modified': v.get('lastModified'),
           'status': v.get('vulnStatus'), 'description': _clip(desc), 'cvss': cvss[:4], 'cwe': cwe[:6],
           'products': prods[:MAX_PRODUCTS], 'products_total': len(prods),
           'references': [{'url': r.get('url'), 'tags': (r.get('tags') or [])[:4]}
                          for r in (v.get('references') or [])[:MAX_REFS]
                          if str(r.get('url') or '').startswith(('https://', 'http://'))]}
    if v.get('cisaExploitAdd'):
        out['cisa_kev'] = {'added': v.get('cisaExploitAdd'), 'due': v.get('cisaActionDue'),
                           'name': v.get('cisaVulnerabilityName'), 'action': _clip(v.get('cisaRequiredAction'), 400)}
    return out


def nvd(cfg: dict, cve: str) -> dict:
    key = str(cfg.get('nvd_api_key') or '').strip()
    with _nvd_lock:
        for attempt in (1, 2):
            try:
                data = _get_json(cfg, 'nvd', NVD_URL, params={'cveId': cve}, headers={'apiKey': key} if key else None)
                break
            except CveError as e:
                if attempt == 2 or 'in time' not in str(e):
                    raise
    return parse_nvd(data or {}, cve)


# ---- CISA KEV --------------------------------------------------------------------------------

def parse_kev(data: dict) -> tuple:
    by_id = {}
    for e in (data or {}).get('vulnerabilities') or []:
        cid = str((e or {}).get('cveID') or '').upper()
        if CVE_RE.match(cid):
            by_id[cid] = e
    if not by_id:
        raise CveError('The CISA KEV catalog is empty or not in the expected format')
    return by_id, str((data or {}).get('catalogVersion') or '')


def _kev_catalog(cfg: dict, force: bool = False) -> tuple:
    with _kev_lock:
        now = time.monotonic()
        if force or _kev['by_id'] is None or now - _kev['at'] > KEV_TTL:
            try:
                by_id, ver = parse_kev(_get_json(cfg, 'kev', KEV_URL) or {})
                _kev.update(at=now, by_id=by_id, version=ver, error='')
            except CveError as e:
                if _kev['by_id'] is None:
                    raise
                _kev['error'] = str(e)
        return _kev['by_id'], _kev['version'], now - _kev['at'], _kev['error']


def kev(cfg: dict, cve: str) -> dict:
    by_id, ver, age, warn = _kev_catalog(cfg)
    e = by_id.get(cve)
    out = {'listed': bool(e), 'catalog_version': ver, 'url': KEV_PAGE}
    if warn:
        out['warning'] = 'Catalog %d h old: %s' % (int(age // 3600), warn)
    if e:
        out.update(name=e.get('vulnerabilityName'), vendor=e.get('vendorProject'), product=e.get('product'),
                   added=e.get('dateAdded'), due=e.get('dueDate'), action=_clip(e.get('requiredAction'), 400),
                   ransomware=e.get('knownRansomwareCampaignUse'), description=_clip(e.get('shortDescription'), 600),
                   cwe=(e.get('cwes') or [])[:4])
    return out


# ---- MSRC ------------------------------------------------------------------------------------

def parse_msrc(vuln: dict, prods: dict, cve: str) -> dict:
    vs = (vuln or {}).get('value') or []
    if not vs:
        return {'found': False}
    v = vs[0]
    products = []
    for p in (prods or {}).get('value') or []:
        kbs = p.get('kbArticles') or []
        products.append({'product': p.get('product'), 'platform': p.get('platform') or '',
                         'kb': [str(k.get('articleName')) for k in kbs if k.get('articleName')][:3],
                         'fixed_build': next((k.get('fixedBuildNumber') for k in kbs if k.get('fixedBuildNumber')), ''),
                         'status': p.get('productStatus') or ''})
    return {'found': True, 'url': MSRC_PAGE + cve, 'title': v.get('cveTitle'), 'released': v.get('releaseDate'),
            'revised': v.get('latestRevisionDate'), 'severity': v.get('severity'), 'impact': v.get('impact'),
            'exploited': v.get('exploited'), 'publicly_disclosed': v.get('publiclyDisclosed'),
            'score': v.get('baseScore'), 'vector': v.get('vectorString'), 'description': _clip(v.get('description')),
            'products': products[:MAX_PRODUCTS], 'products_total': len(products)}


def msrc(cfg: dict, cve: str) -> dict:
    flt = {'$filter': "cveNumber eq '%s'" % cve}         # cve matched CVE_RE: no quote can get in
    vuln = _get_json(cfg, 'msrc', MSRC_URL + '/vulnerability', params=flt)
    if not (vuln or {}).get('value'):
        return {'found': False}
    prods = _get_json(cfg, 'msrc', MSRC_URL + '/affectedProduct', params=flt)
    return parse_msrc(vuln, prods or {}, cve)


# ---- one call --------------------------------------------------------------------------------

_RUN = {'nvd': nvd, 'kev': kev, 'msrc': msrc}


def _one(cfg: dict, cve: str) -> dict:
    srcs = [s for s in SOURCES if cfg.get(s)]
    out = {'cve': cve}
    for s in srcs:
        try:
            out[s] = _RUN[s](cfg, cve)
        except CveError as e:
            out[s] = {'error': str(e)}
        except Exception as e:      # a source never takes the others down
            out[s] = {'error': '%s lookup failed: %s' % (s.upper(), type(e).__name__)}
    found = [s for s in srcs if (out[s].get('found') or out[s].get('listed'))]
    out['found_in'] = found
    if not found and all('error' not in out[s] for s in srcs):
        out['note'] = 'No source knows this CVE id: it may not be published yet, or the id may be wrong.'
    return out


def lookup(cfg: dict, ids) -> dict:
    ok, bad = normalize_ids(ids)
    if not ok:
        raise CveError('Give one or more CVE ids such as CVE-2021-44228')
    if len(ok) > MAX_IDS:
        raise CveError('At most %d CVE ids per call' % MAX_IDS)
    out = {'results': [_one(cfg, c) for c in ok], 'sources': [s for s in SOURCES if cfg.get(s)],
           'note': 'Official records only. Quote them with their URL; the alerts and the inventory still have to '
                   'show whether this site is affected.'}
    if bad:
        out['refused'] = bad
    return out


def brief(out: dict) -> list:
    """What a call record keeps: per CVE the sources that know it, the score, KEV and the links, no text."""
    rows = []
    for r in (out or {}).get('results') or []:
        n = r.get('nvd') or {}
        k = r.get('kev') or {}
        m = r.get('msrc') or {}
        top = (n.get('cvss') or [{}])[0]
        rows.append({'id': r.get('cve'), 'found_in': r.get('found_in') or [], 'score': top.get('score') or m.get('score'),
                     'severity': top.get('severity') or m.get('severity'), 'kev': bool(k.get('listed')),
                     'kev_added': k.get('added') or (n.get('cisa_kev') or {}).get('added'),
                     'exploited': m.get('exploited'),
                     'errors': [str(x.get('error'))[:120] for x in (n, k, m) if x.get('error')],
                     'links': [u for u in (n.get('url'), m.get('url'), k.get('url') if k.get('listed') else None) if u]})
    return rows


def probe(cfg: dict) -> dict:
    """Settings test: look up CVE-2021-44228 (in all three sources) and report each source."""
    out = {}
    for s in SOURCES:
        if not cfg.get(s):
            continue
        t0 = time.monotonic()
        try:
            if s == 'kev':
                _kev_catalog(cfg, force=True)
            r = _RUN[s](cfg, 'CVE-2021-44228')
            ok = bool(r.get('found') or r.get('listed'))
            out[s] = {'ok': ok, 'ms': int((time.monotonic() - t0) * 1000), 'error': '' if ok else 'The test CVE was not found'}
        except CveError as e:
            out[s] = {'ok': False, 'ms': int((time.monotonic() - t0) * 1000), 'error': str(e)}
    return out
