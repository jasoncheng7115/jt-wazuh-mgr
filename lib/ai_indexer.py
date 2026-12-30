# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Jason Cheng (Jason Tools)
"""Read-only access to the Wazuh indexer for the AI features.

Why the indexer: on a cluster each node writes the alerts of ITS agents to its own
alerts.json (the Windows agents of a site may all be on a worker), so a tool on the
master that reads files sees half of them. The indexer has every node's alerts, the
archives when logall_json is on, and the inventory states (wazuh-states-*), in 4.x and 5.x.

The connection comes from /etc/jt-wazuh-mgr/indexer-ai.json (root, 0600):
    {"url": "https://<indexer>:9200", "username": "...", "password": "...", "ca": "/path/root-ca.pem"}
The account should be read-only: an indexer role with `read` and `view_index_metadata` on
wazuh-alerts-*, wazuh-archives-* and wazuh-states-* only (see docs). This client also refuses
anything but searches and counts on those index families, whatever the account may do.
"""
from __future__ import annotations

import json
import os
import re

import requests

from .ai_store import ai_dir

MAX_RESPONSE_BYTES = 32 * 1024 * 1024
TIMEOUT = 60
# index expression: one or more comma-separated wazuh-alerts-*, wazuh-archives-*, wazuh-states-*
# 5.x (beta): events, findings and active response requests live in their own indices
_ONE = (r'(?:wazuh-(?:alerts|archives)-[0-9a-z.*-]*|wazuh-states-[0-9a-z.*_-]+'
        r'|wazuh-(?:events|findings)-v5-[0-9a-z.*-]*|wazuh-active-responses[0-9a-z.*-]*)')
_INDEX = re.compile(r'^' + _ONE + r'(?:,' + _ONE + r')*$')
_OPS = ('_search', '_count', '_field_caps')


class IndexerError(Exception):
    pass


def conn_path() -> str:
    return os.path.join(ai_dir(), 'indexer-ai.json')


def load_conn() -> dict | None:
    try:
        with open(conn_path(), encoding='utf-8') as fh:
            d = json.load(fh)
    except (OSError, ValueError):
        return None
    if not isinstance(d, dict) or not d.get('url') or not d.get('username'):
        return None
    return d


def public_conn() -> dict:
    c = load_conn()
    if not c:
        return {'configured': False, 'path': conn_path()}
    return {'configured': True, 'path': conn_path(), 'url': c.get('url'), 'username': c.get('username'),
            'ca': c.get('ca') or ''}


def _check(index: str, op: str) -> None:
    if op not in _OPS:
        raise IndexerError('Only searches and counts are allowed')
    if not _INDEX.match(index or ''):
        raise IndexerError('Only wazuh-alerts-*, wazuh-archives-*, wazuh-states-* (and on 5.x the events, findings '
                           'and active response indices) may be read')


def request(index: str, op: str, body: dict | None = None, params: dict | None = None,
            conn: dict | None = None) -> dict:
    """POST <index>/<op> with a JSON body; returns the parsed JSON. Raises IndexerError."""
    _check(index, op)
    notes = None
    if 'wazuh-alerts' in (index or '') and server_major() >= 5:
        # 5.x has no alerts index: read the findings, with the 4.x names translated both ways
        from . import ai_v5
        index = ai_v5.translate_index(index)
        if op in ('_search', '_count') and body:
            if op == '_count':
                body = {'query': ai_v5.translate_body({'query': body.get('query')})[0]['query']} if body.get('query') else body
            else:
                body, notes = ai_v5.translate_body(body)
    states = 'wazuh-states-' in (index or '') and server_major() >= 5
    if states:
        from . import ai_v5
        body = ai_v5.states_body(body)
    c = conn or load_conn()
    if not c:
        raise IndexerError('No indexer connection: create %s' % conn_path())
    url = '%s/%s/%s' % (c['url'].rstrip('/'), index, op)
    verify = c.get('ca') or True
    try:
        r = requests.post(url, json=body or {}, params=params or {}, auth=(c['username'], c.get('password') or ''),
                          verify=verify, timeout=TIMEOUT, allow_redirects=False, stream=True)
        content = r.raw.read(MAX_RESPONSE_BYTES + 1, decode_content=True)
        r.close()
    except requests.exceptions.SSLError as e:
        raise IndexerError('TLS error talking to the indexer: %s' % str(e)[:200])
    except requests.RequestException as e:
        raise IndexerError('Indexer unreachable: %s' % type(e).__name__)
    if len(content) > MAX_RESPONSE_BYTES:
        raise IndexerError('Indexer response too large')
    if r.status_code in (401, 403):
        raise IndexerError('The indexer refused the account (HTTP %d)' % r.status_code)
    if r.status_code >= 300:
        raise IndexerError('Indexer answered HTTP %d: %s' % (r.status_code, content[:300].decode('utf-8', 'replace')))
    try:
        d = json.loads(content.decode('utf-8', 'replace'))
    except ValueError:
        raise IndexerError('Indexer returned something that is not JSON')
    if op in ('_search', '_count'):
        why = partial(d)
        if why:
            raise IndexerError(why)
    if notes is not None:
        from . import ai_v5
        d = ai_v5.translate_response(d, notes)
    if states:
        ai_v5.states_response(d)
    return d


# --- which generation the indexer holds (5.x: beta) -----------------------------------------------

_MAJOR = {'value': None, 'at': 0.0}


def _major_path() -> str:
    from .ai_store import data_dir
    return os.path.join(data_dir(), 'server-major')


def remember_major(major: int) -> None:
    """Written at every web login (the session knows the server version); background work reads it."""
    try:
        os.makedirs(os.path.dirname(_major_path()), exist_ok=True)
        with open(_major_path(), 'w', encoding='utf-8') as fh:
            fh.write(str(int(major)))
        _MAJOR.update(value=int(major), at=0.0)
    except (OSError, ValueError, TypeError):
        pass


def server_major() -> int:
    """4 or 5. JTWM_WAZUH_MAJOR overrides; else the last login's server version; else 4."""
    env = os.environ.get('JTWM_WAZUH_MAJOR')
    if env and env.isdigit():
        return int(env)
    import time
    if _MAJOR['value'] is not None and time.time() - _MAJOR['at'] < 60:
        return _MAJOR['value']
    try:
        with open(_major_path(), encoding='utf-8') as fh:
            v = int(fh.read().strip() or 4)
    except (OSError, ValueError):
        v = 4
    _MAJOR.update(value=v, at=time.time())
    return v


def partial(d) -> str | None:
    """Why a search or count answer is incomplete, or None. OpenSearch answers HTTP 200 with what it
    has when the query timed out or some shards failed; counts and buckets from such an answer are
    too low, so it is refused rather than read as the whole picture."""
    if not isinstance(d, dict):
        return 'The indexer answered with something that is not a search result'
    shards = d.get('_shards') if isinstance(d.get('_shards'), dict) else {}
    failed = int(shards.get('failed') or 0)
    if d.get('timed_out') or failed:
        reasons = []
        for f in shards.get('failures') or []:
            r = ((f or {}).get('reason') or {}) if isinstance(f, dict) else {}
            text = str(r.get('reason') or r.get('type') or '')[:160]
            if text and text not in reasons:
                reasons.append(text)
        return ('The indexer answered with an incomplete result (%s%s); its counts would be too low, so it '
                'was not used. Try a shorter time range, or check the indexer%s' % (
                    'the query timed out' if d.get('timed_out') else '',
                    ('%s%d of %d shards failed' % ('; ' if d.get('timed_out') else '', failed, int(shards.get('total') or 0)))
                    if failed else '',
                    (': ' + '; '.join(reasons[:2])) if reasons else ''))
    return None


def search(index: str, body: dict) -> dict:
    return request(index, '_search', body)


def count(index: str, query: dict | None = None) -> int:
    d = request(index, '_count', {'query': query} if query else {})
    try:            # an answer without the number is not a count of 0
        return int(d['count'])
    except (KeyError, TypeError, ValueError):
        raise IndexerError('The indexer answered the count without a number')


def status() -> dict:
    """What the settings page shows: is the account usable, how many alerts in the last 24
    hours, from how many agents, and the newest alert's time."""
    out = public_conn()
    if not out['configured']:
        out['error'] = 'No indexer connection'
        return out
    try:
        d = search('wazuh-alerts-*', {
            'size': 0, 'track_total_hits': True,
            'query': {'range': {'timestamp': {'gte': 'now-24h'}}},
            'aggs': {'agents': {'cardinality': {'field': 'agent.id'}},
                     'nodes': {'terms': {'field': 'manager.name', 'size': 10}},
                     'newest': {'max': {'field': 'timestamp'}}}})
        out.update(ok=True, alerts_24h=int(((d.get('hits') or {}).get('total') or {}).get('value') or 0),
                   agents_24h=int(((d.get('aggregations') or {}).get('agents') or {}).get('value') or 0),
                   nodes=[b.get('key') for b in ((d.get('aggregations') or {}).get('nodes') or {}).get('buckets') or []],
                   newest=((d.get('aggregations') or {}).get('newest') or {}).get('value_as_string') or '')
    except IndexerError as e:
        out.update(ok=False, error=str(e))
    return out


# ---- how far back the alerts go ----------------------------------------------------------
# Old indices are deleted by the indexer's retention policy; a link to a range before the oldest
# alert opens an empty page in the dashboard. Asked at most every 10 minutes (2 after a failure).
_OLDEST = {'value': None, 'ts': 0.0, 'ok': False}
OLDEST_TTL = 600
OLDEST_FAIL_TTL = 120


def oldest_alert(now: float | None = None) -> str | None:
    """The time (ISO) of the oldest alert the indexer still holds, or None when unknown."""
    import time as _time
    now = _time.time() if now is None else now
    if now - _OLDEST['ts'] < (OLDEST_TTL if _OLDEST['ok'] else OLDEST_FAIL_TTL):
        return _OLDEST['value']
    try:       # a 1970 timestamp from a broken clock is not the start of the data
        d = search('wazuh-alerts-*', {'size': 0, 'query': {'range': {'timestamp': {'gte': '2000-01-01T00:00:00Z'}}},
                                      'aggs': {'o': {'min': {'field': 'timestamp'}}}})
        v = ((d.get('aggregations') or {}).get('o') or {}).get('value_as_string')
        _OLDEST.update(value=v or None, ts=now, ok=True)
    except Exception:
        _OLDEST.update(value=None, ts=now, ok=False)
    return _OLDEST['value']


def _when(v):
    from datetime import datetime, timezone
    s = str(v or '').strip()
    if not s:
        return None
    s = s.replace('Z', '+00:00')
    if len(s) >= 5 and s[-5] in '+-' and s[-3] != ':' and 'T' in s:    # +0800 -> +08:00
        s = s[:-2] + ':' + s[-2:]
    try:
        d = datetime.fromisoformat(s)
    except ValueError:
        return None
    return d if d.tzinfo else d.replace(tzinfo=timezone.utc)


def retention_of(frm, to, oldest) -> str | None:
    """'expired' when the whole range is older than the oldest alert kept, 'partial' when it starts
    before it, None when it is all there or unknown."""
    o, f, t = _when(oldest), _when(frm), _when(to)
    if not o or not f or not t:
        return None
    if t < o:
        return 'expired'
    if f < o:
        return 'partial'
    return None
