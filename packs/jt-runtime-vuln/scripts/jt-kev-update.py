#!/usr/bin/env python3
# jt-kev-update - keep a CDB list of CISA's Known Exploited Vulnerabilities
# Part of the jt-runtime-vuln rule pack (jt-wazuh-mgr).  AGPL-3.0-or-later, Jason Tools Co., Ltd.
"""Write etc/lists/jt-kev (one CVE per line) from CISA's KEV catalogue, so that
rule 133200 can raise any Wazuh vulnerability detection of a known exploited
CVE to level 12, whatever severity the feed gives it (or none yet).

Downloads at most once a day with If-Modified-Since, from CISA and, when that
fails, from CISA's own GitHub mirror. A catalogue that parses to fewer than
half the entries of the last good one is refused, and the list is left alone.
After a change the ruleset of this node is reloaded (that recompiles the CDB
list); cluster workers get the file from the master and reload through their
own jt-ioc --reload-if-stale job, or a cron line running this script with
--reload-if-changed. Problems are written to analysisd's queue as events for
rules 133210-133213.

    jt-kev-update.py --wazuh-path /var/ossec              normal run (cron, master)
    jt-kev-update.py --wazuh-path /var/ossec --check      print what would change
    jt-kev-update.py --wazuh-path /var/ossec --reload-if-changed   (cluster workers)

Wazuh 5.x (beta; --wazuh-path /var/wazuh-manager): there is no analysisd and no CDB list, and the
vulnerability detections are documents in the indexer (wazuh-states-vulnerabilities). The same list
file is kept, and after each run the script itself compares the vulnerability state with it and hands
one event per new agent, CVE and package to the engine (jt5.emit, location jt-runtime) for the Sigma
rule 133200; the first run sends one summary instead (133235). Runs on the master only; on a worker it
exits quietly. --reload-if-changed does nothing on 5.x.
"""

import argparse
import json
import os
import re
import socket
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.request

VERSION = '1.0'
PROG = 'jt-kev-update'
LIST_NAME = 'jt-kev'
URLS = ('https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json',
        'https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json')
FETCH_EVERY = 20 * 3600
STALE_DAYS = 7
STALE_REMIND = 3 * 86400
TIMEOUT = 60
CVE = re.compile(r'^CVE-\d{4}-\d{4,}$')
SYSTEM_CA_BUNDLES = ('/etc/ssl/certs/ca-certificates.crt', '/etc/pki/tls/certs/ca-bundle.crt',
                     '/etc/ssl/ca-bundle.pem', '/etc/ssl/cert.pem', '/usr/local/share/certs/ca-root-nss.crt')


def log(msg):
    sys.stderr.write('%s %s: %s\n' % (time.strftime('%Y-%m-%d %H:%M:%S'), PROG, msg))


def verifying_context():
    context = ssl.create_default_context()
    if not context.cert_store_stats().get('x509_ca'):
        for bundle in SYSTEM_CA_BUNDLES:
            if os.path.isfile(bundle):
                try:
                    context.load_verify_locations(cafile=bundle)
                    break
                except (ssl.SSLError, OSError):
                    continue
    return context


def fetch(urls, since=None):
    """(catalogue dict or None if not modified, url, last-modified) or raises."""
    errors = []
    for url in urls:
        headers = {'User-Agent': '%s/%s (jt-wazuh-mgr)' % (PROG, VERSION)}
        if since:
            headers['If-Modified-Since'] = since
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=TIMEOUT,
                                        context=verifying_context()) as r:
                return json.loads(r.read().decode('utf-8')), url, r.headers.get('Last-Modified') or ''
        except urllib.error.HTTPError as exc:
            if exc.code == 304:
                return None, url, since
            errors.append('%s: HTTP %d' % (url, exc.code))
        except Exception as exc:
            errors.append('%s: %s' % (url, exc))
    raise OSError('; '.join(errors))


def build(catalogue):
    """CDB body: "CVE-YYYY-NNNN:vendor product (added YYYY-MM-DD)", sorted."""
    lines = {}
    for v in catalogue.get('vulnerabilities') or []:
        cve = str(v.get('cveID') or '').strip().upper()
        if not CVE.match(cve):
            continue
        label = '%s %s (added %s)' % (v.get('vendorProject') or '', v.get('product') or '', v.get('dateAdded') or '')
        label = re.sub(r'[^\w .()/+-]', ' ', label)          # no ':' or quotes in a CDB value
        lines[cve] = ' '.join(label.split())[:120]
    return ''.join('%s:%s\n' % (k, lines[k]) for k in sorted(lines)), len(lines)


def write_list(path, body):
    tmp = path + '.jt-new.tmp'        # .tmp: skipped by the cluster, never used by the compiler
    with open(tmp, 'w', encoding='utf-8') as fh:
        fh.write(body)
    try:
        import grp
        import pwd
        os.chown(tmp, pwd.getpwnam('wazuh').pw_uid, grp.getgrnam('wazuh').gr_gid)
    except Exception:
        pass
    os.chmod(tmp, 0o660)
    os.replace(tmp, path)


def reload_ruleset(wazuh):
    python = os.path.join(wazuh, 'framework', 'python', 'bin', 'python3')
    code = ('import asyncio\n'
            'from wazuh.core.analysis import send_reload_ruleset_msg as s\n'
            'r = asyncio.run(s({"module": "api"}))\n'
            'print("ok" if r.success else "failed", "; ".join(r.warnings or r.errors or []))\n')
    try:
        out = subprocess.run([python, '-c', code], capture_output=True, text=True, timeout=300)
    except Exception as exc:
        log('ruleset reload failed: %s' % exc)
        return False
    result = ((out.stdout or '').strip().splitlines() or [(out.stderr or '').strip()[-200:]])[-1]
    log('ruleset reload: %s' % result)
    return result.startswith('ok')


def send(wazuh, event):
    msg = '1:jt-runtime:%s' % json.dumps({'jt_runtime': dict(event, event='kev')}, sort_keys=True,
                                          separators=(',', ':'))
    s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    try:
        s.connect(os.path.join(wazuh, 'queue', 'sockets', 'queue'))
        s.send(msg.encode('utf-8'))
    finally:
        s.close()


def load_state(path):
    try:
        with open(path, encoding='utf-8') as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return {}


def save_state(path, state):
    tmp = path + '.tmp'
    with open(tmp, 'w', encoding='utf-8') as fh:
        json.dump(state, fh, sort_keys=True)
    os.replace(tmp, path)


def report(wazuh, state, now, ok, detail='', send_fn=None):
    """failing once, stale (list older than STALE_DAYS) every three days, recovered once."""
    send = send_fn or globals()['send']
    h = state.setdefault('health', {})
    if ok:
        state['ok'] = now
        if h.get('failing_since'):
            send(wazuh, {'state': 'recovered', 'hours': int((now - h['failing_since']) / 3600)})
        state['health'] = {}
        return
    if not h.get('failing_since'):
        h['failing_since'] = now
        send(wazuh, {'state': 'failing', 'detail': detail[:300]})
    age_days = (now - state.get('ok', now)) / 86400
    if age_days >= STALE_DAYS and now - h.get('stale_reported', 0) >= STALE_REMIND:
        h['stale_reported'] = now
        send(wazuh, {'state': 'stale', 'days': int(age_days), 'detail': detail[:300]})


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split('\n\n')[0])
    ap.add_argument('--wazuh-path', default='/var/ossec')
    ap.add_argument('--url', action='append', help='catalogue URL (repeatable; default CISA, then its GitHub mirror)')
    ap.add_argument('--force', action='store_true', help='download even if fetched within 20 hours')
    ap.add_argument('--check', action='store_true', help='download and compare, write nothing')
    ap.add_argument('--reload-if-changed', action='store_true',
                    help='cluster worker: no download; reload when the list the master synced changed')
    args = ap.parse_args(argv)
    wazuh = args.wazuh_path
    if is_5x(wazuh):
        return main5(args)
    path = os.path.join(wazuh, 'etc', 'lists', LIST_NAME)
    state_path = os.path.join(wazuh, 'var', 'jt-kev.state')
    state = load_state(state_path)
    now = int(time.time())
    state.setdefault('ok', now)        # staleness counts from the first run

    if args.reload_if_changed:
        try:
            mtime = os.path.getmtime(path)
        except OSError:
            return 0
        if mtime > state.get('reloaded_mtime', 0) + 0.001 and reload_ruleset(wazuh):
            state['reloaded_mtime'] = mtime
            save_state(state_path, state)
        return 0

    if not args.force and not args.check and now - state.get('fetched', 0) < FETCH_EVERY \
            and os.path.isfile(path):
        return 0
    try:
        catalogue, url, modified = fetch(args.url or URLS, None if (args.force or args.check or not os.path.isfile(path))
                                         else state.get('last_modified'))
    except OSError as exc:
        log('download failed: %s' % exc)
        if not args.check:
            report(wazuh, state, now, False, str(exc))
            save_state(state_path, state)
        return 1
    state['fetched'] = now
    if catalogue is None:
        log('not modified since %s' % state.get('last_modified'))
        report(wazuh, state, now, True)
        save_state(state_path, state)
        return 0
    body, count = build(catalogue)
    last = state.get('count', 0)
    if count < 100 or (last and count < last // 2):
        msg = 'refused: %d entries from %s (last good list had %d)' % (count, url, last)
        log(msg)
        if not args.check:
            report(wazuh, state, now, False, msg)
            save_state(state_path, state)
        return 1
    try:
        with open(path, encoding='utf-8') as fh:
            old = fh.read()
    except OSError:
        old = ''
    added = sorted(set(re.findall(r'^(CVE-[^:]+):', body, re.M)) - set(re.findall(r'^(CVE-[^:]+):', old, re.M)))
    if args.check:
        print('%d entries (%s), %d new: %s' % (count, catalogue.get('catalogVersion', '?'), len(added),
                                               ' '.join(added[:20])))
        return 0
    state.update(last_modified=modified, count=count, catalog=catalogue.get('catalogVersion', ''))
    if body != old:
        write_list(path, body)
        state['written'] = now
        log('%s: %d CVEs, %d new (catalogue %s)' % (path, count, len(added), state['catalog']))
        if reload_ruleset(wazuh):
            state['reloaded_mtime'] = os.path.getmtime(path)
    report(wazuh, state, now, True)
    save_state(state_path, state)
    return 0


# ---------------------------------------------------------------- Wazuh 5.x (beta)
# The 4.x code above is unchanged; main() hands a 5.x tree to main5(). The manager I/O goes through
# jt5.py (installed next to this script; in the repository packs5-base/scripts/).

VULN_INDEX = 'wazuh-states-vulnerabilities*'
VULN_FIELDS = ['vulnerability.id', 'vulnerability.severity', 'vulnerability.score.base',
               'vulnerability.scanner.condition', 'vulnerability.detected_at', 'package.name',
               'package.version', 'package.type', 'wazuh.agent.id', 'wazuh.agent.name']
MAX_MATCH_EVENTS = 200        # per run; the rest are reported on the next run
TERMS_CHUNK = 1000            # CVE ids per terms query


def is_5x(wazuh):
    """A 5.x manager tree: the engine binary of the new layout is there (same test as jt5.is_5x)."""
    return os.path.exists(os.path.join(wazuh, 'bin', 'wazuh-manager-analysisd'))


def load_jt5():
    here = os.path.dirname(os.path.abspath(__file__))
    for d in (here, os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(here))), 'packs5-base', 'scripts')):
        if os.path.isfile(os.path.join(d, 'jt5.py')):
            if d not in sys.path:
                sys.path.insert(0, d)
            break
    import jt5
    return jt5


def message5(event):
    """The body a 4.x event had after "1:jt-runtime:"; kev_match events keep their own event name."""
    body = dict(event) if event.get('event') == 'kev_match' else dict(event, event='kev')
    return json.dumps({'jt_runtime': body}, sort_keys=True, separators=(',', ':'))


def emit5(jt5, events):
    msgs = [message5(e) for e in events]
    for i in range(0, len(msgs), 200):
        ok, detail = jt5.emit_many('jt-runtime', msgs[i:i + 200])
        if not ok:
            raise OSError(detail)


def read_list(path):
    """{CVE: label} from the list file (the 4.x CDB body)."""
    try:
        with open(path, encoding='utf-8') as fh:
            return dict(m.groups() for m in re.finditer(r'^(CVE-\d{4}-\d{4,}):(.*)$', fh.read(), re.M))
    except OSError:
        return {}


def _get(doc, dotted):
    for part in dotted.split('.'):
        if not isinstance(doc, dict):
            return None
        doc = doc.get(part)
    return doc


def vulnerable(ix, cves):
    """{agent|cve|package: match event} for every document of the vulnerability state whose CVE is listed."""
    out = {}
    ids = sorted(cves)
    for i in range(0, len(ids), TERMS_CHUNK):
        q = {'bool': {'filter': [{'terms': {'vulnerability.id': ids[i:i + TERMS_CHUNK]}}]}}
        for h in ix.scan(VULN_INDEX, query=q, source=VULN_FIELDS):
            src = h.get('_source') or {}
            cve = str(_get(src, 'vulnerability.id') or '')
            aid = str(_get(src, 'wazuh.agent.id') or '')
            pkg = str(_get(src, 'package.name') or '')
            if cve not in cves or not aid:
                continue
            ev = {'event': 'kev_match', 'change': 'new', 'agent_id': aid,
                  'agent_name': str(_get(src, 'wazuh.agent.name') or ''), 'cve': cve,
                  'severity': str(_get(src, 'vulnerability.severity') or ''), 'package': pkg,
                  'version': str(_get(src, 'package.version') or ''),
                  'package_type': str(_get(src, 'package.type') or ''),
                  'condition': str(_get(src, 'vulnerability.scanner.condition') or '')[:200],
                  'detected_at': str(_get(src, 'vulnerability.detected_at') or ''), 'kev': cves[cve][:120]}
            score = _get(src, 'vulnerability.score.base')
            if isinstance(score, (int, float)) and not isinstance(score, bool):
                ev['score'] = score
            out['%s|%s|%s' % (aid, cve, pkg)] = ev
    return out


def kev_check(jt5, state, cves, now, dry=False):
    """Events for the KEV matches not reported yet. The first run summarises what is already there in
    one event (4.x did not replay existing detections either); a match that disappears is forgotten, so
    it is reported again if it comes back."""
    try:
        found = vulnerable(jt5.Indexer(), cves) if cves else {}
    except Exception as exc:
        detail = '%s: %s' % (type(exc).__name__, exc)
        log('vulnerability state: %s' % detail)
        h = state.setdefault('check_health', {})
        if not h.get('failing_since') or now - h.get('reported', 0) >= STALE_REMIND:
            h.setdefault('failing_since', now)
            h['reported'] = now
            return [{'state': 'index_error', 'detail': detail[:300]}]
        return []
    state['check_health'] = {}
    if not cves:
        return []
    seen = state.get('kev_seen')
    events = []
    if seen is None:
        if found:
            agents = sorted({k.split('|', 1)[0] for k in found})
            listed = sorted({e['cve'] for e in found.values()})
            events.append({'state': 'baseline', 'count': len(found), 'agents': len(agents),
                           'cves': ','.join(listed[:12]) + (',...' if len(listed) > 12 else ''),
                           'summary': '%d known exploited vulnerabilities (CISA KEV) on %d agents were already '
                                      'present when the 5.x KEV check started: %s'
                                      % (len(found), len(agents), ','.join(listed[:12]) +
                                         (',...' if len(listed) > 12 else ''))})
        new_seen = {k: now for k in found}
    else:
        new_seen = {k: v for k, v in seen.items() if k in found}
        for key in sorted(k for k in found if k not in seen)[:MAX_MATCH_EVENTS]:
            events.append(found[key])
            new_seen[key] = now
    if not dry:
        state['kev_seen'] = new_seen
    return events


def main5(args, jt5=None):
    """5.x: keep the list file, then report the KEV matches of the vulnerability state."""
    jt5 = jt5 or load_jt5()
    wazuh = args.wazuh_path
    if not jt5.is_master():
        log('5.x cluster worker: the KEV check runs on the master (the vulnerability state is cluster wide)')
        return 0
    if args.reload_if_changed:
        return 0                       # no CDB list and no analysisd on 5.x
    path = os.path.join(wazuh, 'etc', 'lists', LIST_NAME)
    state_path = os.path.join(wazuh, 'var', 'jt-kev.state')
    for d in (os.path.dirname(path), os.path.dirname(state_path)):
        os.makedirs(d, exist_ok=True)
    state = load_state(state_path)
    now = int(time.time())
    state.setdefault('ok', now)
    events = []

    def collect(_wazuh, event):
        events.append(event)

    rc = 0
    due = args.force or args.check or now - state.get('fetched', 0) >= FETCH_EVERY or not os.path.isfile(path)
    if due:
        try:
            catalogue, url, modified = fetch(args.url or URLS, None if (args.force or args.check or not os.path.isfile(path))
                                             else state.get('last_modified'))
        except OSError as exc:
            log('download failed: %s' % exc)
            catalogue, rc = False, 1
            if not args.check:
                report(wazuh, state, now, False, str(exc), send_fn=collect)
        if catalogue is None:
            state['fetched'] = now
            log('not modified since %s' % state.get('last_modified'))
            report(wazuh, state, now, True, send_fn=collect)
        elif catalogue:
            state['fetched'] = now
            body, count = build(catalogue)
            last = state.get('count', 0)
            if count < 100 or (last and count < last // 2):
                msg = 'refused: %d entries from %s (last good list had %d)' % (count, url, last)
                log(msg)
                rc = 1
                if not args.check:
                    report(wazuh, state, now, False, msg, send_fn=collect)
            elif args.check:
                old = set(read_list(path))
                added = sorted(set(re.findall(r'^(CVE-[^:]+):', body, re.M)) - old)
                print('%d entries (%s), %d new: %s' % (count, catalogue.get('catalogVersion', '?'), len(added),
                                                       ' '.join(added[:20])))
            else:
                state.update(last_modified=modified, count=count, catalog=catalogue.get('catalogVersion', ''))
                try:
                    with open(path, encoding='utf-8') as fh:
                        old = fh.read()
                except OSError:
                    old = ''
                if body != old:
                    write_list(path, body)
                    state['written'] = now
                    log('%s: %d CVEs (catalogue %s)' % (path, count, state['catalog']))
                report(wazuh, state, now, True, send_fn=collect)
    matches = kev_check(jt5, state, read_list(path), now, dry=args.check)
    if args.check:
        for e in matches:
            print(message5(e))
        return rc
    events += matches
    try:
        emit5(jt5, events)
    except OSError as exc:
        log('cannot hand events to the engine: %s' % exc)
        return 2
    save_state(state_path, state)
    log('%d KEV matches reported, %d events' % (sum(1 for e in events if e.get('event') == 'kev_match'), len(events)))
    return rc


if __name__ == '__main__':
    sys.exit(main())
