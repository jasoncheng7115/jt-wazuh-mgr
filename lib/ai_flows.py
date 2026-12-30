# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Jason Cheng (Jason Tools)
"""Response plans: what is always done when a case of a certain kind opens.

A person writes a plan: when it applies (alert level, rules, agents, words of the description) and its steps,
in order. When a case fits, the steps run once per opening of the case, and each result is written to the
case's history. Only cases opened after the plan was turned on count.

The steps are a fixed list, and none of them changes a host by itself:
  task, note, owner, priority    work inside the case
  notify                         a message to the notification channels
  investigate                    the AI investigation (read-only tools; the token limits apply)
  block                          PROPOSES to block the outside addresses of the case's alerts; a person approves
                                 each one with their own Wazuh session, and ai_actions checks it again then
There is no step that runs a command, and no way to skip the approval here.
"""
from __future__ import annotations

import fnmatch
import json
import logging
import re
import threading
import time
from datetime import datetime, timedelta, timezone

from . import ai_actions, ai_casework, ai_cases, ai_indexer, ai_notify, ai_store

log = logging.getLogger('jtwm.ai.flows')
STEPS = ('task', 'note', 'owner', 'priority', 'notify', 'investigate', 'block')
MAX_FLOWS, MAX_STEPS = 50, 20
MAX_BLOCKS = 5                       # proposals of one step
WHO = 'plan'                         # who the case's history names
_KEYS = ('id', 'name', 'enabled', 'since', 'reopened', 'cond', 'steps', 'updated', 'by')
_lock = threading.Lock()


class FlowError(Exception):
    pass


def _tables() -> None:
    ai_store.ensure('CREATE TABLE IF NOT EXISTS flow (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT, enabled INTEGER, since REAL, '
                    'reopened INTEGER, cond TEXT, steps TEXT, updated REAL, by TEXT)',
                    'CREATE TABLE IF NOT EXISTS flow_run (id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, flow_id INTEGER, name TEXT, '
                    'case_id INTEGER, opened REAL, by TEXT, results TEXT)',
                    'CREATE INDEX IF NOT EXISTS flow_run_case ON flow_run(case_id)')


# ---- what a plan may say ---------------------------------------------------------------------

def _lines(v, what: str, most: int = 50, size: int = 100) -> list:
    v = re.split(r'[\n,]', v) if isinstance(v, str) else v
    if not isinstance(v, (list, tuple, type(None))):
        raise FlowError('%s: a list, one per line' % what)
    out = [str(x).strip() for x in v or [] if str(x).strip()]
    if len(out) > most or any(len(x) > size or any(ord(c) < 32 for c in x) for x in out):
        raise FlowError('%s: at most %d entries of %d characters' % (what, most, size))
    return list(dict.fromkeys(out))


def _rules(v) -> list:
    out = []
    for x in _lines(v, 'Rules', 100, 20):
        m = re.match(r'^(\d{1,8})(?:\s*-\s*(\d{1,8}))?$', x)
        if not m or (m.group(2) and int(m.group(2)) < int(m.group(1))):
            raise FlowError('Rules: a rule ID or a range such as 100100-100199')
        out.append('-'.join(g for g in m.groups() if g))
    return out


def _step(s, i: int) -> dict:
    s = s if isinstance(s, dict) else {}
    kind = s.get('do')
    if kind not in STEPS:
        raise FlowError('Step %d: choose what to do' % i)
    out = {'do': kind}
    if kind in ('task', 'note', 'owner', 'notify'):
        text = str(s.get('text') or '').strip()
        size = 64 if kind == 'owner' else 1000
        if (not text and kind != 'notify') or len(text) > size or (kind == 'owner' and any(ord(c) < 32 for c in text)):
            raise FlowError('Step %d: write 1 to %d characters' % (i, size))
        out['text'] = text
    if kind == 'task':
        out['required'] = bool(s.get('required'))
    if kind == 'priority':
        try:
            out['value'] = int(s.get('value'))
        except (TypeError, ValueError):
            out['value'] = 0
        if out['value'] not in (1, 2, 3, 4):
            raise FlowError('Step %d: priority 1-4' % i)
    return out


def clean(raw: dict) -> dict:
    raw = raw if isinstance(raw, dict) else {}
    name = str(raw.get('name') or '').strip()
    if not name or len(name) > 100 or any(ord(c) < 32 for c in name):
        raise FlowError('Give the plan a name of at most 100 characters')
    c = raw.get('cond') if isinstance(raw.get('cond'), dict) else {}
    try:
        level = int(c.get('level') or 0)
    except (TypeError, ValueError):
        level = -1
    if not 0 <= level <= 16:
        raise FlowError('The level is a number from 0 to 16')
    cond = {'level': level, 'rules': _rules(c.get('rules')), 'agents': _lines(c.get('agents'), 'Agents'), 'words': _lines(c.get('words'), 'Words')}
    if not any(cond.values()):
        raise FlowError('Say when the plan applies: a level, rules, agents or words')
    steps = raw.get('steps')
    if not isinstance(steps, list) or not 1 <= len(steps) <= MAX_STEPS:
        raise FlowError('A plan has 1 to %d steps' % MAX_STEPS)
    return {'name': name, 'enabled': bool(raw.get('enabled')), 'reopened': bool(raw.get('reopened')), 'cond': cond,
            'steps': [_step(s, i) for i, s in enumerate(steps, 1)]}


# ---- storage -----------------------------------------------------------------------------------

def _row(r) -> dict:
    d = dict(zip(_KEYS, r))
    d['cond'], d['steps'] = json.loads(d['cond']), json.loads(d['steps'])
    d['enabled'], d['reopened'] = bool(d['enabled']), bool(d['reopened'])
    return d


def listing() -> list:
    _tables()
    return [_row(r) for r in ai_store._read('SELECT %s FROM flow ORDER BY id' % ', '.join(_KEYS), ())]


def get(fid) -> dict:
    d = next((f for f in listing() if str(f['id']) == str(fid)), None)
    if not d:
        raise FlowError('Not found')
    return d


def save(raw: dict, user: str, fid=None, known=None) -> dict:
    """Stores a plan. `known` is the `updated` the editor started from: a plan someone else changed since is not overwritten."""
    new = clean(raw)
    now = time.time()
    with _lock:
        old = get(fid) if fid is not None else None
        if old and known is not None and abs(float(known) - (old['updated'] or 0)) > 0.0005:
            raise FlowError('Someone else changed this plan after you opened it')
        if any(f['name'].lower() == new['name'].lower() and f['id'] != (old or {}).get('id') for f in listing()):
            raise FlowError('There is a plan with this name already')
        # only cases opened from now on: turning a plan on does not run it on everything that is open
        since = old['since'] if old and old['enabled'] and new['enabled'] else now
        vals = (new['name'], int(new['enabled']), since, int(new['reopened']), json.dumps(new['cond'], ensure_ascii=False),
                json.dumps(new['steps'], ensure_ascii=False), now, str(user)[:64])
        if old:
            ai_store._write('UPDATE flow SET name=?, enabled=?, since=?, reopened=?, cond=?, steps=?, updated=?, by=? WHERE id=?', vals + (old['id'],))
            return get(old['id'])
        if len(listing()) >= MAX_FLOWS:
            raise FlowError('At most %d plans' % MAX_FLOWS)
        return get(ai_store._write('INSERT INTO flow (name, enabled, since, reopened, cond, steps, updated, by) VALUES (?,?,?,?,?,?,?,?)', vals))


def delete(fid) -> dict:
    d = get(fid)
    ai_store._write('DELETE FROM flow WHERE id=?', (d['id'],))
    return d


def runs(case_id=None, limit: int = 50) -> list:
    _tables()
    keys = ('id', 'ts', 'flow_id', 'name', 'case_id', 'by', 'results')
    rows = ai_store._read('SELECT %s FROM flow_run %s ORDER BY id DESC LIMIT ?' % (', '.join(keys), 'WHERE case_id=?' if case_id is not None else ''),
                          ((int(case_id),) if case_id is not None else ()) + (int(limit),))
    out = [dict(zip(keys, r)) for r in rows]
    for d in out:
        d['results'] = json.loads(d['results'] or '[]')
    return out


# ---- does it apply? ------------------------------------------------------------------------------

def _member_fits(m: dict, c: dict) -> bool:
    if int(m.get('level') or 0) < c['level']:
        return False
    if c['rules']:
        try:
            rid = int(m.get('rule_id'))
        except (TypeError, ValueError):
            return False
        if not any(int(r.split('-')[0]) <= rid <= int(r.split('-')[-1]) for r in c['rules']):
            return False
    name = str(m.get('agent_name') or '').lower()
    if c['agents'] and not any(fnmatch.fnmatchcase(name, a.lower()) for a in c['agents']):
        return False
    text = str(m.get('description') or '').lower()
    return not c['words'] or any(w.lower() in text for w in c['words'])


def fits(flow: dict, case: dict) -> bool:
    """One incident of the case has to meet every condition. A case a person opened has no incidents and fits none."""
    return any(_member_fits(m, flow['cond']) for m in case.get('members') or [])


def preview(raw: dict, limit: int = 500) -> dict:
    """The stored cases a plan would have run on, newest first."""
    plan = clean(raw)
    rows = ai_cases.list_cases('all', limit)
    hit = [c for c in rows if fits(plan, c)]
    return {'cases': [{'id': c['id'], 'title': c['title'], 'level': c['level'], 'ts': c['ts'], 'status': c['status']} for c in hit[:20]],
            'matching': len(hit), 'of': len(rows)}


# ---- the steps -------------------------------------------------------------------------------------

def _names(case: dict, kind: str) -> list:
    return [e.split(':', 1)[1] for e in case.get('entities') or [] if str(e).startswith(kind + ':')]


def _fill(text: str, case: dict) -> str:
    agents = list(dict.fromkeys(m.get('agent_name') or str(m.get('agent_id')) for m in case.get('members') or []))
    vals = {'case': '#%s' % case.get('id'), 'title': case.get('title') or '', 'agents': ', '.join(agents[:10]),
            'sources': ', '.join(_names(case, 'source')[:10]) or '-', 'accounts': ', '.join(_names(case, 'account')[:10]) or '-'}
    return re.sub(r'\{(%s)\}' % '|'.join(vals), lambda m: vals[m.group(1)], text)


def _item(cid: int, kind: str, text: str, required: bool = False) -> None:
    """Written directly: a program's entry does not count as somebody taking the case (ai_casework._touch)."""
    ai_casework._room(cid)
    ai_store._write('INSERT INTO case_item (case_id, kind, ts, by, text, required) VALUES (?,?,?,?,?,?)',
                    (int(cid), kind, time.time(), WHO, text[:ai_casework.MAX_TEXT], 1 if required else 0))


def outside_sources(case: dict) -> list:
    """[(address, agent id, rule id, alerts)] of the source addresses in the case's own alerts."""
    members = (case.get('members') or [])[:60]
    if not members:
        return []
    pairs = [{'bool': {'filter': [{'term': {'rule.id': m['rule_id']}}, {'term': {'agent.id': m['agent_id']}}]}} for m in members]
    now = datetime.now(timezone.utc)
    span = {'gte': ai_cases._iso((ai_cases._ts(case.get('first')) or now) - timedelta(minutes=5)),
            'lte': ai_cases._iso((ai_cases._ts(case.get('last')) or now) + timedelta(minutes=5))}
    out = []
    for field in ai_cases.SOURCE_FIELDS:
        d = ai_indexer.search(ai_cases.ALERTS, {'size': 0, 'query': {'bool': {'should': pairs, 'minimum_should_match': 1, 'filter': [
            {'range': {'timestamp': span}}]}},
            'aggs': {'ip': {'terms': {'field': field, 'size': 50}, 'aggs': {'agent': {'terms': {'field': 'agent.id', 'size': 20}, 'aggs': {
                'rule': {'terms': {'field': 'rule.id', 'size': 1}}}}}}}})
        for b in ((d.get('aggregations') or {}).get('ip') or {}).get('buckets') or []:
            for a in (b.get('agent') or {}).get('buckets') or []:
                rule = ((a.get('rule') or {}).get('buckets') or [{}])[0].get('key', '')
                out.append((str(b['key']), str(a['key']), str(rule), a['doc_count']))
    return sorted(out, key=lambda x: -x[3])


def _block(case: dict, settings: dict, plan: str) -> str:
    if ai_actions.local_is_wazuh5():
        return 'skipped: ' + ai_actions.AR_REMOVED
    done, why = [], ''
    for ip, agent, rule, n in outside_sources(case):
        no = ai_actions.check_block(ip, ai_actions.MIN_TIMEOUT, settings.get('never_block') or [], site_public=settings.get('own_addresses') or [])
        if no or agent == '000':
            why = why or '%s: %s' % (ip, no or 'nothing is blocked on the manager itself')
            continue
        params = {'agent_id': agent, 'ip': ip}
        if ai_store.open_proposal_like('block_ip', params):
            done.append('%s (waiting already)' % ip)
        else:
            ai_store.add_proposal(0, rule, agent, 'block_ip', params, 'Response plan "%s", case #%s: %d alerts from this address' % (plan, case['id'], n))
            done.append(ip)
        if len(done) >= MAX_BLOCKS:
            break
    return 'proposed: ' + ', '.join(done) if done else 'skipped: ' + (why or 'no outside address in the alerts of the case')


def _investigate(case: dict, settings: dict, api) -> str:
    from . import ai_investigate
    server = ai_store.server_by_name('', settings)
    if not server:
        return 'skipped: no LLM server'
    why = ai_store.budget_left(settings, server, WHO)
    if why:
        return 'skipped: %s' % why
    iid, err = ai_investigate.start(settings, server, api(), WHO, case, (settings.get('notify') or {}).get('language') or 'en')
    return 'skipped: %s' % err if err else 'started: investigation #%s' % iid


def _do(step: dict, case: dict, plan: dict, settings: dict, api) -> str:
    kind, cid = step['do'], case['id']
    text = _fill(step.get('text') or '', case)
    if kind in ('task', 'note'):
        _item(cid, kind, text, step.get('required'))
        return 'done'
    if kind == 'owner':
        if case.get('owner'):
            return 'skipped: %s has it already' % case['owner']
        ai_store._write('UPDATE ai_case SET owner=? WHERE id=?', (step['text'], cid))
        return 'done'
    if kind == 'priority':
        if case.get('priority') in (1, 2, 3, 4):
            return 'skipped: someone set the priority already'
        ai_store._write('UPDATE ai_case SET priority=?, warned=NULL WHERE id=?', (step['value'], cid))
        return 'done'
    if kind == 'notify':
        return 'sent' if ai_notify.notify_plan(settings, case, plan['name'], text) else 'skipped: no notification channel is on'
    if kind == 'investigate':
        return _investigate(case, settings, api)
    return _block(case, settings, plan['name'])


def run(plan: dict, case_id: int, user: str, api) -> list:
    """The steps, in order. One that fails does not stop the others. `api` gives a Wazuh session when it is called."""
    _tables()
    settings, results = ai_store.load_settings(), []
    case = ai_cases.get_case(case_id)
    if not case:
        raise FlowError('Not found')
    if case['status'] != 'open':
        raise FlowError('The case is closed: open it again first')
    # written before the steps: a restart in the middle must not run them again
    rid = ai_store._write('INSERT INTO flow_run (ts, flow_id, name, case_id, opened, by, results) VALUES (?,?,?,?,?,?,?)',
                          (time.time(), plan['id'], plan['name'], case['id'], case.get('opened') or 0, str(user)[:64], '[]'))
    for step in plan['steps']:
        try:
            said = _do(step, ai_cases.get_case(case_id), plan, settings, api)
        except Exception as e:  # noqa: BLE001
            log.warning('RESPONSE PLAN %s: case=%s step=%s: %s', plan['id'], case_id, step['do'], str(e)[:300])
            said = 'failed: %s' % str(e)[:200]
        results.append({'do': step['do'], 'result': said[:400]})
        ai_store._write('UPDATE flow_run SET results=? WHERE id=?', (json.dumps(results, ensure_ascii=False), rid))
    ai_casework.log(case_id, user, 'response plan "%s": %s' % (plan['name'], '; '.join('%s %s' % (r['do'], r['result']) for r in results)))
    ai_store.audit(user, 'flow_run', {'plan': plan['name'], 'case': case_id, 'results': results})
    return results


def tick(api) -> list:
    """Runs every plan that is on, on each open case that fits and that it has not run on since the case was opened."""
    plans = [f for f in listing() if f['enabled']]
    if not plans:
        return []
    out = []
    with _lock:
        for c in ai_cases.list_cases('open', 500):
            opened = float(c.get('opened') or c.get('ts') or 0)
            again = opened - float(c.get('ts') or 0) > 1
            for f in plans:
                if opened < f['since'] or (again and not f['reopened']) or not fits(f, c):
                    continue
                if ai_store._read('SELECT 1 FROM flow_run WHERE flow_id=? AND case_id=? AND opened=?', (f['id'], c['id'], c.get('opened') or 0)):
                    continue
                run(f, c['id'], WHO, api)
                out.append((f['id'], c['id']))
    return out


# ---- plans to start from ------------------------------------------------------------------------------

def _t(text, required=False):
    return {'do': 'task', 'text': text, 'required': required}


_EXAMPLES = {
    'en': [('Account taken over', {'level': 10, 'words': ['success after', 'followed by a success', 'impossible travel', 'new country', 'multiple authentication failures followed']},
            ['Ask the owner of {accounts} whether they signed in from {sources}', 'Change the password and end all sessions of {accounts}', 'Check what the account did after the login, on {agents} and elsewhere (blast radius)']),
           ('Malware or web shell found', {'level': 12, 'words': ['malware', 'web shell', 'webshell', 'yara', 'virus', 'trojan']},
            ['Keep a copy and the hash of the file before anything is deleted on {agents}', 'Find out how the file got there and since when', 'Search the other hosts for the same file and addresses (threat hunting)']),
           ('Ransomware or destruction', {'level': 12, 'words': ['ransom', 'shadow cop', 'mass file', 'encrypt', 'wipe', 'backup deleted']},
            ['Disconnect {agents} from the network, but leave them switched on', 'Check that the backups are intact and out of reach', 'Tell the people who decide about shutting down services'])],
    'zh-TW': [('帳號遭盜用', None, ['向 {accounts} 的使用者確認是否從 {sources} 登入', '更換 {accounts} 的密碼並結束所有工作階段', '查明登入後在 {agents} 與其他主機做了什麼（影響範圍）']),
              ('發現惡意程式或 web shell', None, ['在 {agents} 刪除任何東西之前，先保留檔案副本與雜湊值', '查明檔案的來源與出現時間', '在其他主機搜尋相同的檔案與位址（威脅狩獵）']),
              ('勒索軟體或破壞行為', None, ['將 {agents} 中斷網路連線，但不要關機', '確認備份完好，且攻擊者無法存取', '通知有權決定停止服務的人'])],
    'ja': [('アカウントの乗っ取り', None, ['{accounts} の利用者に、{sources} からログインしたか確認する', '{accounts} のパスワードを変更し、すべてのセッションを終了する', 'ログイン後に {agents} やほかのホストで何をしたか調べる（影響範囲）']),
           ('マルウェアまたは Web シェルの検出', None, ['{agents} で何かを削除する前に、ファイルのコピーとハッシュを保存する', 'ファイルの侵入経路と時期を調べる', 'ほかのホストで同じファイルとアドレスを検索する（脅威ハンティング）']),
           ('ランサムウェアまたは破壊行為', None, ['{agents} をネットワークから切り離す（電源は切らない）', 'バックアップが無事で、攻撃者の手が届かないことを確認する', 'サービス停止を判断する担当者に連絡する'])]}


def examples(lang: str) -> list:
    out = []
    for i, (name, _c, tasks) in enumerate(_EXAMPLES.get(lang) or _EXAMPLES['en']):
        cond = dict({'level': 0, 'rules': [], 'agents': [], 'words': []}, **_EXAMPLES['en'][i][1])
        steps = [{'do': 'priority', 'value': 1}, {'do': 'notify', 'text': ''}] + [_t(x, j == 1) for j, x in enumerate(tasks)] + [{'do': 'investigate'}]
        if i == 0:
            steps.append({'do': 'block'})
        out.append({'name': name, 'enabled': False, 'reopened': True, 'cond': cond, 'steps': steps})
    return out
