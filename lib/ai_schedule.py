# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Jason Cheng (Jason Tools)
"""Scheduled questions: the AI chat answers a question on a schedule, with the read-only indexer
connection and the AI service account (nobody is signed in at 08:00). Each run is a new conversation of
the schedule's owner; then, as chosen, the answer is e-mailed to the recipients and announced on the
configured notification channels with a link to the conversation. (Ported from jt-glogarch, same author.)

An answer that was written without looking anything up, or that was cut off, is never sent as a result:
the owner is told that the run was not completed instead.
"""
from __future__ import annotations

import logging
import re
import threading
import time
from datetime import date, datetime, timedelta

from . import (ai_chat, ai_false_positive, ai_indexer, ai_known, ai_notify, ai_service, ai_share,
               ai_store, ai_tools)

log = logging.getLogger(__name__)

MAX_NAME = 100
MAX_QUESTION = 4000
MAX_RECIPIENTS = 20
MAX_SCHEDULES = 50
EXCERPT = 1500
MAIL_EXCERPT = 20000
MISFIRE = 600                    # a run missed by less than this (a busy minute, a restart) still happens
POLL = 20
LANGS = ('en', 'zh-TW', 'ja')
_EMAIL = re.compile(r"[^@\s,;<>\"']+@[^@\s,;<>\"']+\.[^@\s,;<>\"']+")
_RUNNING = set()                 # schedule ids that run or wait to run in this process
_running_lock = threading.Lock()
_one_at_a_time = threading.Lock()      # every run holds the model for minutes
_session_class = None

COLS = ('id', 'name', 'username', 'llm', 'lang', 'question', 'cron', 'recipients', 'notify', 'enabled',
        'created', 'last_status', 'last_error', 'last_conversation_id', 'last_run')

_T = {
    'title': {'en': 'Scheduled question', 'zh-TW': '定期問答', 'ja': '定期質問'},
    'open': {'en': 'Open the conversation', 'zh-TW': '開啟這則對話', 'ja': '会話を開く'},
    'mailed': {'en': 'The answer was e-mailed to {n} recipient(s).', 'zh-TW': '回答已寄給 {n} 位收件者。',
               'ja': '回答を {n} 件の宛先に送信しました。'},
    'mail_failed': {'en': 'The answer could not be e-mailed: {e}', 'zh-TW': '回答無法寄出：{e}',
                    'ja': '回答をメールで送信できませんでした：{e}'},
    'more': {'en': '(continued in the conversation)', 'zh-TW': '（完整內容請開啟對話）', 'ja': '（続きは会話で確認してください）'},
    'question': {'en': 'Question', 'zh-TW': '問題', 'ja': '質問'},
    'check': {'en': 'Written by a language model from Wazuh query results. Check before acting on it.',
              'zh-TW': '內容由語言模型依 Wazuh 的查詢結果撰寫，採取行動前請先確認。',
              'ja': '言語モデルが Wazuh の検索結果をもとに作成しました。対応の前に確認してください。'},
    'known': {'en': "ℹ️ Every address this answer names is one of the site's own addresses.",
              'zh-TW': 'ℹ️ 這次回答提到的位址都是自家位址。',
              'ja': 'ℹ️ この回答に出てくるアドレスはすべて自組織のアドレスです。'},
    'problem': {'en': 'Scheduled question not completed', 'zh-TW': '定期問答未完成', 'ja': '定期質問が完了しませんでした'},
    'unchecked': {'en': 'The answer was not sent as a result because it could not be checked against Wazuh:',
                  'zh-TW': '這次的回答無法用 Wazuh 的查詢結果核對，所以沒有當成結果送出：',
                  'ja': '回答を Wazuh の検索結果で確認できなかったため、結果として送信していません：'},
    'stopped': {'en': 'The run stopped before an answer was written:', 'zh-TW': '執行在產生回答前就停止了：',
                'ja': '回答が作成される前に実行が停止しました：'},
}
# a run stopped for one of these needs an administrator, so it is reported even when the schedule's own
# notification is off
CONFIG_PROBLEMS = ('is no longer configured', 'No LLM server is configured')


class ScheduleError(ValueError):
    """A value the schedule cannot be saved with (the message says which)."""


# ---- cron ------------------------------------------------------------------------------

_MONTHS = {n: k for k, n in enumerate('jan feb mar apr may jun jul aug sep oct nov dec'.split(), 1)}
_DAYS = {n: k for k, n in enumerate('sun mon tue wed thu fri sat'.split())}


def _field(text: str, low: int, high: int, names: dict | None = None) -> set:
    out = set()
    for part in text.split(','):
        m = re.fullmatch(r'(\*|[0-9a-z]+(?:-[0-9a-z]+)?)(?:/(\d{1,3}))?', part.lower())
        if not m:
            raise ValueError(part)
        span, step = m.group(1), int(m.group(2) or 1)

        def value(x):
            v = (names or {}).get(x)
            v = int(x) if v is None else v       # ValueError for anything else
            if not low <= v <= high:
                raise ValueError(x)
            return v
        if span == '*':
            a, b = low, high
        elif '-' in span:
            a, b = (value(x) for x in span.split('-'))
        else:
            a = value(span)
            b = high if m.group(2) else a
        if step < 1 or a > b:
            raise ValueError(part)
        out.update(range(a, b + 1, step))
    return out


def parse_cron(cron: str) -> dict:
    """The five POSIX fields as sets; ValueError when one of them is wrong. 0 and 7 are Sunday."""
    f = str(cron or '').split()
    if len(f) != 5:
        raise ValueError('five fields')
    dow = {d % 7 for d in _field(f[4], 0, 7, _DAYS)}
    return {'minute': _field(f[0], 0, 59), 'hour': _field(f[1], 0, 23), 'dom': _field(f[2], 1, 31),
            'month': _field(f[3], 1, 12, _MONTHS), 'dow': dow,
            # POSIX: with both days restricted, either one is enough
            'any_dom': f[2].startswith('*'), 'any_dow': f[4].startswith('*')}


def _day_matches(c: dict, d: date) -> bool:
    if d.month not in c['month']:
        return False
    dom, dow = d.day in c['dom'], (d.weekday() + 1) % 7 in c['dow']
    return (dom and dow) if c['any_dom'] or c['any_dow'] else (dom or dow)


def next_run(cron: str, after: float | None = None) -> float | None:
    """The first time (epoch) after `after` this cron names, in the server's local time; None when it
    names no day of the coming nine years (30 February) or is not a cron."""
    try:
        c = parse_cron(cron)
    except ValueError:
        return None
    after = time.time() if after is None else after
    start = datetime.fromtimestamp(after).replace(second=0, microsecond=0) + timedelta(minutes=1)
    day = start.date()
    for _ in range(9 * 366):
        if _day_matches(c, day):
            for h in sorted(c['hour']):
                for mi in sorted(c['minute']):
                    t = datetime(day.year, day.month, day.day, h, mi)
                    if t >= start:
                        ts = t.timestamp()
                        if ts > after:
                            return ts
        day += timedelta(days=1)
    return None


def cron_problem(cron: str) -> str:
    """'' when the cron names a time and at most one an hour, else why not."""
    if len(str(cron or '').split()) != 5:
        return 'The schedule needs five cron fields (minute hour day month weekday)'
    try:
        c = parse_cron(cron)
    except ValueError:
        return 'The schedule is not a valid cron expression'
    if next_run(cron) is None:
        return 'The schedule never runs'
    if len(c['minute']) > 1:
        return 'A question can run at most once an hour'
    return ''


# ---- stored schedules --------------------------------------------------------------------

def clean(body: dict, settings: dict, username: str) -> dict:
    """The values to store, checked; raises ScheduleError with the reason."""
    name = re.sub(r'[\s\x00-\x1f\x7f]+', ' ', str(body.get('name') or '')).strip()[:MAX_NAME]
    if not name:
        raise ScheduleError('Give the schedule a name')
    question = str(body.get('question') or '').strip()
    if not question:
        raise ScheduleError('Write the question to ask')
    if len(question) > MAX_QUESTION:
        raise ScheduleError('Question too long (over %d characters)' % MAX_QUESTION)
    cron = ' '.join(str(body.get('cron') or '').split())
    why = cron_problem(cron)
    if why:
        raise ScheduleError(why)
    llm = str(body.get('llm') or '')
    if llm and not ai_store.server_by_name(llm, settings):
        raise ScheduleError('Unknown LLM server %s' % llm[:60])
    raw = [x for x in re.split(r'[\s,;]+', str(body.get('recipients') or '')) if x]
    bad = [x for x in raw if not _EMAIL.fullmatch(x)]
    if bad:
        raise ScheduleError('Not an e-mail address: %s' % bad[0][:80])
    raw = list(dict.fromkeys(raw))
    if len(raw) > MAX_RECIPIENTS:
        raise ScheduleError('At most %d recipients' % MAX_RECIPIENTS)
    if raw and not _mail_channel(settings):
        raise ScheduleError('E-mail is not set up')
    return {'name': name, 'username': username, 'llm': llm, 'lang': body.get('lang') if body.get('lang') in LANGS else 'en',
            'question': question, 'cron': cron, 'recipients': ','.join(raw),
            'notify': 1 if body.get('notify') is True else 0, 'enabled': 0 if body.get('enabled') is False else 1}


def _mail_channel(settings: dict) -> dict | None:
    """The e-mail settings of the notifications when a server and a sender are filled in (the channel
    itself may be off: it is only used here for the recipients of a schedule)."""
    c = (((settings or {}).get('notify') or {}).get('channels') or {}).get('email') or {}
    return c if c.get('smtp_host') and c.get('from_addr') else None


def all_schedules() -> list:
    return [dict(zip(COLS, r)) for r in ai_store._read('SELECT %s FROM chat_schedule ORDER BY name, id' % ', '.join(COLS), ())]


def get(sid) -> dict | None:
    rows = ai_store._read('SELECT %s FROM chat_schedule WHERE id=?' % ', '.join(COLS), (int(sid),))
    return dict(zip(COLS, rows[0])) if rows else None


def save(vals: dict, sid=None) -> int:
    keys = ('name', 'username', 'llm', 'lang', 'question', 'cron', 'recipients', 'notify', 'enabled')
    args = tuple(vals[k] for k in keys)
    if sid is not None:
        ai_store._write('UPDATE chat_schedule SET %s WHERE id=?' % ', '.join(k + '=?' for k in keys), args + (int(sid),))
        return int(sid)
    if len(all_schedules()) >= MAX_SCHEDULES:
        raise ScheduleError('At most %d schedules' % MAX_SCHEDULES)
    return int(ai_store._write('INSERT INTO chat_schedule (%s, created) VALUES (%s)' % (
        ', '.join(keys), ', '.join('?' * (len(keys) + 1))), args + (time.time(),)))


def delete(sid) -> None:
    ai_store._write('DELETE FROM chat_schedule WHERE id=?', (int(sid),))


def row(q: dict) -> dict:
    """A schedule as the page shows it."""
    out = {k: q.get(k) for k in ('id', 'name', 'username', 'llm', 'lang', 'question', 'cron', 'recipients',
                                 'last_status', 'last_error', 'last_conversation_id')}
    out.update(notify=bool(q.get('notify')), enabled=bool(q.get('enabled')), running=q['id'] in _RUNNING,
               next_run=ai_store._iso(next_run(q['cron']) if q.get('enabled') else None), last_run_at=ai_store._iso(q.get('last_run')))
    for k in ('recipients', 'last_status', 'last_error'):
        out[k] = out[k] or ''
    return out


# ---- a run ---------------------------------------------------------------------------------

def unchecked(res: dict) -> list:
    """Why this answer must not be sent as a result: nothing the server did supports it."""
    out = []
    calls = [c for c in res.get('calls') or [] if isinstance(c, dict)]
    if res.get('truncated'):
        out.append('The answer was cut off')
    if res.get('error'):
        out.append('The answer ended with an error: %s' % str(res['error'])[:200])
    if not calls:
        out.append('The answer was written without querying Wazuh')
    elif not any(c.get('ok', True) for c in calls):
        out.append('Every query of the answer failed')
    return out


def _lang(q: dict) -> str:
    return q.get('lang') if q.get('lang') in LANGS else 'en'


def _all_known(answer: str, settings: dict) -> bool:
    got = ai_false_positive.addresses(answer)
    return bool(got) and all(ai_known.is_own(a, settings) for a in got)


def _link(settings: dict, q: dict, cid) -> list:
    link = ai_notify._link(settings.get('notify'), '?c=%d' % cid) if cid else ''
    return ['', '%s: %s' % (_T['open'][_lang(q)], link)] if link else []


def _announce(settings: dict, title: str, lines: list) -> int:
    """How many channels took it."""
    return sum(1 for r in ai_notify.deliver(settings.get('notify') or {}, title, lines) if r['ok'])


def _announce_problem(settings: dict, q: dict, kind: str, reasons: list, cid=None) -> int:
    lang = _lang(q)
    return _announce(settings, '⚠️ %s: %s' % (_T['problem'][lang], q['name']),
                     [_T[kind][lang]] + ['- ' + r for r in reasons] + _link(settings, q, cid))


def _answer_lines(settings: dict, q: dict, answer: str, cid, limit: int) -> list:
    lang = _lang(q)
    text, cut = ai_share.excerpt(answer, limit)
    lines = [_T['known'][lang], ''] if _all_known(answer, settings) else []
    lines += text.split('\n')
    if cut:
        lines += ['', _T['more'][lang]]
    return lines + _link(settings, q, cid)


def _mail(settings: dict, q: dict, answer: str, cid) -> int:
    """The answer to the schedule's own recipients; raises when it could not be sent."""
    to = [x for x in (q.get('recipients') or '').split(',') if x]
    c = _mail_channel(settings)
    if not to:
        return 0
    if not c:
        raise RuntimeError('E-mail is not set up')
    lang = _lang(q)
    lines = ['%s: %s' % (_T['question'][lang], re.sub(r'\s+', ' ', q['question'])[:500]), '']
    lines += _answer_lines(settings, q, answer, cid, MAIL_EXCERPT) + ['', _T['check'][lang]]
    ai_notify.send_one('email', dict(c, to_addrs=to), '%s: %s' % (_T['title'][lang], q['name']), lines,
                       datetime.now().astimezone().strftime('%Y-%m-%d %H:%M:%S %Z'))
    return len(to)


def _api():
    """The service account's session, or None: the searches need only the indexer connection."""
    if _session_class is None or not ai_service.load():
        return None
    try:
        return ai_service.session(_session_class)
    except ai_service.ServiceError as e:
        log.warning('Scheduled question runs without the Wazuh API: %s', e)
        return None


def _run(q: dict, settings: dict, out: dict) -> None:
    if not settings.get('chat_enabled') or not settings.get('enabled'):
        out.update(status='skipped', error='AI chat is off')
        return
    server = ai_store.server_by_name(q['llm'], settings)
    if not server:
        # never the default server instead: this one may have been chosen because it is inside the network
        raise RuntimeError('LLM server %s is no longer configured' % q['llm'] if q['llm'] else 'No LLM server is configured')
    user, lang = q['username'], _lang(q)
    why = ai_store.budget_left(settings, server, user)
    if why:
        raise RuntimeError(why)
    title = '%s · %s' % (q['name'], time.strftime('%Y-%m-%d %H:%M'))
    cid = out['conversation_id'] = ai_store.chat_new_conv(user, ai_chat.conversation_title(title), server.name)
    ai_store.chat_add(cid, 'user', q['question'])
    api = _api()
    ctx = ai_tools.Ctx(api=api, user=user, settings=settings, conv_id=cid,
                       server_major=None if api else ai_indexer.server_major())
    res = ai_chat.run_chat(server, ctx, [], q['question'], lang, lambda ev: None,
                           notes_text=(settings.get('site_context') or '').strip())
    answer = res.get('answer') or ''
    ai_store.audit(user, 'chat_answer', {'conversation': cid, 'schedule': q['id'], 'tokens': res.get('tokens'),
                                         'tools': len(res.get('calls') or []), 'error': str(res.get('error') or '')[:200]})
    if not answer:
        raise RuntimeError(res.get('error') or 'The model gave no answer')
    ai_store.chat_add(cid, 'assistant', answer, model=res.get('model') or '', llm=server.name, tokens=res.get('tokens') or 0,
                      elapsed_ms=res.get('elapsed_ms') or 0, tools=res.get('tools'), calls=res.get('calls'),
                      followups=res.get('followups'), chart_ideas=res.get('chart_ideas'),
                      truncated=bool(res.get('truncated')), notes=res.get('checks'))
    problems = unchecked(res)
    if problems:
        out.update(status='failed', error='; '.join(problems)[:400])
        out['notified'] = _announce_problem(settings, q, 'unchecked', problems, cid)
        return
    out['status'] = 'ok'
    mail_error = ''
    try:
        out['mailed'] = _mail(settings, q, answer, cid)
    except Exception as e:  # noqa: BLE001 - the answer is stored; the list and the notification say what failed
        c = _mail_channel(settings) or {}
        mail_error = str(e)[:300] or e.__class__.__name__
        for secret in (c.get('password'),):
            if secret:
                mail_error = mail_error.replace(str(secret), ai_notify.MASK)
        out['error'] = mail_error
        out['status'] = 'failed'
    if q.get('notify') or mail_error:
        lines = _answer_lines(settings, q, answer, cid, EXCERPT) if q.get('notify') else []
        if mail_error:
            lines = [_T['mail_failed'][lang].replace('{e}', mail_error)] + ([''] + lines if lines else _link(settings, q, cid))
        elif out['mailed']:
            lines += [_T['mailed'][lang].replace('{n}', str(out['mailed']))]
        out['notified'] = _announce(settings, '🗓 %s: %s' % (_T['title'][lang], q['name']), lines)


def run(sid, source: str = 'schedule') -> dict:
    """One run now; the caller waits. {status: ok|failed|skipped, conversation_id, error, mailed, notified}."""
    out = {'status': 'skipped', 'conversation_id': None, 'error': '', 'mailed': 0, 'notified': 0}
    q = get(sid)
    if not q:
        return dict(out, error='Schedule not found')
    with _running_lock:
        if q['id'] in _RUNNING:
            return dict(out, error='This schedule is already running')
        _RUNNING.add(q['id'])
    return _go(q, out, source)


def _go(q: dict, out: dict, source: str) -> dict:
    """The run of a schedule already marked as running."""
    try:
        with _one_at_a_time:
            settings = ai_store.load_settings()
            try:
                _run(q, settings, out)
            except Exception as e:  # noqa: BLE001 - the list shows why
                out.update(status='failed', error=str(e)[:400] or e.__class__.__name__)
                log.warning('Scheduled question %s failed: %s', q['id'], out['error'])
                if q.get('notify') or any(p in out['error'] for p in CONFIG_PROBLEMS):
                    out['notified'] = _announce_problem(settings, q, 'stopped', [out['error']], out['conversation_id'])
        log.info('Scheduled question %s (%s): %s', q['id'], source, out['status'])
    finally:
        try:
            ai_store._write('UPDATE chat_schedule SET last_status=?, last_error=?, last_conversation_id=?, last_run=? WHERE id=?',
                            (out['status'], out['error'], out['conversation_id'], time.time(), q['id']))
        finally:
            with _running_lock:
                _RUNNING.discard(q['id'])
    return out


def start_run(sid, source: str = 'schedule') -> bool:
    """A run in the background; False when this schedule runs already (or is gone)."""
    q = get(sid)
    if not q:
        return False
    with _running_lock:
        if q['id'] in _RUNNING:
            return False
        _RUNNING.add(q['id'])
    out = {'status': 'skipped', 'conversation_id': None, 'error': '', 'mailed': 0, 'notified': 0}
    threading.Thread(target=_go, args=(q, out, source), daemon=True, name='jtwm-ai-schedule-%d' % q['id']).start()
    return True


# ---- the clock -------------------------------------------------------------------------------

def due(since: float, now: float) -> list:
    """The enabled schedules with a time in (since, now]."""
    out = []
    for q in all_schedules():
        if q['enabled']:
            t = next_run(q['cron'], since)
            if t is not None and t <= now:
                out.append(q['id'])
    return out


def _loop() -> None:
    last = time.time()
    while True:
        time.sleep(POLL)
        now = time.time()
        try:
            for sid in due(max(last, now - MISFIRE), now):
                start_run(sid)
        except Exception:
            log.exception('Scheduled questions could not be checked')
        last = max(last, now) if now >= last - 60 else now      # a clock set back starts again from there


def start(session_class) -> None:
    global _session_class
    if _session_class is None:
        _session_class = session_class
        threading.Thread(target=_loop, daemon=True, name='jtwm-ai-schedules').start()
