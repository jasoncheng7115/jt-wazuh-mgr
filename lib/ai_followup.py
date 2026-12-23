# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Jason Cheng (Jason Tools)
"""What can be made of an answer of the AI chat: a dashboard, an alert, a saved search, a block list,
a message to colleagues, a known-benign rule, a comparison with an earlier period, a case, and the
handover of a shift. (Ported from jt-glogarch, same author.)

Everything starts from the searches the server recorded with the answer, never from what the model
wrote, and nothing is created without the person who asks: what goes into the Wazuh dashboard or the
indexer is created with the account typed into the dialog, which is used for that request only.
"""
from __future__ import annotations

import re
import threading
import time
import uuid

from . import (ai_alert, ai_blocklist, ai_cases, ai_charts, ai_chat, ai_compare, ai_dashboard,
               ai_false_positive, ai_handover, ai_known, ai_llm, ai_schedule, ai_share, ai_store, ai_summary, ai_tools)

LANGS = ('en', 'zh-TW', 'ja')
MAX_JOBS = 50
SEVERITIES = {'low': 5, 'medium': 8, 'high': 11, 'critical': 14}      # the level a case made from a chat shows
_jobs = {}                       # handovers
_reports = {}                    # summary reports; kept KEEP_REPORT after they are done
_jobs_lock = threading.Lock()
KEEP_REPORT = 3600


def lang_of(v) -> str:
    return v if v in LANGS else 'en'


def alert_queries(message: dict) -> list:
    """The distinct alert searches of an answer: {k, tool, query, fields}; k is the call's place."""
    out, seen = [], {}
    for k, c in enumerate(message.get('calls') or []):
        if not isinstance(c, dict) or c.get('name') not in ai_tools.ALERT_SEARCH_TOOLS or not c.get('ok', True):
            continue
        if str(c.get('index') or '').startswith(('wazuh-events-v5', 'wazuh-archives')):
            continue            # every event, not the alerts: no monitor or saved search of ours reads that
        q = str(c.get('query') or '*')
        args = c.get('args') if isinstance(c.get('args'), dict) else {}
        fields = [str(g).split(':')[0] for g in ai_charts.as_list(args.get('group_by')) if isinstance(g, str)]
        fields += [str(args[a]) for a in ('field', 'then_by', 'split_by') if args.get(a)]
        fields = [f for f in fields if f not in ('timestamp', '@timestamp')]
        if q in seen:
            row = seen[q]
        else:
            row = seen[q] = {'k': k, 'tool': c.get('name'), 'query': q, 'fields': []}
            out.append(row)
        row['fields'] = list(dict.fromkeys(row['fields'] + fields))[:8]
    return out[:20]


def searches(message: dict) -> list:
    calls = message.get('calls') or []
    out = []
    for q in alert_queries(message):
        rng = calls[q['k']].get('range') or {}
        out.append(dict(q, range={'from': rng['from'], 'to': rng['to']} if rng.get('from') and rng.get('to') else None))
    return out


def question_of(message: dict) -> str:
    """The question this answer belongs to."""
    q = ''
    for m in ai_store.chat_messages(message['conv_id']):
        if m['id'] >= message['id']:
            break
        if m['role'] == 'user':
            q = m['content']
    return q


CASE_WORDS = {
    'en': {'intro': 'Saved from AI chat conversation #%d.', 'q': 'Question', 'a': 'Answer', 's': 'Searches',
           'cut': '[%d characters of code left out: open the conversation]'},
    'zh-TW': {'intro': '由 AI 問答對話 #%d 轉存。', 'q': '問題', 'a': '回答', 's': '查詢',
              'cut': '[略過 %d 個字元的程式碼：請開啟對話檢視]'},
    'ja': {'intro': 'AI チャットの会話 #%d から保存しました。', 'q': '質問', 'a': '回答', 's': '検索',
           'cut': '[コード %d 文字を省略：会話を開いて確認してください]'},
}


def _discover_time(rng: str, own: dict) -> str:
    """The time range part of a Discover address: the last hours or days, or the answer's own range."""
    frm, to = 'now-24h', 'now'
    if rng in ('8h', '1d', '7d', '30d'):
        frm = 'now-' + rng
    elif rng == 'answer' and own.get('from') and own.get('to'):
        frm, to = ("'%s'" % re.sub(r"[^0-9A-Za-z:.+\-/|]", '', str(own[k])) for k in ('from', 'to'))
    return '?_g=(filters:!(),refreshInterval:(pause:!t,value:0),time:(from:%s,to:%s))' % (frm, to)


def case_note(messages: list, conv_id: int = 0, lang: str = 'en', limit: int = 60000) -> str:
    """The conversation as the note of a case: questions and answers with the searches behind them."""
    w = CASE_WORDS[lang_of(lang)]
    parts = [w['intro'] % conv_id]

    def fence(m):
        body = m.group(0)
        return body if len(body) <= 4000 else w['cut'] % len(body)
    for m in messages:
        text = re.sub(r'```.*?(?:```|\Z)', fence, m.get('content') or '', flags=re.S).strip()
        if not text:
            continue
        parts.append('**%s**\n\n%s' % (w['q'] if m['role'] == 'user' else w['a'], text))
        queries = [c for c in m.get('calls') or [] if isinstance(c, dict) and c.get('query')]
        if queries:
            parts.append('**%s**\n\n' % w['s'] + '\n'.join('- `%s` (%s - %s): %s' % (
                str(c['query']).replace('`', "'"), (c.get('range') or {}).get('from') or '',
                (c.get('range') or {}).get('to') or '', c.get('count') if c.get('count') is not None else '-')
                for c in queries[:30]))
    text = '\n\n'.join(parts)
    return text if len(text) <= limit else text[:limit].rstrip() + '\n\n[...]'


def register(app, h) -> None:
    """The routes. h carries the web application's helpers: login_required, chat_on, own_conv, user,
    api_session, major, indexer, dashboard_session, dashboard_pattern_check, dashboard_defaults,
    DashboardError, audit."""
    from flask import jsonify, request
    import requests as http
    from . import pack5

    def fail(text, code=400):
        return jsonify({'error': text}), code

    def message_of(mid):
        if not str(mid).isdigit() or len(str(mid)) > 12:
            return None
        m = ai_store.chat_get_msg(int(mid))
        if not m or m['role'] != 'assistant' or not h.own_conv(m['conv_id']):
            return None
        return m

    def with_message(fn):
        """Route on one stored answer of the caller; the chat must be on."""
        import functools

        @functools.wraps(fn)
        def inner(mid, *a, **k):
            settings, off = h.chat_on()
            if off:
                return off
            m = message_of(mid)
            if not m:
                return fail('Message not found', 404)
            return fn(settings, m, *a, **k)
        return h.login_required(inner)

    def body_of():
        b = request.get_json(silent=True)
        return b if isinstance(b, dict) else {}

    def oops(e):
        return re.sub(r'[\x00-\x1f\x7f]', ' ', str(e))[:300] or e.__class__.__name__

    def signin(body):
        """(session, base) at the Wazuh dashboard with the account of the form."""
        sess, base = h.dashboard_session(str(body.get('url') or h.dashboard_defaults()['url']), str(body.get('username') or ''),
                                         str(body.get('password') or ''), body.get('verify_tls') is not False)
        h.dashboard_pattern_check(sess, base, ai_dashboard.pattern(h.major()))
        return sess, base

    @app.route('/api/ai/followup/defaults', methods=['GET'])
    @h.login_required
    def ai_followup_defaults():
        """Where the dialogs sign in: the dashboard and the indexer."""
        return jsonify(dict(h.dashboard_defaults(), major=h.major()))

    # ---- charts and dashboard ----

    @app.route('/api/ai/messages/<mid>/charts', methods=['GET'])
    @with_message
    def ai_message_charts(settings, m):
        specs = [s for s in ai_charts.specs_from_calls(m.get('calls')) if s['kind'] != 'messages']
        lang = lang_of(request.args.get('lang'))
        for s in specs:
            s['label'] = ai_charts.local_title(s, lang)
        return jsonify({'charts': specs, 'allowed': ai_dashboard.ALLOWED_VIS, 'default': ai_dashboard.DEFAULT_VIS})

    @app.route('/api/ai/messages/<mid>/dashboard', methods=['POST'])
    @with_message
    def ai_message_dashboard(settings, m):
        body = body_of()
        title = ai_dashboard.clean_title(body.get('title') or '')
        if not title:
            return fail('Give the dashboard a title')
        picks = [w for w in body.get('widgets') or [] if isinstance(w, dict)] if isinstance(body.get('widgets'), list) else []
        if not picks:
            return fail('Pick at least one chart')
        lang = lang_of(body.get('lang'))
        try:
            rng = ai_dashboard.timerange_for(str(body.get('range') or '1d'), str(body.get('from') or ''), str(body.get('to') or ''))
            specs = ai_charts.specs_from_calls(m.get('calls'))
            objects, notes = ai_dashboard.build(specs, picks, title, rng, str(body.get('description') or '')[:1000],
                                                h.major(), lang)
        except ValueError as e:
            return fail(str(e))
        try:
            sess, base = signin(body)
            did = ai_dashboard.create(sess, base, objects)
        except h.DashboardError as e:
            return fail(str(e))
        except (RuntimeError, http.exceptions.RequestException) as e:
            text = oops(e) if isinstance(e, RuntimeError) else 'Could not reach the dashboard: %s' % e.__class__.__name__
            h.audit('ai_dashboard_failed', {'message': m['id'], 'error': text})
            return fail(text, 502)
        h.audit('ai_dashboard', {'message': m['id'], 'dashboard': did, 'title': title[:80], 'charts': len(notes)})
        return jsonify({'id': did, 'url': base + '/app/dashboards#/view/' + did, 'widgets': len(notes), 'notes': notes})

    # ---- saved search ----

    @app.route('/api/ai/messages/<mid>/saved-search', methods=['GET', 'POST'])
    @with_message
    def ai_message_saved_search(settings, m):
        if request.method == 'GET':
            return jsonify({'queries': searches(m)})
        body = body_of()
        s = next((x for x in searches(m) if x['k'] == body.get('k')), None)
        if not s:
            return fail('Pick one of the searches of this answer')
        title = ai_dashboard.clean_title(body.get('title') or '')
        if not title:
            return fail('Give the saved search a title')
        obj = ai_dashboard.saved_search(s['query'], title, s['fields'], h.major())
        try:
            sess, base = signin(body)
            sid = ai_dashboard.create(sess, base, [obj])
        except h.DashboardError as e:
            return fail(str(e))
        except (RuntimeError, http.exceptions.RequestException) as e:
            text = oops(e) if isinstance(e, RuntimeError) else 'Could not reach the dashboard: %s' % e.__class__.__name__
            h.audit('ai_saved_search_failed', {'message': m['id'], 'error': text})
            return fail(text, 502)
        h.audit('ai_saved_search', {'message': m['id'], 'search': sid, 'title': title[:80]})
        return jsonify({'id': sid, 'url': base + '/app/data-explorer/discover#/view/' + sid + _discover_time(
            str(body.get('range') or ''), s.get('range') or {})})

    # ---- alert ----

    @app.route('/api/ai/messages/<mid>/alert', methods=['GET', 'POST'])
    @with_message
    def ai_message_alert(settings, m):
        queries = alert_queries(m)
        if request.method == 'GET':
            return jsonify({'queries': queries, 'limits': {'window_min': ai_alert.WINDOW_MIN, 'every_min': ai_alert.EVERY_MIN}})
        body = body_of()
        q = next((x for x in queries if x['k'] == body.get('k')), None)
        if not q:
            return fail('Pick one of the searches of this answer')
        try:
            monitor = ai_alert.definition(
                title=body.get('title'), query=q['query'], op=body.get('op'), threshold=body.get('threshold'),
                window_min=body.get('window_min'), every_min=body.get('every_min'), group_by=str(body.get('group_by') or ''),
                notifications=body.get('notifications') if isinstance(body.get('notifications'), list) else [],
                priority=body.get('priority') if body.get('priority') in (1, 2, 3) else 2,
                description=str(body.get('description') or ''), enable=body.get('enable') is True, major=h.major())
        except ai_alert.AlertError as e:
            return fail(str(e))
        try:
            mon = ai_alert.create(h.indexer(body), monitor)
        except (pack5.Pack5Error, RuntimeError, http.exceptions.RequestException) as e:
            text = oops(e) if not isinstance(e, http.exceptions.RequestException) else \
                'Could not reach the indexer: %s' % e.__class__.__name__
            h.audit('ai_alert_failed', {'message': m['id'], 'title': str(body.get('title'))[:80], 'error': text})
            return fail(text, 502)
        h.audit('ai_alert', {'message': m['id'], 'monitor': mon, 'title': str(body.get('title'))[:80],
                             'condition': '%s %s' % (body.get('op'), body.get('threshold')), 'window_min': body.get('window_min'),
                             'every_min': body.get('every_min'), 'group_by': str(body.get('group_by') or '')[:100],
                             'notifications': len(body.get('notifications') or []) if isinstance(body.get('notifications'), list) else 0,
                             'enabled': body.get('enable') is True})
        base = h.dashboard_defaults()['url']
        return jsonify({'id': mon, 'enabled': body.get('enable') is True, 'url': '%s/app/monitors#/monitors/%s' % (base, mon)})

    @app.route('/api/ai/followup/notifications', methods=['POST'])
    @h.login_required
    def ai_followup_notifications():
        """The indexer's notification channels, read with the account of the form."""
        settings, off = h.chat_on()
        if off:
            return off
        try:
            return jsonify({'notifications': ai_alert.notifications(h.indexer(body_of()))})
        except (pack5.Pack5Error, http.exceptions.RequestException) as e:
            return fail(oops(e) if isinstance(e, pack5.Pack5Error) else 'Could not reach the indexer: %s' % e.__class__.__name__, 502)

    # ---- false positive ----

    @app.route('/api/ai/messages/<mid>/false-positive', methods=['GET', 'POST'])
    @with_message
    def ai_message_false_positive(settings, m):
        found = ai_false_positive.candidates(m, ai_cases.list_cases('open'))
        if request.method == 'GET':
            return jsonify(dict(found, days=[0, 1, 7, 30, 90, 365]))
        body = body_of()
        reason = re.sub(r'\s+', ' ', str(body.get('reason') or '')).strip()
        if not reason:
            return fail('Say why this activity is known and accepted')
        days = body.get('days')
        if days not in (0, 1, 7, 30, 90, 365) or isinstance(days, bool):
            return fail('Pick how long this stays accepted')
        addresses = [a for a in body.get('addresses') or [] if isinstance(a, str)] if isinstance(body.get('addresses'), list) else []
        cases = [c for c in body.get('cases') or [] if isinstance(c, int) and not isinstance(c, bool)] \
            if isinstance(body.get('cases'), list) else []
        known = {c['id'] for c in found['cases']}
        if not addresses and not cases:
            return fail('Pick at least one item')
        if any(a not in found['addresses'] for a in addresses) or any(c not in known for c in cases):
            return fail('A picked value is not one of this answer')
        s = ai_store.load_settings()
        rules = [dict(r) for r in s.get('known_benign') or [] if isinstance(r, dict)]
        user, added = h.user(), []
        for a in addresses:
            cond = 'data.srcip:"%s"' % a
            if any(r.get('condition') == cond and ai_known.active(r) for r in rules):
                continue                        # already accepted
            rule, err = ai_known.clean_rule({'rule': '*', 'agent': '*', 'condition': cond, 'reason': reason,
                                             'until': int(time.time()) + days * 86400 if days else 0}, user=user)
            if err:
                return fail(err)
            added.append(rule)
        if len(rules) + len(added) > ai_known.MAX_RULES:
            return fail('At most %d known benign rules' % ai_known.MAX_RULES)
        if added:
            try:
                ai_store.save_settings(dict(s, known_benign=rules + added))
            except OSError as e:
                return fail('Could not save: %s' % e, 500)
        closed = [c for c in cases if ai_cases.set_state(c, 'closed', user, reason)]
        h.audit('ai_false_positive', {'message': m['id'], 'addresses': addresses, 'cases': closed, 'days': days, 'reason': reason[:200]})
        return jsonify({'rules': len(added), 'cases': len(closed)})

    # ---- block list ----

    def block_candidates(settings, m):
        rules = [r for r in settings.get('known_benign') or [] if isinstance(r, dict) and r.get('enabled', True) and ai_known.active(r)]
        return ai_blocklist.candidates(m, ai_known._nets(settings), rules)

    @app.route('/api/ai/messages/<mid>/blocklist', methods=['GET', 'POST'])
    @with_message
    def ai_message_blocklist(settings, m):
        found = block_candidates(settings, m)
        if request.method == 'GET':
            return jsonify(dict(found, formats=list(ai_blocklist.FORMATS), name='jt-block-' + time.strftime('%Y%m%d-%H%M')))
        body = body_of()
        values = body.get('values') if isinstance(body.get('values'), list) else []
        if not values:
            return fail('Pick at least one item')
        items = [x for x in found['items'] if x['value'] in values]
        if len(items) != len(values):
            return fail('A picked value is not one of this answer')
        note = 'jt-wazuh-mgr AI chat %d %s' % (m['conv_id'], time.strftime('%Y-%m-%d %H:%M %z'))
        try:
            name, content, left = ai_blocklist.render(items, str(body.get('format') or ''), str(body.get('name') or ''), note)
        except ai_blocklist.BlocklistError as e:
            return fail(str(e))
        h.audit('ai_blocklist_exported', {'message': m['id'], 'format': body.get('format'), 'items': [x['value'] for x in items]})
        return jsonify({'filename': name, 'content': content, 'items': len(items), 'left': left})

    # ---- compare with an earlier period ----

    @app.route('/api/ai/messages/<mid>/compare', methods=['GET'])
    @with_message
    def ai_message_compare_list(settings, m):
        lang = lang_of(request.args.get('lang'))
        specs = [dict({k: s.get(k) for k in ('id', 'title', 'query', 'kind', 'group_by', 'metrics', 'range')},
                      label=ai_charts.local_title(s, lang)) for s in ai_charts.specs_from_calls(m.get('calls'))]
        return jsonify({'searches': specs, 'days': list(ai_compare.DAYS)})

    @app.route('/api/ai/messages/<mid>/compare/<spec_id>', methods=['GET'])
    @with_message
    def ai_message_compare(settings, m, spec_id):
        days = request.args.get('days', '')
        spec = next((s for s in ai_charts.specs_from_calls(m.get('calls')) if s['id'] == spec_id), None)
        if not spec or not days.isdigit() or int(days) not in ai_compare.DAYS:
            return fail('Pick one of the searches of this answer')
        r = ai_compare.run(spec, int(days))
        return jsonify(r), (200 if r.get('ok') else 502)

    # ---- share ----

    @app.route('/api/ai/messages/<mid>/share', methods=['GET', 'POST'])
    @with_message
    def ai_message_share(settings, m):
        from . import ai_notify
        notify = settings.get('notify') or {}
        conv = ai_store.chat_get_conv(m['conv_id'])
        body = body_of() if request.method == 'POST' else {}
        note = re.sub(r'\s+', ' ', str(body.get('note') or '')).strip()[:ai_share.MAX_NOTE]
        case = ai_cases.from_chat(m['conv_id'])
        case_link = ai_notify._link(notify, '?case=%d' % case) if case else ''
        title, text = ai_share.compose(lang=lang_of(body.get('lang') or request.args.get('lang')), conv_title=conv['title'],
                                       user=h.user(), note=note, question=question_of(m), answer=m['content'],
                                       case_link=case_link)
        on = ai_share.channels(notify)
        if request.method == 'GET':
            return jsonify({'channels': on, 'title': title, 'preview': text, 'case': case, 'case_linked': bool(case_link)})
        picked = [c for c in on if c in (body.get('channels') if isinstance(body.get('channels'), list) else [])]
        if not picked:
            return fail('Pick at least one channel')
        sent, failed = [], []
        for name in picked:
            for r in ai_notify.deliver(notify, title, text.split('\n'), only=name):
                if r.get('ok'):
                    sent.append(name)
                else:
                    failed.append({'channel': name, 'error': r.get('error') or ''})
        h.audit('ai_answer_shared', {'conversation': m['conv_id'], 'message': m['id'], 'sent': sent, 'failed': [f['channel'] for f in failed]})
        return jsonify({'sent': sent, 'failed': failed})

    # ---- case ----

    @app.route('/api/ai/conversations/<cid>/to-case', methods=['POST'])
    @h.login_required
    def ai_conversation_to_case(cid):
        settings, off = h.chat_on()
        if off:
            return off
        conv = h.own_conv(cid)
        if not conv:
            return fail('Conversation not found', 404)
        messages = ai_store.chat_messages(int(cid))
        if not any(m['role'] == 'assistant' and m.get('content') for m in messages):
            return fail('This conversation has no answer yet')
        body = body_of()
        title = re.sub(r'[\x00-\x1f\x7f]', ' ', str(body.get('title') or conv.get('title') or '')).strip()[:200]
        if not title:
            return fail('A case needs a title')
        sev = body.get('severity') or 'medium'
        if sev not in SEVERITIES:
            return fail('Unknown severity')
        case = ai_cases.create(title, SEVERITIES[sev], h.user(), case_note(messages, int(cid), lang_of(body.get('lang'))), 'chat:%d' % int(cid))
        h.audit('ai_case_from_chat', {'conversation': int(cid), 'case': case, 'severity': sev})
        return jsonify({'id': case})

    # ---- handover ----

    @app.route('/api/ai/handover', methods=['GET', 'POST'])
    @h.login_required
    def ai_handover_route():
        settings, off = h.chat_on()
        if off:
            return off
        body = body_of() if request.method == 'POST' else {}
        hours = body.get('hours') if request.method == 'POST' else request.args.get('hours', '12')
        hours = int(hours) if str(hours).isdigit() else 0
        if hours not in ai_handover.HOURS:
            return fail('Pick one of the periods')
        user = h.user()
        rows = ai_handover.of_period(user, hours)
        if request.method == 'GET':
            return jsonify({'hours': hours, 'choices': list(ai_handover.HOURS), 'conversations': [
                {k: r[k] for k in ('id', 'title', 'server', 'first', 'last', 'questions', 'unanswered')} for r in rows]})
        ids = body.get('ids') if isinstance(body.get('ids'), list) else []
        ids = {str(i) for i in ids}
        picked = [r for r in rows if str(r['id']) in ids]
        if not picked:
            return fail('Pick at least one conversation')
        want = str(body.get('llm') or '')
        server = ai_store.server_by_name(want, settings)
        if not server:
            return fail('Unknown LLM server %s' % want[:60] if want else 'No LLM server is set up')
        why = ai_store.budget_left(settings, server, user)
        if why:
            return fail(why, 429)
        lang = lang_of(body.get('lang'))
        with _jobs_lock:
            if any(j['user'] == user and not j['done'] for j in _jobs.values()):
                return fail('A handover is already being written', 409)
            for k in sorted(_jobs, key=lambda k: _jobs[k]['started'])[:max(0, len(_jobs) - MAX_JOBS + 1)]:
                if _jobs[k]['done']:
                    del _jobs[k]
            hid = uuid.uuid4().hex
            _jobs[hid] = {'user': user, 'done': False, 'error': '', 'conversation_id': None, 'started': time.time()}
        threading.Thread(target=_write_handover, args=(_jobs[hid], server, picked, hours, lang, user), daemon=True,
                         name='jtwm-ai-handover').start()
        h.audit('ai_handover', {'hours': hours, 'conversations': [r['id'] for r in picked], 'llm': server.name})
        return jsonify({'id': hid})

    @app.route('/api/ai/handover/<hid>', methods=['GET'])
    @h.login_required
    def ai_handover_state(hid):
        j = _jobs.get(hid)
        if not j or j['user'] != h.user():
            return fail('Handover not found', 404)
        return jsonify({'done': j['done'], 'error': j['error'], 'conversation_id': j['conversation_id'],
                        'seconds': int(time.time() - j['started'])})

    # ---- a summary report of a conversation ----

    @app.route('/api/ai/conversations/<cid>/charts', methods=['GET'])
    @h.login_required
    def ai_conversation_charts(cid):
        _settings, off = h.chat_on()
        if off:
            return off
        if not h.own_conv(cid):
            return fail('Conversation not found', 404)
        lang = lang_of(request.args.get('lang'))
        specs = ai_summary.conversation_specs(ai_store.chat_messages(int(cid)))
        mine = [(j['done'] or time.time(), k) for k, j in _reports.items() if j['conversation_id'] == int(cid)
                and j['user'] == h.user() and not j['error'] and (not j['done'] or time.time() - j['done'] < KEEP_REPORT)]
        return jsonify({'charts': [dict(s, label=ai_charts.local_title(s, lang)) for s in specs],
                        'job_id': max(mine)[1] if mine else ''})

    @app.route('/api/ai/conversations/<cid>/summary', methods=['POST'])
    @h.login_required
    def ai_conversation_summary(cid):
        settings, off = h.chat_on()
        if off:
            return off
        conv = h.own_conv(cid)
        if not conv:
            return fail('Conversation not found', 404)
        body, user = body_of(), h.user()
        messages = ai_store.chat_messages(int(cid))
        if not any(m['role'] == 'assistant' and m.get('content') for m in messages):
            return fail('This conversation has no answer yet')
        want = str(body.get('llm') or '')
        server = ai_store.server_by_name(want, settings)
        if not server:
            return fail('Unknown LLM server %s' % want[:60] if want else 'No LLM server is set up')
        known = {s['id'] for s in ai_summary.conversation_specs(messages)}
        charts = body.get('charts') if isinstance(body.get('charts'), list) else None
        if charts is not None and not all(isinstance(c, str) and c in known for c in charts):
            return fail('A picked chart is not one of this conversation')
        titles = body.get('chart_titles') if isinstance(body.get('chart_titles'), dict) else {}
        titles = {k: str(v)[:120] for k, v in titles.items() if k in known and isinstance(v, str)}
        why = ai_store.budget_left(settings, server, user)
        if why:
            return fail(why, 429)
        ctx = ai_tools.Ctx(api=h.api_session(), user=user, settings=settings, server_major=h.major())
        now = time.time()
        with _jobs_lock:
            for k in [k for k, j in _reports.items() if j['done'] and now - j['done'] > KEEP_REPORT]:
                del _reports[k]
            for k, j in _reports.items():
                if j['user'] == user and j['conversation_id'] == int(cid) and not j['done']:
                    return jsonify({'error': 'A summary report of this conversation is already being made', 'job_id': k}), 409
            done = sorted((k for k, j in _reports.items() if j['done']), key=lambda k: _reports[k]['done'])
            for k in done[:max(0, len(_reports) - MAX_JOBS + 1)]:
                del _reports[k]
            jid = uuid.uuid4().hex
            job = _reports[jid] = {'user': user, 'done': 0, 'error': '', 'warning': '', 'detail': '', 'progress': 0, 'waiting': 0,
                                   'conversation_id': int(cid), 'html': '', 'file': ''}
        threading.Thread(target=_write_summary, daemon=True, name='jtwm-ai-summary',
                         args=(job, server, ctx, conv.get('title') or '', messages),
                         kwargs={'lang': lang_of(body.get('lang')), 'title': str(body.get('title') or '')[:120],
                                 'charts': charts, 'chart_titles': titles}).start()
        h.audit('ai_summary', {'conversation': int(cid), 'charts': len(known if charts is None else charts), 'llm': server.name})
        return jsonify({'job_id': jid})

    def own_report(jid):
        j = _reports.get(jid)
        return j if j and j['user'] == h.user() else None

    @app.route('/api/ai/summary-jobs/<jid>', methods=['GET'])
    @h.login_required
    def ai_summary_job(jid):
        j = own_report(jid)
        if not j:
            return fail('Summary report not found', 404)
        detail = j['detail']
        if detail and j['waiting'] and not j['done']:
            s = int(time.time() - j['waiting'])
            detail += '; %s so far' % ('%dm%02ds' % divmod(s, 60) if s >= 60 else '%ds' % s)
        return jsonify({'done': bool(j['done']), 'error': j['error'], 'warning': j['warning'], 'detail': detail,
                        'progress': j['progress'], 'download': '/api/ai/summary-jobs/%s/file' % jid if j['html'] else ''})

    @app.route('/api/ai/summary-jobs/<jid>/file', methods=['GET'])
    @h.login_required
    def ai_summary_file(jid):
        j = own_report(jid)
        if not j or not j['html']:
            return fail('Summary report not found', 404)
        r = app.response_class(j['html'], mimetype='text/html')
        # no script, nothing loaded: the page is data the model and the logs wrote
        r.headers['Content-Security-Policy'] = ("default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; "
                                                "form-action 'none'; frame-ancestors 'none'")
        r.headers['Cache-Control'] = 'no-store'
        r.headers.set('Content-Disposition', 'attachment' if request.args.get('download') else 'inline', filename=j['file'])
        return r

    # ---- scheduled questions ----

    def schedule_of(sid):
        return ai_schedule.get(sid) if str(sid).isdigit() and len(str(sid)) < 12 else None

    @app.route('/api/ai/schedules', methods=['GET', 'POST'])
    @h.login_required
    def ai_schedules():
        settings, off = h.chat_on()
        if off:
            return off
        if request.method == 'GET':
            return jsonify({'schedules': [ai_schedule.row(q) for q in ai_schedule.all_schedules()]})
        body = body_of()
        old = None
        if body.get('id'):
            old = schedule_of(body['id'])
            if not old:
                return fail('Schedule not found', 404)
        try:
            # the owner stays: the conversations of the runs are theirs
            vals = ai_schedule.clean(body, settings, old['username'] if old else h.user())
            sid = ai_schedule.save(vals, old['id'] if old else None)
        except ai_schedule.ScheduleError as e:
            return fail(str(e))
        h.audit('ai_schedule_saved', {'schedule': sid, 'name': vals['name'], 'cron': vals['cron'], 'recipients': vals['recipients'],
                                      'enabled': bool(vals['enabled'])})
        return jsonify({'id': sid, 'schedule': ai_schedule.row(ai_schedule.get(sid))})

    @app.route('/api/ai/schedules/<sid>', methods=['DELETE'])
    @h.login_required
    def ai_schedule_delete(sid):
        _settings, off = h.chat_on()
        if off:
            return off
        q = schedule_of(sid)
        if not q:
            return fail('Schedule not found', 404)
        ai_schedule.delete(q['id'])
        h.audit('ai_schedule_deleted', {'schedule': q['id'], 'name': q['name']})
        return jsonify({'deleted': True})

    @app.route('/api/ai/schedules/<sid>/run', methods=['POST'])
    @h.login_required
    def ai_schedule_run(sid):
        _settings, off = h.chat_on()
        if off:
            return off
        q = schedule_of(sid)
        if not q:
            return fail('Schedule not found', 404)
        if not ai_schedule.start_run(q['id'], 'by hand'):
            return fail('This schedule is already running', 409)
        h.audit('ai_schedule_run', {'schedule': q['id'], 'name': q['name']})
        return jsonify({'started': True}), 202


def _write_handover(job: dict, server, rows: list, hours: int, lang: str, user: str) -> None:
    tokens = [0]

    def spent(reply):
        n = int(getattr(reply, 'tokens', 0) or 0)
        tokens[0] += n
        ai_store.record_usage(user, server.name, getattr(reply, 'model', '') or server.model, 'chat', n)
    try:
        t0 = time.time()
        ctx_tokens = int(ai_llm.profile(server)['context'])
        text = ai_handover.write(server, rows, lang=lang, ctx_tokens=ctx_tokens,
                                 answer_tokens=min(ai_handover.ANSWER_TOKENS + ai_handover.THINK_ROOM, max(1024, ctx_tokens // 3)),
                                 spent=spent)
        title = '%s %s' % (ai_handover.word('title', lang), time.strftime('%Y-%m-%d %H:%M'))
        cid = ai_store.chat_new_conv(user, ai_chat.conversation_title(title), server.name)
        ask = ai_handover.word('ask', lang).replace('{h}', str(hours)).replace('{n}', str(len(rows)))
        ai_store.chat_add(cid, 'user', ask)
        ai_store.chat_add(cid, 'assistant', text, model=server.model, llm=server.name, tokens=tokens[0],
                          elapsed_ms=int((time.time() - t0) * 1000), notes=[{'code': ai_handover.MARK}])
        job['conversation_id'] = cid
    except Exception as e:  # noqa: BLE001 - the page shows why
        job['error'] = str(e)[:300] or e.__class__.__name__
    finally:
        job['done'] = True


def _write_summary(job: dict, server, ctx, conv_title: str, messages: list, **kw) -> None:
    def spent(reply):
        ai_store.record_usage(ctx.user, server.name, getattr(reply, 'model', '') or server.model, 'chat',
                              int(getattr(reply, 'tokens', 0) or 0))

    def phase(text, waiting=False):
        if text != job['detail']:
            job.update(detail=text, waiting=time.time() if waiting else 0)

    def progress(pct):
        job['progress'] = round(pct, 1)
    try:
        out = ai_summary.make(server, ctx, conv_title, messages, phase=phase, progress=progress, spent=spent, **kw)
        job.update(html=out['html'], warning=out['text_error'], progress=100,
                   file=ai_summary.file_name(out['title'], job['conversation_id'], out['made']))
    except Exception as e:  # noqa: BLE001 - the page shows why
        job['error'] = str(e)[:300] or e.__class__.__name__
    finally:
        job['done'] = time.time()
