# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Jason Cheng (Jason Tools)
"""Routes of the risk centre (ai_risk), the monitoring gaps (ai_health) and case work (ai_casework).

`h` gives what the web application has: login_required, user(), api() (the signed-in person's Wazuh API
session), ai_on() and the logger. Risk and gaps need the indexer connection, not a model; they work with
the AI switched off."""
from __future__ import annotations

import re

from flask import jsonify, request

from . import ai_cases, ai_casework, ai_health, ai_indexer, ai_risk, ai_store


def register(app, h):
    def body_of() -> dict:
        b = request.get_json(silent=True)
        return b if isinstance(b, dict) else {}

    def oops(e) -> str:
        return re.sub(r'[\x00-\x1f\x7f]', ' ', str(e))[:300] or e.__class__.__name__

    def expired(e) -> bool:
        return type(e).__name__ == 'SessionExpiredException'

    def ready() -> bool:
        return bool(ai_indexer.load_conn())

    # ---- risk ----

    @app.route('/api/soc/risk', methods=['GET'])
    @h.login_required
    def soc_risk():
        """The stored scores; computed now when there are none yet."""
        try:
            if ready() and not ai_risk.refreshed():
                ai_risk.refresh()
            return jsonify(dict(ai_risk.view(), indexer=ready()))
        except Exception as e:
            return jsonify({'error': oops(e)}), 502

    @app.route('/api/soc/risk/refresh', methods=['POST'])
    @h.login_required
    def soc_risk_refresh():
        try:
            ai_risk.refresh()
        except ai_risk.RiskError as e:
            return jsonify({'error': oops(e)}), 400
        except Exception as e:
            h.logger.warning('RISK refresh failed: %s', oops(e))
            return jsonify({'error': oops(e)}), 502
        return jsonify(dict(ai_risk.view(), indexer=True))

    @app.route('/api/soc/risk/history', methods=['GET'])
    @h.login_required
    def soc_risk_history():
        return jsonify({'points': ai_risk.history(request.args.get('kind', ''), request.args.get('name', ''))})

    @app.route('/api/soc/risk/importance', methods=['POST'])
    @h.login_required
    def soc_risk_importance():
        b = body_of()
        kind, name, value = str(b.get('kind') or ''), str(b.get('name') or ''), str(b.get('importance') or '')
        try:
            ai_risk.set_importance(kind, name, value)
        except (ai_risk.RiskError, OSError) as e:
            return jsonify({'error': oops(e)}), 400
        ai_store.audit(h.user(), 'risk_importance', {'kind': kind, 'name': name, 'importance': value})
        try:
            ai_risk.refresh()
        except Exception:       # stored; the next refresh applies it
            pass
        return jsonify(dict(ai_risk.view(), indexer=ready()))

    # ---- monitoring gaps ----

    @app.route('/api/soc/health', methods=['GET'])
    @h.login_required
    def soc_health():
        try:
            if ready() and not ai_health.refreshed():
                ai_health.refresh(h.api())
            return jsonify(dict(ai_health.view(), indexer=ready(), account=h.has_account()))
        except Exception as e:
            if expired(e):
                raise
            return jsonify({'error': oops(e)}), 502

    @app.route('/api/soc/health/refresh', methods=['POST'])
    @h.login_required
    def soc_health_refresh():
        try:
            ai_health.refresh(h.api())
        except ai_health.HealthError as e:
            return jsonify({'error': oops(e)}), 400
        except Exception as e:
            if expired(e):
                raise
            h.logger.warning('MONITORING GAPS refresh failed: %s', oops(e))
            return jsonify({'error': oops(e)}), 502
        return jsonify(dict(ai_health.view(), indexer=True, account=h.has_account()))

    @app.route('/api/soc/health/expected', methods=['POST'])
    @h.login_required
    def soc_health_expected():
        b = body_of()
        try:
            days = int(b.get('days'))
            if not 0 <= days <= 365:
                raise ValueError
        except (TypeError, ValueError):
            return jsonify({'error': 'Days: a whole number from 0 to 365'}), 400
        key = [str(b.get(k) or '') for k in ('code', 'agent_id', 'source')]
        try:
            ai_health.expect(*key, days, h.user(), str(b.get('reason') or ''))
        except ai_health.HealthError as e:
            return jsonify({'error': oops(e)}), 404
        ai_store.audit(h.user(), 'gap_expected', {'code': key[0], 'agent_id': key[1], 'source': key[2], 'days': days})
        return jsonify(dict(ai_health.view(), indexer=ready(), account=h.has_account()))

    # ---- working a case ----

    def casework(fn):
        from functools import wraps

        @wraps(fn)
        def inner(cid, *a, **k):
            _s, fail = h.ai_on()
            if fail:
                return fail
            if not str(cid).isdigit() or any(not str(v).isdigit() for v in k.values()):
                return jsonify({'error': 'Not found'}), 404
            try:
                fn(int(cid), *a, **k)
            except ai_casework.CaseError as e:
                return jsonify({'error': oops(e)}), 404 if str(e) == 'Not found' else 400
            return jsonify({'success': True})
        return h.login_required(inner)

    @app.route('/api/ai/cases', methods=['POST'])
    @h.login_required
    def ai_case_new():
        """A case a person opens by hand."""
        _s, fail = h.ai_on()
        if fail:
            return fail
        b = body_of()
        title = str(b.get('title') or '').strip()
        if not title or len(title) > 300:
            return jsonify({'error': 'A title of 1 to 300 characters'}), 400
        try:
            p = int(b.get('priority') or 3)
        except (TypeError, ValueError):
            p = 0
        note = str(b.get('note') or '').strip()
        if p not in (1, 2, 3, 4) or len(note) > ai_casework.MAX_TEXT:
            return jsonify({'error': 'Priority 1-4, and a note of at most %d characters' % ai_casework.MAX_TEXT}), 400
        user = h.user()
        cid = ai_cases.create(title, 0, user, '', 'hand')
        ai_casework.update(cid, user, {'priority': p, 'owner': user})
        if note:
            ai_casework.add_note(cid, user, note)
        ai_store.audit(user, 'case_new', {'case': cid, 'title': title[:200]})
        return jsonify({'id': cid})

    @app.route('/api/ai/cases/stats', methods=['GET'])
    @h.login_required
    def ai_case_stats():
        _s, fail = h.ai_on()
        return fail or jsonify(dict(ai_casework.stats(), sla=ai_casework.sla()))

    @app.route('/api/ai/cases/sla', methods=['POST'])
    @h.login_required
    def ai_case_sla():
        try:
            new = ai_casework.clean_sla(body_of().get('sla'))
        except ai_casework.CaseError as e:
            return jsonify({'error': oops(e)}), 400
        s = ai_store.load_settings()
        s['case_sla'] = dict(ai_casework.sla(s), **new)
        try:
            ai_store.save_settings(s)
        except OSError as e:
            return jsonify({'error': 'Could not write the AI settings: %s' % e}), 500
        ai_store.audit(h.user(), 'case_sla', s['case_sla'])
        return jsonify({'sla': s['case_sla']})

    @app.route('/api/ai/cases/<cid>', methods=['PATCH'])
    @casework
    def ai_case_update(cid):
        b = {k: v for k, v in body_of().items() if k in ('owner', 'priority', 'stage')}
        ai_casework.update(cid, h.user(), b)
        ai_store.audit(h.user(), 'case_update', dict(b, case=cid))

    @app.route('/api/ai/cases/<cid>/notes', methods=['POST'])
    @casework
    def ai_case_note(cid):
        ai_casework.add_note(cid, h.user(), body_of().get('text'))

    @app.route('/api/ai/cases/<cid>/tasks', methods=['POST'])
    @casework
    def ai_case_task(cid):
        b = body_of()
        ai_casework.add_task(cid, h.user(), b.get('text'), b.get('owner'), b.get('required') is True)

    @app.route('/api/ai/cases/<cid>/tasks/<iid>', methods=['POST'])
    @casework
    def ai_case_task_done(cid, iid):
        ai_casework.set_task(cid, int(iid), h.user(), body_of().get('done') is True)

    @app.route('/api/ai/cases/<cid>/items/<iid>', methods=['DELETE'])
    @casework
    def ai_case_item_delete(cid, iid):
        ai_casework.delete_item(cid, int(iid), h.user())
        ai_store.audit(h.user(), 'case_item_delete', {'case': cid, 'item': int(iid)})
