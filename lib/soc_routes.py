# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Jason Cheng (Jason Tools)
"""Routes of the risk centre (ai_risk), unusual behaviour (ai_behavior), attack paths (ai_chain), attackers (ai_attackers), rule tuning (ai_tuning), ATT&CK coverage (ai_coverage), threat hunting
(ai_hunt) with the search for indicators (ai_ioc), the monitoring gaps (ai_health) and case work (ai_casework).

`h` gives what the web application has: login_required, user(), api() (the signed-in person's Wazuh API
session), ai_on() and the logger. All but the cases and the hunts from a hypothesis need the indexer
connection, not a model, and work with the AI switched off."""
from __future__ import annotations

import re
from urllib.parse import urlsplit

from flask import jsonify, request

from . import ai_attackers, ai_behavior, ai_blast, ai_cases, ai_casework, ai_chain, ai_coverage, ai_customers, ai_flows, ai_health, ai_hunt, ai_indexer, ai_intel, ai_investigate, ai_ioc, ai_logins, ai_risk, ai_service, ai_store, ai_tuning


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

    # ---- response plans ----

    def plans(fn):
        """A route of the response plans: AI on, FlowError as an answer."""
        from functools import wraps

        @wraps(fn)
        def inner(*a, **k):
            _s, fail = h.ai_on()
            if fail:
                return fail
            if any(not str(v).isdigit() for v in k.values()):
                return jsonify({'error': 'Not found'}), 404
            try:
                return jsonify(fn(*a, **k))
            except ai_flows.FlowError as e:
                return jsonify({'error': oops(e)}), 404 if str(e) == 'Not found' else 409 if 'Someone else' in str(e) else 400
        return h.login_required(inner)

    @app.route('/api/ai/flows', methods=['GET'])
    @plans
    def ai_flows_list():
        return {'plans': ai_flows.listing(), 'runs': ai_flows.runs(limit=30), 'examples': ai_flows.examples(request.args.get('lang') or 'en')}

    @app.route('/api/ai/flows', methods=['POST'])
    @plans
    def ai_flows_new():
        d = ai_flows.save(body_of(), h.user())
        ai_store.audit(h.user(), 'flow_save', {'plan': d['name'], 'enabled': d['enabled'], 'cond': d['cond'], 'steps': d['steps']})
        return {'plan': d}

    @app.route('/api/ai/flows/<fid>', methods=['PUT'])
    @plans
    def ai_flows_change(fid):
        b = body_of()
        try:
            known = float(b['updated']) if b.get('updated') is not None else None
        except (TypeError, ValueError):
            raise ai_flows.FlowError('Bad request')
        d = ai_flows.save(b, h.user(), fid, known)
        ai_store.audit(h.user(), 'flow_save', {'plan': d['name'], 'enabled': d['enabled'], 'cond': d['cond'], 'steps': d['steps']})
        return {'plan': d}

    @app.route('/api/ai/flows/<fid>', methods=['DELETE'])
    @plans
    def ai_flows_delete(fid):
        d = ai_flows.delete(fid)
        ai_store.audit(h.user(), 'flow_delete', {'plan': d['name']})
        return {'success': True}

    @app.route('/api/ai/flows/preview', methods=['POST'])
    @plans
    def ai_flows_preview():
        return ai_flows.preview(body_of())

    @app.route('/api/ai/cases/<cid>/flows/<fid>', methods=['POST'])
    @plans
    def ai_flows_run(cid, fid):
        """A person runs a plan on a case, whether it is turned on or not, and with their own Wazuh session."""
        return {'results': ai_flows.run(ai_flows.get(fid), int(cid), h.user(), h.api)}

    # ---- customers ----

    def every_agent():
        return h.api().get_agents(limit=100000)

    @app.route('/api/soc/customers', methods=['GET'])
    @h.login_required
    def soc_customers():
        try:
            return jsonify(ai_customers.overview(ai_store.load_settings(), every_agent()))
        except Exception as e:  # noqa: BLE001
            if expired(e):
                raise
            return jsonify({'error': oops(e)}), 502

    @app.route('/api/soc/customers', methods=['PUT'])
    @h.login_required
    def soc_customers_save():
        b, s = body_of(), ai_store.load_settings()
        if not ai_customers.same(b.get('was'), s.get('customers')):
            return jsonify({'error': 'Someone else changed the customers after you opened them'}), 409
        try:
            s['customers'] = ai_customers.clean(b.get('customers'))
        except ai_customers.CustomerError as e:
            return jsonify({'error': oops(e)}), 400
        try:
            ai_store.save_settings(s)
        except OSError as e:
            return jsonify({'error': 'Could not write the AI settings: %s' % e}), 500
        ai_store.audit(h.user(), 'customers', {'customers': s['customers']})
        return jsonify({'customers': s['customers']})

    @app.route('/api/soc/customers/report', methods=['GET'])
    @h.login_required
    def soc_customer_report():
        if not ready():
            return jsonify({'error': 'Connect the indexer in the AI settings first'}), 409
        days = request.args.get('days') or '30'
        try:
            d = ai_customers.report(request.args.get('name') or '', int(days) if days.isdigit() else 0, ai_store.load_settings(), every_agent())
        except ai_customers.CustomerError as e:
            return jsonify({'error': oops(e)}), 404 if str(e) == 'Not found' else 400
        except Exception as e:  # noqa: BLE001
            if expired(e):
                raise
            return jsonify({'error': oops(e)}), 502
        ai_store.audit(h.user(), 'customer_report', {'customer': d['name'], 'days': d['days']})
        return jsonify(d)

    # ---- blast radius ----

    @app.route('/api/soc/blast', methods=['GET'])
    @h.login_required
    def soc_blast():
        if not ready():
            return jsonify({'error': 'Connect the indexer in the AI settings first'}), 409
        try:
            return jsonify(ai_blast.compute(request.args.get('host') or '', ai_store.load_settings()))
        except ai_blast.BlastError as e:
            return jsonify({'error': oops(e)}), 400
        except ai_indexer.IndexerError as e:
            return jsonify({'error': oops(e)}), 502

    @app.route('/api/soc/blast/test', methods=['POST'])
    @h.login_required
    def soc_blast_test():
        """The Test button of jt-ipam, with the stored settings."""
        cfg = dict(ai_blast.DEFAULTS, **(ai_store.load_settings().get('ipam') or {}))
        if not (cfg['url'] and cfg['api_key']):
            return jsonify({'error': 'Save the address and API token first'}), 400
        try:
            out = ai_blast.probe(cfg)
        except ai_intel.IntelError as e:
            return jsonify({'ok': False, 'error': oops(e)})
        ai_store.audit(h.user(), 'ipam_test', {'ok': True})
        return jsonify(out)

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

    # ---- unusual behaviour ----

    def links(rows, key, native=True):
        """A dashboard address for every query, with an hour of room on both sides."""
        for r in rows:
            for x in r[key]:
                x['url'] = h.discover(x['query'], x['first'] - 3600, x['last'] + 3600, native)
        return rows

    def behavior_view(days=1):
        v = ai_behavior.view(days)
        links(v['rows'], 'findings')
        return jsonify(dict(v, indexer=ready()))

    def days_arg() -> int:
        d = request.args.get('days', '1')
        return min(30, max(1, int(d))) if d.isdigit() and len(d) < 4 else 1

    @app.route('/api/soc/behavior', methods=['GET'])
    @h.login_required
    def soc_behavior():
        try:
            if ready() and not ai_behavior.refreshed():
                ai_behavior.refresh()
            return behavior_view(days_arg())
        except Exception as e:
            return jsonify({'error': oops(e)}), 502

    @app.route('/api/soc/behavior/refresh', methods=['POST'])
    @h.login_required
    def soc_behavior_refresh():
        try:
            ai_behavior.refresh()
            return behavior_view(days_arg())
        except ai_behavior.BehaviorError as e:
            return jsonify({'error': oops(e)}), 400
        except Exception as e:
            h.logger.warning('BEHAVIOUR refresh failed: %s', oops(e))
            return jsonify({'error': oops(e)}), 502

    @app.route('/api/soc/behavior/normal', methods=['POST'])
    @h.login_required
    def soc_behavior_normal():
        b = body_of()
        days = b.get('days')
        if isinstance(days, bool) or not isinstance(days, int) or not 0 <= days <= 365:
            return jsonify({'error': 'Days: a whole number from 0 to 365'}), 400
        key = [str(b.get(k) or '') for k in ('kind', 'name', 'code', 'value')]
        try:
            ai_behavior.set_normal(*key, days, h.user(), str(b.get('reason') or '')[:300])
        except ai_behavior.BehaviorError as e:
            return jsonify({'error': oops(e)}), 400
        ai_store.audit(h.user(), 'behavior_normal', {'kind': key[0], 'name': key[1], 'code': key[2], 'value': key[3], 'days': days})
        try:
            ai_behavior.refresh()
        except Exception:       # stored; the next refresh applies it
            pass
        return behavior_view()

    # ---- attackers ----

    def attackers_view():
        v = ai_attackers.view()
        for r in v['rows']:
            for s in r['sources']:
                s['url'] = h.discover('data.srcip:%s' % ai_logins.quoted(s['ip']), s['first'] - 900, s['last'] + 900, False)
        settings, auto = ai_store.load_settings(), ''
        if ai_attackers.auto_on(settings):
            auto = 'no_account' if not ai_service.load() else 'no_signin' if ai_attackers._signin['error'] else 'on'
            ai_attackers.explain(v['rows'], settings, auto != 'no_account')
        return dict(v, indexer=ready(), auto_block=auto)

    def attackers_do(fn):
        """One of the changes to a group: its number checked, AttackerError as an answer."""
        from functools import wraps

        @wraps(fn)
        def inner(gid):
            if not gid.isdigit() or len(gid) > 12 or not ai_attackers.get(int(gid)):
                return jsonify({'error': 'Not found'}), 404
            try:
                return fn(int(gid))
            except ai_attackers.AttackerError as e:
                return jsonify({'error': oops(e)}), 409
        return h.login_required(inner)

    @app.route('/api/soc/attackers', methods=['GET'])
    @h.login_required
    def soc_attackers():
        try:
            if ready() and not ai_attackers.refreshed():
                ai_attackers.refresh()
            return jsonify(attackers_view())
        except Exception as e:
            return jsonify({'error': oops(e)}), 502

    @app.route('/api/soc/attackers/refresh', methods=['POST'])
    @h.login_required
    def soc_attackers_refresh():
        try:
            ai_attackers.refresh()
            return jsonify(attackers_view())
        except ai_attackers.AttackerError as e:
            return jsonify({'error': oops(e)}), 400
        except Exception as e:
            h.logger.warning('ATTACKERS refresh failed: %s', oops(e))
            return jsonify({'error': oops(e)}), 502

    @app.route('/api/soc/attackers/<gid>/dismiss', methods=['POST'])
    @attackers_do
    def soc_attackers_dismiss(gid):
        b = body_of()
        ai_attackers.dismiss(gid, b.get('on') is not False, h.user(), str(b.get('reason') or ''))
        ai_store.audit(h.user(), 'attackers_dismiss', {'group': gid, 'on': b.get('on') is not False, 'reason': str(b.get('reason') or '')[:200]})
        return jsonify(attackers_view())

    @app.route('/api/soc/attackers/<gid>/judge', methods=['POST'])
    @attackers_do
    def soc_attackers_judge(gid):
        """The model reads the group in the background; the page asks again until it is done."""
        s, fail = h.ai_on()
        if fail:
            return fail
        server = ai_store.server_by_name('', s)
        lang = body_of().get('lang')
        why = ('No LLM server' if not server else ai_store.budget_left(s, server, h.user())
               or ai_attackers.start_judge(gid, s, server, h.user(), lang if lang in ('zh-TW', 'ja') else 'en'))
        if why:
            return jsonify({'error': why}), 409
        return jsonify(attackers_view())

    @app.route('/api/soc/attackers/<gid>/propose', methods=['POST'])
    @attackers_do
    def soc_attackers_propose(gid):
        s, fail = h.ai_on()
        if fail:
            return fail
        g = ai_attackers.get(gid)
        made, why = ai_attackers.propose(g, s, 'Proposed by %s' % h.user())
        ai_store.audit(h.user(), 'attackers_propose', {'group': gid, 'proposed': [p['params']['ip'] for p in made]})
        return jsonify({'made': len(made), 'why': why, 'view': attackers_view()})

    @app.route('/api/soc/attackers/<gid>/case', methods=['POST'])
    @attackers_do
    def soc_attackers_case(gid):
        _s, fail = h.ai_on()
        if fail:
            return fail
        g, user = ai_attackers.get(gid), h.user()
        case = ai_cases.create('Attackers #%d: %s%s' % (gid, ', '.join(s['ip'] for s in g['sources'][:3]), ' +%d' % (g['addresses'] - 3) if g['addresses'] > 3 else ''), g['level'], user, '', 'hand')
        ai_casework.update(case, user, {'priority': {'critical': 1, 'high': 2, 'medium': 3}.get(g['band'], 4), 'owner': user})
        ai_casework.add_note(case, user, ai_attackers.text_of(g)[:ai_casework.MAX_TEXT])
        ai_store.audit(user, 'case_new', {'case': case, 'attackers': gid})
        return jsonify({'id': case})

    # ---- attack paths ----

    def chain_view():
        v = ai_chain.view()
        for r in v['rows']:
            chain_links(r)
        return jsonify(dict(v, indexer=ready()))

    def chain_links(p):
        for s in p['steps']:
            q = ('agent.name:%s AND rule.id:%s' % (ai_logins.quoted(s['host']), s['rule_id'])) if s.get('rule_id') else ''
            s['url'] = h.discover(q, s['ts'] - 900, s['last'] + 900, False) if q else ''

    @app.route('/api/soc/paths', methods=['GET'])
    @h.login_required
    def soc_paths():
        try:
            if ready() and not ai_chain.refreshed():
                ai_chain.refresh()
            return chain_view()
        except Exception as e:
            return jsonify({'error': oops(e)}), 502

    @app.route('/api/soc/paths/refresh', methods=['POST'])
    @h.login_required
    def soc_paths_refresh():
        try:
            ai_chain.refresh()
            return chain_view()
        except ai_chain.ChainError as e:
            return jsonify({'error': oops(e)}), 400
        except Exception as e:
            h.logger.warning('ATTACK PATHS refresh failed: %s', oops(e))
            return jsonify({'error': oops(e)}), 502

    @app.route('/api/soc/paths/trace', methods=['POST'])
    @h.login_required
    def soc_paths_trace():
        b = body_of()
        if not ready():
            return jsonify({'error': 'No indexer connection: set it up in the AI settings'}), 400
        try:
            hours = b.get('hours')
            t = ai_chain.trace(str(b.get('kind') or ''), str(b.get('value') or ''), hours if isinstance(hours, int) else 48)
        except ai_chain.ChainError as e:
            return jsonify({'error': oops(e)}), 400
        except Exception as e:
            return jsonify({'error': oops(e)}), 502
        for p in t['paths']:
            chain_links(p)
        return jsonify(t)

    @app.route('/api/soc/paths/<cid>/dismiss', methods=['POST'])
    @h.login_required
    def soc_path_dismiss(cid):
        b = body_of()
        try:
            if not cid.isdigit() or len(cid) > 12:
                raise ai_chain.ChainError('Not found')
            ai_chain.dismiss(int(cid), b.get('on') is not False, h.user(), str(b.get('reason') or ''))
        except ai_chain.ChainError as e:
            return jsonify({'error': oops(e)}), 404
        ai_store.audit(h.user(), 'path_dismiss', {'path': int(cid), 'on': b.get('on') is not False, 'reason': str(b.get('reason') or '')[:200]})
        return chain_view()

    @app.route('/api/soc/paths/<cid>/case', methods=['POST'])
    @h.login_required
    def soc_path_case(cid):
        """Opens a case with the path as its first note."""
        _s, fail = h.ai_on()
        if fail:
            return fail
        p = ai_chain.get(int(cid)) if cid.isdigit() and len(cid) <= 12 else None
        if not p:
            return jsonify({'error': 'Not found'}), 404
        user = h.user()
        title = 'Possible attack path: %s' % ' -> '.join(x['name'] for x in p['hosts'])
        case = ai_cases.create(title[:300], p['level'], user, '', 'hand')
        ai_casework.update(case, user, {'priority': {'critical': 1, 'high': 2, 'medium': 3}.get(p['band'], 4), 'owner': user})
        ai_casework.add_note(case, user, ai_chain.text_of(p)[:ai_casework.MAX_TEXT])
        ai_store.audit(user, 'case_new', {'case': case, 'path': p['id']})
        return jsonify({'id': case})

    # ---- rule tuning ----

    def tuning_view():
        v = ai_tuning.view()
        for r in v['rows']:
            r['url'] = h.discover(r['query'], v['refreshed'] - v['days'] * 86400, v['refreshed'], False)
        return jsonify(dict(v, indexer=ready()))

    @app.route('/api/soc/tuning', methods=['GET'])
    @h.login_required
    def soc_tuning():
        try:
            if ready() and not ai_tuning.refreshed():
                ai_tuning.refresh()
            return tuning_view()
        except Exception as e:
            return jsonify({'error': oops(e)}), 502

    @app.route('/api/soc/tuning/refresh', methods=['POST'])
    @h.login_required
    def soc_tuning_refresh():
        try:
            ai_tuning.refresh()
            return tuning_view()
        except ai_tuning.TuningError as e:
            return jsonify({'error': oops(e)}), 400
        except Exception as e:
            h.logger.warning('RULE TUNING refresh failed: %s', oops(e))
            return jsonify({'error': oops(e)}), 502

    @app.route('/api/soc/tuning/<rule_id>/exception', methods=['GET'])
    @h.login_required
    def soc_tuning_exception(rule_id):
        """The text of an exception. Nothing is written: a person puts it into a rule file."""
        level = request.args.get('level', '3')
        try:
            used = h.rule_ids() if ai_indexer.server_major() < 5 else ()
            return jsonify(ai_tuning.exception(rule_id, int(level) if level in ('0', '3') else 3, used))
        except ai_tuning.TuningError as e:
            return jsonify({'error': oops(e)}), 404

    @app.route('/api/soc/tuning/<rule_id>/keep', methods=['POST'])
    @h.login_required
    def soc_tuning_keep(rule_id):
        b = body_of()
        days = b.get('days')
        if isinstance(days, bool) or not isinstance(days, int) or not 0 <= days <= 365:
            return jsonify({'error': 'Days: a whole number from 0 to 365'}), 400
        try:
            ai_tuning.set_keep(rule_id, days, h.user(), str(b.get('reason') or ''))
        except ai_tuning.TuningError as e:
            return jsonify({'error': oops(e)}), 404
        ai_store.audit(h.user(), 'tuning_keep', {'rule': rule_id[:40], 'days': days})
        return tuning_view()

    # ---- ATT&CK coverage ----

    def coverage_view():
        v = ai_coverage.view()
        for r in v['rows']:
            r['url'] = h.discover('rule.mitre.id:%s%s' % (r['id'], '' if '.' in r['id'] else '*'), v['refreshed'] - v['days'] * 86400, v['refreshed'], False) if r['alerts'] else ''
        more = {'indexer_url': '%s://%s' % urlsplit((ai_indexer.load_conn() or {}).get('url') or '')[:2], 'ca': bool(h.indexer_ca())} if v['major'] >= 5 else {}
        return jsonify(dict(v, indexer=ready(), **more))

    @app.route('/api/soc/coverage', methods=['GET'])
    @h.login_required
    def soc_coverage():
        try:
            if ready() and not ai_coverage.refreshed():
                ai_coverage.refresh()
            return coverage_view()
        except Exception as e:
            return jsonify({'error': oops(e)}), 502

    @app.route('/api/soc/coverage/refresh', methods=['POST'])
    @h.login_required
    def soc_coverage_refresh():
        try:
            ai_coverage.refresh()
            return coverage_view()
        except ai_coverage.CoverageError as e:
            return jsonify({'error': oops(e)}), 400
        except Exception as e:
            h.logger.warning('ATTACK COVERAGE refresh failed: %s', oops(e))
            return jsonify({'error': oops(e)}), 502

    @app.route('/api/soc/coverage/rules', methods=['POST'])
    @h.login_required
    def soc_coverage_rules():
        """5.x (beta): reads which rules there are, once, with the administrator a person enters. It is not stored."""
        if ai_indexer.server_major() < 5:
            return jsonify({'error': 'Only for Wazuh 5.x: on 4.x the rule files are read'}), 400
        try:
            n = ai_coverage.set_rules(h.rules5(body_of()))
            ai_coverage.refresh()
        except (ai_coverage.CoverageError, h.rules5_error) as e:
            return jsonify({'error': oops(e)}), 400
        except Exception as e:
            h.logger.warning('ATTACK COVERAGE rule list failed: %s', type(e).__name__)
            return jsonify({'error': 'Could not reach the indexer: %s' % type(e).__name__}), 502
        ai_store.audit(h.user(), 'coverage_rules', {'rules': n})
        return coverage_view()

    # ---- threat hunting ----

    def hunt_view():
        v = ai_hunt.view()
        field = {x['id']: x['value'] for x in v['hunts']}
        for x in v['hunts']:
            for r in x['hits']:
                q = 'agent.name:%s AND (%s) AND %s:%s' % (ai_logins.quoted(r['host']), x['query'], field[x['id']], ai_logins.quoted(r['value']))
                r['url'] = h.discover(q, r['first'] - 3600, r['last'] + 3600, False)
        lang = request.args.get('lang', 'en')
        return jsonify(dict(v, indexer=ready(), own=ai_investigate.hunts(), ideas=ai_hunt.ideas(lang if lang in ('zh-TW', 'ja') else 'en')))

    @app.route('/api/soc/hunts', methods=['GET'])
    @h.login_required
    def soc_hunts():
        try:
            return hunt_view()
        except Exception as e:
            return jsonify({'error': oops(e)}), 502

    @app.route('/api/soc/hunts/run', methods=['POST'])
    @h.login_required
    def soc_hunts_run():
        try:
            ai_hunt.run(str(body_of().get('hunt') or ''))
        except ai_hunt.HuntError as e:
            return jsonify({'error': oops(e)}), 409
        except Exception as e:
            h.logger.warning('HUNTS failed: %s', oops(e))
            return jsonify({'error': oops(e)}), 502
        ai_store.audit(h.user(), 'hunt_run', {'hunt': str(body_of().get('hunt') or 'all')[:40]})
        return hunt_view()

    @app.route('/api/soc/hunts/check', methods=['POST'])
    @h.login_required
    def soc_hunts_check():
        b = body_of()
        key = [str(b.get(k) or '') for k in ('hunt', 'host', 'value')]
        try:
            ai_hunt.check(*key, b.get('on') is not False, h.user(), str(b.get('reason') or ''))
        except ai_hunt.HuntError as e:
            return jsonify({'error': oops(e)}), 404
        ai_store.audit(h.user(), 'hunt_checked', {'hunt': key[0], 'host': key[1], 'value': key[2][:200], 'on': b.get('on') is not False})
        return hunt_view()

    # ---- indicators of an advisory in past records ----

    def ioc_view(**more):
        out = ai_ioc.view()
        for s in out:
            for r in s['hits']:
                r['url'] = h.discover(ai_ioc.link_query(r), (r['first'] or s['ts'] - (s['days'] or 90) * 86400) - 3600, (r['last'] or s['ran']) + 3600, True)
        return jsonify(dict(more, searches=out, indexer=ready(), major=ai_indexer.server_major()))

    def whole(b, key, top) -> int:
        v = b.get(key)
        if isinstance(v, bool) or not isinstance(v, int) or not 0 <= v <= top:
            raise ai_ioc.IocError('Days: a whole number from 0 to %d' % top)
        return v

    @app.route('/api/soc/ioc', methods=['GET'])
    @h.login_required
    def soc_ioc():
        try:
            return ioc_view()
        except Exception as e:
            return jsonify({'error': oops(e)}), 502

    @app.route('/api/soc/ioc', methods=['POST'])
    @h.login_required
    def soc_ioc_start():
        """Takes the indicators out of a text and searches for them in the background."""
        b = body_of()
        text = b.get('text')
        if not isinstance(text, str) or not text.strip() or len(text) > ai_ioc.MAX_TEXT:
            return jsonify({'error': 'A text of 1 to %d characters' % ai_ioc.MAX_TEXT}), 400
        try:
            days, kept = whole(b, 'days', 3650), whole(b, 'keep_days', 365)
            lid = ai_ioc.start(text, str(b.get('name') or ''), days, kept, h.user())
        except ai_ioc.IocError as e:
            return jsonify({'error': oops(e)}), 400
        ai_store.audit(h.user(), 'ioc_search', {'search': lid, 'days': days, 'keep_days': kept})
        return ioc_view(started=lid)

    @app.route('/api/soc/ioc/<int:lid>/keep', methods=['POST'])
    @h.login_required
    def soc_ioc_keep(lid):
        try:
            days = whole(body_of(), 'days', 365)
            ai_ioc.keep(lid, days)
        except ai_ioc.IocError as e:
            return jsonify({'error': oops(e)}), 400
        ai_store.audit(h.user(), 'ioc_keep', {'search': lid, 'days': days})
        return ioc_view()

    @app.route('/api/soc/ioc/<int:lid>/check', methods=['POST'])
    @h.login_required
    def soc_ioc_check(lid):
        b = body_of()
        value, on = str(b.get('value') or ''), b.get('on') is not False
        try:
            ai_ioc.check(lid, value, on, h.user())
        except ai_ioc.IocError as e:
            return jsonify({'error': oops(e)}), 404
        ai_store.audit(h.user(), 'ioc_checked', {'search': lid, 'value': value[:200], 'on': on})
        return ioc_view()

    @app.route('/api/soc/ioc/<int:lid>/remove', methods=['POST'])
    @h.login_required
    def soc_ioc_remove(lid):
        try:
            ai_ioc.drop(lid)
        except ai_ioc.IocError as e:
            return jsonify({'error': oops(e)}), 400
        ai_store.audit(h.user(), 'ioc_removed', {'search': lid})
        return ioc_view()

    def with_model(fn):
        """AI on, chat tools on, a known server and budget left: (settings, server) for fn."""
        from functools import wraps

        @wraps(fn)
        def inner(*a, **k):
            s, fail = h.ai_on()
            if fail:
                return fail
            if not s.get('chat_enabled'):
                return jsonify({'error': 'Hunts from a hypothesis use the AI chat tools: turn the AI chat on in the AI settings'}), 409
            server = ai_store.server_by_name(str(body_of().get('server') or ''), s)
            if not server:
                return jsonify({'error': 'Unknown LLM server'}), 404
            why = ai_store.budget_left(s, server, h.user())
            if why:
                return jsonify({'error': why}), 429
            return fn(s, server, *a, **k)
        return h.login_required(inner)

    @app.route('/api/soc/hunts/ideas', methods=['POST'])
    @with_model
    def soc_hunt_ideas(settings, server):
        lang = str(body_of().get('lang') or 'en')
        try:
            ai_hunt.propose(settings, server, h.user(), lang if lang in ('en', 'zh-TW', 'ja') else 'en')
        except Exception as e:
            return jsonify({'error': oops(e)}), 502
        return jsonify({'ideas': ai_hunt.ideas(lang if lang in ('en', 'zh-TW', 'ja') else 'en')})

    @app.route('/api/soc/hunts/own', methods=['POST'])
    @with_model
    def soc_hunt_own(settings, server):
        """A hunt from a person's hypothesis; runs in the background."""
        b = body_of()
        text = ' '.join(str(b.get('hypothesis') or '').split())
        if not 10 <= len(text) <= 2000:
            return jsonify({'error': 'A hypothesis of 10 to 2000 characters'}), 400
        iid, err = ai_investigate.start_hunt(settings, server, h.api(), h.user(), text, str(b.get('lang') or 'en'))
        if err:
            return jsonify({'error': err}), 409
        return jsonify({'id': iid})

    @app.route('/api/soc/hunts/own/<iid>', methods=['GET'])
    @h.login_required
    def soc_hunt_own_get(iid):
        inv = ai_investigate.get(int(iid)) if iid.isdigit() and len(iid) <= 12 else None
        if not inv or inv['rule_id'] != 'hunt':
            return jsonify({'error': 'Not found'}), 404
        inv['question'] = ai_investigate.question_of(inv['id'])
        if inv['status'] == 'running':
            inv['live'] = ai_investigate.live(inv['id'])
        return jsonify({'investigation': inv})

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
