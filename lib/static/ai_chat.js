/* SPDX-License-Identifier: AGPL-3.0-or-later
 * Copyright (C) 2026 Jason Cheng (Jason Tools)
 *
 * jt-wazuh-mgr — the AI chat tab. A port of the AI chat page of the same author's Graylog archive tool
 * (AGPL-3.0): the same layout, controls and behaviour, with Wazuh's data behind it.
 * The model reads the Wazuh indexer and the Wazuh API through read-only tools (lib/ai_tools.py). Its
 * answers can quote log text, which an attacker can write: aiMarkdown() escapes everything first and only
 * then adds a small set of formatting; links are https only.
 *
 * Icons: Iconoir (https://iconoir.com), MIT License, Copyright (c) 2021 Luca Burgio.
 *
 * Everything lives in this closure; the page calls window.aicInit() when the tab opens. The markup uses
 * data-act="name" (click), data-act-input / data-act-change, dispatched to ACT below.
 */
(function () {
'use strict';

const API = '/api';
const _ai = {toolStart: 0, toolsDone: [], llm: '', sideCollapsed: false, folded: {}, status: null, conv: null, busy: false,
    abort: null, poll: null, search: '', searchTimer: null, renaming: false, partial: '', reasoning: '', thinkOpen: null,
    partialTimer: null, started: 0, ticker: null, incidents: [], gotDone: false, stopPending: false, codeOpen: {},
    convLimit: 50, detached: false, inited: false, preview: null, pvDismissed: false, pvSig: '', pvAt: 0, pvWatch: null, mermaidAsked: {}};

// ---- shim: what that tool's app.js / i18n.js give its page ---------------------------------

function getLang() {
    let l = 'en';
    try { l = localStorage.getItem('jtwz_lang') || 'en'; } catch (_) { /* default */ }
    return (l === 'zh-TW' || l === 'ja') ? l : 'en';
}

function getTheme() { return document.documentElement.getAttribute('data-theme') === 'light' ? 'light' : 'dark'; }

function t(key) {
    const d = AIC_I18N[getLang()] || {};
    return d[key] !== undefined ? d[key] : (AIC_I18N.en[key] !== undefined ? AIC_I18N.en[key] : key);
}

function esc(s) {
    return String(s == null ? '' : s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}

function formatNumber(n) {
    const v = Number(n);
    if (!isFinite(v)) return String(n == null ? '' : n);
    try { return v.toLocaleString(getLang()); } catch (_) { return String(v); }
}

function formatDT(ts) {
    const d = _aiDate(ts);
    if (!d) return '';
    const p = n => String(n).padStart(2, '0');
    return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`;
}

// a server message (English) in the page's language when it is one we know; else as written
function srvText(s) {
    s = String(s || '');
    const lang = getLang();
    for (const [rx, key] of SRV_RULES) {
        const m = s.match(rx);
        if (m) return t(key).replace(/\{(\d)\}/g, (_, k) => m[Number(k)] || '');
    }
    return lang === 'en' ? s : s;
}

function jobNote(s) { return s ? t('sec_colon') + srvText(s) : ''; }

function icon(name, size) {
    let svg = AIC_ICONS[name] || '';
    if (size && svg) svg = svg.replace(/width="1[68]"/, `width="${size}"`).replace(/height="1[68]"/, `height="${size}"`);
    return svg;
}

async function fetchJSON(url, opts) {
    opts = opts || {};
    try {
        const res = await fetch(url, Object.assign({credentials: 'same-origin'}, opts,
            {headers: Object.assign({'Content-Type': 'application/json'}, opts.headers || {})}));
        if (res.status === 401) { window.location.href = '/login'; return null; }
        let d = null;
        try { d = await res.json(); } catch (_) { d = {error: `HTTP ${res.status}`}; }
        if (!res.ok && d && !d.error) d.error = `HTTP ${res.status}`;
        return d;
    } catch (e) {
        return {error: String(e && e.message || e)};
    }
}

function confirmDo(title, msg, cb) {
    if (typeof window.showConfirm === 'function') {
        window.showConfirm(esc(msg), true).then(ok => { if (ok) cb(); });
    } else if (window.confirm(msg)) cb();
}

function aiMsg(text, level) {
    const el = document.getElementById('ai-message');
    if (!el) return;
    el.className = 'pk-message ' + (level === 'err' ? 'pk-err' : 'pk-ok');
    el.textContent = text || '';
    el.classList.toggle('hidden', !text);
}

function _aiPref(k, v) {
    try {
        if (v === undefined) return localStorage.getItem('jtwz-ai-' + k);
        if (v === null) localStorage.removeItem('jtwz-ai-' + k); else localStorage.setItem('jtwz-ai-' + k, v);
    } catch (_) { /* storage blocked: the default stays */ }
    return null;
}

// ---- Markdown (escape first, then format) -----------------------------------------------------

function _aiInline(s) {
    const code = [];
    s = s.replace(/`([^`]+)`/g, (m, c) => { code.push(c); return `\u0000${code.length - 1}\u0000`; });
    s = s.replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>');
    s = s.replace(/\[([^\]]+)\]\((https:\/\/[^\s)]+)\)/g,
        (m, txt, url) => `<a href="${url}" target="_blank" rel="noopener noreferrer">${txt}</a>`);
    return s.replace(/\u0000(\d+)\u0000/g, (m, k) => (code[+k] === undefined ? m : `<code>${code[+k]}</code>`));
}

function _aiCells(row) {
    const r = row.trim().replace(/^\|/, '').replace(/(^|[^\\])\|$/, '$1');
    const guard = ((r.match(/`/g) || []).length % 2) === 0;
    const out = [];
    let cur = '', inCode = false;
    for (let k = 0; k < r.length; k++) {
        const ch = r[k];
        if (ch === '\\' && r[k + 1] === '|') { cur += '|'; k++; continue; }
        if (ch === '`' && guard) inCode = !inCode;
        if (ch === '|' && !inCode) { out.push(cur); cur = ''; continue; }
        cur += ch;
    }
    out.push(cur);
    return out.map(c => c.trim());
}

function aiMarkdown(src) {
    const lines = esc(src || '').split('\n');
    const out = [];
    let i = 0;
    while (i < lines.length) {
        const ln = lines[i];
        if (/^```/.test(ln)) {
            const lang = (ln.slice(3).trim().match(/^[A-Za-z0-9_+-]{1,20}/) || [''])[0].toLowerCase();
            const buf = [];
            i++;
            while (i < lines.length && !/^```/.test(lines[i])) { buf.push(lines[i]); i++; }
            i++;
            out.push(`<pre class="ai-code"${lang ? ` data-lang="${lang}"` : ''}><code>${buf.join('\n')}</code></pre>`);
            continue;
        }
        if (/^\s*\|.*\|\s*$/.test(ln) && i + 1 < lines.length && /^\s*\|[\s:|-]+\|\s*$/.test(lines[i + 1])) {
            const head = _aiCells(ln).map(_aiInline);
            const cells = r => {
                const c = _aiCells(r);
                if (c.length > head.length) c.splice(head.length - 1, c.length, c.slice(head.length - 1).join(' | '));
                while (c.length < head.length) c.push('');
                return c.map(_aiInline);
            };
            i += 2;
            const rows = [];
            while (i < lines.length && /^\s*\|/.test(lines[i])) { rows.push(cells(lines[i])); i++; }
            const isNum = c => /^(&lt;|&gt;|[~≈+-])?\s*[\d][\d,.\s]*\s*(%|[KMGT]i?B|ms|s)?$/.test(c);
            const num = head.map((_, k) => rows.length > 0 && rows.every(r => r[k] === undefined || r[k] === '' || isNum(r[k])));
            const cls = k => num[k] ? ' class="num"' : '';
            out.push(`<div class="table-wrap"><table class="ai-table"><thead><tr>${head.map((h, k) => `<th${cls(k)}>${h}</th>`).join('')}</tr></thead>`
                + `<tbody>${rows.map(r => `<tr>${r.map((c, k) => `<td${cls(k)}>${c}</td>`).join('')}</tr>`).join('')}</tbody></table></div>`);
            continue;
        }
        const h = ln.match(/^(#{1,3})\s+(.*)$/);
        if (h) { out.push(`<h${h[1].length + 2} class="ai-h">${_aiInline(h[2])}</h${h[1].length + 2}>`); i++; continue; }
        if (/^\s*([-*]|\d+\.)\s+/.test(ln)) {
            const ordered = /^\s*\d+\./.test(ln);
            const items = [];
            while (i < lines.length && /^\s*([-*]|\d+\.)\s+/.test(lines[i])) {
                items.push(_aiInline(lines[i].replace(/^\s*([-*]|\d+\.)\s+/, '')));
                i++;
            }
            const tag = ordered ? 'ol' : 'ul';
            out.push(`<${tag}>${items.map(x => `<li>${x}</li>`).join('')}</${tag}>`);
            continue;
        }
        if (/^\s*(-{3,}|\*{3,})\s*$/.test(ln)) { out.push('<hr>'); i++; continue; }
        if (!ln.trim()) { i++; continue; }
        const para = [];
        while (i < lines.length && lines[i].trim() && !/^```|^#{1,3}\s|^\s*([-*]|\d+\.)\s+|^\s*\|/.test(lines[i])) {
            para.push(_aiInline(lines[i]));
            i++;
        }
        if (para.length) out.push(`<p>${para.join('<br>')}</p>`);
        else { out.push(`<p>${_aiInline(ln)}</p>`); i++; }
    }
    return out.join('');
}

// ---- Page -------------------------------------------------------------------------------------

// The chat fills its tab: the panel's height comes from the page (CSS flex), so nothing is measured here.
function _aiFitHeight() {
    const el = document.getElementById('ai-layout');
    if (el) el.style.height = '';
}

function _aiTranslateStatic() {
    const root = document.getElementById('aichat-panel');
    if (!root) return;
    root.querySelectorAll('[data-aic]').forEach(el => {
        const ic = el.getAttribute('data-aic-icon');
        el.innerHTML = (ic ? icon(ic, 14) + ' ' : '') + `<span>${esc(t(el.getAttribute('data-aic')))}</span>`;
    });
    root.querySelectorAll('[data-aic-ph]').forEach(el => { el.placeholder = t(el.getAttribute('data-aic-ph')); });
    root.querySelectorAll('[data-aic-title]').forEach(el => {
        el.title = t(el.getAttribute('data-aic-title'));
        el.setAttribute('aria-label', el.title);
    });
    root.querySelectorAll('[data-aic-html]').forEach(el => {
        const ic = el.getAttribute('data-aic-icon');
        el.innerHTML = (ic ? icon(ic, 12) : '') + `<span>${esc(t(el.getAttribute('data-aic-html')))}</span>`;
    });
}

async function aiInit() {
    if (!document.getElementById('ai-layout')) return;
    if (!_ai.inited) {
        _ai.inited = true;
        _aiTranslateStatic();
        window.addEventListener('resize', _aiFitHeight);
        const tips = document.getElementById('ai-tips-btn');
        if (tips) { tips.innerHTML = icon('light_bulb', 16); tips.setAttribute('aria-label', t('ai_tips')); tips.title = t('ai_tips'); }
        _ai.llm = _aiPref('llm') || '';
        _ai.sideCollapsed = _aiPref('side') === 'collapsed';
        try { _ai.folded = JSON.parse(_aiPref('folded') || '{}') || {}; } catch (_) { _ai.folded = {}; }
        _aiApplySide();
        const tp = document.getElementById('ai-think-pref');
        if (tp) tp.checked = _aiPref('think') !== 'fold';
        const inp = document.getElementById('ai-input');
        inp.addEventListener('keydown', e => { if (e.key === 'Enter' && (e.ctrlKey || e.metaKey)) { e.preventDefault(); aiSend(); } });
        _aiEnterHint();
        _bindActions();
        await aiLoadStatus();
        await aiLoadConvs();
        await _aiLoadIncidents();
        aiRenderThread();
    } else {
        await aiLoadStatus();
        aiLoadConvs();
    }
    _aiFitHeight();
    setTimeout(_aiFitHeight, 50);
}

async function aiLoadStatus() {
    const d = await fetchJSON(`${API}/ai/chat/status`);
    if (!d || d.error) { aiMsg(srvText(d && d.error), 'err'); return; }
    _ai.status = d;
    const s = d.settings;
    const on = s.enabled && s.chat_enabled;
    const left = [on
        ? `<span class="ai-chip ai-chip-on"><span class="ai-dot"></span><span>${esc(t('ai_on'))}</span></span>`
        : `<span class="ai-chip"><span class="ai-dot ai-dot-off"></span><span>${esc(t('ai_off'))}</span></span>`];
    const llms = d.llms || [];
    if (!llms.some(x => x.name === _ai.llm)) _ai.llm = (llms.find(x => x.default) || llms[0] || {}).name || '';
    const cur = llms.find(x => x.name === _ai.llm);
    const label = x => `${x.name}${x.model && x.model !== x.name ? ' · ' + x.model : ''}`;
    if (llms.length > 1) {
        left.push(`<span class="ai-gl" title="${esc(t('ai_llm_pick_tip'))}">${icon('chat', 14)}<select id="ai-llm" data-act-change="aiLlmChange">${llms.map(x => `<option value="${esc(x.name)}" ${x.name === _ai.llm ? 'selected' : ''}>${esc(label(x))}</option>`).join('')}</select></span>`);
    } else if (cur) {
        left.push(`<span class="ai-chip ai-chip-model" title="${esc(t('ai_model'))}${esc(t('sec_colon'))}${esc(label(cur))}">${icon('chat', 14)}<span class="ai-chip-text">${esc(cur.model || cur.name)}</span></span>`);
    }
    if (cur) left.push(cur.private === false
        ? `<span class="ai-chip ai-chip-ext">${icon('warning', 14)}<span>${esc(t('ai_llm_external'))}</span></span>`
        : `<span class="ai-chip ai-chip-int" title="${esc(t('ai_llm_private_tip'))}">${icon('lock', 14)}<span>${esc(t('ai_llm_private'))}</span></span>`);
    const who = [`<span class="ai-chip" title="${esc(t('ai_wz_user_tip'))}">${icon('user', 14)}<span>${esc(d.user || '')}</span></span>`,
        `<span class="ai-chip ai-chip-src" title="${esc(t('ai_sources_tip'))}">${icon('db', 14)}<span>${esc(t(d.indexer ? 'ai_sources' : 'ai_sources_api'))}${d.websearch ? esc(t('ai_sources_web')) : ''}</span></span>`,
        `<button class="btn-secondary btn-sm" data-act="aiOpenSettings">${icon('settings', 14)} <span>${esc(t('sec_btn_settings'))}</span></button>`];
    document.getElementById('ai-status').innerHTML =
        `<div class="ai-status-group">${left.join('')}</div><span class="ai-sep" aria-hidden="true"></span>`
        + `<div class="ai-status-group">${who.join('')}</div>`;
    const usage = document.getElementById('ai-usage');
    usage.title = t('ai_usage_tip');
    const mine = d.usage_mine || {day: 0, month: 0};
    usage.innerHTML = `${icon('report', 14)}<span class="ai-usage-lines"><span>${esc(t('ai_usage').replace('{d}', formatNumber(d.usage.day)).replace('{m}', formatNumber(d.usage.month)))}</span>`
        + `<span>${esc(t('ai_usage_mine').replace('{d}', formatNumber(mine.day)).replace('{m}', formatNumber(mine.month)))}</span></span>`;
    const off = !on || !llms.length;
    document.getElementById('ai-send').disabled = off || _ai.busy;
    aiNotice(off ? 'off' : (!d.indexer ? 'indexer' : ''));
}

function aiOpenSettings() {
    if (typeof window.switchToTab === 'function') window.switchToTab('ai');
    if (typeof window.setAIView === 'function') window.setAIView('settings');
}

function aiNotice(kind) {
    const el = document.getElementById('ai-notice');
    if (!el) return;
    if (!kind) { el.classList.add('hidden'); el.innerHTML = ''; return; }
    el.innerHTML = kind === 'off'
        ? `${icon('warning', 16)}<span>${esc(t('ai_off_hint'))}</span><button class="btn-secondary btn-sm" data-act="aiOpenSettings">${icon('settings', 14)} <span>${esc(t('sec_btn_settings'))}</span></button>`
        : `${icon('info', 16)}<span>${esc(t('ai_no_indexer'))}</span><button class="btn-secondary btn-sm" data-act="aiOpenSettings">${icon('settings', 14)} <span>${esc(t('sec_btn_settings'))}</span></button>`;
    el.classList.remove('hidden');
}

// The incidents worth asking about first (level 12 and above in the last 24 hours, highest first),
// as one-click examples on an empty conversation.
async function _aiLoadIncidents() {
    const d = await fetchJSON(`${API}/ai/incidents?hours=24&min_level=12`);
    _ai.incidents = ((d && d.incidents) || []).slice(0, 2);
}

function aiUseIncident(k) {
    const i = _ai.incidents[Number(k)];
    if (!i) return;
    const inp = document.getElementById('ai-input');
    inp.value = t('ai_prefill_incident').replace('{r}', i.rule_id).replace('{d}', i.description || '').replace('{a}', i.agent_name || i.agent_id);
    inp.focus();
}

function aiUseExample(n) {
    const inp = document.getElementById('ai-input');
    inp.value = t('ai_ex' + n);
    inp.focus();
}

const AI_TIPS = [['sec', 'shield', 5], ['trail', 'user', 4], ['ops', 'server', 5], ['vuln', 'warning', 4]];
const AI_TIPS_HOW = 4;

function aiTipsOpen() {
    const groups = AI_TIPS.map(([cat, ic, n]) => `<section class="ai-tips-group">
        <h4 class="ai-tips-h">${icon(ic, 16)}<span>${esc(t('ai_tips_cat_' + cat))}</span></h4>
        <div class="ai-exs">${Array.from({length: n}, (_, k) =>
            `<button type="button" class="ai-ex" data-act="aiTipUse" data-arg="${cat}${k + 1}">${icon('chat', 14)}<span>${esc(t('ai_tip_' + cat + (k + 1)))}</span></button>`).join('')}</div>
    </section>`).join('');
    const how = Array.from({length: AI_TIPS_HOW}, (_, k) => `<li>${esc(t('ai_tip_how' + (k + 1)))}</li>`).join('');
    document.getElementById('ai-tips-content').innerHTML = `<p class="text-muted fs-085">${esc(t('ai_tips_intro'))}</p>
        <div class="ai-tips-grid">${groups}</div>
        <section class="ai-tips-group ai-tips-how"><h4 class="ai-tips-h">${icon('info', 16)}<span>${esc(t('ai_tips_cat_how'))}</span></h4><ul>${how}</ul></section>`;
    document.getElementById('ai-tips-modal').style.display = 'flex';
}

function aiTipsClose() { document.getElementById('ai-tips-modal').style.display = 'none'; }

function aiTipUse(key) {
    if (!/^(sec|trail|ops|vuln)[1-9]$/.test(String(key))) return;
    const inp = document.getElementById('ai-input');
    inp.value = t('ai_tip_' + key);
    aiTipsClose();
    inp.focus();
}

function aiLlmChange(v) { _ai.llm = v; _aiPref('llm', v); aiLoadStatus(); }

// ---- the conversation list: fold it away, fold a group, pin ----

function _aiApplySide() {
    const lay = document.getElementById('ai-layout');
    const btn = document.getElementById('ai-side-fold');
    if (!lay || !btn) return;
    lay.classList.toggle('ai-side-collapsed', _ai.sideCollapsed);
    const mini = lay.querySelector('.ai-new-mini');
    if (mini && !mini.firstChild) { mini.innerHTML = icon('plus', 16); mini.setAttribute('aria-label', t('ai_new_chat')); }
    btn.innerHTML = icon(_ai.sideCollapsed ? 'sidebar_expand' : 'sidebar_collapse', 16);
    const key = _ai.sideCollapsed ? 'ai_side_unfold' : 'ai_side_fold';
    btn.title = t(key);
    btn.setAttribute('aria-label', t(key));
    btn.setAttribute('aria-expanded', String(!_ai.sideCollapsed));
}

function aiToggleSide() {
    _ai.sideCollapsed = !_ai.sideCollapsed;
    _aiPref('side', _ai.sideCollapsed ? 'collapsed' : null);
    _aiApplySide();
}

function aiToggleGroup(g) {
    _ai.folded[g] = !_ai.folded[g];
    _aiPref('folded', JSON.stringify(_ai.folded));
    aiLoadConvs();
}

async function aiTogglePin(id, pin) {
    const d = await fetchJSON(`${API}/ai/conversations/${encodeURIComponent(id)}`, {method: 'PATCH', body: JSON.stringify({pinned: !!pin})});
    if (!d || d.error) { aiMsg(srvText(d && d.error), 'err'); return; }
    aiMsg('');
    aiLoadConvs();
}

function aiThinkPref(el) {
    _aiPref('think', el && el.checked ? null : 'fold');
    _ai.thinkOpen = null;
    _aiDrawPartial();
}

async function aiLoadConvs() {
    const q = (_ai.search || '').trim();
    const qs = new URLSearchParams({limit: String(_ai.convLimit)});
    if (q) qs.set('q', q);
    const d = await fetchJSON(`${API}/ai/conversations?${qs}`);
    if ((_ai.search || '').trim() !== q) return;
    const el = document.getElementById('ai-convs');
    if (!el) return;
    const items = (d && d.items) || [];
    if (!items.length) {
        el.innerHTML = `<div class="text-muted fs-08 ai-convs-empty">${esc(t(q ? 'ai_conv_none_found' : 'ai_no_convs'))}</div>`;
        return;
    }
    const groups = [];
    for (const c of items) {
        const g = c.pinned_at ? 'pinned' : _aiGroup(c.updated_at);
        let grp = groups.find(x => x.g === g);
        if (!grp) { grp = {g, items: []}; groups.push(grp); }
        grp.items.push(c);
    }
    const maxPin = (_ai.status && _ai.status.max_pinned) || 5;
    const npinned = (groups.find(x => x.g === 'pinned') || {items: []}).items.length;
    const row = c => {
        const pinned = !!c.pinned_at;
        const pinKey = pinned ? 'ai_unpin' : (npinned >= maxPin ? 'ai_pin_full' : 'ai_pin');
        return `<div class="ai-conv ${_ai.conv && _ai.conv.id === c.id ? 'ai-conv-current' : ''} ${pinned ? 'ai-conv-pinned' : ''}">
        <button class="ai-conv-open" data-act="aiOpenConv" data-args="${esc(JSON.stringify([c.id]))}" title="${esc(c.title)}"><span class="ai-conv-title">${esc(c.title || '—')}</span><span class="text-muted fs-08">${c.running ? `<span class="ai-conv-running"><span class="ai-dot ai-dot-busy"></span>${esc(t('ai_conv_running'))}</span>` : `<span title="${esc(formatDT(c.updated_at))}">${esc(_aiShort(c.updated_at))}</span>`}</span></button>
        <button class="ai-conv-pin" data-act="aiTogglePin" data-args="${esc(JSON.stringify([c.id, !pinned]))}" title="${esc(t(pinKey).replace('{n}', maxPin))}" aria-label="${esc(t(pinKey).replace('{n}', maxPin))}" aria-pressed="${pinned}"${!pinned && npinned >= maxPin ? ' disabled' : ''}>${icon(pinned ? 'pin_off' : 'pin', 14)}</button>
        <button class="ai-conv-del" data-act="aiDeleteConv" data-args="${esc(JSON.stringify([c.id]))}" title="${esc(t('btn_delete'))}" aria-label="${esc(t('btn_delete'))}">${icon('trash', 14)}</button>
    </div>`;
    };
    el.innerHTML = groups.map(grp => {
        const open = !_ai.folded[grp.g] || (_ai.conv && grp.items.some(c => c.id === _ai.conv.id) && q);
        return `<button type="button" class="ai-conv-group${grp.g === 'pinned' ? ' ai-grp-pinned' : ''}" data-act="aiToggleGroup" data-arg="${grp.g}" aria-expanded="${open ? 'true' : 'false'}">${icon('chevron_down', 12)}<span>${esc(t('ai_grp_' + grp.g))}</span><span class="ai-grp-n">${grp.items.length}</span></button>`
            + (open ? grp.items.map(row).join('') : '');
    }).join('')
        + (d.more ? `<button type="button" class="btn-secondary btn-sm ai-conv-more" data-act="aiMoreConvs">${icon('chevron_down', 13)}<span>${esc(t('ai_conv_more'))}</span></button>` : '');
}

function aiMoreConvs() {
    _ai.convLimit = Math.min(1000, (_ai.convLimit || 50) + 50);
    aiLoadConvs();
}

function _aiGroup(ts) {
    const d = _aiDate(ts);
    if (!d) return 'older';
    const day = x => new Date(x.getFullYear(), x.getMonth(), x.getDate()).getTime();
    const days = Math.round((day(new Date()) - day(d)) / 86400000);
    return days <= 0 ? 'today' : days === 1 ? 'yesterday' : days <= 7 ? 'week' : 'older';
}

function aiSearchConvs(v) {
    _ai.search = v || '';
    clearTimeout(_ai.searchTimer);
    _ai.searchTimer = setTimeout(aiLoadConvs, 250);
}

// ---- the open conversation's header: title, rename, download ----

function aiRenderHead() {
    const el = document.getElementById('ai-head');
    if (!el) return;
    const c = _ai.conv;
    if (!c || !c.id) { el.classList.add('hidden'); el.innerHTML = ''; return; }
    const b = (act, ic, key) => `<button type="button" class="ai-act" data-act="${act}" title="${esc(t(key))}" aria-label="${esc(t(key))}">${icon(ic, 15)}</button>`;
    el.innerHTML = _ai.renaming
        ? `<input type="text" id="ai-rename" class="pk-input ai-rename" maxlength="200" value="${esc(c.title || '')}" aria-label="${esc(t('ai_rename'))}">
           <button type="button" class="btn-primary btn-sm" data-act="aiRenameSave">${icon('check', 14)} <span>${esc(t('btn_save'))}</span></button>
           <button type="button" class="btn-secondary btn-sm" data-act="aiRenameCancel"><span>${esc(t('btn_cancel'))}</span></button>`
        : `<span class="ai-head-title" title="${esc(c.title || '')}">${esc(c.title || '—')}</span>
           ${c.server ? `<span class="ai-head-server" title="${esc(t('ai_model'))}">${icon('server', 12)}${esc(c.server)}</span>` : ''}
           <span class="ai-head-acts">${b('aiRenameStart', 'edit', 'ai_rename')}${b('aiExportConv', 'download', 'ai_export')}</span>`;
    el.classList.remove('hidden');
    const inp = document.getElementById('ai-rename');
    if (inp) {
        inp.focus();
        inp.select();
        inp.addEventListener('keydown', e => {
            if (e.key === 'Enter') { e.preventDefault(); aiRenameSave(); }
            else if (e.key === 'Escape') { e.preventDefault(); aiRenameCancel(); }
        });
    }
}

function aiRenameStart() { _ai.renaming = true; aiRenderHead(); }
function aiRenameCancel() { _ai.renaming = false; aiRenderHead(); }

async function aiRenameSave() {
    const c = _ai.conv;
    const inp = document.getElementById('ai-rename');
    if (!c || !c.id || !inp) return;
    const d = await fetchJSON(`${API}/ai/conversations/${encodeURIComponent(c.id)}`, {method: 'PATCH', body: JSON.stringify({title: inp.value})});
    if (!d || d.error) { aiMsg(srvText(d && d.error), 'err'); return; }
    if (_ai.conv && _ai.conv.id === c.id) _ai.conv.title = d.title;
    _ai.renaming = false;
    aiMsg('');
    aiRenderHead();
    aiLoadConvs();
}

function aiConvMarkdown(c) {
    const C = t('sec_colon');
    const cell = v => String(v ?? '').replace(/\|/g, '\\|').replace(/\n/g, ' ');
    const lines = [`# ${(c.title || '—').replace(/\n/g, ' ')}`, ''];
    lines.push(`- jt-wazuh-mgr${C}${window.location.host}`);
    lines.push(`- ${t('ai_md_exported').replace('{t}', formatDT(new Date().toISOString()))}`, '');
    for (const m of c.messages || []) {
        if (m.role === 'user') {
            lines.push(`## ${t('ai_md_question')} · ${formatDT(m.created_at)}`, '', m.content || '', '');
            continue;
        }
        const meta = [formatDT(m.created_at), m.model, m.tokens ? t('ai_tokens').replace('{n}', formatNumber(m.tokens)) : '',
            m.elapsed_ms ? `${(m.elapsed_ms / 1000).toFixed(1)} s` : ''].filter(Boolean).join(' · ');
        lines.push(`## ${t('ai_md_answer')} · ${meta}`, '', _aiDemote(m.content || ''), '');
        if (m.truncated) lines.push(`> ${t('ai_truncated')}`, '');
        for (const c of _aiCheckTexts(m)) lines.push(`> ${c}`, '');
        if ((m.calls || []).length) {
            lines.push(`### ${t('ai_calls_title')}`, '',
                `| # | ${t('ai_md_tool')} | ${t('ai_md_query')} | ${t('ai_md_range')} | ${t('ai_md_result')} |`,
                '|---|---|---|---|---|');
            m.calls.forEach((x, k) => {
                const rng = x.range ? `${x.range.from} – ${x.range.to}` : '';
                lines.push(`| ${k + 1} | ${cell(x.name)} | ${x.query !== undefined ? '`' + cell(x.query || '*').replace(/`/g, "'") + '`' : ''} | ${cell(rng)} | ${cell(_aiCallResult(x))} |`);
            });
            lines.push('');
        }
    }
    return lines.join('\n') + '\n';
}

function _aiDemote(md) {
    let fence = false;
    return md.split('\n').map(ln => {
        if (/^```/.test(ln)) fence = !fence;
        return !fence && /^#{1,4}\s/.test(ln) ? '##' + ln : ln;
    }).join('\n');
}

function aiExportConv() {
    const c = _ai.conv;
    if (!c || !c.id) return;
    const blob = new Blob([aiConvMarkdown(c)], {type: 'text/markdown;charset=utf-8'});
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = `jt-wazuh-mgr-chat-${c.id}.md`;
    document.body.appendChild(a);
    a.click();
    setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 1000);
}

async function aiOpenConv(id, keepMsg) {
    if (_ai.abort && _ai.conv && _ai.conv.id !== id) { _ai.detached = true; _ai.abort.abort(); }
    const d = await fetchJSON(`${API}/ai/conversations/${encodeURIComponent(id)}`);
    if (!d || d.error) {
        aiMsg(srvText(d && d.error), 'err');
        if (!_ai.abort) _aiBusy(false);
        return;
    }
    const live = _ai.abort && _ai.conv && _ai.conv.id === id;
    if (!_ai.conv || _ai.conv.id !== id) aiClosePreview();
    _ai.conv = d;
    _ai.renaming = false;
    if (!keepMsg) aiMsg('');
    aiRenderThread();
    aiLoadConvs();
    _aiLanded();
    if (!live) _aiFollow(d);
}

// A question still being answered (on the server; the page may have been left and come back): show
// its progress and pick the answer up when it lands.
function _aiFollow(d) {
    clearTimeout(_ai.poll);
    const run = d && d.run;
    if (!run || !run.running) {
        if (!_ai.abort) {
            const was = _ai.busy;
            _aiBusy(false);
            if (was && _aiUnanswered()) aiRenderThread();
        }
        if (run && run.error === 'Stopped') aiMsg(t('ai_stopped'), 'ok');
        else if (run && run.error && !_aiHasAnswerAfterLastQuestion(d)) aiMsg(t('ai_failed') + jobNote(run.error), 'err');
        return;
    }
    if (_ai.pvWatch !== d.id) { _ai.pvWatch = d.id; _ai.pvDismissed = false; }
    _aiBusy(true, run.started_at ? run.started_at * 1000 : undefined);
    _aiProgress(run.progress && run.progress.phase ? run.progress : {phase: 'thinking', round: 1});
    if (run.reasoning !== undefined) _ai.reasoning = run.reasoning || '';
    if (run.partial !== undefined) _aiSetPartial(run.partial);
    const id = d.id;
    _ai.poll = setTimeout(async () => {
        if (!_ai.conv || _ai.conv.id !== id) return;
        const n = await fetchJSON(`${API}/ai/conversations/${encodeURIComponent(id)}`);
        if (!_ai.conv || _ai.conv.id !== id) return;
        if (!n || n.error) {
            if (n && n.error && /not found/i.test(n.error)) { _aiBusy(false); return; }
            _aiFollow(_ai.conv);
            return;
        }
        if (!n.run || !n.run.running) { _ai.conv = n; aiRenderThread(); aiLoadConvs(); aiLoadStatus(); _aiLanded(); }
        _aiFollow(n);
    }, ((run.progress || {}).phase === 'writing' || run.reasoning) ? 1000 : 2000);
}

function _aiHasAnswerAfterLastQuestion(d) {
    const m = (d.messages || []);
    return m.length && m[m.length - 1].role === 'assistant';
}

function aiDeleteConv(id) {
    confirmDo(t('ai_delete_title'), t('ai_delete_msg'), async () => {
        await fetchJSON(`${API}/ai/conversations/${encodeURIComponent(id)}`, {method: 'DELETE'});
        if (_ai.conv && _ai.conv.id === id) {
            if (_ai.abort) { _ai.detached = true; _ai.abort.abort(); }
            _ai.conv = null;
            _aiBusy(false);
        }
        aiRenderThread();
        aiLoadConvs();
    });
}

function aiNewChat() {
    if (_ai.abort) { _ai.detached = true; _ai.abort.abort(); }
    clearTimeout(_ai.poll);
    _ai.conv = null; _ai.renaming = false; aiMsg(''); _aiBusy(false); aiClosePreview();
    aiRenderThread(); aiLoadConvs(); document.getElementById('ai-input').focus();
}

function _aiDate(ts) {
    if (!ts) return null;
    if (ts instanceof Date) return ts;
    const d = new Date(/Z$|[+-]\d\d:?\d\d$/.test(ts) ? ts : ts + 'Z');
    return isNaN(d) ? null : d;
}

function _aiShort(ts) {
    const d = _aiDate(ts);
    if (!d) return '';
    const p = n => String(n).padStart(2, '0');
    const now = new Date();
    const hm = `${p(d.getHours())}:${p(d.getMinutes())}`;
    return d.toDateString() === now.toDateString() ? hm
        : (d.getFullYear() === now.getFullYear() ? `${p(d.getMonth() + 1)}-${p(d.getDate())} ${hm}`
            : `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())} ${hm}`);
}

function _aiTime(ts) {
    const d = _aiDate(ts);
    if (!d) return '';
    return `<time class="ai-time" datetime="${esc(d.toISOString())}" title="${esc(formatDT(ts))}">${esc(_aiShort(ts))}</time>`;
}

function _aiMeta(m, i) {
    const bits = [];
    if (m.model) bits.push(`<span class="ai-meta-item ai-meta-model" title="${esc(t('ai_model'))}${esc(t('sec_colon'))}${esc(m.model)}">${icon('server', 12)}<span>${esc(m.model)}</span></span>`);
    if (m.elapsed_ms) bits.push(`<span class="ai-meta-item" title="${esc(t('ai_meta_elapsed'))}">${icon('clock', 12)}<span>${esc((m.elapsed_ms / 1000).toFixed(1))} s</span></span>`);
    if (m.tokens) bits.push(`<span class="ai-meta-item" title="${esc(t('ai_meta_tokens'))}">${icon('report', 12)}<span>${esc(t('ai_tokens').replace('{n}', formatNumber(m.tokens)))}</span></span>`);
    const tools = [...new Set(m.tools || [])];
    if ((m.calls || []).length) {
        bits.push(`<button type="button" class="ai-meta-item ai-calls-toggle" data-act="aiToggleCalls" data-act-event data-arg="${i}" aria-expanded="false" title="${esc(t('ai_calls_title'))}">${icon('search', 12)}<span>${esc(t('ai_calls_n').replace('{n}', m.calls.length))}</span>${icon('chevron_down', 12)}</button>`);
    } else if (tools.length) {
        bits.push(`<span class="ai-meta-item" title="${esc(tools.join('\n'))}">${icon('settings', 12)}<span>${esc(t('ai_meta_tools').replace('{n}', tools.length))}</span></span>`);
    }
    return bits.length ? `<span class="ai-meta">${bits.join('')}</span>` : '';
}

function _aiCallEmpty(x, word) {
    if (!x || !x.ok) return false;
    if (x.count === 0 || x.rows === 0) return true;
    return !!word && Array.isArray(x.located) && !x.located.some(l => l && l.query);
}

function _aiCallResult(x) {
    if (!x.ok) return t('ai_call_failed') + (x.error ? `${t('sec_colon')}${srvText(x.error)}` : '');
    if (typeof x.count === 'number') return t('ai_call_count').replace('{n}', formatNumber(x.count));
    if (typeof x.rows === 'number') return t('ai_call_rows').replace('{n}', formatNumber(x.rows));
    return '';
}

function _aiRange(r) {
    if (!r || !r.from || !r.to) return '';
    const a = _aiDate(r.from), b = _aiDate(r.to);
    let end = _aiShort(r.to);
    if (a && b && a.toDateString() !== b.toDateString() && !/-/.test(end)) {
        const p = n => String(n).padStart(2, '0');
        end = `${p(b.getMonth() + 1)}-${p(b.getDate())} ${end}`;
    }
    return `<span class="ai-call-range" title="${esc(r.from + ' – ' + r.to)}">${icon('clock', 12)}${esc(_aiShort(r.from))} – ${esc(end)}</span>`;
}

// A web search's pages: title, site and a link (http(s) only); the page text is never kept.
function _aiCallPages(pages) {
    const ok = (pages || []).filter(p => /^https?:\/\//i.test(p.url || ''));
    if (!ok.length) return '';
    return `<div class="ai-call-pages"><div class="ai-call-pages-h">${icon('info', 12)}<span>${esc(t('ai_call_pages'))}</span></div><ol>${ok.map(p =>
        `<li><a href="${esc(p.url)}" target="_blank" rel="noopener noreferrer nofollow">${esc(p.title || p.url)}</a> <span class="ai-call-host">${esc(p.host || '')}</span></li>`).join('')}</ol></div>`;
}

// cve_lookup records: id, the sources that know it, score, KEV, links (no record text is kept)
function _aiCallCve(rows) {
    if (!(rows || []).length) return '';
    return `<div class="ai-call-pages"><div class="ai-call-pages-h">${icon('info', 12)}<span>${esc(t('ai_call_cve'))}</span></div><ol>${rows.map(r =>
        `<li><b>${esc(r.id || '')}</b> ${r.score != null ? esc(String(r.score)) + ' ' + esc(r.severity || '') : ''}${r.kev ? ' · <span class="ai-call-kev">' + esc(t('ai_call_kev')) + (r.kev_added ? ' ' + esc(r.kev_added) : '') + '</span>' : ''}` +
        `${(r.links || []).filter(u => /^https:\/\//i.test(u)).map(u => ` <a href="${esc(u)}" target="_blank" rel="noopener noreferrer nofollow">${esc(u.replace(/^https:\/\/([^/]+).*$/, '$1'))}</a>`).join('')}` +
        `${(r.errors || []).length ? ' <span class="ai-call-host">' + esc(r.errors.join('; ')) + '</span>' : ''}${!(r.found_in || []).length && !(r.errors || []).length ? ' <span class="ai-call-host">' + esc(t('ai_call_cve_none')) + '</span>' : ''}</li>`).join('')}</ol></div>`;
}

function _aiCalls(i, m) {
    const rows = (m.calls || []).map((x, k) => {
        const word = x.name === 'find_fields' && typeof (x.args || {}).word === 'string' ? x.args.word : '';
        const other = Object.entries(x.args || {}).filter(([a]) => !['query', 'range_from', 'range_to'].includes(a) && !(word && a === 'word'))
            .map(([a, v]) => `<span class="ai-call-arg">${esc(a)}=${esc(typeof v === 'string' ? v : JSON.stringify(v))}</span>`).join('');
        const link = /^https?:\/\//.test(x.dashboard_url || '')
            ? `<a class="btn-secondary btn-sm ai-call-open" href="${esc(x.dashboard_url)}" target="_blank" rel="noopener noreferrer">${icon('open_window', 13)}<span>${esc(t('ai_call_open'))}</span></a>` : '';
        const res = _aiCallResult(x);
        const empty = _aiCallEmpty(x, word);
        const kept = x.retention ? `<div class="ai-call-word text-muted">${icon('warning', 12)}<span>${esc(t(x.retention === 'expired' ? 'ai_call_expired' : 'ai_call_partial_kept').replace('{d}', _aiShort(x.retention_from || '')))}</span></div>` : '';
        const notes = (x.notes || []).length ? `<div class="ai-call-word text-muted">${icon('info', 12)}<span>${esc(x.notes.join('; '))}</span></div>` : '';
        return `<li class="ai-call ${x.ok ? '' : 'ai-call-err'}${empty ? ' ai-call-empty' : ''}">
            <div class="ai-call-line"><span class="ai-call-n">${k + 1}</span>${aiToolName(x.name)} <code class="ai-call-tool">${esc(x.name)}</code>
                ${empty ? `<span class="ai-call-empty-tag" title="${esc(t('ai_call_empty_tip'))}">${icon('info', 12)}<span>${esc(t('ai_call_empty'))}</span></span>` : ''}
                ${res ? `<span class="ai-call-res">${x.ok ? '' : icon('warning', 12)}${esc(res)}</span>` : ''}
                ${typeof x.ms === 'number' ? `<span class="ai-call-ms" title="${esc(t('ai_tool_elapsed_tip'))}">${icon('clock', 12)}${esc(_aiSecs(x.ms))}</span>` : ''}
                ${_aiRange(x.range)}${link}</div>
            ${x.query !== undefined ? `<div class="ai-call-qrow"><code class="ai-call-q">${esc(x.query || '*')}</code><button type="button" class="ai-act ai-call-copy" data-act="aiCopyQuery" data-act-event data-args="${esc(JSON.stringify([i, k]))}" title="${esc(t('ai_act_copy_query'))}" aria-label="${esc(t('ai_act_copy_query'))}">${icon('copy', 14)}</button></div>` : ''}
            ${other ? `<div class="ai-call-args">${other}</div>` : ''}
            ${(x.pages || []).length ? _aiCallPages(x.pages) : ''}${(x.cve || []).length ? _aiCallCve(x.cve) : ''}
            ${word ? _aiCallWord(x, word) : ''}
            ${kept}${notes}
        </li>`;
    }).join('');
    return `<div class="ai-calls hidden" id="ai-calls-${i}"><div class="ai-calls-note">${icon('info', 14)}<span>${esc(t('ai_calls_note'))}</span></div><ol class="ai-call-list">${rows}</ol></div>`;
}

function _aiCallWord(x, word) {
    const loc = (x.located || []).filter(l => l && l.query);
    const rows = loc.map(l => `<div class="ai-call-loc"><code class="ai-call-q" title="${esc(l.query)}">${esc(l.query)}</code><span class="ai-call-res">${typeof l.count === 'number'
        ? esc(t('ai_call_word_n').replace('{n}', formatNumber(l.count))) : ''}</span>${/^https?:\/\//.test(l.dashboard_url || '')
        ? `<a class="btn-secondary btn-sm ai-call-open" href="${esc(l.dashboard_url)}" target="_blank" rel="noopener noreferrer">${icon('open_window', 13)}<span>${esc(t('ai_call_open'))}</span></a>` : '<span></span>'}</div>`).join('');
    const head = t(loc.length ? 'ai_call_word' : (x.located ? 'ai_call_word_none' : 'ai_call_word_plain')).replace('{w}', word).replace('{q}', x.query || '*');
    return `<div class="ai-call-word"><div class="ai-call-word-h">${icon('info', 12)}<span>${esc(head)}</span></div>${rows}</div>`;
}

function aiCopyQuery(e) {
    const btn = e && e.target && e.target.closest('[data-act]');
    if (!btn) return;
    const [i, k] = JSON.parse(btn.dataset.args || '[]');
    const m = ((_ai.conv && _ai.conv.messages) || [])[i];
    const x = m && (m.calls || [])[k];
    if (x) _aiClip(x.query || '*', btn);
}

function aiToggleCalls(e) {
    const {btn, i} = _aiMsgOf(e);
    const el = document.getElementById('ai-calls-' + i);
    if (!el || !btn) return;
    const open = el.classList.toggle('hidden') === false;
    btn.setAttribute('aria-expanded', String(open));
    btn.classList.toggle('ai-calls-open', open);
    if (open) _aiScrollToTop(btn);
}

const AI_SCROLL_MARGIN = 8;
function _aiScrollToTop(el) {
    const th = document.getElementById('ai-thread');
    if (!th || !el) return;
    const top = th.scrollTop + el.getBoundingClientRect().top - th.getBoundingClientRect().top - AI_SCROLL_MARGIN;
    const smooth = !(window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches);
    th.scrollTo({top: Math.max(0, top), behavior: smooth ? 'smooth' : 'auto'});
}

function _aiActions(i, m) {
    const b = (act, ic, key) => `<button type="button" class="ai-act" data-act="${act}" data-act-event data-arg="${i}" title="${esc(t(key))}" aria-label="${esc(t(key))}">${icon(ic, 14)}</button>`;
    return `<span class="ai-actions">${m.role === 'user'
        ? b('aiCopyMsg', 'copy', 'ai_act_copy') + b('aiEditMsg', 'edit', 'ai_act_edit')
        : b('aiCopyMsg', 'copy', 'ai_act_copy') + b('aiRetryMsg', 'refresh', 'ai_act_retry')}</span>`;
}

function _aiUnanswered() {
    const c = _ai.conv;
    const msgs = (c && c.messages) || [];
    return !!(c && c.id && msgs.length && msgs[msgs.length - 1].role === 'user' && !_ai.busy
        && !(c.run && c.run.running));
}

function _aiFollowups(m) {
    const qs = (m.followups || []).filter(q => typeof q === 'string' && q.trim());
    if (!qs.length) return '';
    return `<div class="ai-fus"><span class="ai-fus-h">${esc(t('ai_followups'))}</span>${qs.map((q, k) =>
        `<button type="button" class="ai-fu" data-act="aiAskFollowup" data-arg="${k}" title="${esc(t('ai_followup_title'))}">${icon('chat', 14)}<span>${esc(q)}</span></button>`).join('')}</div>`;
}

function aiAskFollowup(k) {
    const msgs = (_ai.conv && _ai.conv.messages) || [];
    const last = msgs[msgs.length - 1];
    const q = last && last.role === 'assistant' && (last.followups || [])[Number(k)];
    if (!q || _ai.busy) return;
    document.getElementById('ai-input').value = q;
    aiSend();
}

// what the server noticed when it checked the answer against the queries (lib/ai_chat.py answer_checks)
function _aiCheckTexts(m) {
    return (m.notes || []).map(n => {
        const [k, ...rest] = String(n).split(':');
        const v = rest.join(':');
        if (k === 'no_data') return t('ai_check_no_data');
        if (k === 'all_failed') return t('ai_check_all_failed');
        if (k === 'tool_failed') return t('ai_check_tool_failed').replace('{n}', v || '1');
        if (k === 'partial') return t('ai_check_partial').replace('{n}', v || '1');
        if (k === 'unchecked_numbers') return t('ai_check_numbers').replace('{v}', v);
        return '';
    }).filter(Boolean);
}

function aiRenderThread() {
    aiRenderHead();
    if (!_ai.busy) _ai.partial = '';
    const el = document.getElementById('ai-thread');
    if (!el) return;
    const msgs = (_ai.conv && _ai.conv.messages) || [];
    if (!msgs.length) {
        const inc = (_ai.incidents || []).map((x, k) => `<button type="button" class="ai-ex ai-ex-inc" data-act="aiUseIncident" data-arg="${k}">${icon('shield', 14)}<span>${esc(t('ai_ex_incident').replace('{r}', x.rule_id).replace('{d}', x.description || '').replace('{a}', x.agent_name || x.agent_id))}</span><span class="ai-lv ai-lv-${x.level >= 12 ? 'hi' : 'mid'}">${esc(t('ai_level').replace('{n}', x.level))}</span></button>`).join('');
        const ex = inc + [1, 2, 3].map(n => `<button type="button" class="ai-ex" data-act="aiUseExample" data-arg="${n}">${icon('chat', 14)}<span>${esc(t('ai_ex' + n))}</span></button>`).join('');
        el.innerHTML = `<div class="ai-empty"><div class="ai-empty-icon">${icon('chat', 26)}</div>
            <p class="ai-empty-h">${esc(t('ai_empty'))}</p><div class="ai-exs">${ex}</div></div>`;
        return;
    }
    const stopped = i => msgs[i].stopped_at && !(msgs[i + 1] && msgs[i + 1].role === 'assistant');
    el.innerHTML = msgs.map((m, i) => m.role === 'user'
        ? `<div class="ai-msg ai-msg-user"><div class="ai-bubble ai-user">${esc(m.content).replace(/\n/g, '<br>')}</div>
            <div class="ai-foot">${stopped(i) ? `<span class="ai-q-stopped">${icon('close', 12)}${esc(t('ai_q_stopped'))}</span>` : ''}${_aiActions(i, m)}${_aiTime(m.created_at)}</div></div>`
        : `<div class="ai-msg ai-msg-bot" data-mid="${esc(String(m.id || ''))}"><div class="ai-bubble ai-bot">${aiMarkdown(m.content)}${m.truncated
            ? `<div class="ai-truncated">${icon('warning', 14)}<span>${esc(t('ai_truncated'))}</span></div>` : ''}${_aiCheckTexts(m).map(c =>
            `<div class="ai-truncated ai-check">${icon('warning', 14)}<span>${esc(c)}</span></div>`).join('')}</div>
            <div class="ai-foot">${_aiTime(m.created_at)}${_aiMeta(m, i)}${_aiActions(i, m)}</div>${(m.calls || []).length ? _aiCalls(i, m) : ''}${i === msgs.length - 1 ? _aiFollowups(m) + _aiChartIdeas(m) : ''}</div>`).join('')
        + (_aiUnanswered() ? `<div class="ai-unanswered">${icon('warning', 16)}<span>${esc(t(stopped(msgs.length - 1) ? 'ai_unanswered_stopped' : 'ai_unanswered'))}</span>
            <button type="button" class="btn-primary btn-sm" data-act="aiAnswerAgain">${icon('refresh', 14)} <span>${esc(t('ai_answer_now'))}</span></button></div>` : '');
    _aiDecorateBlocks(el);
    aiTimelineDecorate(el);
    el.scrollTop = el.scrollHeight;
    if (_ai.busy && (_ai.partial || _ai.reasoning)) _aiDrawPartial();
}

const AI_CODE_FOLD_LINES = 15;
function _aiDecorateBlocks(el) {
    el.querySelectorAll('.ai-bot pre.ai-code, .ai-bot .table-wrap').forEach(blk => {
        const btn = document.createElement('button');
        btn.type = 'button';
        btn.className = 'ai-act ai-block-copy';
        btn.title = t(blk.matches('pre') ? 'ai_act_copy_code' : 'ai_act_copy_table');
        btn.setAttribute('aria-label', btn.title);
        btn.innerHTML = icon('copy', 14);
        btn.addEventListener('click', () => _aiCopyBlock(blk, btn));
        const box = document.createElement('div');
        box.className = 'ai-block';
        blk.parentNode.insertBefore(box, blk);
        box.appendChild(blk);
        if (blk.matches('pre')) { box.appendChild(btn); return; }
        const md = document.createElement('button');
        md.type = 'button';
        md.className = 'ai-act';
        md.title = t('ai_act_copy_table_md');
        md.setAttribute('aria-label', md.title);
        md.innerHTML = icon('markdown', 14);
        md.addEventListener('click', () => _aiClip(aiTableMarkdown(blk.querySelector('table')), md));
        const grp = document.createElement('div');
        grp.className = 'ai-block-copy ai-block-copies';
        btn.classList.remove('ai-block-copy');
        grp.appendChild(btn);
        grp.appendChild(md);
        box.appendChild(grp);
    });
    el.querySelectorAll('.ai-msg-bot[data-mid]').forEach(msg => {
        const mid = msg.dataset.mid;
        let n = 0;
        msg.querySelectorAll('pre.ai-code').forEach((pre, idx) => {
            const lang = pre.dataset.lang || '';
            const kind = lang === 'md' ? 'markdown' : lang;
            const previewable = !!mid && ['html', 'mermaid', 'svg', 'markdown'].includes(kind);
            const k = previewable ? n++ : -1;
            const box = pre.parentNode.classList.contains('ai-block') ? pre.parentNode : pre;
            const lines = (pre.textContent.match(/\n/g) || []).length + 1;
            const key = `${mid}:${idx}`;
            const bar = document.createElement('div');
            bar.className = 'ai-block-bar';
            bar.innerHTML = `<span class="ai-block-lang">${esc((lang || t('ai_code')).toUpperCase())}</span>`;
            if (previewable) {
                const b = document.createElement('button');
                b.type = 'button';
                b.className = 'btn-secondary btn-sm ai-preview-btn';
                b.innerHTML = `${icon('eye', 13)}<span>${esc(t('ai_preview'))}</span>`;
                b.title = t('ai_preview_tip');
                b.addEventListener('click', () => { _ai.pvDismissed = false; aiOpenPreview(mid, k, kind); });
                bar.appendChild(b);
            }
            if (lines > AI_CODE_FOLD_LINES) {
                const f = document.createElement('button');
                f.type = 'button';
                f.className = 'btn-secondary btn-sm ai-fold-btn';
                const draw = () => {
                    const folded = box.classList.contains('ai-folded');
                    f.innerHTML = `${icon(folded ? 'expand' : 'collapse', 13)}<span>${esc(folded
                        ? t('ai_code_unfold').replace('{n}', formatNumber(lines)) : t('ai_code_fold'))}</span>`;
                };
                if (!_ai.codeOpen[key]) box.classList.add('ai-folded');
                draw();
                f.addEventListener('click', () => {
                    const open = box.classList.toggle('ai-folded') === false;
                    _ai.codeOpen[key] = open;
                    draw();
                });
                bar.appendChild(f);
            }
            box.classList.add('ai-block-has-bar');
            box.parentNode.insertBefore(bar, box);
        });
    });
}

// ---- message actions ----

async function _aiClip(text, btn) {
    let ok = false;
    try { await navigator.clipboard.writeText(text); ok = true; } catch (_) {
        const ta = document.createElement('textarea');
        ta.value = text; ta.setAttribute('readonly', ''); ta.className = 'ai-clip';
        document.body.appendChild(ta); ta.select();
        try { ok = document.execCommand('copy'); } catch (e) { ok = false; }
        ta.remove();
    }
    if (btn) {
        const prev = btn.innerHTML;
        btn.innerHTML = icon(ok ? 'check' : 'warning', 14);
        btn.classList.add(ok ? 'ai-act-ok' : 'ai-act-err');
        setTimeout(() => { btn.innerHTML = prev; btn.classList.remove('ai-act-ok', 'ai-act-err'); }, 1400);
    }
}

function _aiCopyBlock(blk, btn) {
    if (blk.matches('pre')) { _aiClip(blk.innerText, btn); return; }
    const rows = [...blk.querySelectorAll('tr')].map(tr => [...tr.children].map(c => c.innerText.trim()).join('\t'));
    _aiClip(rows.join('\n'), btn);
}

function aiTableMarkdown(table) {
    if (!table) return '';
    const cell = c => c.innerText.replace(/\s*\n\s*/g, ' ').trim().replace(/\\/g, '\\\\').replace(/\|/g, '\\|');
    const rows = [...table.querySelectorAll('tr')].map(tr => [...tr.children]);
    if (!rows.length) return '';
    const width = Math.max(...rows.map(r => r.length));
    const line = r => '| ' + Array.from({length: width}, (_, i) => r[i] ? cell(r[i]) : '').join(' | ') + ' |';
    const body = rows.slice(1);
    const sep = Array.from({length: width}, (_, i) =>
        body.length && body.every(r => !r[i] || r[i].classList.contains('num')) ? '---:' : '---');
    return [line(rows[0]), '| ' + sep.join(' | ') + ' |', ...body.map(line)].join('\n');
}

function _aiMsgOf(e) {
    const btn = e && e.target && e.target.closest('[data-act]');
    return {btn, i: btn ? Number(btn.dataset.arg) : -1, m: btn ? ((_ai.conv && _ai.conv.messages) || [])[Number(btn.dataset.arg)] : null};
}

function aiCopyMsg(e) {
    const {btn, m} = _aiMsgOf(e);
    if (m) _aiClip(m.content, btn);
}

function aiEditMsg(e) {
    const {m} = _aiMsgOf(e);
    if (!m) return;
    const inp = document.getElementById('ai-input');
    inp.value = m.content;
    inp.focus();
    inp.setSelectionRange(inp.value.length, inp.value.length);
}

function aiRetryMsg(e) {
    if (_ai.busy) return;
    const {i} = _aiMsgOf(e);
    const msgs = (_ai.conv && _ai.conv.messages) || [];
    for (let k = i - 1; k >= 0; k--) {
        if (msgs[k].role === 'user') { document.getElementById('ai-input').value = msgs[k].content; aiSend(); return; }
    }
}

// ---- the answer as it is written (streamed) ----

function _aiSetPartial(text) {
    _ai.partial = text || '';
    _aiScheduleDraw();
}

function _aiSetReasoning(text) {
    _ai.reasoning = text || '';
    _aiScheduleDraw();
}

function _aiScheduleDraw() {
    if (_ai.partialTimer) return;
    _ai.partialTimer = setTimeout(() => { _ai.partialTimer = null; _aiDrawPartial(); }, 120);
}

// Follow the end of the thread while it grows, unless the reader scrolled up to read something.
function _aiAtEnd(th) { return th.scrollHeight - th.scrollTop - th.clientHeight < 120; }

function _aiDrawPartial() {
    const th = document.getElementById('ai-thread');
    if (!th) return;
    let box = document.getElementById('ai-partial');
    if (!(_ai.partial || _ai.reasoning) || !_ai.busy) { if (box) box.remove(); return; }
    const atEnd = _aiAtEnd(th) || _ai.follow;
    if (!box) {
        box = document.createElement('div');
        box.id = 'ai-partial';
        box.className = 'ai-msg ai-msg-bot ai-partial';
        th.querySelectorAll('.ai-unanswered').forEach(x => x.remove());
        th.appendChild(box);
    }
    const show = _aiPref('think') !== 'fold';
    const open = _ai.thinkOpen === null ? (show && !_ai.partial) : _ai.thinkOpen;
    const n = t('ai_think_chars').replace('{n}', formatNumber(_ai.reasoning.length));
    box.innerHTML = (_ai.reasoning ? `<details class="ai-think"${open ? ' open' : ''}><summary>${icon('chat', 13)}<span>${esc(t('ai_think_title'))}</span><span class="ai-think-n">${esc(n)}</span>${icon('chevron_down', 13)}</summary><div class="ai-think-text">${esc(_ai.reasoning)}</div></details>` : '')
        + (_ai.partial ? `<div class="ai-bubble ai-bot">${aiMarkdown(_ai.partial)}</div>` : '');
    const det = box.querySelector('.ai-think');
    if (det) det.querySelector('summary').addEventListener('click', () => { _ai.thinkOpen = !det.open; });
    const txt = box.querySelector('.ai-think-text');
    if (txt) txt.scrollTop = txt.scrollHeight;
    const bub = box.querySelector('.ai-bubble') || txt;
    const caret = document.createElement('span');
    caret.className = 'ai-caret';
    caret.setAttribute('aria-hidden', 'true');
    (_ai.partial ? ([...bub.querySelectorAll('p, li, h3, h4, h5, td, pre code')].pop() || bub) : bub).appendChild(caret);
    box.querySelectorAll('pre.ai-code').forEach(pre => { pre.scrollTop = pre.scrollHeight; });
    if (atEnd) th.scrollTop = th.scrollHeight;
    _ai.follow = false;
    _aiLivePreview();
}

function _aiProgress(ev) {
    const el = document.getElementById('ai-progress');
    let text = '';
    if (ev.phase === 'reasoning') {
        _aiSetReasoning(ev.reset ? ev.text : (_ai.reasoning || '') + (ev.delta || ''));
        return;
    }
    if (ev.phase === 'answer') {
        _aiSetPartial(ev.reset ? ev.text : (_ai.partial || '') + (ev.delta || ''));
        text = t('ai_ph_writing');
    } else if (ev.phase === 'writing') text = t('ai_ph_writing');
    else if (ev.phase === 'thinking') text = t('ai_ph_thinking').replace('{n}', ev.round);
    else if (ev.phase === 'tool') {
        const a = ev.args || {};
        const brief = ['query', 'field', 'agent', 'kind', 'range_from'].filter(k => a[k]).map(k => `${k}=${typeof a[k] === 'string' ? a[k] : JSON.stringify(a[k])}`).join(' ');
        text = t('ai_ph_tool').replace('{t}', ev.name) + (brief ? ` (${brief})` : '');
        _ai.toolStart = Date.now();
    } else if (ev.phase === 'tool_done') {
        _ai.toolStart = 0;
        _ai.toolsDone.push(ev);
        _aiDrawToolsDone();
        return;
    } else if (ev.phase === 'composing') text = t('ai_ph_composing');
    else if (ev.phase === 'continuing') text = t('ai_ph_continuing');
    else if (ev.phase === 'waiting_model') text = t('ai_ph_waiting_model');
    else if (ev.phase === 'loop_retry') text = t('ai_ph_loop_retry');
    else if (ev.phase === 'empty_retry') text = t('ai_ph_empty_retry').replace('{n}', ev.n || 1).replace('{m}', ev.max || 3);
    else if (ev.phase === 'model') {
        text = t('ai_ph_model').replace('{m}', ev.llm || '').replace('{n}', formatNumber(ev.context || 0));
    }
    if (ev.phase !== 'tool') _ai.toolStart = 0;
    const th = document.getElementById('ai-thread');
    const atEnd = th && _aiAtEnd(th);
    el.innerHTML = `<span class="spinner-text">${esc(text)}</span>`
        + (_ai.toolStart ? `<span class="ai-tool-elapsed" id="ai-tool-elapsed" title="${esc(t('ai_tool_elapsed_tip'))}">${_aiToolElapsed()}</span>` : '')
        + `<span class="ai-elapsed" id="ai-elapsed" title="${esc(t('ai_meta_elapsed'))}">${_aiElapsed()}</span>`
        + `<div class="ai-tools-done" id="ai-tools-done"></div>`;
    el.classList.remove('hidden');
    _aiDrawToolsDone();
    if (atEnd) th.scrollTop = th.scrollHeight;    // the progress line grew: keep the newest text in view
}

function _aiSecs(ms) {
    return ms >= 60000 ? `${Math.floor(ms / 60000)}:${String(Math.floor(ms / 1000) % 60).padStart(2, '0')}` : `${(ms / 1000).toFixed(1)} s`;
}

function _aiToolElapsed() {
    return _ai.toolStart ? _aiSecs(Date.now() - _ai.toolStart) : '';
}

const AI_API_TOOLS = new Set(['list_agents', 'agent_info', 'list_groups', 'get_rules', 'get_decoders', 'cluster_status',
    'sca_checks', 'fim_files', 'manager_logs']);
const AI_OWN_TOOLS = new Set(['ai_analyses', 'ai_analysis', 'ai_proposals']);
function aiToolName(name) {
    const k = 'ai_tn_' + name, label = t(k) !== k ? t(k) : name;
    const src = t(name === 'web_search' ? 'ai_tool_src_web' : name === 'intel_lookup' ? 'ai_tool_src_intel'
        : name === 'cve_lookup' ? 'ai_tool_src_cve'
        : /[A-Z]/.test(name) ? 'ai_tool_src_mcpw'   // mcp_wazuh names are camelCase
        : AI_API_TOOLS.has(name) ? 'ai_tool_src_api' : (AI_OWN_TOOLS.has(name) ? 'ai_tool_src_own' : 'ai_tool_src_indexer'));
    return `<span class="ai-tool-name" title="${esc(name + ' · ' + src)}">${esc(label)}</span>`;
}

function _aiDrawToolsDone() {
    const el = document.getElementById('ai-tools-done');
    if (!el) return;
    const done = _ai.toolsDone || [];
    el.innerHTML = done.length ? done.map(d => {
        const res = typeof d.count === 'number' ? t('ai_call_count').replace('{n}', formatNumber(d.count))
            : typeof d.rows === 'number' ? t('ai_call_rows').replace('{n}', formatNumber(d.rows)) : '';
        return `<span class="ai-tool-done${d.ok ? '' : ' ai-tool-err'}">${icon(d.ok ? 'check' : 'warning', 12)}${aiToolName(d.name)}`
            + `<span class="ai-td-ms" title="${esc(t('ai_tool_took').replace('{s}', _aiSecs(d.ms || 0)))}">${esc(_aiSecs(d.ms || 0))}</span><span class="ai-td-res">${esc(res)}</span></span>`;
    }).join('') : '';
}

function _aiElapsed() {
    if (!_ai.started) return '';
    const sec = Math.max(0, Math.floor((Date.now() - _ai.started) / 1000));
    return `${Math.floor(sec / 60)}:${String(sec % 60).padStart(2, '0')}`;
}

function _aiTick() {
    const el = document.getElementById('ai-elapsed');
    if (el) el.textContent = _aiElapsed();
    const te = document.getElementById('ai-tool-elapsed');
    if (te) te.textContent = _aiToolElapsed();
}

function _aiBusy(on, since) {
    _ai.busy = on;
    clearInterval(_ai.ticker);
    if (on) {
        _ai.started = typeof since === 'number' ? since : (_ai.started || Date.now());
        _ai.ticker = setInterval(_aiTick, 1000);
    } else _ai.started = 0;
    if (!on) { clearTimeout(_ai.poll); _ai.partial = ''; _ai.reasoning = ''; _ai.thinkOpen = null; _ai.toolStart = 0; _ai.toolsDone = []; _aiDrawPartial(); }
    const send = document.getElementById('ai-send');
    if (send) send.disabled = on || !(_ai.status && _ai.status.settings.enabled && _ai.status.settings.chat_enabled);
    const stop = document.getElementById('ai-stop');
    if (stop) stop.classList.toggle('hidden', !on);
    if (!on) { const p = document.getElementById('ai-progress'); if (p) p.classList.add('hidden'); }
}

function aiAnswerAgain() { aiSend(true); }

async function aiSend(retry) {
    if (_ai.busy) return;
    retry = retry === true;
    const inp = document.getElementById('ai-input');
    const q = retry ? '' : inp.value.trim();
    if (!q && !retry) return;
    if (retry && !_aiUnanswered()) return;
    aiMsg('');
    if (!_ai.conv) _ai.conv = {id: null, messages: []};
    if (!retry) {
        _ai.conv.messages.push({role: 'user', content: q, created_at: new Date().toISOString()});
        inp.value = '';
    }
    if (_ai.conv.run) _ai.conv.run = null;
    _ai.busy = true;
    aiRenderThread();
    _ai.toolsDone = [];
    _aiBusy(true, Date.now());
    _aiProgress({phase: 'thinking', round: 1});
    _ai.follow = true;
    _ai.gotDone = false;
    _ai.stopPending = false;
    _ai.pvDismissed = false;
    _ai.abort = new AbortController();
    try {
        const resp = await fetch(`${API}/ai/chat`, {method: 'POST', signal: _ai.abort.signal, credentials: 'same-origin',
            headers: {'Content-Type': 'application/json'},
            body: JSON.stringify({message: q, conversation_id: _ai.conv.id, lang: getLang(), theme: getTheme(),
                                  llm: _ai.llm || undefined, retry: retry || undefined})});
        if (resp.status === 401) { window.location.href = '/login'; return; }
        if (!resp.ok) {
            let d = {};
            try { d = await resp.json(); } catch (_) { d = {error: `HTTP ${resp.status}`}; }
            aiMsg(srvText(d.error || `HTTP ${resp.status}`), 'err');
            if (!retry) { _ai.conv.messages.pop(); inp.value = q; }
            if (!_ai.conv.id) _ai.conv = null;
            _ai.gotDone = true;
            _aiBusy(false);
            aiRenderThread();
            return;
        }
        await _aiReadStream(resp);
    } catch (e) {
        if (e.name !== 'AbortError') aiMsg(String(e), 'err');
        else if (!_ai.detached) aiMsg(t('ai_stopped'), 'ok');
    } finally {
        _ai.abort = null;
        _ai.stopPending = false;
        const id = _ai.conv && _ai.conv.id;
        if (_ai.detached) { _ai.detached = false; } else if (!_ai.gotDone && id) {
            _aiBusy(false);
            aiOpenConv(id, true);
        } else {
            _aiBusy(false);
            aiLoadStatus();
            if (_aiUnanswered()) aiRenderThread();
        }
    }
}

async function _aiReadStream(resp) {
    const reader = resp.body.getReader();
    const dec = new TextDecoder();
    let buf = '';
    for (;;) {
        const {value, done} = await reader.read();
        if (done) break;
        buf += dec.decode(value, {stream: true});
        let idx;
        while ((idx = buf.indexOf('\n\n')) >= 0) {
            const block = buf.slice(0, idx);
            buf = buf.slice(idx + 2);
            let ev = '', data = '';
            for (const line of block.split('\n')) {
                if (line.startsWith('event: ')) ev = line.slice(7);
                else if (line.startsWith('data: ')) data += line.slice(6);
            }
            if (!ev || !data) continue;
            let obj;
            try { obj = JSON.parse(data); } catch (_) { continue; }
            if (ev === 'start') {
                if (!_ai.conv.id) _ai.conv.title = obj.title || ((_ai.conv.messages[0] || {}).content || '').slice(0, 80);
                _ai.conv.id = obj.conversation_id;
                _ai.pvWatch = obj.conversation_id;
                if (!_ai.conv.server) _ai.conv.server = obj.llm;
                aiRenderHead();
                aiLoadConvs();
                if (_ai.stopPending) {
                    _ai.stopPending = false;
                    fetchJSON(`${API}/ai/conversations/${encodeURIComponent(_ai.conv.id)}/stop`, {method: 'POST'});
                }
            } else if (ev === 'progress') _aiProgress(obj);
            else if (ev === 'done') {
                _ai.gotDone = true;
                _ai.partial = '';
                _ai.reasoning = '';
                const last = (_ai.conv.messages || [])[_ai.conv.messages.length - 1];
                if (obj.answer && !(last && last.role === 'assistant' && last.content === obj.answer)) {
                    _ai.conv.messages.push({id: obj.message_id, role: 'assistant', content: obj.answer, model: obj.model,
                        tokens: obj.tokens, elapsed_ms: obj.elapsed_ms, tools: obj.tools, calls: obj.calls || [],
                        followups: obj.followups || [], chart_ideas: obj.chart_ideas || [], llm: obj.llm,
                        truncated: obj.truncated, notes: obj.checks || [], created_at: new Date().toISOString()});
                }
                if (obj.stopped) {
                    aiMsg(t('ai_stopped'), 'ok');
                    const q = [...(_ai.conv.messages || [])].reverse().find(m => m.role === 'user');
                    if (q && !(last && last.role === 'assistant' && last.content === obj.answer && obj.answer)) {
                        q.stopped_at = q.stopped_at || new Date().toISOString();
                    }
                } else if (obj.error && !obj.answer) aiMsg(t('ai_failed') + jobNote(obj.error), 'err');
                else if (obj.error) aiMsg(srvText(obj.error), 'err');
                else if ((obj.notes || []).length) aiMsg(obj.notes.map(n => t('ai_note_' + n)).filter(x => !/^ai_note_/.test(x)).join(' '), 'ok');
                aiRenderThread();
                aiLoadConvs();
                _aiLanded();
            }
        }
    }
}

async function aiStop() {
    if (!_ai.conv || !_ai.conv.id) { if (_ai.abort) { _ai.stopPending = true; aiMsg(t('ai_stopped'), 'ok'); } return; }
    const id = _ai.conv.id;
    await fetchJSON(`${API}/ai/conversations/${encodeURIComponent(id)}/stop`, {method: 'POST'});
    if (!_ai.abort) {
        aiMsg(t('ai_stopped'), 'ok');
        setTimeout(() => { if (_ai.conv && _ai.conv.id === id) aiOpenConv(id); }, 800);
    }
}

function _aiEnterHint() {
    const el = document.getElementById('ai-enter-hint');
    if (!el) return;
    const mac = /Mac|iPhone|iPad/.test(navigator.platform || navigator.userAgent || '');
    const keys = `<kbd class="ai-key">${mac ? '⌘' : 'Ctrl'}</kbd><span class="ai-key-plus">+</span><kbd class="ai-key">Enter</kbd>`;
    el.innerHTML = esc(t('ai_enter_hint')).replace('{keys}', keys);
}

// ---- chart ideas: requests to draw the last answer as charts of different kinds ----

function _aiChartIdeas(m) {
    const qs = (m.chart_ideas || []).filter(q => typeof q === 'string' && q.trim());
    if (!qs.length) return '';
    return `<div class="ai-fus ai-charts"><span class="ai-fus-h">${esc(t('ai_chart_ideas'))}</span>${qs.map((q, k) =>
        `<button type="button" class="ai-fu" data-act="aiAskChartIdea" data-arg="${k}" title="${esc(t('ai_chart_idea_title'))}">${icon('report', 14)}<span>${esc(q)}</span></button>`).join('')}</div>`;
}

function aiAskChartIdea(k) {
    const msgs = (_ai.conv && _ai.conv.messages) || [];
    const last = msgs[msgs.length - 1];
    const q = last && last.role === 'assistant' && (last.chart_ideas || [])[Number(k)];
    if (!q || _ai.busy) return;
    document.getElementById('ai-input').value = q;
    aiSend();
}

// ---- live preview: a page / diagram being written opens in the pane and follows the text ----

const AI_PV_OPEN = /```[ \t]*(html|mermaid|svg|markdown|md)[ \t]*\n/gi;
const AI_PV_REFRESH_MS = 3000;
function _aiLivePreview() {
    if (!_ai.busy || _ai.pvDismissed || !_ai.conv || !_ai.conv.id) return;
    const txt = _ai.partial || '';
    const found = [...txt.matchAll(AI_PV_OPEN)];
    if (!found.length) return;
    const n = found.length - 1;
    const last = found[n];
    const kind = last[1].toLowerCase() === 'md' ? 'markdown' : last[1].toLowerCase();
    const body = txt.slice(last.index + last[0].length);
    const closed = /\n```/.test(body);
    if (body.length < 40 || (kind !== 'html' && !closed)) return;
    const sig = `${n}:${closed ? 'end' : body.length}`;
    const p = _ai.preview;
    if (!p || !p.live || p.n !== n || p.mid !== _ai.conv.id) {
        aiOpenPreview(_ai.conv.id, n, kind, true);
    } else if (sig !== _ai.pvSig && (closed || Date.now() - _ai.pvAt >= AI_PV_REFRESH_MS)) {
        _aiReloadPreview();
    } else return;
    _ai.pvSig = sig;
    _ai.pvAt = Date.now();
}

// the newer page loads behind the one on screen and replaces it once it has drawn
function _aiReloadPreview() {
    const pane = document.getElementById('ai-preview');
    const old = pane && pane.querySelector('.ai-pv-frames iframe:not(.ai-pv-next)');
    if (!old || !_ai.preview) return;
    pane.querySelectorAll('.ai-pv-next').forEach(x => x.remove());
    const fr = old.cloneNode(false);
    fr.classList.add('ai-pv-next');
    fr.addEventListener('load', () => { old.remove(); fr.classList.remove('ai-pv-next'); }, {once: true});
    fr.src = `${_aiPreviewUrl(_ai.preview)}&t=${Date.now()}`;
    old.after(fr);
}

// The answer being watched has landed: its last page / diagram goes to the pane (the live one becomes the
// stored one), unless the reader closed the pane meanwhile.
function _aiLanded() {
    const c = _ai.conv;
    if (!c || !c.id || _ai.pvWatch !== c.id) return;
    const msgs = c.messages || [];
    const last = msgs[msgs.length - 1];
    if (!last || last.role !== 'assistant' || !last.id) return;
    _ai.pvWatch = null;
    _aiAutoPreview(last.id, last.content);
}

function _aiAutoPreview(mid, text) {
    if (_ai.pvDismissed) return;
    const kinds = [...String(text).matchAll(/```[ \t]*(html|mermaid|svg|markdown|md)[ \t]*\n[\s\S]*?\n```/gi)]
        .map(m => (m[1].toLowerCase() === 'md' ? 'markdown' : m[1].toLowerCase()));
    if (!kinds.length) { if (_ai.preview && _ai.preview.live) aiClosePreview(); return; }
    aiOpenPreview(mid, kinds.length - 1, kinds[kinds.length - 1]);
}

// ---- preview pane: the server serves the page with a sandboxing CSP; the frame is sandboxed again ----

function _aiPreviewUrl(p) {
    return (p.live
        ? `${API}/ai/conversations/${encodeURIComponent(p.mid)}/live-preview/${encodeURIComponent(p.n)}`
        : `${API}/ai/messages/${encodeURIComponent(p.mid)}/preview/${encodeURIComponent(p.n)}`)
        + `?theme=${getTheme()}&lang=${encodeURIComponent(getLang())}`;
}

// A diagram the preview could not draw even after its own repairs is sent back to the model once, as a
// visible question. Only from this page's preview frame, for the newest stored answer, once per diagram.
function _aiMermaidFailed(ev) {
    const d = ev && ev.data;
    if (!d || d.jt !== 'mermaid-failed') return;
    const fr = document.querySelector('#ai-preview .ai-pv-frames iframe:not(.ai-pv-next)');
    if (!fr || ev.source !== fr.contentWindow) return;
    const p = _ai.preview;
    if (!p || p.live || _ai.busy || !_ai.conv) return;
    const msgs = _ai.conv.messages || [];
    const last = [...msgs].reverse().find(m => m.role === 'assistant');
    if (!last || last.id !== p.mid) return;
    _ai.mermaidAsked = _ai.mermaidAsked || {};
    const key = `${p.mid}:${p.n}`;
    if (_ai.mermaidAsked[key]) return;
    _ai.mermaidAsked[key] = true;
    const ask = t('ai_mermaid_fix_ask');
    const q = [...msgs].reverse().find(m => m.role === 'user');
    if (q && String(q.content || '').startsWith(ask.split('{e}')[0])) return;
    const inp = document.getElementById('ai-input');
    if (!inp) return;
    inp.value = ask.replace('{e}', String(d.error || '').slice(0, 200));
    aiSend();
}
window.addEventListener('message', _aiMermaidFailed);

function aiOpenPreview(mid, n, kind, live) {
    const pane = document.getElementById('ai-preview');
    const lay = document.getElementById('ai-layout');
    if (!pane || !lay) return;
    _ai.preview = {mid, n, kind, live: !!live};
    const url = _aiPreviewUrl(_ai.preview);
    const b = (act, ic, key) => `<button type="button" class="ai-act" data-act="${act}" title="${esc(t(key))}" aria-label="${esc(t(key))}">${icon(ic, 15)}</button>`;
    const wide = lay.classList.contains('ai-preview-wide');
    pane.innerHTML = `<div class="ai-head ai-preview-head"><span class="ai-head-title ai-preview-title">${icon('eye', 15)}<span>${esc(t('ai_preview_title_' + kind))}</span>${live ? `<span class="ai-pv-live">${esc(t('ai_preview_live'))}</span>` : ''}</span>
        <span class="ai-head-acts">${b('aiPreviewWide', wide ? 'collapse' : 'expand', wide ? 'ai_preview_narrow' : 'ai_preview_wide')}
        ${live ? '' : `<a class="ai-act" href="${esc(url)}" target="_blank" rel="noopener noreferrer" title="${esc(t('ai_preview_open'))}" aria-label="${esc(t('ai_preview_open'))}">${icon('open_window', 15)}</a>
        <a class="ai-act" href="${esc(url)}&download=1" title="${esc(t('ai_preview_download'))}" aria-label="${esc(t('ai_preview_download'))}">${icon('download', 15)}</a>`}
        ${b('aiClosePreview', 'close', 'btn_close')}</span></div>
        <div class="ai-pv-frames"><iframe sandbox="allow-scripts" referrerpolicy="no-referrer" title="${esc(t('ai_preview_title_' + kind))}" src="${esc(url)}"></iframe>${live
            ? `<div class="ai-pv-busy" role="status"><span><i aria-hidden="true"></i>${esc(t('ai_preview_live'))}</span></div>` : ''}</div>
        <div class="ai-preview-note">${icon('lock', 12)}<span>${esc(t('ai_preview_note'))}</span></div>`;
    pane.classList.remove('hidden');
    lay.classList.add('ai-preview-open');
    _aiApplyPreviewWidth();
    requestAnimationFrame(_aiPlaceSplit);
}

// Drag the pane's left edge to share the width with the chat; double-click goes back to the default.
const AI_PV_MIN = 320, AI_CHAT_MIN = 360;
function _aiApplyPreviewWidth(w) {
    const lay = document.getElementById('ai-layout');
    if (!lay) return;
    const want = w != null ? w : parseInt(_aiPref('pvw') || '', 10);
    const max = lay.clientWidth - (lay.classList.contains('ai-side-collapsed') ? 52 : 260) - AI_CHAT_MIN - 32;
    if (!want || max < AI_PV_MIN) { lay.style.removeProperty('--ai-pv-w'); return; }
    lay.style.setProperty('--ai-pv-w', `${Math.max(AI_PV_MIN, Math.min(want, max))}px`);
}

function _aiSplitEl() {
    const lay = document.getElementById('ai-layout');
    if (!lay) return null;
    let h = document.getElementById('ai-split');
    if (!h) {
        h = document.createElement('div');
        h.id = 'ai-split';
        h.className = 'ai-split';
        h.setAttribute('role', 'separator');
        h.setAttribute('aria-orientation', 'vertical');
        h.title = t('ai_split_tip');
        lay.appendChild(h);
        _aiBindSplit(h);
        if (window.ResizeObserver) new ResizeObserver(() => _aiPlaceSplit()).observe(lay);
        window.addEventListener('resize', () => _aiPlaceSplit());
    }
    return h;
}

function _aiPlaceSplit() {
    const lay = document.getElementById('ai-layout');
    const pane = document.getElementById('ai-preview');
    const h = _aiSplitEl();
    if (!lay || !pane || !h) return;
    const shown = lay.classList.contains('ai-preview-open') && !lay.classList.contains('ai-preview-wide')
        && !pane.classList.contains('hidden') && getComputedStyle(lay).gridTemplateColumns.split(' ').length >= 3;
    h.classList.toggle('hidden', !shown);
    if (!shown) return;
    const gap = parseFloat(getComputedStyle(lay).columnGap) || 16;
    h.style.setProperty('left', `${pane.offsetLeft - gap}px`);
    h.style.setProperty('width', `${gap}px`);
    h.style.setProperty('top', `${pane.offsetTop}px`);
    h.style.setProperty('height', `${pane.offsetHeight}px`);
}

function _aiBindSplit(h) {
    const lay = document.getElementById('ai-layout');
    h.addEventListener('pointerdown', e => {
        const pane = document.getElementById('ai-preview');
        if (!pane) return;
        e.preventDefault();
        h.setPointerCapture(e.pointerId);
        lay.classList.add('ai-dragging');
        const right = pane.getBoundingClientRect().right;
        const move = ev => { _aiApplyPreviewWidth(Math.round(right - ev.clientX)); _aiPlaceSplit(); };
        const up = () => {
            h.removeEventListener('pointermove', move);
            lay.classList.remove('ai-dragging');
            _aiPref('pvw', String(Math.round(pane.getBoundingClientRect().width)));
            _aiPlaceSplit();
        };
        h.addEventListener('pointermove', move);
        h.addEventListener('pointerup', up, {once: true});
        h.addEventListener('pointercancel', up, {once: true});
    });
    h.addEventListener('dblclick', () => { _aiPref('pvw', ''); _aiApplyPreviewWidth(0); _aiPlaceSplit(); });
}

function aiPreviewWide() {
    const lay = document.getElementById('ai-layout');
    if (!lay || !_ai.preview) return;
    lay.classList.toggle('ai-preview-wide');
    const p = _ai.preview;
    aiOpenPreview(p.mid, p.n, p.kind, p.live);
}

function aiClosePreview() {
    const pane = document.getElementById('ai-preview');
    const lay = document.getElementById('ai-layout');
    if (pane) { pane.classList.add('hidden'); pane.innerHTML = ''; }
    if (lay) lay.classList.remove('ai-preview-open', 'ai-preview-wide');
    _ai.preview = null;
    _aiPlaceSplit();
    if (_ai.busy) _ai.pvDismissed = true;   // not again for this answer
}

// ---- a table whose cells are times -> a timeline (drawn from the table's own cells) ----

const AIX_TL_MAX = 60;

function aixParseTime(s) {
    s = String(s || '').trim();
    if (!s) return null;
    let m = s.match(/^(\d{4})[-/](\d{2})[-/](\d{2})[T ](\d{2}):(\d{2})(?::(\d{2})(?:[.,](\d{1,6}))?)?\s*(Z|[+-]\d{2}:?\d{2})?$/);
    if (m) {
        const iso = `${m[1]}-${m[2]}-${m[3]}T${m[4]}:${m[5]}:${m[6] || '00'}${m[7] ? '.' + m[7].slice(0, 3).padEnd(3, '0') : ''}${m[8] ? m[8].replace(/^([+-]\d{2})(\d{2})$/, '$1:$2') : ''}`;
        const d = Date.parse(iso);
        return isNaN(d) ? null : d;
    }
    m = s.match(/^(\d{1,2})[-/](\d{1,2})\s+(\d{1,2}):(\d{2})(?::(\d{2}))?$/);
    if (m) return new Date(2000, Number(m[1]) - 1, Number(m[2]), Number(m[3]), Number(m[4]), Number(m[5] || 0)).getTime();
    m = s.match(/^(\d{1,2}):(\d{2})(?::(\d{2})(?:[.,]\d+)?)?$/);
    if (m && Number(m[1]) < 24) return Date.UTC(2000, 0, 1, Number(m[1]), Number(m[2]), Number(m[3] || 0));
    return null;
}

function aixTimelineRows(table) {
    const head = Array.from(table.querySelectorAll('thead th')).map(th => th.textContent.trim());
    const body = Array.from(table.querySelectorAll('tbody tr')).map(tr => Array.from(tr.children).map(td => td.textContent.trim()));
    if (body.length < 2 || !head.length) return null;
    const timeCols = [];
    head.forEach((h, k) => {
        const vals = body.map(r => r[k]).filter(v => v);
        if (vals.length < 2) return;
        const ok = vals.filter(v => aixParseTime(v) !== null).length;
        if (ok / vals.length >= 0.8) timeCols.push(k);
    });
    if (!timeCols.length) return null;
    const [a, b] = timeCols;
    const labelCol = head.findIndex((_, k) => !timeCols.includes(k));
    const rows = body.slice(0, AIX_TL_MAX).map(r => {
        const start = aixParseTime(r[a]);
        let end = b !== undefined ? aixParseTime(r[b]) : null;
        if (end !== null && start !== null && end < start && end - start > -86400000 && /^\d{1,2}:/.test(r[b])) end += 86400000;
        return {label: labelCol >= 0 ? r[labelCol] : '', start, end: end !== null && start !== null && end >= start ? end : null,
                startText: r[a], endText: b !== undefined ? r[b] : ''};
    }).filter(r => r.start !== null);
    if (rows.length < 2) return null;
    let kind = rows.some(r => r.end !== null) ? 'span' : 'events';
    if (kind === 'events') {
        const num = v => { const x = String(v || '').replace(/,/g, '').trim(); return /^-?\d+(\.\d+)?$/.test(x) ? Number(x) : null; };
        const nums = rows.map(r => num(r.label));
        if (nums.filter(n => n !== null).length / nums.length >= 0.8) {
            kind = 'series';
            rows.forEach((r, k) => { r.value = nums[k] || 0; });
        } else {
            const extra = head.map((_, k) => k).filter(k => !timeCols.includes(k) && k !== labelCol).slice(0, 2);
            const src = body.slice(0, AIX_TL_MAX).filter(r => aixParseTime(r[a]) !== null);
            rows.forEach((r, k) => { r.note = extra.map(c => (src[k] || [])[c] ? `${head[c]} ${src[k][c]}` : '').filter(Boolean).join(' · '); });
        }
    }
    return {rows, kind, startName: head[a], endName: b !== undefined ? head[b] : '', more: Math.max(0, body.length - AIX_TL_MAX)};
}

function _aixFmt(ms, span, timeOnly) {
    const d = new Date(ms);
    const p = n => String(n).padStart(2, '0');
    const get = timeOnly ? ['getUTCHours', 'getUTCMinutes', 'getUTCSeconds', 'getUTCMonth', 'getUTCDate']
                         : ['getHours', 'getMinutes', 'getSeconds', 'getMonth', 'getDate'];
    const hm = `${p(d[get[0]]())}:${p(d[get[1]]())}` + (span < 3600000 ? `:${p(d[get[2]]())}` : '');
    return span > 86400000 && !timeOnly ? `${p(d[get[3]]() + 1)}-${p(d[get[4]]())} ${hm}` : hm;
}

function _aixEventsSvg(tl) {
    const rows = [...tl.rows].sort((p, q) => p.start - q.start);
    const span = Math.max(rows[rows.length - 1].start - rows[0].start, 1000);
    const timeOnly = rows[0].start < Date.UTC(2000, 0, 3) && rows[0].start >= Date.UTC(2000, 0, 1);
    const W = 760, TX = 140, LX = 160, NX = 178, top = 12;
    let y = top, lastDay = '';
    const ys = [], parts = [];
    rows.forEach(r => {
        let tl2 = _aixFmt(r.start, Math.min(span, 86399000), timeOnly);
        const day = _aixFmt(r.start, 86400001, timeOnly).slice(0, 5);
        if (!timeOnly && span > 86400000 && day !== lastDay) tl2 = `${day} ${tl2}`;
        lastDay = day;
        const cy = y + 11;
        ys.push(cy);
        const label = r.label.length > 60 ? r.label.slice(0, 59) + '…' : r.label;
        parts.push(`<g class="aix-tl-row"><title>${esc(r.label + ' · ' + r.startText)}</title>`
            + `<text class="aix-tl-tick" x="${TX}" y="${cy + 4}" text-anchor="end">${esc(tl2)}</text>`
            + `<circle class="aix-tl-dot" cx="${LX}" cy="${cy}" r="5"/>`
            + `<text class="aix-tl-label aix-tl-strong" x="${NX}" y="${cy + 4}">${esc(label)}</text>`
            + (r.note ? `<text class="aix-tl-tick" x="${NX}" y="${cy + 21}">${esc(r.note.length > 90 ? r.note.slice(0, 89) + '…' : r.note)}</text>` : '')
            + '</g>');
        y += r.note ? 42 : 28;
    });
    return `<svg class="aix-tl-svg" viewBox="0 0 ${W} ${y + 2}" role="img" aria-label="${esc(t('ai_timeline'))}">`
        + `<line class="aix-tl-spine" x1="${LX}" x2="${LX}" y1="${ys[0]}" y2="${ys[ys.length - 1]}"/>${parts.join('')}</svg>`;
}

function _aixSeriesSvg(tl) {
    const rows = [...tl.rows].sort((p, q) => p.start - q.start);
    const span = Math.max(rows[rows.length - 1].start - rows[0].start, 1000);
    const timeOnly = rows[0].start < Date.UTC(2000, 0, 3) && rows[0].start >= Date.UTC(2000, 0, 1);
    const W = 760, L = 52, R = 14, top = 16, H = 260, base = H - 32;
    const vmax = Math.max(...rows.map(r => r.value), 0) || 1;
    const mag = Math.pow(10, Math.max(0, String(Math.floor(vmax)).length - 1));
    const nice = [1, 2, 2.5, 5, 10].map(m => m * mag).find(v => v >= vmax);
    const fmtV = v => Number.isInteger(v) ? formatNumber(v) : v.toFixed(1);
    const parts = [];
    for (let i = 0; i <= 4; i++) {
        const v = nice * i / 4, yy = base - (base - top) * i / 4;
        parts.push(`<line class="aix-tl-grid" x1="${L}" x2="${W - R}" y1="${yy.toFixed(1)}" y2="${yy.toFixed(1)}"/>`
            + `<text class="aix-tl-tick" x="${L - 6}" y="${(yy + 4).toFixed(1)}" text-anchor="end">${esc(fmtV(v))}</text>`);
    }
    const n = rows.length, slot = (W - L - R) / n, bw = Math.max(4, Math.min(46, slot * 0.62)), every = Math.max(1, Math.ceil(n / 12));
    rows.forEach((r, i) => {
        const cx = L + slot * (i + 0.5), h = (base - top) * r.value / nice;
        parts.push(`<g class="aix-tl-row"><title>${esc(r.startText + ' · ' + r.label)}</title>`
            + `<rect class="aix-tl-bar" x="${(cx - bw / 2).toFixed(1)}" y="${(base - h).toFixed(1)}" width="${bw.toFixed(1)}" height="${Math.max(h, 0.5).toFixed(1)}" rx="3"/>`
            + (n <= 24 && r.value ? `<text class="aix-tl-label" x="${cx.toFixed(1)}" y="${(base - h - 5).toFixed(1)}" text-anchor="middle">${esc(fmtV(r.value))}</text>` : '')
            + (i % every === 0 ? `<text class="aix-tl-tick" x="${cx.toFixed(1)}" y="${base + 18}" text-anchor="middle">${esc(_aixFmt(r.start, span, timeOnly))}</text>` : '')
            + '</g>');
    });
    return `<svg class="aix-tl-svg" viewBox="0 0 ${W} ${H}" role="img" aria-label="${esc(t('ai_timeline'))}">${parts.join('')}</svg>`;
}

function aixTimelineSvg(tl) {
    if (tl.kind === 'span') {
        const lo = Math.min(...tl.rows.map(r => r.start)), hi = Math.max(...tl.rows.map(r => r.end !== null ? r.end : r.start));
        const span = Math.max(hi - lo, 1000), withEnd = tl.rows.filter(r => r.end !== null);
        if (withEnd.length && withEnd.filter(r => (r.end - r.start) / span < 0.01).length / withEnd.length >= 0.6) {
            const dur = ms => { const s = Math.round(ms / 1000); return s < 60 ? `${s}s` : s < 3600 ? `${Math.floor(s / 60)}m${String(s % 60).padStart(2, '0')}s` : `${Math.floor(s / 3600)}h${String(Math.floor(s % 3600 / 60)).padStart(2, '0')}m`; };
            return _aixEventsSvg(Object.assign({}, tl, {kind: 'events', rows: tl.rows.map(r => Object.assign({}, r,
                {note: `${r.startText} → ${r.endText}` + (r.end !== null ? ` (${dur(r.end - r.start)})` : '')}))}));
        }
    }
    if (tl.kind === 'events') return _aixEventsSvg(tl);
    if (tl.kind === 'series') return _aixSeriesSvg(tl);
    const rows = tl.rows;
    const lo = Math.min(...rows.map(r => r.start));
    const hi = Math.max(...rows.map(r => r.end !== null ? r.end : r.start));
    const span = Math.max(hi - lo, 1000);
    const timeOnly = lo < Date.UTC(2000, 0, 3) && lo >= Date.UTC(2000, 0, 1);
    const W = 760, L = 170, R = 16, rowH = 22, top = 8, axisH = 28;
    const H = top + rows.length * rowH + axisH;
    const x = v => L + (v - lo) / span * (W - L - R);
    const M = 60000;
    const step = [1, 5, 10, 15, 30, 60, 120, 180, 360, 720, 1440, 2880, 10080].map(m => m * M).find(st => span / st <= 6) || 10080 * M;
    const off = timeOnly ? 0 : new Date(lo).getTimezoneOffset() * M;
    const ticks = [];
    for (let v = Math.ceil((lo - off) / step) * step + off; v <= hi; v += step) {
        const px = x(v);
        const anchor = px < L + 20 ? 'start' : px > W - R - 20 ? 'end' : 'middle';
        ticks.push(`<line class="aix-tl-grid" x1="${px.toFixed(1)}" x2="${px.toFixed(1)}" y1="${top}" y2="${H - axisH}"/>`
            + `<text class="aix-tl-tick" x="${px.toFixed(1)}" y="${H - axisH + 16}" text-anchor="${anchor}">${esc(_aixFmt(v, span, timeOnly))}</text>`);
    }
    const marks = rows.map((r, k) => {
        const y = top + k * rowH;
        const label = r.label.length > 24 ? r.label.slice(0, 23) + '…' : r.label;
        const tip = `${r.label} · ${r.startText}${r.end !== null ? ' → ' + r.endText : ''}`;
        const mark = r.end !== null && x(r.end) - x(r.start) >= 3
            ? `<rect class="aix-tl-bar" x="${x(r.start).toFixed(1)}" y="${y + 5}" width="${(x(r.end) - x(r.start)).toFixed(1)}" height="${rowH - 10}" rx="3"/>`
            : `<circle class="aix-tl-dot" cx="${x(r.start).toFixed(1)}" cy="${y + rowH / 2}" r="5"/>`;
        return `<g class="aix-tl-row"><title>${esc(tip)}</title>`
            + `<text class="aix-tl-label" x="${L - 8}" y="${y + rowH / 2 + 4}" text-anchor="end">${esc(label)}</text>${mark}</g>`;
    }).join('');
    return `<svg class="aix-tl-svg" viewBox="0 0 ${W} ${H}" role="img" aria-label="${esc(t('ai_timeline'))}">${ticks.join('')}${marks}</svg>`;
}

function aiTimelineDecorate(el) {
    el.querySelectorAll('.ai-bot .ai-block').forEach(box => {
        const table = box.querySelector(':scope > .table-wrap table');
        if (!table || box.querySelector('.ai-block-tl')) return;
        const tl = aixTimelineRows(table);
        if (!tl) return;
        const btn = document.createElement('button');
        btn.type = 'button';
        btn.title = t('ai_timeline_tip');
        btn.setAttribute('aria-label', btn.title);
        btn.setAttribute('aria-pressed', 'false');
        btn.className = 'btn-secondary btn-sm ai-block-tl';
        btn.innerHTML = `${icon('clock', 13)}<span>${esc(t('ai_timeline'))}</span>`;
        btn.addEventListener('click', () => {
            let fig = box.nextElementSibling;
            if (fig && fig.classList.contains('aix-tl')) {
                fig.remove();
                btn.setAttribute('aria-pressed', 'false');
                return;
            }
            fig = document.createElement('figure');
            fig.className = 'aix-tl';
            const note = tl.more ? `<figcaption class="text-muted fs-08">${esc(t('ai_timeline_more').replace('{n}', formatNumber(tl.more)))}</figcaption>` : '';
            const legend = `<figcaption class="aix-tl-legend text-muted fs-08">${icon('clock', 12)}${esc(tl.startName)}${tl.endName ? ' → ' + esc(tl.endName) : ''}</figcaption>`;
            fig.innerHTML = legend + aixTimelineSvg(tl) + note;
            box.parentNode.insertBefore(fig, box.nextSibling);
            btn.setAttribute('aria-pressed', 'true');
        });
        box.appendChild(btn);
    });
}

// ---- actions: data-act / data-act-input / data-act-change inside the tab ----

const ACT = {aiNewChat, aiToggleSide, aiToggleGroup, aiTogglePin, aiOpenConv, aiDeleteConv, aiMoreConvs, aiSearchConvs,
    aiRenameStart, aiRenameCancel, aiRenameSave, aiExportConv, aiCopyQuery, aiToggleCalls, aiAskFollowup, aiCopyMsg,
    aiEditMsg, aiRetryMsg, aiAnswerAgain, aiSend, aiStop, aiTipsOpen, aiTipsClose, aiTipUse, aiUseExample, aiUseIncident,
    aiLlmChange, aiThinkPref, aiOpenSettings, aiAskChartIdea, aiPreviewWide, aiClosePreview};

function _bindActions() {
    const root = document.getElementById('aichat-panel');
    if (!root || root.dataset.aicBound) return;
    root.dataset.aicBound = '1';
    const argsFor = (el, e) => {
        if (el.hasAttribute('data-act-self')) return [el];
        if (el.hasAttribute('data-act-event')) return [e];
        if (el.dataset.args !== undefined) { try { return JSON.parse(el.dataset.args); } catch (_) { return []; } }
        if (el.dataset.arg !== undefined) return [el.dataset.arg];
        return [];
    };
    root.addEventListener('click', e => {
        const el = e.target.closest('[data-act]');
        if (!el || !root.contains(el) || el.disabled) return;
        const fn = ACT[el.dataset.act];
        if (typeof fn === 'function') fn.apply(null, argsFor(el, e));
    });
    root.addEventListener('change', e => {
        const el = e.target.closest('[data-act-change]');
        if (!el) return;
        const fn = ACT[el.dataset.actChange];
        if (typeof fn === 'function') fn(el.hasAttribute('data-act-self') ? el : el.value);
    });
    root.addEventListener('input', e => {
        const el = e.target.closest('[data-act-input]');
        if (!el) return;
        const fn = ACT[el.dataset.actInput];
        if (typeof fn === 'function') fn(el.value);
    });
    root.addEventListener('keydown', e => { if (e.key === 'Escape') aiTipsClose(); });
}

window.aicInit = aiInit;

// ---- server messages we can say in the page's language ----
const SRV_RULES = [
    [/^AI chat is off/, 'ai_off_hint'],
    [/^AI is off/, 'ai_off_hint'],
    [/^Conversation not found/, 'srv_conv_not_found'],
    [/^This conversation is still answering/, 'srv_still_answering'],
    [/^The AI is busy with other questions/, 'srv_busy'],
    [/^The token limit is used up/, 'srv_token_limit'],
    [/^Question too long/, 'srv_too_long'],
    [/^Nothing to answer again/, 'srv_nothing_again'],
    [/^Nothing is running in this conversation/, 'srv_nothing_running'],
    [/^At most (\d+) conversations can be pinned/, 'srv_pin_full'],
    [/^The model returned no answer/, 'srv_no_answer'],
    [/^The model kept repeating itself/, 'srv_loop'],
    [/^LLM server did not answer within (\d+) s/, 'srv_llm_timeout'],
    [/^LLM server unreachable|^LLM connection failed/, 'srv_llm_down'],
    [/^No indexer connection/, 'ai_no_indexer'],
    [/^Stopped$/, 'ai_stopped'],
];

const AIC_I18N = {
"en": {
"ai_act_copy": "Copy",
"ai_act_copy_code": "Copy code",
"ai_act_copy_query": "Copy query",
"ai_act_copy_table": "Copy table (pastes into a spreadsheet)",
"ai_act_copy_table_md": "Copy table as Markdown",
"ai_act_edit": "Edit and ask again",
"ai_act_retry": "Answer again",
"ai_answer_now": "Answer it",
"ai_call_count": "{n} found",
"ai_call_empty": "No data",
"ai_call_empty_tip": "Nothing was found in this time range: no need to open it in the dashboard to check",
"ai_call_failed": "Failed",
"ai_call_open": "Open in Wazuh Dashboard",
"ai_call_rows": "{n} rows",
"ai_call_word": "Read the fields of {q} and looked for “{w}”; it is in:",
"ai_call_word_n": "{n} alert(s)",
"ai_call_word_none": "Read the fields of {q}; “{w}” was not found in them.",
"ai_call_word_plain": "Read the fields of {q} and looked for “{w}”.",
"ai_calls_n": "Queries: {n}",
"ai_calls_note": "Check that each query has the conditions you asked for. Open in Wazuh Dashboard runs the same alert search over the same time range.",
"ai_calls_title": "What the AI looked up",
"ai_chart_idea_title": "Ask for this chart",
"ai_chart_ideas": "Draw it as a chart",
"ai_code": "Code",
"ai_code_fold": "Collapse",
"ai_code_unfold": "Expand ({n} lines)",
"ai_conv_more": "Show older conversations",
"ai_conv_none_found": "No conversation matches",
"ai_conv_running": "Answering…",
"ai_conv_search": "Search conversations",
"ai_delete_msg": "Delete this conversation? This cannot be undone.",
"ai_delete_title": "Delete conversation",
"ai_disclaimer": "Answers come from what the tools return, but a model can still be wrong: check the numbers in the Wazuh Dashboard before acting on them.",
"ai_empty": "Ask a question about your Wazuh alerts, agents or vulnerabilities, for example:",
"ai_enter_hint": "{keys} to send",
"ai_ex1": "Which agents had the most level 12+ alerts in the last 24 hours, and from which rules?",
"ai_ex2": "Which external IPs failed to log in most in the last 24 hours, on which agents and with which accounts?",
"ai_ex3": "Which Critical vulnerabilities are there, and on which hosts?",
"ai_ex_incident": "Rule {r} on {a}: {d}",
"ai_export": "Download as Markdown",
"ai_failed": "No answer: ",
"ai_followup_title": "Ask this now",
"ai_followups": "Ask next",
"ai_grp_older": "Older",
"ai_grp_pinned": "Pinned",
"ai_grp_today": "Today",
"ai_grp_week": "Previous 7 days",
"ai_grp_yesterday": "Yesterday",
"ai_input_ph": "e.g. Which agents had the most level 12+ alerts in the last 24 hours?",
"ai_level": "Level {n}",
"ai_llm_external": "External LLM: alert data leaves your network",
"ai_llm_pick_tip": "Which LLM server answers (kept in this browser)",
"ai_llm_private": "Private LLM",
"ai_llm_private_tip": "The LLM server is on the private network: the alert data the tools return stays inside it.",
"ai_md_answer": "Answer",
"ai_md_exported": "Exported {t}",
"ai_md_query": "Query",
"ai_md_question": "Question",
"ai_md_range": "Range (UTC)",
"ai_md_result": "Result",
"ai_md_tool": "Tool",
"ai_mermaid_fix_ask": "The Mermaid diagram in your last answer has a syntax error and cannot be drawn ({e}). Fix only its syntax and give the whole mermaid block again.",
"ai_meta_elapsed": "Time to answer",
"ai_meta_tokens": "Tokens used",
"ai_meta_tools": "{n} tool(s)",
"ai_model": "Model",
"ai_new_chat": "New chat",
"ai_no_convs": "No conversations yet.",
"ai_no_indexer": "The indexer connection is not set up: answers can use the Wazuh API only (no alerts, vulnerabilities or inventory).",
"ai_note_context_full": "The model's context filled up, so it answered with what it had.",
"ai_note_empty_retry": "The model first gave no answer and was asked again.",
"ai_note_loop_answer": "The answer started repeating itself and was cut there.",
"ai_note_repeated_calls": "The model kept repeating the same queries; it was asked to answer.",
"ai_off": "AI chat off",
"ai_off_hint": "AI chat is off. Add an LLM server and turn AI chat on in AI response > Settings.",
"ai_on": "AI chat on",
"ai_ph_composing": "Writing the answer...",
"ai_ph_continuing": "Answer cut off; asking the model to continue...",
"ai_ph_empty_retry": "The model gave no answer; asking again (try {n} of {m})...",
"ai_ph_loop_retry": "The model was repeating itself; asked it to answer directly...",
"ai_ph_model": "{m} - context {n} tokens",
"ai_ph_thinking": "The model is thinking (round {n})...",
"ai_ph_tool": "Looking up: {t}",
"ai_ph_waiting_model": "Waiting in line for the model server: it has not started on this question yet (it is likely busy with another request)...",
"ai_ph_writing": "Answering...",
"ai_pin": "Pin to the top",
"ai_pin_full": "At most {n} conversations can be pinned",
"ai_prefill_incident": "Explain the alerts of rule {r} ({d}) on agent {a} in the last 24 hours: what happened, where did it come from, is it an attack, and what should I check?",
"ai_preview": "Preview",
"ai_preview_download": "Download",
"ai_preview_live": "Writing…",
"ai_preview_narrow": "Back beside the conversation",
"ai_preview_note": "Runs isolated: no network, no access to this page or your sign-in.",
"ai_preview_open": "Open in a new tab",
"ai_preview_tip": "Open it in the preview pane",
"ai_preview_title_html": "HTML preview",
"ai_preview_title_markdown": "Markdown preview",
"ai_preview_title_mermaid": "Mermaid diagram",
"ai_preview_title_svg": "SVG preview",
"ai_preview_wide": "Use the whole chat area",
"ai_q_stopped": "Stopped",
"ai_rename": "Rename",
"ai_send": "Send",
"ai_side_fold": "Hide the conversation list",
"ai_side_unfold": "Show the conversation list",
"ai_sources": "Indexer + Wazuh API",
"ai_sources_api": "Wazuh API only",
"ai_sources_web": " + web search",
"ai_sources_tip": "Where answers come from: alerts, vulnerabilities and inventory from the Wazuh indexer (read-only account); agents, rules, SCA, file integrity and the manager's health from the Wazuh API with your own account.",
"ai_split_tip": "Drag to resize; double-click to reset",
"ai_stop": "Stop",
"ai_stopped": "Stopped.",
"ai_think_chars": "{n} characters",
"ai_think_pref": "Show thinking",
"ai_think_pref_tip": "Show the model's thinking while it works (off: folded, one click opens it)",
"ai_think_title": "Model thinking",
"ai_timeline": "Timeline",
"ai_timeline_more": "{n} more rows not drawn",
"ai_timeline_tip": "Draw the times of this table as a timeline",
"ai_tip_how1": "Give a time range: \"in the last 24 hours\", \"between 02:00 and 04:00 yesterday\".",
"ai_tip_how2": "Name the agent, account, IP or rule ID when you know it.",
"ai_tip_how3": "Ask one thing at a time; use the suggestions under an answer to go further.",
"ai_tip_how4": "Ask for a table when you want to compare; ask for a time-ordered list for a sequence of events.",
"ai_tip_ops1": "Is the Wazuh cluster healthy right now? Is any daemon not running, any error in the manager log?",
"ai_tip_ops2": "Which agents are disconnected, and since when?",
"ai_tip_ops3": "How did the number of alerts move over the last 24 hours? Was there a sudden spike, and from which agent?",
"ai_tip_ops4": "Which rules fired the most in the last 7 days, and which of them look like noise?",
"ai_tip_ops5": "Which agents have the lowest SCA score, and which checks failed?",
"ai_tip_sec1": "Which external IPs failed to log in most in the last 24 hours, and how many accounts did each try?",
"ai_tip_sec2": "Did any account log in successfully between 00:00 and 06:00 in the last 7 days? List account, source, agent and time.",
"ai_tip_sec3": "Which level 12+ alerts were there in the last 24 hours? Group them by rule and agent, riskiest first.",
"ai_tip_sec4": "What did 198.51.100.150 do in the last 7 days? List it in time order.",
"ai_tip_sec5": "Which files changed under /etc or in authorized_keys in the last 7 days, on which agents and by whom?",
"ai_tip_trail1": "Analyse account jason's activity across all agents over the last 24 hours (logins, sudo, Windows logons, file changes), in time order.",
"ai_tip_trail2": "From which IPs and on which agents did jason log in successfully this week?",
"ai_tip_trail3": "Which accounts failed to log in on more than 3 agents in the last 24 hours?",
"ai_tip_trail4": "Were there failed logins, privilege changes or new accounts in the 30 minutes before and after jason's logins today?",
"ai_tip_vuln1": "Which Critical and High vulnerabilities are there, by package, and on how many hosts each?",
"ai_tip_vuln2": "Which agents have openssl installed, and which versions?",
"ai_tip_vuln3": "Which CVE affects the most agents?",
"ai_tip_vuln4": "Which ports are listening on the Linux agents, and which processes own them?",
"ai_tips": "Prompt ideas",
"ai_tips_cat_how": "Getting better answers",
"ai_tips_cat_ops": "Wazuh health",
"ai_tips_cat_sec": "Security investigation",
"ai_tips_cat_trail": "Account trail",
"ai_tips_cat_vuln": "Vulnerabilities and inventory",
"ai_tips_intro": "Click one to put it in the box, change the host, account or time range if you need to, then send it.",
"ai_tn_agent_info": "One agent",
"ai_tn_aggregate": "Breakdown",
"ai_tn_ai_analyses": "AI analyses",
"ai_tn_ai_analysis": "One AI analysis",
"ai_tn_ai_proposals": "AI proposals",
"ai_tn_alerts_over_time": "Alerts over time",
"ai_tn_cluster_status": "Manager health",
"ai_tn_count_alerts": "Count alerts",
"ai_tn_fim_files": "File integrity",
"ai_tn_find_fields": "Find fields",
"ai_tn_get_decoders": "Decoders",
"ai_tn_get_rules": "Rules",
"ai_tn_inventory": "Inventory",
"ai_tn_list_agents": "Agents",
"ai_tn_list_groups": "Groups",
"ai_tn_manager_logs": "Manager log",
"ai_tn_read_result": "Read kept result",
"ai_tn_sample_alerts": "Sample alerts",
"ai_tn_sca_checks": "SCA checks",
"ai_tn_summarize_alerts": "Alert patterns",
"ai_tn_top_values": "Top values",
"ai_tn_vulnerabilities": "Vulnerabilities",
"ai_tokens": "{n} tokens",
"ai_tool_elapsed_tip": "How long this lookup took",
"ai_tool_src_api": "Wazuh API with your own account",
"ai_tool_src_indexer": "Wazuh indexer (read-only account)",
"ai_tool_src_own": "jt-wazuh-mgr's own AI records",
"ai_tool_took": "took {s}",
"ai_tn_web_search": "Web search",
"ai_tool_src_web": "Public web search through the site's search server",
"ai_tool_src_intel": "The site's threat intelligence (MISP, Cortex)",
"ai_tool_src_cve": "Official CVE records (NVD, CISA KEV, Microsoft)",
"ai_tn_cve_lookup": "CVE records",
"ai_call_cve": "CVE records",
"ai_call_kev": "exploited in the wild (CISA KEV)",
"ai_call_cve_none": "no source knows this id",
"ai_tn_intel_lookup": "Threat intelligence lookup",
"ai_tool_src_mcpw": "mcp_wazuh, with your Wazuh API account",
"ai_call_pages": "Pages found (public web: untrusted text)",
"ai_truncated": "This answer is incomplete: the model stopped at the length limit.",
"ai_check_no_data": "This answer gives numbers, but no data was queried for it: they come from the model alone. Do not rely on them.",
"ai_check_all_failed": "This answer gives numbers or addresses, but every query for it failed: they come from the model alone. Do not rely on them.",
"ai_call_expired": "These alerts are older than the indexer keeps (its oldest alert is from {d}): the dashboard link opens an empty page.",
"ai_call_partial_kept": "Part of this range is older than the indexer keeps (its oldest alert is from {d}): the dashboard shows only the rest.",
"ai_check_partial": "{n} grouped results reached their limit (see the calls below), so groups past the limit are not in the answer; ask again with a higher limit or a narrower question.",
"ai_check_tool_failed": "{n} of the queries failed (see the calls below), so the answer may be missing data; a failed query is not the same as nothing found.",
"ai_check_numbers": "These numbers or addresses are not in any query result: {v}. They may be computed from the results, or wrong; check them against the calls below.",
"ai_unanswered": "This question has no answer: the service restarted, or the answer failed or was stopped.",
"ai_unanswered_stopped": "You stopped this question before it was answered.",
"ai_unpin": "Unpin",
"ai_usage": "Site today {d} / this month {m}",
"ai_usage_mine": "Mine today {d} / this month {m}",
"ai_usage_tip": "Tokens used by AI chat and AI analysis",
"ai_wz_user_tip": "Answers read the Wazuh API as this account: what it may not read, the AI cannot read either.",
"btn_cancel": "Cancel",
"btn_close": "Close",
"btn_delete": "Delete",
"btn_save": "Save",
"sec_btn_settings": "Settings",
"sec_colon": ": ",
"srv_busy": "The AI is busy with other questions; try again in a minute",
"srv_conv_not_found": "Conversation not found",
"srv_llm_down": "The LLM server cannot be reached",
"srv_llm_timeout": "The LLM server did not answer within {1} s",
"srv_loop": "The model kept repeating itself and was stopped",
"srv_no_answer": "The model returned no answer",
"srv_nothing_again": "Nothing to answer again",
"srv_nothing_running": "Nothing is running in this conversation",
"srv_pin_full": "At most {1} conversations can be pinned",
"srv_still_answering": "This conversation is still answering the previous question",
"srv_token_limit": "The token limit is used up",
"srv_too_long": "The question is too long"
},
"ja": {
"ai_act_copy": "コピー",
"ai_act_copy_code": "コードをコピー",
"ai_act_copy_query": "クエリをコピー",
"ai_act_copy_table": "表をコピー（表計算ソフトに貼り付けできます）",
"ai_act_copy_table_md": "Markdown の表としてコピー",
"ai_act_edit": "編集してもう一度質問",
"ai_act_retry": "もう一度回答",
"ai_answer_now": "この質問に回答",
"ai_call_count": "{n} 件",
"ai_call_empty": "データなし",
"ai_call_empty_tip": "この期間には何も見つかりませんでした。ダッシュボードで確かめる必要はありません",
"ai_call_failed": "失敗",
"ai_call_open": "Wazuh Dashboard で開く",
"ai_call_rows": "{n} 行",
"ai_call_word": "{q} のフィールドを読み、「{w}」を探しました。見つかった場所：",
"ai_call_word_n": "{n} 件",
"ai_call_word_none": "{q} のフィールドを読みましたが、「{w}」は見つかりませんでした。",
"ai_call_word_plain": "{q} のフィールドを読み、「{w}」を探しました。",
"ai_calls_n": "クエリ {n} 件",
"ai_calls_note": "各クエリに求めた条件が入っているか確認してください。「Wazuh Dashboard で開く」は同じクエリと期間でアラートを検索します。",
"ai_calls_title": "AI が調べた内容",
"ai_chart_idea_title": "このグラフを描いてもらいます",
"ai_chart_ideas": "グラフにする",
"ai_code": "コード",
"ai_code_fold": "折りたたむ",
"ai_code_unfold": "展開（{n} 行）",
"ai_conv_more": "さらに前の会話を表示",
"ai_conv_none_found": "一致する会話はありません",
"ai_conv_running": "回答中…",
"ai_conv_search": "会話を検索",
"ai_delete_msg": "このチャットを削除しますか？元に戻せません。",
"ai_delete_title": "チャットの削除",
"ai_disclaimer": "回答はツールが返したデータから作られますが、モデルが間違えることもあります。対応する前に Wazuh Dashboard で数字を確かめてください。",
"ai_empty": "Wazuh のアラート、エージェント、脆弱性について質問してください。例：",
"ai_enter_hint": "{keys} で送信",
"ai_ex1": "過去 24 時間でレベル 12 以上のアラートが最も多かったエージェントと、そのルールは？",
"ai_ex2": "過去 24 時間でログイン失敗が最も多い外部 IP は？どのエージェントに、どのアカウントで？",
"ai_ex3": "Critical の脆弱性は何があり、どのホストにありますか？",
"ai_ex_incident": "{a} のルール {r}：{d}",
"ai_export": "Markdown でダウンロード",
"ai_failed": "回答がありません：",
"ai_followup_title": "クリックするとそのまま質問します",
"ai_followups": "次に聞けること",
"ai_grp_older": "それ以前",
"ai_grp_pinned": "固定済み",
"ai_grp_today": "今日",
"ai_grp_week": "過去 7 日間",
"ai_grp_yesterday": "昨日",
"ai_input_ph": "例：過去 24 時間でレベル 12 以上のアラートが最も多いエージェントは？",
"ai_level": "レベル {n}",
"ai_llm_external": "外部 LLM：アラートのデータがネットワークの外に出ます",
"ai_llm_pick_tip": "回答する LLM サーバー（このブラウザーに保存されます）",
"ai_llm_private": "プライベート LLM",
"ai_llm_private_tip": "LLM サーバーはプライベートネットワーク内にあります。ツールが返すアラートのデータは外に出ません。",
"ai_md_answer": "回答",
"ai_md_exported": "エクスポート日時：{t}",
"ai_md_query": "クエリ",
"ai_md_question": "質問",
"ai_md_range": "時間範囲（UTC）",
"ai_md_result": "結果",
"ai_md_tool": "ツール",
"ai_mermaid_fix_ask": "前の回答の Mermaid 図は構文に誤りがあり、描画できません（エラー：{e}）。図の構文だけを直し、mermaid ブロック全体をもう一度出してください。",
"ai_meta_elapsed": "回答にかかった時間",
"ai_meta_tokens": "使ったトークン",
"ai_meta_tools": "ツール {n} 個",
"ai_model": "モデル",
"ai_new_chat": "新しいチャット",
"ai_no_convs": "チャットはまだありません。",
"ai_no_indexer": "indexer 接続が未設定です。Wazuh API だけで回答します（アラート、脆弱性、インベントリは読めません）。",
"ai_note_context_full": "モデルのコンテキストがいっぱいになったため、取得済みのデータで回答しました。",
"ai_note_empty_retry": "モデルが最初は回答しなかったため、もう一度求めました。",
"ai_note_loop_answer": "回答が繰り返し始めたため、そこで打ち切りました。",
"ai_note_repeated_calls": "モデルが同じクエリを繰り返したため、回答するよう求めました。",
"ai_off": "AI チャット無効",
"ai_off_hint": "AI チャットは無効です。「AI 対応 > 設定」で LLM サーバーを追加し、AI チャットを有効にしてください。",
"ai_on": "AI チャット有効",
"ai_ph_composing": "回答を作成しています…",
"ai_ph_continuing": "回答が途中で切れたため、続きを依頼しています…",
"ai_ph_empty_retry": "モデルが回答しなかったため、もう一度求めています（{n} / {m} 回目）…",
"ai_ph_loop_retry": "モデルが同じ思考を繰り返していたため、直接回答するよう求めました…",
"ai_ph_model": "{m}、コンテキスト {n} トークン",
"ai_ph_thinking": "モデルが考えています（{n} 回目）…",
"ai_ph_tool": "参照中：{t}",
"ai_ph_waiting_model": "モデルサーバーの順番を待っています：この質問の処理はまだ始まっていません（ほかのリクエストを処理中の可能性があります）…",
"ai_ph_writing": "回答しています…",
"ai_pin": "上部に固定",
"ai_pin_full": "固定できる会話は {n} 件までです",
"ai_prefill_incident": "エージェント {a} の過去 24 時間のルール {r}（{d}）のアラートを説明してください。何が起きたか、どこから来たか、攻撃か、何を確認すべきか。",
"ai_preview": "プレビュー",
"ai_preview_download": "ダウンロード",
"ai_preview_live": "作成中…",
"ai_preview_narrow": "会話の横に戻す",
"ai_preview_note": "隔離された環境で実行されます。ネットワークにも、このページやサインイン情報にもアクセスできません。",
"ai_preview_open": "新しいタブで開く",
"ai_preview_tip": "プレビューペインで開きます",
"ai_preview_title_html": "HTML プレビュー",
"ai_preview_title_markdown": "Markdown プレビュー",
"ai_preview_title_mermaid": "Mermaid 図",
"ai_preview_title_svg": "SVG プレビュー",
"ai_preview_wide": "会話エリア全体を使う",
"ai_q_stopped": "中止しました",
"ai_rename": "名前を変更",
"ai_send": "送信",
"ai_side_fold": "会話リストを隠す",
"ai_side_unfold": "会話リストを表示",
"ai_sources": "Indexer + Wazuh API",
"ai_sources_api": "Wazuh API のみ",
"ai_sources_web": " + ウェブ検索",
"ai_sources_tip": "回答のデータ元：アラート、脆弱性、インベントリは Wazuh indexer（読み取り専用アカウント）から、エージェント、ルール、SCA、ファイル整合性、マネージャーの状態は Wazuh API（あなたのアカウント）から読みます。",
"ai_split_tip": "ドラッグで幅を変更、ダブルクリックで元に戻す",
"ai_stop": "停止",
"ai_stopped": "停止しました。",
"ai_think_chars": "{n} 文字",
"ai_think_pref": "思考過程を表示",
"ai_think_pref_tip": "モデルの作業中に思考過程を表示します（オフのときは折りたたまれ、クリックで開きます）",
"ai_think_title": "モデルの思考過程",
"ai_timeline": "タイムライン",
"ai_timeline_more": "ほかに {n} 行あります（未表示）",
"ai_timeline_tip": "この表の時刻をタイムラインで表示",
"ai_tip_how1": "期間を指定します。「過去 24 時間」「昨日の 02:00 から 04:00」など。",
"ai_tip_how2": "わかっていれば、エージェント、アカウント、IP、ルール ID を書いてください。",
"ai_tip_how3": "一度に 1 つずつ聞き、回答の下の提案から掘り下げます。",
"ai_tip_how4": "比べたいときは表に、経過を見たいときは時系列で、と頼んでください。",
"ai_tip_ops1": "Wazuh クラスターは今正常ですか？停止しているデーモンやマネージャーのエラーはありますか？",
"ai_tip_ops2": "切断されているエージェントはどれで、いつからですか？",
"ai_tip_ops3": "過去 24 時間のアラート数の推移は？急増した時間帯はありましたか？どのエージェントからですか？",
"ai_tip_ops4": "過去 7 日間で最も多く発報したルールは？どれがノイズに見えますか？",
"ai_tip_ops5": "SCA スコアが最も低いエージェントは？どのチェックが失敗しましたか？",
"ai_tip_sec1": "過去 24 時間でログイン失敗が最も多い外部 IP は？それぞれ何個のアカウントを試しましたか？",
"ai_tip_sec2": "過去 7 日間に 00:00〜06:00 にログインに成功したアカウントはありますか？アカウント、送信元、エージェント、時刻を挙げてください。",
"ai_tip_sec3": "過去 24 時間のレベル 12 以上のアラートは？ルールとエージェントでまとめ、危険度の高い順に。",
"ai_tip_sec4": "198.51.100.150 は過去 7 日間に何をしましたか？時系列で挙げてください。",
"ai_tip_sec5": "過去 7 日間に /etc や authorized_keys で変更されたファイルは？どのエージェントで、誰が？",
"ai_tip_trail1": "アカウント jason の過去 24 時間の全エージェントでの行動（ログイン、sudo、Windows ログオン、ファイル変更）を時系列で分析してください。",
"ai_tip_trail2": "jason は今週どの IP から、どのエージェントにログインしましたか？",
"ai_tip_trail3": "過去 24 時間に 3 台を超えるエージェントでログインに失敗したアカウントは？",
"ai_tip_trail4": "今日の jason のログインの前後 30 分に、ログイン失敗、権限変更、新しいアカウントはありましたか？",
"ai_tip_vuln1": "Critical と High の脆弱性は？パッケージ別に、それぞれ何台のホストにありますか？",
"ai_tip_vuln2": "openssl が入っているエージェントとそのバージョンは？",
"ai_tip_vuln3": "最も多くのエージェントに影響する CVE は？",
"ai_tip_vuln4": "Linux エージェントで待ち受けているポートと、そのプロセスは？",
"ai_tips": "質問の例",
"ai_tips_cat_how": "よい回答を得るコツ",
"ai_tips_cat_ops": "Wazuh の運用",
"ai_tips_cat_sec": "セキュリティ調査",
"ai_tips_cat_trail": "アカウントの足跡",
"ai_tips_cat_vuln": "脆弱性とインベントリ",
"ai_tips_intro": "クリックすると入力欄に入ります。ホスト、アカウント、期間を必要に応じて変えてから送信してください。",
"ai_tn_agent_info": "エージェント詳細",
"ai_tn_aggregate": "集計",
"ai_tn_ai_analyses": "AI 分析",
"ai_tn_ai_analysis": "AI 分析の詳細",
"ai_tn_ai_proposals": "AI の対応提案",
"ai_tn_alerts_over_time": "アラートの推移",
"ai_tn_cluster_status": "マネージャーの状態",
"ai_tn_count_alerts": "アラート数",
"ai_tn_fim_files": "ファイル整合性",
"ai_tn_find_fields": "フィールドを探す",
"ai_tn_get_decoders": "デコーダー定義",
"ai_tn_get_rules": "ルール定義",
"ai_tn_inventory": "インベントリ",
"ai_tn_list_agents": "エージェント一覧",
"ai_tn_list_groups": "グループ一覧",
"ai_tn_manager_logs": "マネージャーのログ",
"ai_tn_read_result": "保持した結果を読む",
"ai_tn_sample_alerts": "アラートの例",
"ai_tn_sca_checks": "SCA チェック",
"ai_tn_summarize_alerts": "アラートのまとめ",
"ai_tn_top_values": "上位の値",
"ai_tn_vulnerabilities": "脆弱性",
"ai_tokens": "{n} トークン",
"ai_tool_elapsed_tip": "この参照にかかった時間",
"ai_tool_src_api": "Wazuh API（あなたのアカウント）",
"ai_tool_src_indexer": "Wazuh indexer（読み取り専用アカウント）",
"ai_tool_src_own": "jt-wazuh-mgr 自身の AI 記録",
"ai_tool_took": "{s} かかりました",
"ai_tn_web_search": "ウェブ検索",
"ai_tool_src_web": "サイトの検索サーバー経由の公開ウェブ検索",
"ai_tool_src_intel": "サイトの脅威インテリジェンス（MISP、Cortex）",
"ai_tool_src_cve": "CVE の公式記録（NVD、CISA KEV、Microsoft）",
"ai_tn_cve_lookup": "CVE 記録",
"ai_call_cve": "CVE 記録",
"ai_call_kev": "実際に悪用されている（CISA KEV）",
"ai_call_cve_none": "どの情報源にもない ID",
"ai_tn_intel_lookup": "脅威インテリジェンス照会",
"ai_tool_src_mcpw": "mcp_wazuh（あなたの Wazuh API アカウント）",
"ai_call_pages": "見つかったページ（公開ウェブ：信頼できないテキスト）",
"ai_truncated": "この回答は不完全です。モデルが長さの上限で止まりました。",
"ai_check_no_data": "この回答には数値がありますが、そのためのデータは照会されていません。数値はモデルが出したもので、根拠にはできません。",
"ai_check_all_failed": "この回答には数値やアドレスがありますが、そのためのクエリはすべて失敗しました。モデルが出したもので、根拠にはできません。",
"ai_call_expired": "これらのアラートはインデクサーの保存期間を過ぎています（最も古いアラートは {d}）。ダッシュボードのリンクを開いても何も表示されません。",
"ai_call_partial_kept": "この期間の一部はインデクサーの保存期間を過ぎています（最も古いアラートは {d}）。ダッシュボードには残っている分だけが表示されます。",
"ai_check_partial": "{n} 件の集計結果が上限に達しました（下の呼び出し記録を参照）。上限を超えたグループは回答に含まれていません。上限を上げるか、質問を絞って聞き直してください。",
"ai_check_tool_failed": "{n} 件のクエリが失敗しました（下の呼び出し記録を参照）。回答にはデータが欠けている可能性があります。クエリの失敗は「該当なし」とは違います。",
"ai_check_numbers": "次の数値やアドレスはどのクエリ結果にもありません：{v}。結果から計算した値か、誤りの可能性があります。下の呼び出し記録で確認してください。",
"ai_unanswered": "この質問には回答がありません。サービスが再起動したか、回答が失敗または停止されました。",
"ai_unanswered_stopped": "この質問は回答される前に中止されました。",
"ai_unpin": "固定を解除",
"ai_usage": "サイト全体 本日 {d}/今月 {m}",
"ai_usage_mine": "自分 本日 {d}/今月 {m}",
"ai_usage_tip": "AI チャットと AI 分析で使ったトークン",
"ai_wz_user_tip": "回答はこのアカウントで Wazuh API を読みます。このアカウントで読めないものは AI も読めません。",
"btn_cancel": "キャンセル",
"btn_close": "閉じる",
"btn_delete": "削除",
"btn_save": "保存",
"sec_btn_settings": "設定",
"sec_colon": "：",
"srv_busy": "AI は他の質問に回答中です。1 分後にもう一度お試しください",
"srv_conv_not_found": "会話が見つかりません",
"srv_llm_down": "LLM サーバーに接続できません",
"srv_llm_timeout": "LLM サーバーが {1} 秒以内に応答しませんでした",
"srv_loop": "モデルが同じ内容を繰り返したため停止しました",
"srv_no_answer": "モデルが回答を返しませんでした",
"srv_nothing_again": "もう一度回答する質問がありません",
"srv_nothing_running": "この会話では何も実行していません",
"srv_pin_full": "ピン留めできる会話は最大 {1} 件です",
"srv_still_answering": "この会話はまだ前の質問に回答中です",
"srv_token_limit": "トークンの上限に達しました",
"srv_too_long": "質問が長すぎます"
},
"zh-TW": {
"ai_act_copy": "複製",
"ai_act_copy_code": "複製程式碼",
"ai_act_copy_query": "複製查詢",
"ai_act_copy_table": "複製表格（可直接貼到試算表）",
"ai_act_copy_table_md": "複製為 Markdown 表格",
"ai_act_edit": "編輯後再問一次",
"ai_act_retry": "重新回答",
"ai_answer_now": "回答這個問題",
"ai_call_count": "{n} 筆",
"ai_call_empty": "查無資料",
"ai_call_empty_tip": "這個查詢在它的時間範圍內沒有找到任何資料，不用再到 Wazuh Dashboard 確認",
"ai_call_failed": "失敗",
"ai_call_open": "在 Wazuh Dashboard 開啟",
"ai_call_rows": "{n} 列",
"ai_call_word": "讀取 {q} 的欄位並尋找「{w}」，出現在：",
"ai_call_word_n": "{n} 筆",
"ai_call_word_none": "讀取 {q} 的欄位，其中找不到「{w}」。",
"ai_call_word_plain": "讀取 {q} 的欄位並尋找「{w}」。",
"ai_calls_n": "{n} 次查詢",
"ai_calls_note": "請確認每個查詢都包含你要的條件。「在 Wazuh Dashboard 開啟」會用同樣的查詢和時間範圍搜尋告警。",
"ai_calls_title": "AI 查詢了什麼",
"ai_chart_idea_title": "請它畫出這張圖",
"ai_chart_ideas": "畫成圖表",
"ai_code": "程式碼",
"ai_code_fold": "收合",
"ai_code_unfold": "展開（{n} 行）",
"ai_conv_more": "顯示更早的對話",
"ai_conv_none_found": "沒有符合的對話",
"ai_conv_running": "回答中…",
"ai_conv_search": "搜尋對話",
"ai_delete_msg": "確定刪除這段對話？刪除後無法復原。",
"ai_delete_title": "刪除對話",
"ai_disclaimer": "答案依工具查回的資料產生，但模型仍可能出錯：採取行動前請先在 Wazuh Dashboard 核對數字。",
"ai_empty": "問一個關於 Wazuh 告警、代理程式或弱點的問題，例如：",
"ai_enter_hint": "{keys} 送出",
"ai_ex1": "過去 24 小時哪些代理程式的 12 級以上告警最多？是哪些規則？",
"ai_ex2": "過去 24 小時哪些外部 IP 登入失敗最多？對哪些代理程式、用了哪些帳號？",
"ai_ex3": "目前有哪些 Critical 弱點？在哪些主機上？",
"ai_ex_incident": "{a} 上的規則 {r}：{d}",
"ai_export": "下載為 Markdown",
"ai_failed": "沒有答案：",
"ai_followup_title": "點一下直接詢問",
"ai_followups": "接著可以問",
"ai_grp_older": "更早",
"ai_grp_pinned": "已釘選",
"ai_grp_today": "今天",
"ai_grp_week": "過去 7 天",
"ai_grp_yesterday": "昨天",
"ai_input_ph": "例如：過去 24 小時哪些代理程式的 12 級以上告警最多？",
"ai_level": "等級 {n}",
"ai_llm_external": "外部 LLM：告警資料會離開內網",
"ai_llm_pick_tip": "由哪一台 LLM 伺服器回答（記在這個瀏覽器）",
"ai_llm_private": "LLM 位於內網",
"ai_llm_private_tip": "LLM 伺服器位於內網：工具查回的告警資料不會離開內網。",
"ai_md_answer": "回答",
"ai_md_exported": "匯出時間：{t}",
"ai_md_query": "查詢",
"ai_md_question": "問題",
"ai_md_range": "時間範圍（UTC）",
"ai_md_result": "結果",
"ai_md_tool": "工具",
"ai_mermaid_fix_ask": "上一則回答裡的 Mermaid 圖語法有誤，畫不出來（錯誤：{e}）。請只修正這張圖的語法，重新給出完整的 mermaid 區塊。",
"ai_meta_elapsed": "回答花費時間",
"ai_meta_tokens": "用掉的 token",
"ai_meta_tools": "{n} 個工具",
"ai_model": "模型",
"ai_new_chat": "新對話",
"ai_no_convs": "還沒有對話。",
"ai_no_indexer": "尚未設定 indexer 連線：只能用 Wazuh API 回答（看不到告警、弱點與資產清單）。",
"ai_note_context_full": "模型的上下文已滿，以目前取得的資料作答。",
"ai_note_empty_retry": "模型一開始沒有回答，已自動重問。",
"ai_note_loop_answer": "回答開始重複，已在重複處截斷。",
"ai_note_repeated_calls": "模型一直重複同樣的查詢，已要求它直接回答。",
"ai_off": "AI 問答未開啟",
"ai_off_hint": "AI 問答未開啟。請到「AI 應變 > 設定」加入 LLM 伺服器並開啟 AI 問答。",
"ai_on": "AI 問答已開啟",
"ai_ph_composing": "撰寫答案中…",
"ai_ph_continuing": "回答被截斷，正在請模型接著回答…",
"ai_ph_empty_retry": "模型沒有回答，自動重試（第 {n} 次，最多 {m} 次）…",
"ai_ph_loop_retry": "模型在重複同樣的思考，已要求它直接回答…",
"ai_ph_model": "{m}，上下文 {n} tokens",
"ai_ph_thinking": "模型思考中（第 {n} 輪）…",
"ai_ph_tool": "查詢中：{t}",
"ai_ph_waiting_model": "排隊等候模型伺服器：還沒開始處理這個問題（可能正在處理其他請求）…",
"ai_ph_writing": "回答中…",
"ai_pin": "釘選到最上方",
"ai_pin_full": "最多只能釘選 {n} 個對話",
"ai_prefill_incident": "說明代理程式 {a} 過去 24 小時規則 {r}（{d}）的告警：發生了什麼事？來源是哪裡？是不是攻擊？我應該檢查什麼？",
"ai_preview": "預覽",
"ai_preview_download": "下載",
"ai_preview_live": "撰寫中…",
"ai_preview_narrow": "回到對話旁邊",
"ai_preview_note": "在隔離環境執行：無法連網，也無法存取本頁與您的登入。",
"ai_preview_open": "在新分頁開啟",
"ai_preview_tip": "在預覽窗格開啟",
"ai_preview_title_html": "HTML 預覽",
"ai_preview_title_markdown": "Markdown 預覽",
"ai_preview_title_mermaid": "Mermaid 圖表",
"ai_preview_title_svg": "SVG 預覽",
"ai_preview_wide": "使用整個對話區",
"ai_q_stopped": "已取消",
"ai_rename": "重新命名",
"ai_send": "送出",
"ai_side_fold": "收合對話清單",
"ai_side_unfold": "展開對話清單",
"ai_sources": "Indexer + Wazuh API",
"ai_sources_api": "僅 Wazuh API",
"ai_sources_web": " + 網路搜尋",
"ai_sources_tip": "答案的來源：告警、弱點與資產清單來自 Wazuh indexer（唯讀帳號）；代理程式、規則、SCA、檔案完整性與 manager 狀態來自 Wazuh API（用你的帳號）。",
"ai_split_tip": "拖拉調整寬度，按兩下還原",
"ai_stop": "停止",
"ai_stopped": "已停止。",
"ai_think_chars": "{n} 字",
"ai_think_pref": "顯示思考過程",
"ai_think_pref_tip": "模型作答時顯示它的思考過程（關閉時預設折起，點一下即可展開）",
"ai_think_title": "模型思考過程",
"ai_timeline": "時間軸",
"ai_timeline_more": "另有 {n} 列未畫出",
"ai_timeline_tip": "把這個表格的時間畫成時間軸",
"ai_tip_how1": "指明時間範圍：「過去 24 小時」、「昨天 02:00 到 04:00」。",
"ai_tip_how2": "知道的話，寫出代理程式、帳號、IP 或規則編號。",
"ai_tip_how3": "一次問一件事，再用回答下方的建議往下問。",
"ai_tip_how4": "想比較時請它列成表格；想看事件經過時請它依時間排序。",
"ai_tip_ops1": "Wazuh 叢集現在健康嗎？有沒有沒在執行的服務、manager 記錄有沒有錯誤？",
"ai_tip_ops2": "哪些代理程式已斷線？從什麼時候開始？",
"ai_tip_ops3": "過去 24 小時告警數量的變化如何？有沒有突然暴增的時段？來自哪個代理程式？",
"ai_tip_ops4": "過去 7 天觸發最多的規則是哪些？哪些看起來是雜訊？",
"ai_tip_ops5": "哪些代理程式的組態評估（SCA）分數最低？哪些檢查沒有通過？",
"ai_tip_sec1": "過去 24 小時哪些外部 IP 登入失敗最多？各嘗試了幾個帳號？",
"ai_tip_sec2": "過去 7 天有沒有帳號在 00:00 到 06:00 之間成功登入？列出帳號、來源、代理程式和時間。",
"ai_tip_sec3": "過去 24 小時有哪些 12 級以上的告警？依規則和代理程式分組，風險最高的排前面。",
"ai_tip_sec4": "198.51.100.150 過去 7 天做了什麼？依時間順序列出。",
"ai_tip_sec5": "過去 7 天 /etc 或 authorized_keys 有哪些檔案被修改？在哪些代理程式上、是誰改的？",
"ai_tip_trail1": "請分析帳號 jason 過去 24 小時在所有代理程式上的行為（登入、sudo、Windows 登入、檔案變更），依時間排序。",
"ai_tip_trail2": "jason 這週從哪些 IP、在哪些代理程式上成功登入？",
"ai_tip_trail3": "過去 24 小時有哪些帳號在 3 台以上的代理程式登入失敗？",
"ai_tip_trail4": "jason 今天每次登入的前後 30 分鐘內，有沒有登入失敗、權限變更或新增帳號？",
"ai_tip_vuln1": "有哪些 Critical 與 High 弱點？依套件分組，各在幾台主機上？",
"ai_tip_vuln2": "哪些代理程式裝了 openssl？各是哪個版本？",
"ai_tip_vuln3": "哪個 CVE 影響的代理程式最多？",
"ai_tip_vuln4": "Linux 代理程式上有哪些連接埠在監聽？分別是哪個程序？",
"ai_tips": "問題範例",
"ai_tips_cat_how": "寫問題的訣竅",
"ai_tips_cat_ops": "Wazuh 維運",
"ai_tips_cat_sec": "資安調查",
"ai_tips_cat_trail": "帳號軌跡",
"ai_tips_cat_vuln": "弱點與資產",
"ai_tips_intro": "點一下會帶進輸入框，可以先改成你的主機、帳號或時間範圍再送出。",
"ai_tn_agent_info": "單一代理程式",
"ai_tn_aggregate": "分組統計",
"ai_tn_ai_analyses": "AI 分析記錄",
"ai_tn_ai_analysis": "單一 AI 分析",
"ai_tn_ai_proposals": "AI 處置建議",
"ai_tn_alerts_over_time": "告警時間分布",
"ai_tn_cluster_status": "Manager 狀態",
"ai_tn_count_alerts": "計算告警數",
"ai_tn_fim_files": "檔案完整性",
"ai_tn_find_fields": "找出欄位",
"ai_tn_get_decoders": "解碼器定義",
"ai_tn_get_rules": "規則定義",
"ai_tn_inventory": "資產清單",
"ai_tn_list_agents": "代理程式清單",
"ai_tn_list_groups": "群組清單",
"ai_tn_manager_logs": "Manager 記錄",
"ai_tn_read_result": "讀取保留的結果",
"ai_tn_sample_alerts": "告警樣本",
"ai_tn_sca_checks": "組態評估",
"ai_tn_summarize_alerts": "告警歸納",
"ai_tn_top_values": "前幾名的值",
"ai_tn_vulnerabilities": "弱點",
"ai_tokens": "{n} 個 token",
"ai_tool_elapsed_tip": "這次查詢花費的時間",
"ai_tool_src_api": "Wazuh API（用你的帳號）",
"ai_tool_src_indexer": "Wazuh indexer（唯讀帳號）",
"ai_tool_src_own": "jt-wazuh-mgr 自己的 AI 記錄",
"ai_tool_took": "花了 {s}",
"ai_tn_web_search": "網路搜尋",
"ai_tool_src_web": "透過本站搜尋伺服器的公開網路搜尋",
"ai_tool_src_intel": "本站的威脅情資（MISP、Cortex）",
"ai_tool_src_cve": "CVE 官方記錄（NVD、CISA KEV、Microsoft）",
"ai_tn_cve_lookup": "CVE 記錄",
"ai_call_cve": "CVE 記錄",
"ai_call_kev": "已遭實際利用（CISA KEV）",
"ai_call_cve_none": "沒有任何來源有這個編號",
"ai_tn_intel_lookup": "威脅情資查詢",
"ai_tool_src_mcpw": "mcp_wazuh，使用您的 Wazuh API 帳號",
"ai_call_pages": "找到的網頁（公開網路：不可信的文字）",
"ai_truncated": "這個回答不完整：模型在長度上限處停止。",
"ai_check_no_data": "這個回答有數字，但沒有查詢任何資料：數字只是模型說的，不能當作依據。",
"ai_check_all_failed": "這個回答有數字或位址，但它的查詢全部失敗：內容只是模型說的，不能當作依據。",
"ai_call_expired": "這些告警已超過 indexer 的保留期限（最舊的告警是 {d}），開啟看板連結會是空白結果。",
"ai_call_partial_kept": "這段時間有一部分已超過 indexer 的保留期限（最舊的告警是 {d}），看板只會顯示剩下的部分。",
"ai_check_partial": "有 {n} 個分組結果達到上限（見下方的呼叫記錄），超過上限的分組不在回答裡；請提高上限或縮小問題範圍再問一次。",
"ai_check_tool_failed": "有 {n} 個查詢失敗（見下方的呼叫記錄），回答可能少了資料；查詢失敗不等於查無資料。",
"ai_check_numbers": "這些數字或位址不在任何查詢結果裡：{v}。可能是由結果計算出來的，也可能是錯的，請對照下方的呼叫記錄。",
"ai_unanswered": "這個問題沒有回答：服務曾重新啟動，或回答失敗、被停止。",
"ai_unanswered_stopped": "這個問題在回答前被你取消了。",
"ai_unpin": "取消釘選",
"ai_usage": "全站 今日 {d}/本月 {m}",
"ai_usage_mine": "我的 今日 {d}/本月 {m}",
"ai_usage_tip": "AI 問答與 AI 分析用掉的 token",
"ai_wz_user_tip": "回答以這個帳號讀取 Wazuh API：這個帳號看不到的，AI 也看不到。",
"btn_cancel": "取消",
"btn_close": "關閉",
"btn_delete": "刪除",
"btn_save": "儲存",
"sec_btn_settings": "設定",
"sec_colon": "：",
"srv_busy": "AI 正在回答其他問題，請一分鐘後再試",
"srv_conv_not_found": "找不到這段對話",
"srv_llm_down": "連不上 LLM 伺服器",
"srv_llm_timeout": "LLM 伺服器在 {1} 秒內沒有回應",
"srv_loop": "模型一直重複自己，已停止",
"srv_no_answer": "模型沒有給出答案",
"srv_nothing_again": "沒有需要重新回答的問題",
"srv_nothing_running": "這段對話目前沒有在回答",
"srv_pin_full": "最多只能釘選 {1} 個對話",
"srv_still_answering": "這段對話還在回答上一個問題",
"srv_token_limit": "Token 額度已用完",
"srv_too_long": "問題太長"
}
};
const AIC_ICONS = {
"chat": "<svg width=\"18\" height=\"18\" viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.5\" stroke-linecap=\"round\" stroke-linejoin=\"round\"><path d=\"M7 12L17 12\"/><path d=\"M7 8L13 8\"/><path d=\"M3 20.29V5C3 3.89543 3.89543 3 5 3H19C20.1046 3 21 3.89543 21 5V15C21 16.1046 20.1046 17 19 17H7.96125C7.35368 17 6.77906 17.2762 6.39951 17.7506L4.06852 20.6643C3.71421 21.1072 3 20.8567 3 20.29Z\"/></svg>",
"check": "<svg width=\"18\" height=\"18\" viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.5\" stroke-linecap=\"round\" stroke-linejoin=\"round\"><path d=\"M5 13l4 4L19 7\"/></svg>",
"chevron_down": "<svg width=\"18\" height=\"18\" viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.5\" stroke-linecap=\"round\" stroke-linejoin=\"round\"><path d=\"M6 9L12 15L18 9\"/></svg>",
"clock": "<svg width=\"18\" height=\"18\" viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.5\" stroke-linecap=\"round\" stroke-linejoin=\"round\"><path d=\"M12 6L12 12L18 12\"/><path d=\"M12 22C17.5228 22 22 17.5228 22 12C22 6.47715 17.5228 2 12 2C6.47715 2 2 6.47715 2 12C2 17.5228 6.47715 22 12 22Z\"/></svg>",
"close": "<svg width=\"18\" height=\"18\" viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.5\" stroke-linecap=\"round\" stroke-linejoin=\"round\"><line x1=\"18\" y1=\"6\" x2=\"6\" y2=\"18\"/><line x1=\"6\" y1=\"6\" x2=\"18\" y2=\"18\"/></svg>",
"collapse": "<svg width=\"18\" height=\"18\" viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.5\" stroke-linecap=\"round\" stroke-linejoin=\"round\"><path d=\"M20 20L15 15M15 15V19M15 15H19\"/><path d=\"M4 20L9 15M9 15V19M9 15H5\"/><path d=\"M20 4L15 9M15 9V5M15 9H19\"/><path d=\"M4 4L9 9M9 9V5M9 9H5\"/></svg>",
"copy": "<svg width=\"18\" height=\"18\" viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.5\" stroke-linecap=\"round\" stroke-linejoin=\"round\"><rect x=\"8\" y=\"8\" width=\"12\" height=\"12\" rx=\"2\"/><path d=\"M16 8V6a2 2 0 0 0-2-2H6a2 2 0 0 0-2 2v8a2 2 0 0 0 2 2h2\"/></svg>",
"db": "<svg width=\"18\" height=\"18\" viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.5\" stroke-linecap=\"round\" stroke-linejoin=\"round\"><path d=\"M4 6V12C4 12 4 15 11 15C18 15 18 12 18 12V6\"/><path d=\"M11 3C18 3 18 6 18 6C18 6 18 9 11 9C4 9 4 6 4 6C4 6 4 3 11 3Z\"/><path d=\"M11 21C4 21 4 18 4 18V12\"/><path d=\"M19 16V22M19 22L22 19M19 22L16 19\"/></svg>",
"download": "<svg width=\"18\" height=\"18\" viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.5\" stroke-linecap=\"round\" stroke-linejoin=\"round\"><path d=\"M6 20L18 20\"/><path d=\"M12 4V16M12 16L15.5 12.5M12 16L8.5 12.5\"/></svg>",
"expand": "<svg width=\"18\" height=\"18\" viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.5\" stroke-linecap=\"round\" stroke-linejoin=\"round\"><path d=\"M9 9L4 4M4 4V8M4 4H8\"/><path d=\"M15 9L20 4M20 4V8M20 4H16\"/><path d=\"M9 15L4 20M4 20V16M4 20H8\"/><path d=\"M15 15L20 20M20 20V16M20 20H16\"/></svg>",
"eye": "<svg width=\"16\" height=\"16\" viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.5\" stroke-linecap=\"round\" stroke-linejoin=\"round\"><path d=\"M3 12C3 12 5.5 5 12 5C18.5 5 21 12 21 12C21 12 18.5 19 12 19C5.5 19 3 12 3 12Z\"/><path d=\"M12 15C13.657 15 15 13.657 15 12C15 10.343 13.657 9 12 9C10.343 9 9 10.343 9 12C9 13.657 10.343 15 12 15Z\"/></svg>",
"info": "<svg width=\"18\" height=\"18\" viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.5\" stroke-linecap=\"round\" stroke-linejoin=\"round\"><circle cx=\"12\" cy=\"12\" r=\"10\"/><path d=\"M12 11.5V16.5\"/><path d=\"M12 7.51L12.01 7.499\"/></svg>",
"light_bulb": "<svg width=\"18\" height=\"18\" viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.5\" stroke-linecap=\"round\" stroke-linejoin=\"round\"><path d=\"M9 18H15\"/><path d=\"M10 21H14\"/><path d=\"M9 15C9 13 8.5 12.5 7.5 11.5C6.5 10.5 6.02 9.49 6 8C5.95 4.95 8 3 12 3C16 3 18.05 4.95 18 8C17.98 9.49 17.5 10.5 16.5 11.5C15.5 12.5 15 13 15 15\"/></svg>",
"lock": "<svg width=\"18\" height=\"18\" viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.5\" stroke-linecap=\"round\" stroke-linejoin=\"round\"><path d=\"M16 12H17.4C17.731 12 18 12.269 18 12.6V21.4C18 21.731 17.731 22 17.4 22H6.6C6.269 22 6 21.731 6 21.4V12.6C6 12.269 6.269 12 6.6 12H8M16 12V8C16 5.791 14.209 4 12 4C9.791 4 8 5.791 8 8V12M16 12H8\"/></svg>",
"markdown": "<svg width=\"18\" height=\"18\" viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.5\" stroke-linecap=\"round\" stroke-linejoin=\"round\"><rect x=\"2\" y=\"5\" width=\"20\" height=\"14\" rx=\"2\"/><path d=\"M6 15V9l3 3 3-3v6\"/><path d=\"M17 9v6m-2-2 2 2 2-2\"/></svg>",
"open_window": "<svg width=\"18\" height=\"18\" viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.5\" stroke-linecap=\"round\" stroke-linejoin=\"round\"><path d=\"M21 3L15 3M21 3L12 12M21 3V9\" /><path d=\"M21 13V19C21 20.1046 20.1046 21 19 21H5C3.89543 21 3 20.1046 3 19V5C3 3.89543 3.89543 3 5 3H11\" /></svg>",
"pin": "<svg width=\"18\" height=\"18\" viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.5\" stroke-linecap=\"round\" stroke-linejoin=\"round\"><path d=\"M9.5 14.5L3 21\"/><path d=\"M5.00007 9.48528L14.1925 18.6777L15.8895 16.9806L15.4974 13.1944L21.0065 8.5211L15.1568 2.67141L10.4834 8.18034L6.69713 7.78823L5.00007 9.48528Z\"/></svg>",
"pin_off": "<svg width=\"18\" height=\"18\" viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.5\" stroke-linecap=\"round\" stroke-linejoin=\"round\"><path d=\"M9.5 14.5L3 21\"/><path d=\"M7.67602 7.8896L6.69713 7.78823L5.00007 9.48528L14.1925 18.6777L15.8895 16.9806L15.7879 16M11.4847 7L15.1568 2.67141L21.0065 8.5211L16.6991 12.175\"/><path d=\"M3 3L21 21\"/></svg>",
"plus": "<svg width=\"18\" height=\"18\" viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.5\" stroke-linecap=\"round\" stroke-linejoin=\"round\"><path d=\"M6 12H12M18 12H12M12 12V6M12 12V18\"/></svg>",
"refresh": "<svg width=\"18\" height=\"18\" viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.5\" stroke-linecap=\"round\" stroke-linejoin=\"round\"><path d=\"M21.168 8C19.625 4.468 16.1 2 12 2C6.815 2 2.551 5.947 2.049 11\"/><path d=\"M17 8H21.4C21.731 8 22 7.731 22 7.4V3\"/><path d=\"M2.881 16C4.425 19.532 7.949 22 12.049 22C17.235 22 21.498 18.053 22 13\"/><path d=\"M7.049 16H2.649C2.318 16 2.049 16.269 2.049 16.6V21\"/></svg>",
"report": "<svg width=\"18\" height=\"18\" viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.5\" stroke-linecap=\"round\" stroke-linejoin=\"round\"><path d=\"M4 4v16h16\"/><path d=\"M8 16v-4\"/><path d=\"M13 16V8\"/><path d=\"M18 16v-6\"/></svg>",
"search": "<svg width=\"18\" height=\"18\" viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.5\" stroke-linecap=\"round\" stroke-linejoin=\"round\"><path d=\"M17 17L21 21\"/><path d=\"M19 11C19 15.4183 15.4183 19 11 19C6.58172 19 3 15.4183 3 11C3 6.58172 6.58172 3 11 3C15.4183 3 19 6.58172 19 11Z\"/></svg>",
"send": "<svg width=\"18\" height=\"18\" viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.5\" stroke-linecap=\"round\" stroke-linejoin=\"round\"><path d=\"M22 12L3 20L6.5625 12L3 4L22 12Z\"/><path d=\"M6.5 12L22 12\"/></svg>",
"server": "<svg width=\"18\" height=\"18\" viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.5\" stroke-linecap=\"round\" stroke-linejoin=\"round\"><path d=\"M6 18.01L6.01 17.999\"/><path d=\"M6 6.01L6.01 5.999\"/><path d=\"M2 9.4V2.6C2 2.269 2.269 2 2.6 2H21.4C21.731 2 22 2.269 22 2.6V9.4C22 9.731 21.731 10 21.4 10H2.6C2.269 10 2 9.731 2 9.4Z\"/><path d=\"M2 21.4V14.6C2 14.269 2.269 14 2.6 14H21.4C21.731 14 22 14.269 22 14.6V21.4C22 21.731 21.731 22 21.4 22H2.6C2.269 22 2 21.731 2 21.4Z\"/></svg>",
"settings": "<svg width=\"18\" height=\"18\" viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.5\" stroke-linecap=\"round\" stroke-linejoin=\"round\"><path d=\"M12 15C13.657 15 15 13.657 15 12C15 10.343 13.657 9 12 9C10.343 9 9 10.343 9 12C9 13.657 10.343 15 12 15Z\"/><path d=\"M19.622 10.395L18.525 7.72198L20 6L18 4L16.28 5.47502L13.607 4.37799L12.98 2H10.993L10.35 4.39902L7.72501 5.49599L6 4L4 6L5.48502 7.71499L4.38799 10.389L2 11V13L4.392 13.639L5.49001 16.31L4 18L6 20L7.72999 18.521L10.368 19.617L11 22H13L13.6 19.631L16.271 18.538L18 20L20 18L18.525 16.277L19.615 13.604L21.997 12.983L22 11L19.622 10.395Z\"/></svg>",
"shield": "<svg width=\"18\" height=\"18\" viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.5\" stroke-linecap=\"round\" stroke-linejoin=\"round\"><path d=\"M8.5 11.5L11.5 14.5L16.5 9.5\"/><path d=\"M5 18L3.13 4.913C3.056 4.395 3.394 3.912 3.904 3.799L11.566 2.096C11.852 2.033 12.148 2.033 12.434 2.096L20.096 3.799C20.606 3.912 20.944 4.395 20.87 4.913L19 18C18.929 18.495 18.5 21.5 12 21.5C5.5 21.5 5.071 18.495 5 18Z\"/></svg>",
"sidebar_collapse": "<svg width=\"18\" height=\"18\" viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.5\" stroke-linecap=\"round\" stroke-linejoin=\"round\"><path d=\"M19 21L5 21C3.89543 21 3 20.1046 3 19L3 5C3 3.89543 3.89543 3 5 3L19 3C20.1046 3 21 3.89543 21 5L21 19C21 20.1046 20.1046 21 19 21Z\" /><path d=\"M7.25 10L5.5 12L7.25 14\" /><path d=\"M9.5 21V3\" /></svg>",
"sidebar_expand": "<svg width=\"18\" height=\"18\" viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.5\" stroke-linecap=\"round\" stroke-linejoin=\"round\"><path d=\"M19 21L5 21C3.89543 21 3 20.1046 3 19L3 5C3 3.89543 3.89543 3 5 3L19 3C20.1046 3 21 3.89543 21 5L21 19C21 20.1046 20.1046 21 19 21Z\" /><path d=\"M9.5 21V3\" /><path d=\"M5.5 10L7.25 12L5.5 14\" /></svg>",
"trash": "<svg width=\"18\" height=\"18\" viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.5\" stroke-linecap=\"round\" stroke-linejoin=\"round\"><path d=\"M20 9L18.005 20.3463C17.837 21.303 17.006 22 16.035 22H7.965C6.994 22 6.163 21.303 5.995 20.3463L4 9\"/><path d=\"M21 6L15.375 6M3 6L8.625 6M8.625 6V4C8.625 2.895 9.52 2 10.625 2H13.375C14.48 2 15.375 2.895 15.375 4V6M8.625 6L15.375 6\"/></svg>",
"user": "<svg width=\"18\" height=\"18\" viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.5\" stroke-linecap=\"round\" stroke-linejoin=\"round\"><path d=\"M5 20V19C5 15.134 8.134 12 12 12C15.866 12 19 15.134 19 19V20\"/><path d=\"M12 12C14.209 12 16 10.209 16 8C16 5.791 14.209 4 12 4C9.791 4 8 5.791 8 8C8 10.209 9.791 12 12 12Z\"/></svg>",
"warning": "<svg width=\"18\" height=\"18\" viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.5\" stroke-linecap=\"round\" stroke-linejoin=\"round\"><path d=\"M12 7v6\"/><path d=\"M12 17.01l.01-.011\"/><path d=\"M12 22C17.523 22 22 17.523 22 12C22 6.477 17.523 2 12 2C6.477 2 2 6.477 2 12C2 17.523 6.477 22 12 22Z\"/></svg>"
};
})();
