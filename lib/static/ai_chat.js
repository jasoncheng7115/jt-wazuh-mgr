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

// a list item line: indent, marker, the text after it
const _AI_ITEM = /^(\s*)([-*+]|\d{1,9}[.)])\s+(.*)$/;
const _aiIndent = l => l.match(/^\s*/)[0].replace(/\t/g, '    ').length;
// drop up to n columns of leading spaces (a tab counts 4)
function _aiDedent(l, n) {
    let k = 0, w = 0;
    while (k < l.length && w < n && (l[k] === ' ' || l[k] === '\t')) { w += l[k] === '\t' ? 4 : 1; k++; }
    return l.slice(k);
}

function aiMarkdown(src) {
    return _aiBlocks(esc(src || '').split('\n'), 0);
}

// Block parser. Models write lists the way people do: numbered steps with indented bullets and code
// blocks under them, blank lines between the steps. Each item's indented lines are parsed again as its own
// blocks, so a nested list stays nested, a numbered list keeps its numbers (ol start) across blank lines
// and a ``` block inside an item is a code block, not text.
function _aiBlocks(lines, depth) {
    const out = [];
    let i = 0;
    while (i < lines.length) {
        const ln = lines[i];
        const fence = ln.match(/^(\s*)```/);
        if (fence) {
            const ind = fence[1].length;
            const lang = (ln.trim().slice(3).trim().match(/^[A-Za-z0-9_+-]{1,20}/) || [''])[0].toLowerCase();
            const buf = [];
            i++;
            while (i < lines.length && !/^\s*```/.test(lines[i])) { buf.push(_aiDedent(lines[i], ind)); i++; }
            i++;
            out.push(`<pre class="ai-code"${lang ? ` data-lang="${lang}"` : ''}><code>${buf.join('\n')}</code></pre>`);
            continue;
        }
        if (/^\s*\|.*\|\s*$/.test(ln) && i + 1 < lines.length && /^\s*\|[\s:|-]+\|\s*$/.test(lines[i + 1])) {
            const head = _aiCells(ln).map(_aiInline);
            // every row as wide as the header: a missing cell is empty, extra ones stay in the last cell
            const cells = r => {
                const c = _aiCells(r);
                if (c.length > head.length) c.splice(head.length - 1, c.length, c.slice(head.length - 1).join(' | '));
                while (c.length < head.length) c.push('');
                return c.map(_aiInline);
            };
            i += 2;
            const rows = [];
            // a last row cut off before its closing | is still a row
            while (i < lines.length && /^\s*\|/.test(lines[i])) { rows.push(cells(lines[i])); i++; }
            // a column whose cells are all numbers (counts, %, sizes) is right-aligned and never wraps mid-number
            const isNum = c => !/\d\.\d+\.\d/.test(c) && /^(&lt;|&gt;|[~≈+-])?\s*[\d][\d,.\s]*\s*(%|[KMGT]i?B|ms|s)?$/.test(c);
            const num = head.map((_, k) => rows.length > 0 && rows.every(r => r[k] === undefined || r[k] === '' || isNum(r[k])));
            const cls = k => num[k] ? ' class="num"' : '';
            out.push(`<div class="table-wrap"><table class="ai-table"><thead><tr>${head.map((h, k) => `<th${cls(k)}>${h}</th>`).join('')}</tr></thead>`
                + `<tbody>${rows.map(r => `<tr>${r.map((c, k) => `<td${cls(k)}>${c}</td>`).join('')}</tr>`).join('')}</tbody></table></div>`);
            continue;
        }
        const h = ln.match(/^\s{0,3}(#{1,6})\s+(.*?)(?:\s+#+)?\s*$/);
        if (h) {
            const lv = Math.min(6, h[1].length + 2);
            out.push(`<h${lv} class="ai-h">${_aiInline(h[2])}</h${lv}>`);
            i++;
            continue;
        }
        if (_AI_ITEM.test(ln) && !/^\s*([-*_])(\s*\1){2,}\s*$/.test(ln)) {
            const r = _aiList(lines, i, depth);
            out.push(r.html);
            i = r.next;
            continue;
        }
        if (/^\s{0,3}([-*_])(\s*\1){2,}\s*$/.test(ln)) { out.push('<hr class="ai-hr">'); i++; continue; }
        if (!ln.trim()) { i++; continue; }
        const para = [];
        while (i < lines.length && lines[i].trim() && !/^\s*```|^\s{0,3}#{1,6}\s|^\s*\||^\s{0,3}([-*_])(\s*\1){2,}\s*$/.test(lines[i]) && !_AI_ITEM.test(lines[i])) {
            para.push(_aiInline(lines[i].trim()));
            i++;
        }
        if (para.length) out.push(`<p>${para.join('<br>')}</p>`);
        else { out.push(`<p>${_aiInline(ln)}</p>`); i++; }
    }
    return out.join('');
}

// One list from lines[i]: items with the same indent and the same kind (numbered or not). An item owns
// every following line indented deeper than its marker, blank lines between them, and a plain line right
// after its text (a wrapped sentence). Nesting deeper than 8 levels is flattened (a runaway answer).
function _aiList(lines, i, depth) {
    const first = lines[i].match(_AI_ITEM);
    const ind = _aiIndent(lines[i]);
    const ordered = /\d/.test(first[2]);
    const items = [];
    while (i < lines.length) {
        const m = lines[i].match(_AI_ITEM);
        if (!m || _aiIndent(lines[i]) !== ind || /\d/.test(m[2]) !== ordered) break;
        const cind = ind + m[2].length + 1;
        const body = [m[3]];
        i++;
        let inFence = false;
        while (i < lines.length) {
            const l = lines[i];
            if (inFence) {
                body.push(_aiDedent(l, cind));
                if (/^\s*```/.test(l)) inFence = false;
                i++;
                continue;
            }
            if (!l.trim()) {
                // a blank line stays in the item only when the item goes on after it
                let j = i + 1;
                while (j < lines.length && !lines[j].trim()) j++;
                if (j < lines.length && _aiIndent(lines[j]) > ind) { body.push(''); i++; continue; }
                break;
            }
            const deeper = _aiIndent(l) > ind;
            const lazy = !deeper && body[body.length - 1].trim() !== '' && !_AI_ITEM.test(l)
                && !/^\s*```|^\s{0,3}#{1,6}\s|^\s*\|/.test(l);
            if (!deeper && !lazy) break;
            if (/^\s*```/.test(l)) inFence = true;
            body.push(deeper ? _aiDedent(l, Math.min(cind, _aiIndent(l))) : l.trim());
            i++;
        }
        items.push(body);
        // blank lines between two items of this list do not end it
        let j = i;
        while (j < lines.length && !lines[j].trim()) j++;
        const nx = j < lines.length && lines[j].match(_AI_ITEM);
        if (nx && _aiIndent(lines[j]) === ind && /\d/.test(nx[2]) === ordered) i = j;
        else break;
    }
    const html = items.map(b => {
        let x = depth < 8 ? _aiBlocks(b, depth + 1) : `<p>${b.filter(s => s.trim()).map(s => _aiInline(s.trim())).join('<br>')}</p>`;
        // the item's own first sentence is not a separate paragraph
        x = x.replace(/^<p>([\s\S]*?)<\/p>/, '$1');
        return `<li>${x}</li>`;
    }).join('');
    const n = parseInt(first[2], 10);
    const tag = ordered ? 'ol' : 'ul';
    return { html: `<${tag}${ordered && n !== 1 ? ` start="${n}"` : ''}>${html}</${tag}>`, next: i };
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
        if (window.aicOpenOnInit) {       // a link to a conversation (?c=<id>)
            const id = window.aicOpenOnInit;
            window.aicOpenOnInit = 0;
            await aiOpenConv(id);
        }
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
        ? `<span class="ai-chip ai-chip-ext">${icon('warning', 14)}<span>${esc(t(cur.kind === 'anthropic' ? 'ai_llm_claude' : 'ai_llm_external'))}</span></span>`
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

// one pass, with a function: a description may hold $& or {a}
function _aiIncidentText(key, i) {
    const v = {r: i.rule_id, d: i.description || '', a: i.agent_name || i.agent_id};
    return t(key).replace(/\{([rda])\}/g, (_, k) => v[k]);
}

function aiUseIncident(k) {
    const i = _ai.incidents[Number(k)];
    if (!i) return;
    const inp = document.getElementById('ai-input');
    inp.value = _aiIncidentText('ai_prefill_incident', i);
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
    const ho = document.getElementById('ai-side-ho');
    if (ho) {
        ho.innerHTML = icon('log', 16);
        ho.title = t('ai_ho_btn');
        ho.setAttribute('aria-label', t('ai_ho_btn'));
    }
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
    const seq = _ai.convSeq = (_ai.convSeq || 0) + 1;
    const d = await fetchJSON(`${API}/ai/conversations?${qs}`);
    if (seq !== _ai.convSeq || (_ai.search || '').trim() !== q) return;
    const el = document.getElementById('ai-convs');
    if (!el) return;
    if (!d || d.error) { aiMsg(srvText(d && d.error), 'err'); return; }
    const items = d.items || [];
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
    if (_ai.renaming && document.getElementById('ai-rename')) return;      // being typed in
    const b = (act, ic, key) => `<button type="button" class="ai-act" data-act="${act}" title="${esc(t(key))}" aria-label="${esc(t(key))}">${icon(ic, 15)}</button>`;
    el.innerHTML = _ai.renaming
        ? `<input type="text" id="ai-rename" class="pk-input ai-rename" maxlength="200" value="${esc(c.title || '')}" aria-label="${esc(t('ai_rename'))}">
           <button type="button" class="btn-primary btn-sm" data-act="aiRenameSave">${icon('check', 14)} <span>${esc(t('btn_save'))}</span></button>
           <button type="button" class="btn-secondary btn-sm" data-act="aiRenameCancel"><span>${esc(t('btn_cancel'))}</span></button>`
        : `<span class="ai-head-title" title="${esc(c.title || '')}">${esc(c.title || '—')}</span>
           ${c.server ? `<span class="ai-head-server" title="${esc(t('ai_model'))}">${icon('server', 12)}${esc(c.server)}</span>` : ''}
           <span class="ai-head-acts">${b('aiRenameStart', 'edit', 'ai_rename')}${b('aiExportConv', 'download', 'ai_export')}${(c.messages || []).some(m => m.role === 'assistant' && m.id) ? b('aiSummaryDialog', 'page', 'ai_summary_title') + b('aiCaseDialog', 'log', 'ai_case_title') : ''}${b('aiScheduleDialog', 'clock', 'ai_sched_btn')}</span>`;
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
    const seq = _ai.openSeq = (_ai.openSeq || 0) + 1;
    const d = await fetchJSON(`${API}/ai/conversations/${encodeURIComponent(id)}`);
    if (seq !== _ai.openSeq) return;      // another conversation was chosen meanwhile
    const same = _ai.conv && _ai.conv.id === id;
    if (!d || d.error) {
        aiMsg(srvText(d && d.error), 'err');
        if (!_ai.abort && (same || !_ai.conv)) _aiBusy(false);
        return;
    }
    if (_ai.abort && _ai.conv && !same) { _ai.detached = true; _ai.abort.abort(); _ai.abort = null; }
    const live = _ai.abort && same;
    if (!same) { aiClosePreview(); _ai.renaming = false; }
    _ai.conv = d;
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
        const broke = _ai.broke === (d && d.id);     // the connection broke, the server went on: its answer is here now
        if (broke) _ai.broke = null;
        if (run && run.error === 'Stopped') aiMsg(t('ai_stopped'), 'ok');
        else if (run && run.error && !_aiHasAnswerAfterLastQuestion(d)) aiMsg(t('ai_failed') + srvText(run.error), 'err');
        else if (broke && _aiHasAnswerAfterLastQuestion(d)) aiMsg('');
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
        const d = await fetchJSON(`${API}/ai/conversations/${encodeURIComponent(id)}`, {method: 'DELETE'});
        if (!d || d.error) { aiMsg(srvText(d && d.error), 'err'); aiLoadConvs(); return; }
        aiMsg('');
        if (_ai.conv && _ai.conv.id === id) {
            if (_ai.abort) { _ai.detached = true; _ai.abort.abort(); }
            _ai.conv = null; _ai.renaming = false;
            _aiBusy(false);
            aiClosePreview();
            aiRenderThread();
        }
        aiLoadConvs();
    });
}

function aiNewChat() {
    if (_ai.abort) { _ai.detached = true; _ai.abort.abort(); }
    clearTimeout(_ai.poll);
    _ai.openSeq = (_ai.openSeq || 0) + 1;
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

// A web search: what was looked up, and the pages by title, site and link (http(s) only); the page text is never kept.
function _aiCallPages(x) {
    const ok = (x.pages || []).filter(p => /^https?:\/\//i.test(p.url || ''));
    const head = `<div class="ai-call-pages"><div class="ai-call-pages-h">${icon('search', 12)}<span>${esc(t('ai_call_web').replace('{n}', formatNumber(ok.length)).replace('{q}', () => x.query || ''))}</span></div>`;
    if (!ok.length) return head + `<div class="ai-call-pages-h">${icon('info', 12)}<span>${esc(t('ai_call_web_empty'))}</span></div></div>`;
    return head + `<div class="ai-call-pages-h">${icon('info', 12)}<span>${esc(t('ai_call_pages'))}</span></div><ol>${ok.map(p =>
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
            ${x.query !== undefined && x.name !== 'web_search' ? `<div class="ai-call-qrow"><code class="ai-call-q">${esc(x.query || '*')}</code><button type="button" class="ai-act ai-call-copy" data-act="aiCopyQuery" data-act-event data-args="${esc(JSON.stringify([i, k]))}" title="${esc(t('ai_act_copy_query'))}" aria-label="${esc(t('ai_act_copy_query'))}">${icon('copy', 14)}</button></div>` : ''}
            ${other ? `<div class="ai-call-args">${other}</div>` : ''}
            ${x.name === 'web_search' && x.ok ? _aiCallPages(x) : ''}${(x.cve || []).length ? _aiCallCve(x.cve) : ''}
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
    const head = t(loc.length ? 'ai_call_word' : (x.located ? 'ai_call_word_none' : 'ai_call_word_plain')).replace('{w}', () => word).replace('{q}', () => x.query || '*');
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
        : b('aiCopyMsg', 'copy', 'ai_act_copy') + b('aiRetryMsg', 'refresh', 'ai_act_retry')
          + (m.id && aixChartable(m) ? b('aiDashboardDialog', 'view_grid', 'ai_act_dashboard') : '')
          + (m.id && (m.calls || []).some(c => c && c.ok && c.query && c.name !== 'web_search') ? b('aiAlertDialog', 'bell', 'ai_act_alert') : '')
          + (m.id ? b('aiFalsePositiveDialog', 'eye_closed', 'ai_act_false_positive')
              + `<button type="button" class="ai-act ai-more-btn" data-act="aiMoreToggle" data-arg="${i}" aria-expanded="${_aif.open === m.id}" title="${esc(t('ai_act_more'))}" aria-label="${esc(t('ai_act_more'))}">${icon('chevron_down', 14)}</button>` : '')}</span>`;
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
        if (k === 'unchecked_numbers') return t('ai_check_numbers').replace('{v}', () => v);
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
        const inc = (_ai.incidents || []).map((x, k) => `<button type="button" class="ai-ex ai-ex-inc" data-act="aiUseIncident" data-arg="${k}">${icon('shield', 14)}<span>${esc(_aiIncidentText('ai_ex_incident', x))}</span><span class="ai-lv ai-lv-${x.level >= 12 ? 'hi' : 'mid'}">${esc(t('ai_level').replace('{n}', x.level))}</span></button>`).join('');
        const ex = inc + [1, 2, 3].map(n => `<button type="button" class="ai-ex" data-act="aiUseExample" data-arg="${n}">${icon('chat', 14)}<span>${esc(t('ai_ex' + n))}</span></button>`).join('');
        el.innerHTML = `<div class="ai-empty"><div class="ai-empty-icon">${icon('chat', 26)}</div>
            <p class="ai-empty-h">${esc(t('ai_empty'))}</p><div class="ai-exs">${ex}</div></div>`;
        return;
    }
    const stopped = i => msgs[i].stopped_at && !(msgs[i + 1] && msgs[i + 1].role === 'assistant');
    // where the model stops reading the messages and reads their summary instead
    const compact = _ai.conv.compact || {};
    const cut = compact.text ? msgs.findIndex(m => m.id === compact.upto) : -1;
    const mark = i => i !== cut || cut < 0 ? '' : `<details class="ai-compact"><summary>${icon('archive', 14)}<span>${esc(t('ai_compact_mark').replace('{n}', formatNumber(cut + 1)))}</span></summary>
        <div class="ai-compact-body"><p class="text-muted">${esc(t('ai_compact_note'))}</p>${aiMarkdown(compact.text)}</div></details>`;
    el.innerHTML = msgs.map((m, i) => (m.role === 'user'
        ? `<div class="ai-msg ai-msg-user"><div class="ai-bubble ai-user">${esc(m.content).replace(/\n/g, '<br>')}</div>
            <div class="ai-foot">${stopped(i) ? `<span class="ai-q-stopped">${icon('close', 12)}${esc(t('ai_q_stopped'))}</span>` : ''}${_aiActions(i, m)}${_aiTime(m.created_at)}</div></div>`
        : `<div class="ai-msg ai-msg-bot" data-mid="${esc(String(m.id || ''))}"><div class="ai-bubble ai-bot">${aiMarkdown(m.content)}${m.truncated
            ? `<div class="ai-truncated">${icon('warning', 14)}<span>${esc(t('ai_truncated'))}</span></div>` : ''}${_aiCheckTexts(m).map(c =>
            `<div class="ai-truncated ai-check">${icon('warning', 14)}<span>${esc(c)}</span></div>`).join('')}</div>
            <div class="ai-foot">${_aiTime(m.created_at)}${_aiMeta(m, i)}${_aiActions(i, m)}</div>${aiGraphsHtml(m, i)}${aiMoreHtml(m, i)}${(m.calls || []).length ? _aiCalls(i, m) : ''}${i === msgs.length - 1 ? _aiFollowups(m) + _aiChartIdeas(m) : ''}</div>`) + mark(i)).join('')
        + (_aiUnanswered() ? `<div class="ai-unanswered">${icon('warning', 16)}<span>${esc(t(stopped(msgs.length - 1) ? 'ai_unanswered_stopped' : 'ai_unanswered'))}</span>
            <button type="button" class="btn-primary btn-sm" data-act="aiAnswerAgain">${icon('refresh', 14)} <span>${esc(t('ai_answer_now'))}</span></button></div>` : '');
    _aiDecorateBlocks(el);
    aiTimelineDecorate(el);
    aiGraphsDraw(el);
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
        clearTimeout(btn._aiTimer);
        if (btn._aiPrev === undefined) btn._aiPrev = btn.innerHTML;      // not the check mark of the click before
        btn.innerHTML = icon(ok ? 'check' : 'warning', 14);
        btn.classList.toggle('ai-act-ok', ok);
        btn.classList.toggle('ai-act-err', !ok);
        btn._aiTimer = setTimeout(() => { btn.innerHTML = btn._aiPrev; delete btn._aiPrev; btn.classList.remove('ai-act-ok', 'ai-act-err'); }, 1400);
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
    if (box && _ai.held) { _aiScheduleDraw(); return; }     // drawing anew under a pressed button would lose the click
    const atEnd = _aiAtEnd(th) || _ai.follow;
    if (!box) {
        box = document.createElement('div');
        box.id = 'ai-partial';
        box.className = 'ai-msg ai-msg-bot ai-partial';
        _ai.held = false;
        box.addEventListener('pointerdown', () => { _ai.held = true; });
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
    else if (ev.phase === 'compacting') text = t('ai_ph_compacting') + (ev.of > 1 ? ` ${ev.n}/${ev.of}` : '');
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
    _ai.gotStart = false;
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
        if (e.name !== 'AbortError') {
            aiMsg(t('ai_failed') + String(e.message || e), 'err');
            _ai.broke = (_ai.gotStart && _ai.conv && _ai.conv.id) || null;     // only a question the server took is answered
        }
        else if (!_ai.detached) aiMsg(t('ai_stopped'), 'ok');
    } finally {
        _ai.abort = null;
        _ai.stopPending = false;
        const id = _ai.conv && _ai.conv.id;
        if (_ai.detached) { _ai.detached = false; } else if (!_ai.gotDone && !_ai.gotStart && !retry) {
            // the connection broke before the server took the question: back into the box, unless it is stored
            _aiBusy(false);
            _ai.conv.messages.pop();
            if (!inp.value) inp.value = q;
            if (!id) _ai.conv = null;
            aiRenderThread();
            if (!id) { aiLoadConvs(); return; }
            await aiOpenConv(id, true);
            const m = _ai.conv && _ai.conv.id === id ? _ai.conv.messages.slice(-2) : [];
            if (m.some(x => x.role === 'user' && x.content === q) && inp.value === q) inp.value = '';
        } else if (!_ai.gotDone && id) {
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
                _ai.gotStart = true;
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
                } else if (obj.error && !obj.answer) aiMsg(t('ai_failed') + srvText(obj.error), 'err');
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
    const d = await fetchJSON(`${API}/ai/conversations/${encodeURIComponent(id)}/stop`, {method: 'POST'});
    if (!d || d.error) {
        if (_ai.busy) aiMsg(srvText(d && d.error), 'err');      // else the answer came first
        return;
    }
    if (!_ai.abort) {
        aiMsg(t('ai_stopped'), 'ok');
        setTimeout(() => { if (_ai.conv && _ai.conv.id === id) aiOpenConv(id); }, 800);
    }
}

['pointerup', 'pointercancel', 'blur'].forEach(ev => window.addEventListener(ev, () => { _ai.held = false; }));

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
    if (m) return new Date(2004, Number(m[1]) - 1, Number(m[2]), Number(m[3]), Number(m[4]), Number(m[5] || 0)).getTime();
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

// ---- what can be done with an answer or a conversation (dialogs) ----
const _aix = {mode: '', mid: 0, charts: [], server: '', job: '', timer: null, seq: 0};
const AIX_VIS = {timeseries: ['line', 'area', 'bar', 'table'], bar: ['bar', 'pie', 'table'],
                 table: ['table'], number: ['numeric']};
const AIX_RANGES = ['8h', '1d', '7d', '30d', 'custom'];

// an answer whose calls can be charts gets the dashboard button (the server decides which)
function aixChartable(m) {
    return (m.calls || []).some(c => c && c.ok && ['aggregate', 'top_values', 'count_alerts', 'alerts_over_time'].includes(c.name)
        && c.range && c.range.from);
}

// Every dialog that opens and every close takes the next number: what comes back from the server for a
// dialog that is no longer there is dropped (_aixGone) instead of being written into the one open now.
function _aixOpen(titleKey, iconName) {
    const h = document.getElementById('ai-export-title');
    h.innerHTML = `${icon(iconName, 18)} ${esc(t(titleKey))}`;
    document.getElementById('ai-export-content').innerHTML = `<p class="text-muted"><span class="spinner-text">${esc(t('loading'))}</span></p>`;
    document.getElementById('ai-export-modal').style.display = 'flex';
    return ++_aix.seq;
}

const _aixGone = seq => seq !== _aix.seq;

function aiExportClose() {
    clearTimeout(_aix.timer);
    _aix.timer = null;
    _aix.seq++;
    document.getElementById('ai-export-modal').style.display = 'none';
}

function _aixErr(text) {
    const box = document.getElementById('aix-msg');
    if (!box) return;
    box.className = text ? 'pk-message pk-err' : 'pk-message hidden';
    box.textContent = srvText(text || '');
}

function _aixKind(c) {
    return `<span class="aix-kind">${esc(t('ai_chart_kind_' + c.kind))}</span>`;
}

// a chart's default title in the reader's language, from what it counts and how it groups
const AIX_PICTURES = ['mermaid', 'timeline', 'html', 'svg'];

function aixChartTitle(c) {
    if (c.label) return c.label;
    if (AIX_PICTURES.includes(c.kind)) return c.title || t('ai_chart_kind_' + c.kind);
    const sep = getLang() === 'en' ? ', ' : '、';
    const fieldOf = g => String(g).split(':')[0];
    const metric = m => {
        const [fn, f] = String(m).split(':');
        if (fn === 'count' && !f) return t('ai_ct_count');
        if (fn === 'card') return t('ai_ct_card').replace('{f}', f);
        if (f === 'timestamp' && fn === 'min') return t('ai_ct_first');
        if (f === 'timestamp' && (fn === 'max' || fn === 'latest')) return t('ai_ct_last');
        return f ? `${fn}(${f})` : fn;
    };
    // a title names at most two metrics (charts.py TITLE_METRICS); the rest are the table's columns
    const names = (c.metrics || ['count']).map(metric);
    const ms = names.length <= 2 ? names.join(sep)
        : t('ai_ct_more').replace('{m}', names[0])
            .replace('{n}', String(getLang() === 'zh-TW' ? names.length : names.length - 1));  // 「等 N 項」 counts all
    const gs = (c.group_by || []).map(fieldOf).filter(f => f !== 'timestamp');
    if (c.kind === 'messages') {
        const q = (c.query || '').length > 40 ? c.query.slice(0, 39) + '…' : (c.query || '');
        return q && q !== '*' ? t('ai_ct_records_q').replace('{q}', q) : t('ai_ct_records');
    }
    if (c.kind === 'number') {
        // a count alone says nothing: name what it counts (same rule as charts.py local_title)
        let q = String(c.query || '').replace(/\s+/g, ' ').trim();
        if (q === '*' || q === '*:*') q = '';
        if (q.length > 40) q = q.slice(0, 39) + '…';
        return q ? (getLang() === 'en' ? `${ms} (${q})` : `${ms}（${q}）`) : ms;
    }
    if (c.kind === 'timeseries') return t('ai_ct_trend').replace('{m}', ms) + (gs.length ? t('ai_ct_split').replace('{g}', gs.join(sep)) : '');
    if (c.kind === 'bar') return t('ai_ct_top').replace('{g}', gs.join(sep)).replace('{m}', ms);
    return t('ai_ct_by').replace('{m}', ms).replace('{g}', gs.join(sep));
}

// A chart whose step found nothing starts unticked on a dashboard (an empty tile or a big 0);
// it can still be ticked.
function _aixChartRows(withVis) {
    return _aix.charts.map((c, k) => {
        const vis = (AIX_VIS[c.kind] || ['table']).map(v => `<option value="${v}">${esc(t('ai_dash_vis_' + v))}</option>`).join('');
        return `<div class="aix-chart">
            <label class="sec-chk aix-pick"><input type="checkbox" id="aix-on-${k}"${withVis && c.empty ? '' : ' checked'}></label>
            <div class="aix-chart-main">
                <input type="text" class="pk-input aix-title" id="aix-t-${k}" maxlength="120" value="${esc(aixChartTitle(c))}" aria-label="${esc(t('ai_chart_title'))}">
                <div class="aix-chart-meta">${_aixKind(c)}${c.empty ? `<span class="aix-empty">${esc(t('ai_chart_empty'))}</span>` : ''}${AIX_PICTURES.includes(c.kind) ? '' : `<code class="aix-q">${esc(c.query || '*')}</code>`}</div>
            </div>
            ${withVis ? `<select id="aix-v-${k}" aria-label="${esc(t('ai_dash_vis'))}">${vis}</select>` : ''}
        </div>`;
    }).join('');
}

function _aixPicked(withVis) {
    const out = [];
    _aix.charts.forEach((c, k) => {
        const on = document.getElementById(`aix-on-${k}`);
        if (!on || !on.checked) return;
        const p = {id: c.id, title: (document.getElementById(`aix-t-${k}`).value || '').trim()};
        if (withVis) p.vis = document.getElementById(`aix-v-${k}`).value;
        out.push(p);
    });
    return out;
}

// The dashboard and the indexer have accounts of their own: the dialog asks for them, they are used
// for this one request and never stored. kind: 'url' (dashboard) or 'indexer'.
async function _aixSignin(kind) {
    if (!_aix.defaults) {
        const d = await fetchJSON(`${API}/ai/followup/defaults`);
        if (d && !d.error) _aix.defaults = d;
    }
    const known = _aix.login || {};
    const url = (known[kind]) || (_aix.defaults || {})[kind] || '';
    return `<h4 class="aix-h">${esc(t(kind === 'url' ? 'ai_si_dashboard' : 'ai_si_indexer'))}</h4>
        <div class="sec-form aix-form">
            <div class="sec-wide"><label for="aix-url">${esc(t('ai_si_url'))}</label>
                <input type="text" id="aix-url" class="pk-input" data-kind="${kind}" value="${esc(url)}" spellcheck="false"></div>
            <div><label for="aix-user">${esc(t('ai_si_user'))}</label>
                <input type="text" id="aix-user" class="pk-input" value="${esc(known.username || 'admin')}" autocomplete="off" spellcheck="false"></div>
            <div><label for="aix-pass">${esc(t('ai_si_pass'))}</label>
                <input type="password" id="aix-pass" class="pk-input" autocomplete="new-password"></div>
            <div class="sec-wide"><label class="sec-chk"><input type="checkbox" id="aix-tls"${known.verify_tls === false ? '' : ' checked'}> ${esc(t('ai_si_tls'))}</label></div>
        </div>
        <p class="text-muted fs-08">${esc(t('ai_si_note'))}</p>`;
}

function _aixSigninBody() {
    const v = id => (document.getElementById(id) || {}).value || '';
    const url = document.getElementById('aix-url');
    const body = {url: v('aix-url').trim(), username: v('aix-user').trim(), password: v('aix-pass'),
                  verify_tls: !!(document.getElementById('aix-tls') || {}).checked};
    // the address and the name are kept for the next dialog of this page; the password is not
    _aix.login = Object.assign({}, _aix.login, {[url ? url.dataset.kind : 'url']: body.url, username: body.username, verify_tls: body.verify_tls});
    return body;
}

// ---- dashboard from one answer -------------------------------------------

async function aiDashboardDialog(e) {
    const btn = e && e.target && e.target.closest('[data-act]');
    const i = btn ? Number(btn.dataset.arg) : -1;
    const m = ((_ai.conv && _ai.conv.messages) || [])[i];
    if (!m || !m.id) return;
    _aix.mode = 'dash';
    _aix.mid = m.id;
    const seq = _aixOpen('ai_dash_title', 'view_grid');
    const d = await fetchJSON(`${API}/ai/messages/${encodeURIComponent(m.id)}/charts?lang=${getLang()}`);
    if (_aixGone(seq)) return;
    const box = document.getElementById('ai-export-content');
    if (!d || d.error) { box.innerHTML = `<p class="pk-err">${esc(srvText((d && d.error) || ''))}</p>`; return; }
    _aix.charts = d.charts || [];
    if (!_aix.charts.length) {
        box.innerHTML = `<p class="text-muted">${esc(t('ai_dash_none'))}</p>
            <div class="sec-ai-btns"><button class="btn-secondary" data-act="aiExportClose">${icon('close', 16)} ${esc(t('btn_close'))}</button></div>`;
        return;
    }
    const conv = _ai.conv || {};
    const ranges = AIX_RANGES.map(r => `<option value="${r}"${r === '1d' ? ' selected' : ''}>${esc(t('ai_dash_r_' + r))}</option>`).join('');
    const signin = await _aixSignin('url');
    if (_aixGone(seq)) return;
    box.innerHTML = `
        <div class="ai-note aix-help">${icon('info', 14)}<span>${esc(t('ai_dash_help'))}</span></div>
        <div class="sec-form aix-form">
            <div class="sec-wide"><label for="aix-name">${esc(t('ai_dash_name'))}</label>
                <input type="text" id="aix-name" class="pk-input" maxlength="120" value="${esc(conv.title || '')}"></div>
            <div><label for="aix-range">${esc(t('ai_dash_range'))}</label><select id="aix-range" data-act-change="aixRangeChange">${ranges}</select></div>
            <div class="aix-custom hidden" id="aix-custom">
                <label for="aix-from">${esc(t('ai_dash_from'))}</label><input type="datetime-local" id="aix-from" class="pk-input">
                <label for="aix-to">${esc(t('ai_dash_to'))}</label><input type="datetime-local" id="aix-to" class="pk-input"></div>
        </div>
        <h4 class="aix-h">${esc(t('ai_dash_charts'))}</h4>
        <div class="aix-charts">${_aixChartRows(true)}</div>
        <p class="text-muted fs-08">${esc(t('ai_dash_time_auto'))}</p>
        ${signin}
        <div class="pk-message hidden" id="aix-msg"></div>
        <div class="sec-ai-btns" id="aix-btns"><button class="btn-secondary" data-act="aiExportClose">${icon('close', 16)} ${esc(t('btn_cancel'))}</button>
            <button class="btn-primary" id="aix-go" data-act="aiDashboardCreate">${icon('view_grid', 16)} ${esc(t('ai_dash_create'))}</button></div>`;
    if (typeof initCustomSelects === 'function') initCustomSelects();
}

function aixRangeChange() {
    const v = (document.getElementById('aix-range') || {}).value;
    const c = document.getElementById('aix-custom');
    if (c) c.classList.toggle('hidden', v !== 'custom');
}

function _aixIso(id) {
    const v = (document.getElementById(id) || {}).value;
    if (!v) return '';
    const d = new Date(v);              // the reader's local time
    return isNaN(d) ? '' : d.toISOString();
}

async function aiDashboardCreate() {
    const widgets = _aixPicked(true);
    const title = (document.getElementById('aix-name').value || '').trim();
    if (!title) { _aixErr(t('srv_ai_dash_title')); return; }
    if (!widgets.length) { _aixErr(t('srv_ai_pick_chart')); return; }
    const range = document.getElementById('aix-range').value;
    const body = Object.assign({title, range, widgets, lang: getLang()}, _aixSigninBody());
    if (range === 'custom') { body.from = _aixIso('aix-from'); body.to = _aixIso('aix-to'); }
    const go = document.getElementById('aix-go');
    go.disabled = true;
    go.innerHTML = `${icon('view_grid', 16)} ${esc(t('ai_dash_creating'))}`;
    _aixErr('');
    const seq = _aix.seq;
    const d = await fetchJSON(`${API}/ai/messages/${encodeURIComponent(_aix.mid)}/dashboard`,
        {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(body)});
    if (_aixGone(seq)) return;
    if (!d || d.error) {
        go.disabled = false;
        go.innerHTML = `${icon('view_grid', 16)} ${esc(t('ai_dash_create'))}`;
        _aixErr(d && d.error);
        return;
    }
    const url = /^https?:\/\//.test(d.url || '') ? d.url : '';
    document.getElementById('ai-export-content').innerHTML = `
        <div class="pk-message pk-ok">${icon('check', 16)} ${esc(t('ai_dash_done').replace('{t}', () => title))}</div>
        <div class="sec-ai-btns"><button class="btn-secondary" data-act="aiExportClose">${icon('close', 16)} ${esc(t('btn_close'))}</button>
            ${url ? `<a class="btn-primary" href="${esc(url)}" target="_blank" rel="noopener noreferrer">${icon('open_window', 16)} ${esc(t('ai_dash_open'))}</a>` : ''}</div>`;
}

// ---- summary of the whole conversation ---------------------------------------

async function aiSummaryDialog() {
    const conv = _ai.conv;
    if (!conv || !conv.id) return;
    _aix.mode = 'summary';
    const seq = _aixOpen('ai_summary_title', 'page');
    const d = await fetchJSON(`${API}/ai/conversations/${encodeURIComponent(conv.id)}/charts?lang=${getLang()}`);
    if (_aixGone(seq)) return;
    const box = document.getElementById('ai-export-content');
    if (!d || d.error) { box.innerHTML = `<p class="pk-err">${esc(srvText((d && d.error) || ''))}</p>`; return; }
    _aix.charts = d.charts || [];
    box.innerHTML = `
        <div class="ai-note aix-help">${icon('info', 14)}<span>${esc(t('ai_summary_help'))}</span></div>
        <div class="sec-form aix-form">
            <div class="sec-wide"><label for="aix-name">${esc(t('ai_summary_name'))}</label>
                <input type="text" id="aix-name" class="pk-input" maxlength="120" value=""></div>
        </div>
        <h4 class="aix-h">${esc(t('ai_summary_charts'))}</h4>
        ${_aix.charts.length ? `<div class="aix-charts">${_aixChartRows(false)}</div>` : `<p class="text-muted">${esc(t('ai_summary_no_charts'))}</p>`}
        <div class="pk-message hidden" id="aix-msg"></div>
        <div class="sec-ai-btns" id="aix-btns"><button class="btn-secondary" data-act="aiExportClose">${icon('close', 16)} ${esc(t('btn_cancel'))}</button>
            <button class="btn-primary" id="aix-go" data-act="aiSummaryStart">${icon('page', 16)} ${esc(t('ai_summary_start'))}</button></div>`;
    if (typeof initCustomSelects === 'function') initCustomSelects();
    if (d.job_id) { _aix.job = d.job_id; _aixPoll(); }      // the report of this conversation being made, or made a moment ago
}

async function aiSummaryStart() {
    const conv = _ai.conv;
    if (!conv || !conv.id) return;
    const picked = _aixPicked(false);
    const titles = {};
    // a title left as the default is the model's to choose (it names charts by what they show);
    // only a title the reader typed overrides it
    picked.forEach(p => {
        const c = _aix.charts.find(x => x.id === p.id);
        if (p.title && c && p.title !== aixChartTitle(c)) titles[p.id] = p.title;
    });
    const body = {lang: getLang(), title: (document.getElementById('aix-name').value || '').trim(),
                  charts: picked.map(p => p.id), chart_titles: titles};
    if (_ai.llm) body.llm = _ai.llm;
    const go = document.getElementById('aix-go');
    go.disabled = true;
    _aixErr('');
    const seq = _aix.seq;
    const d = await fetchJSON(`${API}/ai/conversations/${encodeURIComponent(conv.id)}/summary`,
        {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(body)});
    if (_aixGone(seq)) return;
    if (!d || d.error) {
        go.disabled = false;
        if (d && d.job_id) { _aix.job = d.job_id; _aixPoll(); return; }   // one already running: follow it
        _aixErr(d && d.error);
        return;
    }
    _aix.job = d.job_id;
    _aixPoll();
}

// a step of the report, with the time a slow step has taken so far ("…; 45s so far")
function _aixStep(s) {
    const m = String(s || '').match(/^(.*); (\S+) so far$/);
    return m ? `${srvText(m[1])} (${m[2]})` : srvText(s);
}

async function _aixPoll() {
    const seq = _aix.seq, btns = document.getElementById('aix-btns');
    const d = await fetchJSON(`${API}/ai/summary-jobs/${encodeURIComponent(_aix.job)}`);
    if (_aixGone(seq)) return;
    const failed = `<button class="btn-secondary" data-act="aiExportClose">${icon('close', 16)} ${esc(t('btn_close'))}</button>
        <button class="btn-secondary" id="aix-go" data-act="aiSummaryStart">${icon('refresh', 16)} ${esc(t('ai_summary_again'))}</button>`;
    if (!d || d.error && !d.done) {
        _aixErr(d && d.error);
        btns.innerHTML = failed;
        return;
    }
    if (!d.done) {
        const step = _aixStep(d.detail);
        btns.innerHTML = `<span class="aix-bg text-muted fs-08">${esc(t('ai_summary_bg'))}</span>
            <span class="aix-running-box"><span class="spinner-text aix-running">${esc(t('ai_summary_running').replace('{p}', Math.round(d.progress || 0)))}</span>
                ${step ? `<span class="aix-step text-muted fs-08">${esc(step)}</span>` : ''}</span>
            <button class="btn-secondary" data-act="aiExportClose">${icon('close', 16)} ${esc(t('btn_close'))}</button>`;
        _aix.timer = setTimeout(_aixPoll, 2000);
        return;
    }
    if (d.error) {
        _aixErr(t('ai_summary_failed').replace('{e}', srvText(d.error)));
        btns.innerHTML = failed;
        return;
    }
    const dl = /^\/api\/ai\/summary-jobs\/[0-9a-f]+\/file$/.test(d.download || '') ? d.download : '';
    if (d.warning) _aixErr(t('ai_summary_no_text').replace('{e}', srvText(d.warning)));
    btns.innerHTML = `<span class="aix-done">${icon('check', 16)} ${esc(t('ai_summary_done'))} <span class="text-muted fs-08">${esc(t('ai_summary_where'))}</span></span>
        <button class="btn-secondary" data-act="aiExportClose">${icon('close', 16)} ${esc(t('btn_close'))}</button>
        ${dl ? `<a class="btn-secondary" href="${esc(dl)}?download=1">${icon('download', 16)} ${esc(t('ai_summary_save'))}</a>
            <a class="btn-primary" href="${esc(dl)}" target="_blank" rel="noopener">${icon('open_window', 16)} ${esc(t('ai_summary_download'))}</a>` : ''}
        <button class="btn-secondary" id="aix-go" data-act="aiSummaryStart">${icon('refresh', 16)} ${esc(t('ai_summary_again'))}</button>`;
}

function cronHuman(expr) {
    const lang = getLang();
    const zh = lang === 'zh-TW', ja = lang === 'ja';
    const p = (expr || '').trim().split(/\s+/);
    if (p.length !== 5) return expr || '';
    const [min, hr, dom, mon, dow] = p;
    const DOW = zh ? ['日', '一', '二', '三', '四', '五', '六', '日']
              : ja ? ['日', '月', '火', '水', '木', '金', '土', '日']
                   : ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun'];
    const num = v => /^\d+$/.test(v);
    const pad = v => String(v).padStart(2, '0');
    const hhmm = (num(hr) && num(min)) ? `${pad(hr)}:${pad(min)}` : null;
    const dowName = v => {
        const one = x => num(x) && +x <= 7 ? (zh ? '週' + DOW[+x] : ja ? DOW[+x] + '曜' : DOW[+x]) : null;
        if (num(v)) return one(v);
        const r = v.match(/^(\d)-(\d)$/);
        if (r && one(r[1]) && one(r[2]))
            return zh ? one(r[1]) + '至' + DOW[+r[2]]
                 : ja ? one(r[1]) + '〜' + one(r[2])
                      : one(r[1]) + '–' + DOW[+r[2]];
        return null;
    };
    const domTxt = v => {
        if (num(v)) return zh ? `${+v} 日` : ja ? `${+v}日` : `day ${+v}`;
        const r = v.match(/^(\d+)-(\d+)$/);
        if (r) return zh ? `${+r[1]}–${+r[2]} 日` : ja ? `${+r[1]}〜${+r[2]}日` : `days ${+r[1]}–${+r[2]}`;
        return null;
    };
    let m;
    if ((m = min.match(/^\*\/(\d+)$/)) && hr === '*' && dom === '*' && mon === '*' && dow === '*')
        return zh ? `每 ${+m[1]} 分鐘` : ja ? `${+m[1]}分ごと` : `every ${+m[1]} min`;
    if (min === '0' && (m = hr.match(/^\*\/(\d+)$/)) && dom === '*' && mon === '*' && dow === '*')
        return zh ? `每 ${+m[1]} 小時` : ja ? `${+m[1]}時間ごと` : `every ${+m[1]} h`;
    if (!hhmm) return expr;
    if (dom === '*' && mon === '*' && dow === '*')
        return zh ? `每天 ${hhmm}` : ja ? `毎日 ${hhmm}` : `daily ${hhmm}`;
    if (dom === '*' && mon === '*' && dowName(dow))
        return (zh ? `每${dowName(dow)} ` : ja ? `毎週${dowName(dow)} ` : `${dowName(dow)} `) + hhmm;
    if (mon === '*' && dow === '*' && domTxt(dom))
        return (zh ? `每月 ${domTxt(dom)} ` : ja ? `毎月${domTxt(dom)} ` : `monthly ${domTxt(dom)} `) + hhmm;
    if (mon === '*' && domTxt(dom) && dowName(dow))
        return zh ? `每月 ${domTxt(dom)} 且${dowName(dow)} ${hhmm}`
             : ja ? `毎月${domTxt(dom)}かつ${dowName(dow)} ${hhmm}`
                  : `${domTxt(dom)} & ${dowName(dow)} ${hhmm}`;
    return expr;
}

function aiCaseDialog() {
    const conv = _ai.conv;
    if (!conv || !conv.id) return;
    _aix.mode = 'case';
    _aixOpen('ai_case_title', 'log');
    const sev = ['low', 'medium', 'high', 'critical'].map(v => `<option value="${v}"${v === 'medium' ? ' selected' : ''}>${esc(t('sec_sev_' + v))}</option>`).join('');
    document.getElementById('ai-export-content').innerHTML = `
        <div class="ai-note aix-help">${icon('info', 14)}<span>${esc(t('ai_case_help'))}</span></div>
        <div class="sec-form aix-form">
            <div class="sec-wide"><label for="aix-case-title">${esc(t('case_th_title'))}</label>
                <input type="text" id="aix-case-title" class="pk-input" maxlength="200" value="${esc(conv.title || '')}"></div>
            <div><label for="aix-case-sev">${esc(t('sec_th_severity'))}</label><select id="aix-case-sev">${sev}</select></div>
        </div>
        <div class="pk-message hidden" id="aix-msg"></div>
        <div class="sec-ai-btns" id="aix-btns"><button class="btn-secondary" data-act="aiExportClose">${icon('close', 16)} ${esc(t('btn_cancel'))}</button>
            <button class="btn-primary" id="aix-go" data-act="aiCaseCreate">${icon('log', 16)} ${esc(t('ai_case_create'))}</button></div>`;
    if (typeof initCustomSelects === 'function') initCustomSelects();
}

async function aiCaseCreate() {
    const conv = _ai.conv;
    if (!conv || !conv.id) return;
    const go = document.getElementById('aix-go');
    go.disabled = true;
    _aixErr('');
    const seq = _aix.seq;
    const d = await fetchJSON(`${API}/ai/conversations/${encodeURIComponent(conv.id)}/to-case`, {method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({title: (document.getElementById('aix-case-title').value || '').trim(),
                              severity: document.getElementById('aix-case-sev').value, lang: getLang()})});
    if (_aixGone(seq)) return;
    if (!d || d.error) { go.disabled = false; _aixErr(d && d.error); return; }
    document.getElementById('ai-export-content').innerHTML = `
        <div class="pk-message pk-ok">${icon('check', 16)} ${esc(t('ai_case_done').replace('{n}', d.id))}</div>
        <div class="sec-ai-btns"><button class="btn-secondary" data-act="aiExportClose">${icon('close', 16)} ${esc(t('btn_close'))}</button>
            <button class="btn-primary" data-act="aiOpenCase" data-arg="${esc(String(d.id))}">${icon('log', 16)} ${esc(t('ai_case_open'))}</button></div>`;
}


function aiOpenCase(id) {
    aiExportClose();
    if (typeof window.switchToTab === 'function') window.switchToTab('ai');
    if (typeof window.showAICase === 'function') window.showAICase(Number(id));
}

function aiOpenResponse() {
    aiExportClose();
    if (typeof window.switchToTab === 'function') window.switchToTab('ai');
}

const supDaysLabel = d => d ? t('sup_days_n').replace('{n}', d) : t('sup_days_never');

// An answer that concluded "false positive": the server lists the open cases whose entity the answer
// names, and the other addresses it names. Picked cases are closed, picked addresses become known
// activity for the chosen time.
async function aiFalsePositiveDialog(e) {
    const btn = e && e.target && e.target.closest('[data-act]');
    const i = btn ? Number(btn.dataset.arg) : -1;
    const m = ((_ai.conv && _ai.conv.messages) || [])[i];
    if (!m || !m.id) return;
    _aix.mode = 'fp';
    _aix.mid = m.id;
    _aix.fp = null;
    const seq = _aixOpen('ai_act_false_positive', 'eye_closed');
    const d = await fetchJSON(`${API}/ai/messages/${encodeURIComponent(m.id)}/false-positive`);
    if (_aixGone(seq)) return;
    const box = document.getElementById('ai-export-content');
    if (!d || d.error) { box.innerHTML = `<div class="pk-message pk-err">${esc(srvText((d && d.error) || ''))}</div>`; return; }
    _aix.fp = d;
    const close = `<button class="btn-secondary" data-act="aiExportClose">${icon('close', 16)} ${esc(t('btn_close'))}</button>`;
    if (!d.cases.length && !d.addresses.length) {
        box.innerHTML = `<div class="ai-note aix-help">${icon('info', 14)}<span>${esc(t('ai_fp_none'))}</span></div><div class="sec-ai-btns">${close}</div>`;
        return;
    }
    const inc = d.cases.map((x, k) => `<label class="sec-chk aix-fp-row"><input type="checkbox" class="aix-fp-inc" data-k="${k}" checked>
        <span class="sec-tag">${esc(t('ai_fp_level').replace('{n}', x.level))}</span> <strong>${esc(x.title)}</strong> ${(x.matched || []).map(v => `<code>${esc(v)}</code>`).join(' ')}
        <span class="text-muted fs-08">#${esc(String(x.id))}</span></label>`).join('');
    const addr = d.addresses.map((a, k) => `<label class="sec-chk aix-fp-row"><input type="checkbox" class="aix-fp-addr" data-k="${k}"> <code>${esc(a)}</code></label>`).join('');
    const days = (d.days || [0, 1, 7, 30, 90, 365]).map(n => `<option value="${n}"${n === 30 ? ' selected' : ''}>${esc(supDaysLabel(n))}</option>`).join('');
    const title = (_ai.conv && _ai.conv.title) || '';
    box.innerHTML = `
        <div class="ai-note aix-help">${icon('info', 14)}<span>${esc(t('ai_fp_help'))}</span></div>
        ${inc ? `<h4 class="aix-sub">${esc(t('ai_fp_incidents'))}</h4><div class="aix-fp-list">${inc}</div>` : ''}
        ${addr ? `<h4 class="aix-sub">${esc(t('ai_fp_addresses'))}</h4><div class="aix-fp-list">${addr}</div>` : ''}
        <div class="sec-form aix-form">
            <div class="sec-wide"><label for="aix-fp-reason">${esc(t('sup_reason'))}</label>
                <textarea id="aix-fp-reason" rows="3" maxlength="500" placeholder="${esc(t('sup_reason_ph'))}">${esc(t('ai_fp_reason_default').replace('{t}', () => title).slice(0, 500))}</textarea></div>
            <div><label for="aix-fp-days">${esc(t('sup_expires'))}</label><select id="aix-fp-days">${days}</select></div>
        </div>
        <div class="pk-message hidden" id="aix-msg"></div>
        <div class="sec-ai-btns" id="aix-btns">${close}
            <button class="btn-primary" id="aix-go" data-act="aiFalsePositiveSave">${icon('eye_closed', 16)} ${esc(t('sup_btn_save'))}</button></div>`;
    if (typeof initCustomSelects === 'function') initCustomSelects();
}

async function aiFalsePositiveSave() {
    const d = _aix.fp;
    if (!d) return;
    const reason = (document.getElementById('aix-fp-reason').value || '').trim();
    if (!reason) { _aixErr(t('sup_reason_required')); return; }
    const days = Number(document.getElementById('aix-fp-days').value);
    const picked = cls => [...document.querySelectorAll(cls + ':checked')].map(el => Number(el.dataset.k));
    const cases = picked('.aix-fp-inc').map(k => d.cases[k].id);
    const addresses = picked('.aix-fp-addr').map(k => d.addresses[k]);
    if (!cases.length && !addresses.length) { _aixErr(t('ai_fp_pick')); return; }
    const go = document.getElementById('aix-go');
    go.disabled = true;
    _aixErr('');
    const seq = _aix.seq;
    const r = await _aifPost(`${API}/ai/messages/${encodeURIComponent(_aix.mid)}/false-positive`, {cases, addresses, days, reason});
    if (_aixGone(seq)) return;
    if (!r || r.error) { go.disabled = false; _aixErr(r && r.error); return; }
    const box = document.getElementById('ai-export-content');
    box.innerHTML = `
        <div class="pk-message pk-ok">${icon('check', 16)} ${esc(t('ai_fp_done').replace('{r}', r.rules).replace('{c}', r.cases))}</div>
        <div class="sec-ai-btns"><button class="btn-secondary" data-act="aiExportClose">${icon('close', 16)} ${esc(t('btn_close'))}</button>
            <button class="btn-primary" data-act="aiOpenResponse">${icon('eye_closed', 16)} ${esc(t('ai_fp_open'))}</button></div>`;
}


// A search of an answer -> an alerting monitor of the indexer, created with the account of the form.
// The condition is a count of alerts over a time range.
async function aiAlertDialog(e) {
    const btn = e && e.target && e.target.closest('[data-act]');
    const i = btn ? Number(btn.dataset.arg) : -1;
    const m = ((_ai.conv && _ai.conv.messages) || [])[i];
    if (!m || !m.id) return;
    _aix.mode = 'alert';
    _aix.mid = m.id;
    _aix.alert = null;
    const seq = _aixOpen('ai_act_alert', 'bell');
    const d = await fetchJSON(`${API}/ai/messages/${encodeURIComponent(m.id)}/alert`);
    if (_aixGone(seq)) return;
    const box = document.getElementById('ai-export-content');
    const close = `<button class="btn-secondary" data-act="aiExportClose">${icon('close', 16)} ${esc(t('btn_cancel'))}</button>`;
    if (!d || d.error) { box.innerHTML = `<div class="pk-message pk-err">${esc(srvText((d && d.error) || ''))}</div><div class="sec-ai-btns">${close}</div>`; return; }
    if (!d.queries.length) { box.innerHTML = `<div class="ai-note aix-help">${icon('info', 14)}<span>${esc(t('ai_alert_none'))}</span></div><div class="sec-ai-btns">${close}</div>`; return; }
    _aix.alert = d;
    const qlabel = q => (!q.query || q.query === '*' || q.query === '*:*') ? t('ai_alert_all') : q.query.slice(0, 140);
    const qs = d.queries.map((q, k) => `<option value="${k}">${esc(qlabel(q))}</option>`).join('');
    const title = ((_ai.conv && _ai.conv.title) || '').slice(0, 180);
    const signin = await _aixSignin('indexer');
    if (_aixGone(seq)) return;
    box.innerHTML = `
        <div class="ai-note aix-help">${icon('info', 14)}<span>${esc(t('ai_alert_help'))}</span></div>
        <div class="sec-form aix-form">
            <div class="sec-wide"><label for="aix-al-q">${esc(t('ai_alert_query'))}</label><select id="aix-al-q" data-act-change="aiAlertQuery">${qs}</select>
                <code class="aix-al-qtext" id="aix-al-qtext"></code></div>
            <div class="sec-wide"><label for="aix-al-title">${esc(t('ai_alert_title'))}</label>
                <input type="text" id="aix-al-title" class="pk-input" maxlength="200" value="${esc(title)}" data-act-input="aiAlertPreview"></div>
            <div><label for="aix-al-op">${esc(t('ai_alert_count'))}</label>
                <div class="aix-al-cond"><select id="aix-al-op" data-act-change="aiAlertPreview"><option value=">">&gt;</option><option value=">=">&gt;=</option></select>
                <input type="number" id="aix-al-th" class="pk-input" min="0" value="20" data-act-input="aiAlertPreview"></div></div>
            <div><label for="aix-al-win">${esc(t('ai_alert_window'))}</label>
                <input type="number" id="aix-al-win" class="pk-input" min="${d.limits.window_min[0]}" max="${d.limits.window_min[1]}" value="5" data-act-input="aiAlertPreview"></div>
            <div><label for="aix-al-every">${esc(t('ai_alert_every'))}</label>
                <input type="number" id="aix-al-every" class="pk-input" min="${d.limits.every_min[0]}" max="${d.limits.every_min[1]}" value="5" data-act-input="aiAlertPreview"></div>
            <div class="sec-wide"><label for="aix-al-group">${esc(t('ai_alert_group'))}</label><select id="aix-al-group" data-act-change="aiAlertPreview"></select></div>
            <div class="sec-wide"><label>${esc(t('ai_alert_notes'))}</label>
                <div id="aix-al-notes"><button type="button" class="btn-secondary btn-sm" data-act="aiAlertLoadNotes">${icon('refresh', 14)} ${esc(t('ai_alert_load_notes'))}</button></div></div>
            <div class="sec-wide"><label class="sec-chk"><input type="checkbox" id="aix-al-on" checked> ${esc(t('ai_alert_enable'))}</label></div>
        </div>
        ${signin}
        <div class="ai-note aix-al-preview" id="aix-al-preview"></div>
        <div class="pk-message hidden" id="aix-msg"></div>
        <div class="sec-ai-btns" id="aix-btns">${close}
            <button class="btn-primary" id="aix-go" data-act="aiAlertCreate">${icon('bell', 16)} ${esc(t('ai_alert_create'))}</button></div>`;
    aiAlertQuery();
    if (typeof initCustomSelects === 'function') initCustomSelects();
}

function aiAlertQuery() {
    const d = _aix.alert;
    if (!d) return;
    const q = d.queries[Number(document.getElementById('aix-al-q').value) || 0];
    const qt = document.getElementById('aix-al-qtext');
    qt.textContent = q.query || '*';
    qt.classList.toggle('hidden', (q.query || '').length <= 80);    // a short one reads in full in the picker
    const g = document.getElementById('aix-al-group');
    g.innerHTML = `<option value="">${esc(t('ai_alert_no_group'))}</option>` + q.fields.map(f => `<option value="${esc(f)}">${esc(f)}</option>`).join('');
    if (typeof initCustomSelects === 'function') initCustomSelects();
    aiAlertPreview();
}

// what the definition will do, in words, as the form changes
function aiAlertPreview() {
    const el = document.getElementById('aix-al-preview');
    if (!el) return;
    const g = document.getElementById('aix-al-group').value;
    el.innerHTML = `${icon('bell', 14)}<span>${esc(t(g ? 'ai_alert_preview_group' : 'ai_alert_preview')
        .replaceAll('{e}', document.getElementById('aix-al-every').value || '?')
        .replaceAll('{w}', document.getElementById('aix-al-win').value || '?')
        .replaceAll('{o}', document.getElementById('aix-al-op').value)
        .replaceAll('{n}', document.getElementById('aix-al-th').value || '?')
        .replaceAll('{g}', g))}</span>`;   // {g} is named twice in the sentence
}

// the channels are read with the account of the form, so they load on request
async function aiAlertLoadNotes() {
    const box = document.getElementById('aix-al-notes');
    if (!_aix.alert || !box) return;
    _aixErr('');
    const seq = _aix.seq;
    const r = await _aifPost(`${API}/ai/followup/notifications`, _aixSigninBody());
    if (_aixGone(seq)) return;
    if (!r || r.error) { _aixErr(r && r.error); return; }
    _aix.alert.notifications = r.notifications || [];
    box.innerHTML = _aix.alert.notifications.length ? `<div class="aix-fp-list">${_aix.alert.notifications.map((n, k) =>
        `<label class="sec-chk aix-fp-row"><input type="checkbox" class="aix-al-note" data-k="${k}"> ${esc(n.title || n.id)} <span class="text-muted fs-08">${esc(n.type)}</span></label>`).join('')}</div>`
        : `<p class="text-muted fs-085">${esc(t('ai_alert_no_notes'))}</p>`;
}

async function aiAlertCreate() {
    const d = _aix.alert;
    if (!d) return;
    const title = (document.getElementById('aix-al-title').value || '').trim();
    if (!title) { _aixErr(t('srv_ai_alert_title')); return; }
    const q = d.queries[Number(document.getElementById('aix-al-q').value) || 0];
    const notifications = [...document.querySelectorAll('.aix-al-note:checked')].map(el => (d.notifications || [])[Number(el.dataset.k)].id);
    const num = id => { const v = document.getElementById(id).value; return v === '' ? null : Number(v); };   // empty is not 0
    const body = Object.assign(_aixSigninBody(), {k: q.k, title, op: document.getElementById('aix-al-op').value,
                  threshold: num('aix-al-th'),
                  window_min: num('aix-al-win'),
                  every_min: num('aix-al-every'),
                  group_by: document.getElementById('aix-al-group').value, notifications,
                  enable: document.getElementById('aix-al-on').checked});
    const go = document.getElementById('aix-go');
    go.disabled = true;
    _aixErr('');
    const seq = _aix.seq;
    const r = await fetchJSON(`${API}/ai/messages/${encodeURIComponent(_aix.mid)}/alert`,
        {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(body)});
    if (_aixGone(seq)) return;
    if (!r || r.error) {
        go.disabled = false;
        _aixErr(r && r.error);
        return;
    }
    const url = /^https?:\/\//.test(r.url || '') ? r.url : '';
    document.getElementById('ai-export-content').innerHTML = `
        <div class="pk-message pk-ok">${icon('check', 16)} ${esc(t(r.enabled ? 'ai_alert_done_on' : 'ai_alert_done_off').replace('{t}', () => title))}</div>
        <div class="sec-ai-btns"><button class="btn-secondary" data-act="aiExportClose">${icon('close', 16)} ${esc(t('btn_close'))}</button>
            ${url ? `<a class="btn-primary" href="${esc(url)}" target="_blank" rel="noopener noreferrer">${icon('open_window', 16)} ${esc(t('ai_alert_open'))}</a>` : ''}</div>`;
}


// A scheduled question: the list of schedules and a form. A run is a new conversation of the schedule's owner.
const AIX_CRONS = ['0 8 * * *', '0 8 * * 1-5', '0 8 * * 1', '0 8 1 * *'];

async function aiScheduleDialog(edit) {
    _aix.mode = 'sched';
    const seq = _aixOpen('ai_sched_btn', 'clock');
    const d = await fetchJSON(`${API}/ai/schedules`);
    if (_aixGone(seq)) return;
    const box = document.getElementById('ai-export-content');
    if (!d || d.error) { box.innerHTML = `<div class="pk-message pk-err">${esc(srvText((d && d.error) || ''))}</div>`; return; }
    _aix.scheds = d.schedules;
    const q = /^\d+$/.test(String(edit)) ? d.schedules.find(x => x.id === Number(edit)) : null;
    _aix.schedEdit = q ? q.id : null;
    const conv = _ai.conv || {};
    const firstQ = ((conv.messages || []).find(m => m.role === 'user') || {}).content || '';
    const cron = q ? q.cron : AIX_CRONS[2];
    const preset = AIX_CRONS.includes(cron) ? cron : 'custom';
    const opts = AIX_CRONS.map(c => `<option value="${c}"${c === preset ? ' selected' : ''}>${esc(cronHuman(c))}</option>`).join('')
        + `<option value="custom"${preset === 'custom' ? ' selected' : ''}>${esc(t('ai_sched_custom'))}</option>`;
    const rows = d.schedules.map(x => {
        const st = x.last_status ? `<span class="sec-tag${x.last_status === "failed" ? " aix-st-bad" : ""}" title="${esc(srvText(x.last_error || ''))}">${esc(t('ai_sched_st_' + x.last_status))}</span>` : '';
        const next = x.enabled && x.next_run ? esc(formatDT(x.next_run)) : esc(t('ai_sched_off'));
        return `<tr><td><strong>${esc(x.name)}</strong><div class="text-muted fs-08">${esc(cronHuman(x.cron))} · ${esc(x.username)}</div></td>
            <td>${next}</td>
            <td>${x.last_run_at ? esc(formatDT(x.last_run_at)) : '—'} ${st}</td>
            <td class="sec-actions">
                <button class="btn-sm btn-secondary" data-act="aiScheduleRun" data-arg="${x.id}" title="${esc(t('ai_sched_run'))}" aria-label="${esc(t('ai_sched_run'))}">${icon('play', 14)}</button>
                <button class="btn-sm btn-secondary" data-act="aiScheduleDialog" data-arg="${x.id}" title="${esc(t('btn_edit'))}" aria-label="${esc(t('btn_edit'))}">${icon('edit', 14)}</button>
                <button class="btn-sm btn-danger" data-act="aiScheduleDelete" data-arg="${x.id}" title="${esc(t('btn_delete'))}" aria-label="${esc(t('btn_delete'))}">${icon('trash', 14)}</button></td></tr>`;
    }).join('');
    box.innerHTML = `
        ${rows ? `<h4 class="aix-sub">${esc(t('ai_sched_list'))}</h4><div class="table-wrap aix-sched-list"><table class="sec-table"><thead><tr>
            <th>${esc(t('ai_sched_name'))}</th><th>${esc(t('ai_sched_next'))}</th><th>${esc(t('ai_sched_last'))}</th><th></th></tr></thead><tbody>${rows}</tbody></table></div>` : ''}
        <h4 class="aix-sub">${esc(t(q ? 'ai_sched_edit' : 'ai_sched_new'))}</h4>
        <div class="ai-note aix-help">${icon('info', 14)}<span>${esc(t('ai_sched_help'))}</span></div>
        <div class="sec-form aix-form">
            <div class="sec-wide"><label for="aix-sc-name">${esc(t('ai_sched_name'))}</label>
                <input type="text" id="aix-sc-name" class="pk-input" maxlength="100" value="${esc(q ? q.name : (conv.title || '').slice(0, 100))}"></div>
            <div class="sec-wide"><label for="aix-sc-q">${esc(t('ai_sched_question'))}</label>
                <textarea id="aix-sc-q" rows="3" maxlength="4000">${esc(q ? q.question : firstQ)}</textarea></div>
            <div><label for="aix-sc-when">${esc(t('ai_sched_when'))}</label><select id="aix-sc-when" data-act-change="aiScheduleWhen">${opts}</select></div>
            <div><label for="aix-sc-cron">${esc(t('ai_sched_cron'))}</label>
                <input type="text" id="aix-sc-cron" class="pk-input" value="${esc(cron)}" ${preset === 'custom' ? '' : 'disabled'}></div>
            <div class="sec-wide"><label for="aix-sc-to">${esc(t('ai_sched_recipients'))}</label>
                <input type="text" id="aix-sc-to" class="pk-input" placeholder="it@example.com, soc@example.com" value="${esc(q ? q.recipients.replace(/,/g, ', ') : '')}"></div>
            <div class="sec-wide aix-sc-checks">
                <label class="sec-chk"><input type="checkbox" id="aix-sc-notify"${q && q.notify ? ' checked' : ''}> ${esc(t('ai_sched_notify'))}</label>
                <label class="sec-chk"><input type="checkbox" id="aix-sc-on"${!q || q.enabled ? ' checked' : ''}> ${esc(t('ai_sched_enabled'))}</label></div>
        </div>
        <div class="pk-message hidden" id="aix-msg"></div>
        <div class="sec-ai-btns" id="aix-btns"><button class="btn-secondary" data-act="aiExportClose">${icon('close', 16)} ${esc(t('btn_close'))}</button>
            <button class="btn-primary" id="aix-go" data-act="aiScheduleSave">${icon('clock', 16)} ${esc(t('btn_save'))}</button></div>`;
    _aix.schedLlm = q ? q.llm : (_ai.llm || '');
    if (typeof initCustomSelects === 'function') initCustomSelects();
}

function aiScheduleWhen() {
    const v = document.getElementById('aix-sc-when').value;
    const c = document.getElementById('aix-sc-cron');
    c.disabled = v !== 'custom';
    if (v !== 'custom') c.value = v;
}

async function aiScheduleSave() {
    const body = {name: (document.getElementById('aix-sc-name').value || '').trim(),
                  question: (document.getElementById('aix-sc-q').value || '').trim(),
                  cron: (document.getElementById('aix-sc-cron').value || '').trim(),
                  recipients: document.getElementById('aix-sc-to').value || '',
                  notify: document.getElementById('aix-sc-notify').checked,
                  enabled: document.getElementById('aix-sc-on').checked,
                  llm: _aix.schedLlm, lang: getLang()};
    if (_aix.schedEdit) body.id = _aix.schedEdit;
    if (!body.name) { _aixErr(t('srv_ai_sched_name')); return; }
    if (!body.question) { _aixErr(t('srv_ai_sched_question')); return; }
    const go = document.getElementById('aix-go');
    go.disabled = true;
    _aixErr('');
    const seq = _aix.seq;
    const r = await fetchJSON(`${API}/ai/schedules`, {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(body)});
    if (_aixGone(seq)) return;
    if (!r || r.error) { go.disabled = false; _aixErr(r && r.error); return; }
    await aiScheduleDialog();
    const m = document.getElementById('aix-msg');
    if (m) { m.className = 'pk-message pk-ok'; m.textContent = t('ai_sched_saved').replace('{n}', () => body.name); }
}

async function aiScheduleRun(id) {
    const seq = _aix.seq;
    const r = await fetchJSON(`${API}/ai/schedules/${encodeURIComponent(id)}/run`, {method: 'POST'});
    if (_aixGone(seq)) return;
    const m = document.getElementById('aix-msg');
    if (!m) return;
    if (!r || r.error) { m.className = 'pk-message pk-err'; m.textContent = srvText((r && r.error) || ''); return; }
    m.className = 'pk-message pk-ok';
    m.textContent = t('ai_sched_started');
}

function aiScheduleDelete(id) {
    const x = (_aix.scheds || []).find(s => s.id === Number(id));
    if (!x) return;
    aiExportClose();      // the confirm opens over the page, not over this dialog
    confirmDo(t('ai_sched_delete_title'), t('ai_sched_delete_q').replace('{n}', () => x.name), async () => {
        const r = await fetchJSON(`${API}/ai/schedules/${encodeURIComponent(id)}`, {method: 'DELETE'});
        await aiScheduleDialog();
        if (r && r.error) _aixErr(r.error);
    });
}

// What can be done with an answer: a block list file, a saved search, a comparison with an earlier period,
// a message to colleagues; and the handover of a shift.

const _aif = {open: null, d: null, mid: null, hid: null, timer: null};
const AIF_CHANNELS = [['email', 'E-mail (SMTP)'], ['telegram', 'Telegram'], ['discord', 'Discord'], ['slack', 'Slack'], ['mattermost', 'Mattermost'],
    ['teams', 'Microsoft Teams'], ['nextcloud_talk', 'Nextcloud Talk'], ['zulip', 'Zulip'], ['line', 'LINE'], ['webhook', 'Webhook']];
const AIF_ACTS = [['aiCompareDialog', 'report', 'ai_act_compare'], ['aiSavedSearchDialog', 'search', 'ai_act_saved_search'],
                  ['aiBlocklistDialog', 'shield', 'ai_act_blocklist'], ['aiShareDialog', 'send', 'ai_act_share']];

function aiMoreHtml(m, i) {
    if (!m.id || _aif.open !== m.id) return '';
    return `<div class="ai-fus ai-more-acts">${AIF_ACTS.map(([act, ic, key]) =>
        `<button type="button" class="ai-fu" data-act="${act}" data-arg="${i}">${icon(ic, 14)}<span>${esc(t(key))}</span></button>`).join('')}</div>`;
}

function aiMoreToggle(i) {
    const m = ((_ai.conv && _ai.conv.messages) || [])[Number(i)];
    if (!m || !m.id) return;
    _aif.open = _aif.open === m.id ? null : m.id;
    const box = document.querySelector(`.ai-msg-bot[data-mid="${m.id}"]`);
    document.querySelectorAll('.ai-more-acts').forEach(el => el.remove());
    document.querySelectorAll('.ai-more-btn').forEach(b => b.setAttribute('aria-expanded', 'false'));
    if (!box || !_aif.open) return;
    box.querySelector('.ai-foot').insertAdjacentHTML('afterend', aiMoreHtml(m, Number(i)));
    box.querySelector('.ai-more-btn').setAttribute('aria-expanded', 'true');
    box.querySelector('.ai-more-acts').scrollIntoView({block: 'nearest'});
}

function _aifClose(key) {
    return `<button class="btn-secondary" data-act="aiExportClose">${icon('close', 16)} ${esc(t(key || 'btn_cancel'))}</button>`;
}

function _aifNote(key) {
    return `<div class="ai-note aix-help">${icon('info', 14)}<span>${esc(t(key))}</span></div>`;
}

function _aifPost(url, body) {
    return fetchJSON(url, {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(body)});
}

// opens the dialog and reads what it needs; null (with the reason shown) when there is nothing to show
async function _aifStart(i, titleKey, ic, path) {
    const m = ((_ai.conv && _ai.conv.messages) || [])[Number(i)];
    if (!m || !m.id) return null;
    Object.assign(_aif, {mid: m.id, d: null});
    _aix.mode = path;
    const seq = _aixOpen(titleKey, ic);
    const d = await fetchJSON(`${API}/ai/messages/${encodeURIComponent(m.id)}/${path}?lang=${encodeURIComponent(getLang())}`);
    if (_aixGone(seq)) return null;      // another dialog was opened meanwhile
    if (!d || d.error) {
        document.getElementById('ai-export-content').innerHTML =
            `<div class="pk-message pk-err">${esc(srvText((d && d.error) || ''))}</div><div class="sec-ai-btns">${_aifClose('btn_close')}</div>`;
        return null;
    }
    _aif.d = d;
    return document.getElementById('ai-export-content');
}

function _aifEmpty(box, key) {
    box.innerHTML = `${_aifNote(key)}<div class="sec-ai-btns">${_aifClose('btn_close')}</div>`;
}

function _aifCh(c) {
    return c === 'webhook' ? t('notify_webhook') : ((AIF_CHANNELS.find(x => x[0] === c) || [])[1] || c);
}

function _aifQuery(q) {
    return (!q || q === '*' || q === '*:*') ? t('ai_alert_all') : q;
}

// --- block list ----------------------------------------------------------------------------------

async function aiBlocklistDialog(i) {
    const box = await _aifStart(i, 'ai_act_blocklist', 'shield', 'blocklist');
    if (!box) return;
    const d = _aif.d;
    const left = d.left_out.length ? `<p class="text-muted fs-085">${esc(t('ai_bl_left'))}${esc(t('sec_colon'))}${d.left_out.map(x =>
        `<code>${esc(x.value)}</code> ${esc(t('ai_bl_why_' + x.why))}`).join(', ')}</p>` : '';
    if (!d.items.length) {
        box.innerHTML = `${_aifNote('ai_bl_none')}${left}<div class="sec-ai-btns">${_aifClose('btn_close')}</div>`;
        return;
    }
    const tag = (cls, text) => `<span class="sec-tag ${cls}">${esc(text)}</span>`;
    box.innerHTML = `${_aifNote('ai_bl_help')}
        <div class="aix-fp-list">${d.items.map((x, k) => `<label class="sec-chk aix-fp-row"><input type="checkbox" class="aif-bl" data-k="${k}"${x.feeds.length && !x.known && !x.shared ? ' checked' : ''}>
            <code>${esc(x.value)}</code>${x.kind !== 'ip' ? tag('', t('ai_bl_kind_' + x.kind)) : ''}${x.feeds.length
                ? tag('aix-st-bad', t('ai_bl_feed').replace('{f}', x.feeds.map(f => (typeof f === 'string' ? f : f.name || f.feed || '')).filter(Boolean).join(', '))) : ''}${x.known
                ? tag('sec-tag-warn', t('ai_bl_known')) : ''}${x.shared ? tag('sec-tag-warn', t('ai_bl_shared').replace('{s}', x.shared)) : ''}</label>`).join('')}</div>
        ${left}
        <div class="sec-form aix-form">
            <div><label for="aif-bl-fmt">${esc(t('ai_bl_format'))}</label><select id="aif-bl-fmt">${d.formats.map(f =>
                `<option value="${esc(f)}">${esc(t('ai_bl_fmt_' + f))}</option>`).join('')}</select></div>
            <div><label for="aif-bl-name">${esc(t('ai_bl_name'))}</label><input type="text" id="aif-bl-name" class="pk-input" maxlength="60" value="${esc(d.name)}"></div>
        </div>
        <div class="pk-message hidden" id="aix-msg"></div>
        <div class="sec-ai-btns">${_aifClose()}<button class="btn-primary" id="aix-go" data-act="aiBlocklistSave">${icon('download', 16)} ${esc(t('ai_bl_save'))}</button></div>`;
    if (typeof initCustomSelects === 'function') initCustomSelects();
}

async function aiBlocklistSave() {
    const values = [...document.querySelectorAll('.aif-bl:checked')].map(el => _aif.d.items[Number(el.dataset.k)].value);
    const go = document.getElementById('aix-go');
    _aixErr('');
    go.disabled = true;
    const seq = _aix.seq;
    const r = await _aifPost(`${API}/ai/messages/${encodeURIComponent(_aif.mid)}/blocklist`,
        {values, format: document.getElementById('aif-bl-fmt').value, name: document.getElementById('aif-bl-name').value.trim()});
    if (_aixGone(seq)) return;
    go.disabled = false;
    if (!r || r.error) { _aixErr(r && r.error); return; }
    const a = document.createElement('a');
    a.href = URL.createObjectURL(new Blob([r.content], {type: 'text/plain;charset=utf-8'}));
    a.download = r.filename;
    a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 1000);
    const msg = document.getElementById('aix-msg');
    msg.className = 'pk-message pk-ok';
    msg.textContent = t(r.left ? 'ai_bl_done_left' : 'ai_bl_done').replace('{f}', r.filename).replace('{n}', r.items).replace('{l}', r.left);
}

// --- saved search ---------------------------------------------------------------------

async function aiSavedSearchDialog(i) {
    const box = await _aifStart(i, 'ai_act_saved_search', 'search', 'saved-search');
    if (!box) return;
    const d = _aif.d;
    const seq = _aix.seq, signin = await _aixSignin('url');
    if (_aixGone(seq)) return;
    if (!d.queries.length) { _aifEmpty(box, 'ai_ss_none'); return; }
    box.innerHTML = `${_aifNote('ai_ss_help')}
        <div class="sec-form aix-form">
            <div class="sec-wide"><label for="aif-ss-q">${esc(t('ai_alert_query'))}</label><select id="aif-ss-q" data-act-change="aiSavedSearchPick">${d.queries.map((q, k) =>
                `<option value="${k}">${esc(_aifQuery(q.query).slice(0, 140))}</option>`).join('')}</select>
                <code class="aix-al-qtext" id="aif-ss-qtext"></code></div>
            <div class="sec-wide"><label for="aif-ss-title">${esc(t('ai_ss_title'))}</label>
                <input type="text" id="aif-ss-title" class="pk-input" maxlength="200" value="${esc(((_ai.conv && _ai.conv.title) || '').slice(0, 180))}"></div>
            <div class="sec-wide"><label for="aif-ss-range">${esc(t('ai_dash_range'))}</label><select id="aif-ss-range"></select></div>
        </div>
        ${signin}
        <div class="pk-message hidden" id="aix-msg"></div>
        <div class="sec-ai-btns">${_aifClose()}<button class="btn-primary" id="aix-go" data-act="aiSavedSearchCreate">${icon('search', 16)} ${esc(t('ai_ss_create'))}</button></div>`;
    aiSavedSearchPick();
}

function aiSavedSearchPick() {
    const q = _aif.d.queries[Number(document.getElementById('aif-ss-q').value) || 0];
    const qt = document.getElementById('aif-ss-qtext');
    qt.textContent = q.query || '*';
    qt.classList.toggle('hidden', (q.query || '').length <= 80);
    document.getElementById('aif-ss-range').innerHTML = ['8h', '1d', '7d', '30d'].map(r => `<option value="${r}">${esc(t('ai_dash_r_' + r))}</option>`).join('')
        + (q.range ? `<option value="answer">${esc(t('ai_ss_r_answer').replace('{a}', formatDT(q.range.from)).replace('{b}', formatDT(q.range.to)))}</option>` : '');
    if (typeof initCustomSelects === 'function') initCustomSelects();
}

async function aiSavedSearchCreate() {
    const q = _aif.d.queries[Number(document.getElementById('aif-ss-q').value) || 0];
    const title = document.getElementById('aif-ss-title').value.trim();
    if (!title) { _aixErr(t('srv_ai_ss_title')); return; }
    const go = document.getElementById('aix-go');
    go.disabled = true;
    _aixErr('');
    const seq = _aix.seq;
    const r = await _aifPost(`${API}/ai/messages/${encodeURIComponent(_aif.mid)}/saved-search`,
        Object.assign({k: q.k, title, range: document.getElementById('aif-ss-range').value}, _aixSigninBody()));
    if (_aixGone(seq)) return;
    if (!r || r.error) {
        go.disabled = false;
        _aixErr(r && r.error);
        return;
    }
    const url = /^https?:\/\//.test(r.url || '') ? r.url : '';
    document.getElementById('ai-export-content').innerHTML = `
        <div class="pk-message pk-ok">${icon('check', 16)} ${esc(t('ai_ss_done').replace('{t}', () => title))}</div>
        <div class="sec-ai-btns">${_aifClose('btn_close')}${url
            ? `<a class="btn-primary" href="${esc(url)}" target="_blank" rel="noopener noreferrer">${icon('open_window', 16)} ${esc(t('ai_ss_open'))}</a>` : ''}</div>`;
}

// --- comparison with an earlier period -----------------------------------------------------------

async function aiCompareDialog(i) {
    const box = await _aifStart(i, 'ai_act_compare', 'report', 'compare');
    if (!box) return;
    const d = _aif.d;
    if (!d.searches.length) { _aifEmpty(box, 'ai_cmp_none'); return; }
    box.innerHTML = `${_aifNote('ai_cmp_help')}
        <div class="sec-form aix-form">
            <div class="sec-wide"><label for="aif-cmp-s">${esc(t('ai_alert_query'))}</label><select id="aif-cmp-s">${d.searches.map((s, k) =>
                `<option value="${k}">${esc((s.label || s.title || _aifQuery(s.query)).slice(0, 140))}</option>`).join('')}</select></div>
            <div class="sec-wide"><label for="aif-cmp-d">${esc(t('ai_cmp_with'))}</label><select id="aif-cmp-d">${d.days.map(n =>
                `<option value="${n}" ${n === 7 ? 'selected' : ''}>${esc(t('ai_cmp_d' + n))}</option>`).join('')}</select></div>
        </div>
        <div class="pk-message hidden" id="aix-msg"></div>
        <div id="aif-cmp-res"></div>
        <div class="sec-ai-btns">${_aifClose('btn_close')}<button class="btn-primary" id="aix-go" data-act="aiCompareRun">${icon('report', 16)} ${esc(t('ai_cmp_run'))}</button></div>`;
    if (typeof initCustomSelects === 'function') initCustomSelects();
}

function _aifNum(v) {
    return v == null ? '—' : (Number.isInteger(v) ? formatNumber(v) : formatNumber(Math.round(v * 100) / 100));
}

function _aifPct(p) {
    if (p == null) return '';
    const v = Math.abs(p) >= 10 ? Math.round(p) : Math.round(p * 10) / 10;
    return `${v > 0 ? '+' : ''}${formatNumber(v)}%`;
}

function aiCompareHtml(r) {
    const span = g => `${formatDT(g.from)} – ${formatDT(g.to)}`;
    const tag = s => s === 'both' ? '' : `<span class="sec-tag ${s === 'new' ? 'sec-tag-new' : ''}">${esc(t('ai_cmp_' + s))}</span>`;
    const row = (name, x, cls) => `<tr${cls ? ` class="${cls}"` : ''}><td>${name}</td><td class="num">${esc(_aifNum(x.now))}</td><td class="num">${esc(_aifNum(x.before))}</td><td class="num">${esc(_aifPct(x.pct))}</td></tr>`;
    return `<code class="aix-al-qtext">${esc(r.query)}</code>
        ${r.before_empty ? `<div class="ai-note aix-help">${icon('warning', 14)}<span>${esc(t('ai_cmp_before_empty'))}</span></div>` : ''}
        <div class="table-wrap aif-cmp"><table class="data-table"><thead><tr><th>${esc(r.fields.join(' + ') || t('ai_cmp_messages'))}</th>
            <th class="num" title="${esc(span(r.range))}">${esc(t('ai_cmp_now'))}</th><th class="num" title="${esc(span(r.before_range))}">${esc(t('ai_cmp_before'))}</th><th class="num">${esc(t('ai_cmp_change'))}</th></tr></thead><tbody>
            ${row(esc(t('ai_cmp_total')), r, 'aif-cmp-total')}
            ${r.rows.map(x => row(`<span class="aif-cmp-key">${esc(x.key.join(' / '))}</span> ${tag(x.state)}`, x)).join('')}</tbody></table></div>
        ${r.metric && r.metric !== 'count' ? `<p class="text-muted fs-085">${esc(t('ai_cmp_metric').replace('{m}', r.metric))}</p>` : ''}
        ${r.rows_error ? `<div class="pk-message pk-err">${esc(srvText(r.rows_error))}</div>` : ''}
        ${r.more ? `<p class="text-muted fs-085">${esc(t('ai_cmp_more').replace('{n}', r.more))}</p>` : ''}
        ${r.rows.some(x => x.state === 'not_listed') ? `<p class="text-muted fs-085">${esc(t('ai_cmp_not_listed_note'))}</p>` : ''}
        <p class="text-muted fs-085">${esc(t('ai_cmp_now'))}${esc(t('sec_colon'))}${esc(span(r.range))}<br>${esc(t('ai_cmp_before'))}${esc(t('sec_colon'))}${esc(span(r.before_range))}</p>`;
}

async function aiCompareRun() {
    const mid = _aif.mid;
    const s = _aif.d.searches[Number(document.getElementById('aif-cmp-s').value) || 0];
    const go = document.getElementById('aix-go');
    const res = document.getElementById('aif-cmp-res');
    go.disabled = true;
    _aixErr('');
    res.innerHTML = `<p class="text-muted"><span class="spinner-text">${esc(t('ai_cmp_running'))}</span></p>`;
    const r = await fetchJSON(`${API}/ai/messages/${encodeURIComponent(mid)}/compare/${encodeURIComponent(s.id)}?days=${encodeURIComponent(document.getElementById('aif-cmp-d').value)}`);
    if (!res.isConnected || _aif.mid !== mid) return;
    go.disabled = false;
    res.innerHTML = '';
    if (!r || r.error) {
        _aixErr(r && r.error);
        return;
    }
    res.innerHTML = aiCompareHtml(r);
}

// --- to colleagues -------------------------------------------------------------------------------

async function aiShareDialog(i) {
    const box = await _aifStart(i, 'ai_act_share', 'send', 'share');
    if (!box) return;
    const d = _aif.d;
    if (!d.channels.length) { _aifEmpty(box, 'ai_share_none'); return; }
    box.innerHTML = `${_aifNote('ai_share_help')}
        <div class="aix-sub">${esc(t('ai_share_channels'))}</div>
        <div class="aix-fp-list">${d.channels.map(c => `<label class="sec-chk aix-fp-row"><input type="checkbox" class="aif-sh" value="${esc(c)}"${d.channels.length === 1 ? ' checked' : ''}> <span class="sec-tag">${icon('send', 12)} ${esc(_aifCh(c))}</span></label>`).join('')}</div>
        <div class="sec-form aix-form"><div class="sec-wide"><label for="aif-sh-note">${esc(t('ai_share_note'))}</label>
            <textarea id="aif-sh-note" rows="2" maxlength="500" placeholder="${esc(t('ai_share_note_ph'))}"></textarea></div></div>
        <div class="aix-sub">${esc(t('ai_share_preview'))}</div>
        <pre class="aif-sh-pre"><b>${esc(d.title)}</b>\n\n${esc(d.preview)}</pre>
        <p class="text-muted fs-085">${esc(t(d.case_linked ? 'ai_share_case_link' : d.case ? 'ai_share_case_no_url' : 'ai_share_case_none'))}</p>
        <div class="pk-message hidden" id="aix-msg"></div>
        <div class="sec-ai-btns">${_aifClose()}<button class="btn-primary" id="aix-go" data-act="aiShareSend">${icon('send', 16)} ${esc(t('ai_share_send'))}</button></div>`;
}

async function aiShareSend() {
    const channels = [...document.querySelectorAll('.aif-sh:checked')].map(el => el.value);
    const go = document.getElementById('aix-go');
    _aixErr('');
    go.disabled = true;
    const seq = _aix.seq;
    const r = await _aifPost(`${API}/ai/messages/${encodeURIComponent(_aif.mid)}/share`,
        {channels, note: document.getElementById('aif-sh-note').value, lang: getLang()});
    if (_aixGone(seq)) return;
    go.disabled = false;
    if (!r || r.error) { _aixErr(r && r.error); return; }
    const names = l => l.map(_aifCh).join(', ');
    if (r.failed.length) {
        _aixErr([r.sent.length ? t('ai_share_done').replace('{c}', names(r.sent)) : '',
                 ...r.failed.map(f => `${_aifCh(f.channel)}${t('sec_colon')}${srvText(f.error || '') || t('ai_share_failed')}`)].filter(Boolean).join('\n'));
        document.querySelectorAll('.aif-sh').forEach(el => { if (r.sent.includes(el.value)) el.checked = false; });
        return;
    }
    document.getElementById('ai-export-content').innerHTML = `
        <div class="pk-message pk-ok">${icon('check', 16)} ${esc(t('ai_share_done').replace('{c}', names(r.sent)))}</div>
        <div class="sec-ai-btns">${_aifClose('btn_close')}</div>`;
}

// --- handover of a shift -------------------------------------------------------------------------

async function aiHandoverDialog(hours) {
    if (_aif.hid) { _aix.mode = 'handover'; _aixOpen('ai_ho_btn', 'log'); _aifHandoverWait(0); return; }
    _aix.mode = 'handover';
    const seq = _aixOpen('ai_ho_btn', 'log');
    const d = await fetchJSON(`${API}/ai/handover?hours=${Number(hours) || 8}`);
    if (_aixGone(seq)) return;
    const box = document.getElementById('ai-export-content');
    if (!d || d.error) { box.innerHTML = `<div class="pk-message pk-err">${esc(srvText((d && d.error) || ''))}</div><div class="sec-ai-btns">${_aifClose('btn_close')}</div>`; return; }
    _aif.d = d;
    box.innerHTML = `${_aifNote('ai_ho_help')}
        <div class="sec-form aix-form"><div class="sec-wide"><label for="aif-ho-h">${esc(t('ai_ho_period'))}</label><select id="aif-ho-h" data-act-change="aiHandoverDialog">${d.choices.map(h =>
            `<option value="${h}" ${h === d.hours ? 'selected' : ''}>${esc(t('ai_ho_hours').replace('{h}', h))}</option>`).join('')}</select></div></div>
        ${d.conversations.length ? `<div class="aix-fp-list aif-ho-list">${d.conversations.map(c => `<label class="sec-chk aix-fp-row"><input type="checkbox" class="aif-ho" value="${esc(String(c.id))}" checked>
            <span class="aif-ho-title">${esc(c.title || '—')}</span><span class="text-muted fs-08">${esc(formatDT(c.first))} · ${esc(t('ai_ho_questions').replace('{n}', c.questions))}</span>${c.unanswered
                ? `<span class="sec-tag sec-tag-warn">${esc(t('ai_ho_unanswered'))}</span>` : ''}</label>`).join('')}</div>`
            : `<p class="text-muted">${esc(t('ai_ho_none'))}</p>`}
        <div class="pk-message hidden" id="aix-msg"></div>
        <div class="sec-ai-btns">${_aifClose()}${d.conversations.length
            ? `<button class="btn-primary" id="aix-go" data-act="aiHandoverStart">${icon('log', 16)} ${esc(t('ai_ho_write'))}</button>` : ''}</div>`;
    if (typeof initCustomSelects === 'function') initCustomSelects();
}

async function aiHandoverStart() {
    const ids = [...document.querySelectorAll('.aif-ho:checked')].map(el => el.value);
    const go = document.getElementById('aix-go');
    _aixErr('');
    go.disabled = true;
    const seq = _aix.seq;
    const r = await _aifPost(`${API}/ai/handover`, {ids, hours: _aif.d.hours, lang: getLang(), llm: _ai.llm || ''});
    if (_aixGone(seq) && (!r || r.error)) return;
    if (!r || r.error) { go.disabled = false; _aixErr(r && r.error); return; }
    _aif.hid = r.id;
    if (!_aixGone(seq)) _aifHandoverWait(0);
    clearTimeout(_aif.timer);
    _aif.timer = setTimeout(_aifHandoverPoll, 2000);
}

function _aifHandoverWait(sec) {
    document.getElementById('ai-export-content').innerHTML = `
        <p><span class="spinner-text">${esc(t('ai_ho_writing').replace('{s}', sec))}</span></p>
        <p class="text-muted fs-085">${esc(t('ai_ho_background'))}</p>
        <div class="sec-ai-btns">${_aifClose('btn_close')}</div>`;
}

// goes on after the dialog is closed: the finished handover is a conversation in the list
async function _aifHandoverPoll() {
    const d = await fetchJSON(`${API}/ai/handover/${encodeURIComponent(_aif.hid)}`);
    const shown = _aix.mode === 'handover' && document.getElementById('ai-export-modal').style.display !== 'none';
    if (d && !d.error && !d.done) {
        if (shown) _aifHandoverWait(d.seconds);
        _aif.misses = 0;
        _aif.timer = setTimeout(_aifHandoverPoll, 3000);
        return;
    }
    if ((!d || (d.error && !d.done)) && (_aif.misses = (_aif.misses || 0) + 1) < 3) {   // one lost answer is not the end of it
        _aif.timer = setTimeout(_aifHandoverPoll, 3000);
        return;
    }
    _aif.misses = 0;
    _aif.hid = null;
    if (d && d.conversation_id) {
        aiLoadConvs();
        if (shown) { aiExportClose(); aiOpenConv(d.conversation_id); }
        return;
    }
    if (shown) {
        document.getElementById('ai-export-content').innerHTML = `
            <div class="pk-message pk-err">${esc(srvText((d && d.error) || '') || t('ai_ho_failed'))}</div>
            <div class="sec-ai-btns">${_aifClose('btn_close')}</div>`;
    } else showToast(`${t('ai_ho_btn')}: ${srvText((d && d.error) || '') || t('ai_ho_failed')}`, 'error');
}

// ---- actions: data-act / data-act-input / data-act-change inside the tab ----

const ACT = {aiNewChat, aiToggleSide, aiToggleGroup, aiTogglePin, aiOpenConv, aiDeleteConv, aiMoreConvs, aiSearchConvs,
    aiRenameStart, aiRenameCancel, aiRenameSave, aiExportConv, aiCopyQuery, aiToggleCalls, aiAskFollowup, aiCopyMsg,
    aiEditMsg, aiRetryMsg, aiAnswerAgain, aiSend, aiStop, aiTipsOpen, aiTipsClose, aiTipUse, aiUseExample, aiUseIncident,
    aiLlmChange, aiThinkPref, aiOpenSettings, aiAskChartIdea, aiPreviewWide, aiClosePreview,
    aiExportClose, aiDashboardDialog, aixRangeChange, aiDashboardCreate, aiSummaryDialog, aiSummaryStart,
    aiCaseDialog, aiCaseCreate, aiOpenCase, aiOpenResponse, aiFalsePositiveDialog, aiFalsePositiveSave,
    aiAlertDialog, aiAlertQuery, aiAlertPreview, aiAlertLoadNotes, aiAlertCreate, aiScheduleDialog,
    aiScheduleWhen, aiScheduleSave, aiScheduleRun, aiScheduleDelete, aiMoreToggle, aiBlocklistDialog,
    aiBlocklistSave, aiSavedSearchDialog, aiSavedSearchPick, aiSavedSearchCreate, aiCompareDialog, aiCompareRun,
    aiShareDialog, aiShareSend, aiHandoverDialog, aiHandoverStart};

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
    // also with the focus nowhere (after a click on the text of the dialog)
    document.addEventListener('keydown', e => {
        if (e.key === 'Escape' && (root.contains(e.target) || (e.target === document.body && !document.querySelector('#modal.show')))) { aiTipsClose(); aiExportClose(); }
    });
}

// the context check (lib/ai_context_check.py): the figures read from the server, then each
// finding with the side to change (LLM server / this page / the model) and, for the server, how
const _AI_CTX_DATE = new Set(['at']);
// raw: the numbers go into a server setting (OLLAMA_CONTEXT_LENGTH=65536), never with digit grouping
function _aiCtxText(key, params, raw) {
    let s = t(key);
    for (const [k, v] of Object.entries(params || {})) {
        const shown = _AI_CTX_DATE.has(k) ? formatDT(v) : (typeof v === 'number' && !raw ? formatNumber(v) : String(v));
        s = s.replaceAll(`{${k}}`, shown);
    }
    return s;
}

function aiContextCheckHtml(c) {
    if (!c || !c.need) return '';
    const f = c.facts || {};
    const figs = [];
    const names = {ollama: 'Ollama', llamacpp: 'llama.cpp', vllm: 'vLLM', lmstudio: 'LM Studio', openai: 'OpenAI API'};
    // a version that names its own product ("Strata 0.1.44.1") is shown alone
    const srvName = /^[A-Za-z]{3,}/.test(f.version || '') ? f.version : (names[f.server] || f.server) + (f.version ? ' ' + f.version : '');
    if (f.server) figs.push(_aiCtxText('ai_ctx_fig_server', {s: srvName}));
    if (f.context && f.source !== 'Ollama default') figs.push(_aiCtxText('ai_ctx_fig_window', {n: f.context, s: f.source}));
    if (f.slots > 1) figs.push(_aiCtxText('ai_ctx_fig_slots', {n: f.slots}));
    if (f.model_max) figs.push(_aiCtxText('ai_ctx_fig_model', {n: f.model_max}));
    figs.push(_aiCtxText(c.set ? 'ai_ctx_fig_set' : 'ai_ctx_fig_auto', {n: c.set}));
    figs.push(_aiCtxText('ai_ctx_fig_need', {min: c.need.min, rec: c.need.recommended, base: c.need.base}));
    const rows = (c.findings || []).map(x => {
        const cls = x.level === 'critical' ? 'ai-ctx-crit' : x.level === 'warn' ? 'ai-ctx-warn' : 'ai-ctx-info';
        return `<div class="ai-ctx-f ${cls}"><span class="ai-ctx-side">${esc(t('ai_ctx_side_' + x.side))}</span>`
            + `<span>${esc(_aiCtxText('ai_ctx_' + x.code, x.params))}</span></div>`;
    }).join('');
    const how = c.how ? `<div class="ai-ctx-how">${esc(_aiCtxText('ai_ctx_how_' + c.how, {n: c.target, total: c.target * Math.max(1, f.slots || 1), slots: f.slots || 1}, true))}</div>` : '';
    const ok = (c.findings || []).length ? '' : `<div class="ai-ctx-f ai-ctx-ok"><span>${esc(t('ai_ctx_ok'))}</span></div>`;
    return `<div class="ai-ctx-figs">${esc(figs.join(' · '))}</div>${ok}${rows}${how}`;
}

window.aicInit = aiInit;
window.aicMarkdown = aiMarkdown;
window.aicContextCheck = aiContextCheckHtml;      // the LLM server test of the AI response tab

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
    [/^Claude API: permission denied \((.*)\)$/, 'srv_claude_denied'],
    [/^Claude API: model '(.*)' not found$/, 'srv_claude_model'],
    [/^Claude API did not answer within (\d+) s$/, 'srv_claude_timeout'],
    [/^Claude API unreachable \((.*)\)$/, 'srv_claude_down'],
    [/^Claude API answered HTTP (\d+): ([\s\S]*)$/, 'srv_claude_http'],
    [/^Claude API refused the request: ([\s\S]*)$/, 'srv_claude_refused'],
    [/^The model declined to answer \(refusal category: (.*)\)$/, 'srv_claude_declined'],
    [/^Claude API refused the API key/, 'srv_claude_key'],
    [/^Claude API rate limit reached/, 'srv_claude_rate'],
    [/^LLM server did not answer within (\d+) s/, 'srv_llm_timeout'],
    [/^LLM server unreachable|^LLM connection failed/, 'srv_llm_down'],
    [/^No indexer connection/, 'ai_no_indexer'],
    [/^Stopped$/, 'ai_stopped'],
    [/^Give the schedule a name/, 'srv_ai_sched_name'],
    [/^Write the question to ask/, 'srv_ai_sched_question'],
    [/^Give the alert a title/, 'srv_ai_alert_title'],
    [/^Give the dashboard a title/, 'srv_ai_dash_title'],
    [/^Give the saved search a title/, 'srv_ai_ss_title'],
    [/^Pick at least one chart/, 'srv_ai_pick_chart'],
    [/^Pick at least one channel/, 'srv_ai_pick_channel'],
    [/^Pick at least one conversation/, 'srv_ai_pick_conv'],
    [/^Pick at least one item/, 'srv_ai_pick_item'],
    [/^Pick one of the periods/, 'srv_ai_pick_period'],
    [/^Pick one of the searches of this answer/, 'srv_ai_pick_search'],
    [/^Pick how long this stays accepted/, 'srv_ai_pick_until'],
    [/^A picked value is not one of this answer/, 'srv_ai_not_in_answer'],
    [/^Say why this activity is known and accepted/, 'srv_ai_say_why'],
    [/^The interval must be between (\d+) and (\d+) minutes/, 'srv_ai_interval'],
    [/^The threshold must be between (\d+) and (\d+)/, 'srv_ai_threshold'],
    [/^The time range must be between (\d+) and (\d+) minutes/, 'srv_ai_window'],
    [/^The threshold, the time range and the interval must be whole numbers/, 'srv_ai_whole'],
    [/^The field to group by is not a field name/, 'srv_ai_group_field'],
    [/^A case needs a title/, 'srv_ai_case_title'],
    [/^A handover is already being written/, 'srv_ai_ho_busy'],
    [/^Handover not found/, 'srv_ai_ho_none'],
    [/^At most (\d+) known benign rules/, 'srv_ai_known_full'],
    [/^Could not save: (.*)/, 'srv_ai_save_failed'],
    [/^Message not found/, 'srv_ai_msg_none'],
    [/^This conversation has no answer yet/, 'srv_ai_no_answer_yet'],
    [/^Unknown LLM server (.*)/, 'srv_ai_llm_unknown'],
    [/^No LLM server is (?:set up|configured)/, 'srv_ai_llm_none'],
    [/^LLM server (.*) is no longer configured/, 'srv_ai_llm_gone'],
    [/^Unknown severity/, 'srv_ai_sev'],
    [/^The model's text was cut off/, 'srv_ai_cut'],
    [/^The dashboard address must look like/, 'srv_ai_dash_url'],
    [/^Enter the user name and password of a dashboard user/, 'srv_ai_dash_cred'],
    [/^The dashboard certificate could not be verified/, 'srv_ai_dash_tls'],
    [/^Could not reach the dashboard: (.*)/, 'srv_ai_dash_down'],
    [/^The dashboard refused the user name or password/, 'srv_ai_dash_refused'],
    [/^The index pattern (\S+) does not exist yet/, 'srv_ai_dash_pattern'],
    [/^Import failed \(HTTP (\d+)\)/, 'srv_ai_import'],
    [/^Could not reach the indexer: (.*)/, 'srv_ai_ix_down'],
    [/^A picked chart is not one of this conversation/, 'srv_ai_chart_gone'],
    [/^A summary report of this conversation is already being made/, 'srv_ai_sum_busy'],
    [/^Summary report not found/, 'srv_ai_sum_none'],
    [/^The schedule needs five cron fields/, 'srv_ai_cron5'],
    [/^The schedule is not a valid cron expression/, 'srv_ai_cron_bad'],
    [/^The schedule never runs/, 'srv_ai_cron_never'],
    [/^A question can run at most once an hour/, 'srv_ai_cron_often'],
    [/^Not an e-mail address: (.*)/, 'srv_ai_mail_bad'],
    [/^At most (\d+) recipients/, 'srv_ai_mail_many'],
    [/^E-mail is not set up/, 'srv_ai_mail_off'],
    [/^Schedule not found/, 'srv_ai_sched_none'],
    [/^This schedule is already running/, 'srv_ai_sched_busy'],
    [/^Asking the indexer again: (\d+) of (\d+)/, 'srv_ai_sum_ix'],
    [/^The model is reading the conversation/, 'srv_ai_sum_read'],
    [/^The model is thinking/, 'srv_ai_sum_think'],
    [/^The model is writing the summary: ([\d,]+) characters/, 'srv_ai_sum_write'],
    [/^Waiting for the LLM server: it is busy/, 'srv_ai_sum_wait'],
    [/^The model's answer was cut off, asking again/, 'srv_ai_sum_longer'],
    [/^Writing the report/, 'srv_ai_sum_page'],
    [/^The model did not return a usable summary/, 'srv_ai_sum_bad'],
    [/^At most (\d+) schedules/, 'srv_ai_sched_full'],
    [/^The model gave no answer/, 'srv_ai_sched_none2'],
    [/^The answer was cut off$/, 'srv_ai_sched_cut'],
    [/^The answer ended with an error: (.*)/, 'srv_ai_sched_err'],
    [/^The answer was written without querying Wazuh/, 'srv_ai_sched_noq'],
    [/^Every query of the answer failed/, 'srv_ai_sched_allbad'],
];

// Graphs drawn from the indexer's records (lib/ai_graphs.py), shown under the answer that asked for them:
// who connected to whom, and process trees. Every node is a value the indexer returned; the model only
// asked for the graph. Wheel to zoom, drag to move, click a node for its details.

const _aiGraphs = {};          // "msgIndex-callIndex" -> {graph, call}

function aiGraphsHtml(m, i) {
    const out = [];
    (m.calls || []).forEach((c, k) => {
        const g = c && c.graph;
        if (!g || !Array.isArray(g.nodes) || !g.nodes.length) return;
        const key = `${i}-${k}`;
        _aiGraphs[key] = {graph: g, call: c};
        const kind = g.kind === 'process_tree' ? 'process' : 'network';
        const n = g.nodes.length, e = (g.edges || []).length;
        const sum = t(kind === 'process' ? 'ai_graph_proc_sum' : 'ai_graph_net_sum').replace('{n}', formatNumber(n)).replace('{e}', formatNumber(e));
        out.push(`<section class="ai-graph" data-graph="${esc(key)}">
            <div class="ai-graph-head">${icon(kind === 'process' ? 'task' : 'server', 16)}
                <span class="ai-graph-title">${esc(t(kind === 'process' ? 'ai_graph_proc' : 'ai_graph_net'))}</span>
                <span class="ai-graph-sum">${esc(sum)}${g.truncated ? ` · ${esc(t('ai_graph_cut'))}` : ''}</span>
                <span class="ai-graph-tools">
                    <button type="button" class="btn-secondary btn-sm ai-graph-fit" title="${esc(t('ai_graph_fit'))}">${icon('refresh', 14)}</button>
                    ${_graphOpen(c.dashboard_url)}
                </span></div>
            <div class="ai-graph-body"><svg class="ai-graph-svg" role="img" aria-label="${esc(sum)}"></svg>
                <aside class="ai-graph-panel hidden"></aside></div>
            <div class="ai-graph-foot">${icon('info', 12)}<span>${esc(t(kind === 'process' ? 'ai_graph_proc_note' : 'ai_graph_net_note'))}</span></div>
        </section>`);
    });
    return out.join('');
}

const _SVGNS = 'http://www.w3.org/2000/svg';
function _svgEl(tag, attrs, text) {
    const el = document.createElementNS(_SVGNS, tag);
    for (const [k, v] of Object.entries(attrs || {})) if (v !== undefined && v !== null) el.setAttribute(k, String(v));
    if (text !== undefined) el.textContent = text;
    return el;
}
const _cut = (s, n) => { s = String(s || ''); return s.length > n ? s.slice(0, n - 1) + '…' : s; };

// process tree: left to right, a leaf per row, a parent centred on its children
function _layoutTree(g) {
    const kids = {}, hasParent = new Set();
    (g.edges || []).forEach(([a, b]) => { (kids[a] = kids[a] || []).push(b); hasParent.add(b); });
    const byId = Object.fromEntries(g.nodes.map(n => [n.id, n]));
    const pos = {};
    let row = 0;
    const seen = new Set();
    const place = (id, depth) => {
        if (seen.has(id) || !byId[id]) return null;
        seen.add(id);
        const cs = (kids[id] || []).filter(c => byId[c]).sort((a, b) => String(byId[a].time).localeCompare(String(byId[b].time)));
        const ys = cs.map(c => place(c, depth + 1)).filter(y => y !== null);
        const y = ys.length ? (ys[0] + ys[ys.length - 1]) / 2 : row++;
        pos[id] = {x: depth, y};
        return y;
    };
    g.nodes.filter(n => !hasParent.has(n.id)).sort((a, b) => String(a.time).localeCompare(String(b.time))).forEach(n => place(n.id, 0));
    g.nodes.forEach(n => { if (!pos[n.id]) place(n.id, 0); });
    return {pos, colW: 250, rowH: 46};
}

const NET_MAX_COLS = 8;
// network: columns by how far a node is from where connections start; a cycle falls back to first seen
function _layoutNet(g) {
    const ins = {}, outs = {};
    g.nodes.forEach(n => { ins[n.id] = []; outs[n.id] = []; });
    (g.edges || []).forEach(e => { if (outs[e.from] && ins[e.to] && e.from !== e.to) { outs[e.from].push(e.to); ins[e.to].push(e.from); } });
    // columns by the longest path from where connections start (a node fed by a node of its own column moves
    // one column right); cycles stop after a few rounds, at most NET_MAX_COLS columns (a chain followed 6 hops = 7)
    const col = {};
    g.nodes.forEach(n => { col[n.id] = 0; });
    for (let round = 0; round < NET_MAX_COLS + 1; round++) {
        let moved = false;
        g.nodes.forEach(n => ins[n.id].forEach(u => {
            if (col[u] + 1 > col[n.id] && col[u] + 1 <= NET_MAX_COLS - 1) { col[n.id] = col[u] + 1; moved = true; }
        }));
        if (!moved) break;
    }
    // a pure source with no incoming edge stays left; a node only pointed at from the right keeps its column
    const cols = {};
    g.nodes.forEach(n => (cols[col[n.id]] = cols[col[n.id]] || []).push(n.id));
    const keys = Object.keys(cols).map(Number).sort((a, b) => a - b);
    // first order: busiest first; then sweeps that place each node at the average row of its neighbours
    const deg = id => ins[id].length + outs[id].length;
    keys.forEach(c => cols[c].sort((a, b) => deg(b) - deg(a)));
    const rowOf = {};
    const index = () => keys.forEach(c => cols[c].forEach((id, k) => { rowOf[id] = k - (cols[c].length - 1) / 2; }));
    index();
    const bary = (id, nb) => { const r = nb.map(x => rowOf[x]).filter(v => v !== undefined); return r.length ? r.reduce((s, v) => s + v, 0) / r.length : rowOf[id]; };
    for (let sweep = 0; sweep < 4; sweep++) {
        const order = sweep % 2 ? keys.slice().reverse() : keys;
        order.forEach(c => {
            cols[c].sort((a, b) => bary(a, sweep % 2 ? outs[a] : ins[a]) - bary(b, sweep % 2 ? outs[b] : ins[b]));
            cols[c].forEach((id, k) => { rowOf[id] = k - (cols[c].length - 1) / 2; });
        });
    }
    const tall = Math.max(...keys.map(c => cols[c].length));
    const pos = {};
    keys.forEach((c, ci) => cols[c].forEach((id, k) => { pos[id] = {x: ci, y: k + (tall - cols[c].length) / 2}; }));
    // the lanes: each source with edges to the next column gets its own vertical run
    const lanes = {};
    keys.forEach(c => {
        const srcs = cols[c].filter(id => outs[id].length);
        srcs.forEach((id, k) => { lanes[id] = {k, n: srcs.length}; });
    });
    // a long chain (six hops = seven columns) packs its columns closer, so the whole of it opens readable
    return {pos, colW: keys.length > 5 ? 240 : 320, rowH: 44, lanes};
}

// horizontal, then vertical, then horizontal, with rounded corners (no curves across the page)
function _elbow(x1, y1, x2, y2, mx) {
    const dy = y2 - y1;
    if (Math.abs(dy) < 0.5) return `M${x1},${y1} H${x2}`;
    const s = dy > 0 ? 1 : -1, h1 = mx >= x1 ? 1 : -1, h2 = x2 >= mx ? 1 : -1;
    const r = Math.max(0, Math.min(10, Math.abs(dy) / 2, Math.abs(mx - x1), Math.abs(x2 - mx)));
    return `M${x1},${y1} H${mx - h1 * r} Q${mx},${y1} ${mx},${y1 + s * r} V${y2 - s * r} Q${mx},${y2} ${mx + h2 * r},${y2} H${x2}`;
}

// several horizontal and vertical runs through the given corners, each corner rounded
function _ortho(pts) {
    const q = pts.filter((pt, k) => k === 0 || pt[0] !== pts[k - 1][0] || pt[1] !== pts[k - 1][1]);
    let d = `M${q[0][0]},${q[0][1]}`;
    for (let k = 1; k < q.length - 1; k++) {
        const [ax, ay] = q[k - 1], [bx, by] = q[k], [cx, cy] = q[k + 1];
        const r = Math.max(0, Math.min(10, (Math.abs(bx - ax) + Math.abs(by - ay)) / 2, (Math.abs(cx - bx) + Math.abs(cy - by)) / 2));
        const ux = Math.sign(bx - ax), uy = Math.sign(by - ay), vx = Math.sign(cx - bx), vy = Math.sign(cy - by);
        d += ` L${bx - ux * r},${by - uy * r} Q${bx},${by} ${bx + vx * r},${by + vy * r}`;
    }
    const z = q[q.length - 1];
    return d + ` L${z[0]},${z[1]}`;
}

// a free height for a line crossing the columns between its two ends: the one nearest `want` that no card of
// those columns covers (cards are 32 px high; 4 px kept clear), above or below them all when the gaps are full
function _freeY(cards, want) {
    const clear = y => cards.every(c => Math.abs(y - c) > 20);
    if (clear(want)) return want;
    for (let d = 2; d < 4000; d += 2) {
        if (clear(want - d)) return want - d;
        if (clear(want + d)) return want + d;
    }
    return want;
}

function aiGraphsDraw(root) {
    (root || document).querySelectorAll('section.ai-graph[data-graph]').forEach(sec => {
        const item = _aiGraphs[sec.dataset.graph];
        if (!item || sec.dataset.drawn) return;
        sec.dataset.drawn = '1';
        _drawGraph(sec, item.graph, item.call);
    });
}

function _drawGraph(sec, g, call) {
    const svg = sec.querySelector('svg.ai-graph-svg');
    const proc = g.kind === 'process_tree';
    const L = proc ? _layoutTree(g) : _layoutNet(g);
    const byId = Object.fromEntries(g.nodes.map(n => [n.id, n]));
    const P = id => ({x: 20 + L.pos[id].x * L.colW, y: 24 + L.pos[id].y * L.rowH});
    const nodeW = proc ? 200 : 170;
    const defs = _svgEl('defs');
    ['', '-bad'].forEach(s => {
        const mk = _svgEl('marker', {id: `ai-arrow${s}-${sec.dataset.graph}`, viewBox: '0 0 10 10', refX: 9, refY: 5, markerWidth: 9, markerHeight: 9, markerUnits: 'userSpaceOnUse', orient: 'auto-start-reverse'});
        mk.appendChild(_svgEl('path', {d: 'M0,0 L10,5 L0,10 z', class: 'ai-g-arrow' + (s ? ' ai-g-arrow-bad' : '')}));
        defs.appendChild(mk);
    });
    svg.appendChild(defs);
    const world = _svgEl('g', {class: 'ai-g-world'});
    svg.appendChild(world);
    const maxC = Math.max(1, ...(g.edges || []).map(e => e.count || 1));
    // several connections into one address arrive a few pixels apart (in order of their source's height) and
    // their numbers sit one after the other along the line: in one point the last drawn hid the others
    const arrive = new Map();
    if (!proc) {
        const into = {};
        (g.edges || []).forEach(e => { if (L.pos[e.from] && L.pos[e.to] && L.pos[e.to].x > L.pos[e.from].x) (into[e.to] = into[e.to] || []).push(e); });
        Object.values(into).forEach(list => {
            list.sort((u, v) => P(u.from).y - P(v.from).y);
            const n = list.length, step = n > 1 ? Math.min(8, 24 / (n - 1)) : 0;
            list.forEach((e, k) => arrive.set(e, {dy: (k - (n - 1) / 2) * step, k, n}));
        });
    }
    // edges first, nodes on top
    (g.edges || []).forEach(e => {
        const a = proc ? e[0] : e.from, b = proc ? e[1] : e.to;
        if (!L.pos[a] || !L.pos[b]) return;
        const p = P(a), q = P(b);
        const x1 = p.x + nodeW, y1 = p.y;
        // a connection back to an earlier column goes into the target's right side
        const back = q.x <= p.x;
        const at = arrive.get(e) || {dy: 0, k: 0, n: 1};
        const x2 = back ? q.x + nodeW + 4 : q.x - 4, y2 = q.y + at.dy;
        // the split sits near the children in a tree (one trunk, like a file tree), half way otherwise
        // network: each source's vertical run a few pixels apart, so lines from different sources do not merge
        const ln = (L.lanes || {})[a];
        const gap = Math.max(20, (q.x - p.x - nodeW) - 40);
        const lane = proc || !ln ? 0 : (ln.k - (ln.n - 1) / 2) * Math.min(7, gap / Math.max(1, ln.n));
        const mx = back ? Math.max(x1, x2) + 18 + Math.abs(lane) : (proc ? Math.max(x1 + 14, x2 - 24) : (x1 + x2) / 2 + lane);
        const bad = !proc && e.blocked && e.blocked >= (e.count || 0) / 2;
        const w = proc ? 1.4 : (1 + 3.5 * Math.log(1 + (e.count || 1)) / Math.log(1 + maxC)).toFixed(2);
        // a connection that skips a column: a turn at the middle would run behind that column's cards, so it
        // turns in the gap after its source, crosses the columns between at a height no card covers, and turns
        // again in the gap before its target
        const ca = L.pos[a].x, cb = L.pos[b].x;
        let d = _elbow(x1, y1, x2, y2, mx);
        if (!proc && !back && cb - ca >= 2) {
            const between = g.nodes.filter(n => L.pos[n.id] && L.pos[n.id].x > ca && L.pos[n.id].x < cb).map(n => P(n.id).y);
            const gapW = L.colW - nodeW;
            const m1 = x1 + gapW / 2 + lane, m2 = x2 - gapW / 2 + 4 + lane;
            const cy = _freeY(between, (y1 + y2) / 2 + lane);
            d = _ortho([[x1, y1], [m1, y1], [m1, cy], [m2, cy], [m2, y2], [x2, y2]]);
        }
        const path = _svgEl('path', {d, class: 'ai-g-edge' + (bad ? ' ai-g-edge-bad' : '') + (proc ? ' ai-g-edge-proc' : ''),
            'stroke-width': w, 'marker-end': `url(#ai-arrow${bad ? '-bad' : ''}-${sec.dataset.graph})`, 'data-a': a, 'data-b': b});
        if (!proc) {
            const ports = (e.ports || []).map(x => `${x[0]} (${formatNumber(x[1])})`).join(', ')
                + (e.ports_more ? ` ${t('ai_graph_more_ports').replace('{n}', formatNumber(e.ports_more))}` : '');
            path.appendChild(_svgEl('title', {}, `${e.from} → ${e.to}\n${t('ai_graph_count')}: ${formatNumber(e.count || 0)}${e.blocked ? `\n${t('ai_graph_blocked')}: ${formatNumber(e.blocked)}` : ''}${ports ? `\n${t('ai_graph_ports')}: ${ports}` : ''}${e.first ? `\n${formatDT(e.first)} – ${formatDT(e.last)}` : ''}`));
        }
        world.appendChild(path);
        if (!proc && (e.step || ((e.ports || []).length && (g.edges || []).length <= 30))) {
            // near the target end, where the fanned-out lines are apart
            const shift = at.n > 1 ? (at.k % 3) * 22 : 0;
            const lx = (e.step ? x2 - 16 : x2 - 24) - shift, ly = e.step ? y2 : y2 - 4;
            if (e.step) {
                world.appendChild(_svgEl('circle', {cx: lx, cy: ly, r: 9, class: 'ai-g-step'}));
                world.appendChild(_svgEl('text', {x: lx, y: ly + 3.5, 'text-anchor': 'middle', class: 'ai-g-step-t'}, String(e.step)));
            } else {
                world.appendChild(_svgEl('text', {x: lx, y: ly - 4, 'text-anchor': 'middle', class: 'ai-g-port'},
                    ':' + e.ports[0][0] + (e.ports_more || (e.ports || []).length > 1 ? ` +${formatNumber((e.ports_more || 0) + e.ports.length - 1)}` : '')));
            }
        }
    });
    g.nodes.forEach(n => {
        if (!L.pos[n.id]) return;
        const p = P(n.id);
        const cls = ['ai-g-node'];
        if (proc) { if ((n.flags || []).length) cls.push('ai-g-flag'); if (n.outside) cls.push('ai-g-outside'); }
        else { cls.push(n.zone === 'external' ? 'ai-g-ext' : (n.zone === 'internal' ? 'ai-g-int' : 'ai-g-unk')); if (n.focus) cls.push('ai-g-focus'); if (n.blocked) cls.push('ai-g-hasblock'); }
        const grp = _svgEl('g', {class: cls.join(' '), tabindex: 0, 'data-node': n.id, transform: `translate(${p.x},${p.y})`});
        grp.appendChild(_svgEl('rect', {x: 0, y: -16, width: nodeW, height: 32, rx: 8, class: 'ai-g-box'}));
        grp.appendChild(_svgEl('rect', {x: 0, y: -16, width: 5, height: 32, rx: 2.5, class: 'ai-g-bar'}));
        if (proc) {
            grp.appendChild(_svgEl('text', {x: 13, y: -2, class: 'ai-g-label'}, _cut(n.label, 24)));
            if (n.count > 1) grp.appendChild(_svgEl('text', {x: nodeW - 8, y: -2, 'text-anchor': 'end', class: 'ai-g-count'}, `×${formatNumber(n.count)}`));
            grp.appendChild(_svgEl('text', {x: 13, y: 10, class: 'ai-g-sub'}, _cut(n.cmd || n.image, 32)));
        } else {
            grp.appendChild(_svgEl('text', {x: 13, y: -2, class: 'ai-g-label'}, _cut(n.label, 22)));
            grp.appendChild(_svgEl('text', {x: 13, y: 10, class: 'ai-g-sub'},
                `↗ ${formatNumber(n.out || 0)}   ↘ ${formatNumber(n.in || 0)}` + (n.blocked ? `   ⊘ ${formatNumber(n.blocked)}` : '')));
        }
        grp.appendChild(_svgEl('title', {}, proc ? `${n.image || n.label}\n${n.cmd || ''}` : `${n.id}`));
        world.appendChild(grp);
    });
    // fit, zoom, drag
    const bb = () => { const b = world.getBBox(); return {x: b.x - 20, y: b.y - 20, w: Math.max(200, b.width + 40), h: Math.max(120, b.height + 40)}; };
    // start readable: a network graph that still reads at half size or more opens WHOLE (a chain of six hops
    // must be seen end to end) in a box as tall as the graph; otherwise its top-left part at 90 % and the
    // "fit to view" button. CSSOM height (allowed by the CSP, unlike a style attribute).
    const body = sec.querySelector('.ai-graph-body');
    const start = () => {
        const b = bb(), W = svg.getBoundingClientRect().width || 800;
        if (!proc && W / b.w >= 0.5) {
            const k = Math.min(1, W / b.w);
            body.style.height = `${Math.round(Math.max(200, Math.min(640, b.h * k)))}px`;
            const H = svg.getBoundingClientRect().height || 460;
            const v = {x: b.x, y: b.y, w: W / k, h: H / k};
            v.x = b.x - (v.w - b.w) / 2; v.y = b.y - (v.h - b.h) / 2;
            return v;
        }
        const r = svg.getBoundingClientRect();
        const H = r.height || 460;
        const k = Math.min(W / b.w, H / b.h);
        if (k >= 0.9) return b;
        const v = {x: b.x, y: b.y, w: W / 0.9, h: H / 0.9};
        if (!proc) {
            // open on the address asked about (or the busiest source), not on the top of the first column
            const anchor = g.focus && L.pos[g.focus] ? g.focus
                : g.nodes.slice().sort((x, y) => (y.out || 0) - (x.out || 0))[0].id;
            if (L.pos[anchor]) v.y = Math.max(b.y, Math.min(b.y + b.h - v.h, P(anchor).y - v.h / 2));
        }
        return v;
    };
    let vb = start();
    const apply = () => svg.setAttribute('viewBox', `${vb.x} ${vb.y} ${vb.w} ${vb.h}`);
    apply();
    sec.querySelector('.ai-graph-fit').addEventListener('click', () => { vb = bb(); apply(); });
    svg.addEventListener('wheel', ev => {
        ev.preventDefault();
        const r = svg.getBoundingClientRect(), k = ev.deltaY > 0 ? 1.15 : 1 / 1.15;
        const fx = vb.x + (ev.clientX - r.left) / r.width * vb.w, fy = vb.y + (ev.clientY - r.top) / r.height * vb.h;
        vb = {x: fx - (fx - vb.x) * k, y: fy - (fy - vb.y) * k, w: vb.w * k, h: vb.h * k};
        apply();
    }, {passive: false});
    let drag = null;
    svg.addEventListener('pointerdown', ev => { if (ev.target.closest('[data-node]')) return; drag = {x: ev.clientX, y: ev.clientY, vb: {...vb}}; svg.setPointerCapture(ev.pointerId); });
    svg.addEventListener('pointermove', ev => {
        if (!drag) return;
        const r = svg.getBoundingClientRect();
        vb = {...drag.vb, x: drag.vb.x - (ev.clientX - drag.x) / r.width * vb.w, y: drag.vb.y - (ev.clientY - drag.y) / r.height * vb.h};
        apply();
    });
    svg.addEventListener('pointerup', () => { drag = null; });
    const open = id => _graphPanel(sec, g, call, byId[id]);
    svg.querySelectorAll('[data-node]').forEach(el => {
        el.addEventListener('click', () => open(el.dataset.node));
        el.addEventListener('keydown', ev => { if (ev.key === 'Enter' || ev.key === ' ') { ev.preventDefault(); open(el.dataset.node); } });
    });
}

const _graphOpen = url => /^https?:\/\//.test(url || '') ? `<a class="btn-secondary btn-sm ai-call-open" href="${esc(url)}" target="_blank" rel="noopener noreferrer">${icon('open_window', 13)}<span>${esc(t('ai_call_open'))}</span></a>` : '';

// a node's own search in the dashboard: the step's link with the node added to its query
function _nodeLink(call, q) {
    const url = call.dashboard_url || '', m = /query:\(language:lucene,query:'((?:[^'!]|![!'])*)'\)\)$/.exec(url);
    if (!m || !q) return '';
    const base = m[1].replace(/!(['!])/g, '$1');
    const both = (base ? `(${base}) AND ` : '') + `(${q})`;
    return url.slice(0, m.index) + `query:(language:lucene,query:'${both.replace(/[!']/g, '!$&')}'))`;
}

function _graphPanel(sec, g, call, n) {
    const panel = sec.querySelector('.ai-graph-panel');
    if (!n) { panel.classList.add('hidden'); return; }
    sec.querySelectorAll('[data-node].ai-g-sel').forEach(x => x.classList.remove('ai-g-sel'));
    // the selected node's own lines stand out, the rest fade
    sec.querySelectorAll('path.ai-g-edge').forEach(p => {
        const mine = p.getAttribute('data-a') === n.id || p.getAttribute('data-b') === n.id;
        p.classList.toggle('ai-g-hot', mine);
        p.classList.toggle('ai-g-dim', !mine);
    });
    const el = [...sec.querySelectorAll('[data-node]')].find(x => x.dataset.node === n.id);
    if (el) el.classList.add('ai-g-sel');
    const row = (k, v, code) => v || v === 0 ? `<dt>${esc(t(k))}</dt><dd>${code ? `<code>${esc(String(v))}</code>` : esc(String(v))}</dd>` : '';
    let body = '';
    if (g.kind === 'process_tree') {
        body = row('ai_graph_image', n.image, true) + row('ai_graph_cmd', n.cmd, true) + row('ai_graph_user', n.user) + row('ai_graph_host', n.host)
            + row('ai_graph_time', n.time ? formatDT(n.time) : '') + row('ai_graph_pid', n.pid) + row('ai_graph_hash', n.hash, true)
            + (n.count > 1 ? row('ai_graph_times', formatNumber(n.count)) : '')
            + (n.outside ? `<dt></dt><dd class="text-muted">${esc(t('ai_graph_outside'))}</dd>` : '')
            + ((n.flags || []).length ? `<dt>${esc(t('ai_graph_flags'))}</dt><dd class="ai-g-flags">${n.flags.map(x => `<span class="sec-sev sec-sev-high">${esc(x)}</span>`).join(' ')}</dd>` : '');
    } else {
        const es = (g.edges || []).filter(e => e.from === n.id || e.to === n.id).sort((a, b) => (b.count || 0) - (a.count || 0)).slice(0, 12);
        body = row('ai_graph_host', n.address && n.label !== n.address ? n.label : '') + row('ai_graph_addr', n.address || n.id, true) + row('ai_graph_zone', n.zone ? t('ai_graph_zone_' + n.zone) : '')
            + row('ai_graph_out', formatNumber(n.out || 0)) + row('ai_graph_in', formatNumber(n.in || 0))
            + (n.blocked ? row('ai_graph_blocked', formatNumber(n.blocked)) : '')
            + `<dt>${esc(t('ai_graph_peers'))}</dt><dd><ul class="ai-g-peers">${es.map(e => `<li>${e.step ? `<b>${e.step}.</b> ` : ''}${e.from === n.id ? '→' : '←'} <code>${esc(e.from === n.id ? e.to : e.from)}</code> ${esc(formatNumber(e.count || 0))}${(e.ports || []).length ? ` <span class="text-muted">:${esc(e.ports.map(p => p[0]).join(', :'))}${e.ports_more ? ' ' + esc(t('ai_graph_more_ports').replace('{n}', formatNumber(e.ports_more))) : ''}</span>` : ''}${e.blocked ? ` <span class="ai-g-blk">${esc(t('ai_graph_blocked'))} ${esc(formatNumber(e.blocked))}</span>` : ''}</li>`).join('')}</ul></dd>`;
    }
    const link = _nodeLink(call, n.q);
    panel.innerHTML = `<div class="ai-graph-panel-h"><strong>${esc(_cut(n.label, 40))}</strong>
        <button type="button" class="ai-act ai-graph-close" aria-label="${esc(t('btn_close'))}">${icon('close', 14)}</button></div>
        <dl class="ai-graph-dl">${body}</dl>
        ${_graphOpen(link)}`;
    panel.classList.remove('hidden');
    panel.querySelector('.ai-graph-close').addEventListener('click', () => {
        panel.classList.add('hidden');
        if (el) el.classList.remove('ai-g-sel');
        sec.querySelectorAll('path.ai-g-edge').forEach(p => p.classList.remove('ai-g-hot', 'ai-g-dim'));
    });
}

const AIC_I18N = {
"en": {
"ai_act_alert": "Make an alert from a search",
"ai_act_blocklist": "Export a block list",
"ai_act_compare": "Compare with an earlier period",
"ai_act_copy": "Copy",
"ai_act_copy_code": "Copy code",
"ai_act_copy_query": "Copy query",
"ai_act_copy_table": "Copy table (pastes into a spreadsheet)",
"ai_act_copy_table_md": "Copy table as Markdown",
"ai_act_dashboard": "Create a dashboard in Wazuh Dashboard",
"ai_act_edit": "Edit and ask again",
"ai_act_false_positive": "Mark as a false positive",
"ai_act_more": "More actions",
"ai_act_retry": "Answer again",
"ai_act_saved_search": "Save as a search in Wazuh Dashboard",
"ai_act_share": "Send to colleagues",
"ai_alert_all": "* (every alert)",
"ai_alert_count": "Alert count",
"ai_alert_create": "Create the alert",
"ai_alert_done_off": "Monitor \"{t}\" created in the indexer, turned off: turn it on in Wazuh Dashboard → Alerting when ready.",
"ai_alert_done_on": "Monitor \"{t}\" created in the indexer and turned on.",
"ai_alert_enable": "Turn the alert on as soon as it is created",
"ai_alert_every": "Check every (minutes)",
"ai_alert_group": "Count separately for each",
"ai_alert_help": "A monitor is created in the indexer with the account you enter here: it counts the alerts of the search below over a time range, and triggers when the count passes the threshold. jt-wazuh-mgr only creates it; change or delete it in Wazuh Dashboard → Alerting.",
"ai_alert_load_notes": "Load notification channels",
"ai_alert_no_group": "All messages together",
"ai_alert_no_notes": "No notification channel is set up in the indexer yet; the monitor still records when it triggers, and a channel can be added in Wazuh Dashboard later.",
"ai_alert_none": "This answer ran no alert search a monitor can be made from.",
"ai_alert_notes": "Notifications",
"ai_alert_open": "Open Wazuh Dashboard",
"ai_alert_preview": "Every {e} minutes, count the alerts of the last {w} minutes; it triggers when the count is {o} {n}.",
"ai_alert_preview_group": "Every {e} minutes, count the alerts of the last {w} minutes for each {g}; it triggers for each {g} whose count is {o} {n}.",
"ai_alert_query": "Search",
"ai_alert_title": "Alert title",
"ai_alert_window": "Time range (minutes)",
"ai_answer_now": "Answer it",
"ai_bl_done": "Saved {f} with {n} entries",
"ai_bl_done_left": "Saved {f} with {n} entries; {l} domains were left out because this format holds addresses only",
"ai_bl_feed": "listed: {f}",
"ai_bl_fmt_csv": "CSV",
"ai_bl_fmt_fortigate": "FortiGate (CLI script)",
"ai_bl_fmt_pfsense": "pfSense / OPNsense (alias list)",
"ai_bl_fmt_plain": "Plain text (one per line)",
"ai_bl_format": "File format",
"ai_bl_help": "Addresses and domains named in this answer. The file is saved on your computer; nothing is sent to a firewall. Ones found in a threat intelligence list are already ticked; check every entry before you import it.",
"ai_bl_kind_domain": "domain",
"ai_bl_kind_network": "network",
"ai_bl_known": "marked as harmless",
"ai_bl_left": "Left out",
"ai_bl_name": "Name of the group and the file",
"ai_bl_none": "This answer names no outside address or domain that could be blocked.",
"ai_bl_save": "Save the file",
"ai_bl_shared": "shared service: {s}",
"ai_bl_why_internal": "(internal address)",
"ai_bl_why_own": "(your own network)",
"ai_bl_why_wide": "(range too large)",
"ai_call_count": "{n} found",
"ai_call_cve": "CVE records",
"ai_call_cve_none": "no source knows this id",
"ai_call_empty": "No data",
"ai_call_empty_tip": "Nothing was found in this time range: no need to open it in the dashboard to check",
"ai_call_expired": "These alerts are older than the indexer keeps (its oldest alert is from {d}): the dashboard link opens an empty page.",
"ai_call_failed": "Failed",
"ai_call_kev": "exploited in the wild (CISA KEV)",
"ai_call_open": "Open in Wazuh Dashboard",
"ai_call_pages": "Pages found (public web: untrusted text)",
"ai_call_web": "Searched the web for \"{q}\": {n} page(s)",
"ai_call_web_empty": "No pages came back; the search engines may be blocked.",
"ai_call_partial_kept": "Part of this range is older than the indexer keeps (its oldest alert is from {d}): the dashboard shows only the rest.",
"ai_call_rows": "{n} rows",
"ai_call_word": "Read the fields of {q} and looked for “{w}”; it is in:",
"ai_call_word_n": "{n} alert(s)",
"ai_call_word_none": "Read the fields of {q}; “{w}” was not found in them.",
"ai_call_word_plain": "Read the fields of {q} and looked for “{w}”.",
"ai_calls_n": "Queries: {n}",
"ai_calls_note": "Check that each query has the conditions you asked for. Open in Wazuh Dashboard runs the same alert search over the same time range.",
"ai_calls_title": "What the AI looked up",
"ai_case_create": "Create the case",
"ai_case_done": "Case #{n} created.",
"ai_case_help": "A new case is created in the AI response tab; it keeps this conversation (questions, answers and the queries behind them) as notes. Large pages the model wrote are left out of the notes.",
"ai_case_open": "Open the case",
"ai_case_title": "Save as a case",
"ai_chart_empty": "no data when asked",
"ai_chart_idea_title": "Ask for this chart",
"ai_chart_ideas": "Draw it as a chart",
"ai_chart_kind_bar": "Top values",
"ai_chart_kind_html": "Dashboard page",
"ai_chart_kind_mermaid": "Diagram",
"ai_chart_kind_messages": "Records",
"ai_chart_kind_number": "Number",
"ai_chart_kind_svg": "Drawing",
"ai_chart_kind_table": "Table",
"ai_chart_kind_timeline": "Timeline",
"ai_chart_kind_timeseries": "Over time",
"ai_chart_title": "Title",
"ai_check_all_failed": "This answer gives numbers or addresses, but every query for it failed: they come from the model alone. Do not rely on them.",
"ai_check_no_data": "This answer gives numbers, but no data was queried for it: they come from the model alone. Do not rely on them.",
"ai_check_numbers": "These numbers or addresses are not in any query result: {v}. They may be computed from the results, or wrong; check them against the calls below.",
"ai_check_partial": "{n} grouped results reached their limit (see the calls below), so groups past the limit are not in the answer; ask again with a higher limit or a narrower question.",
"ai_check_tool_failed": "{n} of the queries failed (see the calls below), so the answer may be missing data; a failed query is not the same as nothing found.",
"ai_cmp_before": "Earlier period",
"ai_cmp_before_empty": "The indexer holds no alerts at all for the earlier period (deleted by retention, or not received), so nothing can be concluded from this comparison.",
"ai_cmp_change": "Change",
"ai_cmp_d1": "The day before",
"ai_cmp_d28": "Four weeks before",
"ai_cmp_d7": "The week before",
"ai_cmp_gone": "gone",
"ai_cmp_help": "Runs a search of this answer twice in the indexer: for its own time range, and for the same hours of an earlier period.",
"ai_cmp_messages": "Alerts",
"ai_cmp_metric": "The figures per row are {m}, not the number of alerts.",
"ai_cmp_more": "{n} more rows are not shown.",
"ai_cmp_new": "new",
"ai_cmp_none": "This answer has no search that could be compared.",
"ai_cmp_not_listed": "not in the earlier top list",
"ai_cmp_not_listed_note": "The earlier list was cut to its largest values, so these may have been there with a smaller number.",
"ai_cmp_now": "This period",
"ai_cmp_run": "Compare",
"ai_cmp_running": "Asking the indexer for both periods…",
"ai_cmp_total": "All matching alerts",
"ai_cmp_with": "Compare with",
"ai_code": "Code",
"ai_code_fold": "Collapse",
"ai_code_unfold": "Expand ({n} lines)",
"ai_compact_mark": "{n} earlier messages compressed: the model answers with their summary",
"ai_compact_note": "Written by AI from the messages above, which are unchanged. Ask again when an exact figure matters.",
"ai_conv_more": "Show older conversations",
"ai_conv_none_found": "No conversation matches",
"ai_conv_running": "Answering…",
"ai_conv_search": "Search conversations",
"ai_ct_by": "{m} by {g}",
"ai_ct_card": "Distinct {f}",
"ai_ct_count": "Count",
"ai_ct_first": "First seen",
"ai_ct_last": "Last seen",
"ai_ct_more": "{m} and {n} more",
"ai_ct_records": "Records",
"ai_ct_records_q": "Records ({q})",
"ai_ct_split": " by {g}",
"ai_ct_top": "Top {g} ({m})",
"ai_ct_trend": "{m} over time",
"ai_ctx_fig_auto": "this page: 0 (ask the server)",
"ai_ctx_fig_model": "model's own maximum {n}",
"ai_ctx_fig_need": "AI chat needs at least {min}, recommended {rec} (the system rules and tool list alone take about {base})",
"ai_ctx_fig_server": "Server: {s}",
"ai_ctx_fig_set": "set on this page: {n}",
"ai_ctx_fig_slots": "{n} slots",
"ai_ctx_fig_window": "window per request {n} tokens ({s})",
"ai_ctx_how_llamacpp": "llama.cpp: start llama-server with -c {total} (--ctx-size); each of its {slots} slot(s) gets -c divided by --parallel, so either raise -c or lower --parallel.",
"ai_ctx_how_lmstudio": "LM Studio: set Context Length to {n} in the model's load settings and load it again.",
"ai_ctx_how_ollama": "Ollama: on the Ollama host run systemctl edit ollama, add Environment=\"OLLAMA_CONTEXT_LENGTH={n}\" under [Service] and restart Ollama (or add PARAMETER num_ctx {n} to the model's Modelfile). Ollama lowers it by itself when the GPU memory is short: check the CONTEXT column of ollama ps while a question runs.",
"ai_ctx_how_openai": "Set this model's context length on the LLM server to at least {n} tokens.",
"ai_ctx_how_other": "Set this model's context length on the LLM server to at least {n} tokens.",
"ai_ctx_how_vllm": "vLLM: start it with --max-model-len {n} (no more than the model's own maximum).",
"ai_ctx_llamacpp_slots": "The server splits -c over {slots} slots; each request gets one slot's share.",
"ai_ctx_model_too_small": "This model itself takes at most {max} tokens, less than the {need} AI chat needs. Use a model with a longer context.",
"ai_ctx_ok": "The context window fits AI chat.",
"ai_ctx_ollama_not_loaded": "Ollama has not loaded this model now and its Modelfile sets no num_ctx, so {n} (Ollama's default) is assumed. The real size comes from OLLAMA_CONTEXT_LENGTH, which Ollama shows only once the model is loaded: ask one question, then press Test again.",
"ai_ctx_over_window_seen": "A question at {at} sent about {sent} tokens, more than the {window} the server runs: the start of the request (rules, tools, earlier results) was cut or refused, so that answer can be wrong.",
"ai_ctx_server_below_rec": "{n} tokens works, but a question with several lookups runs out of room; {rec} is recommended. Raise it on the LLM server.",
"ai_ctx_server_small": "{n} tokens is too small: the system rules and tool list alone take about {base}, so AI chat needs at least {need}; {rec} is recommended. Raise it on the LLM server.",
"ai_ctx_set_above_server": "This page sets {set} tokens, but the LLM server really runs {server}. A longer request is cut at the start by the server (Ollama, which drops the rules and the tool list and gets answers such as \"{}\") or refused (llama.cpp, vLLM). Set this page to 0 to use the server's figure, or raise the server first and then set it.",
"ai_ctx_set_below_server": "This page sets {set} tokens, less than the {server} the server runs, so answers get less room than they could. Set 0 to use the server's figure.",
"ai_ctx_set_unverified": "This page sets {set} tokens, but the server's real window could not be read, so the two cannot be compared. Make sure the server really runs {set}, or set 0.",
"ai_ctx_side_check": "To check",
"ai_ctx_side_model": "Model",
"ai_ctx_side_page": "This page",
"ai_ctx_side_server": "LLM server",
"ai_ctx_unknown": "The server did not say its context window, so {n} tokens are assumed. Enter the size the server really runs on this page.",
"ai_dash_charts": "Charts",
"ai_dash_create": "Create in Wazuh Dashboard",
"ai_dash_creating": "Creating…",
"ai_dash_done": "Dashboard created in Wazuh Dashboard: {t}",
"ai_dash_from": "From",
"ai_dash_help": "Each chart below is a query this answer ran; Wazuh Dashboard runs it again as a live visualization. Anything else on a page the model drew (its text and its own drawings) is not carried over.",
"ai_dash_name": "Dashboard title",
"ai_dash_none": "This answer ran no query that can be a chart (counts, top values and breakdowns can).",
"ai_dash_open": "Open in Wazuh Dashboard",
"ai_dash_r_1d": "Last day",
"ai_dash_r_30d": "Last 30 days",
"ai_dash_r_7d": "Last 7 days",
"ai_dash_r_8h": "Last 8 hours",
"ai_dash_r_custom": "Custom",
"ai_dash_range": "Time range",
"ai_dash_time_auto": "Charts over time use an automatic interval for the range picked.",
"ai_dash_title": "Create a dashboard in Wazuh Dashboard",
"ai_dash_to": "To",
"ai_dash_vis": "Chart type",
"ai_dash_vis_area": "Area",
"ai_dash_vis_bar": "Bar",
"ai_dash_vis_line": "Line",
"ai_dash_vis_numeric": "Number",
"ai_dash_vis_pie": "Pie",
"ai_dash_vis_table": "Table",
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
"ai_fp_addresses": "Other addresses in this answer (accepted for every rule)",
"ai_fp_done": "Added {r} known benign rule(s), closed {c} case(s).",
"ai_fp_help": "Tick what this answer showed to be a false positive. Each tick becomes a known benign rule: Wazuh keeps alerting, but the matching alerts no longer open a case or trigger an automatic response. A ticked case is closed.",
"ai_fp_incidents": "Open cases this answer names",
"ai_fp_level": "Level {n}",
"ai_fp_none": "This answer names no open case and no address.",
"ai_fp_open": "Open AI response",
"ai_fp_pick": "Tick at least one",
"ai_fp_reason_default": "False positive per AI chat: {t}",
"ai_graph_addr": "Address",
"ai_graph_blocked": "Blocked",
"ai_graph_cmd": "Command line",
"ai_graph_count": "Connections",
"ai_graph_cut": "busiest part shown",
"ai_graph_fit": "Fit to view",
"ai_graph_flags": "Matches",
"ai_graph_hash": "Hash",
"ai_graph_host": "Host",
"ai_graph_image": "Program",
"ai_graph_in": "Incoming",
"ai_graph_more_ports": "+{n} more ports",
"ai_graph_net": "Network behaviour",
"ai_graph_net_note": "Drawn by jt-wazuh-mgr from the records in the Wazuh indexer, not by the model. Line width follows the number of connections; red = mostly blocked or failed logins. Wheel to zoom, drag to move, click an address for its connections.",
"ai_graph_net_sum": "{n} addresses, {e} connections",
"ai_graph_out": "Outgoing",
"ai_graph_outside": "Started before this time range (known only as a parent).",
"ai_graph_peers": "Connections",
"ai_graph_pid": "Process ID",
"ai_graph_ports": "Ports",
"ai_graph_proc": "Process tree",
"ai_graph_proc_note": "Drawn by jt-wazuh-mgr from process-creation events in the Wazuh indexer, not by the model. Red = command line matches a known attacker pattern (a hint, not a verdict); grey = started before the range. Click a process for its details.",
"ai_graph_proc_sum": "{n} processes",
"ai_graph_time": "Started",
"ai_graph_times": "Times run",
"ai_graph_user": "User",
"ai_graph_zone": "Zone",
"ai_graph_zone_external": "External",
"ai_graph_zone_internal": "Internal",
"ai_grp_older": "Older",
"ai_grp_pinned": "Pinned",
"ai_grp_today": "Today",
"ai_grp_week": "Previous 7 days",
"ai_grp_yesterday": "Yesterday",
"ai_ho_background": "You may close this window; the finished handover appears in the list of conversations.",
"ai_ho_btn": "Shift handover",
"ai_ho_failed": "The handover could not be written",
"ai_ho_help": "Writes one handover from your AI chat conversations of a shift: what was asked, the conclusions and what is still open. It is saved as a new conversation that you can edit by asking, send or export.",
"ai_ho_hours": "The last {h} hours",
"ai_ho_none": "You have no conversations in this period.",
"ai_ho_period": "Period",
"ai_ho_questions": "{n} questions",
"ai_ho_unanswered": "last question not answered",
"ai_ho_write": "Write the handover",
"ai_ho_writing": "Writing the handover… {s} s",
"ai_input_ph": "e.g. Which agents had the most level 12+ alerts in the last 24 hours?",
"ai_level": "Level {n}",
"ai_llm_claude": "Claude API: alert data goes to Anthropic",
"srv_claude_declined": "The model declined to answer (refusal category: {1})",
"srv_claude_denied": "Claude API: permission denied ({1})",
"srv_claude_down": "The Claude API cannot be reached ({1})",
"srv_claude_http": "Claude API answered HTTP {1}: {2}",
"srv_claude_key": "Claude API refused the API key (HTTP 401)",
"srv_claude_model": "Claude API: model {1} not found",
"srv_claude_rate": "Claude API rate limit reached; try again in a minute",
"srv_claude_refused": "Claude API refused the request: {1}",
"srv_claude_timeout": "The Claude API did not answer within {1} s",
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
"ai_ph_compacting": "Summarizing the earlier part of this chat...",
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
"ai_sched_btn": "Scheduled questions",
"ai_sched_cron": "Cron (minute hour day month weekday)",
"ai_sched_custom": "Custom (cron)",
"ai_sched_delete_q": "Delete \"{n}\"? Conversations it already made are kept.",
"ai_sched_delete_title": "Delete the scheduled question",
"ai_sched_edit": "Change the scheduled question",
"ai_sched_enabled": "On",
"ai_sched_help": "The question is asked again on the schedule, with the read-only indexer connection and the service account set in the AI response tab (nobody is signed in at that time). Each run is a new conversation of its owner; the answer can be e-mailed, and a notification can carry the start of it.",
"ai_sched_last": "Last run",
"ai_sched_list": "Scheduled questions",
"ai_sched_name": "Name",
"ai_sched_new": "New scheduled question",
"ai_sched_next": "Next run",
"ai_sched_notify": "Send a notification with the start of the answer",
"ai_sched_off": "Off",
"ai_sched_question": "Question",
"ai_sched_recipients": "E-mail the answer to",
"ai_sched_run": "Run now",
"ai_sched_saved": "Saved \"{n}\".",
"ai_sched_st_failed": "Failed",
"ai_sched_st_ok": "Done",
"ai_sched_st_skipped": "Skipped",
"ai_sched_started": "Started; the conversation appears in the list when the answer is ready.",
"ai_sched_when": "When",
"ai_send": "Send",
"ai_share_case_link": "The message links to the case of this conversation.",
"ai_share_case_no_url": "This conversation has a case, but there is no link to it: set the web address of jt-wazuh-mgr in the notification settings of the AI response tab to add one.",
"ai_share_case_none": "A conversation can only be opened by the person who asked. To let colleagues read it here, save it as a case first.",
"ai_share_channels": "Send through",
"ai_share_done": "Sent through {c}",
"ai_share_failed": "not delivered",
"ai_share_help": "Sends the conclusion as text through the notification channels set up in the AI response tab. Everyone in those channels can read it.",
"ai_share_none": "No notification channel is turned on. Set one up in the AI response tab first.",
"ai_share_note": "Note (optional)",
"ai_share_note_ph": "e.g. Please check this host today",
"ai_share_preview": "Message (your note is put above the question)",
"ai_share_send": "Send",
"ai_si_dashboard": "Sign in to Wazuh Dashboard",
"ai_si_indexer": "Sign in to the indexer",
"ai_si_note": "The password is used for this request only and is not stored.",
"ai_si_pass": "Password",
"ai_si_tls": "Check the certificate",
"ai_si_url": "Address",
"ai_si_user": "User name",
"ai_side_fold": "Hide the conversation list",
"ai_side_unfold": "Show the conversation list",
"ai_sources": "Indexer + Wazuh API",
"ai_sources_api": "Wazuh API only",
"ai_sources_tip": "Where answers come from: alerts, vulnerabilities and inventory from the Wazuh indexer (read-only account); agents, rules, SCA, file integrity and the manager's health from the Wazuh API with your own account.",
"ai_sources_web": " + web search",
"ai_split_tip": "Drag to resize; double-click to reset",
"ai_ss_create": "Create in Wazuh Dashboard",
"ai_ss_done": "\"{t}\" is now a saved search in Wazuh Dashboard",
"ai_ss_help": "Creates a saved search in Wazuh Dashboard with the account you enter here. Colleagues open it in Discover; they do not need jt-wazuh-mgr.",
"ai_ss_none": "This answer has no search that could be saved.",
"ai_ss_open": "Open in Wazuh Dashboard",
"ai_ss_r_answer": "As in the answer: {a} – {b}",
"ai_ss_title": "Title of the saved search",
"ai_stop": "Stop",
"ai_stopped": "Stopped.",
"ai_summary_again": "Make another report",
"ai_summary_bg": "You can close this window: the report keeps being made in the background. Open this dialog again in the same conversation to get it.",
"ai_summary_charts": "Charts to include",
"ai_summary_done": "Report ready.",
"ai_summary_download": "Open the report",
"ai_summary_failed": "The report could not be made: {e}",
"ai_summary_help": "The model writes the conclusions of this conversation. The charts are the conversation's queries run again in the indexer. Numbers and addresses in the text that are not in the data are listed at the top. The report is a web page that can be printed or saved as PDF from the browser.",
"ai_summary_name": "Report title (empty: the model's)",
"ai_summary_no_charts": "No query in this conversation can be a chart; the report will hold the text only.",
"ai_summary_no_text": "The model's summary text is missing (the report has the charts and queries only): {e}",
"ai_summary_running": "Making the report… {p}%",
"ai_summary_save": "Download",
"ai_summary_start": "Make the report",
"ai_summary_title": "Summary report",
"ai_summary_where": "It is kept for one hour.",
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
"ai_tn_cve_lookup": "CVE records",
"ai_tn_fim_files": "File integrity",
"ai_tn_find_fields": "Find fields",
"ai_tn_get_decoders": "Decoders",
"ai_tn_get_rules": "Rules",
"ai_tn_intel_lookup": "Threat intelligence lookup",
"ai_tn_inventory": "Inventory",
"ai_tn_list_agents": "Agents",
"ai_tn_list_groups": "Groups",
"ai_tn_manager_logs": "Manager log",
"ai_tn_network_graph": "Network graph",
"ai_tn_process_tree": "Process tree",
"ai_tn_read_result": "Read kept result",
"ai_tn_sample_alerts": "Sample alerts",
"ai_tn_sca_checks": "SCA checks",
"ai_tn_summarize_alerts": "Alert patterns",
"ai_tn_top_values": "Top values",
"ai_tn_vulnerabilities": "Vulnerabilities",
"ai_tn_web_search": "Web search",
"ai_tokens": "{n} tokens",
"ai_tool_elapsed_tip": "How long this lookup took",
"ai_tool_src_api": "Wazuh API with your own account",
"ai_tool_src_cve": "Official CVE records (NVD, CISA KEV, Microsoft)",
"ai_tool_src_indexer": "Wazuh indexer (read-only account)",
"ai_tool_src_intel": "The site's threat intelligence (MISP, Cortex)",
"ai_tool_src_mcpw": "mcp_wazuh, with your Wazuh API account",
"ai_tool_src_own": "jt-wazuh-mgr's own AI records",
"ai_tool_src_web": "Public web search through the site's search server",
"ai_tool_took": "took {s}",
"ai_truncated": "This answer is incomplete: the model stopped at the length limit.",
"ai_unanswered": "This question has no answer: the service restarted, or the answer failed or was stopped.",
"ai_unanswered_stopped": "You stopped this question before it was answered.",
"ai_unpin": "Unpin",
"ai_usage": "Site today {d} / this month {m}",
"ai_usage_mine": "Mine today {d} / this month {m}",
"ai_usage_tip": "Tokens used by AI chat and AI analysis",
"ai_v5_note": "Wazuh 5.x (beta): the alert tools read the findings (wazuh-findings-v5-*) with the usual field names translated, so questions are asked as on 4.x; levels are the finding's severity (informational 3, low 6, medium 9, high 12, critical 15).",
"ai_wz_user_tip": "Answers read the Wazuh API as this account: what it may not read, the AI cannot read either.",
"btn_cancel": "Cancel",
"btn_close": "Close",
"btn_delete": "Delete",
"btn_edit": "Edit",
"btn_save": "Save",
"case_th_title": "Title",
"loading": "Loading",
"notify_webhook": "Webhook",
"sec_btn_settings": "Settings",
"sec_colon": ": ",
"sec_sev_critical": "Critical",
"sec_sev_high": "High",
"sec_sev_low": "Low",
"sec_sev_medium": "Medium",
"sec_th_severity": "Severity",
"srv_ai_alert_title": "Give the alert a title",
"srv_ai_case_title": "A case needs a title",
"srv_ai_chart_gone": "A picked chart is not one of this conversation",
"srv_ai_cron5": "The schedule needs five cron fields (minute hour day month weekday)",
"srv_ai_cron_bad": "The schedule is not a valid cron expression",
"srv_ai_cron_never": "The schedule never runs",
"srv_ai_cron_often": "A question can run at most once an hour",
"srv_ai_cut": "The model's text was cut off before it was finished",
"srv_ai_dash_cred": "Enter the user name and password of a dashboard user",
"srv_ai_dash_down": "Could not reach the dashboard: {1}",
"srv_ai_dash_pattern": "The index pattern {1} does not exist yet; open Wazuh Dashboard once so it creates it",
"srv_ai_dash_refused": "The dashboard refused the user name or password",
"srv_ai_dash_title": "Give the dashboard a title",
"srv_ai_dash_tls": "The certificate could not be verified. Untick the certificate check if it is self-signed.",
"srv_ai_dash_url": "The dashboard address must look like https://host or https://host:443",
"srv_ai_group_field": "The field to group by is not a field name",
"srv_ai_ho_busy": "A handover is already being written",
"srv_ai_ho_none": "The handover was not found; write it again",
"srv_ai_import": "Import failed (HTTP {1})",
"srv_ai_interval": "The interval must be between {1} and {2} minutes",
"srv_ai_ix_down": "Could not reach the indexer: {1}",
"srv_ai_known_full": "At most {1} known benign rules can be kept",
"srv_ai_llm_gone": "LLM server {1} is no longer set up",
"srv_ai_llm_none": "No LLM server is set up",
"srv_ai_llm_unknown": "Unknown LLM server {1}",
"srv_ai_mail_bad": "Not an e-mail address: {1}",
"srv_ai_mail_many": "At most {1} recipients",
"srv_ai_mail_off": "E-mail is not set up: fill in the SMTP settings in the AI response tab first",
"srv_ai_msg_none": "The answer was not found; reload the conversation",
"srv_ai_no_answer_yet": "This conversation has no answer yet",
"srv_ai_not_in_answer": "A picked value is not one of this answer",
"srv_ai_pick_channel": "Pick at least one channel",
"srv_ai_pick_chart": "Pick at least one chart",
"srv_ai_pick_conv": "Pick at least one conversation",
"srv_ai_pick_item": "Pick at least one item",
"srv_ai_pick_period": "Pick one of the periods",
"srv_ai_pick_search": "Pick one of the searches of this answer",
"srv_ai_pick_until": "Pick how long this stays accepted",
"srv_ai_save_failed": "Could not save: {1}",
"srv_ai_say_why": "Say why this activity is known and accepted",
"srv_ai_sched_allbad": "Every query of the answer failed",
"srv_ai_sched_busy": "This schedule is already running",
"srv_ai_sched_cut": "The answer was cut off",
"srv_ai_sched_err": "The answer ended with an error: {1}",
"srv_ai_sched_full": "At most {1} scheduled questions can be kept",
"srv_ai_sched_name": "Give the schedule a name",
"srv_ai_sched_none": "Schedule not found",
"srv_ai_sched_none2": "The model gave no answer",
"srv_ai_sched_noq": "The answer was written without querying Wazuh",
"srv_ai_sched_question": "Write the question to ask",
"srv_ai_sev": "Unknown severity",
"srv_ai_ss_title": "Give the search a title",
"srv_ai_sum_bad": "The model did not return a usable summary",
"srv_ai_sum_busy": "A summary report of this conversation is already being made",
"srv_ai_sum_ix": "Asking the indexer again: {1} of {2}",
"srv_ai_sum_longer": "The model's answer was cut off, asking again with a longer limit",
"srv_ai_sum_none": "The report is no longer kept; make it again",
"srv_ai_sum_page": "Writing the report",
"srv_ai_sum_read": "The model is reading the conversation",
"srv_ai_sum_think": "The model is thinking",
"srv_ai_sum_wait": "Waiting for the LLM server: it is busy with another request",
"srv_ai_sum_write": "The model is writing the summary: {1} characters",
"srv_ai_threshold": "The threshold must be between {1} and {2}",
"srv_ai_whole": "The threshold, the time range and the interval must be whole numbers",
"srv_ai_window": "The time range must be between {1} and {2} minutes",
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
"srv_too_long": "The question is too long",
"sup_btn_save": "Accept as known benign",
"sup_days_n": "after {n} day(s)",
"sup_days_never": "never",
"sup_expires": "Expires",
"sup_reason": "Reason",
"sup_reason_ph": "e.g. the internal vulnerability scanner, approved by the security team",
"sup_reason_required": "Enter a reason.",
},
"ja": {
"ai_act_alert": "検索からアラートの監視を作成",
"ai_act_blocklist": "ブロックリストを書き出す",
"ai_act_compare": "以前の期間と比較",
"ai_act_copy": "コピー",
"ai_act_copy_code": "コードをコピー",
"ai_act_copy_query": "クエリをコピー",
"ai_act_copy_table": "表をコピー（表計算ソフトに貼り付けできます）",
"ai_act_copy_table_md": "Markdown の表としてコピー",
"ai_act_dashboard": "Wazuh Dashboard にダッシュボードを作成",
"ai_act_edit": "編集してもう一度質問",
"ai_act_false_positive": "誤検知としてマーク",
"ai_act_more": "その他の操作",
"ai_act_retry": "もう一度回答",
"ai_act_saved_search": "Wazuh Dashboard の検索として保存",
"ai_act_share": "同僚に送る",
"ai_alert_all": "*（すべてのアラート）",
"ai_alert_count": "アラート数",
"ai_alert_create": "アラートを作成",
"ai_alert_done_off": "インデクサーに監視「{t}」を作成しました（無効）。準備ができたら Wazuh Dashboard の Alerting で有効にしてください。",
"ai_alert_done_on": "インデクサーに監視「{t}」を作成して有効にしました。",
"ai_alert_enable": "作成後すぐに有効にする",
"ai_alert_every": "実行間隔（分）",
"ai_alert_group": "別々に数えるフィールド",
"ai_alert_help": "ここに入力したアカウントでインデクサーに監視を作成します。下の検索のアラート数を一定の時間範囲で数え、しきい値を超えるとトリガーします。jt-wazuh-mgr は作成のみ行います。変更や削除は Wazuh Dashboard の Alerting で行ってください。",
"ai_alert_load_notes": "通知チャネルを読み込む",
"ai_alert_no_group": "すべてまとめて数える",
"ai_alert_no_notes": "インデクサーにはまだ通知チャネルがありません。監視はトリガーを記録し、通知は後から Wazuh Dashboard で追加できます。",
"ai_alert_none": "この回答には、監視を作成できるアラート検索がありません。",
"ai_alert_notes": "通知",
"ai_alert_open": "Wazuh Dashboard を開く",
"ai_alert_preview": "{e} 分ごとに直近 {w} 分のアラート数を数え、{o} {n} のときにトリガーします。",
"ai_alert_preview_group": "{e} 分ごとに直近 {w} 分のアラート数を {g} ごとに数え、{o} {n} になった {g} ごとにトリガーします。",
"ai_alert_query": "検索",
"ai_alert_title": "アラートのタイトル",
"ai_alert_window": "時間範囲（分）",
"ai_answer_now": "この質問に回答",
"ai_bl_done": "{f} を保存しました（{n} 件）",
"ai_bl_done_left": "{f} を保存しました（{n} 件）。この形式はアドレスのみのため、ドメイン {l} 件は含まれていません",
"ai_bl_feed": "リスト掲載：{f}",
"ai_bl_fmt_csv": "CSV",
"ai_bl_fmt_fortigate": "FortiGate（CLI スクリプト）",
"ai_bl_fmt_pfsense": "pfSense / OPNsense（エイリアス一覧）",
"ai_bl_fmt_plain": "テキスト（1 行に 1 件）",
"ai_bl_format": "ファイル形式",
"ai_bl_help": "この回答に出てくるアドレスとドメインです。ファイルはお使いのコンピューターに保存され、ファイアウォールには送信されません。脅威インテリジェンスのリストにあるものは選択済みです。取り込む前に一件ずつ確認してください。",
"ai_bl_kind_domain": "ドメイン",
"ai_bl_kind_network": "ネットワーク",
"ai_bl_known": "無害として登録済み",
"ai_bl_left": "対象外",
"ai_bl_name": "グループ名とファイル名",
"ai_bl_none": "この回答には、ブロックできる外部のアドレスやドメインがありません。",
"ai_bl_save": "ファイルを保存",
"ai_bl_shared": "共用サービス：{s}",
"ai_bl_why_internal": "（内部アドレス）",
"ai_bl_why_own": "（自社ネットワーク）",
"ai_bl_why_wide": "（範囲が大きすぎます）",
"ai_call_count": "{n} 件",
"ai_call_cve": "CVE 記録",
"ai_call_cve_none": "どの情報源にもない ID",
"ai_call_empty": "データなし",
"ai_call_empty_tip": "この期間には何も見つかりませんでした。ダッシュボードで確かめる必要はありません",
"ai_call_expired": "これらのアラートはインデクサーの保存期間を過ぎています（最も古いアラートは {d}）。ダッシュボードのリンクを開いても何も表示されません。",
"ai_call_failed": "失敗",
"ai_call_kev": "実際に悪用されている（CISA KEV）",
"ai_call_open": "Wazuh Dashboard で開く",
"ai_call_pages": "見つかったページ（公開ウェブ：信頼できないテキスト）",
"ai_call_web": "ウェブで「{q}」を検索：{n} ページ",
"ai_call_web_empty": "ページは見つかりませんでした。検索エンジンがブロックされている可能性があります。",
"ai_call_partial_kept": "この期間の一部はインデクサーの保存期間を過ぎています（最も古いアラートは {d}）。ダッシュボードには残っている分だけが表示されます。",
"ai_call_rows": "{n} 行",
"ai_call_word": "{q} のフィールドを読み、「{w}」を探しました。見つかった場所：",
"ai_call_word_n": "{n} 件",
"ai_call_word_none": "{q} のフィールドを読みましたが、「{w}」は見つかりませんでした。",
"ai_call_word_plain": "{q} のフィールドを読み、「{w}」を探しました。",
"ai_calls_n": "クエリ {n} 件",
"ai_calls_note": "各クエリに求めた条件が入っているか確認してください。「Wazuh Dashboard で開く」は同じクエリと期間でアラートを検索します。",
"ai_calls_title": "AI が調べた内容",
"ai_case_create": "案件を作成",
"ai_case_done": "ケース #{n} を作成しました。",
"ai_case_help": "「AI 対応」タブに新しいケースを作成し、この会話（質問、回答、その裏のクエリ）をメモとして保存します。モデルが書いた大きなページはメモに含めません。",
"ai_case_open": "案件を開く",
"ai_case_title": "ケースとして保存",
"ai_chart_empty": "当時はデータなし",
"ai_chart_idea_title": "このグラフを描いてもらいます",
"ai_chart_ideas": "グラフにする",
"ai_chart_kind_bar": "上位の値",
"ai_chart_kind_html": "ダッシュボード",
"ai_chart_kind_mermaid": "図",
"ai_chart_kind_messages": "レコード明細",
"ai_chart_kind_number": "数値",
"ai_chart_kind_svg": "図形",
"ai_chart_kind_table": "表",
"ai_chart_kind_timeline": "タイムライン",
"ai_chart_kind_timeseries": "時系列",
"ai_chart_title": "タイトル",
"ai_check_all_failed": "この回答には数値やアドレスがありますが、そのためのクエリはすべて失敗しました。モデルが出したもので、根拠にはできません。",
"ai_check_no_data": "この回答には数値がありますが、そのためのデータは照会されていません。数値はモデルが出したもので、根拠にはできません。",
"ai_check_numbers": "次の数値やアドレスはどのクエリ結果にもありません：{v}。結果から計算した値か、誤りの可能性があります。下の呼び出し記録で確認してください。",
"ai_check_partial": "{n} 件の集計結果が上限に達しました（下の呼び出し記録を参照）。上限を超えたグループは回答に含まれていません。上限を上げるか、質問を絞って聞き直してください。",
"ai_check_tool_failed": "{n} 件のクエリが失敗しました（下の呼び出し記録を参照）。回答にはデータが欠けている可能性があります。クエリの失敗は「該当なし」とは違います。",
"ai_cmp_before": "以前の期間",
"ai_cmp_before_empty": "以前の期間のアラートがインデクサーに 1 件もありません（保存期間で削除されたか、受信していません）。この比較から結論は出せません。",
"ai_cmp_change": "増減",
"ai_cmp_d1": "前日",
"ai_cmp_d28": "4 週間前",
"ai_cmp_d7": "前週",
"ai_cmp_gone": "なし",
"ai_cmp_help": "この回答の検索をインデクサーで 2 回実行します。元の期間と、以前の同じ時間帯です。",
"ai_cmp_messages": "アラート数",
"ai_cmp_metric": "各行の数値は {m} で、アラート数ではありません。",
"ai_cmp_more": "ほかに {n} 行あります（非表示）。",
"ai_cmp_new": "新規",
"ai_cmp_none": "この回答には比較できる検索がありません。",
"ai_cmp_not_listed": "以前の上位になし",
"ai_cmp_not_listed_note": "以前の期間は件数の多いものだけを取得しているため、当時も少ない件数で存在した可能性があります。",
"ai_cmp_now": "今回の期間",
"ai_cmp_run": "比較する",
"ai_cmp_running": "インデクサーに両方の期間を問い合わせています…",
"ai_cmp_total": "一致したアラートの合計",
"ai_cmp_with": "比較する期間",
"ai_code": "コード",
"ai_code_fold": "折りたたむ",
"ai_code_unfold": "展開（{n} 行）",
"ai_compact_mark": "前の {n} 件のメッセージを圧縮しました：モデルは要約をもとに回答します",
"ai_compact_note": "上のメッセージから AI が作成しました。元のメッセージは変わりません。正確な数値が必要なときは、もう一度検索してください。",
"ai_conv_more": "さらに前の会話を表示",
"ai_conv_none_found": "一致する会話はありません",
"ai_conv_running": "回答中…",
"ai_conv_search": "会話を検索",
"ai_ct_by": "{m}（{g} 別）",
"ai_ct_card": "{f} の種類数",
"ai_ct_count": "件数",
"ai_ct_first": "初回",
"ai_ct_last": "最終",
"ai_ct_more": "{m}ほか {n} 項目",
"ai_ct_records": "レコード明細",
"ai_ct_records_q": "レコード明細（{q}）",
"ai_ct_split": "（{g} 別）",
"ai_ct_top": "{g} の上位（{m}）",
"ai_ct_trend": "{m}の推移",
"ai_ctx_fig_auto": "このページ：0（サーバーに問い合わせ）",
"ai_ctx_fig_model": "モデル自体の上限 {n}",
"ai_ctx_fig_need": "AI チャットには最低 {min}、推奨 {rec} が必要です（システムルールとツール一覧だけで約 {base}）",
"ai_ctx_fig_server": "サーバー：{s}",
"ai_ctx_fig_set": "このページの設定：{n}",
"ai_ctx_fig_slots": "スロット {n} 個",
"ai_ctx_fig_window": "リクエストごとのコンテキスト {n} トークン（{s}）",
"ai_ctx_how_llamacpp": "llama.cpp：llama-server を -c {total}（--ctx-size）で起動します。{slots} 個のスロットはそれぞれ -c を --parallel で割った長さになるため、-c を大きくするか --parallel を小さくしてください。",
"ai_ctx_how_lmstudio": "LM Studio：モデルの読み込み設定で Context Length を {n} にして、読み込み直してください。",
"ai_ctx_how_ollama": "Ollama：Ollama ホストで systemctl edit ollama を実行し、[Service] に Environment=\"OLLAMA_CONTEXT_LENGTH={n}\" を追加して Ollama を再起動します（またはモデルの Modelfile に PARAMETER num_ctx {n} を追加します）。GPU メモリが足りないと Ollama が自動で下げるため、質問の実行中に ollama ps の CONTEXT 列で確認してください。",
"ai_ctx_how_openai": "LLM サーバーで、このモデルのコンテキスト長を {n} トークン以上に設定してください。",
"ai_ctx_how_other": "LLM サーバーで、このモデルのコンテキスト長を {n} トークン以上に設定してください。",
"ai_ctx_how_vllm": "vLLM：--max-model-len {n} で起動します（モデル自体の上限は超えられません）。",
"ai_ctx_llamacpp_slots": "サーバーは -c を {slots} 個のスロットに分けており、各リクエストは 1 スロット分しか使えません。",
"ai_ctx_model_too_small": "このモデル自体の上限は {max} トークンで、AI チャットに必要な {need} より小さいです。コンテキストの長いモデルを使ってください。",
"ai_ctx_ok": "コンテキスト長は AI チャットに十分です。",
"ai_ctx_ollama_not_loaded": "Ollama は現在このモデルを読み込んでおらず、Modelfile にも num_ctx がないため、Ollama の既定値 {n} として扱っています。実際の値は OLLAMA_CONTEXT_LENGTH で決まり、モデルの読み込み後にしか表示されません。質問を一つしてから、もう一度「テスト」を押してください。",
"ai_ctx_over_window_seen": "{at} の質問で約 {sent} トークンを送信し、サーバーの実際の {window} を超えました。リクエストの先頭（ルール、ツール、それまでの検索結果）が切り捨てられたか拒否されたため、その回答は誤っている可能性があります。",
"ai_ctx_server_below_rec": "{n} トークンでも使えますが、複数回の検索が必要な質問では不足しがちです。推奨は {rec} です。LLM サーバー側で変更してください。",
"ai_ctx_server_small": "{n} トークンでは小さすぎます。システムルールとツール一覧だけで約 {base} を使うため、AI チャットには最低 {need}、推奨 {rec} が必要です。LLM サーバー側で変更してください。",
"ai_ctx_set_above_server": "このページでは {set} トークンに設定されていますが、LLM サーバーの実際の値は {server} です。それを超えるリクエストは、サーバーが先頭から切り捨てる（Ollama。ルールとツール一覧も失われ、モデルが「{}」だけを返すことがあります）か、拒否します（llama.cpp、vLLM）。このページを 0 にしてサーバーの値を使うか、先にサーバーを大きくしてから設定してください。",
"ai_ctx_set_below_server": "このページでは {set} トークンに設定されており、サーバーの実際の {server} より小さいため、回答に使える領域が少なくなっています。0 にするとサーバーの値を使います。",
"ai_ctx_set_unverified": "このページでは {set} トークンに設定されていますが、サーバーの実際の値を読み取れないため、両者を比較できません。サーバーが本当に {set} で動いているか確認するか、0 にしてください。",
"ai_ctx_side_check": "要確認",
"ai_ctx_side_model": "モデル",
"ai_ctx_side_page": "このページ",
"ai_ctx_side_server": "LLM サーバー",
"ai_ctx_unknown": "サーバーがコンテキスト長を返さないため、{n} トークンとして扱っています。サーバーの実際の値をこのページに入力してください。",
"ai_dash_charts": "グラフ",
"ai_dash_create": "Wazuh Dashboard に作成",
"ai_dash_creating": "作成中…",
"ai_dash_done": "Wazuh Dashboard にダッシュボードを作成しました：{t}",
"ai_dash_from": "開始",
"ai_dash_help": "以下の各グラフは、この回答が実行したクエリです。Wazuh Dashboard がライブの可視化として再度クエリします。モデルが描いたページのその他の内容（文章や独自の図）は引き継がれません。",
"ai_dash_name": "ダッシュボード名",
"ai_dash_none": "この回答にはグラフにできるクエリがありません（件数、上位の値、集計がグラフにできます）。",
"ai_dash_open": "Wazuh Dashboard で開く",
"ai_dash_r_1d": "過去 1 日",
"ai_dash_r_30d": "過去 30 日",
"ai_dash_r_7d": "過去 7 日",
"ai_dash_r_8h": "過去 8 時間",
"ai_dash_r_custom": "カスタム",
"ai_dash_range": "期間",
"ai_dash_time_auto": "時系列グラフは、選んだ期間に応じた自動間隔を使います。",
"ai_dash_title": "Wazuh Dashboard にダッシュボードを作成",
"ai_dash_to": "終了",
"ai_dash_vis": "グラフの種類",
"ai_dash_vis_area": "面グラフ",
"ai_dash_vis_bar": "棒グラフ",
"ai_dash_vis_line": "折れ線",
"ai_dash_vis_numeric": "数値",
"ai_dash_vis_pie": "円グラフ",
"ai_dash_vis_table": "表",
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
"ai_fp_addresses": "回答内のその他のアドレス（すべてのルールに適用）",
"ai_fp_done": "既知の正常ルールを {r} 件追加し、ケースを {c} 件クローズしました。",
"ai_fp_help": "この回答で誤検知と確認できた対象にチェックを入れてください。チェックした項目ごとに既知の正常ルールを作成します。Wazuh はアラートを出し続けますが、一致したアラートではケースを作成せず、自動対応も行いません。チェックしたケースはクローズします。",
"ai_fp_incidents": "この回答に出てくる未解決のケース",
"ai_fp_level": "レベル {n}",
"ai_fp_none": "この回答には未解決のケースもアドレスも含まれていません。",
"ai_fp_open": "AI 対応を開く",
"ai_fp_pick": "1 つ以上チェックしてください",
"ai_fp_reason_default": "AI チャットで誤検知と判定：{t}",
"ai_graph_addr": "アドレス",
"ai_graph_blocked": "ブロック",
"ai_graph_cmd": "コマンドライン",
"ai_graph_count": "接続数",
"ai_graph_cut": "多い部分のみ表示",
"ai_graph_fit": "全体を表示",
"ai_graph_flags": "一致",
"ai_graph_hash": "ハッシュ",
"ai_graph_host": "ホスト",
"ai_graph_image": "プログラム",
"ai_graph_in": "着信",
"ai_graph_more_ports": "ほか {n} ポート",
"ai_graph_net": "ネットワークの動き",
"ai_graph_net_note": "jt-wazuh-mgr が Wazuh indexer の記録から描いた図で、モデルが描いたものではありません。線の太さは接続数、赤はほとんどがブロックされた接続かログインの失敗です。ホイールで拡大縮小、ドラッグで移動、アドレスをクリックすると接続先を表示します。",
"ai_graph_net_sum": "アドレス {n} 件、接続 {e} 件",
"ai_graph_out": "発信",
"ai_graph_outside": "この期間より前に起動しました（子プロセスからのみ判明）。",
"ai_graph_peers": "接続先",
"ai_graph_pid": "プロセス ID",
"ai_graph_ports": "ポート",
"ai_graph_proc": "プロセスツリー",
"ai_graph_proc_note": "jt-wazuh-mgr が Wazuh indexer のプロセス作成イベントから描いた図で、モデルが描いたものではありません。赤はコマンドラインが既知の攻撃手法に一致したもの（参考情報で、判定ではありません）、灰色はこの期間より前に起動したものです。プロセスをクリックすると詳細を表示します。",
"ai_graph_proc_sum": "プロセス {n} 件",
"ai_graph_time": "起動時刻",
"ai_graph_times": "実行回数",
"ai_graph_user": "ユーザー",
"ai_graph_zone": "ゾーン",
"ai_graph_zone_external": "外部",
"ai_graph_zone_internal": "内部",
"ai_grp_older": "それ以前",
"ai_grp_pinned": "固定済み",
"ai_grp_today": "今日",
"ai_grp_week": "過去 7 日間",
"ai_grp_yesterday": "昨日",
"ai_ho_background": "このウィンドウは閉じてもかまいません。完成すると会話の一覧に表示されます。",
"ai_ho_btn": "引き継ぎ",
"ai_ho_failed": "引き継ぎを作成できませんでした",
"ai_ho_help": "勤務時間中の AI チャットを 1 つの引き継ぎにまとめます（確認した内容、結論、未完了の事項）。新しい会話として保存され、続けて質問、送信、書き出しができます。",
"ai_ho_hours": "直近 {h} 時間",
"ai_ho_none": "この期間に会話はありません。",
"ai_ho_period": "期間",
"ai_ho_questions": "質問 {n} 件",
"ai_ho_unanswered": "最後の質問は未回答",
"ai_ho_write": "引き継ぎを作成",
"ai_ho_writing": "引き継ぎを作成しています… {s} 秒",
"ai_input_ph": "例：過去 24 時間でレベル 12 以上のアラートが最も多いエージェントは？",
"ai_level": "レベル {n}",
"ai_llm_claude": "Claude API：アラートのデータは Anthropic に送られます",
"srv_claude_declined": "モデルが回答を拒否しました（分類：{1}）",
"srv_claude_denied": "Claude API：権限がありません（{1}）",
"srv_claude_down": "Claude API に接続できません（{1}）",
"srv_claude_http": "Claude API が HTTP {1} を返しました：{2}",
"srv_claude_key": "Claude API が API キーを拒否しました（HTTP 401）",
"srv_claude_model": "Claude API：モデル {1} が見つかりません",
"srv_claude_rate": "Claude API のレート制限に達しました。1 分後にもう一度お試しください",
"srv_claude_refused": "Claude API がリクエストを拒否しました：{1}",
"srv_claude_timeout": "Claude API から {1} 秒以内に応答がありませんでした",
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
"ai_ph_compacting": "会話の前半を要約しています…",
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
"ai_sched_btn": "定期質問",
"ai_sched_cron": "Cron（分 時 日 月 曜日）",
"ai_sched_custom": "カスタム（cron）",
"ai_sched_delete_q": "「{n}」を削除しますか？作成済みの会話は残ります。",
"ai_sched_delete_title": "定期質問を削除",
"ai_sched_edit": "定期質問を変更",
"ai_sched_enabled": "有効",
"ai_sched_help": "スケジュールに従って同じ質問をもう一度行います。「AI 対応」タブで設定した読み取り専用のインデクサー接続とサービスアカウントを使います（実行時にはサインインしているユーザーがいないため）。実行ごとに作成者の新しい会話になります。回答はメールで送信でき、回答の冒頭を含む通知も送信できます。",
"ai_sched_last": "前回実行",
"ai_sched_list": "登録済みの定期質問",
"ai_sched_name": "名前",
"ai_sched_new": "定期質問を追加",
"ai_sched_next": "次回実行",
"ai_sched_notify": "回答の冒頭を含む通知を送信",
"ai_sched_off": "無効",
"ai_sched_question": "質問",
"ai_sched_recipients": "回答のメール送信先",
"ai_sched_run": "今すぐ実行",
"ai_sched_saved": "「{n}」を保存しました。",
"ai_sched_st_failed": "失敗",
"ai_sched_st_ok": "完了",
"ai_sched_st_skipped": "スキップ",
"ai_sched_started": "実行を開始しました。回答ができると会話が一覧に表示されます。",
"ai_sched_when": "実行時刻",
"ai_send": "送信",
"ai_share_case_link": "メッセージにはこの会話のケースへのリンクが付きます。",
"ai_share_case_no_url": "この会話にはケースがありますが、リンクを付けられません。「AI 対応」タブの通知設定で jt-wazuh-mgr の URL を設定してください。",
"ai_share_case_none": "会話を開けるのは質問した本人だけです。同僚もここで読めるようにするには、先にケースとして保存してください。",
"ai_share_channels": "送信先のチャネル",
"ai_share_done": "{c} で送信しました",
"ai_share_failed": "送信できませんでした",
"ai_share_help": "「AI 対応」タブで有効にした通知チャネルに、結論をテキストで送信します。そのチャネルの全員が読めます。",
"ai_share_none": "有効な通知チャネルがありません。先に「AI 対応」タブで設定してください。",
"ai_share_note": "メモ（任意）",
"ai_share_note_ph": "例：本日中にこのホストを確認してください",
"ai_share_preview": "メッセージ（メモは質問の前に入ります）",
"ai_share_send": "送信",
"ai_si_dashboard": "Wazuh Dashboard にサインイン",
"ai_si_indexer": "インデクサーにサインイン",
"ai_si_note": "パスワードはこのリクエストにのみ使用し、保存しません。",
"ai_si_pass": "パスワード",
"ai_si_tls": "証明書を検証する",
"ai_si_url": "URL",
"ai_si_user": "ユーザー名",
"ai_side_fold": "会話リストを隠す",
"ai_side_unfold": "会話リストを表示",
"ai_sources": "Indexer + Wazuh API",
"ai_sources_api": "Wazuh API のみ",
"ai_sources_tip": "回答のデータ元：アラート、脆弱性、インベントリは Wazuh indexer（読み取り専用アカウント）から、エージェント、ルール、SCA、ファイル整合性、マネージャーの状態は Wazuh API（あなたのアカウント）から読みます。",
"ai_sources_web": " + ウェブ検索",
"ai_split_tip": "ドラッグで幅を変更、ダブルクリックで元に戻す",
"ai_ss_create": "Wazuh Dashboard に作成",
"ai_ss_done": "Wazuh Dashboard に検索「{t}」を保存しました",
"ai_ss_help": "ここに入力したアカウントで Wazuh Dashboard に検索を保存します。同僚は Discover で開けます。jt-wazuh-mgr は必要ありません。",
"ai_ss_none": "この回答には保存できる検索がありません。",
"ai_ss_open": "Wazuh Dashboard で開く",
"ai_ss_r_answer": "回答と同じ：{a} – {b}",
"ai_ss_title": "保存済み検索のタイトル",
"ai_stop": "停止",
"ai_stopped": "停止しました。",
"ai_summary_again": "もう一度作成",
"ai_summary_bg": "このウィンドウは閉じてかまいません。レポートはバックグラウンドで作成されます。同じ会話でこの画面を開き直すと受け取れます。",
"ai_summary_charts": "含めるグラフ",
"ai_summary_done": "レポートができました。",
"ai_summary_download": "レポートを開く",
"ai_summary_failed": "レポートを作成できませんでした：{e}",
"ai_summary_help": "モデルがこの会話の結論を書きます。グラフは会話中のクエリをインデクサーで再実行して描画します。本文にあってデータに見つからない数値やアドレスは、先頭に一覧表示します。レポートは Web ページで、ブラウザーから印刷したり PDF として保存したりできます。",
"ai_summary_name": "レポートのタイトル（空欄の場合はモデルが付けます）",
"ai_summary_no_charts": "この会話にはグラフにできるクエリがないため、レポートは文章のみになります。",
"ai_summary_no_text": "モデルの要約文がありません（レポートはグラフとクエリのみです）：{e}",
"ai_summary_running": "レポートを作成しています…{p}%",
"ai_summary_save": "ダウンロード",
"ai_summary_start": "レポートを作成",
"ai_summary_title": "要約レポート",
"ai_summary_where": "1 時間保存されます。",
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
"ai_tn_cve_lookup": "CVE 記録",
"ai_tn_fim_files": "ファイル整合性",
"ai_tn_find_fields": "フィールドを探す",
"ai_tn_get_decoders": "デコーダー定義",
"ai_tn_get_rules": "ルール定義",
"ai_tn_intel_lookup": "脅威インテリジェンス照会",
"ai_tn_inventory": "インベントリ",
"ai_tn_list_agents": "エージェント一覧",
"ai_tn_list_groups": "グループ一覧",
"ai_tn_manager_logs": "マネージャーのログ",
"ai_tn_network_graph": "ネットワーク関係図",
"ai_tn_process_tree": "プロセスツリー",
"ai_tn_read_result": "保持した結果を読む",
"ai_tn_sample_alerts": "アラートの例",
"ai_tn_sca_checks": "SCA チェック",
"ai_tn_summarize_alerts": "アラートのまとめ",
"ai_tn_top_values": "上位の値",
"ai_tn_vulnerabilities": "脆弱性",
"ai_tn_web_search": "ウェブ検索",
"ai_tokens": "{n} トークン",
"ai_tool_elapsed_tip": "この参照にかかった時間",
"ai_tool_src_api": "Wazuh API（あなたのアカウント）",
"ai_tool_src_cve": "CVE の公式記録（NVD、CISA KEV、Microsoft）",
"ai_tool_src_indexer": "Wazuh indexer（読み取り専用アカウント）",
"ai_tool_src_intel": "サイトの脅威インテリジェンス（MISP、Cortex）",
"ai_tool_src_mcpw": "mcp_wazuh（あなたの Wazuh API アカウント）",
"ai_tool_src_own": "jt-wazuh-mgr 自身の AI 記録",
"ai_tool_src_web": "サイトの検索サーバー経由の公開ウェブ検索",
"ai_tool_took": "{s} かかりました",
"ai_truncated": "この回答は不完全です。モデルが長さの上限で止まりました。",
"ai_unanswered": "この質問には回答がありません。サービスが再起動したか、回答が失敗または停止されました。",
"ai_unanswered_stopped": "この質問は回答される前に中止されました。",
"ai_unpin": "固定を解除",
"ai_usage": "サイト全体 本日 {d}/今月 {m}",
"ai_usage_mine": "自分 本日 {d}/今月 {m}",
"ai_usage_tip": "AI チャットと AI 分析で使ったトークン",
"ai_v5_note": "Wazuh 5.x（ベータ）：アラート系のツールは検出結果（wazuh-findings-v5-*）を読み、よく使うフィールド名は自動で変換するので 4.x と同じように質問できます。レベルは検出結果の重大度（informational 3、low 6、medium 9、high 12、critical 15）です。",
"ai_wz_user_tip": "回答はこのアカウントで Wazuh API を読みます。このアカウントで読めないものは AI も読めません。",
"btn_cancel": "キャンセル",
"btn_close": "閉じる",
"btn_delete": "削除",
"btn_edit": "編集",
"btn_save": "保存",
"case_th_title": "タイトル",
"loading": "読み込み中",
"notify_webhook": "Webhook",
"sec_btn_settings": "設定",
"sec_colon": "：",
"sec_sev_critical": "緊急",
"sec_sev_high": "高",
"sec_sev_low": "低",
"sec_sev_medium": "中",
"sec_th_severity": "重大度",
"srv_ai_alert_title": "アラートのタイトルを入力してください",
"srv_ai_case_title": "ケースのタイトルを入力してください",
"srv_ai_chart_gone": "選択したグラフはこの会話に含まれていません",
"srv_ai_cron5": "スケジュールには cron の 5 つのフィールド（分 時 日 月 曜日）が必要です",
"srv_ai_cron_bad": "スケジュールの cron 式が正しくありません",
"srv_ai_cron_never": "このスケジュールは実行されることがありません",
"srv_ai_cron_often": "定期質問は 1 時間に 1 回までです",
"srv_ai_cut": "モデルの文章が途中で切れました",
"srv_ai_dash_cred": "ダッシュボードのユーザー名とパスワードを入力してください",
"srv_ai_dash_down": "ダッシュボードに接続できません：{1}",
"srv_ai_dash_pattern": "インデックスパターン {1} がまだありません。Wazuh Dashboard を一度開いて作成してください",
"srv_ai_dash_refused": "ダッシュボードがユーザー名またはパスワードを拒否しました",
"srv_ai_dash_title": "ダッシュボード名を入力してください",
"srv_ai_dash_tls": "証明書を検証できません。自己署名の場合は証明書の検証を外してください。",
"srv_ai_dash_url": "ダッシュボードの URL は https://ホスト または https://ホスト:443 の形式で入力してください",
"srv_ai_group_field": "グループ化のフィールド名が正しくありません",
"srv_ai_ho_busy": "引き継ぎはすでに作成中です",
"srv_ai_ho_none": "引き継ぎが見つかりません。もう一度作成してください",
"srv_ai_import": "インポートに失敗しました（HTTP {1}）",
"srv_ai_interval": "間隔は {1}～{2} 分で指定してください",
"srv_ai_ix_down": "インデクサーに接続できません：{1}",
"srv_ai_known_full": "既知の正常ルールは最大 {1} 件です",
"srv_ai_llm_gone": "LLM サーバー {1} は設定に存在しません",
"srv_ai_llm_none": "LLM サーバーが設定されていません",
"srv_ai_llm_unknown": "LLM サーバー {1} が見つかりません",
"srv_ai_mail_bad": "メールアドレスではありません：{1}",
"srv_ai_mail_many": "宛先は最大 {1} 件です",
"srv_ai_mail_off": "メールが設定されていません。先に「AI 対応」タブで SMTP を設定してください",
"srv_ai_msg_none": "回答が見つかりません。会話を再読み込みしてください",
"srv_ai_no_answer_yet": "この会話にはまだ回答がありません",
"srv_ai_not_in_answer": "選択した値はこの回答に含まれていません",
"srv_ai_pick_channel": "チャネルを 1 つ以上選択してください",
"srv_ai_pick_chart": "グラフを 1 つ以上選んでください",
"srv_ai_pick_conv": "会話を 1 つ以上選択してください",
"srv_ai_pick_item": "項目を 1 つ以上選択してください",
"srv_ai_pick_period": "期間を 1 つ選択してください",
"srv_ai_pick_search": "この回答の検索を 1 つ選択してください",
"srv_ai_pick_until": "有効期間を選択してください",
"srv_ai_save_failed": "保存できませんでした：{1}",
"srv_ai_say_why": "この活動が既知で許容される理由を入力してください",
"srv_ai_sched_allbad": "回答のクエリがすべて失敗しました",
"srv_ai_sched_busy": "このスケジュールは実行中です",
"srv_ai_sched_cut": "回答が途中で切れました",
"srv_ai_sched_err": "回答がエラーで終了しました：{1}",
"srv_ai_sched_full": "定期質問は最大 {1} 件です",
"srv_ai_sched_name": "定期質問の名前を入力してください",
"srv_ai_sched_none": "スケジュールが見つかりません",
"srv_ai_sched_none2": "モデルから回答がありませんでした",
"srv_ai_sched_noq": "Wazuh に問い合わせずに書かれた回答です",
"srv_ai_sched_question": "質問を入力してください",
"srv_ai_sev": "不明な重大度です",
"srv_ai_ss_title": "検索のタイトルを入力してください",
"srv_ai_sum_bad": "モデルから使用できる要約が返されませんでした",
"srv_ai_sum_busy": "この会話の要約レポートはすでに作成中です",
"srv_ai_sum_ix": "インデクサーへ再検索中：{1}／{2}",
"srv_ai_sum_longer": "モデルの回答が途中で切れたため、上限を広げて再度質問しています",
"srv_ai_sum_none": "レポートは保存期間を過ぎました。もう一度作成してください",
"srv_ai_sum_page": "レポートを作成しています",
"srv_ai_sum_read": "モデルが会話を読んでいます",
"srv_ai_sum_think": "モデルが考えています",
"srv_ai_sum_wait": "LLM サーバーの応答待ち：別のリクエストを処理中です",
"srv_ai_sum_write": "モデルが要約を書いています：{1} 文字",
"srv_ai_threshold": "しきい値は {1}～{2} で指定してください",
"srv_ai_whole": "しきい値、時間範囲、間隔は整数で指定してください",
"srv_ai_window": "時間範囲は {1}～{2} 分で指定してください",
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
"srv_too_long": "質問が長すぎます",
"sup_btn_save": "既知の正常として登録",
"sup_days_n": "{n} 日後",
"sup_days_never": "なし",
"sup_expires": "有効期限",
"sup_reason": "理由",
"sup_reason_ph": "例：社内の脆弱性スキャナー、セキュリティチーム承認済み",
"sup_reason_required": "理由を入力してください。",
},
"zh-TW": {
"ai_act_alert": "用查詢建立告警監控",
"ai_act_blocklist": "匯出封鎖清單",
"ai_act_compare": "與先前時段比較",
"ai_act_copy": "複製",
"ai_act_copy_code": "複製程式碼",
"ai_act_copy_query": "複製查詢",
"ai_act_copy_table": "複製表格（可直接貼到試算表）",
"ai_act_copy_table_md": "複製為 Markdown 表格",
"ai_act_dashboard": "在 Wazuh Dashboard 建立看板",
"ai_act_edit": "編輯後再問一次",
"ai_act_false_positive": "標記為誤報",
"ai_act_more": "更多操作",
"ai_act_retry": "重新回答",
"ai_act_saved_search": "存成 Wazuh Dashboard 的已存搜尋",
"ai_act_share": "傳送給同事",
"ai_alert_all": "*（全部告警）",
"ai_alert_count": "告警數",
"ai_alert_create": "建立告警",
"ai_alert_done_off": "已在 indexer 建立監控「{t}」，目前停用，準備好後請到 Wazuh Dashboard 的 Alerting 啟用。",
"ai_alert_done_on": "已在 indexer 建立監控「{t}」並啟用。",
"ai_alert_enable": "建立後立即啟用",
"ai_alert_every": "每隔幾分鐘檢查",
"ai_alert_group": "分開計算的欄位",
"ai_alert_help": "會用您在這裡輸入的帳號在 indexer 建立一個監控：在一段時間範圍內計算下方查詢的告警數，超過門檻就觸發。jt-wazuh-mgr 只負責建立，之後的修改或刪除請到 Wazuh Dashboard 的 Alerting 進行。",
"ai_alert_load_notes": "載入通知管道",
"ai_alert_no_group": "全部合在一起計算",
"ai_alert_no_notes": "indexer 上還沒有通知管道；監控仍會記錄每次觸發，之後可以在 Wazuh Dashboard 加上通知。",
"ai_alert_none": "這則回答沒有可以拿來建立監控的告警查詢。",
"ai_alert_notes": "通知",
"ai_alert_open": "開啟 Wazuh Dashboard",
"ai_alert_preview": "每 {e} 分鐘計算過去 {w} 分鐘的告警數，{o} {n} 時觸發。",
"ai_alert_preview_group": "每 {e} 分鐘依 {g} 分別計算過去 {w} 分鐘的告警數，哪個 {g} 的數量 {o} {n} 就替它觸發。",
"ai_alert_query": "查詢",
"ai_alert_title": "告警標題",
"ai_alert_window": "時間範圍（分鐘）",
"ai_answer_now": "回答這個問題",
"ai_bl_done": "已儲存 {f}，共 {n} 筆",
"ai_bl_done_left": "已儲存 {f}，共 {n} 筆；這種格式只能放位址，有 {l} 筆網域未寫入",
"ai_bl_feed": "情資清單：{f}",
"ai_bl_fmt_csv": "CSV",
"ai_bl_fmt_fortigate": "FortiGate（CLI 指令碼）",
"ai_bl_fmt_pfsense": "pfSense / OPNsense（別名清單）",
"ai_bl_fmt_plain": "純文字（每行一筆）",
"ai_bl_format": "檔案格式",
"ai_bl_help": "這則回答提到的位址與網域。檔案只會儲存到您的電腦，不會傳送到防火牆。出現在威脅情資清單的項目已預先勾選，匯入前請逐一確認。",
"ai_bl_kind_domain": "網域",
"ai_bl_kind_network": "網段",
"ai_bl_known": "已標示為無害",
"ai_bl_left": "未列入",
"ai_bl_name": "群組與檔案名稱",
"ai_bl_none": "這則回答沒有提到可以封鎖的外部位址或網域。",
"ai_bl_save": "儲存檔案",
"ai_bl_shared": "共用服務：{s}",
"ai_bl_why_internal": "（內部位址）",
"ai_bl_why_own": "（自己的網路）",
"ai_bl_why_wide": "（範圍過大）",
"ai_call_count": "{n} 筆",
"ai_call_cve": "CVE 記錄",
"ai_call_cve_none": "沒有任何來源有這個編號",
"ai_call_empty": "查無資料",
"ai_call_empty_tip": "這個查詢在它的時間範圍內沒有找到任何資料，不用再到 Wazuh Dashboard 確認",
"ai_call_expired": "這些告警已超過 indexer 的保留期限（最舊的告警是 {d}），開啟看板連結會是空白結果。",
"ai_call_failed": "失敗",
"ai_call_kev": "已遭實際利用（CISA KEV）",
"ai_call_open": "在 Wazuh Dashboard 開啟",
"ai_call_pages": "找到的網頁（公開網路：不可信的文字）",
"ai_call_web": "上網搜尋「{q}」：{n} 個網頁",
"ai_call_web_empty": "沒有搜到網頁，搜尋引擎可能被封鎖。",
"ai_call_partial_kept": "這段時間有一部分已超過 indexer 的保留期限（最舊的告警是 {d}），看板只會顯示剩下的部分。",
"ai_call_rows": "{n} 列",
"ai_call_word": "讀取 {q} 的欄位並尋找「{w}」，出現在：",
"ai_call_word_n": "{n} 筆",
"ai_call_word_none": "讀取 {q} 的欄位，其中找不到「{w}」。",
"ai_call_word_plain": "讀取 {q} 的欄位並尋找「{w}」。",
"ai_calls_n": "{n} 次查詢",
"ai_calls_note": "請確認每個查詢都包含你要的條件。「在 Wazuh Dashboard 開啟」會用同樣的查詢和時間範圍搜尋告警。",
"ai_calls_title": "AI 查詢了什麼",
"ai_case_create": "建立案件",
"ai_case_done": "已建立案件 #{n}。",
"ai_case_help": "會在「AI 應變」分頁建立一個新案件，並把這段對話（問題、回答與背後的查詢）寫進案件的筆記。模型寫的大型頁面不會放進筆記。",
"ai_case_open": "開啟案件",
"ai_case_title": "轉存為案件",
"ai_chart_empty": "當時查無資料",
"ai_chart_idea_title": "請它畫出這張圖",
"ai_chart_ideas": "畫成圖表",
"ai_chart_kind_bar": "排行",
"ai_chart_kind_html": "看板頁面",
"ai_chart_kind_mermaid": "圖示",
"ai_chart_kind_messages": "記錄明細",
"ai_chart_kind_number": "數字",
"ai_chart_kind_svg": "圖形",
"ai_chart_kind_table": "表格",
"ai_chart_kind_timeline": "時間軸",
"ai_chart_kind_timeseries": "時間趨勢",
"ai_chart_title": "標題",
"ai_check_all_failed": "這個回答有數字或位址，但它的查詢全部失敗：內容只是模型說的，不能當作依據。",
"ai_check_no_data": "這個回答有數字，但沒有查詢任何資料：數字只是模型說的，不能當作依據。",
"ai_check_numbers": "這些數字或位址不在任何查詢結果裡：{v}。可能是由結果計算出來的，也可能是錯的，請對照下方的呼叫記錄。",
"ai_check_partial": "有 {n} 個分組結果達到上限（見下方的呼叫記錄），超過上限的分組不在回答裡；請提高上限或縮小問題範圍再問一次。",
"ai_check_tool_failed": "有 {n} 個查詢失敗（見下方的呼叫記錄），回答可能少了資料；查詢失敗不等於查無資料。",
"ai_cmp_before": "先前時段",
"ai_cmp_before_empty": "indexer 在先前時段沒有任何告警（已依保留期間刪除，或當時沒有收到），因此無法從這次比較得出結論。",
"ai_cmp_change": "變化",
"ai_cmp_d1": "前一天",
"ai_cmp_d28": "四週前",
"ai_cmp_d7": "前一週",
"ai_cmp_gone": "未再出現",
"ai_cmp_help": "將這則回答的查詢在 indexer 執行兩次：一次用原本的時間範圍，一次用先前時段的相同時間。",
"ai_cmp_messages": "告警數",
"ai_cmp_metric": "各列的數值是 {m}，不是告警數。",
"ai_cmp_more": "還有 {n} 列未顯示。",
"ai_cmp_new": "新出現",
"ai_cmp_none": "這則回答沒有可以比較的查詢。",
"ai_cmp_not_listed": "不在先前的前幾名",
"ai_cmp_not_listed_note": "先前時段只取數量最多的項目，因此這些項目當時可能存在，只是數量較少。",
"ai_cmp_now": "本時段",
"ai_cmp_run": "開始比較",
"ai_cmp_running": "正在向 indexer 查詢兩個時段…",
"ai_cmp_total": "符合的告警總數",
"ai_cmp_with": "比較對象",
"ai_code": "程式碼",
"ai_code_fold": "收合",
"ai_code_unfold": "展開（{n} 行）",
"ai_compact_mark": "前面 {n} 則訊息已壓縮，模型依摘要回答",
"ai_compact_note": "由 AI 依上方訊息寫成，原訊息不變。需要精確數字時請重新查詢。",
"ai_conv_more": "顯示更早的對話",
"ai_conv_none_found": "沒有符合的對話",
"ai_conv_running": "回答中…",
"ai_conv_search": "搜尋對話",
"ai_ct_by": "{m}（依 {g}）",
"ai_ct_card": "{f} 相異數",
"ai_ct_count": "筆數",
"ai_ct_first": "首次出現",
"ai_ct_last": "最後出現",
"ai_ct_more": "{m}等 {n} 項",
"ai_ct_records": "記錄明細",
"ai_ct_records_q": "記錄明細（{q}）",
"ai_ct_split": "（依 {g}）",
"ai_ct_top": "{g} 排行（{m}）",
"ai_ct_trend": "{m}趨勢",
"ai_ctx_fig_auto": "本頁：0（詢問伺服器）",
"ai_ctx_fig_model": "模型本身上限 {n}",
"ai_ctx_fig_need": "AI 問答至少需要 {min}，建議 {rec}（光是系統規則與工具清單就約 {base}）",
"ai_ctx_fig_server": "伺服器：{s}",
"ai_ctx_fig_set": "本頁設定：{n}",
"ai_ctx_fig_slots": "{n} 個 slot",
"ai_ctx_fig_window": "每次請求的上下文 {n} tokens（{s}）",
"ai_ctx_how_llamacpp": "llama.cpp：以 -c {total}（--ctx-size）啟動 llama-server；{slots} 個 slot 各拿到 -c 除以 --parallel 的長度，所以請調大 -c 或調小 --parallel。",
"ai_ctx_how_lmstudio": "LM Studio：在模型的載入設定把 Context Length 設為 {n}，再重新載入模型。",
"ai_ctx_how_ollama": "Ollama：在 Ollama 主機執行 systemctl edit ollama，於 [Service] 下加入 Environment=\"OLLAMA_CONTEXT_LENGTH={n}\" 後重啟 Ollama（或在模型的 Modelfile 加入 PARAMETER num_ctx {n}）。GPU 記憶體不足時 Ollama 會自行調低，請在提問進行中以 ollama ps 的 CONTEXT 欄確認。",
"ai_ctx_how_openai": "請在 LLM 伺服器把這個模型的上下文長度設為至少 {n} tokens。",
"ai_ctx_how_other": "請在 LLM 伺服器把這個模型的上下文長度設為至少 {n} tokens。",
"ai_ctx_how_vllm": "vLLM：以 --max-model-len {n} 啟動（不能超過模型本身的上限）。",
"ai_ctx_llamacpp_slots": "伺服器把 -c 分給 {slots} 個 slot，每次請求只拿到一個 slot 的份額。",
"ai_ctx_model_too_small": "這個模型本身最多只能處理 {max} tokens，少於AI 問答需要的 {need}。請改用上下文較長的模型。",
"ai_ctx_ok": "上下文長度足夠AI 問答使用。",
"ai_ctx_ollama_not_loaded": "Ollama 目前沒有載入這個模型，Modelfile 也沒有設定 num_ctx，所以暫以 Ollama 預設的 {n} 計算。實際長度取決於 OLLAMA_CONTEXT_LENGTH，要等模型載入後 Ollama 才會顯示：請先問一題，再按一次「測試」。",
"ai_ctx_over_window_seen": "{at} 的提問送出約 {sent} tokens，超過伺服器實際的 {window}：請求的前段（規則、工具、先前的查詢結果）被截掉或被拒絕，那次的答案可能有誤。",
"ai_ctx_server_below_rec": "{n} tokens 可以使用，但需要多次查詢的問題容易不夠用；建議 {rec}。請調整 LLM 伺服器。",
"ai_ctx_server_small": "{n} tokens 太小：光是系統規則與工具清單就約 {base}，AI 問答至少需要 {need}，建議 {rec}。請調整 LLM 伺服器。",
"ai_ctx_set_above_server": "本頁設為 {set} tokens，但 LLM 伺服器實際只有 {server}。超過的請求會被伺服器從前面截掉（Ollama，連系統規則與工具清單一起丟掉，模型就可能只回「{}」），或直接拒絕（llama.cpp、vLLM）。請把本頁改為 0 以使用伺服器的長度，或先調大伺服器再填。",
"ai_ctx_set_below_server": "本頁設為 {set} tokens，比伺服器實際的 {server} 小，回答能用的空間因此變少。改為 0 即可使用伺服器的長度。",
"ai_ctx_set_unverified": "本頁設為 {set} tokens，但讀不到伺服器實際的長度，無法比對兩者是否一致。請確認伺服器確實開到 {set}，否則改為 0。",
"ai_ctx_side_check": "待確認",
"ai_ctx_side_model": "模型",
"ai_ctx_side_page": "本頁設定",
"ai_ctx_side_server": "LLM 伺服器",
"ai_ctx_unknown": "伺服器沒有提供上下文長度，暫以 {n} tokens 計算。請在本頁填入伺服器實際設定的長度。",
"ai_dash_charts": "圖表",
"ai_dash_create": "在 Wazuh Dashboard 建立",
"ai_dash_creating": "建立中…",
"ai_dash_done": "已在 Wazuh Dashboard 建立看板：{t}",
"ai_dash_from": "開始",
"ai_dash_help": "下方每個圖表都是這個回答執行過的查詢，Wazuh Dashboard 會把它當成即時圖表重新查詢。模型畫的頁面上其他內容（文字與它自己畫的圖）不會帶過去。",
"ai_dash_name": "看板名稱",
"ai_dash_none": "這個回答沒有可以變成圖表的查詢（計數、排行與分組統計才可以）。",
"ai_dash_open": "在 Wazuh Dashboard 開啟",
"ai_dash_r_1d": "最近 1 天",
"ai_dash_r_30d": "最近 30 天",
"ai_dash_r_7d": "最近 7 天",
"ai_dash_r_8h": "最近 8 小時",
"ai_dash_r_custom": "自訂",
"ai_dash_range": "時間範圍",
"ai_dash_time_auto": "時間趨勢圖會依所選範圍使用自動間隔。",
"ai_dash_title": "在 Wazuh Dashboard 建立看板",
"ai_dash_to": "結束",
"ai_dash_vis": "圖表類型",
"ai_dash_vis_area": "面積圖",
"ai_dash_vis_bar": "長條圖",
"ai_dash_vis_line": "折線圖",
"ai_dash_vis_numeric": "單一數字",
"ai_dash_vis_pie": "圓餅圖",
"ai_dash_vis_table": "表格",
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
"ai_fp_addresses": "回答裡的其他位址（套用到所有規則）",
"ai_fp_done": "已建立 {r} 條已知正常規則，並結案 {c} 件。",
"ai_fp_help": "勾選這則回答確認為誤報的對象。每一項會建立一條已知正常規則：Wazuh 照常產生告警，但符合的告警不再開立案件，也不會觸發自動應變。勾選的案件會結案。",
"ai_fp_incidents": "這則回答提到的未結案件",
"ai_fp_level": "等級 {n}",
"ai_fp_none": "這則回答沒有提到未結案件，也沒有提到 IP 位址。",
"ai_fp_open": "前往「AI 應變」分頁",
"ai_fp_pick": "請至少勾選一項",
"ai_fp_reason_default": "AI 問答判定為誤報：{t}",
"ai_graph_addr": "位址",
"ai_graph_blocked": "被擋下",
"ai_graph_cmd": "命令列",
"ai_graph_count": "連線數",
"ai_graph_cut": "只顯示最多量的部分",
"ai_graph_fit": "縮放到全圖",
"ai_graph_flags": "符合",
"ai_graph_hash": "雜湊值",
"ai_graph_host": "主機",
"ai_graph_image": "程式",
"ai_graph_in": "連入",
"ai_graph_more_ports": "另有 {n} 個連接埠",
"ai_graph_net": "網路行為圖",
"ai_graph_net_note": "由 jt-wazuh-mgr 依 Wazuh indexer 裡的記錄畫出，不是模型畫的。線越粗代表連線越多；紅色代表多數被擋下或登入失敗。滾輪縮放、拖曳移動，點選位址可看它的連線。",
"ai_graph_net_sum": "{n} 個位址、{e} 條連線",
"ai_graph_out": "對外連線",
"ai_graph_outside": "在這段時間之前就已啟動（只從子程序得知）。",
"ai_graph_peers": "連線對象",
"ai_graph_pid": "程序 ID",
"ai_graph_ports": "連接埠",
"ai_graph_proc": "程序樹",
"ai_graph_proc_note": "由 jt-wazuh-mgr 依 Wazuh indexer 裡的程序建立事件畫出，不是模型畫的。紅色代表命令列符合已知的攻擊手法（僅供參考，不是判定）；灰色代表在這段時間之前就已啟動。點選程序可看詳細資料。",
"ai_graph_proc_sum": "{n} 個程序",
"ai_graph_time": "啟動時間",
"ai_graph_times": "執行次數",
"ai_graph_user": "使用者",
"ai_graph_zone": "區域",
"ai_graph_zone_external": "外部",
"ai_graph_zone_internal": "內部",
"ai_grp_older": "更早",
"ai_grp_pinned": "已釘選",
"ai_grp_today": "今天",
"ai_grp_week": "過去 7 天",
"ai_grp_yesterday": "昨天",
"ai_ho_background": "可以關閉這個視窗，完成後會出現在對話清單。",
"ai_ho_btn": "值班交接",
"ai_ho_failed": "無法產生交接",
"ai_ho_help": "將您在值班期間的 AI 問答整理成一份交接：查詢事項、結論與待辦事項。結果會存成一則新對話，可以繼續提問、傳送或匯出。",
"ai_ho_hours": "最近 {h} 小時",
"ai_ho_none": "這段期間沒有您的對話。",
"ai_ho_period": "期間",
"ai_ho_questions": "{n} 個問題",
"ai_ho_unanswered": "最後一題未取得回答",
"ai_ho_write": "產生交接",
"ai_ho_writing": "正在整理交接內容… {s} 秒",
"ai_input_ph": "例如：過去 24 小時哪些代理程式的 12 級以上告警最多？",
"ai_level": "等級 {n}",
"ai_llm_claude": "Claude API：告警資料會送到 Anthropic",
"srv_claude_declined": "模型拒絕回答（類別：{1}）",
"srv_claude_denied": "Claude API：沒有權限（{1}）",
"srv_claude_down": "無法連到 Claude API（{1}）",
"srv_claude_http": "Claude API 回應 HTTP {1}：{2}",
"srv_claude_key": "Claude API 拒絕了 API 金鑰（HTTP 401）",
"srv_claude_model": "Claude API：找不到模型 {1}",
"srv_claude_rate": "已達 Claude API 速率限制，請一分鐘後再試",
"srv_claude_refused": "Claude API 拒絕了這個請求：{1}",
"srv_claude_timeout": "Claude API 在 {1} 秒內沒有回應",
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
"ai_ph_compacting": "正在摘要對話的前段…",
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
"ai_sched_btn": "定期問答",
"ai_sched_cron": "Cron（分 時 日 月 星期）",
"ai_sched_custom": "自訂（cron）",
"ai_sched_delete_q": "要刪除「{n}」嗎？已經產生的對話會保留。",
"ai_sched_delete_title": "刪除定期問答",
"ai_sched_edit": "修改定期問答",
"ai_sched_enabled": "啟用",
"ai_sched_help": "會依排程重新問這個問題，使用「AI 應變」分頁設定的唯讀 indexer 連線與服務帳號（排程執行時沒有登入的使用者）。每次執行都是建立者的一則新對話；回答可以寄送電子郵件，也可以發送附上回答開頭的通知。",
"ai_sched_last": "上次執行",
"ai_sched_list": "已建立的定期問答",
"ai_sched_name": "名稱",
"ai_sched_new": "新增定期問答",
"ai_sched_next": "下次執行",
"ai_sched_notify": "發送通知（附回答開頭）",
"ai_sched_off": "停用",
"ai_sched_question": "問題",
"ai_sched_recipients": "回答寄送對象",
"ai_sched_run": "立即執行",
"ai_sched_saved": "已儲存「{n}」。",
"ai_sched_st_failed": "失敗",
"ai_sched_st_ok": "完成",
"ai_sched_st_skipped": "略過",
"ai_sched_started": "已開始執行，回答完成後對話會出現在清單中。",
"ai_sched_when": "執行時間",
"ai_send": "送出",
"ai_share_case_link": "訊息附有這則對話所屬案件的連結。",
"ai_share_case_no_url": "這則對話有案件，但無法附上連結：請先在「AI 應變」分頁的通知設定填入 jt-wazuh-mgr 的網址。",
"ai_share_case_none": "對話只有提問者本人能開啟。若要讓同事也能在這裡查看，請先將對話轉存為案件。",
"ai_share_channels": "傳送管道",
"ai_share_done": "已透過 {c} 傳送",
"ai_share_failed": "傳送失敗",
"ai_share_help": "將結論以文字傳送到「AI 應變」分頁已啟用的通知管道，該管道的所有成員都看得到。",
"ai_share_none": "尚未啟用任何通知管道，請先到「AI 應變」分頁設定。",
"ai_share_note": "備註（選填）",
"ai_share_note_ph": "例如：請今天確認這台主機",
"ai_share_preview": "訊息內容（備註會放在問題之前）",
"ai_share_send": "傳送",
"ai_si_dashboard": "登入 Wazuh Dashboard",
"ai_si_indexer": "登入 indexer",
"ai_si_note": "密碼只用於這次請求，不會儲存。",
"ai_si_pass": "密碼",
"ai_si_tls": "驗證憑證",
"ai_si_url": "網址",
"ai_si_user": "帳號",
"ai_side_fold": "收合對話清單",
"ai_side_unfold": "展開對話清單",
"ai_sources": "Indexer + Wazuh API",
"ai_sources_api": "僅 Wazuh API",
"ai_sources_tip": "答案的來源：告警、弱點與資產清單來自 Wazuh indexer（唯讀帳號）；代理程式、規則、SCA、檔案完整性與 manager 狀態來自 Wazuh API（用你的帳號）。",
"ai_sources_web": " + 網路搜尋",
"ai_split_tip": "拖拉調整寬度，按兩下還原",
"ai_ss_create": "在 Wazuh Dashboard 建立",
"ai_ss_done": "已在 Wazuh Dashboard 建立已存搜尋「{t}」",
"ai_ss_help": "以您在這裡輸入的帳號在 Wazuh Dashboard 建立一個已存搜尋。同事可以在 Discover 開啟，不需要 jt-wazuh-mgr。",
"ai_ss_none": "這則回答沒有可以儲存的查詢。",
"ai_ss_open": "在 Wazuh Dashboard 開啟",
"ai_ss_r_answer": "與回答相同：{a} – {b}",
"ai_ss_title": "已存搜尋的標題",
"ai_stop": "停止",
"ai_stopped": "已停止。",
"ai_summary_again": "再產生一份",
"ai_summary_bg": "可以關閉此視窗，報告會在背景繼續產製；在同一則對話再次開啟此視窗即可取得。",
"ai_summary_charts": "要放入的圖表",
"ai_summary_done": "報告已完成。",
"ai_summary_download": "開啟報告",
"ai_summary_failed": "無法產製報告：{e}",
"ai_summary_help": "模型會依這段對話寫出結論；圖表是對話中的查詢重新向 indexer 查詢後繪製。內文中有、但資料裡找不到的數字與位址，會列在最前面。報告是一個網頁，可以從瀏覽器列印或另存成 PDF。",
"ai_summary_name": "報告標題（留空則由模型命名）",
"ai_summary_no_charts": "這段對話沒有可以變成圖表的查詢，報告只會有文字。",
"ai_summary_no_text": "報告缺少模型寫的摘要文字（只有圖表與查詢）：{e}",
"ai_summary_running": "報告產製中…{p}%",
"ai_summary_save": "下載",
"ai_summary_start": "產製報告",
"ai_summary_title": "摘要報告",
"ai_summary_where": "保留一小時。",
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
"ai_tn_cve_lookup": "CVE 記錄",
"ai_tn_fim_files": "檔案完整性",
"ai_tn_find_fields": "找出欄位",
"ai_tn_get_decoders": "解碼器定義",
"ai_tn_get_rules": "規則定義",
"ai_tn_intel_lookup": "威脅情資查詢",
"ai_tn_inventory": "資產清單",
"ai_tn_list_agents": "代理程式清單",
"ai_tn_list_groups": "群組清單",
"ai_tn_manager_logs": "Manager 記錄",
"ai_tn_network_graph": "網路關係圖",
"ai_tn_process_tree": "程序樹",
"ai_tn_read_result": "讀取保留的結果",
"ai_tn_sample_alerts": "告警樣本",
"ai_tn_sca_checks": "組態評估",
"ai_tn_summarize_alerts": "告警歸納",
"ai_tn_top_values": "前幾名的值",
"ai_tn_vulnerabilities": "弱點",
"ai_tn_web_search": "網路搜尋",
"ai_tokens": "{n} 個 token",
"ai_tool_elapsed_tip": "這次查詢花費的時間",
"ai_tool_src_api": "Wazuh API（用你的帳號）",
"ai_tool_src_cve": "CVE 官方記錄（NVD、CISA KEV、Microsoft）",
"ai_tool_src_indexer": "Wazuh indexer（唯讀帳號）",
"ai_tool_src_intel": "本站的威脅情資（MISP、Cortex）",
"ai_tool_src_mcpw": "mcp_wazuh，使用您的 Wazuh API 帳號",
"ai_tool_src_own": "jt-wazuh-mgr 自己的 AI 記錄",
"ai_tool_src_web": "透過本站搜尋伺服器的公開網路搜尋",
"ai_tool_took": "花了 {s}",
"ai_truncated": "這個回答不完整：模型在長度上限處停止。",
"ai_unanswered": "這個問題沒有回答：服務曾重新啟動，或回答失敗、被停止。",
"ai_unanswered_stopped": "這個問題在回答前被你取消了。",
"ai_unpin": "取消釘選",
"ai_usage": "全站 今日 {d}/本月 {m}",
"ai_usage_mine": "我的 今日 {d}/本月 {m}",
"ai_usage_tip": "AI 問答與 AI 分析用掉的 token",
"ai_v5_note": "Wazuh 5.x（beta）：告警類工具改讀偵測結果（wazuh-findings-v5-*），常用的欄位名稱會自動轉換，所以照 4.x 的方式提問即可；等級是偵測結果的嚴重度（informational 3、low 6、medium 9、high 12、critical 15）。",
"ai_wz_user_tip": "回答以這個帳號讀取 Wazuh API：這個帳號看不到的，AI 也看不到。",
"btn_cancel": "取消",
"btn_close": "關閉",
"btn_delete": "刪除",
"btn_edit": "編輯",
"btn_save": "儲存",
"case_th_title": "標題",
"loading": "載入中",
"notify_webhook": "Webhook",
"sec_btn_settings": "設定",
"sec_colon": "：",
"sec_sev_critical": "嚴重",
"sec_sev_high": "高",
"sec_sev_low": "低",
"sec_sev_medium": "中",
"sec_th_severity": "等級",
"srv_ai_alert_title": "請替告警取一個標題",
"srv_ai_case_title": "請輸入案件標題",
"srv_ai_chart_gone": "勾選的圖表不在這則對話裡",
"srv_ai_cron5": "排程需要五個 cron 欄位（分 時 日 月 星期）",
"srv_ai_cron_bad": "排程不是有效的 cron 運算式",
"srv_ai_cron_never": "這個排程永遠不會執行",
"srv_ai_cron_often": "定期問答最多每小時執行一次",
"srv_ai_cut": "模型的文字在完成前就被截斷",
"srv_ai_dash_cred": "請輸入看板使用者的帳號與密碼",
"srv_ai_dash_down": "無法連線到看板：{1}",
"srv_ai_dash_pattern": "索引模式 {1} 尚未建立，請先開啟一次 Wazuh Dashboard 讓它建立",
"srv_ai_dash_refused": "看板不接受這組帳號或密碼",
"srv_ai_dash_title": "請輸入看板名稱",
"srv_ai_dash_tls": "無法驗證憑證。若使用自簽憑證，請取消勾選驗證憑證。",
"srv_ai_dash_url": "看板網址格式必須是 https://主機 或 https://主機:443",
"srv_ai_group_field": "分組欄位不是有效的欄位名稱",
"srv_ai_ho_busy": "已經有一份交接正在撰寫",
"srv_ai_ho_none": "找不到這份交接，請重新撰寫",
"srv_ai_import": "匯入失敗（HTTP {1}）",
"srv_ai_interval": "間隔必須在 {1} 到 {2} 分鐘之間",
"srv_ai_ix_down": "無法連線到 indexer：{1}",
"srv_ai_known_full": "已知正常規則最多 {1} 條",
"srv_ai_llm_gone": "LLM 伺服器 {1} 已不在設定中",
"srv_ai_llm_none": "尚未設定 LLM 伺服器",
"srv_ai_llm_unknown": "找不到 LLM 伺服器 {1}",
"srv_ai_mail_bad": "不是電子郵件地址：{1}",
"srv_ai_mail_many": "收件者最多 {1} 位",
"srv_ai_mail_off": "尚未設定電子郵件，請先在「AI 應變」分頁填寫 SMTP 設定",
"srv_ai_msg_none": "找不到這則回答，請重新載入對話",
"srv_ai_no_answer_yet": "這則對話還沒有回答",
"srv_ai_not_in_answer": "勾選的值不在這則回答裡",
"srv_ai_pick_channel": "請至少選擇一個管道",
"srv_ai_pick_chart": "請至少選一個圖表",
"srv_ai_pick_conv": "請至少選擇一則對話",
"srv_ai_pick_item": "請至少勾選一項",
"srv_ai_pick_period": "請選擇其中一個時段",
"srv_ai_pick_search": "請選擇這則回答的其中一個查詢",
"srv_ai_pick_until": "請選擇有效期間",
"srv_ai_save_failed": "無法儲存：{1}",
"srv_ai_say_why": "請說明為什麼這個活動是已知且可接受的",
"srv_ai_sched_allbad": "回答的查詢全部失敗",
"srv_ai_sched_busy": "這個排程正在執行中",
"srv_ai_sched_cut": "回答被截斷",
"srv_ai_sched_err": "回答因錯誤而結束：{1}",
"srv_ai_sched_full": "最多保留 {1} 個定期問答",
"srv_ai_sched_name": "請替定期問答取一個名稱",
"srv_ai_sched_none": "找不到這個排程",
"srv_ai_sched_none2": "模型沒有產生回答",
"srv_ai_sched_noq": "回答沒有查詢 Wazuh 就寫出來",
"srv_ai_sched_question": "請填寫要問的問題",
"srv_ai_sev": "未知的嚴重程度",
"srv_ai_ss_title": "請替已存搜尋取一個標題",
"srv_ai_sum_bad": "模型沒有回傳可用的摘要",
"srv_ai_sum_busy": "這則對話的摘要報告正在產製中",
"srv_ai_sum_ix": "重新查詢 indexer：{1}／{2}",
"srv_ai_sum_longer": "模型的回答被截斷，改用較長的上限重問一次",
"srv_ai_sum_none": "報告已不再保留，請重新產製",
"srv_ai_sum_page": "正在產生報告",
"srv_ai_sum_read": "模型正在讀取這則對話",
"srv_ai_sum_think": "模型正在思考",
"srv_ai_sum_wait": "等待 LLM 伺服器：它正在處理其他請求",
"srv_ai_sum_write": "模型正在撰寫摘要：{1} 字",
"srv_ai_threshold": "門檻必須在 {1} 到 {2} 之間",
"srv_ai_whole": "門檻、時間範圍與間隔都必須是整數",
"srv_ai_window": "時間範圍必須在 {1} 到 {2} 分鐘之間",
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
"srv_too_long": "問題太長",
"sup_btn_save": "列為已知正常",
"sup_days_n": "{n} 天後",
"sup_days_never": "永不",
"sup_expires": "到期",
"sup_reason": "原因",
"sup_reason_ph": "例如：內部弱點掃描主機，資安團隊已核准",
"sup_reason_required": "請輸入原因。",
}
};
const AIC_ICONS = {
"archive": "<svg width=\"18\" height=\"18\" viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.5\"><path d=\"M7 6L17 6\"/><path d=\"M7 9L17 9\"/><path d=\"M9 17H15\"/><path d=\"M3 12H2.6C2.26863 12 2 12.2686 2 12.6V21.4C2 21.7314 2.26863 22 2.6 22H21.4C21.7314 22 22 21.7314 22 21.4V12.6C22 12.2686 21.7314 12 21.4 12H21M3 12V2.6C3 2.26863 3.26863 2 3.6 2H20.4C20.7314 2 21 2.26863 21 2.6V12M3 12H21\"/></svg>",
"bell": "<svg width=\"18\" height=\"18\" viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.5\" stroke-linecap=\"round\" stroke-linejoin=\"round\"><path d=\"M18 8.4C18 6.703 17.368 5.075 16.243 3.875C15.117 2.675 13.59 2 12 2C10.41 2 8.883 2.675 7.757 3.875C6.632 5.075 6 6.703 6 8.4C6 15.867 3 18 3 18H21C21 18 18 15.867 18 8.4Z\"/><path d=\"M13.73 21C13.554 21.303 13.301 21.556 12.997 21.732C12.692 21.909 12.349 22.001 12 22.001C11.651 22.001 11.308 21.909 11.003 21.732C10.699 21.556 10.446 21.303 10.27 21\"/></svg>",
"edit": "<svg width=\"18\" height=\"18\" viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.5\" stroke-linecap=\"round\" stroke-linejoin=\"round\"><path d=\"M14.5 5.5l4 4\"/><path d=\"M3 21l3.75-.75L20 7a2 2 0 0 0 0-2.828l-.172-.172a2 2 0 0 0-2.828 0L3.75 17.25 3 21z\"/></svg>",
"eye_closed": "<svg width=\"16\" height=\"16\" viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.5\" stroke-linecap=\"round\" stroke-linejoin=\"round\"><path d=\"M3 3L21 21\"/><path d=\"M10.585 10.587C10.2123 10.9598 10.0024 11.4674 10.0023 11.9968C10.0023 12.5263 10.2121 13.0339 10.5848 13.4067C10.9576 13.7794 11.4652 13.9893 11.9947 13.9894C12.5241 13.9894 13.0317 13.7796 13.4045 13.4069\"/><path d=\"M16.681 16.673C15.3759 17.5407 13.8523 18.0033 12.295 18.005C7.36 18.005 3 12 3 12C3.93 10.4395 5.0825 9.0418 6.435 7.875M9.363 6.187C10.2934 5.95852 11.247 5.84421 12.204 5.847C17.139 5.847 21.499 11.852 21.499 11.852C21.0764 12.6451 20.5817 13.3974 20.022 14.097M14.404 14.241C14.0273 14.6453 13.5726 14.9692 13.0673 15.1933C12.5621 15.4174 12.0167 15.5371 11.4639 15.5453C10.911 15.5535 10.3624 15.4501 9.8508 15.241C9.33919 15.032 8.87513 14.7218 8.48671 14.3289C8.09829 13.936 7.79373 13.4684 7.59135 12.9544C7.38896 12.4404 7.29292 11.8908 7.30898 11.3382C7.32504 10.7855 7.45286 10.2425 7.6848 9.7411C7.91674 9.23972 8.24796 8.79077 8.659 8.422\"/></svg>",
"log": "<svg width=\"18\" height=\"18\" viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.5\" stroke-linecap=\"round\" stroke-linejoin=\"round\"><path d=\"M6 6h12\"/><path d=\"M6 10h12\"/><path d=\"M6 14h8\"/><path d=\"M6 18h6\"/></svg>",
"page": "<svg width=\"18\" height=\"18\" viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.5\" stroke-linecap=\"round\" stroke-linejoin=\"round\"><path d=\"M4 21.4V2.6C4 2.26863 4.26863 2 4.6 2H16.2515C16.4106 2 16.5632 2.06321 16.6757 2.17574L19.8243 5.32426C19.9368 5.43679 20 5.5894 20 5.74853V21.4C20 21.7314 19.7314 22 19.4 22H4.6C4.26863 22 4 21.7314 4 21.4Z\"/><path d=\"M8 10L16 10\"/><path d=\"M8 18L16 18\"/><path d=\"M8 14L12 14\"/><path d=\"M16 2V5.4C16 5.73137 16.2686 6 16.6 6H20\"/></svg>",
"play": "<svg width=\"18\" height=\"18\" viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.5\" stroke-linecap=\"round\" stroke-linejoin=\"round\"><path d=\"M6.906 4.537C6.506 4.3 6 4.588 6 5.053V18.947C6 19.412 6.506 19.7 6.906 19.463L18.629 12.516C19.021 12.284 19.021 11.716 18.629 11.484L6.906 4.537Z\"/></svg>",
"view_grid": "<svg width=\"18\" height=\"18\" viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.5\" stroke-linecap=\"round\" stroke-linejoin=\"round\"><path d=\"M14 20.4V14.6C14 14.2686 14.2686 14 14.6 14H20.4C20.7314 14 21 14.2686 21 14.6V20.4C21 20.7314 20.7314 21 20.4 21H14.6C14.2686 21 14 20.7314 14 20.4Z\"/><path d=\"M3 20.4V14.6C3 14.2686 3.26863 14 3.6 14H9.4C9.73137 14 10 14.2686 10 14.6V20.4C10 20.7314 9.73137 21 9.4 21H3.6C3.26863 21 3 20.7314 3 20.4Z\"/><path d=\"M14 9.4V3.6C14 3.26863 14.2686 3 14.6 3H20.4C20.7314 3 21 3.26863 21 3.6V9.4C21 9.73137 20.7314 10 20.4 10H14.6C14.2686 10 14 9.73137 14 9.4Z\"/><path d=\"M3 9.4V3.6C3 3.26863 3.26863 3 3.6 3H9.4C9.73137 3 10 3.26863 10 3.6V9.4C10 9.73137 9.73137 10 9.4 10H3.6C3.26863 10 3 9.73137 3 9.4Z\"/></svg>",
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
"task": "<svg width=\"18\" height=\"18\" viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.5\" stroke-linecap=\"round\" stroke-linejoin=\"round\"><path d=\"M9 6L20 6\"/><path d=\"M3.8 5.8L4.6 6.6L6.6 4.6\"/><path d=\"M3.8 11.8L4.6 12.6L6.6 10.6\"/><path d=\"M3.8 17.8L4.6 18.6L6.6 16.6\"/><path d=\"M9 12L20 12\"/><path d=\"M9 18L20 18\"/></svg>",
"warning": "<svg width=\"18\" height=\"18\" viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.5\" stroke-linecap=\"round\" stroke-linejoin=\"round\"><path d=\"M12 7v6\"/><path d=\"M12 17.01l.01-.011\"/><path d=\"M12 22C17.523 22 22 17.523 22 12C22 6.477 17.523 2 12 2C6.477 2 2 6.477 2 12C2 17.523 6.477 22 12 22Z\"/></svg>"
};
})();
