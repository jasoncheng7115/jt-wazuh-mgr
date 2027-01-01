/*
 * Runs inside the page, before its own scripts (harness.js injects it).
 *
 * Records two things for the coverage report: which controls were on screen, and which of them
 * received a real event -- a click on the element, a change or input in the field. A test that calls a
 * page function directly does not count, because that skips the control itself. coverage.py matches the
 * records with the controls found in the source.
 *
 * It also replaces what a headless browser has no use for: files offered for download, windows opened
 * and text put on the clipboard are kept in window.__e2e, where a test reads them.
 */
(function () {
  'use strict';
  const INLINE = ['click', 'change', 'input', 'keydown', 'submit', 'drop', 'dragover', 'dblclick', 'toggle'];
  const WATCH = INLINE.concat(['pointerdown', 'wheel']);
  const BOUND = window.__E2E_BOUND || {};
  const e2e = window.__e2e = {downloads: [], opened: [], copied: []};
  const done = new Set();
  let queue = [];

  function put(kind, record) {
    const key = kind + JSON.stringify(record);
    if (done.has(key)) return;
    done.add(key);
    queue.push([kind, record]);
  }
  window.__e2eTake = () => { scan(); const q = queue; queue = []; return q; };

  const isField = el => /^(INPUT|SELECT|TEXTAREA)$/.test(el.tagName) && el.type !== 'hidden';
  const squeeze = s => String(s).replace(/\s+/g, ' ').trim().slice(0, 400);
  const place = el => (el.parentElement && el.parentElement.closest('[id]') || {}).id || 'page';

  function field(el) {
    const d = el.dataset || {}, r = {field: el.tagName.toLowerCase()};
    if (el.id) { r.id = el.id; return r; }
    if (el.type) r.type = el.type;
    if (el.name) r.name = el.name;
    if (d.col) r.col = d.col;
    if (d.key) r.key = d.key;
    for (const t of ['onchange', 'oninput', 'onclick']) if (el.getAttribute(t)) { r.code = squeeze(el.getAttribute(t)); break; }
    if (typeof el.className === 'string' && el.className.trim()) r.cls = el.className.trim();
    if (/^(checkbox|radio)$/.test(el.type)) r.value = String(el.getAttribute('value') || '').slice(0, 60);
    return r;
  }

  // the title up to the name of the agent, file or rule it is about
  const dialogName = () => squeeze((document.getElementById('modalTitle') || {}).textContent || '').split(/ [-–:] |: |\s"/)[0].replace(/\d+/g, 'N');

  // [event type, record] of every way this element can be operated
  function controls(el) {
    const out = [], d = el.dataset || {};
    for (const t of INLINE) {
      if (!el.hasAttribute('on' + t)) continue;
      const r = {on: t, code: squeeze(el.getAttribute('on' + t))};
      // every dialog has its own Close or Cancel, all with the same handler, so the dialog is named too
      if (t === 'click' && /(?:close|leave)Modal\(\)/.test(r.code)) r.dialog = dialogName();
      out.push([t, r]);
    }
    if (d.act) out.push(['click', {act: d.act, on: 'click'}]);
    if (d.actChange) out.push(['change', {act: d.actChange, on: 'change'}]);
    if (d.actInput) out.push(['input', {act: d.actInput, on: 'input'}]);
    for (const [name, r] of Object.entries(BOUND)) {
      if (el.matches(r[1])) out.push([r[0], {bound: name + (r[2] ? ' ' + (d[r[2]] || el.getAttribute(r[2]) || '') : '')}]);
    }
    return out;
  }

  function plain(el) {   // buttons, links and folds that nothing above names
    if (el.closest('.jt-select-panel')) return null;      // the page's drop-down list, drawn for a <select>
    if (el.tagName === 'A' && el.download && /^blob:/.test(el.href)) return null;     // made by a script to save a file
    if (el.tagName === 'A' && el.getAttribute('href')) return {link: el.getAttribute('href').slice(0, 200), at: place(el)};
    if (el.tagName === 'SUMMARY') return {summary: squeeze(el.className || 'summary'), at: place(el)};
    if (el.matches('button, [role="button"]') && !el.disabled) {
      return {unnamed: el.tagName.toLowerCase() + '.' + squeeze(el.className).split(' ').join('.'), text: squeeze(el.textContent).slice(0, 40), at: place(el)};
    }
    return null;
  }

  function shown(el) {
    if (el.closest('.CodeMirror') && !el.closest('.json-expand-marker')) return false;
    if (!el.getClientRects().length) return el.type === 'file';   // a file picker sits hidden behind its own button
    const s = getComputedStyle(el);
    return s.visibility !== 'hidden' && s.display !== 'none';
  }

  const ALL = ['button', 'a[href]', 'input', 'select', 'textarea', 'summary', '[role="button"]', '[data-act]', '[data-act-change]',
    '[data-act-input]'].concat(INLINE.map(t => '[on' + t + ']'), Object.values(BOUND).map(r => r[1])).join(',');

  function scan() {
    for (const el of document.querySelectorAll(ALL)) {
      if (!shown(el)) continue;
      const list = controls(el);
      for (const [, r] of list) put('seen', r);
      if (isField(el)) put('seen', field(el));
      else if (!list.length) { const p = plain(el); if (p) put('seen', p); }
    }
  }

  for (const type of WATCH) {
    window.addEventListener(type, ev => {
      let el = ev.target;
      if (!el || el.nodeType !== 1) return;
      if (isField(el) && (type === 'change' || type === 'input' || type === 'keydown'
          || (type === 'click' && /^(checkbox|radio)$/.test(el.type)))) put('used', field(el));
      for (; el && el.nodeType === 1; el = el.parentElement) {
        const list = controls(el);
        for (const [t, r] of list) if (t === type) put('used', r);
        if (type === 'click' && !list.length && !isField(el)) { const p = plain(el); if (p) put('used', p); }
      }
    }, true);
  }

  window.open = url => { e2e.opened.push(String(url)); return null; };
  try {
    Object.defineProperty(navigator, 'clipboard', {configurable: true, value: {
      writeText: async t => { if (e2e.refuseClipboard) throw new Error('refused'); e2e.copied.push(String(t)); },
      readText: async () => e2e.copied[e2e.copied.length - 1] || ''}});
  } catch (_) { /* the page has its own fallback */ }
  const blobs = new Map(), make = URL.createObjectURL.bind(URL);
  URL.createObjectURL = b => { const u = make(b); if (b instanceof Blob) blobs.set(u, b); return u; };
  const realClick = HTMLAnchorElement.prototype.click;
  HTMLAnchorElement.prototype.click = function () {
    if (!this.hasAttribute('download')) return realClick.call(this);
    const entry = {name: this.download, href: this.href, text: null};
    e2e.downloads.push(entry);
    const b = blobs.get(this.href);
    if (b) b.text().then(t => { entry.text = t; });
  };

  let timer = null;
  new MutationObserver(() => { if (!timer) timer = setTimeout(() => { timer = null; scan(); }, 80); })
    .observe(document, {subtree: true, childList: true, attributes: true, attributeFilter: ['style', 'class', 'open', 'hidden']});
  window.addEventListener('load', scan);
})();
