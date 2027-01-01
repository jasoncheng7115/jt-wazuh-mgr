/*
 * Helpers for the control tests (areas/*.js): each test operates the controls of one screen the way a
 * person does and checks the result. See README.md in this directory.
 *
 *   node harness.js <area> <4|5>       needs E2E_BASE and E2E_OUT (a file for the result)
 */
const fs = require('fs');
const path = require('path');
const puppeteer = require('puppeteer');

const BASE = process.env.E2E_BASE || 'http://127.0.0.1:5178';
const SLOW = Math.max(1, Number(process.env.E2E_SLOW) || 1);
const wait = ms => new Promise(r => setTimeout(r, ms * SLOW));

class Harness {
  constructor(major) {
    this.base = BASE;
    this.major = major;
    this.results = [];
    this.requests = [];
    this.records = {seen: new Map(), used: new Map()};
    this.expected = [];
    this.section = '';
    this.pageErrors = [];
    this.links = new Set();
  }

  async start() {
    this.browser = await puppeteer.launch({args: ['--no-sandbox', '--disable-dev-shm-usage'], defaultViewport: {width: 1440, height: 1000}});
    const page = this.page = await this.browser.newPage();
    const bound = fs.readFileSync(path.join(__dirname, 'bound.json'), 'utf8');
    await page.evaluateOnNewDocument('window.__E2E_BOUND = ' + bound + ';\n' + fs.readFileSync(path.join(__dirname, 'recorder.js'), 'utf8'));
    page.on('dialog', d => d.accept().catch(() => {}));   // leaving a page with unsaved text
    page.on('pageerror', e => this.pageErrors.push(this.section + ': ' + String(e.stack || e).slice(0, 400)));
    page.on('console', m => {
      if (m.type() === 'error' && !/Failed to load resource/.test(m.text())) this.pageErrors.push(this.section + ': ' + m.text().slice(0, 300));
    });
    page.on('request', r => {
      if (!r.url().startsWith(BASE)) return;
      const q = {method: r.method(), path: r.url().slice(BASE.length), body: r.postData() || '', status: null, section: this.section};
      try { q.json = q.body ? JSON.parse(q.body) : null; } catch (_) { q.json = null; }
      r.__e2e = q;
      this.requests.push(q);
    });
    page.on('response', r => {
      const q = r.request().__e2e;
      if (q) q.status = r.status();
      if (r.status() < 400 || !q) return;
      const fits = this.expected.filter(e => e.status === r.status() && e.path.test(q.path) && (!e.method || e.method === q.method));
      const allowed = fits.find(e => !e.hits) || fits[0];
      if (allowed) allowed.hits++;
      else this.results.push({section: this.section, name: 'no unexpected failed response', ok: false, detail: `${r.status()} ${q.method} ${q.path} ${q.body.slice(0, 120)}`});
    });
  }

  /** A refusal this test causes on purpose, for example a wrong value in a field. */
  allowFailure(pathPattern, status, method) { this.expected.push({path: pathPattern, status, method, hits: 0}); }

  /** A refusal that may or may not come: a page that asks again on its own while the test changes the state. */
  tolerate(pathPattern, status, method) { this.expected.push({path: pathPattern, status, method, hits: 1}); }

  check(name, ok, detail) {
    this.results.push({section: this.section, name, ok: !!ok, detail: ok ? '' : String(detail === undefined ? '' : typeof detail === 'string' ? detail : JSON.stringify(detail)).slice(0, 500)});
    return !!ok;
  }

  equal(name, got, want) {
    const a = JSON.stringify(got), b = JSON.stringify(want);
    return this.check(name, a === b, `got ${a}, expected ${b}`);
  }

  /** One group of checks. An exception fails the group and the run goes on; a dialog left open is closed. */
  async test(name, fn) {
    this.section = name;
    if (process.env.E2E_ONLY && !new RegExp(process.env.E2E_ONLY, 'i').test(name)) return;
    const t0 = Date.now();
    try {
      await fn();
    } catch (e) {
      this.check('completed', false, String(e && e.stack || e).split('\n').slice(0, 4).join(' | '));
      if (process.env.E2E_SHOTS) await this.page.screenshot({path: process.env.E2E_SHOTS + name.replace(/\W+/g, '_') + '.png'}).catch(() => {});
    }
    await this.take();
    if (process.env.E2E_VERBOSE) console.error(`  ${name} ${Date.now() - t0} ms`);
    await this.page.evaluate(() => { const m = document.getElementById('modal'); if (m && m.classList.contains('show')) { window.confirmResolve = null; closeModal(); } }).catch(() => {});
  }

  /** Collects the recorder's notes; call before anything that leaves the page. */
  async take() {
    const q = await this.page.evaluate(() => window.__e2eTake ? window.__e2eTake() : []).catch(() => []);
    for (const [kind, record] of q) {
      const k = JSON.stringify(record);
      if (!this.records[kind].has(k)) this.records[kind].set(k, this.section);
      if (record.link && kind === 'seen') this.links.add(record.link);
    }
  }

  async goto(p) { await this.take(); await this.page.goto(BASE + p, {waitUntil: 'networkidle2'}); }

  async login(user, password) {
    await this.goto('/login');
    await this.fill('#username', user || 'soc-analyst');
    await this.fill('#password', password || 'demo-password');
    await this.take();
    await Promise.all([this.page.waitForNavigation({waitUntil: 'networkidle2'}), this.page.click('button[type="submit"]')]);
    await this.until(() => document.querySelectorAll('#agentsBody tr').length > 1);
  }

  async tab(name) {
    await this.click(`.tab[data-tab="${name}"]`);
    await this.until(n => document.getElementById(n + '-panel').classList.contains('active'), name);
    await wait(300);
  }

  /* ---- operating controls ---- */

  /** Finds one visible element. `target`: a CSS selector, or {text, in, sel, nth}: a control by its label. */
  async find(target, timeout) {
    const t = typeof target === 'string' ? {sel: target} : target;
    const h = await this.page.waitForFunction(q => {
      const root = q.in ? [...document.querySelectorAll(q.in)].filter(e => e.getClientRects().length) : [document];
      let els = root.flatMap(r => [...r.querySelectorAll(q.sel || 'button, a, [role="button"], [role="menuitem"], summary')]);
      els = els.filter(e => (e.getClientRects().length && getComputedStyle(e).visibility !== 'hidden'));
      if (q.text !== undefined && q.text !== null) {
        const clean = e => e.textContent.replace(/\s+/g, ' ').trim();
        const exact = els.filter(e => clean(e) === q.text);
        els = exact.length ? exact : els.filter(e => clean(e).includes(q.text));
      }
      return els[q.nth || 0] || null;
    }, {timeout: (timeout || 6000) * SLOW, polling: 50}, t).catch(() => { throw new Error('not on screen: ' + JSON.stringify(t)); });
    return h.asElement();
  }

  /** A real mouse click in the middle of the element (scrolled into view); fails when something covers it. */
  async click(target, opts) {
    const o = opts || {};
    let missed = 0;      // counted apart from the waiting for a notice to go away
    for (let i = 0; ; i++) {
      const el = await this.find(target, o.timeout);
      const state = await el.evaluate(e => {
        if (e.disabled) return 'disabled';
        e.scrollIntoView({block: 'center', inline: 'center'});
        const r = e.getBoundingClientRect(), x = r.left + r.width / 2, y = r.top + r.height / 2;
        const top = document.elementFromPoint(x, y);
        if (!top) return 'outside the window';
        return e === top || e.contains(top) || top.contains(e) ? 'ok' : (top.closest('.toast-container') ? 'covered by a notice: ' : 'covered by ') + top.tagName + '.' + top.className;
      });
      if (state === 'ok') { try { await el.click(o); await wait(o.settle === undefined ? 60 : o.settle); return; } catch (e) { if (++missed > 8) throw e; } }
      else if (i > (/a notice/.test(state) ? 80 : 20)) throw new Error(`cannot click ${JSON.stringify(target)}: ${state}`);
      await wait(100);
    }
  }

  /** Clicks and returns the API requests this caused, each with method, path, json and status. */
  async clickApi(target, pattern, opts) {
    const from = this.requests.length;
    await this.click(target, opts);
    return this.api(pattern, from);
  }

  /** The first request after index `from` that matches; waits for its answer. */
  async api(pattern, from, timeout) {
    const until = Date.now() + (timeout || 8000) * SLOW;
    while (Date.now() < until) {
      const q = this.requests.slice(from || 0).find(r => pattern.test(r.method + ' ' + r.path));
      if (q && q.status) { await wait(80); return q; }
      await wait(40);
    }
    throw new Error('no request ' + pattern + '; saw ' + this.requests.slice(from || 0).map(r => r.method + ' ' + r.path).join(', ').slice(0, 300));
  }

  mark() { return this.requests.length; }
  since(from, pattern) { return this.requests.slice(from).filter(r => !pattern || pattern.test(r.method + ' ' + r.path)); }

  /** Puts a value in a text field as typing does (focus, input, change). `keys: true` really types it. */
  async fill(target, value, opts) {
    const o = opts || {};
    const el = await this.find(target, o.timeout);
    if (o.keys) {
      await el.evaluate(e => { e.focus(); e.select && e.select(); });
      await this.page.keyboard.press('Backspace');
      await this.page.keyboard.type(String(value));
    } else {
      await el.evaluate((e, v) => {
        e.focus();
        const proto = e.tagName === 'TEXTAREA' ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype;
        Object.getOwnPropertyDescriptor(proto, 'value').set.call(e, v);
        e.dispatchEvent(new Event('input', {bubbles: true}));
        e.dispatchEvent(new Event('change', {bubbles: true}));
      }, String(value));
    }
    await wait(o.settle === undefined ? 60 : o.settle);
  }

  /** Chooses an option through the page's own drop-down list, with the mouse. */
  async select(target, value, opts) {
    const el = await this.find(target);
    const label = await el.evaluate((e, v) => { const o = [...e.options].find(x => x.value === String(v)); return o ? o.index : -1; }, value);
    if (label < 0) throw new Error(`no option ${value} in ${JSON.stringify(target)}`);
    if (await el.evaluate(e => e.value) === String(value) && !(opts && opts.again)) {
      const other = await el.evaluate(e => { const o = [...e.options].find(x => !x.disabled && x.value !== e.value); return o ? o.value : null; });
      if (other !== null) await this._pick(target, other);   // choosing the current one raises no event
    }
    await this._pick(target, value);
    await wait((opts && opts.settle) || 80);
  }

  async _pick(target, value) {
    const el = await this.find(target);
    await el.evaluate(e => e.scrollIntoView({block: 'center'}));
    // The list closes when the page scrolls, and the scroll event comes with the next frame:
    // late, when a long table was just drawn again.
    await el.evaluate(() => new Promise(done => requestAnimationFrame(() => requestAnimationFrame(() => setTimeout(done, 60)))));
    await wait(120);
    await el.click();
    await this.until(() => !!document.querySelector('.jt-select-panel'));
    const n = await el.evaluate((e, v) => {
      const index = [...e.options].findIndex(x => x.value === String(v));
      const items = [...document.querySelectorAll('.jt-select-panel .jt-select-option')];
      const label = e.options[index].textContent.trim();
      const same = [...e.options].filter((x, i) => i < index && x.textContent.trim() === label).length;
      return items.map((it, i) => [it.textContent.trim(), i]).filter(([s]) => s === label).map(([, i]) => i)[same];
    }, value);
    if (n === undefined) throw new Error(`the list shows no ${value}`);
    const item = (await this.page.$$('.jt-select-panel .jt-select-option'))[n];
    await item.evaluate(e => e.scrollIntoView({block: 'nearest'}));
    await item.click();
    await wait(60);
  }

  /** Ticks or unticks a box with the mouse. */
  async tick(target, on) {
    const el = await this.find(target);
    if (await el.evaluate(e => e.checked) !== (on === undefined ? true : on)) await this.click(target);
  }

  async press(key, target) {
    if (target) await (await this.find(target)).focus();
    await this.page.keyboard.press(key);
    await wait(80);
  }

  /* ---- reading the page ---- */

  /** Waits until fn(...args) is true in the page. */
  async until(fn, ...args) {
    await this.page.waitForFunction(fn, {timeout: 9000 * SLOW, polling: 60}, ...args)
      .catch(() => { throw new Error('never became true: ' + String(fn).slice(0, 160) + ' ' + JSON.stringify(args).slice(0, 120)); });
  }

  async eval(fn, ...args) { return this.page.evaluate(fn, ...args); }
  async text(sel) { return this.page.evaluate(s => { const e = document.querySelector(s); return e ? e.innerText.replace(/\s+/g, ' ').trim() : null; }, sel); }
  async value(sel) { return this.page.evaluate(s => { const e = document.querySelector(s); return e ? (e.type === 'checkbox' ? e.checked : e.value) : null; }, sel); }
  async count(sel) { return this.page.evaluate(s => [...document.querySelectorAll(s)].filter(e => e.getClientRects().length).length, sel); }
  async column(tbody, n) { return this.page.evaluate((s, i) => [...document.querySelectorAll(s + ' tr')].filter(r => r.getClientRects().length && r.cells.length > i).map(r => r.cells[i].innerText.trim()), tbody, n); }

  /** Waits for a notice at the edge of the page that matches, and returns its text. */
  async toast(pattern) {
    const h = await this.page.waitForFunction((src, flags) => {
      const re = new RegExp(src, flags);
      const el = [...document.querySelectorAll('.toast')].find(e => re.test(e.textContent));
      return el ? el.textContent.replace(/\s+/g, ' ').trim() : null;
    }, {timeout: 9000 * SLOW, polling: 50}, pattern.source, pattern.flags).catch(async () => {
      const now = await this.page.evaluate(() => [...document.querySelectorAll('.toast')].map(e => e.textContent.trim()).join(' / '));
      throw new Error(`no notice ${pattern}; on screen: ${now}`);
    });
    const text = await h.jsonValue();
    await this.page.evaluate(() => document.querySelectorAll('.toast').forEach(e => e.remove()));
    return text;
  }

  async modalOpen(titlePattern) {
    await this.until((src, flags) => {
      const m = document.getElementById('modal');
      return m.classList.contains('show') && new RegExp(src, flags).test(document.getElementById('modalTitle').textContent);
    }, titlePattern ? titlePattern.source : '', titlePattern ? titlePattern.flags : '');
    await wait(100);
  }
  async modalClosed() { await this.until(() => !document.getElementById('modal').classList.contains('show')); }

  /** Answers the page's own question dialog with its Confirm or Cancel button; returns the question. */
  async confirm(yes) {
    await this.modalOpen(/^Confirm$/);
    const q = await this.text('#modalBody');
    await this.click({in: '#modalFooter', text: yes === false ? 'Cancel' : 'Confirm'});
    return q;
  }

  async downloads() { await wait(150); return this.page.evaluate(() => window.__e2e.downloads); }
  /** Clicks a link without leaving the page; gives [address, target, rel]. */
  async follow(target) {
    await this.page.evaluate(() => {
      window.__followed = null;
      document.addEventListener('click', e => {
        const a = e.target.closest('a');
        if (a) { e.preventDefault(); window.__followed = [a.href, a.target, a.rel]; }
      }, {capture: true, once: true});
    });
    await this.click(target);
    return this.page.evaluate(() => window.__followed);
  }
  async opened() { return this.page.evaluate(() => window.__e2e.opened); }
  async copied() { return this.page.evaluate(() => window.__e2e.copied[window.__e2e.copied.length - 1]); }

  async finish() {
    this.section = 'whole run';
    await this.take();
    for (const e of this.pageErrors) this.check('no script error', false, e);
    for (const e of this.expected) if (!e.hits) this.check('expected refusal happened', false, `${e.status} ${e.path}`);
    await this.browser.close();
  }
}

async function main() {
  const [area, major] = [process.argv[2], Number(process.argv[3] || 4)];
  const h = new Harness(major);
  await h.start();
  try {
    await require(path.join(__dirname, 'areas', area + '.js'))(h);
  } catch (e) {
    h.section = 'whole run';
    h.check('the area ran to its end', false, String(e && e.stack || e).slice(0, 500));
  }
  await h.finish();
  const out = {area, major, results: h.results, seen: [...h.records.seen].map(([k, s]) => [JSON.parse(k), s]), used: [...h.records.used].map(([k, s]) => [JSON.parse(k), s])};
  if (process.env.E2E_OUT) fs.writeFileSync(process.env.E2E_OUT, JSON.stringify(out));
  const bad = h.results.filter(r => !r.ok);
  for (const r of bad) console.log(`FAIL [${area} ${major}.x] ${r.section}: ${r.name} -- ${r.detail}`);
  console.log(`${area} ${major}.x: ${h.results.length - bad.length} checks passed, ${bad.length} failed`);
  process.exit(bad.length ? 1 : 0);
}

if (require.main === module) main().catch(e => { console.error(e); process.exit(2); });
module.exports = {Harness, wait};
