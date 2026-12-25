/*
 * AI chat tab, second half: the preview pane, timelines of tables, and what can be done with an answer or a
 * conversation: dashboard, report, incident, false positive, alert, schedule, block list, saved search,
 * comparison, colleagues, shift handover. areas/aichat.js tests the page itself.
 */
const ODD = '<b>x</b>\'"&';
const {wait} = require('../harness.js');

module.exports = async function (h) {
  const five = h.major === 5;
  const DLG = '#ai-export-content';
  const ctl = body => h.eval(b => fetch('/e2e-control', {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(b)}).then(r => r.json()), body);
  const fake = () => h.eval(() => fetch('/e2e-control').then(r => r.json()));
  const refuse = async (match, status, body) => {
    const [method, path] = match.split(' ');
    h.allowFailure(new RegExp('^' + path), status, method);
    await ctl({match: `^${method} ${path}`, status, body: body || {error: 'Refused ' + ODD}});
  };
  const open = async title => {
    await h.click({in: '#ai-side', sel: '.ai-conv-open', text: title});
    await h.until(x => ((document.querySelector('.ai-conv-current .ai-conv-title') || {}).textContent || '').includes(x), title);
    await h.until(() => document.querySelectorAll('#ai-thread .ai-msg-bot').length > 0);
  };
  const owned = () => h.eval(() => window.__owned || document.title);
  const shown = () => h.eval(() => getComputedStyle(document.getElementById('ai-export-modal')).display !== 'none');
  const closed = () => h.until(() => getComputedStyle(document.getElementById('ai-export-modal')).display === 'none');
  const opened = title => h.until(x => getComputedStyle(document.getElementById('ai-export-modal')).display !== 'none'
    && document.getElementById('ai-export-title').textContent.includes(x), title);
  const says = (re, sel) => h.until((src, s) => new RegExp(src).test((document.querySelector(s) || {}).innerText || ''), re.source, sel || DLG);
  const box = sel => h.eval(s => { const r = document.querySelector(s).getBoundingClientRect(); return {x: r.x, y: r.y, w: r.width, h: r.height}; }, sel);

  await h.login();
  await h.tab('aichat');
  await h.until(() => document.querySelectorAll('.ai-conv-open').length > 5);
  const title0 = await h.eval(() => document.title);

  /* ---- the preview pane ---- */

  // the text inside the sandboxed frame of the pane
  const inFrame = async re => {
    const t0 = Date.now();
    for (;;) {
      const el = await h.page.$('#ai-preview iframe');
      const f = el && await el.contentFrame();
      const s = f ? await f.evaluate(() => document.body.innerText + ' ' + document.body.querySelectorAll('svg').length).catch(() => '') : '';
      if (re.test(s)) return s;
      if (Date.now() - t0 > 15000) throw new Error('the frame shows: ' + s.slice(0, 200));
      await wait(80);
    }
  };
  const pane = () => h.until(() => !document.getElementById('ai-preview').classList.contains('hidden'));

  await h.test('preview pane', async () => {
    await open('Blocks of every kind');
    const n = await h.count('#ai-thread .ai-preview-btn');
    h.equal('one button for each block that can be drawn', n, 3);
    const kinds = [['HTML preview', /Chart page/], ['SVG preview', /1$/], ['Markdown preview', /Note\s+text/]];
    for (let k = 0; k < kinds.length; k++) {
      await h.click({sel: '#ai-thread .ai-preview-btn', nth: k});
      await pane();
      h.equal('title ' + k, await h.text('#ai-preview .ai-preview-title'), kinds[k][0]);
      await inFrame(kinds[k][1]);
    }
    await h.click({sel: '#ai-thread .ai-preview-btn', nth: 0});
    await inFrame(/Chart page/);
    h.equal('the page is sandboxed', await h.eval(() => document.querySelector('#ai-preview iframe').getAttribute('sandbox')), 'allow-scripts');
    h.equal('it cannot reach this page', await owned(), title0);
    h.check('it says so', /Runs isolated/.test(await h.text('#ai-preview .ai-preview-note')));
  });

  await h.test('preview: whole area and back', async () => {
    const small = (await box('#ai-preview')).w;
    await h.click('#ai-preview [data-act="aiPreviewWide"]');
    await h.until(w => document.getElementById('ai-preview').getBoundingClientRect().width > w + 100, small);
    h.equal('the button now goes back', await h.eval(() => document.querySelector('#ai-preview [data-act="aiPreviewWide"]').title), 'Back beside the conversation');
    h.equal('no splitter', await h.count('#ai-split'), 0);
    await inFrame(/Chart page/);
    await h.click('#ai-preview [data-act="aiPreviewWide"]');
    await h.until(w => Math.abs(document.getElementById('ai-preview').getBoundingClientRect().width - w) < 2, small);
    h.equal('and is itself again', await h.eval(() => document.querySelector('#ai-preview [data-act="aiPreviewWide"]').title), 'Use the whole chat area');
  });

  await h.test('preview: drag the edge', async () => {
    await h.until(() => { const s = document.getElementById('ai-split'); return s && s.getClientRects().length > 0; });
    const drag = async dx => {
      const s = await box('#ai-split'), y = s.y + s.h / 2;
      await h.page.mouse.move(s.x + s.w / 2, y);
      await h.page.mouse.down();
      await h.page.mouse.move(s.x + s.w / 2 + dx / 2, y, {steps: 3});
      await h.page.mouse.move(s.x + s.w / 2 + dx, y, {steps: 3});
      await h.page.mouse.up();
      await wait(80);
    };
    const pref = () => h.eval(() => localStorage.getItem('jtwz-ai-pvw'));
    const w0 = (await box('#ai-preview')).w;
    await drag(60);
    const w1 = (await box('#ai-preview')).w;
    h.check('60 pixels narrower', Math.abs(w0 - w1 - 60) < 20, [w0, w1]);
    h.equal('remembered', await pref(), String(Math.round(w1)));
    const s = await box('#ai-split'), p = await box('#ai-preview');
    h.check('the edge follows', Math.abs(s.x + s.w - p.x) < 3, [s, p]);
    await drag(900);
    h.equal('never narrower than 320', Math.round((await box('#ai-preview')).w), 320);
    await drag(-1200);
    const chat = await h.eval(() => document.getElementById('ai-thread').getBoundingClientRect().width);
    h.check('the conversation keeps its width', chat > 300, chat);
    h.check('dragging has ended', await h.eval(() => !document.querySelector('.ai-dragging')));
    const e = await box('#ai-split');
    await h.page.mouse.click(e.x + e.w / 2, e.y + e.h / 2, {clickCount: 2});
    await h.until(w => Math.abs(document.getElementById('ai-preview').getBoundingClientRect().width - w) < 2, w0);
    h.equal('double-click goes back to the default', await pref(), '');
  });

  await h.test('preview: new tab and download', async () => {
    const before = (await h.browser.pages()).length;
    await h.click('#ai-preview a[target="_blank"]');
    for (let k = 0; (await h.browser.pages()).length === before && k < 100; k++) await wait(50);
    const extra = (await h.browser.pages()).filter(p => p !== h.page && /\/preview\//.test(p.url()));
    h.equal('one tab was opened', extra.length, 1);
    for (const p of extra) {
      await p.waitForFunction(() => document.body && /Chart page/.test(document.body.innerText), {timeout: 8000});
      h.check('the page runs without the origin of the console', await p.evaluate(() => { try { return !document.cookie; } catch (_) { return true; } }));
      await p.close();
    }
    await h.page.bringToFront();
    const q = await h.eval(async u => { const r = await fetch(u); return [r.status, r.headers.get('content-disposition'), await r.text()]; },
      await h.eval(() => document.querySelector('#ai-preview a[href*="download=1"]').getAttribute('href')));
    h.check('the file is the block as it was written', q[0] === 200 && /attachment; filename="jt-wazuh-mgr-ai-\d+-1\.html"/.test(q[1]) && /<h1>Chart page/.test(q[2]), q);
    const from = h.mark();
    await h.click('#ai-preview a[href*="download=1"]');
    await h.api(/GET .*download=1/, from).catch(() => null);
    h.check('the console is still here', await h.eval(() => !!document.getElementById('ai-preview')));
  });

  await h.test('preview: close', async () => {
    await h.click('#ai-preview [data-act="aiClosePreview"]');
    await h.until(() => document.getElementById('ai-preview').classList.contains('hidden'));
    h.equal('nothing left', await h.eval(() => [document.getElementById('ai-preview').innerHTML, document.getElementById('ai-layout').className.includes('preview')]), ['', false]);
    h.equal('no splitter', await h.count('#ai-split'), 0);
    // closed from the whole area too
    await h.click({sel: '#ai-thread .ai-preview-btn', nth: 0});
    await pane();
    await h.click('#ai-preview [data-act="aiPreviewWide"]');
    await h.click('#ai-preview [data-act="aiClosePreview"]');
    await h.click({sel: '#ai-thread .ai-preview-btn', nth: 0});
    await pane();
    h.equal('opens beside the conversation again', await h.eval(() => document.querySelector('#ai-preview [data-act="aiPreviewWide"]').title), 'Use the whole chat area');
    await open('Nothing to act on');
    h.equal('another conversation closes it', await h.count('#ai-preview'), 0);
  });

  await h.test('a diagram that cannot be drawn goes back to the model once', async () => {
    await h.click('#ai-side .ai-new');
    await h.fill('#ai-input', 'E2E-diagram please');
    await ctl({forget: true});
    await h.click('#ai-send');
    await h.until(() => /Fixed:/.test(document.getElementById('ai-thread').innerText));
    const asked = await h.eval(() => [...document.querySelectorAll('#ai-thread .ai-msg-user')].map(e => e.innerText));
    h.equal('two questions', asked.length, 2);
    h.check('the second gives the error', /syntax error and cannot be drawn/.test(asked[1]), asked[1]);
    await pane();
    await inFrame(/B 1$/);         // the corrected one is drawn by itself
    const n = await h.count('#ai-thread .ai-msg-user');
    // the broken one opened again is not asked again
    await h.click({sel: '#ai-thread .ai-preview-btn', nth: 0});
    await inFrame(/A--/);
    const colour = await (await (await h.page.$('#ai-preview iframe')).contentFrame()).evaluate(() => getComputedStyle(document.querySelector('.mermaid-bad .mh')).color);
    h.check('the reason can be read on the dark ground', /rgb\(2\d\d, 2\d\d, 2\d\d\)/.test(colour), colour);
    await wait(400);
    h.equal('not a third time', await h.count('#ai-thread .ai-msg-user'), n);
    await h.click('#ai-preview [data-act="aiClosePreview"]');
  });

  /* ---- a table of times drawn as a timeline ---- */

  await h.test('timelines', async () => {
    await open('Blocks of every kind');
    h.equal('tables with times only', await h.count('#ai-thread .ai-block-tl'), 3);
    await open('Timelines of every kind');
    h.equal('not for names and numbers, nor for one row', await h.count('#ai-thread .ai-block-tl'), 5);
    const draw = async k => {
      await h.click({sel: '#ai-thread .ai-block-tl', nth: k});
      return h.eval(n => {
        const b = [...document.querySelectorAll('#ai-thread .ai-block-tl')][n], f = b.closest('.ai-block').nextElementSibling;
        if (!f.matches('figure.aix-tl')) return null;
        const y = s => [...f.querySelectorAll(s)].map(e => e.textContent);
        return {pressed: b.getAttribute('aria-pressed'), rows: y('.aix-tl-row > title'), ticks: y('.aix-tl-tick'), bars: f.querySelectorAll('rect').length,
          heights: [...f.querySelectorAll('rect')].map(e => [Number(e.getAttribute('y')), Number(e.getAttribute('height'))]),
          dots: f.querySelectorAll('circle').length, legend: y('.aix-tl-legend')[0], notes: y('figcaption:not(.aix-tl-legend)'), odd: f.querySelectorAll('b').length};
      }, k);
    };
    let r = await draw(0);
    h.check('events, at most 60', r.pressed === 'true' && r.dots === 60 && r.notes[0] === '5 more rows not drawn', r.dots + ' ' + r.notes);
    h.equal('which column', r.legend, 'Seen');
    r = await draw(1);
    h.check('short sessions are a list with their length', r.dots === 3 && r.bars === 0 && r.ticks.some(x => /\(5s\)/.test(x)) && r.ticks.some(x => /\(1m10s\)/.test(x)), r.ticks);
    h.check('text is text', r.odd === 0 && r.rows[0].startsWith('short one ' + ODD), r.rows);
    h.equal('both columns', r.legend, 'Start → End');
    r = await draw(2);
    h.check('month and day are shown over more than a day', r.ticks.includes('01-01 10:00') && r.ticks.includes('01-02 20:00'), r.ticks);
    h.check('with the host', r.ticks.includes('Host web-01'), r.ticks);
    r = await draw(3);
    h.check('a night shift ends on the next day', r.bars === 2 && /night · 22:00 → 06:00/.test(r.rows[0]), r);
    r = await draw(4);
    h.check('numbers become columns', r.bars === 3 && /1,200/.test(r.rows[0]), r);
    h.check('no column leaves the drawing', r.heights.every(([y, n]) => y >= 0 && y + n <= 260), r.heights);
    h.equal('five drawings', await h.count('#ai-thread figure.aix-tl'), 5);
    await h.click({sel: '#ai-thread .ai-block-tl', nth: 0});
    h.equal('a second click takes it away', [await h.count('#ai-thread figure.aix-tl'), await h.eval(() => document.querySelector('#ai-thread .ai-block-tl').getAttribute('aria-pressed'))], [4, 'false']);
  });
  /* ---- a dashboard from an answer ---- */

  const act = name => `#ai-thread .ai-msg-bot [data-act="${name}"]`;
  const bad = async (name, re) => { await says(re, '#aix-msg'); h.check(name + ' is shown as an error', await h.count('#aix-msg.pk-err') === 1); };
  const x = () => h.click('#ai-export-modal .aic-modal-x');
  // a test starts without the dialog a failed one left open
  const test = (name, fn) => h.test(name, async () => { if (await shown()) await x(); await fn(); });
  const errText = sel => h.eval(s => (document.querySelector(s) || {}).innerHTML || '', sel || '#aix-msg');
  // opens the dialog with a slow server, closes it, opens the incident dialog: that one must stay
  const late = async (name, path, opener) => {
    await ctl({match: '^GET ' + path, delay: 1.2});
    await h.click(opener);
    await h.until(() => document.querySelector('#ai-export-content .spinner-text'));
    await x();
    await closed();
    await h.click('[data-act="aiCaseDialog"]');
    await opened('Save as a case');
    await h.fill('#aix-case-title', 'Mine');
    await wait(1600);
    h.equal(name + ': a late answer leaves the dialog now open alone', await h.count('#aix-case-title') && await h.value('#aix-case-title'), 'Mine');
    await x();
    await closed();
  };

  await test('dashboard: the form', async () => {
    await open('Failed logins from outside');
    await late('dashboard', '/api/ai/messages/\\d+/charts', act('aiDashboardDialog'));
    await h.click(act('aiDashboardDialog'));
    await opened('dashboard');
    await h.until(() => document.querySelectorAll('.aix-chart').length > 2);
    h.equal('the name of the conversation', await h.value('#aix-name'), 'Failed logins from outside');
    h.equal('the pictures offered for a trend', await h.eval(() => [...document.querySelectorAll('#aix-v-1 option')].map(o => o.value).join()),
      await h.eval(() => /trend|over time/i.test(document.getElementById('aix-t-1').value) ? 'line,area,bar,table' : 'bar,pie,table'));
    h.check('no script of the titles ran', !(await h.count('.aix-chart b, .aix-chart img')));
    await h.press('Escape');
    await closed();
    await h.click(act('aiDashboardDialog'));
    await h.until(() => document.querySelectorAll('.aix-chart').length > 2);
    await h.click({in: '#aix-btns', text: 'Cancel'});
    await closed();
  });

  await test('dashboard: what is wrong is said, and the form stays', async () => {
    await h.click(act('aiDashboardDialog'));
    await h.until(() => document.querySelectorAll('.aix-chart').length > 2);
    const from = await h.mark();
    await h.fill('#aix-name', '  ');
    await h.click('#aix-go');
    await bad('no name', /title/i);
    await h.fill('#aix-name', 'Board ' + ODD + ' $&');
    for (let k = 0; k < await h.count('.aix-chart'); k++) if (await h.eval(i => document.getElementById('aix-on-' + i).checked, k)) await h.tick('#aix-on-' + k, false);
    await h.click('#aix-go');
    await bad('no chart', /chart/i);
    h.equal('nothing was sent for these', (await h.since(from, /POST .*dashboard/)).length, 0);
    await h.tick('#aix-on-0', true);
    await h.tick('#aix-on-1', true);
    await h.fill('#aix-t-0', 'First ' + ODD);
    await h.select('#aix-v-0', 'table');
    h.allowFailure(/\/api\/ai\/messages\/\d+\/dashboard/, 400, 'POST');
    h.allowFailure(/\/api\/ai\/messages\/\d+\/dashboard/, 502, 'POST');
    // own range without its ends, then with the ends the wrong way round
    await h.select('#aix-range', 'custom');
    h.check('the two times appear', await h.count('#aix-from') === 1 && await h.count('#aix-to') === 1);
    await h.fill('#aix-pass', 'right-password');
    let r = await h.clickApi('#aix-go', /POST .*\/dashboard/);
    h.equal('a range without ends is refused', r.status, 400);
    await h.until(() => !document.getElementById('aix-go').disabled);
    for (const [id, day] of [['aix-from', '02'], ['aix-to', '01']]) {
      await h.page.focus('#' + id);
      await h.page.keyboard.type('03' + day + '2026');
      await h.page.keyboard.press('Tab');
      await h.page.keyboard.type('1000AM');
    }
    h.equal('typed', [await h.value('#aix-from'), await h.value('#aix-to')], ['2026-03-02T10:00', '2026-03-01T10:00']);
    r = await h.clickApi('#aix-go', /POST .*\/dashboard/);
    h.equal('the end before the start is refused', r.status, 400);
    h.equal('the times are sent as UTC', r.json.from + ' ' + r.json.to, '2026-03-02T10:00:00.000Z 2026-03-01T10:00:00.000Z');
    await h.select('#aix-range', '7d');
    h.equal('and go away again', await h.count('#aix-from'), 0);
    await h.until(() => !document.getElementById('aix-go').disabled);
    await h.fill('#aix-pass', 'wrong');
    r = await h.clickApi('#aix-go', /POST .*\/dashboard/);
    h.check('a wrong password is refused', r.status >= 400, r.status);
    await h.until(() => !document.getElementById('aix-go').disabled);
    await bad('the password', /\S/);
    h.equal('the form is kept', await h.value('#aix-t-0'), 'First ' + ODD);
    await h.fill('#aix-pass', 'right-password');
    await ctl({set: {dash: 'refuse'}});
    await h.clickApi('#aix-go', /POST .*\/dashboard/);
    await bad('the dashboard refuses', /no permission/);
    h.check('what the dashboard says is text', !/<b>/.test(await errText()), await errText());
    await ctl({set: {dash: 'no-pattern'}});
    await h.until(() => !document.getElementById('aix-go').disabled);
    await h.clickApi('#aix-go', /POST .*\/dashboard/);
    await bad('no index pattern', /\S/);
    await ctl({set: {dash: ''}, forget: true});
    await h.until(() => !document.getElementById('aix-go').disabled);
    await h.fill('#aix-url', 'http://');
    r = await h.clickApi('#aix-go', /POST .*\/dashboard/);
    h.check('an address that is none', r.status >= 400, r.status);
    await h.until(() => !document.getElementById('aix-go').disabled);
    await x();
    await closed();
  });

  await test('dashboard: created', async () => {
    await h.click(act('aiDashboardDialog'));
    await h.until(() => document.querySelectorAll('.aix-chart').length > 2);
    h.equal('the address of the last time is kept, the password not', [await h.value('#aix-url'), await h.value('#aix-pass')].join('|'), 'http://|');
    const url = (await h.eval(() => fetch('/api/ai/followup/defaults').then(r => r.json()))).url;
    await h.fill('#aix-url', url);
    await h.fill('#aix-user', 'admin');
    await h.fill('#aix-pass', 'right-password');
    await h.tick('#aix-tls', false);
    await h.fill('#aix-name', 'Board ' + ODD + ' $&');
    await h.fill('#aix-t-0', 'First ' + ODD);
    await h.select('#aix-v-0', 'table');
    await ctl({match: '^POST /api/ai/messages/\\d+/dashboard', delay: 0.6});
    const sent = h.clickApi('#aix-go', /POST .*\/dashboard/);
    await h.until(() => document.getElementById('aix-go') && document.getElementById('aix-go').disabled);
    const r = await sent;
    h.equal('sent', JSON.stringify([r.json.title, r.json.range, r.json.username, r.json.verify_tls, r.json.widgets[0].title, r.json.widgets[0].vis]),
      JSON.stringify(['Board ' + ODD + ' $&', '1d', 'admin', false, 'First ' + ODD, 'table']));
    await says(/Board <b>x<\/b>'"& \$&/, DLG + ' .pk-ok');
    const link = await h.eval(() => { const a = document.querySelector('#ai-export-content a'); return a && [a.href, a.target, a.rel].join(' '); });
    h.check('the link opens it in another tab', /\/app\/dashboards#\/view\/\S+ _blank noopener/.test(link || ''), link);
    h.equal('and is what a click follows', (await h.follow('#ai-export-content a')).join(' '), link);
    const seen = (await fake()).log.dash.filter(q => q.method === 'POST');
    h.check('the dashboard got it', JSON.stringify(seen).includes('First '), JSON.stringify(seen).slice(0, 300));
    await h.click({in: DLG, text: 'Close'});
    await closed();
    h.equal('the name and address are kept', await h.eval(async () => { document.querySelector('#ai-thread .ai-msg-bot [data-act="aiDashboardDialog"]').click(); return 1; }), 1);
    await h.until(() => document.getElementById('aix-tls'));
    h.equal('and the TLS choice', await h.eval(() => document.getElementById('aix-tls').checked), false);
    await h.tick('#aix-tls', true);
    await x();
    await closed();
    await refuse('GET /api/ai/messages/\\d+/charts', 500);
    await h.click(act('aiDashboardDialog'));
    await says(/Refused <b>x<\/b>/);
    await x();
    await closed();
  });

  /* ---- the report of a conversation ---- */

  const running = () => h.until(() => /Making the report/.test((document.getElementById('aix-btns') || {}).innerText || ''));

  // a report the model refuses is over before anyone sees it being made
  const started = async () => { for (let i = 0; i < 15 && !(await h.eval(() => /Making the report/.test((document.getElementById('aix-btns') || {}).innerText || ''))); i++) await wait(40); };

  await test('report: made, followed, opened and saved', async () => {
    await open('Failed logins from outside');
    await late('report', '/api/ai/conversations/\\d+/charts', '[data-act="aiSummaryDialog"]');
    await h.click('[data-act="aiSummaryDialog"]');
    await opened('Summary report');
    await h.until(() => document.querySelectorAll('.aix-chart').length > 1);
    h.equal('no chart types here', await h.count('.aix-chart select'), 0);
    const n = await h.count('.aix-chart');
    const name1 = await h.value('#aix-t-1');
    await h.tick('#aix-on-0', false);
    await h.fill('#aix-t-1', 'Mine ' + ODD);
    await h.fill('#aix-name', 'Report ' + ODD);
    const r = await h.clickApi('#aix-go', /POST .*\/summary/);
    h.equal('the ticked charts are sent', r.json.charts.length, n - 1);
    h.equal('only the title that was typed', JSON.stringify(Object.values(r.json.chart_titles)), JSON.stringify(['Mine ' + ODD]));
    h.equal('and the title of the report', r.json.title, 'Report ' + ODD);
    h.check('the default title was another', name1 !== 'Mine ' + ODD);
    await running();
    h.check('it says it goes on in the background', /You can close this window/.test(await h.text('#aix-btns')));
    // closed while it is made: no more questions to the server
    await x();
    await closed();
    await wait(600);
    const from = await h.mark();
    await wait(2600);
    h.equal('nothing is asked after the dialog is closed', (await h.since(from, /summary-jobs/)).length, 0);
    await h.click('[data-act="aiSummaryDialog"]');
    await says(/Report ready/);
    h.equal('the page opens in another tab', (await h.follow('#aix-btns a.btn-primary'))[1], '_blank');
    const html = await h.eval(() => fetch(document.querySelector('#aix-btns a.btn-primary').href).then(async a => [a.status, a.headers.get('content-disposition'), await a.text()]));
    h.check('the report has the title, as text', html[0] === 200 && html[2].includes('Report &lt;b&gt;x&lt;/b&gt;') && !html[2].includes('Report <b>'), html[2].slice(0, 200));
    h.check('and the typed chart title', html[2].includes('Mine &lt;b&gt;'));
    const file = await h.eval(() => fetch(document.querySelector('#aix-btns a[href*="?download=1"]').href).then(a => [a.status, a.headers.get('content-disposition')]));
    h.check('the other link gives a file', file[0] === 200 && /attachment; filename="[^<>"\/]+\.html"$/.test(file[1]), file);
    await h.click({in: '#aix-btns', text: 'Download'});
    await wait(300);
    h.check('the dialog stays', await shown());
    const again = await h.clickApi({in: '#aix-btns', text: 'Make another report'}, /POST .*\/summary/);
    h.equal('once more', again.status, 200);
    await says(/Report ready/);
    await h.click({in: '#aix-btns', text: 'Close'});
    await closed();
  });

  await test('report: what goes wrong', async () => {
    await h.click('[data-act="aiSummaryDialog"]');
    await says(/Report ready/);
    // the model gives no JSON: the report is there without its text
    await ctl({set: {llm: 'bad-summary'}});
    await h.click({in: '#aix-btns', text: 'Make another report'});
    await started();
    await says(/Report ready/);
    await bad('the missing text', /summary text is missing/);
    // the start is refused
    await ctl({set: {llm: ''}});
    await refuse('POST /api/ai/conversations/\\d+/summary', 500);
    await h.click('#aix-go');
    await bad('a refused start', /Refused <b>x<\/b>/);
    h.equal('and can be tried again', await h.eval(() => document.getElementById('aix-go').disabled), false);
    // the state cannot be read
    await refuse('GET /api/ai/summary-jobs/', 500);
    await h.click('#aix-go');
    await bad('a state that cannot be read', /Refused <b>x<\/b>/);
    await h.until(() => document.getElementById('aix-go') && !document.getElementById('aix-go').disabled);
    h.check('and can be tried again', true);
    // one is being made already: it is followed
    await wait(1500);
    h.allowFailure(/\/api\/ai\/conversations\/\d+\/summary/, 409, 'POST');
    const cid = (await fake()).conversations.act;
    await h.eval(c => fetch(`/api/ai/conversations/${c}/summary`, {method: 'POST', headers: {'Content-Type': 'application/json'}, body: '{"lang":"en"}'}), cid);
    const r = await h.clickApi('#aix-go', /POST .*\/summary/);
    h.equal('a second one at the same time', r.status, 409);
    await says(/Report ready/);
    // the job fails
    await ctl({match: '^GET /api/ai/summary-jobs/', status: 200, body: {done: true, error: 'LLM said ' + ODD, progress: 30}});
    await h.click('#aix-go');
    await bad('a report that failed', /could not be made: LLM said <b>x<\/b>/);
    h.equal('and can be made again', await h.count('#aix-go'), 1);
    await x();
    await closed();
    await refuse('GET /api/ai/conversations/\\d+/charts', 500);
    await h.click('[data-act="aiSummaryDialog"]');
    await says(/Refused <b>x<\/b>/);
    await x();
    await open('Nothing to act on');
    await h.click('[data-act="aiSummaryDialog"]');
    await says(/No query in this conversation can be a chart/);
    await h.click({in: '#aix-btns', text: 'Cancel'});
    await closed();
  });

  /* ---- a case from a conversation ---- */

  await test('a case', async () => {
    await open('Odd title');
    await h.click('[data-act="aiCaseDialog"]');
    await opened('Save as a case');
    h.check('the title is the one of the conversation', /^Odd title <b>/.test(await h.value('#aix-case-title')), await h.value('#aix-case-title'));
    await h.click({in: '#aix-btns', text: 'Cancel'});
    await closed();
    await open('Failed logins from outside');
    await h.click('[data-act="aiCaseDialog"]');
    h.equal('the severity starts in the middle', await h.value('#aix-case-sev'), 'medium');
    await h.fill('#aix-case-title', 'Case ' + ODD);
    await h.select('#aix-case-sev', 'critical');
    await refuse('POST /api/ai/conversations/\\d+/to-case', 500);
    await h.click('#aix-go');
    await bad('a refused case', /Refused <b>x<\/b>/);
    h.equal('the form is kept', await h.value('#aix-case-title') + await h.value('#aix-case-sev'), 'Case ' + ODD + 'critical');
    const r = await h.clickApi('#aix-go', /POST .*\/to-case/);
    h.equal('sent', JSON.stringify([r.json.title, r.json.severity]), JSON.stringify(['Case ' + ODD, 'critical']));
    await says(/Case #\d+ created/);
    const id = Number((await h.text(DLG)).match(/#(\d+)/)[1]);
    await h.click({in: DLG, text: 'Close'});
    await closed();
    await h.click('[data-act="aiCaseDialog"]');
    await h.click('#aix-go');
    await says(/Case #\d+ created/);
    await h.click({in: DLG, text: 'Open the case'});
    await h.until(() => document.getElementById('ai-export-modal').style.display === 'none');
    await h.until(n => (document.body.innerText || '').includes('#' + n), id + 1);
    h.check('the AI response tab shows the case', await h.eval(() => !document.getElementById('aichat-panel') || !document.getElementById('aichat-panel').offsetParent));
    await h.eval(() => { const m = document.querySelector('#modal.show .modal-close, #modal.show .close'); if (m) m.click(); });
    await h.tab('aichat');
  });

  /* ---- a false positive ---- */

  await test('false positive', async () => {
    await open('Failed logins from outside');
    await late('false positive', '/api/ai/messages/\\d+/false-positive', act('aiFalsePositiveDialog'));
    await h.click(act('aiFalsePositiveDialog'));
    await opened('Mark as a false positive');
    await h.until(() => document.getElementById('aix-fp-reason'));
    const before = await h.eval(() => fetch('/api/ai/known').then(r => r.json()).then(d => JSON.stringify(d).length));
    h.equal('the case with the address, ticked', await h.eval(() => [...document.querySelectorAll('.aix-fp-inc')].map(b => b.checked).join()), 'true');
    h.check('its title is text', /sshd:? brute force <b>x<\/b>/.test(await h.text('.aix-fp-list')), await h.text('.aix-fp-list'));
    h.check('no address is ticked by itself', !(await h.eval(() => document.querySelectorAll('.aix-fp-addr:checked').length)));
    h.equal('the reason names the talk', await h.value('#aix-fp-reason'), 'False positive per AI chat: Failed logins from outside');
    h.equal('30 days', await h.value('#aix-fp-days'), '30');
    h.equal('the days', await h.eval(() => [...document.getElementById('aix-fp-days').options].map(o => o.value).join()), '0,1,7,30,90,365');
    const from = await h.mark();
    await h.fill('#aix-fp-reason', '  ');
    await h.click('#aix-go');
    await bad('no reason', /reason/i);
    await h.fill('#aix-fp-reason', 'Scanner ' + ODD);
    await h.tick('.aix-fp-inc', false);
    await h.click('#aix-go');
    await bad('nothing ticked', /Tick at least one/);
    h.equal('nothing was sent', (await h.since(from, /POST .*false-positive/)).length, 0);
    const address = await h.eval(() => document.querySelector('.aix-fp-addr').parentElement.innerText.trim());
    await h.tick('.aix-fp-addr', true);
    await h.tick('.aix-fp-inc', true);
    await h.select('#aix-fp-days', '7');
    await refuse('POST /api/ai/messages/\\d+/false-positive', 500);
    await h.click('#aix-go');
    await bad('refused', /Refused <b>x<\/b>/);
    h.equal('the form is kept', JSON.stringify(await h.eval(() => [document.querySelector('.aix-fp-addr').checked, document.getElementById('aix-fp-reason').value, document.getElementById('aix-fp-days').value])),
      JSON.stringify([true, 'Scanner ' + ODD, '7']));
    const r = await h.clickApi('#aix-go', /POST .*false-positive/);
    h.equal('sent', JSON.stringify([r.json.cases.length, r.json.addresses, r.json.days, r.json.reason]), JSON.stringify([1, [address], 7, 'Scanner ' + ODD]));
    await says(/Added [1-9]\d* known benign rule\(s\), closed 1 case\(s\)/);
    const after = await h.eval(() => fetch('/api/ai/known').then(r => r.json()).then(d => JSON.stringify(d)));
    h.check('the rules are there', after.length > before && after.includes('Scanner <b>x</b>') && after.includes(address), after.slice(0, 300));
    await h.click({in: DLG, text: 'Close'});
    await closed();
    // the case is closed now: it is not offered again
    await h.click(act('aiFalsePositiveDialog'));
    await h.until(() => document.getElementById('aix-fp-reason'));
    h.equal('the closed case is not offered', await h.count('.aix-fp-inc'), 0);
    await h.tick('.aix-fp-addr', true);
    await h.click('#aix-go');
    await says(/Added [1-9]\d* known benign rule\(s\), closed 0 case\(s\)/);
    await h.click({in: DLG, text: 'Open AI response'});
    await closed();
    await h.until(() => (document.body.innerText || '').includes('Scanner <b>x</b>')).catch(() => {});
    h.check('the AI response tab is shown', await h.eval(() => !document.getElementById('ai-thread') || !document.getElementById('ai-thread').offsetParent));
    await h.tab('aichat');
    await open('Nothing to act on');
    await h.click(act('aiFalsePositiveDialog'));
    await h.until(() => document.querySelector('#ai-export-content .aix-help'));
    h.equal('an answer without addresses has nothing to mark', await h.count('#aix-go') + '|' + /No |nothing|not /i.test(await h.text('#ai-export-content')), '0|true');
    await h.click({in: DLG, text: 'Close'});
    await refuse('GET /api/ai/messages/\\d+/false-positive', 500);
    await h.click(act('aiFalsePositiveDialog'));
    await says(/Refused <b>x<\/b>/);
    await x();
    await closed();
  });

  /* ---- an alert (monitor) of a search ---- */

  const ready = () => h.until(() => document.getElementById('aix-go') && !document.getElementById('aix-go').disabled);

  await test('alert: the form and its words', async () => {
    await open('Failed logins from outside');
    await late('alert', '/api/ai/messages/\\d+/alert', act('aiAlertDialog'));
    await h.click(act('aiAlertDialog'));
    await opened('Make an alert from a search');
    await h.until(() => document.getElementById('aix-al-q'));
    const words = () => h.text('#aix-al-preview');
    h.check('the sentence', /Every 5 minutes, count the alerts of the last 5 minutes/.test(await words()) && />\s*20/.test(await words()), await words());
    const last = await h.eval(() => { const o = document.getElementById('aix-al-q').options; return o[o.length - 1].value; });
    h.equal('a short search needs no second line', await h.count('#aix-al-qtext'), 0);
    await h.select('#aix-al-q', last);
    h.check('a long search is written out', (await h.count('#aix-al-qtext')) === 1 && /nobody-of-them/.test(await h.text('#aix-al-qtext')), await h.text('#aix-al-qtext'));
    await h.fill('#aix-al-th', '3');
    await h.fill('#aix-al-win', '15');
    await h.fill('#aix-al-every', '10');
    await h.select('#aix-al-op', '>=');
    h.check('the sentence follows', /Every 10 minutes.*last 15 minutes/.test(await words()) && /(>=|≥)\s*3/.test(await words()), await words());
    await h.fill('#aix-al-th', '');
    h.check('an empty number', /\?/.test(await words()), await words());
    await h.select('#aix-al-q', '0');
    const group = await h.eval(() => (document.getElementById('aix-al-group').options[1] || {}).value);
    await h.select('#aix-al-group', group);
    h.check('the group is named', (await words()).includes(group), await words());
    await h.fill('#aix-al-title', 'Too many ' + ODD);
    await h.press('Escape');
    await closed();
    await h.click(act('aiAlertDialog'));
    await h.until(() => document.getElementById('aix-al-q'));
    h.equal('it starts again', await h.value('#aix-al-title'), 'Failed logins from outside');
    await h.click({in: '#aix-btns', text: 'Cancel'});
    await closed();
  });

  await test('alert: channels, refusals, created', async () => {
    h.allowFailure(/\/api\/ai\/messages\/\d+\/alert/, 400, 'POST');
    h.allowFailure(/\/api\/ai\/messages\/\d+\/alert/, 502, 'POST');
    h.allowFailure(/\/api\/ai\/followup\/notifications/, 502, 'POST');
    await h.click(act('aiAlertDialog'));
    await h.until(() => document.getElementById('aix-al-q'));
    const url = await h.value('#aix-url');
    await h.fill('#aix-user', 'admin');
    await h.fill('#aix-pass', 'wrong');
    await h.click({in: '#aix-al-notes', text: 'Load notification channels'});
    await bad('a wrong password', /\S/);
    h.equal('the button stays', await h.count('#aix-al-notes button'), 1);
    await h.fill('#aix-pass', 'right-password');
    await h.click({in: '#aix-al-notes', text: 'Load notification channels'});
    await h.until(() => document.querySelectorAll('.aix-al-note').length === 2);
    h.check('the message is gone', !(await h.count('#aix-msg')));
    h.check('the names are text', /SOC room <b>x<\/b>/.test(await h.text('#aix-al-notes')), await h.text('#aix-al-notes'));
    await h.tick({in: '#aix-al-notes', text: 'Pager'}, true).catch(async () => h.tick('.aix-al-note', true));
    await h.fill('#aix-al-title', ' ');
    await h.click('#aix-go');
    await bad('no title', /title/i);
    await h.fill('#aix-al-title', 'Too many ' + ODD + ' $&');
    for (const [id, v, re] of [['th', '', /whole number/], ['th', '-1', /threshold/i], ['win', '0', /time range|window|minutes/i], ['every', '99999', /minutes|interval|every/i]]) {
      const old = await h.value('#aix-al-' + id);
      await h.fill('#aix-al-' + id, v);
      const r = await h.clickApi('#aix-go', /POST .*\/alert/);
      h.equal(`${id} "${v}" is refused`, r.status, 400);
      await bad(`${id} "${v}"`, re);
      await ready();
      await h.fill('#aix-al-' + id, id === 'th' ? '20' : old);
    }
    await ctl({set: {monitor: 'refuse'}});
    let r = await h.clickApi('#aix-go', /POST .*\/alert/);
    h.check('the indexer refuses', r.status >= 400, r.status);
    await bad('what it says', /\S/);
    h.check('as text', !/<b>/.test(await errText()));
    await ready();
    await ctl({set: {monitor: ''}});
    const group = await h.eval(() => document.getElementById('aix-al-group').options[1].value);
    await h.select('#aix-al-group', group);
    await h.select('#aix-al-op', '>=');
    r = await h.clickApi('#aix-go', /POST .*\/alert/);
    h.equal('sent', JSON.stringify([r.json.title, r.json.op, r.json.threshold, r.json.window_min, r.json.every_min, r.json.group_by, r.json.notifications.length, r.json.enable, r.json.url]),
      JSON.stringify(['Too many ' + ODD + ' $&', '>=', 20, 5, 5, group, 1, true, url]));
    await says(/Monitor "Too many <b>x<\/b>'"& \$&" created in the indexer and turned on/);
    const made = (await fake()).log.monitor;
    h.check('the indexer got the monitor', /"groups":\{"composite"/.test(JSON.stringify(made)) && (h.major === 5 || JSON.stringify(made).includes(group)), JSON.stringify(made).slice(-900));
    const link = await h.eval(() => { const a = document.querySelector('#ai-export-content a'); return a ? a.href + ' ' + a.target : ''; });
    h.check('a link to it', /mon-1/.test(link) && /_blank/.test(link), link);
    h.equal('a click follows it', (await h.follow('#ai-export-content a')).slice(0, 2).join(' '), link);
    await h.click({in: DLG, text: 'Close'});
    await closed();
    // turned off, for all alerts, no channels
    await h.click(act('aiAlertDialog'));
    await h.until(() => document.getElementById('aix-al-q'));
    await h.fill('#aix-pass', 'right-password');
    await h.tick('#aix-al-on', false);
    r = await h.clickApi('#aix-go', /POST .*\/alert/);
    h.equal('off', r.json.enable + '|' + r.json.notifications.length + '|' + r.json.group_by, 'false|0|');
    await says(/turned off/);
    await x();
    await ctl({match: '^POST /api/ai/followup/notifications', status: 200, body: {notifications: []}});
    await h.click(act('aiAlertDialog'));
    await h.until(() => document.getElementById('aix-al-q'));
    await h.click({in: '#aix-al-notes', text: 'Load notification channels'});
    await h.until(() => !document.querySelector('#aix-al-notes button'));
    h.check('no channels are said to be none', /no /i.test(await h.text('#aix-al-notes')), await h.text('#aix-al-notes'));
    await x();
    await refuse('GET /api/ai/messages/\\d+/alert', 500);
    await h.click(act('aiAlertDialog'));
    await says(/Refused <b>x<\/b>/);
    await h.click({in: DLG, text: 'Cancel'});
    await closed();
    await open('Nothing to act on');
    h.equal('an answer without a search has no alert button', await h.count(act('aiAlertDialog')), 0);
    // a search that cannot be watched
    await open('Failed logins from outside');
    await ctl({match: '^GET /api/ai/messages/\\d+/alert', status: 200, body: {queries: []}});
    await h.click(act('aiAlertDialog'));
    await h.until(() => document.querySelector('#ai-export-content .aix-help'));
    h.equal('no search to watch: nothing to create', await h.count('#aix-go'), 0);
    await x();
    await closed();
  });

  /* ---- a scheduled question ---- */

  const sched = '[data-act="aiScheduleDialog"]:not([data-arg])';
  const row = name => ({in: '.aix-sched-list', text: name});
  const list = () => h.eval(() => [...document.querySelectorAll('.aix-sched-list tbody tr')].map(r => r.innerText.replace(/\s+/g, ' ')));

  await test('schedules', async () => {
    await open('Failed logins from outside');
    await late('schedule', '/api/ai/schedules', sched);
    await h.click(sched);
    await opened('Scheduled questions');
    await h.until(() => document.getElementById('aix-sc-name'));
    h.equal('the question of the talk', await h.value('#aix-sc-q'), 'Who failed to log in most?');
    h.equal('no list yet', await h.count('.aix-sched-list'), 0);
    h.equal('the cron text is fixed for a preset', await h.eval(() => document.getElementById('aix-sc-cron').disabled), true);
    await h.select('#aix-sc-when', '0 8 1 * *');
    h.equal('and follows it', await h.value('#aix-sc-cron'), '0 8 1 * *');
    const from = await h.mark();
    await h.fill('#aix-sc-name', '  ');
    await h.click('#aix-go');
    await bad('no name', /name/i);
    await h.fill('#aix-sc-name', 'Daily ' + ODD + ' $&');
    await h.fill('#aix-sc-q', ' ');
    await h.click('#aix-go');
    await bad('no question', /question/i);
    h.equal('nothing was sent', (await h.since(from, /POST .*schedules/)).length, 0);
    await h.fill('#aix-sc-q', 'E2E what happened ' + ODD);
    h.allowFailure(/\/api\/ai\/schedules$/, 400, 'POST');
    await h.select('#aix-sc-when', 'custom');
    await h.fill('#aix-sc-cron', 'every day');
    let r = await h.clickApi('#aix-go', /POST .*schedules/);
    h.equal('a wrong cron', r.status, 400);
    await bad('a wrong cron is said', /cron|schedule|fields/i);
    await ready();
    await h.fill('#aix-sc-cron', '5 4 * * *');
    await h.fill('#aix-sc-to', 'nobody');
    r = await h.clickApi('#aix-go', /POST .*schedules/);
    h.equal('a wrong address', r.status, 400);
    await bad('a wrong address is said', /e-?mail/i);
    await ready();
    h.equal('the form is kept', await h.value('#aix-sc-cron') + await h.value('#aix-sc-to'), '5 4 * * *nobody');
    await h.fill('#aix-sc-to', '');
    await h.tick('#aix-sc-notify', true);
    r = await h.clickApi('#aix-go', /POST .*schedules/);
    h.equal('sent', JSON.stringify([r.json.name, r.json.question, r.json.cron, r.json.recipients, r.json.notify, r.json.enabled, 'id' in r.json]),
      JSON.stringify(['Daily ' + ODD + ' $&', 'E2E what happened ' + ODD, '5 4 * * *', '', true, true, false]));
    await says(/Saved "Daily <b>x<\/b>'"& \$&"/, '#aix-msg.pk-ok');
    h.check('it is in the list, as text', (await list()).join().includes('Daily <b>x</b>\'"& $&'), await list());
    h.equal('the form is for a new one', await h.value('#aix-sc-name'), 'Failed logins from outside');

    // changed
    await h.click('.aix-sched-list [data-act="aiScheduleDialog"]');
    await h.until(() => document.getElementById('aix-sc-name') && /^Daily/.test(document.getElementById('aix-sc-name').value));
    h.check('the head says it is a change', /Change the scheduled question/.test(await h.text(DLG)));
    h.equal('its values', JSON.stringify([await h.value('#aix-sc-q'), await h.value('#aix-sc-when'), await h.value('#aix-sc-cron'), await h.eval(() => document.getElementById('aix-sc-notify').checked)]),
      JSON.stringify(['E2E what happened ' + ODD, 'custom', '5 4 * * *', true]));
    await h.tick('#aix-sc-on', false);
    await h.fill('#aix-sc-name', 'Daily two');
    await h.select('#aix-sc-when', '0 8 * * 1-5');
    await refuse('POST /api/ai/schedules', 500);
    await h.click('#aix-go');
    await bad('refused', /Refused <b>x<\/b>/);
    await ready();
    r = await h.clickApi('#aix-go', /POST .*schedules/);
    h.check('the same one is sent', r.json.id > 0 && r.json.enabled === false && r.json.cron === '0 8 * * 1-5', r.json);
    await says(/Saved "Daily two"/);
    h.equal('still one, off', (await list()).length + '|' + /off/i.test((await list())[0]), '1|true');

    // run now
    await refuse('POST /api/ai/schedules/\\d+/run', 409);
    await h.click('.aix-sched-list [data-act="aiScheduleRun"]');
    await bad('a refused run', /Refused <b>x<\/b>/);
    await h.click('.aix-sched-list [data-act="aiScheduleRun"]');
    await says(/Started/, '#aix-msg.pk-ok');
    await h.click({in: '#aix-btns', text: 'Close'});
    await closed();
    await h.eval(() => new Promise(r => setTimeout(r, 2500)));
    await h.click(sched);
    await h.until(() => document.querySelector('.aix-sched-list .sec-tag'));
    h.check('the last run is in the list', !/—/.test((await list())[0]), await list());

    // deleted
    await h.click('.aix-sched-list [data-act="aiScheduleDelete"]');
    await h.confirm(false);
    h.equal('kept on Cancel', await h.eval(() => fetch('/api/ai/schedules').then(r => r.json()).then(d => d.schedules.length)), 1);
    if (!(await shown())) await h.click(sched);
    await h.until(() => document.querySelector('.aix-sched-list'));
    await refuse('DELETE /api/ai/schedules/\\d+', 500);
    await h.click('.aix-sched-list [data-act="aiScheduleDelete"]');
    await h.confirm(true);
    await bad('a refused delete is said', /Refused <b>x<\/b>/);
    h.equal('and it is still there', (await list()).length, 1);
    await h.click('.aix-sched-list [data-act="aiScheduleDelete"]');
    await h.confirm(true);
    await h.until(() => document.getElementById('aix-sc-name') && !document.querySelector('.aix-sched-list'));
    h.check('gone', true);
    await x();
    await closed();
    await refuse('GET /api/ai/schedules', 500);
    await h.click(sched);
    await says(/Refused <b>x<\/b>/);
    await x();
    await closed();
  });

  /* ---- the row under "More" ---- */

  // opens the row if it is closed, then one of its dialogs
  const more = async name => {
    if (!(await h.count('.ai-more-acts'))) await h.click('.ai-more-btn');
    await h.click(`.ai-more-acts [data-act="${name}"]`);
  };
  // the opener in the row, for late(): the row stays open under a dialog
  const inMore = name => `.ai-more-acts [data-act="${name}"]`;

  await test('more: the row opens and closes', async () => {
    await open('Failed logins from outside');
    h.equal('closed at first', await h.count('.ai-more-acts') + '|' + await h.eval(() => document.querySelector('.ai-more-btn').getAttribute('aria-expanded')), '0|false');
    await h.click('.ai-more-btn');
    h.equal('four more', await h.count('.ai-more-acts button'), 4);
    h.equal('said to be open', await h.eval(() => document.querySelector('.ai-more-btn').getAttribute('aria-expanded')), 'true');
    await h.click('.ai-more-btn');
    h.equal('closed again', await h.count('.ai-more-acts'), 0);
    // with several answers only one row is open
    await open('Compressed talk');
    const btns = await h.count('.ai-more-btn');
    if (btns > 1) {
      await h.click({sel: '.ai-more-btn', nth: 0});
      await h.click({sel: '.ai-more-btn', nth: 1});
      h.equal('one row at a time', await h.count('.ai-more-acts') + '|' + await h.eval(() => document.querySelectorAll('.ai-more-btn[aria-expanded="true"]').length), '1|1');
      await h.click({sel: '.ai-more-btn', nth: 1});
    }
    h.check('there were two answers', btns > 1, btns);
  });

  await test('block list', async () => {
    await open('Failed logins from outside');
    await h.click('.ai-more-btn');
    await late('block list', '/api/ai/messages/\\d+/blocklist', inMore('aiBlocklistDialog'));
    await more('aiBlocklistDialog');
    await opened('Export a block list');
    await h.until(() => document.querySelectorAll('.aif-bl').length);
    const items = await h.text('.aix-fp-list');
    h.check('outside addresses and domains only', items.includes('8.8.4.4') && items.includes('bad.example.net') && !/10\.0\.5\.21|198\.51\.100\.7/.test(items), items);
    h.check('a field name is not a domain', !items.includes('agent.name'), items);
    h.check('what is left out is said', (await h.text('#ai-export-content')).includes('10.0.5.21'), await h.text('#ai-export-content'));
    h.allowFailure(/\/api\/ai\/messages\/\d+\/blocklist/, 400, 'POST');
    for (const k of await h.eval(() => [...document.querySelectorAll('.aif-bl:checked')].map(b => b.dataset.k))) await h.tick(`.aif-bl[data-k="${k}"]`, false);
    await h.click('#aix-go');
    await bad('nothing ticked', /Pick at least one/);
    await ready();
    const k = await h.eval(() => [...document.querySelectorAll('.aif-bl')].find(b => b.parentElement.innerText.includes('8.8.4.4')).dataset.k);
    await h.tick(`.aif-bl[data-k="${k}"]`, true);
    const formats = await h.eval(() => [...document.getElementById('aif-bl-fmt').options].map(o => o.value));
    h.equal('the formats', formats.join(), 'fortigate,pfsense,plain,csv');
    await h.fill('#aif-bl-name', 'List ' + ODD);
    h.equal('an odd name is refused', (await h.clickApi('#aix-go', /POST .*\/blocklist/)).status, 400);
    await bad('an odd name', /letters, digits/);
    await ready();
    for (const f of formats) {
      await h.select('#aif-bl-fmt', f, {again: true});
      await h.fill('#aif-bl-name', 'list-' + f);
      const n = (await h.downloads()).length;
      const r = await h.clickApi('#aix-go', /POST .*\/blocklist/);
      h.equal(f + ': sent', JSON.stringify([r.json.values, r.json.format, r.json.name]), JSON.stringify([['8.8.4.4'], f, 'list-' + f]));
      await says(/Saved \S+ with 1 entr/, '#aix-msg.pk-ok');
      await wait(200);
      const got = (await h.downloads())[n];
      h.check(f + ': the file has the address', got && got.text.includes('8.8.4.4'), got);
      h.check(f + ': a plain file name', got && /^[\w.-]+$/.test(got.name), got && got.name);
    }
    // the domains too: a format for addresses leaves them out and says so
    for (const b of await h.eval(() => [...document.querySelectorAll('.aif-bl:not(:checked)')].map(b => b.dataset.k))) await h.tick(`.aif-bl[data-k="${b}"]`, true);
    await h.click('#aix-go');
    await says(/Saved \S+ with/, '#aix-msg.pk-ok');
    await refuse('POST /api/ai/messages/\\d+/blocklist', 500);
    await h.click('#aix-go');
    await bad('refused', /Refused <b>x<\/b>/);
    await ready();
    await h.click({in: DLG, text: 'Cancel'});
    await closed();
    await refuse('GET /api/ai/messages/\\d+/blocklist', 500);
    await more('aiBlocklistDialog');
    await says(/Refused <b>x<\/b>/);
    await h.click({in: DLG, text: 'Close'});
    await closed();
    await open('Nothing to act on');
    await more('aiBlocklistDialog');
    await says(/names no outside address/);
    await h.press('Escape');
    await closed();
  });

  await test('saved search', async () => {
    await open('Failed logins from outside');
    await h.click('.ai-more-btn');
    await late('saved search', '/api/ai/messages/\\d+/saved-search', inMore('aiSavedSearchDialog'));
    await more('aiSavedSearchDialog');
    await opened('Save as a search in Wazuh Dashboard');
    await h.until(() => document.getElementById('aif-ss-q'));
    const last = await h.eval(() => { const o = document.getElementById('aif-ss-q').options; return o[o.length - 1].value; });
    await h.select('#aif-ss-q', last);
    h.check('a long search is written out', /nobody-of-them/.test(await h.text('#aif-ss-qtext')), await h.text('#aif-ss-qtext'));
    h.check('the ranges', /^8h,1d,7d,30d/.test(await h.eval(() => [...document.getElementById('aif-ss-range').options].map(o => o.value).join())));
    await h.select('#aif-ss-range', '7d');
    await h.fill('#aif-ss-title', ' ');
    await h.click('#aix-go');
    await bad('no title', /title/i);
    await h.fill('#aif-ss-title', 'Search ' + ODD + ' $&');
    await h.fill('#aix-user', 'admin');
    await h.fill('#aix-pass', 'wrong');
    h.allowFailure(/\/api\/ai\/messages\/\d+\/saved-search/, 400, 'POST');
    let r = await h.clickApi('#aix-go', /POST .*\/saved-search/);
    h.check('a wrong password is refused', r.status >= 400, r.status);
    await bad('and said', /\S/);
    await ready();
    h.equal('the form is kept', await h.value('#aif-ss-title') + await h.value('#aif-ss-range'), 'Search ' + ODD + ' $&7d');
    await h.fill('#aix-pass', 'right-password');
    r = await h.clickApi('#aix-go', /POST .*\/saved-search/);
    h.equal('sent', JSON.stringify([r.json.title, r.json.range, r.json.username, typeof r.json.k]), JSON.stringify(['Search ' + ODD + ' $&', '7d', 'admin', 'number']));
    await says(/"Search <b>x<\/b>'"& \$&" is now a saved search in Wazuh Dashboard/);
    const link = await h.eval(() => { const a = document.querySelector('#ai-export-content a'); return a ? a.href + ' ' + a.target : ''; });
    h.check('a link to it', /\/app\/.* _blank/.test(link), link);
    h.equal('a click follows it', (await h.follow('#ai-export-content a')).slice(0, 2).join(' '), link);
    await h.click({in: DLG, text: 'Close'});
    await closed();
    await more('aiSavedSearchDialog');
    await h.until(() => document.getElementById('aif-ss-q'));
    await h.click({in: DLG, text: 'Cancel'});
    await closed();
    await open('Nothing to act on');
    await more('aiSavedSearchDialog');
    await says(/no search that could be saved/);
    await x();
    await closed();
  });

  await test('compare with an earlier period', async () => {
    await open('Failed logins from outside');
    await h.click('.ai-more-btn');
    await late('compare', '/api/ai/messages/\\d+/compare', inMore('aiCompareDialog'));
    await more('aiCompareDialog');
    await opened('Compare with an earlier period');
    await h.until(() => document.getElementById('aif-cmp-s'));
    h.equal('a week by default', await h.value('#aif-cmp-d'), '7');
    const n = await h.eval(() => document.getElementById('aif-cmp-s').options.length);
    for (let k = 0; k < n; k++) {
      await h.select('#aif-cmp-s', String(k), {again: true});
      await h.select('#aif-cmp-d', ['1', '7', '28'][k % 3], {again: true});
      const r = await h.clickApi('#aix-go', /GET .*\/compare\/.+days=/);
      h.equal(`search ${k}: the days`, new RegExp('days=' + ['1', '7', '28'][k % 3] + '$').test(r.path), true);
      if (r.status === 200) {
        await h.until(() => document.querySelector('.aif-cmp-total'));
        h.check(`search ${k}: a total of both`, /\d/.test(await h.text('.aif-cmp-total')), await h.text('.aif-cmp-total'));
      } else await bad(`search ${k}`, /\S/);
      h.check(`search ${k}: names are text`, !(await h.count('#aif-cmp-res .aif-cmp-key b')));
      await ready();
    }
    // a slow comparison: the dialog is closed meanwhile
    await ctl({match: '^GET /api/ai/messages/\\d+/compare/', delay: 1});
    await h.click('#aix-go');
    await h.until(() => document.querySelector('#aif-cmp-res .spinner-text'));
    h.equal('no second one meanwhile', await h.eval(() => document.getElementById('aix-go').disabled), true);
    await x();
    await wait(1300);
    h.check('and stays closed', !(await shown()));
    await more('aiCompareDialog');
    await h.until(() => document.getElementById('aif-cmp-s'));
    await refuse('GET /api/ai/messages/\\d+/compare/', 500);
    await h.click('#aix-go');
    await bad('refused', /Refused <b>x<\/b>/);
    h.equal('nothing under it', await h.eval(() => document.getElementById('aif-cmp-res').innerHTML), '');
    await ready();
    // what a comparison can say
    const side = {from: '2026-12-20T00:00:00Z', to: '2026-12-21T00:00:00Z'};
    await ctl({match: '^GET /api/ai/messages/\\d+/compare/', status: 200, body: {query: 'q ' + ODD, fields: ['agent.name'], metric: 'avg:x', now: 1234.567, before: 0, pct: null,
      range: side, before_range: side, before_empty: true, more: 3, rows_error: 'Rows ' + ODD,
      rows: [{key: ['web ' + ODD], now: 5, before: null, pct: null, state: 'new'}, {key: ['db'], now: null, before: 2, pct: -100, state: 'gone'},
        {key: ['fs'], now: 11, before: 10, pct: 9.96, state: 'both'}, {key: ['px'], now: null, before: 4, pct: null, state: 'not_listed'}]}});
    await h.click('#aix-go');
    await h.until(() => document.querySelector('.aif-cmp-total'));
    const all = await h.text('#aif-cmp-res');
    h.check('numbers', /1,234\.57/.test(all) && /\+10%/.test(all) && /-100%/.test(all) && /—/.test(all), all);
    h.check('names and errors are text', /web <b>x<\/b>/.test(all) && /Rows <b>x<\/b>/.test(all) && /q <b>x<\/b>/.test(all), all);
    await h.click({in: DLG, text: 'Close'});
    await closed();
    await open('Nothing to act on');
    await more('aiCompareDialog');
    await says(/no search that could be compared/);
    await x();
    await closed();
  });

  await test('send to colleagues', async () => {
    await ctl({set: {channels: true}});
    await open('Failed logins from outside');
    await h.click('.ai-more-btn');
    await late('share', '/api/ai/messages/\\d+/share', inMore('aiShareDialog'));
    await more('aiShareDialog');
    await opened('Send to colleagues');
    await h.until(() => document.querySelectorAll('.aif-sh').length);
    h.equal('the channels that are on', await h.eval(() => [...document.querySelectorAll('.aif-sh')].map(b => b.value + b.checked).join()), 'slackfalse,mattermostfalse');
    h.check('what will be sent is shown', /Failed logins from outside/.test(await h.text('.aif-sh-pre')), await h.text('.aif-sh-pre'));
    h.allowFailure(/\/api\/ai\/messages\/\d+\/share/, 400, 'POST');
    await h.click('#aix-go');
    await bad('no channel', /Pick at least one channel/);
    await ready();
    await h.fill('#aif-sh-note', 'Look ' + ODD);
    await h.tick('.aif-sh[value="mattermost"]', true);
    await h.tick('.aif-sh[value="slack"]', true);
    const r = await h.clickApi('#aix-go', /POST .*\/share/);
    h.equal('sent', JSON.stringify([r.json.channels, r.json.note, r.json.lang]), JSON.stringify([['slack', 'mattermost'], 'Look ' + ODD, 'en']));
    await bad('one went, one did not', /Sent through Mattermost[\s\S]*Slack: .*HTTP 500/);
    h.equal('only the failed one is still ticked', await h.eval(() => [...document.querySelectorAll('.aif-sh:checked')].map(b => b.value).join()), 'slack');
    const hook = JSON.stringify((await fake()).log.webhook);
    h.check('the channel got the note', hook.includes('Look <b>x</b>') || hook.includes('Look '), hook.slice(0, 400));
    await ready();
    await refuse('POST /api/ai/messages/\\d+/share', 500);
    await h.click('#aix-go');
    await bad('refused', /Refused <b>x<\/b>/);
    h.equal('the note is kept', await h.value('#aif-sh-note'), 'Look ' + ODD);
    await ready();
    await h.tick('.aif-sh[value="slack"]', false);
    await h.tick('.aif-sh[value="mattermost"]', true);
    await h.click('#aix-go');
    await says(/Sent through Mattermost/, DLG + ' .pk-ok');
    await h.click({in: DLG, text: 'Close'});
    await closed();
    await ctl({settings: {notify: {language: 'en', channels: {}}}});
    await more('aiShareDialog');
    await says(/No notification channel is turned on/);
    await x();
    await ctl({settings: {}});
    await refuse('GET /api/ai/messages/\\d+/share', 500);
    await more('aiShareDialog');
    await says(/Refused <b>x<\/b>/);
    await h.click({in: DLG, text: 'Close'});
    await closed();
    await more('aiShareDialog');
    await h.until(() => document.querySelectorAll('.aif-sh').length);
    await h.click({in: DLG, text: 'Cancel'});
    await closed();
  });

  /* ---- the handover of a shift ---- */

  await test('handover', async () => {
    await late('handover', '/api/ai/handover', '#ai-side-ho');
    await h.click('#ai-side-ho');
    await opened('Shift handover');
    await h.until(() => document.querySelectorAll('.aif-ho').length);
    h.check('titles are text', !(await h.count('.aif-ho-title b')) && /Odd title <b>/.test(await h.text('.aif-ho-list')), await h.text('.aif-ho-list'));
    h.check('the one without an answer is marked', /not answered|unanswered|without/i.test(await h.text('.aif-ho-list')));
    const other = await h.eval(() => [...document.getElementById('aif-ho-h').options].map(o => o.value).find(v => v !== document.getElementById('aif-ho-h').value));
    const from = await h.mark();
    await h.select('#aif-ho-h', other);
    const q = await h.api(/GET .*handover\?hours=/, from);
    h.check('another period is read', q.path.endsWith('hours=' + other), q.path);
    await h.until(v => document.getElementById('aif-ho-h') && document.getElementById('aif-ho-h').value === v, other);
    h.equal('and kept in the picker', await h.value('#aif-ho-h'), other);
    const boxes = await h.eval(() => [...document.querySelectorAll('.aif-ho')].map(b => b.value));
    for (const v of boxes) if (await h.eval(i => document.querySelector(`.aif-ho[value="${i}"]`).checked, v)) await h.tick(`.aif-ho[value="${v}"]`, false);
    h.allowFailure(/\/api\/ai\/handover$/, 400, 'POST');
    let r = await h.clickApi('#aix-go', /POST .*\/handover/);
    h.equal('none ticked is refused', r.status, 400);
    await bad('and said', /\S/);
    await ready();
    const act1 = String((await fake()).conversations.act);
    await h.tick(`.aif-ho[value="${act1}"]`, true);
    await refuse('POST /api/ai/handover', 500);
    await h.click('#aix-go');
    await bad('refused', /Refused <b>x<\/b>/);
    await ready();
    r = await h.clickApi('#aix-go', /POST .*\/handover/);
    h.equal('sent', JSON.stringify([r.json.ids, r.json.hours, r.json.lang]), JSON.stringify([[act1], Number(other), 'en']));
    await says(/Writing the handover/);
    // closed while it is written, opened again: the same one; then it opens by itself
    await h.click({in: DLG, text: 'Close'});
    await closed();
    await h.click('#ai-side-ho');
    await h.until(() => !document.querySelector('#ai-export-content .aif-ho-list') && /Writing the handover/.test(document.getElementById('ai-export-content').innerText)
      || document.getElementById('ai-export-modal').style.display === 'none').catch(() => {});
    await h.until(() => document.getElementById('ai-export-modal').style.display === 'none');
    await h.until(() => /handover/i.test((document.querySelector('.ai-conv-head, #ai-head') || document.body).innerText));
    h.check('the handover is a conversation', true);
  });

  await test('handover: closed, lost and failed', async () => {
    const start = async () => {
      await h.click('#ai-side-ho');
      await h.until(() => document.querySelectorAll('.aif-ho').length);
      const id = String((await fake()).conversations.act);
      if (!(await h.eval(i => document.querySelector(`.aif-ho[value="${i}"]`).checked, id))) await h.tick(`.aif-ho[value="${id}"]`, true);
      const r = await h.clickApi('#aix-go', /POST .*\/handover/);
      h.equal('started', r.status, 200);
    };
    // one question about it gets no answer: it is asked again, not given up
    await refuse('GET /api/ai/handover/', 500);
    await start();
    await wait(2500);
    h.check('one lost answer does not end it', /Writing the handover/.test(await h.text('#ai-export-content')), await h.text('#ai-export-content'));
    await h.until(() => document.getElementById('ai-export-modal').style.display === 'none');
    // it fails while the dialog is closed: said in a message
    await ctl({match: '^GET /api/ai/handover/', status: 200, body: {done: true, error: 'LLM said ' + ODD, conversation_id: null, seconds: 3}});
    await start();
    await x();
    await closed();
    await h.toast(/Shift handover.*LLM said <b>x<\/b>/);
    h.check('a failed handover is said after the dialog is closed', true);
    // and in the dialog when that is open
    await ctl({match: '^GET /api/ai/handover/', status: 200, body: {done: true, error: 'LLM said ' + ODD, conversation_id: null, seconds: 3}});
    await wait(1500);
    await start();
    await bad('a failed handover in the dialog', /LLM said <b>x<\/b>/).catch(async () => says(/LLM said <b>x<\/b>/));
    await h.click({in: DLG, text: 'Close'});
    await closed();
    await ctl({match: '^GET /api/ai/handover\\?', status: 200, body: {hours: 8, choices: [8, 12, 24], conversations: []}});
    await h.click('#ai-side-ho');
    await says(/You have no conversations in this period/);
    h.equal('nothing to write', await h.count('#aix-go'), 0);
    await h.click({in: DLG, text: 'Cancel'});
    await closed();
    await refuse('GET /api/ai/handover', 500);
    await h.click('#ai-side-ho');
    await says(/Refused <b>x<\/b>/);
    await h.click({in: DLG, text: 'Close'});
    await closed();
  });

  /* ---- the other languages ---- */

  await test('other languages', async () => {
    for (const lang of ['zh-TW', 'ja', 'en']) {
      await h.eval(l => { localStorage.setItem('jtwz_lang', l); }, lang);
      await h.goto('/');
      await h.tab('aichat');
      await open('Failed logins from outside');
      const plain = [];
      for (const a of ['aiDashboardDialog', 'aiAlertDialog', 'aiFalsePositiveDialog', 'aiCompareDialog', 'aiSavedSearchDialog', 'aiBlocklistDialog', 'aiShareDialog',
        'aiSummaryDialog', 'aiCaseDialog', 'aiScheduleDialog', 'aiHandoverDialog']) {
        if (/Compare|SavedSearch|Blocklist|Share/.test(a)) await more(a);
        else if (/Dashboard|Alert|FalsePositive/.test(a)) await h.click(act(a));
        else await h.click(a === 'aiHandoverDialog' ? '#ai-side-ho' : `[data-act="${a}"]:not([data-arg])`);
        await h.until(() => document.getElementById('ai-export-modal').style.display !== 'none' && !document.querySelector('#ai-export-content .spinner-text')
          && document.querySelector('#ai-export-content button'));
        const words = await h.eval(() => [document.getElementById('ai-export-title').innerText, ...[...document.querySelectorAll('#ai-export-content button, #ai-export-content label, #ai-export-content .aix-help')]
          .map(b => b.innerText)].map(s => s.trim()).filter(Boolean));
        // a sentence of three English words or more in another language is a text without a translation
        plain.push(...words.filter(s => lang !== 'en' && /^[A-Z][a-z]+( [a-z]+){2,}[.]?$/.test(s) && !/Failed logins/.test(s)));
        h.check(`${lang} ${a}: a title and buttons`, words.length > 1 && !words.some(s => /^ai_|undefined/.test(s)), words.join(' | ').slice(0, 300));
        await x();
        await closed();
      }
      h.equal(lang + ': no text left in English', plain.join(' | '), '');
    }
  });

//NEXT
};
