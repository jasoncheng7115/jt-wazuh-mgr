/* The AI response tab: incidents, cases and proposals, the patch plan, and every setting.
   The servers it talks to (LLM, indexer, webhooks, SMTP, MISP, Cortex, search, CVE sources) are
   small local ones in mock_ext/ai.py; an active response never leaves the mock. */
module.exports = async function (h) {
  const five = h.major === 5;
  const ODD = `<b>x</b>'"&`;
  const ctl = o => h.eval(x => fetch('/e2e-control', {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(x)}).then(r => r.json()), o);
  const set = async (name, value) => (await ctl({set: name, value})).value;
  const state = v => set('state', v);
  const fault = (match, status, error, more) => ctl(Object.assign({match, status, body: {error}}, more));
  const flat = s => String(s).replace(/\s+/g, ' ').trim();
  const SETTINGS = /POST \/api\/ai\/settings$/;
  const M = '#modalBody', F = '#modalFooter';

  await h.login();
  const B = await set('base');
  const MAIN = {name: 'Main', kind: 'openai', url: B.base + '/vllm/v1', model: 'mock-large', api_key: B.key, timeout_seconds: 30};
  const TWO = {name: 'Second', kind: 'openai', url: B.base + '/second/v1', model: 'mock-second', timeout_seconds: 30};
  const ON = {llm_servers: [MAIN, TWO], default_llm: 'Main', enabled: true};

  const xss = async where => h.check('nothing of it ran as HTML: ' + where, await h.eval(() => window.__xss === undefined));
  const ready = view => h.until(v => {
    const c = document.getElementById('aiContent');
    if (!document.getElementById('aiView' + v).classList.contains('active')) return false;
    if (v === 'Settings') return !!document.getElementById('aiEnabled') && !/Loading/.test(document.getElementById('aiIndexerBox').textContent + document.getElementById('aiAuditBox').textContent + document.getElementById('aiServiceBox').textContent);
    if (/^(Patch|Risk|Gaps|Behavior|Attackers|Paths|Hunts|Tuning|Coverage|Customers)$/.test(v)) return !!c.children.length && !c.querySelector('.spinner');
    return !!c.children.length && !/Loading/.test(c.textContent) && !c.querySelector('.spinner');
  }, view);
  const show = async view => { await h.click('#aiView' + view); await ready(view); };
  /** First day state, the given settings, and one view on screen. */
  const begin = async (settings, view) => {
    await ctl({clear: 1});
    await state({idx_fail: null, idx_delay: 0, llm: {}, http_fail: {}});
    await set('reset');
    await set('indexer', 'good');
    if (settings) {
      const r = await h.eval(c => api('/ai/settings', 'POST', c), settings);
      if (!r.success) throw new Error('preparation refused: ' + JSON.stringify(r).slice(0, 300));
    }
    await h.eval(() => { aiView = 'incidents'; Object.assign(aiRiskFilter, {kind: '', band: '', q: ''}); aiPatch = null; aiRisk = null; aiGaps = null; aiBehavior = null; aiPaths = null; aiHunts = null; aiTuning = null; aiCoverage = null; Object.assign(aiCovFilter, {state: '', tactic: '', q: '', sub: false, pack: false}); p5.conn = null; delete p5Typed.cv; aiIoc = null; iocText = ''; Object.assign(aiTuneFilter, {state: '', q: '', kept: false}); Object.assign(aiBehFilter, {kind: '', q: '', days: 1}); aiPathFilter.all = false; Object.assign(aiHuntFilter, {q: '', all: false}); localStorage.removeItem('jtwz_ai_fold'); });
    await h.tab('ai');
    await show(view || 'Settings');
  };
  const inSec = (key, text) => ({in: `.ai-sec[data-fold="${key}"]`, text});
  const secText = key => h.text(`.ai-sec[data-fold="${key}"] .ai-sec-body`);
  const stored = () => set('stored');
  /** Presses a save button and gives the settings it sent. */
  const saved = async target => { const r = await h.clickApi(target, SETTINGS); h.equal('accepted', r.status, 200); await h.toast(/Saved/); await ready('Settings'); return r.json; };
  h.tolerate(/^\/api\/ai\/analyses\/\d+$/, 404, 'GET');                      // and the watcher of an analysis a reset took away
  h.tolerate(/^\/api\/ai\/(proposals|incidents|cases)/, 409, 'GET');     // the page asks again while a test turns AI off
  const allowed = new Set();
  /** An expected refusal; each kind is registered once. */
  const allow = (pattern, status, method) => {
    const k = [pattern, status, method].join(' ');
    if (!allowed.has(k)) { allowed.add(k); h.allowFailure(pattern, status, method); }
  };
  const refused = async (target, message, pattern, status) => {
    allow(pattern || /\/api\/ai\/settings$/, status || 400, 'POST');
    await h.click(target);
    return h.check('refused with the reason', message.test(await h.toast(message)));
  };

  /* ================================================ settings ================================================ */

  await h.test('AI is off on the first day', async () => {
    await begin(null, 'Settings');
    h.equal('state in the toolbar', await h.text('#aiStatus'), 'AI is off');
    h.check('no server yet', /No LLM server yet/.test(await secText('llm')));
    await show('Incidents');
    h.check('the incidents say how to start', /AI is off\. Turn it on and add an LLM server under Settings/.test(await h.text('#aiContent')), await h.text('#aiContent'));
    await h.goto('/');
    await h.tab('ai');
    await ready('Settings');
    h.check('the tab opens on the settings while AI is off', await h.eval(() => document.getElementById('aiViewSettings').classList.contains('active')));
    if (five) h.check('the 5.x note is on screen', await h.count('#ai-panel .v5-ai-note') === 1);
    await refused('#aiEnabled', /Add an LLM server before turning AI on/);
    await ready('Settings');
    h.equal('the switch went back', await h.value('#aiEnabled'), false);
    h.equal('AI is still off', (await h.eval(() => api('/ai/settings'))).settings.enabled, false);
    await fault('GET /api/ai/settings', 500, 'Broken ' + ODD);
    allow(/\/api\/ai\/settings$/, 500, 'GET');
    await h.click({in: '#ai-panel', text: 'Refresh'});
    await h.until(() => /Broken/.test(document.getElementById('aiContent').textContent));
    h.check('the reason is text, not HTML', (await h.text('#aiContent')).includes(ODD), await h.text('#aiContent'));
    await h.click({in: '#ai-panel', text: 'Refresh'});
    await ready('Settings');
  });

  await h.test('sections fold and stay folded', async () => {
    await begin(ON);
    const keys = await h.eval(() => [...document.querySelectorAll('.ai-sec')].map(s => s.dataset.fold));
    h.check('all sections are there', ['general', 'chat', 'llm', 'auto', 'notify', 'notes', 'never', 'known', 'usage', 'limits', 'indexer', 'audit'].every(k => keys.includes(k)), keys.join());
    for (const k of keys) {
      const head = `.ai-sec[data-fold="${k}"] .ai-sec-head`;
      await h.click(head);
      h.equal(k + ' folds', await h.eval(s => { const e = document.querySelector(s); return [e.getAttribute('aria-expanded'), e.nextElementSibling.getClientRects().length]; }, head), ['false', 0]);
    }
    await h.click({in: '#ai-panel', text: 'Refresh'});
    await ready('Settings');
    h.equal('folded after a refresh', await h.count('.ai-sec-body'), 0);
    for (const k of keys) await h.click(`.ai-sec[data-fold="${k}"] .ai-sec-head`);
    h.equal('all open again', await h.count('.ai-sec-body'), keys.length);
  });

  await h.test('switches that save at once', async () => {
    await begin(ON);
    for (const [id, key] of [['aiEnabled', 'enabled'], ['aiChatEnabled', 'chat_enabled'], ['aiCompact', 'compact_history'], ['aiMcp', 'mcp_enabled']]) {
      const before = await h.value('#' + id);
      h.equal(id + ' sends only itself', await saved('#' + id), {[key]: !before});
      h.equal(id + ' shows it', await h.value('#' + id), !before);
      await saved('#' + id);
      h.equal(id + ' and back', await h.value('#' + id), before);
    }
    await saved('#aiEnabled');
    h.equal('toolbar', await h.text('#aiStatus'), 'AI is off');
    await saved('#aiEnabled');
    h.equal('toolbar', await h.text('#aiStatus'), 'AI is on');
    await fault('POST /api/ai/settings', 500, 'Disk full ' + ODD);
    allow(/\/api\/ai\/settings$/, 500, 'POST');
    await h.click('#aiCompact');
    h.check('a failure is told as text', (await h.toast(/Disk full/)).includes(ODD));
    await ready('Settings');
    h.equal('the switch went back', await h.value('#aiCompact'), false);
  });

  await h.test('chat settings', async () => {
    await begin(ON);
    await h.fill('#aiSiteContext', 'not saved yet');
    await h.fill('#aiChatRounds', '5');
    await h.fill('#aiChatRange', '30');
    await h.fill('#aiChatKeep', '0');
    await h.fill('#aiDashUrl', 'https://dash.example.com/');
    h.equal('what is sent', await saved({in: '.ai-sec[data-fold="chat"]', text: 'Save', nth: 0}), {chat_max_rounds: 5, chat_max_range_days: 30, chat_retention_days: 0, dashboard_url: 'https://dash.example.com/'});
    h.equal('what is shown', [await h.value('#aiChatRounds'), await h.value('#aiChatRange'), await h.value('#aiChatKeep'), await h.value('#aiDashUrl')], ['5', '30', '0', 'https://dash.example.com']);
    h.equal('text typed in another section is still there', await h.value('#aiSiteContext'), 'not saved yet');
    await h.fill('#aiChatRounds', '99');
    await h.fill('#aiChatRange', '9999');
    await h.fill('#aiChatKeep', '-3');
    await h.fill('#aiDashUrl', '');
    await saved({in: '.ai-sec[data-fold="chat"]', text: 'Save', nth: 0});
    h.equal('numbers outside the limits come back as the limit', [await h.value('#aiChatRounds'), await h.value('#aiChatRange'), await h.value('#aiChatKeep'), await h.value('#aiDashUrl')], ['15', '3650', '0', '']);
    await h.fill('#aiChatRounds', '');
    await h.fill('#aiChatRange', '');
    await h.fill('#aiChatKeep', '');
    await saved({in: '.ai-sec[data-fold="chat"]', text: 'Save', nth: 0});
    h.equal('emptied numbers keep the stored value', [await h.value('#aiChatRounds'), await h.value('#aiChatRange'), await h.value('#aiChatKeep')], ['15', '3650', '0']);
    await h.fill('#aiChatRounds', '7');
    await h.fill('#aiDashUrl', 'javascript:alert(1)');
    await refused({in: '.ai-sec[data-fold="chat"]', text: 'Save', nth: 0}, /must start with https/);
    h.equal('what was typed is still there', [await h.value('#aiChatRounds'), await h.value('#aiDashUrl')], ['7', 'javascript:alert(1)']);
    h.check('the MCP address of this server', (await h.value('#aiMcpUrl')).includes('/mcp'), await h.value('#aiMcpUrl'));
    // a page that opens would leave this machine, and would take the foreground from this one
    await h.eval(() => document.querySelector('.ai-sec[data-fold="chat"] a[target="_blank"]').addEventListener('click', e => e.preventDefault()));
    await h.click({in: '.ai-sec[data-fold="chat"]', sel: 'a[target="_blank"]'});
    h.check('the link to the MCP server opens in a new window', await h.eval(() => /github\.com/.test(document.querySelector('.ai-sec[data-fold="chat"] a[target="_blank"]').href)));
  });

  await h.test('LLM servers', async () => {
    await begin(null);
    const table = () => h.eval(() => [...document.querySelectorAll('.ai-sec[data-fold="llm"] .ai-table tbody tr')].map(r => r.innerText.replace(/\s+/g, ' ')));
    const row = (name, text) => ({in: '.ai-sec[data-fold="llm"] .ai-table tbody tr', text, nth: 0, row: name});
    const press = async (n, text) => h.click({in: `.ai-sec[data-fold="llm"] .ai-table tbody tr:nth-child(${n})`, text});
    const add = async () => { await h.click(inSec('llm', 'Add LLM server')); await h.modalOpen(/^Add LLM server$/); };
    const models = () => h.eval(() => [...document.getElementById('llmModel').options].map(o => o.value));
    const load = async () => { await h.clickApi({in: M, text: 'Load models'}, /POST \/api\/ai\/llm\/models/); };

    // Cancel, × and Escape store nothing
    for (const how of ['Cancel', '×', 'Escape']) {
      await add();
      await h.fill('#llmName', 'Never');
      if (how === 'Cancel') await h.click({in: F, text: 'Cancel'}); else if (how === '×') await h.click('.modal-close'); else await h.press('Escape');
      await h.modalClosed();
    }
    h.equal('nothing was stored', (await h.eval(() => api('/ai/settings'))).settings.llm_servers, []);

    // an empty form and wrong values
    await add();
    await refused({in: F, text: 'Save'}, /Server name: 1-40 letters/);
    h.check('the form stays', await h.eval(() => document.getElementById('llmName') !== null));
    await h.fill('#llmName', ODD);
    await refused({in: F, text: 'Save'}, /Server name: 1-40 letters/);
    h.equal('with what was typed', await h.value('#llmName'), ODD);
    await h.fill('#llmName', 'Main');
    await refused({in: F, text: 'Save'}, /LLM URL must be http/);
    await h.fill('#llmUrl', 'http://user:pw@10.0.0.9/v1');
    await refused({in: F, text: 'Save'}, /must not carry credentials/);
    await h.fill('#llmUrl', B.base + '/vllm/v1');
    await refused({in: F, text: 'Save'}, /Choose a model/);

    // the models the server offers
    await h.fill('#llmKey', B.key);
    await load();
    await h.until(() => document.getElementById('llmModel').options.length >= 2);
    h.check('models of the server', (await models()).includes('mock-large') && (await models()).includes('mock-other'), (await models()).join());
    await h.select('#llmModel', 'mock-large');
    await h.until(() => /32,768/.test(document.getElementById('llmCtxInfo').textContent));
    await h.select('#llmModel', 'mock-other');
    await h.until(() => /16,384/.test(document.getElementById('llmCtxInfo').textContent));
    h.check('the window of the chosen model', /From the server: 16,384 tokens/.test(await h.text('#llmCtxInfo')), await h.text('#llmCtxInfo'));
    await h.select('#llmModel', 'mock-large');
    await h.fill('#llmUrl', B.base + '/empty/v1');
    await load();
    await h.until(() => /lists no models/.test(document.getElementById('llmModelList').textContent));
    await h.fill('#llmUrl', B.base + '/unknown/v1');
    allow(/llm\/models/, 502, 'POST');
    await load();
    await h.until(() => /did not list its models|404/.test(document.getElementById('llmModelList').textContent));
    await h.fill('#llmUrl', B.base + '/silent/v1');
    await load();
    await h.until(() => [...document.getElementById('llmModel').options].some(o => o.value === 'mock-silent'));
    await h.select('#llmModel', 'mock-silent');
    await h.until(() => /8,192 is assumed/.test(document.getElementById('llmCtxInfo').textContent));
    await h.fill('#llmUrl', B.base + '/nasty/v1');
    await load();
    await h.until(n => [...document.getElementById('llmModel').options].some(o => o.value.includes(n)), B.nasty);
    await xss('model names');
    for (const kind of ['llamacpp', 'lmstudio', 'ollama']) {
      await h.fill('#llmUrl', B.base + `/${kind}/v1`);
      await load();
      const want = {llamacpp: 'mock-gguf', lmstudio: 'mock-lms', ollama: 'mock-ollama:8b'}[kind];
      await h.until(w => [...document.getElementById('llmModel').options].some(o => o.value === w), want);
      h.check('models of ' + kind, true);
    }

    // saved with every field
    await h.fill('#llmUrl', B.base + '/vllm/v1');
    await load();
    await h.until(() => [...document.getElementById('llmModel').options].some(o => o.value === 'mock-large'));
    await h.select('#llmModel', 'mock-large');
    await h.fill('#llmTimeout', '45');
    await h.fill('#llmTemp', '0.3');
    await h.fill('#llmCtx', '20000');
    await h.fill('#llmMaxOut', '3000');
    await h.fill('#llmDaily', '100000');
    await h.fill('#llmMonthly', '900000');
    let sent = (await saved({in: F, text: 'Save'})).llm_servers[0];
    h.equal('every field is sent', [sent.name, sent.kind, sent.url, sent.model, sent.api_key, sent.timeout_seconds, sent.temperature, sent.context_window || sent.context_tokens, sent.max_output_tokens || sent.max_tokens, sent.daily_token_limit || sent.daily_tokens, sent.monthly_token_limit || sent.monthly_tokens],
      ['Main', 'openai', B.base + '/vllm/v1', 'mock-large', B.key, 45, 0.3, 20000, 3000, 100000, 900000]);
    h.check('the first server is the default', /Main.*Default/.test((await table())[0]), (await table())[0]);
    h.check('the key does not come back', !JSON.stringify(await h.eval(() => api('/ai/settings'))).includes(B.key));
    h.equal('but it is stored', (await stored()).llm_servers[0].api_key, B.key);

    // edit: the values are there, the key is masked and survives
    await press(1, 'Edit');
    await h.modalOpen(/^Edit LLM server$/);
    await h.until(() => document.getElementById('llmModel').options.length >= 2);
    h.equal('the form shows them', await h.eval(() => ['llmName', 'llmKind', 'llmUrl', 'llmModel', 'llmTimeout', 'llmTemp', 'llmCtx', 'llmMaxOut', 'llmDaily', 'llmMonthly'].map(i => document.getElementById(i).value)),
      ['Main', 'openai', B.base + '/vllm/v1', 'mock-large', '45', '0.3', '20000', '3000', '100000', '900000']);
    h.check('the key field shows no key', !(await h.value('#llmKey')).includes(B.key));
    await h.fill('#llmName', 'Primary');
    await saved({in: F, text: 'Save'});
    h.equal('the key survived a new name', [(await stored()).llm_servers[0].name, (await stored()).llm_servers[0].api_key], ['Primary', B.key]);
    await press(1, 'Edit');
    await h.modalOpen(/^Edit LLM server$/);
    await h.fill('#llmTemp', '9');
    await h.fill('#llmTimeout', '-5');
    await h.fill('#llmCtx', '');
    await h.click({in: F, text: 'Save'});
    await h.toast(/./);
    await h.eval(() => closeModal());
    const got = (await stored()).llm_servers[0];
    h.check('numbers outside the limits are not stored', got.temperature <= 2 && got.timeout_seconds > 0, JSON.stringify(got));

    // the second server, set as default, delete
    await add();
    await h.fill('#llmName', 'Primary');
    await h.fill('#llmUrl', B.base + '/second/v1');
    await load();
    await h.until(() => [...document.getElementById('llmModel').options].some(o => o.value === 'mock-second'));
    await h.select('#llmModel', 'mock-second');
    await refused({in: F, text: 'Save'}, /Two servers are named Primary/);
    await h.fill('#llmName', 'Second');
    await saved({in: F, text: 'Save'});
    h.equal('two servers', (await table()).length, 2);
    h.equal('set as default', await saved({in: '.ai-sec[data-fold="llm"] .ai-table tbody tr:nth-child(2)', text: 'Set as default'}), {default_llm: 'Second'});
    h.check('the badge moved', /Default/.test((await table())[1]) && !/ Default/.test((await table())[0].replace('Set as default', '')), (await table()).join(' / '));
    await press(1, 'Delete');
    h.check('the question names it', /Delete the LLM server Primary\?/.test(await h.confirm(false)));
    h.equal('Cancel keeps it', (await stored()).llm_servers.length, 2);
    await press(1, 'Delete');
    const m = h.mark();
    await h.confirm(true);
    await h.api(SETTINGS, m);
    await h.toast(/Saved/);
    await ready('Settings');
    h.equal('deleted', (await table()).length, 1);

    // a server that is gone, and a model it no longer has
    await h.eval(c => api('/ai/settings', 'POST', c), {llm_servers: [Object.assign({}, MAIN, {model: 'old-model'})]});
    await show('Incidents');
    await show('Settings');
    await press(1, 'Edit');
    await h.modalOpen(/^Edit LLM server$/);
    await h.until(() => /not offered by the server/.test(document.getElementById('llmModel').textContent));
    h.equal('the stored model stays chosen', await h.value('#llmModel'), 'old-model');
    await h.click({in: F, text: 'Cancel'});
  });

  await h.test('a slow model list does not fill another form', async () => {
    await begin(ON);
    await ctl({match: 'POST /api/ai/llm/models', delay: 1.2});
    await h.click({in: '.ai-sec[data-fold="llm"] .ai-table tbody tr:nth-child(1)', text: 'Edit'});
    await h.modalOpen(/^Edit LLM server$/);
    await h.click('.modal-close');
    const m = h.mark();
    await h.click(inSec('llm', 'Add LLM server'));
    await h.modalOpen(/^Add LLM server$/);
    await h.until(() => true);
    await new Promise(r => setTimeout(r, 1600));
    h.equal('the new form lists no model of the other server', await h.eval(() => [...document.getElementById('llmModel').options].map(o => o.value).filter(Boolean)), []);
    h.equal('and asks for none', h.since(m, /llm\/models/).length, 0);
  });

  await h.test('a Claude server is outside the private network', async () => {
    await begin(ON);
    await h.click(inSec('llm', 'Add LLM server'));
    await h.modalOpen(/^Add LLM server$/);
    await h.fill('#llmName', 'Cloud');
    await h.select('#llmKind', 'anthropic');
    h.equal('the type fills in its own fields', [await h.value('#llmModel'), await h.value('#llmExternal'), await h.count('#llmEffort'), await h.count('#llmTemp')], ['claude-opus-5-5', true, 1, 0]);
    await h.select('#llmKind', 'openai');
    h.equal('and back', [await h.value('#llmExternal'), await h.count('#llmEffort'), await h.count('#llmTemp')], [false, 0, 1]);
    await h.select('#llmKind', 'anthropic');
    await h.fill('#llmUrl', B.base + '/claude/v1');
    await h.fill('#llmKey', 'wrong-key');
    // the first press asks whether data may leave; No goes back to the form as it was
    await h.click({in: M, text: 'Load models'});
    h.check('it asks first', /outside the private network\. Continue\?/.test(await h.confirm(false)));
    await h.modalOpen(/^Add LLM server$/);
    h.equal('the form is as it was', [await h.value('#llmName'), await h.value('#llmKind'), await h.value('#llmUrl'), await h.value('#llmKey'), await h.value('#llmModel')], ['Cloud', 'anthropic', B.base + '/claude/v1', 'wrong-key', 'claude-opus-5-5']);
    h.equal('nothing was stored', (await stored()).external_ack || false, false);
    await h.click({in: M, text: 'Load models'});
    allow(/llm\/models/, 502, 'POST');
    await h.confirm(true);
    await h.modalOpen(/^Add LLM server$/);
    await h.until(() => /refused the API key/.test((document.getElementById('llmModelList') || {}).textContent));
    await h.fill('#llmKey', B.key);
    await h.clickApi({in: M, text: 'Load models'}, /llm\/models/);
    await h.until(() => [...document.getElementById('llmModel').options].some(o => o.value === 'claude-haiku-5'));
    await h.select('#llmModel', 'claude-haiku-5');
    await h.select('#llmEffort', 'high');
    const sent = (await saved({in: F, text: 'Save'})).llm_servers;
    h.equal('what is sent', [sent.length, sent[2].name, sent[2].kind, sent[2].model, sent[2].effort, sent[2].allow_external], [3, 'Cloud', 'anthropic', 'claude-haiku-5', 'high', true]);
    h.check('marked as external', /External/.test(await h.text('.ai-sec[data-fold="llm"] .ai-table tbody tr:nth-child(3)')));

    // the question again on Save, when it was never answered
    await begin(ON);
    await h.click(inSec('llm', 'Add LLM server'));
    await h.modalOpen(/^Add LLM server$/);
    await h.fill('#llmName', 'Other');
    await h.fill('#llmUrl', B.base + '/second/v1');
    await h.clickApi({in: M, text: 'Load models'}, /llm\/models/);
    await h.until(() => [...document.getElementById('llmModel').options].some(o => o.value === 'mock-second'));
    await h.select('#llmModel', 'mock-second');
    await h.tick('#llmExternal', true);
    await h.click({in: F, text: 'Save'});
    await h.modalOpen(/^Confirm$/);
    await h.click('.modal-close');
    await h.modalOpen(/^Add LLM server$/);
    h.equal('× is a No and the form is still there', await h.value('#llmName'), 'Other');
    await h.click({in: F, text: 'Save'});
    const m = h.mark();
    await h.confirm(true);
    const r = await h.api(SETTINGS, m);
    h.equal('the answer goes with it', [r.json.external_ack, r.json.llm_servers[2].name], [true, 'Other']);
    await h.toast(/Saved/);
  });

  await h.test('testing an LLM server', async () => {
    await begin({llm_servers: [MAIN, {name: 'Small', url: B.base + '/small/v1', model: 'mock-small'}, {name: 'Gone', url: B.base + '/unknown/v1', model: 'x'}, {name: 'Nasty', url: B.base + '/nasty/v1', model: 'm ' + B.nasty}], default_llm: 'Main', enabled: true});
    const test = async n => {
      const r = await h.clickApi({in: `.ai-sec[data-fold="llm"] .ai-table tbody tr:nth-child(${n})`, text: 'Test'}, /llm\/test/);
      await h.modalOpen(/Test LLM server/);
      await h.until(() => !/Testing\.\.\./.test(document.getElementById('modalBody').textContent));
      return r;
    };
    h.equal('which one', (await test(1)).json, {name: 'Main'});
    let t = await h.text(M);
    h.check('it answered', /The server answered/.test(t) && /mock-large/.test(t) && /32,768/.test(t), t);
    await h.click({in: F, text: 'Close'});
    await h.modalClosed();
    await test(2);
    t = await h.text(M);
    h.check('a small window is told', /4,096/.test(t), t);
    await h.click('.modal-close');
    await test(3);
    t = await h.text(M);
    h.check('a missing server is told', /404|did not list/.test(t) && !/The server answered/.test(t), t);
    await h.press('Escape');
    await h.modalClosed();
    await test(4);
    await xss('the test dialog');
    await h.click({in: F, text: 'Close'});
    // closed while it runs: the late answer does not write into another dialog
    await state({llm: {delay: 0, wait: 1.2}});
    await ctl({match: 'POST /api/ai/llm/test', delay: 1});
    await h.click({in: '.ai-sec[data-fold="llm"] .ai-table tbody tr:nth-child(1)', text: 'Test'});
    await h.modalOpen(/Test LLM server/);
    await h.click('.modal-close');
    const m = h.mark() - 1;
    await h.click(inSec('known', 'Add known benign rule'));
    await h.modalOpen(/^Add known benign rule$/);
    await h.api(/llm\/test/, m);
    h.check('the other dialog is untouched', await h.eval(() => !!document.getElementById('kbRule')));
    await h.click({in: F, text: 'Cancel'});
    // the budget is used up
    await h.eval(c => api('/ai/settings', 'POST', c), {daily_tokens: 10});
    await set('usage', [{user: 'a', server: 'Main', model: 'mock-large', purpose: 'chat', tokens: 500}]);
    allow(/llm\/test/, 429, 'POST');
    await test(1);
    h.check('the limit is told', /limit|budget/i.test(await h.text(M)), await h.text(M));
    await h.click({in: F, text: 'Close'});
  });

  /* ---- web search, CVE records, MISP and Cortex ---- */

  const chatBtn = (text, nth) => ({in: '.ai-sec[data-fold="chat"]', text, nth});
  const vals = async (...ids) => { const o = []; for (const i of ids) o.push(await h.value('#' + i)); return o; };
  const result = async (id, re) => { await h.until((i, s) => new RegExp(s).test(document.getElementById(i).textContent), id, re.source); return h.text('#' + id); };

  await h.test('web search', async () => {
    await begin(ON);
    allow(/websearch\/test/, 400, 'POST');
    await h.click(chatBtn('Test', 0));
    await result('aiWsResult', /Give the search server address/);
    await h.tick('#aiWsOn', true);
    await refused(chatBtn('Save', 1), /Give the search server address before turning web search on/);
    h.equal('the box is still ticked', await h.value('#aiWsOn'), true);
    await h.fill('#aiWsUrl', 'ftp://192.0.2.31/' + ODD);
    await refused(chatBtn('Save', 1), /must start with http/);
    await h.fill('#aiWsUrl', B.base + '/nothing/mcp');
    await refused(chatBtn('Save', 1), /Web search not saved/);
    h.equal('the address stays as typed', await h.value('#aiWsUrl'), B.base + '/nothing/mcp');
    h.equal('nothing was stored', !!((await stored()).websearch || {}).enabled, false);
    // test takes what is typed
    await h.fill('#aiWsUrl', B.base + '/search/mcp');
    await h.clickApi(chatBtn('Test', 0), /websearch\/test/);
    await result('aiWsResult', /^OK · web_search · \d+ ms$/);
    await h.select('#aiWsLang', 'zh-TW');
    await h.fill('#aiWsMax', '6');
    await h.fill('#aiWsPer', '3');
    await h.fill('#aiWsTimeout', '30');
    await h.click('#aiWsVerify');
    await h.fill('#aiWsDomains', 'example.com\n\n corp.example.net ');
    await h.fill('#aiWsWords', 'Project X\n' + ODD);
    const v = (await saved(chatBtn('Save', 1))).websearch;
    h.equal('what is sent', v, {enabled: true, url: B.base + '/search/mcp', language: 'zh-TW', max_results: 6, max_per_question: 3, timeout_seconds: 30, verify_ssl: false, internal_domains: ['example.com', 'corp.example.net'], blocked_words: ['Project X', ODD]});
    h.equal('what is shown', await vals('aiWsOn', 'aiWsUrl', 'aiWsLang', 'aiWsMax', 'aiWsPer', 'aiWsTimeout', 'aiWsVerify', 'aiWsDomains', 'aiWsWords'), [true, B.base + '/search/mcp', 'zh-TW', '6', '3', '30', false, 'example.com\ncorp.example.net', 'project x\n' + ODD]);
    await h.fill('#aiWsMax', '99');
    await h.fill('#aiWsPer', '0');
    await h.fill('#aiWsTimeout', '9999');
    await saved(chatBtn('Save', 1));
    const got = (await stored()).websearch;
    h.check('numbers outside the limits are brought back', got.max_results <= 10 && got.max_per_question >= 1 && got.timeout_seconds <= 120, JSON.stringify(got));
    // the search server fails
    await state({http_fail: {search: {status: 500, message: 'search broken ' + ODD}}});
    await h.click(chatBtn('Test', 0));
    h.check('the failure is told', !/^OK/.test(await result('aiWsResult', /500|broken/)));
    await state({http_fail: {}});
    await h.tick('#aiWsOn', false);
    await saved(chatBtn('Save', 1));
    h.equal('off again', (await stored()).websearch.enabled, false);
  });

  await h.test('CVE records', async () => {
    await begin(ON);
    await h.tick('#aiCveOn', true);
    for (const id of ['aiCveNvd', 'aiCveKev', 'aiCveMsrc']) await h.tick('#' + id, false);
    await refused(chatBtn('Save', 2), /Turn on at least one source/);
    h.equal('the ticks stay', await vals('aiCveOn', 'aiCveNvd', 'aiCveKev', 'aiCveMsrc'), [true, false, false, false]);
    for (const id of ['aiCveNvd', 'aiCveKev', 'aiCveMsrc']) await h.tick('#' + id, true);
    await h.fill('#aiCveKey', 'nvd-Secret-1');
    await h.fill('#aiCveTimeout', '1');
    h.equal('what is sent', (await saved(chatBtn('Save', 2))).cve_lookup, {enabled: true, nvd: true, kev: true, msrc: true, nvd_api_key: 'nvd-Secret-1', timeout_seconds: 1});
    h.equal('the shortest time is used', await h.value('#aiCveTimeout'), '5');
    h.check('the key is not sent back', !JSON.stringify(await h.eval(() => api('/ai/settings'))).includes('nvd-Secret-1') && await h.value('#aiCveKey') !== 'nvd-Secret-1');
    await h.fill('#aiCveTimeout', '25');
    await saved(chatBtn('Save', 2));
    h.equal('the masked key keeps the stored one', (await stored()).cve_lookup.nvd_api_key, 'nvd-Secret-1');
    await set('seen', 'got');
    await h.click(chatBtn('Test', 1));
    const t = await result('aiCveResult', /MSRC/);
    h.check('each source says how it went', /NVD OK \d+ ms/.test(t) && /KEV OK/.test(t) && /MSRC OK/.test(t), t);
    h.equal('the key went to NVD', (await set('seen', 'got')).filter(x => x.to === 'nvd').map(x => x.key)[0], 'nvd-Secret-1');
    await state({http_fail: {nvd: {status: 403, message: 'no'}}});
    await h.click(chatBtn('Test', 1));
    const f = await result('aiCveResult', /NVD (?!OK)/);
    h.check('one that fails is told beside the others', /KEV OK/.test(f) && !/NVD OK/.test(f), f);
    await state({http_fail: {}});
    await fault('POST /api/ai/cve/test', 400, 'Not now ' + ODD);
    allow(/cve\/test/, 400, 'POST');
    await h.click(chatBtn('Test', 1));
    h.check('a refusal as text', (await result('aiCveResult', /Not now/)).includes(ODD));
    await h.fill('#aiCveKey', '');
    await saved(chatBtn('Save', 2));
    h.equal('an emptied key is removed', (await stored()).cve_lookup.nvd_api_key, '');
    await h.tick('#aiCveOn', false);
    await saved(chatBtn('Save', 2));
  });

  await h.test('MISP and Cortex', async () => {
    await begin(ON);
    allow(/intel\/test/, 400, 'POST');
    await h.click(chatBtn('Test MISP'));
    await result('aiIntelResult', /Save the address and API key first/);
    await h.tick('#aiMispOn', true);
    await refused(chatBtn('Save', 3), /Give the MISP address and API key/);
    h.equal('the tick stays', await h.value('#aiMispOn'), true);
    await h.fill('#aiMispUrl', 'misp ' + ODD);
    await refused(chatBtn('Save', 3), /MISP address must start with http/);
    await h.fill('#aiMispUrl', B.base + '/misp');
    await h.fill('#aiMispKey', 'misp-Secret-1');
    await h.fill('#aiMispFp', 'AB:CD');
    await refused(chatBtn('Save', 3), /SHA-256 fingerprint/);
    const fp = Array(32).fill('AB').join(':');
    await h.fill('#aiMispFp', fp);
    await h.tick('#aiMispVerify', false);
    await h.fill('#aiCortexUrl', B.base + '/cortex');
    await h.fill('#aiCortexKey', 'cortex-Secret-1');
    await h.tick('#aiCortexOn', true);
    await h.fill('#aiCortexFp', '');
    await h.fill('#aiCortexMax', '50');
    await h.fill('#aiCortexWait', '20');
    await h.fill('#aiCortexAn', 'AbuseIPDB_1_0\n\nNmap_Scan_1_0');
    await refused(chatBtn('Save', 3), /third party and are not allowed/);
    await h.fill('#aiCortexAn', 'AbuseIPDB_1_0\n');
    await h.fill('#aiInvRounds', '6');
    const s = await saved(chatBtn('Save', 3));
    h.equal('what is sent', s, {intel: {misp: {enabled: true, url: B.base + '/misp', api_key: 'misp-Secret-1', fingerprint: fp, verify_ssl: false},
      cortex: {enabled: true, url: B.base + '/cortex', api_key: 'cortex-Secret-1', fingerprint: '', verify_ssl: true, max_per_day: 50, wait_seconds: 20, analyzers: ['AbuseIPDB_1_0']}}, investigation_max_rounds: 6});
    const page = JSON.stringify(await h.eval(() => api('/ai/settings'))) + await h.value('#aiMispKey') + await h.value('#aiCortexKey');
    h.check('no key comes back', !page.includes('misp-Secret-1') && !page.includes('cortex-Secret-1'));
    h.equal('what is shown', await vals('aiMispOn', 'aiMispUrl', 'aiMispVerify', 'aiCortexOn', 'aiCortexUrl', 'aiCortexMax', 'aiCortexWait', 'aiCortexAn', 'aiCortexVerify', 'aiInvRounds'),
      [true, B.base + '/misp', false, true, B.base + '/cortex/api', '50', '20', 'AbuseIPDB_1_0', true, '6']);
    await set('seen', 'got');
    await h.click(chatBtn('Test MISP'));
    h.check('MISP answers', /^OK · misp 2\.5\.1 · \d+ ms$/.test(await result('aiIntelResult', /^OK/)), await h.text('#aiIntelResult'));
    await h.click(chatBtn('Test Cortex'));
    h.check('Cortex lists its analyzers', /AbuseIPDB_1_0/.test(await result('aiIntelResult', /^OK · cortex/)), await h.text('#aiIntelResult'));
    const keys = await set('seen', 'got');
    h.check('each service got its own key', keys.some(k => k.to === 'misp' && k.key.includes('misp-Secret-1')) && keys.some(k => k.to === 'cortex' && k.key.includes('cortex-Secret-1')), JSON.stringify(keys));
    await state({http_fail: {misp: {status: 403, message: 'key refused ' + ODD}}});
    await h.click(chatBtn('Test MISP'));
    await result('aiIntelResult', /403|refused/);
    await state({http_fail: {}});
    // an emptied limit is not "no lookups at all"
    await h.fill('#aiCortexMax', '');
    await saved(chatBtn('Save', 3));
    h.equal('an emptied number keeps the stored one', await h.value('#aiCortexMax'), '50');
    await h.fill('#aiCortexMax', '0');
    await h.fill('#aiCortexWait', '9999');
    await h.fill('#aiInvRounds', '99');
    await h.tick('#aiCortexVerify', false);
    await saved(chatBtn('Save', 3));
    h.equal('limits', await vals('aiCortexMax', 'aiCortexWait', 'aiInvRounds', 'aiCortexVerify'), ['0', '300', '20', false]);
    h.equal('the masked keys are kept', [(await stored()).intel.misp.api_key, (await stored()).intel.cortex.api_key], ['misp-Secret-1', 'cortex-Secret-1']);
    // another address: the key of the old one is not sent there
    await h.fill('#aiMispUrl', B.base + '/hook/other');
    await refused(chatBtn('Save', 3), /Give the MISP address and API key/);
    h.equal('the stored address stays', (await stored()).intel.misp.url, B.base + '/misp');
  });

  /* ---- automatic analysis, the service account, notifications ---- */

  await h.test('automatic analysis and response', async () => {
    await begin(ON);
    const save = inSec('auto', 'Save');
    await h.tick('#aiAutoAnalysis', true);
    await h.tick('#aiAutoBlock', true);
    await h.tick('#aiAtkBlock', true);
    await h.tick('#aiAutoClose', true);
    await h.select('#aiAutoLevel', '12');
    await h.fill('#aiAutoPerHour', '9');
    await h.fill('#aiBlockPerHour', '2');
    await h.fill('#aiAtkPerHour', '3');
    await h.fill('#aiAtkBlockPerHour', '7');
    await h.fill('#aiCloseDays', '14');
    h.equal('the second tier offers the other servers', await h.eval(() => [...document.getElementById('aiEscLLM').options].map(o => o.value)), ['', 'Second']);
    await h.select('#aiEscLLM', 'Second');
    await h.select('#aiEscLevel', '14');
    h.equal('what is sent', await saved(save), {analysis_enabled: true, analysis_min_level: 12, auto_analysis_per_hour: 9, auto_block: true, auto_block_per_hour: 2, attackers_per_hour: 3, attackers_auto_block: true, attackers_block_per_hour: 7, auto_close: true, auto_close_days: 14, escalation_llm: 'Second', escalate_min_level: 14});
    h.equal('what is shown', await vals('aiAutoAnalysis', 'aiAutoBlock', 'aiAtkBlock', 'aiAutoClose', 'aiAutoLevel', 'aiAutoPerHour', 'aiBlockPerHour', 'aiAtkPerHour', 'aiAtkBlockPerHour', 'aiCloseDays', 'aiEscLLM', 'aiEscLevel'), [true, true, true, true, '12', '9', '2', '3', '7', '14', 'Second', '14']);
    h.check('the server is marked', /Second tier/.test(await h.text('.ai-sec[data-fold="llm"] .ai-table')));
    h.check('blocks need the account', /automatic blocks cannot run/.test(await h.text('#aiServiceBox')));
    await h.fill('#aiAutoPerHour', '999');
    await h.fill('#aiBlockPerHour', '-4');
    await h.fill('#aiAtkPerHour', '61');
    await h.fill('#aiAtkBlockPerHour', '99');
    await h.fill('#aiCloseDays', '400');
    await saved(save);
    h.equal('numbers outside the limits', await vals('aiAutoPerHour', 'aiBlockPerHour', 'aiAtkPerHour', 'aiAtkBlockPerHour', 'aiCloseDays'), ['60', '0', '60', '60', '90']);
    for (const id of ['aiAutoPerHour', 'aiBlockPerHour', 'aiAtkPerHour', 'aiAtkBlockPerHour', 'aiCloseDays']) await h.fill('#' + id, '');
    await saved(save);
    h.equal('emptied numbers keep the stored ones', await vals('aiAutoPerHour', 'aiBlockPerHour', 'aiAtkPerHour', 'aiAtkBlockPerHour', 'aiCloseDays'), ['60', '0', '60', '60', '90']);
    await fault('POST /api/ai/settings', 500, 'Disk full ' + ODD);
    await h.tick('#aiAutoBlock', false);
    await refused(save, /Disk full/, null, 500);
    h.equal('a refused form stays as typed', await h.value('#aiAutoBlock'), false);
    await saved(save);
    h.equal('off', (await stored()).auto_block, false);
    h.equal('blocking attackers stays as it was', (await stored()).attackers_auto_block, true);
  });

  await h.test('the service account', async () => {
    await begin(ON);
    const box = '#aiServiceBox';
    h.check('none yet', /No service account yet/.test(await h.text(box)));
    await h.click({in: box, text: 'Create the service account'});
    h.check('it asks', /jtwm-ai-response/.test(await h.confirm(false)));
    h.equal('No sends nothing', h.requests.filter(r => r.method === 'POST' && /ai\/service/.test(r.path)).length, 0);
    await ctl({wazuh: 'POST /security/users', answer: {error: 4000, title: 'Permission Denied ' + ODD, detail: 'Permission Denied ' + ODD}});
    allow(/ai\/service/, 502, 'POST');
    await h.click({in: box, text: 'Create the service account'});
    await h.confirm(true);
    h.check('the refusal of Wazuh is told as text', /Permission|refused|did not create/.test(await h.toast(/Permission|refused|did not create/)));
    await h.until(() => /No service account yet/.test(document.getElementById('aiServiceBox').textContent));
    await ctl({clear: 1});
    await h.click({in: box, text: 'Create the service account'});
    await h.confirm(true);
    await h.toast(/Service account ready/);
    await h.until(() => /Can sign in/.test(document.getElementById('aiServiceBox').textContent));
    h.check('its name, and no password', /jtwm-ai-response/.test(await h.text(box)) && !/password"/.test(JSON.stringify(await h.eval(() => api('/ai/service')))));
    await h.click({in: box, text: 'Recreate (new password)'});
    await h.confirm(true);
    await h.toast(/Service account ready/);
    await h.until(() => /Can sign in/.test(document.getElementById('aiServiceBox').textContent));
    // the state cannot be read: not "no account"
    await fault('GET /api/ai/service', 500, 'Broken ' + ODD);
    allow(/ai\/service/, 500, 'GET');
    await show('Settings');
    await h.until(() => /Broken/.test(document.getElementById('aiServiceBox').textContent));
    h.check('an unread state is an error', !/No service account yet/.test(await h.text(box)));
    await show('Settings');
    await h.until(() => /Can sign in/.test(document.getElementById('aiServiceBox').textContent));
    await h.click({in: box, text: 'Remove the account'});
    h.check('it asks', /Automatic blocks stop/.test(await h.confirm(true)));
    await h.toast(/Service account removed/);
    await h.until(() => /No service account yet/.test(document.getElementById('aiServiceBox').textContent));
  });

  await h.test('notifications: when to send', async () => {
    await begin(ON);
    const save = {in: '.ai-sec[data-fold="notify"]', text: 'Save', nth: 0};
    await h.fill('#aiNotifyLink', 'nonsense ' + ODD);
    await refused(save, /Link address must be http/);
    await h.fill('#aiNotifyLink', 'https://manager.example.com:5000/');
    for (const bad of ['25:00', '8:30', 'noon']) {
      await h.fill('#aiNotifyDigest', bad);
      await refused(save, /must be HH:MM/);
      h.equal(bad + ' stays as typed', await h.value('#aiNotifyDigest'), bad);
    }
    await h.fill('#aiNotifyDigest', '');
    await h.select('#aiNotifyLang', 'en');
    await h.tick('#aiNotifyProposal', false);
    await h.tick('.aiNotifyVerdict[value="malicious"]', false);
    await h.tick('.aiNotifyVerdict[value="suspicious"]', true);
    await h.tick('#aiNotifyCases', false);
    await h.tick('#aiNotifyResp', false);
    await h.tick('#aiNotifyOverdue', true);
    await h.fill('#aiNotifyCaseLevel', '12');
    h.equal('what is sent', (await saved(save)).notify, {language: 'en', link_base: 'https://manager.example.com:5000/', on_proposal: false, on_verdicts: ['suspicious'], on_cases: false, on_overdue: true, on_response_problem: false, case_min_level: 12, digest_time: ''});
    h.equal('what is shown', await vals('aiNotifyLang', 'aiNotifyLink', 'aiNotifyProposal', 'aiNotifyCases', 'aiNotifyResp', 'aiNotifyCaseLevel', 'aiNotifyDigest'), ['en', 'https://manager.example.com:5000', false, false, false, '12', '']);
    h.equal('the verdicts', await h.eval(() => [...document.querySelectorAll('.aiNotifyVerdict')].filter(x => x.checked).map(x => x.value)), ['suspicious']);
    await h.fill('#aiNotifyCaseLevel', '99');
    await h.fill('#aiNotifyDigest', '08:30');
    await saved(save);
    h.equal('the highest level is 16', await vals('aiNotifyCaseLevel', 'aiNotifyDigest'), ['16', '08:30']);
  });

  const open = async (id, label) => {
    if (!await h.eval(i => document.getElementById('aiN_' + i + '_enabled').closest('details').open, id)) await h.click({in: '.ai-channels', sel: 'summary', text: label});
    await h.until(i => document.getElementById('aiN_' + i + '_enabled').getClientRects().length > 0, id);
  };
  const channelBtn = (id, text) => ({in: `details.ai-channel:has(#aiN_${id}_enabled)`, text});

  await h.test('notification by e-mail', async () => {
    await begin(ON);
    await open('email', 'E-mail (SMTP)');
    allow(/notify\/test/, 400, 'POST');
    allow(/notify\/test/, 502, 'POST');
    await h.click(channelBtn('email', 'Send a test message'));
    await h.toast(/Save the channel first/);
    await h.fill('#aiN_email_smtp_port', '70000');
    await refused(channelBtn('email', 'Save'), /1-65535/);
    await h.fill('#aiN_email_smtp_port', '');
    await saved(channelBtn('email', 'Save'));
    h.check('the channel stays open', await h.eval(() => document.getElementById('aiN_email_enabled').closest('details').open));
    await h.click(channelBtn('email', 'Send a test message'));
    await h.toast(/SMTP server, sender and recipients are required/);
    await h.tick('#aiN_email_enabled', true);
    await h.fill('#aiN_email_smtp_host', '127.0.0.1');
    await h.fill('#aiN_email_smtp_port', String(B.smtp));
    await h.select('#aiN_email_security', 'none');
    await h.fill('#aiN_email_from_addr', 'jtwm@example.com');
    await h.fill('#aiN_email_to_addrs', 'one@example.com; two@example.com');
    await h.fill('#aiN_email_subject_prefix', '[test] ' + ODD);
    await h.fill('#aiN_email_username', 'mailer');
    await h.fill('#aiN_email_password', 'mail-Secret-1');
    const c = (await saved(channelBtn('email', 'Save'))).notify.channels;
    h.equal('only this channel is sent', c, {email: {enabled: true, smtp_host: '127.0.0.1', smtp_port: String(B.smtp), security: 'none', username: 'mailer', password: 'mail-Secret-1', from_addr: 'jtwm@example.com', to_addrs: 'one@example.com; two@example.com', subject_prefix: '[test] ' + ODD}});
    h.check('marked as on', /On/.test(await h.text('details.ai-channel:has(#aiN_email_enabled) summary')));
    h.equal('the recipients', await h.value('#aiN_email_to_addrs'), 'one@example.com, two@example.com');
    h.check('the password is not sent back', !JSON.stringify(await h.eval(() => api('/ai/settings'))).includes('mail-Secret-1') && await h.value('#aiN_email_password') !== 'mail-Secret-1');
    await h.fill('#aiN_email_subject_prefix', '[test]');
    await saved(channelBtn('email', 'Save'));
    h.equal('the masked password keeps the stored one', (await stored()).notify.channels.email.password, 'mail-Secret-1');
    // another mail server does not get it
    await h.fill('#aiN_email_smtp_host', 'localhost');
    await saved(channelBtn('email', 'Save'));
    h.equal('a new server does not get the old password', (await stored()).notify.channels.email.password, '');
    await h.fill('#aiN_email_username', '');
    await saved(channelBtn('email', 'Save'));
    await set('seen', 'mails');
    await h.click(channelBtn('email', 'Send a test message'));
    await h.toast(/Test message sent/);
    const mails = await set('seen', 'mails');
    h.equal('one mail to both', [mails.length, mails[0].from, mails[0].to], [1, 'jtwm@example.com', ['one@example.com', 'two@example.com']]);
    await h.fill('#aiN_email_smtp_port', '1');
    await saved(channelBtn('email', 'Save'));
    await h.click(channelBtn('email', 'Send a test message'));
    h.check('a mail server that does not answer is told', !/sent/.test(await h.toast(/refused|connect|Errno/i)));
    h.check('and is in the audit log', /notify_test|test message/i.test(await secText('audit')) || await h.until(() => document.querySelector('#aiAuditTable')) === undefined);
  });

  await h.test('the other notification channels', async () => {
    await begin(ON);
    const hook = n => B.base + '/hook/' + n;
    const CH = [
      ['telegram', 'Telegram', {bot_token: 'tg-Secret', chat_id: '-100200'}, 'bot_token', 'api.telegram.org'],
      ['discord', 'Discord', {webhook_url: hook('discord')}, 'webhook_url', 'discord'],
      ['slack', 'Slack', {webhook_url: hook('slack')}, 'webhook_url', 'slack'],
      ['mattermost', 'Mattermost', {webhook_url: hook('mattermost')}, 'webhook_url', 'mattermost'],
      ['teams', 'Microsoft Teams (Workflows)', {webhook_url: hook('teams')}, 'webhook_url', 'teams'],
      ['nextcloud_talk', 'Nextcloud Talk', {server_url: hook('talk'), token: 'room1', username: 'bot', password: 'nc-Secret'}, 'password', 'talk'],
      ['zulip', 'Zulip', {server_url: hook('zulip'), bot_email: 'bot@example.com', api_key: 'zu-Secret', stream: 'soc', topic: 'ai ' + ODD}, 'api_key', 'zulip'],
      ['line', 'LINE (Messaging API)', {access_token: 'line-Secret', to: 'U123'}, 'access_token', 'line'],
      ['webhook', 'Webhook (signed JSON)', {url: hook('signed'), secret: 'wh-Secret'}, 'secret', 'signed'],
    ];
    for (const [id, label, fields, secret, to] of CH) {
      await open(id, label);
      const el = f => `#aiN_${id}_${f}`;
      const url = Object.keys(fields).find(f => /url/.test(f));
      if (url) {
        await h.fill(el(url), 'not a url');
        await refused(channelBtn(id, 'Save'), /must be http/);
      }
      for (const f of Object.keys(fields)) await h.fill(el(f), fields[f]);
      await h.tick(el('enabled'), true);
      if (id === 'webhook') { await h.click(el('verify_tls')); }
      const sent = (await saved(channelBtn(id, 'Save'))).notify.channels;
      h.equal(id + ': what is sent', sent, {[id]: Object.assign({enabled: true}, fields, id === 'webhook' ? {verify_tls: false} : {})});
      h.check(id + ': the secret is not sent back', await h.value(el(secret)) !== fields[secret] && (await stored()).notify.channels[id][secret] === fields[secret] && !JSON.stringify(await h.eval(() => api('/ai/settings'))).includes(fields[secret]));
      for (const f of Object.keys(fields)) if (f !== secret) h.equal(id + ': shows ' + f, await h.value(el(f)), fields[f]);
      await set('seen', 'got');
      await h.click(channelBtn(id, 'Send a test message'));
      await h.toast(/Test message sent/);
      const got = await set('seen', 'got');
      h.check(id + ': the message arrived', got.length === 1 && got[0].to.includes(to), JSON.stringify(got).slice(0, 400));
      if (id === 'webhook') h.check('it is signed', !!got[0].signature);
    }
    // a refusal of the receiver
    await state({http_fail: {hook: {status: 500, message: 'hook broken ' + ODD}}});
    await open('slack', 'Slack');
    await h.click(channelBtn('slack', 'Send a test message'));
    await h.toast(/500|broken/);
    await state({http_fail: {}});
    // a changed address drops the secret of the old one
    await open('zulip', 'Zulip');
    await h.fill('#aiN_zulip_server_url', hook('elsewhere'));
    await saved(channelBtn('zulip', 'Save'));
    h.equal('the key of the old server is gone', (await stored()).notify.channels.zulip.api_key, '');
  });

  /* ---- notes, lists, known benign rules ---- */

  await h.test('site notes and the never-block list', async () => {
    await begin(ON);
    await h.fill('#aiSiteContext', 'Backups run at 02:00.\n' + ODD);
    h.equal('notes', await saved(inSec('notes', 'Save notes')), {site_context: 'Backups run at 02:00.\n' + ODD});
    h.equal('shown again', await h.value('#aiSiteContext'), 'Backups run at 02:00.\n' + ODD);
    await h.fill('#aiSiteContext', 'x'.repeat(4001));
    await refused(inSec('notes', 'Save notes'), /at most 4000/);
    h.equal('the long text is still there', (await h.value('#aiSiteContext')).length, 4001);
    await h.fill('#aiSiteContext', '');
    await saved(inSec('notes', 'Save notes'));
    h.equal('emptied', (await stored()).site_context, '');
    await h.fill('#aiNeverBlock', '192.0.2.0/24\nnonsense ' + ODD);
    await refused(inSec('never', 'Save list'), /nonsense is not an address or network/);
    h.check('the list stays as typed', /nonsense/.test(await h.value('#aiNeverBlock')));
    await h.fill('#aiNeverBlock', '192.0.2.0/24\n8.8.4.4');
    h.equal('list', await saved(inSec('never', 'Save list')), {never_block: '192.0.2.0/24\n8.8.4.4'});
    h.equal('one per line, an address as a network', await h.value('#aiNeverBlock'), '192.0.2.0/24\n8.8.4.4/32');
    await h.fill('#aiNeverBlock', '');
    await saved(inSec('never', 'Save list'));
    h.equal('emptied', (await stored()).never_block, []);
    await h.fill('#aiOwnAddr', '10.0.0.0/8');
    await refused(inSec('known', 'Save addresses'), /private address/);
    await h.fill('#aiOwnAddr', '1.0.0.0/8');
    await refused(inSec('known', 'Save addresses'), /too wide/);
    await h.fill('#aiOwnAddr', 'abc ' + ODD);
    await refused(inSec('known', 'Save addresses'), /not an address or network/);
    await h.fill('#aiOwnAddr', '8.8.4.4\n1.1.1.0/24');
    await saved(inSec('known', 'Save addresses'));
    h.equal('own addresses', await h.value('#aiOwnAddr'), '8.8.4.4/32\n1.1.1.0/24');
    await h.fill('#aiOwnAddr', '');
    await saved(inSec('known', 'Save addresses'));
    h.equal('emptied', (await stored()).own_addresses, []);
  });

  const KNOWN = /POST \/api\/ai\/known$/;
  const kRow = (n, text) => ({in: `#aiKnownTable tbody tr:nth-child(${n})`, text});

  await h.test('known benign rules', async () => {
    await begin(ON);
    allow(/ai\/known$/, 400, 'POST');
    allow(/ai\/known\/test/, 400, 'POST');
    h.check('none yet', /No known benign rule yet/.test(await secText('known')));
    await h.fill('#aiNeverBlock', '8.8.4.4');       // typed elsewhere, not saved
    await h.click(inSec('known', 'Add known benign rule'));
    await h.modalOpen(/^Add known benign rule$/);
    const save = {in: F, text: 'Save'};
    const no = async re => { await h.click(save); h.check('refused: ' + re, re.test(await h.toast(re))); };
    await no(/Rule: a Wazuh rule id or \*/);
    await h.fill('#kbRule', 'abc ' + ODD);
    await no(/Rule: a Wazuh rule id or \*/);
    await h.fill('#kbRule', '5763');
    await no(/Agent: an agent id/);
    await h.fill('#kbAgent', '1');
    await no(/Agent: an agent id/);
    await h.fill('#kbAgent', '001');
    await no(/Say why/);
    await h.fill('#kbReason', 'Our scanner ' + ODD);
    await h.fill('#kbCond', 'data.srcip:"192.88.99.5');
    await no(/unclosed quote/);
    await h.fill('#kbCond', '*');
    await no(/matches every alert/);
    await h.fill('#kbCond', 'data.srcuser:*root');
    await no(/wildcard/);
    h.equal('the form is still as typed', await vals('kbRule', 'kbAgent', 'kbReason', 'kbCond'), ['5763', '001', 'Our scanner ' + ODD, 'data.srcuser:*root']);
    await h.click({in: F, text: 'Test on the last 24 hours'});
    await result('kbTest', /wildcard/);
    await h.fill('#kbCond', 'data.srcip:"192.88.99.5"');
    h.equal('what the test asks', (await h.clickApi({in: F, text: 'Test on the last 24 hours'}, /known\/test/)).json, {rule: '5763', agent: '001', condition: 'data.srcip:"192.88.99.5"', reason: 'Our scanner ' + ODD, until: 0});
    h.check('the count', /^Last 24 h: 12 alerts of this rule and agent; 12 would be set aside, 0 left\.$/.test(await result('kbTest', /^Last/)), await h.text('#kbTest'));
    await h.fill('#kbCond', 'data.srcip:"192.0.2.99"');
    await h.click({in: F, text: 'Test on the last 24 hours'});
    await result('kbTest', /; 0 would be set aside, 12 left/);
    await state({idx_fail: {status: 500, message: 'shard broken', times: 5}});
    await h.click({in: F, text: 'Test on the last 24 hours'});
    h.check('a failed count is no zero', !/set aside/.test(await result('kbTest', /could not|answered|500/)));
    await state({idx_fail: null});
    await h.fill('#kbCond', '');
    await h.select('#kbUntil', '7d');
    let r = await h.clickApi(save, KNOWN);
    h.equal('what is sent', Object.assign({}, r.json.rule, {until: 0}), {rule: '5763', agent: '001', condition: '', reason: 'Our scanner ' + ODD, until: 0, id: '', enabled: true});
    await h.toast(/Saved/);
    await h.modalClosed();
    let k = (await stored()).known_benign;
    h.check('it ends in 7 days', Math.abs(k[0].until - Date.now() / 1000 - 7 * 86400) < 300, JSON.stringify(k));
    h.check('the row', /5763 001 Whole incident Our scanner <b>x<\/b>/.test(await h.text('#aiKnownTable tbody tr')), await h.text('#aiKnownTable tbody tr'));
    h.equal('text typed in another section is still there', await h.value('#aiNeverBlock'), '8.8.4.4');
    await ready('Settings');

    // edit: chips, the stored end date
    await h.click(kRow(1, 'Edit'));
    await h.modalOpen(/^Edit known benign rule$/);
    h.equal('the form shows the rule', await vals('kbRule', 'kbAgent', 'kbReason', 'kbUntil'), ['5763', '001', 'Our scanner ' + ODD, String(k[0].until)]);
    await h.until(() => document.querySelectorAll('#kbChips .ai-chip').length > 1);
    const chip = await h.eval(() => [...document.querySelectorAll('#kbChips .ai-chip')].map(b => b.innerText.trim()).find(t => /srcip/.test(t)));
    await h.click({in: '#kbChips', text: chip});
    h.equal('a chip becomes a term', await h.value('#kbCond'), 'data.srcip:"192.88.99.5"');
    const other = await h.eval(() => [...document.querySelectorAll('#kbChips .ai-chip')].map(b => b.innerText.trim()).find(t => !/srcip/.test(t)));
    await h.click({in: '#kbChips', text: other});
    h.check('the next one is joined with AND', /^data\.srcip:"192\.88\.99\.5" AND \S+:".+"$/.test(await h.value('#kbCond')), await h.value('#kbCond'));
    r = await h.clickApi(save, KNOWN);
    h.equal('the same rule is changed', [r.status, r.json.rule.id, r.json.rule.until], [200, k[0].id, k[0].until]);
    await h.toast(/Saved/);
    k = (await stored()).known_benign;
    h.equal('still one', [k.length, /AND/.test(k[0].condition)], [1, true]);
    await ready('Settings');

    // off, on, and a refusal
    await h.click('#aiKnownTable tbody input[type=checkbox]');
    await h.toast(/Saved/);
    h.equal('off', (await stored()).known_benign[0].enabled, false);
    await ready('Settings');
    await fault('POST /api/ai/known', 500, 'Disk full ' + ODD);
    allow(/ai\/known$/, 500, 'POST');
    await h.click('#aiKnownTable tbody input[type=checkbox]');
    await h.toast(/Disk full/);
    await ready('Settings');
    h.equal('the box shows what is stored', await h.eval(() => document.querySelector('#aiKnownTable tbody input').checked), false);
    await h.click(kRow(1, 'Edit'));
    await h.modalOpen(/^Edit known/);
    await h.click({in: F, text: 'Cancel'});
    await h.modalClosed();
    await h.click(kRow(1, 'Edit'));
    await h.modalOpen(/^Edit known/);
    r = await h.clickApi(save, KNOWN);
    h.equal('editing does not turn it on', r.json.rule.enabled, false);
    await h.toast(/Saved/);
    await ready('Settings');

    // a second one for every agent, sorting
    await h.click(inSec('known', 'Add known benign rule'));
    await h.fill('#kbRule', '*');
    await h.fill('#kbAgent', '*');
    await h.fill('#kbReason', 'A tool');
    await no(/needs a condition/);
    await h.fill('#kbCond', 'data.srcuser:"backup"');
    await h.select('#kbUntil', '0');
    await h.clickApi(save, KNOWN);
    await h.toast(/Saved/);
    await ready('Settings');
    h.check('any', /Any rule Any agent/.test(await h.text('#aiKnownTable tbody')) && /No expiry/.test(await h.text('#aiKnownTable tbody')));
    for (const [key, n] of [['Rule', 0], ['Agent', 1], ['Reason', 3], ['Added by', 4], ['Expires', 5]]) {
      await h.click({in: '#aiKnownTable thead', sel: 'th', text: key});
      const a = await h.column('#aiKnownTable tbody', n);
      await h.click({in: '#aiKnownTable thead', sel: 'th', text: key});
      const b = await h.column('#aiKnownTable tbody', n);
      h.check('sorted by ' + key, a.length === 2 && (key === 'Added by' || a.join('|') === b.slice().reverse().join('|')), a + ' / ' + b);
    }

    // delete
    const n = await h.eval(() => [...document.querySelectorAll('#aiKnownTable tbody tr')].findIndex(t => /Any rule/.test(t.innerText)) + 1);
    await h.click(kRow(n, 'Delete'));
    h.check('it asks', /Delete this known benign rule\?/.test(await h.confirm(false)));
    h.equal('No keeps it', (await stored()).known_benign.length, 2);
    await fault('POST /api/ai/known', 500, 'Disk full ' + ODD);
    await h.click(kRow(n, 'Delete'));
    await h.confirm(true);
    await h.toast(/Disk full/);
    h.equal('a refusal keeps it', await h.count('#aiKnownTable tbody tr'), 2);
    await h.click(kRow(n, 'Delete'));
    await h.confirm(true);
    await h.toast(/Saved/);
    h.equal('only the other is left', (await stored()).known_benign.map(x => x.rule), ['5763']);
    await ready('Settings');
    // cancelled and closed forms store nothing
    for (const how of [() => h.click({in: F, text: 'Cancel'}), () => h.click('.modal-close'), () => h.press('Escape')]) {
      await h.click(inSec('known', 'Add known benign rule'));
      await h.fill('#kbReason', 'never');
      await how();
      await h.modalClosed();
    }
    h.equal('nothing more was stored', (await stored()).known_benign.length, 1);
    await xss('known benign rules');
  });

  /* ---- usage, limits, indexer, audit ---- */

  await h.test('token usage and limits', async () => {
    await begin(ON);
    h.check('no limit at first', /No limit/.test(await secText('usage')));
    await set('usage', [{user: 'admin ' + ODD, server: 'Main', model: 'mock-large', purpose: 'chat', tokens: 900}, {user: 'other', server: 'Second', model: 'mock-second', purpose: 'analysis', tokens: 50}]);
    for (const [id, v] of [['aiDaily', '1000'], ['aiMonthly', '2000'], ['aiUserDaily', '300'], ['aiUserMonthly', '400']]) await h.fill('#' + id, v);
    const s = await saved(inSec('limits', 'Save limits'));
    h.equal('what is sent', s, {daily_tokens: 1000, monthly_tokens: 2000, user_daily_tokens: 300, user_monthly_tokens: 400});
    await h.click({in: '#ai-panel', text: 'Refresh'});
    await ready('Settings');
    const t = await secText('usage');
    h.check('the totals against the limits', /95% of 1,000/.test(t) && /4[78]% of 2,000/.test(t), t);
    h.equal('a warning colour near the limit', await h.count('.ai-bar-hot') , 1);
    h.check('by purpose, server and user', /Main/.test(t) && /Second/.test(t) && t.includes('admin ' + ODD), t);
    h.check('the chart', await h.count('svg.ai-chart') === 1 && await h.eval(() => document.querySelectorAll('.ai-chart-bar').length) > 0);
    await xss('usage');
    for (const id of ['aiDaily', 'aiMonthly', 'aiUserDaily', 'aiUserMonthly']) await h.fill('#' + id, '-5');
    await saved(inSec('limits', 'Save limits'));
    h.equal('no number below 0', await vals('aiDaily', 'aiMonthly', 'aiUserDaily', 'aiUserMonthly'), ['0', '0', '0', '0']);
    h.check('0 is no limit', /No limit/.test(await secText('usage')));
  });

  await h.test('the indexer connection', async () => {
    await begin(ON);
    const again = inSec('indexer', 'Check again');
    h.check('connected', /Connected/.test(await secText('indexer')) && /jtwm-ai-ro/.test(await secText('indexer')) && !/idx-Secret-1/.test(await secText('indexer')), await secText('indexer'));
    await set('indexer', 'bad');
    await h.click(again);
    await h.until(() => /refused the account/.test(document.getElementById('aiIndexerBox').textContent));
    await set('indexer', null);
    await h.click(again);
    await h.until(() => /put its connection in this file/.test(document.getElementById('aiIndexerBox').textContent));
    await fault('GET /api/ai/indexer/status', 500, 'Broken ' + ODD);
    allow(/indexer\/status/, 500, 'GET');
    await h.click(again);
    await h.until(() => /Broken/.test(document.getElementById('aiIndexerBox').textContent));
    await show('Settings');
    await set('indexer', 'good');
    await h.click(again);
    await h.until(() => /Connected/.test(document.getElementById('aiIndexerBox').textContent));
  });

  await h.test('the audit log', async () => {
    await begin(ON);
    await set('audit', ['b-user', 'settings', JSON.stringify({changed: ['enabled'], note: ODD})]);
    await set('audit', ['a-user', 'tool', JSON.stringify({tool: 'count_alerts', args: JSON.stringify({query: B.nasty}), ok: false})]);
    await set('audit', ['c-user', 'zz ' + ODD, 'plain ' + B.nasty]);
    await show('Settings');
    const rows = () => h.column('#aiAuditTable tbody', 1);
    h.check('newest first, all there', (await rows()).slice(0, 3).join() === 'c-user,a-user,b-user', (await rows()).join());
    const t = await secText('audit');
    h.check('a failed step and hostile text', /Failed/.test(t) && t.includes('plain ' + B.nasty) && t.includes('zz ' + ODD), t.slice(0, 600));
    await xss('audit');
    await h.click({in: '#aiAuditTable thead', sel: 'th', text: 'User'});
    const up = await rows();
    h.check('sorted by user', up.join() === up.slice().sort((a, b) => a.localeCompare(b)).join(), up.join());
    await h.click({in: '#aiAuditTable thead', sel: 'th', text: 'Action'});
    await h.click({in: '#aiAuditTable thead', sel: 'th', text: 'Time'});
    await h.click({in: '#aiAuditTable thead', sel: 'th', text: 'Time'});
    await fault('GET /api/ai/audit', 500, 'Broken ' + ODD);
    allow(/ai\/audit/, 500, 'GET');
    await show('Settings');
    await h.until(() => /Broken/.test(document.getElementById('aiAuditBox').textContent));
    h.check('an unread log is an error', !/Nothing yet/.test(await h.text('#aiAuditBox')));
  });

  /* ================================================ incidents ================================================ */

  const col = (id, n) => h.column(`#${id} tbody`, n);
  const incRow = async (rule, text, sel) => {
    const n = await h.eval(r => [...document.querySelectorAll('#aiIncTable tbody tr')].findIndex(t => t.querySelector('.ai-rid') && t.querySelector('.ai-rid').textContent === r) + 1, rule);
    if (!n) throw new Error('no row of rule ' + rule + ': ' + await h.text('#aiIncBox'));
    return {in: `#aiIncTable tbody tr:nth-child(${n})`, text, sel};
  };
  const rids = () => h.eval(() => [...document.querySelectorAll('#aiIncTable .ai-rid')].map(e => e.textContent));
  const rulesAre = want => h.until(w => [...document.querySelectorAll('#aiIncTable .ai-rid')].map(e => e.textContent).sort().join() === w, want.slice().sort().join());
  /** Every sortable column of a grid, both directions. */
  const sorts = async (id, labels, value) => {      // value: what of a cell is sorted by, when it shows more
    const of = value || (x => x);
    for (const label of labels) {
      const head = {in: `#${id} thead`, sel: 'th', text: label};
      const n = await h.eval((i, l) => [...document.querySelectorAll('#' + i + ' th')].findIndex(t => t.innerText.trim() === l), id, label);
      await h.click(head);
      const up = (await h.eval((i, k) => [...document.querySelectorAll('#' + i + ' tbody tr')].map(t => t.children[k].innerText.trim()), id, n)).map(of);
      await h.click(head);
      const down = (await h.eval((i, k) => [...document.querySelectorAll('#' + i + ' tbody tr')].map(t => t.children[k].innerText.trim()), id, n)).map(of);
      h.check(`${id}: ${label} sorts both ways`, up.length > 1 && up.join('|') === down.slice().reverse().join('|') || new Set(up).size < up.length && up[0] === down[down.length - 1], up.join('|') + ' // ' + down.join('|'));
      h.check(`${id}: ${label} is marked`, await h.eval((i, k) => document.querySelectorAll('#' + i + ' th')[k].classList.contains('desc'), id, n));
    }
  };
  const all = async () => { await h.select('#aiHours', '72'); await h.select('#aiMinLevel', '5'); await rulesAre(['100200', '40112', '5763', '5712', '31151', '550']); };

  await h.test('incidents: period, level and filters', async () => {
    await begin(ON, 'Incidents');
    await rulesAre(['100200', '40112', '5763']);
    h.equal('the count', await h.text('#aiIncCount'), '3 / 3');
    let at = h.mark();
    await all();
    h.check('the period and level are asked for', h.since(at, /ai\/incidents\?hours=72&min_level=5$/).length === 1, h.since(at, /incidents/).map(r => r.path).join());
    h.check('hostile text is shown as text', (await h.text(await h.eval(() => '#aiIncTable tbody'))).includes(B.nasty));
    await xss('incidents');
    await sorts('aiIncTable', ['Level', 'Rule', 'Agent', 'ID', 'Alerts', 'Last alert']);
    await h.click({in: '#aiIncTable thead', sel: 'th', text: 'AI opinion'});
    await h.click({in: '#aiIncTable thead', sel: 'th', text: 'Alerts'});
    h.equal('numbers sort as numbers', (await rids()).slice(-2), ['5763', '31151']);
    // search: rule, text, agent; characters of HTML do no harm
    for (const [q, want] of [['5763', ['5763']], ['WEB-01', ['5763', '31151']], [ODD, ['100200']], ['zz ' + ODD, []], ['  ', ['100200', '40112', '5763', '5712', '31151', '550']]]) {
      await h.fill('#aiIncSearch', q);
      await rulesAre(want);
      if (!want.length) h.check('nothing found is said', /No incident matches the filters/.test(await h.text('#aiIncBox')));
    }
    h.equal('the sorting stays while searching', await h.eval(() => document.querySelector('#aiIncTable th.asc').innerText.trim()), 'Alerts');
    await h.fill('#aiIncSearch', '');
    await h.select('#aiIncAgent', '005');
    await rulesAre(['5712', '550']);
    await h.select('#aiHours', '24');
    await rulesAre(['550']);
    h.equal('the agent stays chosen after a new period', await h.value('#aiIncAgent'), '005');
    await h.select('#aiHours', '72');
    await h.select('#aiIncAgent', '');
    await rulesAre(['100200', '40112', '5763', '5712', '31151', '550']);
    await set('analysis', {row: {rule_id: '5763', agent_id: '001'}});
    await set('analysis', {row: {rule_id: '40112', agent_id: '002'}, result: {verdict: 'benign', confidence: 'low'}});
    await h.click({in: '#ai-panel', text: 'Refresh'});
    await ready('Incidents');
    h.equal('Refresh goes back to the start values', await h.value('#aiHours'), '24');
    await rulesAre(['100200', '40112', '5763']);
    for (const [v, want] of [['malicious', ['5763']], ['benign', ['40112']], ['suspicious', []], ['unclear', []], ['none', ['100200']], ['', ['100200', '40112', '5763']]]) {
      await h.select('#aiIncVerdict', v);
      await rulesAre(want);
    }
    // an indexer that fails is not "no alerts", and a filter does not bring the old rows back
    await state({idx_fail: {status: 500, message: 'shard broken ' + ODD, times: 50}});
    allow(/ai\/incidents\?/, 502, 'GET');
    await h.select('#aiHours', '6');
    await h.until(() => !!document.querySelector('#aiIncBox .alert-error'));
    h.check('the error as text', (await h.text('#aiIncBox')).includes('shard broken'), await h.text('#aiIncBox'));
    await h.fill('#aiIncSearch', '5');
    h.equal('no rows of the answer before', await h.count('#aiIncTable'), 0);
    await state({idx_fail: null});
    await h.fill('#aiIncSearch', '');
    await h.select('#aiHours', '168');
    await rulesAre(['100200', '40112', '5763', '5712']);
    // the answer of an older question comes last
    await ctl({match: 'GET /api/ai/incidents\\?hours=6&', delay: 2});
    at = h.mark();
    await h.select('#aiHours', '6');
    await h.select('#aiHours', '72');
    await rulesAre(['100200', '40112', '5763', '5712']);
    await h.api(/incidents\?hours=6&/, at);
    await h.eval(() => new Promise(r => setTimeout(r, 300)));
    h.check('the late answer changes nothing', (await rids()).includes('5712'));
    await h.select('#aiMinLevel', '14');
    five ? await rulesAre(['100200']) : await h.until(() => /No alerts at this level in this period/.test(document.getElementById('aiIncBox').textContent));
  });

  const STATE = /POST \/api\/ai\/incidents\/state$/;
  await h.test('closing and reopening an incident', async () => {
    await begin(ON, 'Incidents');
    await rulesAre(['100200', '40112', '5763']);
    await h.click(await incRow('5763', 'Close'));
    h.check('it asks', /Close this incident as a false positive\?/.test(await h.confirm(false)));
    h.equal('No sends nothing', h.requests.filter(r => STATE.test(r.method + ' ' + r.path)).length, 0);
    await fault('POST /api/ai/incidents/state', 500, 'Disk full ' + ODD);
    allow(/incidents\/state/, 500, 'POST');
    await h.click(await incRow('5763', 'Close'));
    await h.confirm(true);
    await h.toast(/Disk full/);
    h.check('a refusal leaves it open', (await rids()).includes('5763'));
    const at = h.mark();
    await h.click(await incRow('5763', 'Close'));
    await h.confirm(true);
    h.equal('what is sent', (await h.api(STATE, at)).json, {rule_id: '5763', agent_id: '001', action: 'close'});
    await rulesAre(['100200', '40112']);
    await h.select('#aiIncStatus', 'closed');
    await rulesAre(['5763']);
    h.check('marked', /Closed by hand/.test(await h.text('#aiIncBox')));
    await h.select('#aiHours', '6');
    await rulesAre(['5763']);
    h.check('the server kept it, with the name', await h.eval(() => /Closed by soc-analyst until/.test(document.querySelector('#aiIncTable .ai-closed').title)), await h.eval(() => document.querySelector('#aiIncTable .ai-closed').title));
    h.equal('what is sent', (await h.clickApi(await incRow('5763', 'Reopen'), STATE)).json, {rule_id: '5763', agent_id: '001', action: 'reopen'});
    await h.until(() => /No incident matches/.test(document.getElementById('aiIncBox').textContent));
    await h.select('#aiIncStatus', '');
    await rulesAre(['100200', '40112', '5763']);
  });

  await h.test('a known benign rule from an incident', async () => {
    await begin(ON, 'Incidents');
    await rulesAre(['100200', '40112', '5763']);
    await h.click(await incRow('5763', 'Known benign'));
    await h.modalOpen(/^Add known benign rule$/);
    h.equal('the rule and agent are filled in', await vals('kbRule', 'kbAgent'), ['5763', '001']);
    await h.fill('#kbReason', 'Our scanner ' + ODD);
    await h.clickApi({in: F, text: 'Save'}, KNOWN);
    await h.toast(/Saved/);
    await rulesAre(['100200', '40112']);
    await h.select('#aiIncStatus', 'known');
    await rulesAre(['5763']);
    h.check('marked, with the reason', /Known benign/.test(await h.text('#aiIncTable .ai-closed')) && (await h.eval(() => document.querySelector('#aiIncTable .ai-closed').title)).includes('Our scanner ' + ODD));
    await xss('the reason in a title');
  });

  /* ---- an analysis ---- */

  const ANALYZE = /POST \/api\/ai\/analyze$/;
  await h.test('an analysis, followed live', async () => {
    await begin(ON, 'Incidents');
    await rulesAre(['100200', '40112', '5763']);
    await state({llm: {delay: 0.5, wait: 1, think: 2.5}});
    await h.select('#aiServer', 'Second');
    await fault('POST /api/ai/analyze', 429, 'Token limit reached ' + ODD);
    allow(/ai\/analyze/, 429, 'POST');
    await h.click(await incRow('5763', 'Analyse'));
    await h.toast(/Token limit reached/);
    h.check('the button works again', await h.eval(() => [...document.querySelectorAll('#aiIncTable button')].every(b => !b.disabled)));
    h.equal('no dialog after a refusal', await h.count('#modal.show'), 0);
    await rulesAre(['100200', '40112', '5763']);
    const r = await h.clickApi(await incRow('5763', 'Analyse'), ANALYZE);
    h.equal('what is sent', r.json, {rule_id: '5763', agent_id: '001', lang: 'en', server: 'Second', hours: 24});
    await h.toast(/Analysis started/);
    await h.modalOpen(/^AI analysis$/);
    await h.until(() => document.querySelectorAll('#aiLiveSteps li').length > 0);
    await h.until(() => /thinking/.test((document.getElementById('aiLiveStatus') || {}).textContent) && !document.getElementById('aiLiveThinkBox').hidden);
    h.check('the thinking is shown as text', await h.eval(() => document.getElementById('aiLiveThinkBox').open && !document.querySelector('#aiLiveThink img')));
    await h.click('#aiLiveThinkBox summary');
    h.equal('it folds', await h.eval(() => document.getElementById('aiLiveThinkBox').open), false);
    await h.until(() => /writing its answer/.test((document.getElementById('aiLiveStatus') || {}).textContent) && document.getElementById('aiLiveText').textContent.length > 0);
    h.equal('a fold the reader closed stays closed', await h.eval(() => document.getElementById('aiLiveThinkBox').open), false);
    h.check('running in the list', /Analysing/.test(await h.text('#aiAnaTable')));
    await h.until(() => /Confidence: High/.test(document.getElementById('modalBody').textContent));
    const t = await h.text(M);
    h.check('the result', /Malicious/.test(t) && /AI opinion, not a verified fact/.test(t) && /Key findings/.test(t) && /Recommended actions/.test(t) && /When this would be harmless/.test(t), t.slice(0, 900));
    h.check('an address the evidence does not hold is pointed out', /may have made them up\): .*198\.51\.100\.77/.test(t));
    h.check('the model\'s HTML is text', t.includes('Finding ' + B.nasty) && t.includes('Block the address ' + B.nasty));
    h.check('the second server did it', /Second \/ mock-second/.test(t));
    await h.click({in: M, sel: 'summary', text: 'Evidence sent to the model'});
    h.check('the evidence opens', await h.eval(() => { const p = document.querySelector('#modalBody .ai-evidence pre'); return p.getClientRects().length > 0 && /192\.88\.99\.5/.test(p.textContent); }));
    await xss('an analysis');
    await h.until(() => document.querySelector('#aiIncTable .ai-v-malicious') && document.querySelector('#aiAnaTable .ai-v-malicious'));
    await h.click({in: F, text: 'Close'});
    await h.modalClosed();
    await h.click(await incRow('5763', null, 'td a'));
    await h.modalOpen(/^AI analysis$/);
    await h.until(() => /Confidence: High/.test(document.getElementById('modalBody').textContent));
    await h.click('.modal-close');
  });

  await h.test('closing the dialog of a running analysis', async () => {
    await begin(ON, 'Incidents');
    await rulesAre(['100200', '40112', '5763']);
    await state({llm: {delay: 0.8}});
    await h.click(await incRow('5763', 'Analyse'));
    await h.until(() => /thinking|writing/.test((document.getElementById('aiLiveStatus') || {}).textContent));
    // the same incident a second time, and a third analysis
    await h.press('Escape');
    await h.modalClosed();
    allow(/ai\/analyze/, 409, 'POST');
    await h.click(await incRow('5763', 'Analyse'));
    await h.toast(/analysed already/);
    const at = h.mark();
    await h.eval(() => new Promise(r => setTimeout(r, 3000)));
    const polls = h.since(at, /GET \/api\/ai\/analyses\/\d+$/).length;
    h.check('no question every second once it is closed', polls <= 1, polls);
    // another dialog is not overwritten by the running one
    await h.click(await incRow('40112', 'Known benign'));
    await h.fill('#kbReason', 'typing here');
    for (let i = 0; i < 80 && !(await h.count('#aiIncTable .ai-v-malicious')); i++) await h.eval(() => new Promise(r => setTimeout(r, 250)));
    h.check('the opinion is in the list', await h.count('#aiIncTable .ai-v-malicious') > 0);
    h.equal('the open form is untouched', await h.value('#kbReason'), 'typing here');
    await h.click('.modal-close');
    // one lost answer does not end the live view
    await state({llm: {delay: 0.6}});
    await h.click(await incRow('40112', 'Analyse'));
    await h.until(() => /thinking|writing/.test((document.getElementById('aiLiveStatus') || {}).textContent));
    await fault('GET /api/ai/analyses/\\d+$', 500, 'hiccup', {times: 2});
    allow(/ai\/analyses\/\d+/, 500, 'GET');
    await h.until(() => /Confidence: High/.test(document.getElementById('modalBody').textContent));
  });

  await h.test('an analysis that fails', async () => {
    await begin(ON, 'Incidents');
    await rulesAre(['100200', '40112', '5763']);
    await state({llm: {fail: [500, 'model crashed ' + ODD]}});
    await h.click(await incRow('5763', 'Analyse'));
    await h.until(() => document.querySelector('#modalBody .alert-error'));
    h.check('the reason as text', (await h.text(M)).includes('model crashed'), await h.text(M));
    await h.click({in: F, text: 'Close'});
    h.check('failed in the list', /Failed/.test(await h.text('#aiAnaTable')));
    await state({llm: {raw: 'I cannot answer ' + B.nasty}});
    await h.click(await incRow('40112', 'Analyse'));
    await h.until(() => /did not return a usable analysis/.test(document.getElementById('modalBody').textContent));
    await xss('a failed analysis');
    await h.click({in: F, text: 'Close'});
    await state({llm: {}});
    // part of the evidence could not be read
    await set('analysis', {row: {rule_id: '550', agent_id: '005'}, result: {evidence_errors: ['source: shard ' + ODD]}});
    await show('Incidents');
    await h.click({in: '#aiAnaTable tbody tr:nth-child(1)', text: 'View'});
    await h.until(() => /Part of the evidence could not be read/.test(document.getElementById('modalBody').textContent));
    h.check('which query', (await h.text(M)).includes('source: shard ' + ODD));
    await h.click({in: F, text: 'Close'});
    await fault('GET /api/ai/analyses/\\d+$', 500, 'Broken ' + ODD);
    allow(/ai\/analyses\/\d+/, 500, 'GET');
    await h.click({in: '#aiAnaTable tbody tr:nth-child(1)', text: 'View'});
    await h.until(() => /Broken/.test((document.querySelector('#modalBody .alert-error') || {}).textContent));
    await h.click('.modal-close');
    await set('analysis', {row: {rule_id: '1002', agent_id: '003', user: 'z-user ' + ODD, model: 'aa', trigger: 'auto'}, result: {verdict: 'benign', confidence: 'low'}});
    await show('Incidents');
    h.check('who started it', /Automatic/.test((await col('aiAnaTable', 5)).join()), (await col('aiAnaTable', 5)).join());
    await sorts('aiAnaTable', ['Time', 'Rule', 'Agent', 'AI opinion', 'Confidence', 'Started by', 'Model']);
    await fault('GET /api/ai/analyses$', 500, 'Broken ' + ODD);
    allow(/ai\/analyses$/, 500, 'GET');
    await show('Incidents');
    await h.until(() => /Broken/.test(document.getElementById('aiAnaBox').textContent));
    h.check('not "nothing yet"', !/Nothing yet/.test(await h.text('#aiAnaBox')));
  });

  /* ---- proposed responses ---- */

  await h.test('proposed responses', async () => {
    await begin(ON, 'Incidents');
    h.equal('nothing proposed, no card', await h.text('#aiPropBox'), '');
    const an = await set('analysis', {});
    const p1 = await set('proposal', {analysis: an, reason: 'why ' + ODD});
    await set('proposal', {analysis: an, action: 'quarantine_file', rule: '40112', params: {agent_id: '002', file: '/tmp/' + ODD, rule: 'Yara_' + ODD}});
    await set('proposal', {analysis: an, rule: '1', params: {agent_id: '001', ip: '192.88.99.6'}, decided: {status: 'done', verify: {state: 'refused', detail: 'agent said ' + ODD}}});
    await set('proposal', {analysis: an, rule: '2', params: {agent_id: '001', ip: '192.88.99.7'}, decided: {status: 'failed', result: {error: 'broken ' + ODD}}});
    await set('proposal', {analysis: an, rule: '3', params: {agent_id: '001', ip: '192.88.99.8'}, decided: {status: 'rejected', ago: 90000}});
    await show('Incidents');
    await h.until(() => document.querySelectorAll('#aiPropBox #aiPropTable tbody tr').length === 4);
    const t = await h.text('#aiPropBox');
    h.check('what each is', /Block an address/.test(t) && /Quarantine a file/.test(t) && t.includes('/tmp/' + ODD) && /Waiting for approval/.test(t) && t.includes('broken ' + ODD) && /Refused on the agent/.test(t) && t.includes('agent said ' + ODD), t);
    h.check('decided more than a day ago is not listed', !/192\.88\.99\.8/.test(t));
    await xss('proposals');
    await sorts('aiPropTable', ['Time', 'Response', 'Target', 'Rule', 'Status', 'On the agent']);
    const prow = async (re, text, box) => {
      const n = await h.eval((s, b) => [...document.querySelectorAll(b + ' tbody tr')].findIndex(r => new RegExp(s).test(r.innerText)) + 1, re.source, box || '#aiPropTable');
      return {in: `${box || '#aiPropTable'} tbody tr:nth-child(${n})`, text};
    };
    // ask first
    await set('seen', 'ar');
    await h.click(await prow(/99\.5/, 'Approve'));
    h.check('it asks', /Run this response now\?/.test(await h.confirm(false)));
    h.equal('No sends nothing', [(await set('seen', 'ar')).length, h.requests.filter(r => /approve$/.test(r.path)).length], [0, 0]);
    await h.click(await prow(/99\.5/, 'Approve'));
    const at = h.mark();
    if (five) {
      allow(/proposals\/\d+\/approve/, 502, 'POST');
      await h.confirm(true);
      await h.toast(/5\.0 removed the active-response API/);
      await h.until(() => /Failed/.test([...document.querySelectorAll('#aiPropTable tbody tr')].find(r => /99\.5/.test(r.innerText)).innerText));
      h.equal('nothing was sent', (await set('seen', 'ar')).filter(x => x.data).length <= 1, true);
    } else {
      await h.confirm(true);
      await h.toast(/Sent to the agent/);
      h.equal('the right one', (await h.api(/proposals\/\d+\/approve/, at)).path, `/api/ai/proposals/${p1}/approve`);
      const ar = await set('seen', 'ar');
      h.check('one command, to that agent, with that address', ar.length === 1 && /001/.test(JSON.stringify(ar[0].params)) && JSON.stringify(ar[0]).includes('192.88.99.5'), JSON.stringify(ar));
      await h.until(() => /Waiting for the agent/.test(document.getElementById('aiPropTable').innerText));
      h.check('who decided', /\(soc-analyst\)/.test(await h.text('#aiPropTable')));
      await h.clickApi(await prow(/99\.5/, 'Check now'), /proposals\/\d+\/verify/);
      await fault('POST /api/ai/proposals/\\d+/verify', 502, 'indexer gone ' + ODD);
      allow(/proposals\/\d+\/verify/, 502, 'POST');
      await h.click(await prow(/99\.5/, 'Check now'));
      await h.toast(/indexer gone/);
    }
    // reject, from the table
    await fault('POST /api/ai/proposals/\\d+/reject', 409, 'Someone else decided ' + ODD);
    allow(/proposals\/\d+\/reject/, 409, 'POST');
    await h.click(await prow(/Quarantine/, 'Reject'));
    await h.toast(/Someone else decided/);
    await h.click(await prow(/Quarantine/, 'Reject'));
    await h.toast(/Rejected/);
    await h.until(() => /Rejected/.test([...document.querySelectorAll('#aiPropTable tbody tr')].find(r => /Quarantine/.test(r.innerText)).innerText));

    // in the dialog of the analysis: sorting there leaves the page alone, and the dialog comes back after the question
    await set('proposal', {analysis: an, params: {agent_id: '001', ip: '192.88.99.9'}});
    const other = await set('analysis', {row: {rule_id: '40112', agent_id: '002'}});
    await set('proposal', {analysis: other, rule: '40112', params: {agent_id: '002', ip: '192.88.99.10'}});
    await show('Incidents');
    await h.until(() => /99\.10/.test(document.getElementById('aiPropBox').innerText));
    const D = '#aiAnaPropTable';
    await h.click(await prow(/99\.9 /, 'x').then(o => ({in: o.in, sel: 'a'})));
    await h.modalOpen(/^AI analysis$/);
    await h.until(() => /99\.9/.test((document.getElementById('aiAnaPropTable') || {}).innerText));
    const before = await h.eval(() => document.querySelectorAll('#aiPropTable tbody tr').length);
    await h.click({in: D + ' thead', sel: 'th', text: 'Rule'});
    h.equal('the table on the page keeps its rows', await h.eval(() => document.querySelectorAll('#aiPropTable tbody tr').length), before);
    h.check('the table of the dialog is sorted', await h.eval(() => !!document.querySelector('#aiAnaPropTable th.asc')) && !/99\.10/.test(await h.text(D)));
    await h.click(await prow(/99\.9/, 'Approve', D));
    await h.confirm(false);
    await h.modalOpen(/^AI analysis$/);
    await h.until(() => /99\.9/.test((document.getElementById('aiAnaPropTable') || {}).innerText));
    await h.click(await prow(/99\.9/, 'Reject', D));
    await h.toast(/Rejected/);
    await h.until(() => /Rejected/.test([...document.querySelectorAll('#aiAnaPropTable tbody tr')].map(r => r.innerText).find(x => /99\.9/.test(x))));
    if (!five) await h.clickApi(await prow(/99\.5/, 'Check now', D), /proposals\/\d+\/verify/);
    else {                                   // sent before the manager was upgraded to 5.x
      await fault('POST /api/ai/proposals/\\d+/verify', 502, 'indexer gone ' + ODD);
      allow(/proposals\/\d+\/verify/, 502, 'POST');
      await h.click(await prow(/99\.6/, 'Check now', D));
      await h.toast(/indexer gone/);
    }
    await h.until(() => !!document.getElementById('aiAnaPropTable'));
    await h.click({in: F, text: 'Close'});
    await h.modalClosed();
    await fault('GET /api/ai/proposals$', 500, 'Broken ' + ODD);
    allow(/ai\/proposals$/, 500, 'GET');
    await show('Incidents');
    await h.until(() => /Broken/.test(document.getElementById('aiPropBox').textContent));
  });

  await h.test('an analysis that proposes a response', async () => {
    await begin(ON, 'Incidents');
    await rulesAre(['100200', '40112', '5763']);
    await state({llm: {answer: {proposed_responses: ['block_source']}}});
    await h.click(await incRow('5763', 'Analyse'));
    await h.until(() => /Confidence: High/.test(document.getElementById('modalBody').textContent));
    for (let i = 0; i < 100 && (await set('read', ["SELECT count(*) FROM analysis WHERE status='running'"]))[0][0]; i++) await new Promise(r => setTimeout(r, 200));
    const saw = (await set('read', ['SELECT status, result, evidence FROM analysis'])).map(r => r[0] + ' ' + String(r[1]).slice(-60) + ' ' + (/"source": \{.{0,300}/.exec(r[2]) || [''])[0]);
    const n = (await set('read', ['SELECT count(*) FROM proposal']))[0][0];
    if (five) h.equal('Wazuh 5 has no response to propose', n, 0);
    if (n) await h.until(() => /99\.5/.test(document.getElementById('aiPropBox').innerText) && /99\.5/.test(document.getElementById('aiAnaProps').innerText));
    h.check('the proposal is on the page without a reload', five || n > 0, saw);
    await h.click('.modal-close');
    await state({llm: {}});
  });

  /* ================================================ cases ================================================ */

  const INTEL = {intel: {misp: {enabled: true, url: B.base + '/misp', api_key: 'misp-Secret-1'}, cortex: {enabled: true, url: B.base + '/cortex', api_key: 'cortex-Secret-1', analyzers: ['AbuseIPDB_1_0']}}, chat_enabled: true};
  const CASE_STATE = /POST \/api\/ai\/cases\/\d+\/state$/, INVEST = /POST \/api\/ai\/cases\/\d+\/investigate$/;
  const firstCase = async settings => {
    await begin(Object.assign({}, ON, INTEL, settings), 'Incidents');
    await h.click({in: '#ai-panel', text: 'Group again now'});
    await h.until(() => document.querySelectorAll('#aiCaseTable tbody button').length === 1);
    return h.eval(() => document.querySelector('#aiCaseTable tbody td').innerText.slice(1));
  };
  const openCase = async id => {
    const n = await h.eval(i => [...document.querySelectorAll('#aiCaseTable tbody tr')].findIndex(r => r.children[0].innerText.trim() === '#' + i) + 1, id);
    await h.click({in: `#aiCaseTable tbody tr:nth-child(${n})`, text: 'Details'});
    await h.modalOpen(new RegExp('^Case #' + id + '$'));
    await h.until(() => /Investigation/.test(document.getElementById('modalBody').textContent));
  };

  await h.test('the list of cases', async () => {
    await begin(ON, 'Incidents');
    await h.until(() => !document.querySelector('#aiCaseBox .spinner'));
    h.check('none yet', /No case: no incidents shared/.test(await h.text('#aiCaseBox')), await h.text('#aiCaseBox'));
    await h.until(() => /Open cases/.test(document.getElementById('caseStats').textContent));
    const at = h.mark();
    await h.click({in: '#ai-panel', text: 'Group again now'});
    await h.api(/ai\/cases\?status=open&refresh=1$/, at);
    await h.until(() => document.querySelectorAll('#aiCaseTable tbody button').length === 1);
    await set('case', ['From a chat ' + B.nasty, 7, 'a-user ' + ODD, '# Note\nfound **it** ' + B.nasty, 'chat:1']);
    await set('case', ['Another', 3, 'b-user', 'n', 'chat:2']);
    await h.select('#aiCaseStatus', 'all');
    await h.until(() => document.querySelectorAll('#aiCaseTable tbody button').length === 3);
    h.check('hostile titles are text', (await h.text('#aiCaseBox')).includes('From a chat ' + B.nasty));
    await sorts('aiCaseTable', ['ID', 'Priority', 'Highest level', 'Case', 'Incident count', 'First alert', 'Last alert', 'Owner', 'Deadline']);
    await sorts('aiCaseTable', ['Status'], x => x.split(' (')[0]);
    await h.select('#aiCaseStatus', 'closed');
    await h.until(() => /No case/.test(document.getElementById('aiCaseBox').textContent));
    // an answer that comes late
    await ctl({match: 'GET /api/ai/cases\\?status=all', delay: 1.5});
    const m = h.mark();
    await h.select('#aiCaseStatus', 'all');
    await h.select('#aiCaseStatus', 'closed');
    await h.api(/cases\?status=all/, m);
    await h.eval(() => new Promise(r => setTimeout(r, 200)));
    h.check('the late one is dropped', /No case/.test(await h.text('#aiCaseBox')));
    await fault('GET /api/ai/cases\\?', 500, 'Broken ' + ODD);
    allow(/ai\/cases\?/, 500, 'GET');
    await h.select('#aiCaseStatus', 'open');
    await h.until(() => /Broken/.test(document.getElementById('aiCaseBox').textContent));
    h.check('an error is not "no case"', !/No case/.test(await h.text('#aiCaseBox')));
    await h.select('#aiCaseStatus', 'all');
    await h.until(() => document.querySelectorAll('#aiCaseTable tbody button').length === 3);
    // a case made from a chat
    const id = await h.eval(() => [...document.querySelectorAll('#aiCaseTable tbody tr')].find(r => /From a chat/.test(r.innerText)).children[0].innerText.slice(1));
    await openCase(id);
    h.check('the notes of the chat', /Notes from the AI chat/.test(await h.text(M)) && (await h.text(M)).includes(B.nasty));
    await xss('the notes of a chat');
    await h.click({in: F, text: 'Close', nth: 0});
    await h.modalClosed();
  });

  await h.test('one case', async () => {
    const id = await firstCase();
    await openCase(id);
    const t = await h.text(M);
    h.check('what it is made of', /Account: root/.test(t) && /Source address: 192\.88\.99\.5/.test(t) && /5763/.test(t) && /40112/.test(t) && /Not investigated yet/.test(t), t.slice(0, 900));
    await sorts('aiCaseMembers', ['Rule', 'Description', 'Agent', 'Alerts']);
    h.check('the time line starts with the oldest', await h.eval(() => document.querySelector('#aiCaseTimeline th').classList.contains('asc')));
    await sorts('aiCaseTimeline', ['Type', 'Agent', 'Rule', 'Event', 'Time']);
    // look the address up
    const look = {in: M, sel: 'a[title="Look up in MISP and Cortex"]'};
    h.equal('what is asked', (await h.clickApi(look, /intel\/lookup/)).json, {value: '192.88.99.5'});
    await h.until(() => /MISP/.test(document.getElementById('aiIntelOut').textContent) && /Cortex/.test(document.getElementById('aiIntelOut').textContent));
    h.check('what both say', /attributes in/.test(await h.text('#aiIntelOut')) && /AbuseIPDB_1_0/.test(await h.text('#aiIntelOut')), await h.text('#aiIntelOut'));
    await fault('POST /api/ai/intel/lookup', 400, 'Not public ' + ODD);
    allow(/intel\/lookup/, 400, 'POST');
    await h.click(look);
    await h.until(() => /Not public/.test(document.getElementById('aiIntelOut').textContent));
    await xss('a lookup');
    // state
    const closing = async () => { await h.click({in: F, text: 'Close the case'}); await h.modalOpen(/^Close the case$/); };
    await closing();
    await h.click('.modal-close');
    await h.modalClosed();
    await openCase(id);
    await closing();
    await h.click({in: F, text: 'Close the case'});
    await h.toast(/Choose a result first/);
    await h.click({in: F, text: 'Cancel'});
    await h.modalOpen(/^Case #/);
    await h.until(() => /Investigation/.test(document.getElementById('modalBody').textContent));
    await closing();
    await fault('POST /api/ai/cases/\\d+/state', 500, 'Disk full ' + ODD);
    allow(/cases\/\d+\/state/, 500, 'POST');
    await h.select('#caseResult', 'false_positive');
    await h.fill('#caseReason', 'a scanner ' + ODD);
    await h.click({in: F, text: 'Close the case'});
    await h.toast(/Disk full/);
    h.equal('what was typed stays', await vals('caseResult', 'caseReason'), ['false_positive', 'a scanner ' + ODD]);
    h.equal('what is sent', (await h.clickApi({in: F, text: 'Close the case'}, CASE_STATE)).json, {action: 'close', resolution: 'false_positive', reason: 'a scanner ' + ODD});
    await h.modalOpen(/^Case #/);
    await h.until(() => /Status\s*Closed/.test(document.getElementById('modalBody').innerText));
    await h.until(() => /No case/.test(document.getElementById('aiCaseBox').textContent));
    h.equal('what is sent', (await h.clickApi({in: F, text: 'Reopen'}, CASE_STATE)).json, {action: 'reopen'});
    await h.until(() => /Status\s*Open/.test(document.getElementById('modalBody').innerText));
    await h.click({in: F, text: 'Close', nth: 1}).catch(() => h.click('.modal-close'));
    await h.modalClosed();
    await fault('GET /api/ai/cases/\\d+$', 500, 'Broken ' + ODD);
    allow(/ai\/cases\/\d+$/, 500, 'GET');
    await h.click({in: '#aiCaseTable', text: 'Details'});
    await h.until(() => /Broken/.test(document.getElementById('modalBody').textContent));
    await h.click({in: F, text: 'Close'});
    await h.modalClosed();
  });

  await h.test('an investigation', async () => {
    const id = await firstCase({chat_enabled: false});
    await openCase(id);
    allow(/cases\/\d+\/investigate/, 409, 'POST');
    await h.click({in: F, text: 'Investigate'});
    h.check('the reason of a refusal', /chat/i.test(await h.toast(/chat/i)));
    await h.click('.modal-close');
    await h.eval(() => api('/ai/settings', 'POST', {chat_enabled: true}));
    await state({llm: {delay: 0.7}});
    await openCase(id);
    const r = await h.clickApi({in: F, text: 'Investigate'}, INVEST);
    h.equal('what is sent', r.json, {server: 'Main', lang: 'en'});
    await h.until(() => /Investigating\.\.\. [12] tool calls so far/.test(document.getElementById('modalBody').textContent));
    h.equal('no second start while it runs', await h.eval(() => [...document.querySelectorAll('#modalFooter button')].filter(b => /Investigate|Export|Markdown/.test(b.innerText)).length), 0);
    h.check('the steps', await h.count('#modalBody ol.ai-steps li') > 0);
    // closed while it runs: no more questions
    await h.press('Escape');
    await h.modalClosed();
    const at = h.mark();
    await h.eval(() => new Promise(x => setTimeout(x, 2600)));
    h.equal('a closed dialog asks nothing', h.since(at, /GET \/api\/ai\/cases\/\d+$/).length, 0);
    await openCase(id);
    if (/Investigating/.test(await h.text(M))) {
      await fault('GET /api/ai/cases/\\d+$', 500, 'hiccup', {times: 1});
      allow(/ai\/cases\/\d+$/, 500, 'GET');
    }
    await h.until(() => /Confidence:/.test(document.getElementById('modalBody').textContent));
    const t = await h.text(M);
    h.check('the report', /tool calls ·/.test(t) && await h.eval(() => !!document.querySelector('#modalBody .ai-report table, #modalBody table td')) && t.includes(B.nasty), t.slice(0, 1200));
    await xss('a report');

    // exports
    await ctl({clear: 1});
    await h.downloads();
    await h.click({in: F, text: 'Markdown'});
    await h.click({in: F, text: 'Export report (HTML)'});
    const files = await h.downloads();
    const md = files.find(f => /^case-\d+-\d{4}-\d\d-\d\d\.md$/.test(f.name)), html = files.find(f => /^case-\d+-.*\.html$/.test(f.name));
    h.check('the Markdown file', !!md && md.text.startsWith('# Case #' + id) && /\| 10:00 \| web-01 \|/.test(md.text) && !/follow-up/.test(md.text), md && md.text.slice(0, 500));
    h.check('the HTML file holds no live markup of an alert', !!html && /<!doctype html>/.test(html.text) && !/<img|<button|<svg|onclick/.test(html.text) && /&lt;img/.test(html.text), html && JSON.stringify(html.text.match(/.{60}(<img|<button|<svg|onclick).{60}/)));

    // again, refused and accepted
    await fault('POST /api/ai/cases/\\d+/investigate', 429, 'Token limit reached ' + ODD);
    allow(/cases\/\d+\/investigate/, 429, 'POST');
    await h.click({in: F, text: 'Investigate again'});
    await h.toast(/Token limit reached/);
    h.check('the report before is still there', /Confidence:/.test(await h.text(M)));
    await state({llm: {fail: [500, 'model crashed ' + ODD]}});
    await h.click({in: F, text: 'Investigate again'});
    await h.until(() => /model crashed/.test((document.querySelector('#modalBody .alert-error') || {}).textContent));
    h.equal('nothing to export then', await h.eval(() => [...document.querySelectorAll('#modalFooter button')].filter(b => /Export|Markdown/.test(b.innerText)).length), 0);
    await state({llm: {}});
    await h.click({in: F, text: 'Investigate again'});
    await h.until(() => document.querySelectorAll('#modalBody .ai-followup').length === 2);
    // a question for the chat
    const q = await h.eval(() => document.querySelectorAll('#modalBody .ai-followup')[1].innerText.trim());
    h.check('the question is text', q.includes(B.nasty), q);
    await h.click({in: M, sel: '.ai-followup', nth: 1});
    await h.modalClosed();
    await h.until(() => document.getElementById('aichat-panel').getClientRects().length > 0 && (document.getElementById('ai-input') || {}).value);
    h.equal('it waits in the chat, not sent', await h.value('#ai-input'), q);
    await h.fill('#ai-input', '');
    await xss('a question');
    await h.tab('ai');
  });

  /* ================================================ patch priorities ================================================ */

  const PS = /POST \/api\/ai\/patch\/settings$/;
  const pk = () => h.eval(() => [...document.querySelectorAll('#aiPatchGrid tbody tr')].filter(r => r.children.length > 3).map(r => r.children[3].innerText.split('\n')[0].trim()));
  const packs = async want => h.until(n => [...document.querySelectorAll('#aiPatchGrid tbody button')].length === n, want);

  await h.test('similar cases closed earlier', async () => {
    const id = await firstCase();
    const [members, entities] = (await set('read', ['SELECT members, entities FROM ai_case WHERE id=?', id]))[0];
    const nasty = B.nasty;
    const made = async (by, result, reason, ents) => set('sql', ['INSERT INTO case_decision (case_id, ts, by, resolution, reason, title, members, entities) VALUES (?,?,?,?,?,?,?,?)',
      id, Date.now() / 1000 - 86400, by, result, reason, 'earlier', ents ? '[]' : members, ents || '[]']);
    await openCase(id);
    h.check('nothing to list yet', !/Similar cases closed earlier/.test(await h.text(M)));
    await h.click('.modal-close'); await h.modalClosed();
    await made('alice', 'authorised', 'pentest ' + nasty);
    await made('bob', 'false_positive', 'the scanner', entities);
    await openCase(id);
    await h.until(() => document.querySelectorAll('#aiCasePast tbody tr').length === 2);
    const t = await h.text('#aiCasePast');
    h.check('result, reason, who and why', /Authorised activity/.test(t) && t.includes('pentest ' + nasty) && /alice/.test(t) && /Same rule on the same agent/.test(t) && /False alarm/.test(t) && /192\.88\.99\.5/.test(t), t);
    await xss('a reason');
    await sorts('aiCasePast', ['Case', 'Result', 'Reason', 'In common', 'Closed']);
    const from = h.mark();
    await h.click({in: '#aiCasePast', sel: 'button', nth: 0});
    await h.api(new RegExp('GET /api/ai/cases/' + id + '$'), from);
    await h.modalOpen(new RegExp('^Case #' + id + '$'));
    await h.click('.modal-close'); await h.modalClosed();
    await set('sql', ['DELETE FROM case_decision']);
  });

  await h.test('response plans', async () => {
    const id = await firstCase();
    const m = JSON.parse((await set('read', ['SELECT members FROM ai_case WHERE id=?', id]))[0][0])[0];
    const plans = async () => { await h.click({in: '#aiContent', text: 'Response plans'}); await h.modalOpen(/^Response plans$/); await h.until(() => !!document.getElementById('planGrid')); };
    const save = async () => (await h.clickApi({in: F, text: 'Save'}, /ai\/flows(\/\d+)?$/)).json;
    const step = i => '#planSteps .plan-step:nth-child(' + (i + 1) + ')';
    await openCase(id);
    h.check('nothing about plans while there is none', !/Response plans/.test(await h.text(M)));
    // the cross in the corner closes each of these dialogs, whatever was open before
    await h.click({in: '#aiCaseMembers', sel: 'button', nth: 0});
    await h.modalOpen(/^Blast radius$/);
    await h.click('.modal-close'); await h.modalClosed();
    await openCase(id);
    // the blast radius of an agent of the case, and back
    await h.click({in: '#aiCaseMembers', sel: 'button', nth: 0});
    await h.modalOpen(/^Blast radius$/);
    await h.click({in: F, text: 'Close'});
    await h.modalOpen(new RegExp('^Case #' + id + '$'));
    await h.click('.modal-close'); await h.modalClosed();
    await plans();
    h.check('no plan and no run yet', /No plan yet/.test(await h.text(M)) && /No plan has run yet/.test(await h.text(M)));
    // an example fills the form in, and is off
    await h.click({in: M, text: 'Malware or web shell found'});
    await h.modalOpen(/^New response plan$/);
    h.equal('the example', [await h.value('#planName'), await h.value('#planOn'), await h.value('#planLevel'), await h.count('#planSteps .plan-step')], ['Malware or web shell found', false, '12', 6]);
    await h.click({in: F, text: 'Cancel'});
    await h.modalOpen(/^Response plans$/);
    await h.until(() => !!document.getElementById('planGrid'));
    await h.click({in: F, text: 'New plan'});
    await h.modalOpen(/^New response plan$/);
    await h.click('.modal-close'); await h.modalClosed();
    await plans();
    // one of our own
    await h.click({in: F, text: 'New plan'});
    await h.modalOpen(/^New response plan$/);
    allow(/ai\/flows$/, 400, 'POST');
    await h.click({in: F, text: 'Save'});
    await h.toast(/Give the plan a name/);
    const name = 'Plan ' + B.nasty;
    await h.fill('#planName', name);
    await h.click({in: F, text: 'Save'});
    await h.toast(/Step 1: write 1 to 1000 characters/);
    await h.fill(step(0) + ' input[type=text]', 'Look at {agents} ' + ODD);
    await h.tick(step(0) + ' input[type=checkbox]', true);
    for (const k of ['note', 'priority', 'owner', 'notify', 'investigate', 'block']) {
      await h.click({in: M, text: 'Add a step'});
      const n = await h.count('#planSteps .plan-step');
      await h.select('#planSteps .plan-step:nth-child(' + n + ') select[aria-label="What to do"]', k);
    }
    await h.fill(step(1) + ' input[type=text]', 'note 1');
    await h.select(step(2) + ' select[aria-label=Priority]', '2');
    await h.fill(step(3) + ' input[type=text]', 'alice');
    await h.click(step(6) + ' button[title=Remove]');
    await h.click(step(5) + ' button[title=Remove]');
    await h.click(step(1) + ' button[title="Move up"]');
    await h.click(step(0) + ' button[title="Move down"]');
    await h.click(step(1) + ' button[title="Move up"]');
    h.equal('the first cannot go up, nor the last down', await h.eval((a, b) => [a, b].map(x => document.querySelector(x).disabled), step(0) + ' button[title="Move up"]', step(4) + ' button[title="Move down"]'), [true, true]);
    await h.fill('#planLevel', '');
    await h.fill('#planRules', m.rule_id + '\n1-5');
    await h.fill('#planAgents', m.agent_name.slice(0, 3).toUpperCase() + '*\n');
    await h.fill('#planWords', '');
    await h.tick('#planAgain', false);
    await h.click({in: F, text: 'Which past cases fit?'});
    await h.until(() => /Past cases that fit/.test(document.getElementById('planTry').innerText));
    h.check('the case of the incidents is among them', (await h.text('#planTry')).includes('#' + id));
    await h.fill('#planRules', '9-1');
    allow(/flows\/preview/, 400, 'POST');
    await h.click({in: F, text: 'Which past cases fit?'});
    await h.until(() => /a rule ID or a range/.test(document.getElementById('planTry').innerText));
    await h.fill('#planRules', m.rule_id);
    const sent = await save();
    h.equal('what is sent', [sent.name, sent.enabled, sent.reopened, sent.cond, sent.steps.map(s => s.do)], [name, true, false, {level: 0, rules: [m.rule_id], agents: [m.agent_name.slice(0, 3).toUpperCase() + '*'], words: []}, ['note', 'task', 'priority', 'owner', 'notify']]);
    await h.modalOpen(/^Response plans$/);
    await h.until(() => document.querySelectorAll('#planGrid tbody tr').length === 1);
    h.check('the list', (await h.text('#planGrid')).includes(name) && /On/.test(await h.text('#planGrid')) && (await h.text('#planGrid')).includes(m.rule_id));
    await xss('the plans');
    await h.click({in: '#planGrid', text: 'Edit'});
    await h.modalOpen(/^Edit the response plan$/);
    await h.click('.modal-close'); await h.modalClosed();
    await plans();
    // changed by someone else meanwhile
    await h.click({in: '#planGrid', text: 'Edit'});
    await h.modalOpen(/^Edit the response plan$/);
    await set('sql', ['UPDATE flow SET updated=updated+5']);
    allow(/ai\/flows\/\d+$/, 409, 'PUT');
    await h.click({in: F, text: 'Save'});
    await h.toast(/Someone else changed this plan/);
    await h.click({in: F, text: 'Cancel'});
    await h.modalOpen(/^Response plans$/);
    await h.until(() => !!document.getElementById('planGrid'));
    await h.click({in: '#planGrid', text: 'Edit'});
    await h.modalOpen(/^Edit the response plan$/);
    await h.tick('#planOn', false);
    await save();
    await h.modalOpen(/^Response plans$/);
    await h.until(() => /Off/.test((document.querySelector('#planGrid tbody') || {}).innerText || ''));
    // a second one, to sort
    await set('sql', ["INSERT INTO flow (name, enabled, since, reopened, cond, steps, updated, by) VALUES ('Another', 1, 9e12, 0, '{\"level\":16,\"rules\":[],\"agents\":[],\"words\":[\"a\"]}', '[{\"do\":\"block\"}]', 5, 'bob')"]);
    await h.click('.modal-close'); await h.modalClosed();
    await plans();
    await sorts('planGrid', ['Plan', 'Status', 'Changed']);
    await sorts('planGrid', ['Steps'], Number);
    await h.click('.modal-close'); await h.modalClosed();
    // on the case
    await openCase(id);
    await h.select('#casePlan', String((await set('read', ['SELECT id FROM flow WHERE name=?', name]))[0][0]));
    await h.click({in: M, text: 'Run this plan now'});
    h.check('it asks first, as text', (await h.confirm(false)).includes(name));
    await h.modalOpen(new RegExp('^Case #' + id + '$'));
    await h.until(() => !!document.getElementById('casePlan'));
    await h.select('#casePlan', String((await set('read', ['SELECT id FROM flow WHERE name=?', name]))[0][0]));
    await h.click({in: M, text: 'Run this plan now'});
    await h.confirm(true);
    await h.modalOpen(new RegExp('^Case #' + id + '$'));
    await h.until(() => !!document.getElementById('casePlanRuns'));
    const t = await h.text(M);
    h.check('what it did', /note 1/.test(t) && t.includes('Look at ') && t.includes(ODD) && /no notification channel is on/.test(await h.text('#casePlanRuns')) && await h.value('#caseOwner') === 'alice', t.slice(0, 1500));
    await xss('a plan in the case');
    await set('sql', ["INSERT INTO flow_run (ts, flow_id, name, case_id, opened, by, results) VALUES (5, 1, 'Another', ?, 0, 'plan', '[{\"do\":\"block\",\"result\":\"failed: x\"}]')", id]);
    await h.click('.modal-close'); await h.modalClosed();
    await openCase(id);
    await sorts('casePlanRuns', ['Time', 'Plan', 'Run by']);
    await h.click('.modal-close'); await h.modalClosed();
    await plans();
    await sorts('planRuns', ['Time', 'Plan', 'Run by']);
    await h.click({in: '#planRuns thead', sel: 'th', text: 'Case'});
    await h.click({in: '#planRuns', sel: 'button', nth: 0});
    await h.modalOpen(new RegExp('^Case #' + id + '$'));
    await h.click('.modal-close'); await h.modalClosed();
    await plans();
    await h.click({in: '#planGrid', sel: 'button[title=Delete]', nth: 0});
    await h.confirm(false);
    await h.modalOpen(/^Response plans$/);
    for (const left of [1, 0]) {
      await h.until(() => !!document.querySelector('#planGrid button[title=Delete]'));
      await h.click({in: '#planGrid', sel: 'button[title=Delete]', nth: 0});
      await h.confirm(true);
      await h.modalOpen(/^Response plans$/);
      await h.until(n => document.querySelectorAll('#planGrid button[title=Delete]').length === n && !document.querySelector('#planBox .spinner'), left);
    }
    await h.click('.modal-close'); await h.modalClosed();
    await fault('GET /api/ai/flows', 500, 'Broken ' + ODD);
    allow(/ai\/flows/, 500, 'GET');
    await h.click({in: '#aiContent', text: 'Response plans'});
    await h.modalOpen(/^Response plans$/);
    await h.until(() => /Broken/.test(document.getElementById('planBox').innerText));
    await h.click({in: F, text: 'Close'});
    await h.modalClosed();
  });

  await h.test('evaluating a model', async () => {
    const EVAL = /POST \/api\/ai\/eval$/, LIST = /GET \/api\/ai\/eval$/;
    await begin({llm_servers: [MAIN, {name: 'Small', url: B.base + '/nasty/v1', model: 'm ' + B.nasty}], default_llm: 'Main', enabled: true});
    await h.eval(() => fetch('/api/ai/eval'));
    await set('sql', ['DELETE FROM model_eval']);
    const open = async () => { await h.click(inSec('llm', 'Evaluate a model')); await h.modalOpen(/^Evaluate a model$/); await h.until(() => /Compared with what people decided/.test(document.getElementById('evalOut').textContent)); };
    const ended = n => h.until(k => !document.getElementById('evalStart').disabled && (document.querySelectorAll('#evalGrid tbody tr').length === k), n);
    await open();
    h.check('nothing yet', /No case that was analysed/.test(await h.text('#evalAgree')) && !(await h.count('#evalGrid')));
    h.equal('the default server is chosen', await h.value('#evalServer'), 'Main');
    // a model that answers "benign" to everything misses the attacks
    await state({llm: {wait: 0.4, answer: {verdict: 'benign', summary: 'Harmless ' + B.nasty + ', see 203.0.113.250'}}});
    const q = await h.clickApi('#evalStart', EVAL);
    h.equal('what is sent', q.json, {server: 'Main', lang: 'en'});
    h.check('no second start meanwhile', await h.eval(() => document.getElementById('evalStart').disabled));
    await h.until(() => document.querySelectorAll('#evalGrid tbody td').length > 3);
    h.check('it shows where it is', /Running/.test(await h.text(M)), await h.text(M));
    await ended(12);
    let t = await h.text(M);
    h.check('the figures', /Done\s*12 \/ 12/.test(t) && /Missed attacks\s*7/.test(t) && /Answers with invented addresses\s*12/.test(t) && t.includes('Harmless ' + B.nasty), t.slice(0, 1200));
    await xss('an evaluation');
    await sorts('evalGrid', ['Incident', 'Right answer', 'Verdict', 'Result', 'Time']);
    // stopped by hand, with the other server
    await h.select('#evalServer', 'Small');
    await state({llm: {wait: 1, answer: {verdict: 'malicious'}}});
    await h.clickApi('#evalStart', EVAL);
    await h.click({in: '#evalOut', text: 'Stop'});
    await h.toast(/It stops after the question it is at/);
    await h.until(() => /Stopped/.test(document.querySelector('#evalOut .ai-kv').textContent) && !document.getElementById('evalStart').disabled);
    await sorts('evalList', ['Time', 'Model', 'Right', 'Missed attacks', 'Time per question (median)']);
    const n = await h.eval(() => [...document.querySelectorAll('#evalList tbody tr')].findIndex(r => /mock-large/.test(r.textContent)) + 1);
    await h.click({in: `#evalList tbody tr:nth-child(${n})`, text: 'Details'});
    await h.until(() => /mock-large/.test(document.querySelector('#evalOut .pack-h').textContent));
    // compared with people
    const id = await set('case', ['A closed one', 10, 'alice', '', 'test']);
    await set('sql', ["INSERT INTO analysis (ts, rule_id, agent_id, status, verdict, model) VALUES (?, '5763', '001', 'done', 'benign', ?)", Date.now() / 1000 - 3600, 'm ' + B.nasty]);
    await set('sql', ['INSERT INTO case_decision (case_id, ts, by, resolution, reason, title, members, entities) VALUES (?,?,?,?,?,?,?,?)', id, Date.now() / 1000, 'alice', 'true_positive', 'x', 't', '[{"rule_id": "5763", "agent_id": "001"}]', '[]']);
    await h.click({in: F, text: 'Close'}); await h.modalClosed();
    await open();
    h.equal('one missed', await h.eval(() => [...document.querySelectorAll('#evalAgree tbody td')].slice(1).map(c => c.innerText)), ['1', '0', '1', '0', '0']);
    for (const [rule, verdict, result] of [['1', 'malicious', 'true_positive'], ['2', 'malicious', 'authorised'], ['3', 'unclear', 'false_positive']]) {   // a second model
      await set('sql', ["INSERT INTO analysis (ts, rule_id, agent_id, status, verdict, model) VALUES (?, ?, '002', 'done', ?, 'a model')", Date.now() / 1000 - 3600, rule, verdict]);
      await set('sql', ['INSERT INTO case_decision (case_id, ts, by, resolution, reason, title, members, entities) VALUES (?,?,?,?,?,?,?,?)', id, Date.now() / 1000, 'alice', result, 'x', 't', JSON.stringify([{rule_id: rule, agent_id: '002'}]), '[]']);
    }
    await h.click({in: F, text: 'Close'}); await h.modalClosed();
    await open();
    await h.until(() => document.querySelectorAll('#evalAgree tbody tr').length === 2);
    await sorts('evalAgree', ['Model', 'Compared', 'Same', 'Missed attacks', 'False alarms', 'Unclear']);
    await xss('the comparison');
    // refusals
    await h.eval(c => api('/ai/settings', 'POST', c), {daily_tokens: 10});
    allow(/ai\/eval$/, 429, 'POST');
    await h.clickApi('#evalStart', EVAL);
    await h.toast(/token limit is used up/);
    h.check('it can be started again', !(await h.eval(() => document.getElementById('evalStart').disabled)));
    await h.click({in: F, text: 'Close'}); await h.modalClosed();
    await fault('GET /api/ai/eval', 500, 'Broken ' + ODD);
    allow(/ai\/eval$/, 500, 'GET');
    await h.click(inSec('llm', 'Evaluate a model'));
    await h.until(() => /Broken/.test((document.getElementById('evalOut') || {}).textContent || ''));
    await h.click({in: F, text: 'Close'}); await h.modalClosed();
    await h.eval(c => api('/ai/settings', 'POST', c), {daily_tokens: 0});
    await state({llm: {}});
  });

  await h.test('working a case', async () => {
    await begin(ON, 'Incidents');
    // a new one by hand
    const dialog = async () => { await h.click({in: '#ai-panel', text: 'New case'}); await h.modalOpen(/^New case$/); };
    await dialog();
    allow(/ai\/cases$/, 400, 'POST');
    await h.click({in: F, text: 'Open the case'});
    await h.toast(/title of 1 to 300/);
    await h.click({in: F, text: 'Cancel'});
    await h.modalClosed();
    await dialog();
    await h.fill('#caseTitle', 'Odd login ' + B.nasty);
    await h.select('#casePrio', '2');
    await h.fill('#caseNote', 'seen by ' + ODD);
    h.equal('what is sent', (await h.clickApi({in: F, text: 'Open the case'}, /POST \/api\/ai\/cases$/)).json, {title: 'Odd login ' + B.nasty, priority: 2, note: 'seen by ' + ODD});
    await h.modalOpen(/^Case #/);
    await h.until(() => /Handling/.test(document.getElementById('modalBody').textContent));
    h.check('the first note, as text', (await h.text(M)).includes('seen by ' + ODD));
    await xss('a new case');
    // owner, priority, stage
    await h.fill('#caseOwner', 'somebody ' + ODD);
    await h.select('#casePriority', '1');
    await h.select('#caseStage', 'containing');
    h.equal('what is sent', (await h.clickApi({in: M, text: 'Save'}, /PATCH \/api\/ai\/cases\/\d+$/)).json, {owner: 'somebody ' + ODD, priority: 1, stage: 'containing'});
    await h.until(() => /owner: somebody/.test(document.getElementById('modalBody').textContent));
    h.equal('what is shown', await vals('caseOwner', 'casePriority', 'caseStage'), ['somebody ' + ODD, '1', 'containing']);
    const mine = await h.clickApi({in: M, text: 'Take it'}, /PATCH \/api\/ai\/cases\/\d+$/);
    await h.until(() => ![...document.querySelectorAll('#modalBody button')].some(b => /Take it/.test(b.textContent)));
    h.check('it is mine', !!mine.json.owner && (await h.value('#caseOwner')) === mine.json.owner);
    // tasks; what is typed stays while the dialog is drawn again
    await h.fill('#caseNoteText', 'half a sentence');
    allow(/cases\/\d+\/tasks$/, 400, 'POST');
    await h.click({in: M, text: 'Add a task'});
    await h.toast(/write something first/);
    await h.fill('#caseTaskText', 'Change the password ' + B.nasty);
    await h.fill('#caseTaskOwner', 'helpdesk');
    await h.tick('#caseTaskReq', true);
    h.equal('what is sent', (await h.clickApi({in: M, text: 'Add a task'}, /\/tasks$/)).json, {text: 'Change the password ' + B.nasty, owner: 'helpdesk', required: true});
    await h.until(() => document.querySelectorAll('.soc-tasks li').length === 1);
    h.equal('the task is cleared, the note is not', await vals('caseTaskText', 'caseTaskOwner', 'caseTaskReq', 'caseNoteText'), ['', '', false, 'half a sentence']);
    await xss('a task');
    // it has to be done first
    await h.click({in: F, text: 'Close the case'});
    await h.modalOpen(/^Close the case$/);
    await h.select('#caseResult', 'true_positive');
    allow(/cases\/\d+\/state/, 409, 'POST');
    await h.click({in: F, text: 'Close the case'});
    await h.toast(/Required tasks are not done: Change the password/);
    await h.click({in: F, text: 'Cancel'});
    await h.modalOpen(/^Case #/);
    await h.until(() => document.querySelectorAll('.soc-tasks li').length === 1);
    h.equal('done', (await h.clickApi('.soc-tasks input[type="checkbox"]', /\/tasks\/\d+$/)).json, {done: true});
    await h.until(() => !!document.querySelector('.soc-tasks li.done'));
    // notes
    allow(/cases\/\d+\/notes$/, 400, 'POST');
    await h.fill('#caseNoteText', ' ');
    await h.click({in: M, text: 'Add a note'});
    await h.toast(/write something first/);
    await h.fill('#caseNoteText', 'line one\nline two');
    h.equal('what is sent', (await h.clickApi({in: M, text: 'Add a note'}, /\/notes$/)).json, {text: 'line one\nline two'});
    await h.until(() => document.querySelectorAll('.soc-note').length === 2);
    await h.click({in: M, sel: '.soc-note button[title="Delete"]', nth: 1});
    await h.confirm(false);
    await h.modalOpen(/^Case #/);
    await h.until(() => document.querySelectorAll('.soc-note').length === 2);
    await h.click('.soc-tasks button[title="Delete"]');
    const at = h.mark();
    await h.confirm(true);
    await h.api(/DELETE \/api\/ai\/cases\/\d+\/items\/\d+$/, at);
    await h.modalOpen(/^Case #/);
    await h.until(() => /Nothing to do yet/.test(document.getElementById('modalBody').textContent));
    await h.click('.soc-history summary');
    h.check('the history has it', /task deleted: Change the password/.test(await h.text('.soc-history')));
    await h.click('.modal-close');
    await h.modalClosed();
    h.check('the list', /Overdue|Close by/.test(await h.text('#aiCaseTable')) && (await h.text('#aiCaseTable')).includes('P1'));

    // deadlines
    const slaIds = ['slaTake1', 'slaClose1', 'slaTake2', 'slaClose2', 'slaTake3', 'slaClose3', 'slaTake4', 'slaClose4'];
    const openSla = async () => { await h.click({in: '#ai-panel', text: 'Deadlines'}); await h.modalOpen(/^Deadlines of cases$/); };
    await openSla();
    h.equal('the defaults', await vals(...slaIds), ['30', '8', '120', '24', '480', '72', '1440', '168']);
    const values = ['5', '1.5', '10', '2', '15', '3', '20', '4'];
    for (let i = 0; i < 8; i++) await h.fill('#' + slaIds[i], values[i]);
    h.equal('what is sent', (await h.clickApi({in: F, text: 'Save'}, /cases\/sla$/)).json, {sla: {1: [5, 90], 2: [10, 120], 3: [15, 180], 4: [20, 240]}});
    await h.modalClosed();
    await h.eval(() => new Promise(r => setTimeout(r, 500)));
    await openSla();
    h.equal('stored', await vals(...slaIds), values);
    await h.fill('#slaTake1', '600');
    allow(/cases\/sla$/, 400, 'POST');
    await h.click({in: F, text: 'Save'});
    await h.toast(/not longer than the time to close/);
    await h.click({in: F, text: 'Cancel'});
    await h.modalClosed();
    // numbers
    await fault('GET /api/ai/cases/stats', 500, 'Broken ' + ODD);
    allow(/cases\/stats/, 500, 'GET');
    await h.click({in: '#ai-panel', text: 'Group again now'});
    await h.until(() => /Broken/.test(document.getElementById('caseStats').textContent));
    await xss('the numbers');
  });

  await h.test('risk', async () => {
    await begin(null);
    await set('indexer', null);
    await show('Risk');
    h.check('says what is missing', /set up the read-only indexer connection/.test(await h.text('#aiContent')));
    await h.click({in: '#aiContent', text: 'Settings'});
    await ready('Settings');
    await begin(Object.assign({}, ON, {chat_enabled: true}), 'Risk');
    const names = () => h.eval(() => [...document.querySelectorAll('#aiRiskGrid tbody tr')].filter(r => r.querySelector('button')).map(r => r.children[2].innerText.trim()));
    const all = await names();
    h.check('hosts and accounts', all.includes('web-01') && all.includes('db-01') && all.includes('root'), all.join());
    h.check('hostile text is text', (await h.text('#aiRiskGrid')).includes(B.nasty));
    await xss('the risk list');
    await sorts('aiRiskGrid', ['Host or account', 'Change in 24 h', 'Importance']);
    await sorts('aiRiskGrid', ['Main reasons'], x => x.split('\n')[0].replace(/^\d+\s*/, ''));
    await sorts('aiRiskGrid', ['Score'], x => Number(x.split(' ')[0]));
    // filters
    await h.select('#riskKind', 'account');
    h.check('accounts', (await names()).every(n => !/-01$/.test(n)) && (await names()).includes('root'));
    await h.select('#riskKind', 'agent');
    h.check('hosts', !(await names()).includes('root'));
    await h.select('#riskKind', '');
    let sum = 0;
    for (const b of ['critical', 'high', 'medium', 'low']) { await h.select('#riskBand', b); sum += (await names()).length; }
    h.equal('every row has one band', sum, all.length);
    await h.select('#riskBand', '');
    await h.fill('#riskSearch', 'WEB-01');
    h.equal('search', await names(), ['web-01']);
    await h.fill('#riskSearch', 'nothing ' + ODD);
    h.check('nothing found is said', /Nothing matches the filter/.test(await h.text('#riskGrid')));
    await h.fill('#riskSearch', 'web-01');
    // again, and a failure that keeps the list
    await h.clickApi({in: '#aiContent', text: 'Compute again'}, /soc\/risk\/refresh$/);
    await ready('Risk');
    h.equal('the search stays', await h.value('#riskSearch'), 'web-01');
    await fault('POST /api/soc/risk/refresh', 502, 'Indexer gone ' + ODD);
    allow(/soc\/risk\/refresh/, 502, 'POST');
    await h.click({in: '#aiContent', text: 'Compute again'});
    h.check('told as text', (await h.toast(/Indexer gone/)).includes(ODD));
    await h.until(() => !!document.getElementById('aiRiskGrid') || !!document.querySelector('#riskGrid table'));
    // one host
    const details = async () => { await h.click({in: '#riskGrid', text: 'Details'}); await h.modalOpen(/^web-01$/); await h.until(() => !document.querySelector('#riskHistory .spinner')); };
    await details();
    h.check('its rules', /5763/.test(await h.text(M)) && /31151/.test(await h.text(M)));
    await sorts('aiRiskInputs', ['Rule', 'Description', 'Compared with before', 'Last alert']);
    h.check('the curve', !!(await h.count('#riskHistory polyline')) || /second computation/.test(await h.text('#riskHistory')));
    await h.select('#riskImp', 'critical');
    h.equal('what is sent', (await h.clickApi({in: M, text: 'Save'}, /risk\/importance$/)).json, {kind: 'agent', name: 'web-01', importance: 'critical'});
    await h.modalClosed();
    await h.until(() => /Most important/.test(document.querySelector('#riskGrid tbody tr').children[4].innerText));
    await details();
    h.check('the reason is named', /Marked as most important/.test(await h.text(M)));
    await fault('POST /api/soc/risk/importance', 400, 'No ' + ODD);
    allow(/risk\/importance/, 400, 'POST');
    await h.click({in: M, text: 'Save'});
    await h.toast(/No <b>/);
    await h.click({in: F, text: 'Open a case'});
    await h.modalOpen(/^New case$/);
    h.check('the title is prepared', /^web-01: /.test(await h.value('#caseTitle')));
    await h.click({in: F, text: 'Cancel'});
    await h.modalClosed();
    await fault('GET /api/soc/risk/history', 500, 'Broken ' + ODD);
    allow(/risk\/history/, 500, 'GET');
    await details();
    h.check('a failed curve is said', /Broken/.test(await h.text('#riskHistory')));
    await h.click({in: F, text: 'Close'});
    await h.modalClosed();
    await details();
    await h.click({in: F, text: 'Ask the AI chat'});
    await h.modalClosed();
    await h.until(() => [...document.querySelectorAll('textarea, .ai-user, .aic')].some(x => /risk score of|風險分數/.test(x.value || x.textContent)));
  });

  await h.test('blast radius', async () => {
    const open = async () => { await h.click({in: '#riskGrid', text: 'Details'}); await h.modalOpen(/^web-01$/); await h.click({in: F, text: 'Blast radius'}); await h.modalOpen(/^Blast radius$/); await h.until(() => !document.querySelector('#blastOut .spinner')); };
    const close = async () => { await h.click({in: F, text: 'Close'}); await h.modalOpen(/^web-01$/); await h.click({in: F, text: 'Close'}); await h.modalClosed(); };
    const out = () => h.text('#blastOut');
    await begin(ON);
    await set('soc');
    await show('Risk');
    await h.fill('#riskSearch', 'web-01');
    await open();
    h.check('the host is named', /web-01/.test(await h.text('#blastBox')));
    h.check('accounts and hosts from the logins', /Accounts that signed in to it/.test(await out()) && /Hosts reached from it/.test(await out()) && /10\.0\.1\.11/.test(await out()), await out());
    const grid = id => h.eval(g => [...document.querySelectorAll('#' + g + ' tbody tr')].map(r => [...r.children].map(c => c.innerText.trim())), id);
    const deploy = (await grid('blastAccounts')).find(r => r[0] === 'deploy') || [];
    h.check('one account: how often, from where, and where else', deploy[1] === '14' && /203\.0\.113\.10/.test(deploy[2]) && /198\.51\.100\.200/.test(deploy[2]) && deploy[3] === 'db-01', JSON.stringify(deploy));
    h.equal('the host reached from it', (await grid('blastReached')).map(r => r.slice(0, 3)), [['db-01', 'deploy', '1']]);
    h.check('hostile account names are text', (await out()).includes(B.nasty));
    h.check('without jt-ipam it says so', /Not connected\. With jt-ipam/.test(await out()));
    await xss('the blast radius');
    await close();
    // the connection
    await show('Settings');
    allow(/blast\/test/, 400, 'POST');
    await h.click(chatBtn('Test jt-ipam'));
    await result('aiIpamResult', /Save the address and API token first/);
    await h.tick('#aiIpamOn', true);
    const save = {in: '#aiIpamSec', text: 'Save'};
    await refused(save, /Give the jt-ipam address and API token/);
    await h.fill('#aiIpamUrl', B.base + '/ipam');
    await h.fill('#aiIpamKey', 'jt_Secret-1');
    await h.fill('#aiIpamFp', 'AB:CD');
    await refused(save, /SHA-256 fingerprint/);
    await h.fill('#aiIpamFp', '');
    await h.tick('#aiIpamVerify', false);
    h.equal('what is sent', await saved(save), {ipam: {enabled: true, url: B.base + '/ipam', api_key: 'jt_Secret-1', fingerprint: '', verify_ssl: false}});
    h.check('the token does not come back', !(JSON.stringify(await h.eval(() => api('/ai/settings'))) + await h.value('#aiIpamKey') + JSON.stringify(await h.eval(() => api('/ai/audit')))).includes('jt_Secret-1'));
    h.equal('what is shown', await vals('aiIpamOn', 'aiIpamUrl', 'aiIpamVerify'), [true, B.base + '/ipam', false]);
    await set('seen', 'got');
    await h.click(chatBtn('Test jt-ipam'));
    await result('aiIpamResult', /^OK$/);
    h.check('the token goes as a bearer token', (await set('seen', 'got')).some(k => k.to === 'ipam' && k.key === 'Bearer jt_Secret-1'));
    await state({http_fail: {ipam: {status: 401, message: 'no ' + ODD}}});
    await h.click(chatBtn('Test jt-ipam'));
    await result('aiIpamResult', /401|refused/);
    // with it
    await show('Risk');
    await h.fill('#riskSearch', 'web-01');
    await open();
    h.check('a refusal does not hide the logins', /401|refused/.test(await out()) && /Hosts reached from it/.test(await out()), await out());
    await close();
    await state({http_fail: {}});
    await open();
    const t = await out();
    h.check('what jt-ipam knows', /shop\.example\.com/.test(t) && /www\.example\.com/.test(t) && !/in-addr/.test(t) && /node-1/.test(t) && /web_servers/.test(t) && /web team/.test(t) && t.includes('Shop ' + B.nasty), t);
    h.check('opened ports, not the closed one', /443 \/ tcp/.test(t) && /8000-8010 \/ tcp/.test(t) && /Anywhere/.test(t) && /198\.51\.100\.4/.test(t) && !/21 \/ tcp/.test(t), t);
    await xss('the answer of jt-ipam');
    await sorts('blastOpen', ['Name', 'Allowed from', 'Firewall']);
    await sorts('blastOpen', ['Port'], x => parseInt(x, 10));
    await sorts('blastAccounts', ['Account', 'Last login']);
    await sorts('blastAccounts', ['Logins'], Number);
    for (const c of ['From', 'Also used on']) await h.click({in: '#blastAccounts thead', sel: 'th', text: c});
    for (const c of ['Host', 'Accounts', 'Logins', 'Last login']) await h.click({in: '#blastReached thead', sel: 'th', text: c});
    h.check('sorting keeps the rows', (await grid('blastReached')).length === 1 && (await grid('blastAccounts')).length >= 3);
    await state({ipam_all: false});
    await close();
    await open();
    h.check('a token that may not read everything', /opened ports and firewall rules are missing/.test(await out()) && !/443 \/ tcp/.test(await out()));
    await state({ipam_all: true});
    await close();
    await fault('GET /api/soc/blast', 502, 'Indexer gone ' + ODD);
    allow(/soc\/blast/, 502, 'GET');
    await open();
    h.check('a failure is said as text', (await out()).includes('Indexer gone ' + ODD));
    await close();
  });

  await h.test('large site', async () => {
    // a rule on more agents than the list shows
    await begin(ON, 'Incidents');
    await set('crowd', {agents: 120});
    await h.click({in: '#ai-panel', text: 'Refresh'});
    await h.until(() => document.querySelectorAll('#aiIncTable tbody tr').length >= 50);
    const note = await h.text('#aiIncBox .alert-warning');
    h.check('says how many are not listed', /^Only the \d+ most serious of 1\d\d incidents are listed/.test(note || ''), note);
    h.check('and on how many agents the rule is', /one of 120 agents/.test(await h.text('#aiIncBox')));
    h.check('the count is of all', /\/ 1\d\d$/.test(await h.text('#aiIncCount')), await h.text('#aiIncCount'));
    // all of them are in one case
    await h.click({in: '#aiContent', text: 'Group again now'});
    await h.until(() => /\+117/.test(document.getElementById('aiCaseBox').innerText));
    const members = await set('read', ["SELECT members FROM ai_case WHERE title LIKE '%Brute force on many hosts%'"]);
    h.equal('no host is missing in the case', new Set(JSON.parse(members[0][0]).map(m => m.agent_id).filter(x => Number(x) >= 500)).size, 120);
    // a patch plan longer than what is sent at once: the server filters
    await begin(ON, 'Risk');
    await set('patch_plan', {days: 30});
    const all = (await set('read', ["SELECT COUNT(*) FROM patch_item WHERE state='open'"]))[0][0];
    await set('page_rows', 2);
    await h.eval(() => { aiPatch = null; aiPatchFilter.p = ''; aiPatchFilter.q = ''; });
    await show('Patch');
    const rows = () => h.eval(() => [...document.querySelectorAll('#aiPatchGrid tbody tr')].map(r => r.children[3].innerText.trim()));
    h.equal('the first rows only', (await rows()).length, 2);
    h.check('the figures are of the whole plan', (await h.text('#aiContent')).includes(all + ' packages'), all);
    const from = h.mark();
    await h.fill('#ppSearch', 'curl');
    const asked = await h.api(/GET \/api\/ai\/patch\?q=curl/, from);
    h.equal('asks the server', asked.status, 200);
    await h.until(() => document.querySelectorAll('#aiPatchGrid tbody tr').length === 1);
    h.check('a row that was not sent before', /curl/.test((await rows())[0]), await rows());
    h.equal('the search keeps the focus and its text', await h.eval(() => [document.activeElement.id, document.activeElement.value]), ['ppSearch', 'curl']);
    await fault('GET /api/ai/patch', 502, 'Plan gone ' + ODD);
    allow(/ai\/patch/, 502, 'GET');
    await h.fill('#ppSearch', 'curlx');
    await h.toast(/Plan gone/);
    await h.fill('#ppSearch', '');
    await h.until(() => document.querySelectorAll('#aiPatchGrid tbody tr').length === 2);
    await h.downloads();
    await h.click({in: '#aiContent', text: 'Export CSV'});
    await h.until(n => window.__e2e.downloads.length > 0, 0);
    const f = (await h.downloads()).slice(-1)[0];
    h.equal('the file has all of them', f.text.split('\n').length - 1, all);
    await fault('GET /api/ai/patch', 502, 'Plan gone ' + ODD);
    await h.click({in: '#aiContent', text: 'Export CSV'});
    await h.toast(/Plan gone/);
    // a plan that could not be read to its end
    const meta = JSON.parse((await set('read', ["SELECT v FROM patch_meta WHERE k='last'"]))[0][0]);
    await set('sql', ["UPDATE patch_meta SET v=? WHERE k='last'", JSON.stringify(Object.assign(meta, {cut: '900'}))]);
    await h.click({in: '#ai-panel', text: 'Refresh'});
    await h.until(() => /The plan is not complete/.test((document.getElementById('ppGrid') || {}).innerText || ''));
    await set('reset');
  });

  await h.test('customers', async () => {
    const grid = () => h.eval(() => [...document.querySelectorAll('#aiCustGrid tbody tr')].map(r => [...r.children].map(c => c.innerText.trim())));
    const nasty = 'Acme ' + B.nasty;
    await begin(ON, 'Customers');
    await set('soc');
    h.check('none yet, and what it is not', /No customer yet/.test(await h.text('#aiCustGrid')) && /It does not limit who sees what/.test(await h.text('#aiContent')));
    await show('Risk');
    h.equal('no selector without customers', await h.count('#aiCustSel'), 0);
    await show('Customers');
    await h.click({in: '#aiContent', text: 'Edit the customers'});
    await h.modalOpen(/^Customers$/);
    allow(/soc\/customers$/, 400, 'PUT');
    await h.click({in: F, text: 'Save'});
    await h.toast(/Give every customer a name/);
    await h.fill('#custName0', nasty);
    await h.click({in: F, text: 'Save'});
    await h.toast(/name at least one agent group or agent/);
    await h.fill('#custAgents0', 'WEB-*\n\n');
    await h.click({in: M, text: 'Add a customer'});
    await h.fill('#custName1', 'Beta');
    await h.fill('#custGroups1', 'no-such-group');
    await h.fill('#custAgents1', 'db-*');
    await h.click({in: M, text: 'Add a customer'});
    await h.fill('#custName2', 'gone');
    await h.click({in: M, sel: 'button[title=Remove]', nth: 2});
    h.equal('the others keep what was typed', [await h.value('#custName0'), await h.value('#custGroups1'), await h.count('.cust-row')], [nasty, 'no-such-group', 2]);
    await h.fill('#custGroups0', '');
    const sent = (await h.clickApi({in: F, text: 'Save'}, /soc\/customers$/)).json;
    h.equal('what is sent', sent, {was: [], customers: [{name: nasty, groups: [], agents: ['WEB-*']}, {name: 'Beta', groups: ['no-such-group'], agents: ['db-*']}]});
    await h.modalClosed();
    await ready('Customers');
    await h.until(() => document.querySelectorAll('#aiCustGrid tbody tr').length === 2);
    const rows = await grid();
    h.check('one row each, as text', rows[0][0] === nasty && Number(rows[0][1]) >= 1 && rows[1][0] === 'Beta', JSON.stringify(rows));
    h.check('who belongs to nobody', /Agents that belong to nobody/.test(await h.text('#aiContent')));
    await xss('the customers');
    await sorts('aiCustGrid', ['Customer', 'Highest risk']);
    for (const c of ['Agents', 'Not connected', 'Open cases', 'Past a deadline', 'Gaps, high', 'Urgent patches']) await h.click({in: '#aiCustGrid thead', sel: 'th', text: c});
    h.equal('sorting keeps the rows', (await grid()).length, 2);
    // someone else saved meanwhile
    await h.click({in: '#aiContent', text: 'Edit the customers'});
    await h.modalOpen(/^Customers$/);
    await h.eval(() => { aiCustData.customers = []; });
    allow(/soc\/customers$/, 409, 'PUT');
    await h.click({in: F, text: 'Save'});
    await h.toast(/Someone else changed the customers/);
    await h.click({in: F, text: 'Cancel'});
    await h.modalClosed();
    // one alone
    await show('Risk');
    const names = () => h.eval(() => [...document.querySelectorAll('#aiRiskGrid tbody tr')].filter(r => r.querySelector('button')).map(r => r.children[2].innerText.trim()));
    h.check('everyone first', (await names()).includes('db-01') && (await names()).includes('web-01'));
    await show('Customers');
    await h.click({in: '#aiCustGrid', text: 'Show alone', nth: 0});
    await ready('Incidents');
    const chosen = await h.value('#aiCustSel');
    h.check('the first row is shown alone', chosen === nasty || chosen === 'Beta', chosen);
    await show('Risk');
    await h.select('#aiCustSel', 'Beta');
    await ready('Risk');
    h.equal('only its hosts, and no accounts', await names(), ['db-01']);
    await h.select('#aiCustSel', nasty);
    await ready('Risk');
    h.check('the other one', (await names()).length && (await names()).every(n => /^web-/.test(n)), JSON.stringify(await names()));
    for (const v of ['Gaps', 'Paths', 'Patch', 'Incidents']) { await show(v); h.equal(v + ': the choice stays', await h.value('#aiCustSel'), nasty); }
    h.check('incidents of its agents only', !/db-01/.test(await h.text('#aiIncBox')));
    await fault('GET /api/soc/customers', 502, 'Agents gone ' + ODD);
    allow(/soc\/customers/, 502, 'GET');
    await h.click({in: '#ai-panel', text: 'Refresh'});
    await h.toast(/Agents gone/);
    await ready('Incidents');
    h.check('nothing rather than everybody when the agents are unknown', !/web-01|db-01/.test(await h.text('#aiIncBox')));
    await h.select('#aiCustSel', '');
    await ready('Incidents');
    // the report
    await show('Customers');
    await h.click({in: '#aiCustGrid', text: 'Report', nth: 0});
    await h.modalOpen(/^Report$/);
    await h.click({in: F, text: 'Cancel'});
    await h.modalClosed();
    await h.click({in: '#aiCustGrid', text: 'Report', nth: 0});
    await h.modalOpen(/^Report$/);
    await h.select('#custDays', '90');
    await h.downloads();
    const got = (await h.clickApi({in: F, text: 'Make the report'}, /customers\/report/)).path;
    h.check('the period is asked for', /customers\/report/.test(got) && (await set('read', ["SELECT detail FROM audit WHERE action='customer_report'"]))[0][0].includes('90'), got);
    await h.toast(/The report was made/);
    const f = (await h.downloads()).slice(-1)[0];
    h.check('a file with everything in it', f && /^report-.*\.html$/.test(f.name) && /Security report/.test(f.text) && /<h2>Cases<\/h2>/.test(f.text) && /<h2>Patches<\/h2>/.test(f.text), JSON.stringify(f).slice(0, 300));
    h.check('hostile text is text in it', !f.text.includes(B.nasty));
    await fault('GET /api/soc/customers/report', 502, 'Indexer gone ' + ODD);
    allow(/customers\/report/, 502, 'GET');
    await h.click({in: F, text: 'Make the report'});
    await h.toast(/Indexer gone/);
    await h.click({in: F, text: 'Cancel'});
    await h.modalClosed();
    await fault('GET /api/soc/customers', 502, 'Agents gone ' + ODD);
    await h.click({in: '#ai-panel', text: 'Refresh'});
    await h.until(() => /Agents gone/.test(document.getElementById('aiContent').innerText));
  });

  await h.test('monitoring gaps', async () => {
    await begin(ON);
    await set('indexer', null);
    await show('Gaps');
    h.check('says what is missing', /set up the read-only indexer connection/.test(await h.text('#aiContent')));
    await begin(ON);
    await show('Gaps');
    h.check('it says that nobody reads it by the hour', /no AI service account/.test(await h.text('#aiContent')));
    const rows = () => h.eval(() => [...document.querySelectorAll('#aiGapGrid tbody tr')].filter(r => r.querySelector('button')).length);
    h.check('the agents that are away', /build-01/.test(await h.text('#gapGrid')) && /kiosk-02/.test(await h.text('#gapGrid')), await h.text('#gapGrid'));
    const now = Date.now() / 1000;
    for (const [code, more] of [['log_silent', {source: '/var/log/a ' + B.nasty, data: {last: now - 40000, now: 0, usual: 500}}], ['log_low', {severity: 'medium', source: '/b', data: {now: 3, usual: 500}}],
      ['log_drops', {severity: 'medium', source: '/c', data: {count: 9}}], ['no_alerts', {severity: 'medium', evidence: 'both', source: '/d', data: {now: 40, usual: 8}}], ['agent_never', {severity: 'medium', evidence: 'agents'}], ['agent_offline', {evidence: 'agents', source: '/up', data: {last: now - 9000, upgrade: {ts: now - 9100, target: '9.9.9', by: 'ann'}}}],
      ['queue_full', {evidence: 'alerts', data: {count: 40}}], ['node_silent', {agent: '', evidence: 'alerts', source: 'node-02', data: {last: now - 9000}}], ['mail_failed', {agent: '', evidence: 'alerts', data: {count: 2}}],
      ['list_old', {severity: 'medium', agent: '', evidence: 'files', source: 'malware_hash', data: {last: 1}}], ['ai_failing', {severity: 'medium', agent: '', evidence: 'records', data: {count: 5, of: 6}}],
      ['response_failed', {agent: '', evidence: 'records', data: {count: 1}, skipped: [{check: 'collectors', why: 'no_answer', count: 2, of: 9, agents: ['slow-1 ' + B.nasty, 'slow-2']}, {check: 'logs', why: 'error', error: 'shard ' + ODD}]}]]) await set('gap', Object.assign({code}, more));
    await h.click({in: '#ai-panel', text: 'Refresh'});
    await h.until(() => document.querySelectorAll('#aiGapGrid tbody tr').length >= 12);
    const total = await rows(), t = await h.text('#aiContent');
    h.check('every finding has words', !/log_silent|node_silent|undefined|null/.test(t) && /No events from this log/.test(t) && /Manager node writes no alerts/.test(t), t.slice(0, 1500));
    h.check('gone since an upgrade', /Not heard since its upgrade started: v9\.9\.9, 20\d\d-/.test(t), t.slice(0, 2500));
    h.check('what could not be checked', /did not answer in time/.test(t) && t.includes('slow-1 ' + B.nasty) && /may be incomplete/.test(t));
    await xss('the gaps');
    await sorts('aiGapGrid', ['Agent', 'Log or source', 'Seen in', 'Found on']);
    let sum = 0;
    for (const s of ['high', 'medium', 'low']) { await h.select('#gapSev', s); sum += await rows(); }
    h.equal('every row has one severity', sum, total);
    await h.select('#gapSev', '');
    await h.fill('#gapSearch', 'NODE-02');
    h.equal('search', await rows(), 1);
    // expected
    const open = async () => { await h.click({in: '#gapGrid', text: 'Expected'}); await h.modalOpen(/^This gap is expected$/); };
    await open();
    await h.click({in: F, text: 'Cancel'});
    await h.modalClosed();
    await open();
    for (const bad of ['0', '366', '']) { await h.fill('#gapDays', bad); await h.click({in: F, text: 'Save'}); await h.toast(/whole number from 1 to 365/); }
    await h.fill('#gapDays', '7');
    await h.fill('#gapReason', 'maintenance ' + ODD);
    h.equal('what is sent', (await h.clickApi({in: F, text: 'Save'}, /health\/expected$/)).json, {code: 'node_silent', agent_id: '001', source: 'node-02', days: 7, reason: 'maintenance ' + ODD});
    await h.modalClosed();
    h.equal('hidden', await rows(), 0);
    await h.tick('#gapAll', true);
    h.check('shown on request', /Expected until/.test(await h.text('#gapGrid')));
    await fault('POST /api/soc/health/expected', 404, 'Gone ' + ODD);
    allow(/health\/expected/, 404, 'POST');
    await h.click({in: '#gapGrid', text: 'Show again'});
    await h.toast(/Gone/);
    h.equal('back', (await h.clickApi({in: '#gapGrid', text: 'Show again'}, /health\/expected$/)).json.days, 0);
    await h.until(() => !/Expected until/.test(document.getElementById('gapGrid').textContent));
    // checked again: what is not there any more goes
    await fault('POST /api/soc/health/refresh', 502, 'Indexer gone ' + ODD);
    allow(/soc\/health\/refresh/, 502, 'POST');
    await h.click({in: '#aiContent', text: 'Check again'});
    await h.toast(/Indexer gone/);
    await h.until(() => !!document.getElementById('gapGrid'));
    h.equal('the search stays', await h.value('#gapSearch'), 'NODE-02');
    await h.clickApi({in: '#aiContent', text: 'Check again'}, /soc\/health\/refresh$/);
    await ready('Gaps');
    h.equal('gone', await rows(), 0);
  });

  const DASH = {dashboard_url: 'https://dash.example.com'};
  const names = (id, n) => h.eval((i, k) => [...document.querySelectorAll('#' + i + ' tbody tr')].filter(r => r.querySelector('button')).map(r => r.children[k].innerText.trim()), id, n);
  const asked = re => h.until(s => [...document.querySelectorAll('textarea, .ai-user, .aic')].some(x => new RegExp(s).test(x.value || x.textContent)), re.source);

  await h.test('unusual behaviour', async () => {
    await begin(ON);
    await set('indexer', null);
    await show('Behavior');
    h.check('says what is missing', /set up the read-only indexer connection/.test(await h.text('#aiContent')));
    await h.click({in: '#aiContent', text: 'Settings'});
    await ready('Settings');
    await begin(Object.assign({}, ON, DASH, {chat_enabled: true}));
    await set('soc');
    await show('Behavior');
    h.check('the findings', /country never seen for this account: Atlantis/.test(await h.text('#behGrid')) && /with sudo for the first time: nmap/.test(await h.text('#behGrid')), await h.text('#behGrid'));
    h.check('a hostile name is text', (await names('aiBehGrid', 1)).includes(B.nasty));
    await xss('the accounts');
    await sorts('aiBehGrid', ['Account or address', 'Last time']);
    await sorts('aiBehGrid', ['Score'], x => Number(x.split(/\s/)[0]));
    await h.click({in: '#aiBehGrid thead', sel: 'th', text: 'What is unusual'});
    const all = (await names('aiBehGrid', 1)).length;
    await h.select('#behKind', 'address');
    h.check('addresses', (await names('aiBehGrid', 1)).every(n => /^10\./.test(n)) && (await names('aiBehGrid', 1)).length > 0);
    await h.select('#behKind', 'account');
    h.check('accounts', (await names('aiBehGrid', 1)).includes('deploy') && (await names('aiBehGrid', 1)).length < all);
    await h.fill('#behSearch', 'ATLANTIS');
    h.equal('search', await names('aiBehGrid', 1), ['deploy']);
    let at = h.mark();
    await h.select('#behDays', '7');
    await h.api(/GET \/api\/soc\/behavior\?days=7$/, at);
    await ready('Behavior');
    h.equal('the search stays', await h.value('#behSearch'), 'ATLANTIS');
    await fault('POST /api/soc/behavior/refresh', 502, 'Indexer gone ' + ODD);
    allow(/soc\/behavior\/refresh/, 502, 'POST');
    await h.click({in: '#aiContent', text: 'Compute again'});
    h.check('told as text', (await h.toast(/Indexer gone/)).includes(ODD));
    await h.until(() => !!document.getElementById('aiBehGrid'));
    await h.clickApi({in: '#aiContent', text: 'Compute again'}, /soc\/behavior\/refresh/);
    await ready('Behavior');
    // one account
    const details = async () => { await h.click({in: '#aiBehGrid', text: 'Details'}); await h.modalOpen(/^deploy$/); };
    await details();
    h.check('what is usual', /Taiwan/.test(await h.text('#aiBehFindings')));
    await sorts('aiBehFindings', ['Finding', 'Time']);
    const link = await h.follow({in: '#aiBehFindings', sel: 'a[title]'});
    h.check('its records in the dashboard', /^https:\/\/dash\.example\.com\/app\/data-explorer\/discover#/.test(link) && /deploy/.test(link), link);
    // normal
    const normal = async () => { await h.click({in: '#aiBehFindings tbody tr:first-child', text: 'This is normal'}); await h.modalOpen(/^This is normal$/); };
    await normal();
    for (const bad of ['0', '366', '']) { await h.fill('#behDaysN', bad); await h.click({in: F, text: 'Save'}); await h.toast(/whole number from 1 to 365/); }
    await h.click({in: F, text: 'Cancel'});
    await h.modalClosed();
    await details();
    const label = await h.eval(() => document.querySelector('#aiBehFindings tbody td').innerText.trim());
    await normal();
    await h.fill('#behDaysN', '7');
    await h.fill('#behReason', 'a new job ' + ODD);
    if (await h.count('#behValue')) await h.select('#behValue', '');
    await fault('POST /api/soc/behavior/normal', 400, 'No ' + ODD);
    allow(/behavior\/normal/, 400, 'POST');
    await h.click({in: F, text: 'Save'});
    await h.toast(/No <b>/);
    const sent = (await h.clickApi({in: F, text: 'Save'}, /behavior\/normal$/)).json;
    h.check('what is sent', sent.kind === 'account' && sent.name === 'deploy' && sent.days === 7 && sent.value === '' && sent.reason === 'a new job ' + ODD, JSON.stringify(sent));
    await h.until(() => !!document.getElementById('aiBehNormal'));
    h.check('it is listed', (await h.text('#aiBehNormal')).includes('a new job ' + ODD));
    h.check('and not found any more', !(await h.text('#behGrid')).includes(label), label);
    await h.eval(() => api('/soc/behavior/normal', 'POST', {kind: 'account', name: 'zoe', code: 'new_host', value: 'db-01', days: 9}));
    await h.click({in: '#aiContent', text: 'Compute again'});
    await h.until(() => /zoe/.test((document.getElementById('aiBehNormal') || {}).innerText));
    await sorts('aiBehNormal', ['Account or address', 'Finding', 'Until']);
    await sorts('aiBehNormal', ['Marked by'], x => x.split(':')[0]);
    await h.fill('#behSearch', '');
    h.equal('compared again', (await h.clickApi({in: '#aiBehNormal', text: 'Compare again', nth: 0}, /behavior\/normal$/)).json.days, 0);
    await h.until(() => document.querySelectorAll('#aiBehNormal tbody tr').length === 1);
    await xss('normal');
    // from here to a case, the chat and the path
    await h.fill('#behSearch', 'deploy');
    await details();
    await h.click({in: F, text: 'Open a case'});
    await h.modalOpen(/^New case$/);
    h.check('the title is prepared', /^deploy: /.test(await h.value('#caseTitle')));
    await h.click({in: F, text: 'Cancel'});
    await h.modalClosed();
    await details();
    await h.click({in: F, text: 'Close'});
    await h.modalClosed();
    await details();
    const r = await h.clickApi({in: F, text: 'Follow it'}, /paths\/trace$/);
    h.equal('what is followed', r.json, {kind: 'account', value: 'deploy', hours: 48});
    await h.until(() => !!document.querySelector('#traceBody .path-svg'));
    await h.click('.modal-close');
    await h.modalClosed();
    await show('Behavior');
    await details();
    await h.click({in: F, text: 'Ask the AI chat'});
    await h.modalClosed();
    await asked(/behaved unusually/);
    // too few days
    await begin(ON);
    await state({alerts: [], events: []});
    await show('Behavior');
    h.check('it says that it is still learning', /fewer than 5 days/.test(await h.text('#aiContent')));
  });

  await h.test('attackers', async () => {
    const five = h.major === 5;
    await begin(ON);
    await set('indexer', null);
    await show('Attackers');
    h.check('says what is missing', /set up the read-only indexer connection/.test(await h.text('#aiContent')));
    await begin(ON);
    await state({alerts: [], events: []});
    await show('Attackers');
    h.check('none is said', /No attacker found/.test(await h.text('#atkGrid')));
    await begin(Object.assign({}, ON, DASH));
    await set('attackers');
    await show('Attackers');
    const t = await h.text('#aiAtkGrid');
    h.check('three groups, the strongest first', (await names('aiAtkGrid', 1)).length === 3 && /\+1/.test((await names('aiAtkGrid', 1))[0]), t);
    h.check('what they try and how', /Injection/.test(t) && /AI services/.test(t) && /Adapts/.test(t) && /Guesses passwords/.test(t) && /Not read yet/.test(t), t);
    h.check('on 5.x it says that nothing can be blocked', /no active response/.test(await h.text('#aiContent')) === five);
    await fault('POST /api/soc/attackers/refresh', 502, 'Indexer gone ' + ODD);
    allow(/soc\/attackers\/refresh/, 502, 'POST');
    await h.click({in: '#aiContent', text: 'Compute again'});
    await h.toast(/Indexer gone/);
    await h.until(() => !!document.getElementById('aiAtkGrid'));
    await h.clickApi({in: '#aiContent', text: 'Compute again'}, /soc\/attackers\/refresh/);
    await ready('Attackers');
    for (const label of ['Addresses', 'What it tries', 'Behaviour', 'Stage', 'Requests', 'Last seen', 'The model says', 'Status']) await h.click({in: '#aiAtkGrid thead', sel: 'th', text: label});
    await sorts('aiAtkGrid', ['Score'], x => Number(x.split(' ')[0]));
    const best = async () => { const n = await h.eval(() => [...document.querySelectorAll('#aiAtkGrid tbody tr')].findIndex(r => /Injection/.test(r.textContent))); await h.click({in: `#aiAtkGrid tbody tr:nth-child(${n + 1})`, text: 'Details'}); await h.modalOpen(/^Attackers #\d+$/); };
    await best();
    const d = await h.text('#atkDetail');
    h.check('the reasons, the change after a refusal and the requests', /Changed the request after a refusal/.test(d) && /UnIoN/.test(d) && /Refused, then changed/.test(d) && d.includes(B.nasty.slice(0, 12)), d);
    await xss('a group');
    await sorts('aiAtkSrc', ['Address']);
    for (const label of ['Requests', 'Host', 'Intrusion detection', 'Status']) await h.click({in: '#aiAtkSrc thead', sel: 'th', text: label});
    for (const label of ['Time', 'Address', 'Site', 'Request', 'Answer']) await h.click({in: '#aiAtkEx thead', sel: 'th', text: label});
    const link = await h.follow({in: '#aiAtkSrc', sel: 'a[title]'});
    h.check('its records in the dashboard', /^https:\/\/dash\.example\.com\/app\/data-explorer\/discover#/.test(link) && /198\.51\.100\.21|192\.0\.2\.60|203\.0\.113\.200/.test(decodeURIComponent(link)), link);
    // the model
    await fault('POST /api/soc/attackers/\\d+/judge', 409, 'Busy ' + ODD);
    allow(/attackers\/\d+\/judge/, 409, 'POST');
    await h.click({in: F, text: 'Ask the model'});
    await h.toast(/Busy/);
    h.equal('what is sent', (await h.clickApi({in: F, text: 'Ask the model'}, /judge$/)).json, {lang: 'en'});
    await h.until(() => /It tries to read the database/.test((document.getElementById('atkSaid') || {}).textContent));
    const said = await h.text('#atkSaid');
    h.check('what the model says, with a warning for an address it made up', /Attack/.test(said) && /High/.test(said) && /not in the data/.test(said) && /198\.51\.100\.77/.test(said) && said.includes(B.nasty), said);
    await xss('the answer of the model');
    await h.clickApi({in: F, text: 'Ask the model again'}, /judge$/);
    await h.click({in: F, text: 'Close'});         // closed while the model reads: it stays closed
    await h.modalClosed();
    await new Promise(r => setTimeout(r, 4000));
    h.check('a closed dialog does not come back', !(await h.eval(() => document.getElementById('modal').classList.contains('show'))));
    await best();
    await h.until(() => /It tries to read the database/.test((document.getElementById('atkSaid') || {}).textContent) && !document.querySelector('#atkSaid .spinner'));
    // blocks: proposed, never run
    if (!five) {
      await h.click({in: F, text: 'Propose blocks'});
      await h.modalOpen(/^Propose blocks$/);
      await h.click({in: F, text: 'Cancel'});
      await h.modalClosed();
      await best();
      await h.click({in: F, text: 'Propose blocks'});
      await h.modalOpen(/^Propose blocks$/);
      await fault('POST /api/soc/attackers/\\d+/propose', 409, 'No ' + ODD);
      allow(/attackers\/\d+\/propose/, 409, 'POST');
      await h.click({in: F, text: 'Propose'});
      await h.toast(/No /);
      await h.clickApi({in: F, text: 'Propose'}, /propose$/);
      await h.toast(/Nothing to propose/);       // addresses of the documentation ranges are never blocked
      await h.modalClosed();
      await best();
    } else {
      h.check('no such button on 5.x', !/Propose blocks/.test(await h.text(F)));
    }
    await h.click({in: F, text: 'Close'});
    await h.modalClosed();
    // automatic blocking: what the view says, and why an address is left alone
    h.check('nothing about it while it is off', !/Automatic blocking is on/.test(await h.text('#aiContent')));
    h.check('switched on', (await h.eval(c => api('/ai/settings', 'POST', c), {analysis_enabled: true, attackers_auto_block: true})).success);
    await show('Incidents');
    await show('Attackers');
    h.check('it is on, but the service account is missing (4.x only)', /Automatic blocking is on, but there is no service account/.test(await h.text('#aiContent')) === !five);
    await best();
    const auto = await h.text('#aiAtkSrc');
    h.check('why each address is not blocked', five ? !/Automatic block/.test(auto) : /Automatic block/.test(auto) && /The model named addresses that are not in the data/.test(auto), auto);
    if (!five) await h.click({in: '#aiAtkSrc thead', sel: 'th', text: 'Automatic block'});
    // set aside and shown again
    await h.click({in: F, text: 'Set aside'});
    await h.modalOpen(/^Set aside$/);
    await h.click({in: F, text: 'Cancel'});
    await h.modalClosed();
    await best();
    await h.click({in: F, text: 'Set aside'});
    await h.modalOpen(/^Set aside$/);
    await h.fill('#atkReason', 'ordered ' + ODD);
    await fault('POST /api/soc/attackers/\\d+/dismiss', 404, 'Gone ' + ODD);
    allow(/attackers\/\d+\/dismiss/, 404, 'POST');
    await h.click({in: F, text: 'Save'});
    await h.toast(/Gone/);
    h.equal('what is sent', (await h.clickApi({in: F, text: 'Save'}, /dismiss$/)).json, {on: true, reason: 'ordered ' + ODD});
    await h.modalClosed();
    await h.until(() => !/Injection/.test(document.getElementById('atkGrid').textContent));
    await h.tick('#atkAll', true);
    h.check('shown on request', /Set aside/.test(await h.text('#aiAtkGrid')));
    await best();
    h.equal('back', (await h.clickApi({in: F, text: 'Show again'}, /dismiss$/)).json, {on: false, reason: ''});
    await h.modalClosed();
    await best();
    await h.click({in: F, text: 'Close'});
    await h.modalClosed();
    // a case
    await best();
    await fault('POST /api/soc/attackers/\\d+/case', 409, 'AI off ' + ODD);
    allow(/attackers\/\d+\/case/, 409, 'POST');
    await h.click({in: F, text: 'Open a case'});
    await h.toast(/AI off/);
    await h.clickApi({in: F, text: 'Open a case'}, /attackers\/\d+\/case$/);
    await h.modalOpen(/^Case #\d+$/);
    await h.until(() => /Outside addresses/.test(document.getElementById('modalBody').textContent));
    await h.click('.modal-close');
    await h.modalClosed();
  });

  await h.test('attack paths', async () => {
    await begin(ON);
    await set('indexer', null);
    await show('Paths');
    h.check('says what is missing', /set up the read-only indexer connection/.test(await h.text('#aiContent')));
    await begin(ON);
    await state({alerts: [], events: []});
    await show('Paths');
    h.check('it says that it is still learning', /fewer than 5 days/.test(await h.text('#aiContent')));
    h.check('no path is said', /No possible path found/.test(await h.text('#pathGrid')));
    await begin(Object.assign({}, ON, DASH, {chat_enabled: true}));
    await set('soc');
    await show('Paths');
    h.equal('the way', (await names('aiPathGrid', 1))[0], 'Outside → web-01 → db-01');
    await fault('POST /api/soc/paths/refresh', 502, 'Indexer gone ' + ODD);
    allow(/soc\/paths\/refresh/, 502, 'POST');
    await h.click({in: '#aiContent', text: 'Compute again'});
    await h.toast(/Indexer gone/);
    await h.until(() => !!document.getElementById('aiPathGrid'));
    await h.clickApi({in: '#aiContent', text: 'Compute again'}, /soc\/paths\/refresh/);
    await ready('Paths');
    const details = async () => { await h.click({in: '#aiPathGrid', text: 'Details'}); await h.modalOpen(/^Possible attack path #\d+$/); };
    await details();
    h.check('the steps', /Login from outside/.test(await h.text('#aiPathSteps')) && /10\.0\.1\.11|web-01 → db-01/.test(await h.text('#aiPathSteps')) && (await h.text('#aiPathSteps')).includes(B.nasty), await h.text('#aiPathSteps'));
    const drawn = await h.eval(() => ['.path-lane', '.path-move', '.path-dot'].map(c => document.querySelectorAll('#pathDetail ' + c).length));
    const steps = await h.eval(() => aiPaths.rows[0].steps.map(x => x.kind === 'alert'));
    h.equal('the drawing: a lane for outside and each host, an arrow per login, a mark per alert', drawn, [3, steps.filter(x => !x).length, steps.filter(x => x).length]);
    h.check('nothing is drawn outside the picture', await h.eval(() => { const v = document.querySelector('.path-svg').viewBox.baseVal; return [...document.querySelectorAll('.path-svg circle')].every(c => c.cx.baseVal.value >= 0 && c.cx.baseVal.value <= v.width && c.cy.baseVal.value <= v.height); }));
    await xss('a path');
    await sorts('aiPathSteps', ['Time', 'ATT&CK tactic']);
    await sorts('aiPathSteps', ['Host'], x => x.split(' → ').pop());
    await sorts('aiPathSteps', ['Step'], x => /^Login/.test(x) ? 'login' : 'alert');
    const link = await h.follow({in: '#aiPathSteps', sel: 'a[title]'});
    h.check('its records in the dashboard', /^https:\/\/dash\.example\.com\/app\/data-explorer\/discover#/.test(link), link);
    // set aside and shown again
    await h.click({in: F, text: 'Set aside'});
    await h.modalOpen(/^Set aside$/);
    await h.click({in: F, text: 'Cancel'});
    await h.modalClosed();
    await details();
    await h.click({in: F, text: 'Set aside'});
    await h.modalOpen(/^Set aside$/);
    await h.fill('#pathReason', 'planned ' + ODD);
    await fault('POST /api/soc/paths/\\d+/dismiss', 404, 'Gone ' + ODD);
    allow(/paths\/\d+\/dismiss/, 404, 'POST');
    await h.click({in: F, text: 'Save'});
    await h.toast(/Gone/);
    h.equal('what is sent', (await h.clickApi({in: F, text: 'Save'}, /dismiss$/)).json, {on: true, reason: 'planned ' + ODD});
    await h.modalClosed();
    await h.until(() => /No current path/.test(document.getElementById('pathGrid').textContent));
    await h.tick('#pathAll', true);
    h.check('shown on request', /Set aside/.test(await h.text('#aiPathGrid')));
    for (const label of ['Score', 'Hosts, in the order reached', 'ATT&CK tactics', 'First step', 'Last step', 'Status']) await h.click({in: '#aiPathGrid thead', sel: 'th', text: label});
    await details();
    h.equal('back', (await h.clickApi({in: F, text: 'Show again'}, /dismiss$/)).json, {on: false, reason: ''});
    await h.modalClosed();
    await h.until(() => !/Set aside/.test(document.getElementById('aiPathGrid').textContent));
    await details();
    await h.click({in: F, text: 'Close'});
    await h.modalClosed();
    // follow one
    await h.click({in: '#aiContent', text: 'Follow it'});
    await h.toast(/Give an address, an account or a host/);
    await h.select('#traceKind', 'host');
    await h.select('#traceHours', '24');
    await h.fill('#traceValue', 'web-01');
    h.equal('what is sent', (await h.clickApi({in: '#aiContent', text: 'Follow it'}, /paths\/trace$/)).json, {kind: 'host', value: 'web-01', hours: 24});
    await h.until(() => !!document.querySelector('#traceBody .path-svg'));
    await sorts('aiTraceSteps0', ['Time']);
    for (const label of ['Host', 'ATT&CK tactic', 'Step']) await h.click({in: '#aiTraceSteps0 thead', sel: 'th', text: label});
    await h.follow({in: '#aiTraceSteps0', sel: 'a[title]'});
    await xss('a trace');
    await h.click({in: F, text: 'Close'});
    await h.modalClosed();
    await h.select('#traceKind', 'account');
    await h.fill('#traceValue', 'nobody ' + ODD);
    await h.press('Enter', '#traceValue');
    await h.until(() => /No login and no unusual alert/.test((document.getElementById('traceBody') || {}).textContent));
    await h.click('.modal-close');
    await h.modalClosed();
    allow(/paths\/trace/, 400, 'POST');
    await h.select('#traceKind', 'host');
    await h.press('Enter', '#traceValue');
    await h.until(() => /No agent of that name/.test((document.getElementById('traceBody') || {}).textContent));
    await h.click('.modal-close');
    await h.modalClosed();
    // the chat and a case
    await details();
    await h.click({in: F, text: 'Ask the AI chat'});
    await h.modalClosed();
    await asked(/possible attack path \(#\d+\)/);
    await h.tab('ai');
    await show('Paths');
    await details();
    await fault('POST /api/soc/paths/\\d+/case', 409, 'AI off ' + ODD);
    allow(/paths\/\d+\/case/, 409, 'POST');
    await h.click({in: F, text: 'Open a case'});
    await h.toast(/AI off/);
    await h.clickApi({in: F, text: 'Open a case'}, /paths\/\d+\/case$/);
    await h.modalOpen(/^Case #\d+$/);
    await h.until(() => /web-01 -> db-01/.test(document.getElementById('modalBody').textContent));
    await xss('a case of a path');
  });

  await h.test('threat hunting', async () => {
    await begin(null);
    await set('indexer', null);
    await show('Hunts');
    h.check('says what is missing', /set up the read-only indexer connection/.test(await h.text('#aiContent')));
    await begin(null, 'Hunts');
    h.check('own ideas need the AI', /need the AI and the AI chat to be on/.test(await h.text('#aiContent')));
    h.check('not run yet', /Not run yet/.test(await h.text('#huntGrid')));
    await state({alerts: [], events: []});
    await h.clickApi({in: '#aiContent', text: 'Run all'}, /soc\/hunts\/run/);
    await h.until(() => /Cannot be hunted here/.test((document.getElementById('huntGrid') || {}).textContent));
    h.check('a hunt without records says which are missing', /Missing: file integrity monitoring/.test(await h.text('#huntGrid')) && /Nothing found/.test(await h.text('#huntGrid')));
    await h.click({in: '#aiContent', text: 'Settings'});
    await ready('Settings');
    await begin(Object.assign({}, ON, DASH, {chat_enabled: true}));
    await set('soc');
    await show('Hunts');
    await fault('POST /api/soc/hunts/run', 502, 'Indexer gone ' + ODD);
    allow(/soc\/hunts\/run/, 502, 'POST');
    await h.click({in: '#aiContent', text: 'Run all'});
    await h.toast(/Indexer gone/);
    await h.until(() => !!document.getElementById('aiHuntGrid'));
    await h.clickApi({in: '#aiContent', text: 'Run all'}, /soc\/hunts\/run/);
    await h.until(() => /new \d/.test((document.getElementById('aiHuntGrid') || {}).innerText));
    const total = await h.count('#aiHuntGrid tbody tr');
    await sorts('aiHuntGrid', ['Hunt', 'ATT&CK'], x => x.split(/\s\s|\n/)[0]);
    await sorts('aiHuntGrid', ['To look at'], x => Number(x.split(/\s/)[0]));
    await h.click({in: '#aiHuntGrid thead', sel: 'th', text: 'Last run'});
    await h.tick('#huntHits', true);
    const open = await h.count('#aiHuntGrid tbody tr');
    h.check('only with hits', open > 0 && open < total);
    await h.fill('#huntSearch', 'T1048');
    h.equal('search by technique', await h.count('#aiHuntGrid tbody tr'), 1);
    // one hunt
    await h.click({in: '#aiHuntGrid', text: 'Details'});
    await h.modalOpen(/^Data leaving$/);
    h.check('its hit', /db-01/.test(await h.text('#aiHuntHits')) && /Upload to a file-sharing site/.test(await h.text('#aiHuntHits')));
    for (const label of ['Host', 'What', 'Alerts', 'Last alert']) await h.click({in: '#aiHuntHits thead', sel: 'th', text: label});
    const link = await h.follow({in: '#aiHuntHits', sel: 'a[title]'});
    h.check('its records in the dashboard', /^https:\/\/dash\.example\.com\/app\/data-explorer\/discover#/.test(link), link);
    await fault('POST /api/soc/hunts/check', 404, 'Gone ' + ODD);
    allow(/hunts\/check/, 404, 'POST');
    await h.click({in: '#aiHuntHits', text: 'Mark as checked'});
    await h.toast(/Gone/);
    const sent = (await h.clickApi({in: '#aiHuntHits', text: 'Mark as checked'}, /hunts\/check/)).json;
    h.check('what is sent', sent.hunt === 'exfiltration' && sent.host === 'db-01' && sent.on === true, JSON.stringify(sent));
    await h.until(() => /Not checked/.test(document.getElementById('aiHuntHits').textContent));
    h.equal('it left the list', await h.eval(() => document.querySelectorAll('#aiHuntGrid button').length), 0);
    h.equal('back', (await h.clickApi({in: '#aiHuntHits', text: 'Not checked'}, /hunts\/check/)).json.on, false);
    await h.until(() => !/Not checked/.test(document.getElementById('aiHuntHits').textContent));
    h.equal('only this one', (await h.clickApi({in: F, text: 'Run this one now'}, /hunts\/run/)).json, {hunt: 'exfiltration'});
    await h.click({in: F, text: 'Close'});
    await h.modalClosed();
    await h.fill('#huntSearch', B.nasty.slice(0, 6));
    await h.tick('#huntHits', false);
    await h.fill('#huntSearch', 'db-01');
    h.check('search by host', (await h.count('#aiHuntGrid tbody tr')) > 0);
    await xss('the library');
    // ideas of the model
    await h.fill('#huntText', 'half a sentence');
    await fault('POST /api/soc/hunts/ideas', 502, 'Model gone ' + ODD);
    allow(/hunts\/ideas/, 502, 'POST');
    await h.click('#huntIdeas');
    await h.toast(/Model gone/);
    await h.until(() => !(document.getElementById('huntIdeas') || {disabled: true}).disabled);
    h.equal('what is typed stays', await h.value('#huntText'), 'half a sentence');
    h.equal('what is sent', (await h.clickApi('#huntIdeas', /hunts\/ideas/)).json, {lang: 'en'});
    await h.until(() => !!document.querySelector('.hunt-idea'));
    h.check('an idea is text', (await h.text('.hunt-idea')).includes(B.nasty));
    await h.click({in: '.hunt-idea', text: 'Use this'});
    h.check('it is taken over', /^A service account logs in from workstations .*Logins of backup$/.test(await h.value('#huntText')));
    // an own hunt
    await h.fill('#huntText', 'short');
    await h.click('#huntStart');
    await h.toast(/10 to 2000 characters/);
    await fault('POST /api/soc/hunts/own', 429, 'Token limit reached ' + ODD);
    allow(/hunts\/own$/, 429, 'POST');
    const mine = 'Somebody uses the backup account from a workstation ' + ODD;
    await h.fill('#huntText', mine);
    await h.click('#huntStart');
    await h.toast(/Token limit reached/);
    await state({llm: {delay: 0.15}});
    h.equal('what is sent', (await h.clickApi('#huntStart', /hunts\/own$/)).json, {hypothesis: mine, lang: 'en'});
    await h.modalOpen(/^Threat hunt #\d+$/);
    await h.until(() => /Confidence:/.test(document.getElementById('modalBody').textContent));
    const t = await h.text(M);
    h.check('the report', t.includes(ODD) && /tool calls ·/.test(t) && /Evidence found/.test(t) && t.includes(B.nasty), t.slice(0, 900));
    await xss('a hunt');
    await h.click({in: F, text: 'Close'});
    await h.modalClosed();
    await h.until(() => /Evidence found/.test((document.getElementById('aiHuntOwn') || {}).innerText));
    await state({llm: {answer: {verdict: 'benign'}}});
    const id = await h.eval(() => api('/soc/hunts/own', 'POST', {hypothesis: 'A second idea of the test', lang: 'en'}).then(r => r.id));
    await h.until(async i => (await api('/soc/hunts/own/' + i)).investigation.status !== 'running', id);
    await show('Risk');
    await show('Hunts');
    await h.until(() => document.querySelectorAll('#aiHuntOwn tbody tr').length === 2);
    await sorts('aiHuntOwn', ['Time', 'Hypothesis', 'Result', 'Started by']);
    await h.click({in: '#aiHuntOwn', text: 'Details'});
    await h.modalOpen(/^Threat hunt #\d+$/);
    await h.until(() => /Confidence:/.test(document.getElementById('modalBody').textContent));
    await h.click({in: F, text: 'Close'});
    await h.modalClosed();
  });

  await h.test('indicators in past records', async () => {
    await begin(Object.assign({}, ON, DASH, {chat_enabled: true}));
    await set('soc');
    const open = async () => { await show('Hunts'); await h.until(() => !!document.getElementById('iocText')); };
    const grid = async () => ((await h.count('#aiIocGrid')) ? names('aiIocGrid', 1) : []);
    const idle = () => h.until(() => !!document.getElementById('iocStart') && !document.getElementById('iocStart').disabled);
    await open();
    h.equal('nothing yet', await grid(), []);
    // what is refused
    await h.click('#iocStart');
    await h.toast(/Paste a text with indicators first/);
    await h.fill('#iocText', 'nothing in here ' + ODD);
    allow(/soc\/ioc$/, 400, 'POST');
    await h.click('#iocStart');
    await h.toast(/No address, domain, file hash or e-mail address was found/);
    h.equal('the text stays', await h.value('#iocText'), 'nothing in here ' + ODD);
    await idle();
    // a search
    const text = 'C2 at 198.51.100[.]200, 10.0.1.11 and hxxps://none[.]example[.]org/x, loader.exe';
    await h.fill('#iocText', text);
    await h.fill('#iocName', 'Advisory ' + B.nasty);
    await h.select('#iocDays', '90');
    await h.click('#iocKeep');
    await state({idx_delay: 0.7});
    h.equal('what is sent', (await h.clickApi('#iocStart', /soc\/ioc$/)).json, {text, name: 'Advisory ' + B.nasty, days: 90, keep_days: 90});
    h.check('it runs in the background', /Searching/.test(await h.text('#aiIocGrid')) && await h.eval(() => document.getElementById('iocStart').disabled));
    h.equal('the fields are empty again', [await h.value('#iocText'), await h.value('#iocName')], ['', '']);
    await h.fill('#iocText', 'the next one');
    await h.toast(/Found: 2 of 3/, 60000);
    await state({idx_delay: 0});
    await idle();
    h.equal('what was typed meanwhile stays', await h.value('#iocText'), 'the next one');
    h.check('listed', /Done/.test(await h.text('#aiIocGrid')) && /every day until/.test(await h.text('#aiIocGrid')));
    h.check('a hostile name is text', (await grid())[0].includes(B.nasty));
    await xss('the searches');
    // details
    const details = async () => { await h.click({in: '#aiIocGrid tbody tr:last-child', text: 'Details'}); await h.modalOpen(/^Search for indicators #\d+$/); };
    await details();
    const body = await h.text('#iocDetail');
    h.check('the address and its host', /198\.51\.100\.200/.test(body) && /web-01/.test(body) && /The last 90 days/.test(body), body.slice(0, 600));
    h.check('what was not searched', /File names and internal names: loader\.exe/.test(body), body.slice(0, 600));
    const link = await h.follow({in: '#aiIocHits', sel: 'a[title]'});
    h.check('its records in the dashboard', /^https:\/\/dash\.example\.com\/app\/data-explorer\/discover#/.test(link) && /198\.51\.100\.200|10\.0\.1\.11/.test(link), link);
    await sorts('aiIocHits', ['Indicator', 'Hosts', 'Last time']);
    await sorts('aiIocHits', ['Records'], x => Number(x.split(/\s/)[0].replace(/,/g, '')));
    await fault('POST /api/soc/ioc/[^/]+/check', 404, 'Gone ' + ODD);
    allow(/ioc\/\d+\/check/, 404, 'POST');
    const hit = {in: '#aiIocHits tbody tr:nth-child(1)', text: 'Mark as checked'};
    await h.eval(() => { aiGrids.aiIocHits.key = 'v'; aiGrids.aiIocHits.dir = 'asc'; aiGridSort('aiIocHits', 'v'); });
    await h.click(hit);
    h.check('told as text', (await h.toast(/Gone/)).includes(ODD));
    h.equal('what is sent', (await h.clickApi(hit, /ioc\/\d+\/check/)).json, {value: '198.51.100.200', on: true});
    await h.until(() => /Not checked/.test(document.getElementById('aiIocHits').innerText));
    await h.clickApi({in: '#aiIocHits', text: 'Mark as checked'}, /ioc\/\d+\/check/);
    await h.until(() => /All checked/.test(document.getElementById('aiIocGrid').innerText));
    h.equal('back', (await h.clickApi({in: '#aiIocHits', text: 'Not checked'}, /ioc\/\d+\/check/)).json.on, false);
    await h.until(() => /Mark as checked/.test(document.getElementById('aiIocHits').innerText));
    // the daily search
    await fault('POST /api/soc/ioc/[^/]+/keep', 400, 'No ' + ODD);
    allow(/ioc\/\d+\/keep/, 400, 'POST');
    await h.click({in: F, text: 'Stop the daily search'});
    await h.toast(/No <b>/);
    h.equal('stopped', (await h.clickApi({in: F, text: 'Stop the daily search'}, /ioc\/\d+\/keep/)).json, {days: 0});
    await h.until(() => /Search new records every day/.test(document.getElementById('iocKeepBtn').innerText));
    h.check('no date any more', !/every day until/.test(await h.text('#aiIocGrid')));
    h.equal('started', (await h.clickApi({in: F, text: 'Search new records every day'}, /ioc\/\d+\/keep/)).json, {days: 90});
    await h.until(() => /every day until/.test(document.getElementById('aiIocGrid').innerText));
    // from here to a case and the chat
    await h.click({in: F, text: 'Open a case'});
    await h.modalOpen(/^New case$/);
    h.check('the title is prepared', /198\.51\.100\.200/.test(await h.value('#caseTitle')));
    await h.click({in: F, text: 'Cancel'});
    await h.modalClosed();
    await details();
    await h.click({in: F, text: 'Close'});
    await h.modalClosed();
    // a second one finds nothing, a third fails
    await h.fill('#iocText', '192.0.2.250');
    await h.select('#iocDays', '0');
    await h.clickApi('#iocStart', /soc\/ioc$/);
    await h.toast(/None of the 1 indicators was found/, 60000);
    await idle();
    await state({idx_fail: 500});
    await h.fill('#iocText', '192.0.2.251');
    await h.clickApi('#iocStart', /soc\/ioc$/);
    await h.toast(/The search failed: /, 60000);
    await state({idx_fail: null});
    await idle();
    h.equal('three', (await grid()).length, 3);
    await sorts('aiIocGrid', ['Time', 'Name', 'Status', 'Started by']);
    await sorts('aiIocGrid', ['Indicators', 'Found'], x => Number(x.split(/\s/)[0] || 0));
    // removing
    await h.eval(() => { aiGrids.aiIocGrid.key = 'found'; aiGrids.aiIocGrid.dir = 'desc'; aiGridSort('aiIocGrid', 'found'); });
    const row = {in: '#aiIocGrid tbody tr:nth-child(1)', text: 'Remove'}, C = '.modal-footer';
    await h.click(row);
    await h.modalOpen(/^Confirm$/);
    await h.click({in: C, text: 'Cancel'});
    await h.modalClosed();
    h.equal('still three', (await grid()).length, 3);
    await h.click(row);
    await fault('POST /api/soc/ioc/[^/]+/remove', 400, 'Busy ' + ODD);
    allow(/ioc\/\d+\/remove/, 400, 'POST');
    await h.click({in: C, text: 'Confirm'});
    await h.toast(/Busy/);
    await h.click(row);
    await h.clickApi({in: C, text: 'Confirm'}, /ioc\/\d+\/remove/);
    await h.until(() => document.querySelectorAll('#aiIocGrid tbody tr').length === 2);
    await h.eval(() => { aiGrids.aiIocHits = undefined; });
    await h.eval(() => showIoc(aiIoc.searches.find(s => s.hits.length).id));
    await h.modalOpen(/^Search for indicators/);
    await h.click({in: F, text: 'Ask the AI chat'});
    await h.modalClosed();
    await asked(/These indicators were found in our records/);
    // the list cannot be read
    await fault('GET /api/soc/ioc', 502, 'Gone ' + ODD);
    allow(/soc\/ioc$/, 502, 'GET');
    await h.tab('ai');               // it opens the view that was open last
    await h.until(() => /Gone/.test((document.getElementById('iocBox') || {}).innerText));
    h.check('the error is text', (await h.text('#iocBox')).includes(ODD));
  });

  await h.test('rule tuning', async () => {
    await begin(ON);
    await set('indexer', null);
    await show('Tuning');
    h.check('says what is missing', /set up the read-only indexer connection/.test(await h.text('#aiContent')));
    await h.click({in: '#aiContent', text: 'Settings'});
    await ready('Settings');
    await begin(Object.assign({}, ON, DASH, {chat_enabled: true}));
    await set('tune');
    await show('Tuning');
    const rules = async () => (await names('aiTuneGrid', 0)).map(x => x.match(/^\S+/)[0]);
    const row = async r => h.eval(x => [...document.querySelectorAll('#aiTuneGrid tbody tr')].find(t => t.innerText.trim().startsWith(x)).innerText, r);
    const all = await rules();
    h.equal('the rules, most attention first', all.slice().sort(), ['100300', '100400', '100401', '2904', '31151', '510', '550', '5501']);
    for (const [r, t] of [['100300', 'An exception fits'], ['550', 'An exception fits'], ['100400', 'Only a general match'], ['510', 'Only a general match'], ['2904', 'No pattern'], ['31151', 'Outside sources'], ['5501', 'For the record']]) h.check(r + ': ' + t, (await row(r)).includes(t), await row(r));
    h.check('what is in common', /svc-backup/.test(await row('100300')) && /\/srv\/app\/cache\/\*/.test(await row('550')));
    await xss('the rules');
    await sorts('aiTuneGrid', ['Alerts in 7 days', 'Share of attention'], x => Number(x.replace(/[,%]/g, '')));
    await h.click({in: '#aiTuneGrid thead', sel: 'th', text: 'Rule'});
    await h.click({in: '#aiTuneGrid thead', sel: 'th', text: 'Result'});
    await h.select('#tuneState', 'no_shape');
    h.equal('one result', await rules(), ['2904']);
    for (const s of ['broad', 'public', 'blocked', 'volume', 'ready']) await h.select('#tuneState', s);
    h.equal('those that fit', (await rules()).sort(), ['100300', '100401', '550']);
    await h.fill('#tuneSearch', 'SVC-BACKUP');
    h.equal('search', await rules(), ['100300']);
    await h.fill('#tuneSearch', 'nothing like it');
    h.check('nothing', /Nothing matches the filter/.test(await h.text('#tuneGrid')));
    await h.fill('#tuneSearch', '100300');
    await fault('POST /api/soc/tuning/refresh', 502, 'Indexer gone ' + ODD);
    allow(/soc\/tuning\/refresh/, 502, 'POST');
    await h.click({in: '#aiContent', text: 'Compute again'});
    h.check('told as text', (await h.toast(/Indexer gone/)).includes(ODD));
    await h.until(() => !!document.getElementById('aiTuneGrid'));
    await h.clickApi({in: '#aiContent', text: 'Compute again'}, /soc\/tuning\/refresh/);
    await ready('Tuning');
    h.equal('the search stays', await h.value('#tuneSearch'), '100300');
    // one rule
    const details = async r => { await h.fill('#tuneSearch', r); await h.click({in: '#aiTuneGrid', text: 'Details'}); await h.modalOpen(new RegExp('^Rule .*' + r + '$')); };
    await fault('GET /api/soc/tuning/[^/]+/exception', 404, 'Gone ' + ODD);
    allow(/tuning\/[^/]+\/exception/, 404, 'GET');
    await details('100300');
    await h.until(() => /Gone/.test((document.getElementById('tuneText') || {}).innerText));
    h.check('the error is text', (await h.text('#tuneText')).includes(ODD));
    await h.click({in: F, text: 'Close'});
    await h.modalClosed();
    await details('100300');
    await h.until(() => !!document.getElementById('tuneXml'));
    const text = () => h.text('#tuneXml');
    h.check('the numbers', /84 alerts match this, 0 do not/.test((await h.text('#tuneDetail')).replace(/\s+/g, ' ')), (await h.text('#tuneDetail')).slice(0, 700));
    if (await h.count('#tuneLevel')) {
      h.check('a rule for a person to review', /<if_sid>100300<\/if_sid>/.test(await text()) && /level="3"/.test(await text()) && /a \\x26 b/.test(await text()), await text());
      const at = h.mark();
      await h.select('#tuneLevel', '0');
      await h.api(/GET .*exception\?level=0$/, at);
      await h.until(() => /level="0"/.test((document.getElementById('tuneXml') || {}).textContent));
      h.equal('the choice is kept', await h.value('#tuneLevel'), '0');
    } else h.check('a filter for the Sigma rule', /filter_known:/.test(await text()) && /wazuh\.agent\.name: 'web-01'/.test(await text()), await text());
    h.check('hostile text is text', (await h.text('#tuneDetail')).includes(B.nasty));
    await xss('one rule');
    await h.click({in: '#tuneText', text: 'Copy'});
    await h.toast(/opied/);
    const link = await h.follow({in: F, sel: 'a[title]'});
    h.check('its records in the dashboard', /^https:\/\/dash\.example\.com\/app\/data-explorer\/discover#/.test(link) && /100300/.test(link), link);
    // it is right as it is
    const right = async () => { await h.click({in: F, text: 'The rule is right'}); await h.modalOpen(/^The rule is right$/); };
    await right();
    for (const bad of ['0', '366', '']) { await h.fill('#tuneDays', bad); await h.click({in: F, text: 'Save'}); await h.toast(/whole number from 1 to 365/); }
    await h.click({in: F, text: 'Cancel'});
    await h.modalClosed();
    await details('100300');
    await right();
    await h.fill('#tuneDays', '7');
    await h.fill('#tuneReason', 'known ' + ODD);
    await fault('POST /api/soc/tuning/[^/]+/keep', 404, 'No ' + ODD);
    allow(/tuning\/[^/]+\/keep/, 404, 'POST');
    await h.click({in: F, text: 'Save'});
    await h.toast(/No <b>/);
    h.equal('what is sent', (await h.clickApi({in: F, text: 'Save'}, /tuning\/[^/]+\/keep$/)).json, {days: 7, reason: 'known ' + ODD});
    await h.modalClosed();
    h.check('not listed', /Nothing matches the filter/.test(await h.text('#tuneGrid')));
    await h.click('#tuneKept');
    h.check('shown on request', /Marked as right/.test(await h.text('#tuneGrid')));
    await details('100300');
    h.check('who and why', (await h.text('#tuneDetail')).includes('known ' + ODD));
    h.equal('back', (await h.clickApi({in: F, text: 'List it again'}, /tuning\/[^/]+\/keep$/)).json.days, 0);
    await h.modalClosed();
    await h.click('#tuneKept');
    // a serious rule that only its host explains, one with a warning, and one for the record
    await h.select('#tuneState', '');
    await details('100400');
    h.check('no exception', !(await h.count('#tuneText')) && /no exception is offered for the place alone/.test(await h.text('#tuneDetail')));
    await h.click('.modal-close');
    await h.modalClosed();
    await details('100401');
    await h.until(() => !!document.getElementById('tuneXml'));
    h.check('a warning', /reports something serious/.test(await h.text('#tuneText')));
    await h.click('.modal-close');
    await h.modalClosed();
    await details('510');
    await h.until(() => !!document.getElementById('tuneXml'));
    h.check('a warning about the place', /names no program or file/.test(await h.text('#tuneText')));
    await h.click('.modal-close');
    await h.modalClosed();
    await details('5501');
    h.check('no exception for records', !(await h.count('#tuneText')) && /no exception is suggested/.test(await h.text('#tuneDetail')));
    await h.click({in: F, text: 'Ask the AI chat'});
    await h.modalClosed();
    await asked(/raised [\d,]+ alerts in 7 days/);
    // nothing to tune
    await begin(ON);
    await state({alerts: [], events: []});
    await show('Tuning');
    h.check('nothing to tune', /No rule fires often enough/.test(await h.text('#aiContent')));
  });

  await h.test('ATT&CK coverage', async () => {
    await begin(ON);
    await set('indexer', null);
    await show('Coverage');
    h.check('says what is missing', /set up the read-only indexer connection/.test(await h.text('#aiContent')));
    await begin(Object.assign({}, ON, DASH, {chat_enabled: true}));
    await set('cover');
    await show('Coverage');
    const kpi = async () => (await h.eval(() => [...document.querySelectorAll('#aiContent .arx-kpi-val')].map(e => Number(e.innerText))));
    if (five) {
      const first = await kpi();
      h.check('without the list of rules only what alerted is known', /list of rules was not read yet/.test(await h.text('#aiContent')) && first[0] === 1 && first[1] === 0 && first[2] === 0, String(first));
      h.equal('the address of the known indexer', await h.value('#cvUrl'), B.base);
      const go = {in: '#aiContent', text: 'Connect'};
      await h.fill('#cvUser', '');
      await h.click(go);
      await h.toast(/Enter the user name and password/);
      await h.fill('#cvUser', 'admin');
      await h.fill('#cvPass', 'wrong');
      await h.fill('#cvUrl', 'https://indexer.example.com:9200');
      await h.click('#cvVerify');
      await h.click('#cvVerify');
      allow(/soc\/coverage\/rules$/, 400, 'POST');
      await h.click(go);
      h.check('refused, as text', (await h.toast(/refused the account/)).includes(B.nasty));
      await h.fill('#cvPass', 'right');
      const sent = (await h.clickApi(go, /soc\/coverage\/rules$/)).json;
      h.equal('what is sent', [sent.url, sent.username, sent.password], ['https://indexer.example.com:9200', 'admin', 'right']);
      await h.toast(/list of rules was read/);
      h.check('the password is not kept on the server', !JSON.stringify(await set('read', ['SELECT v FROM attack_meta'])).includes('right'));
    }
    const nums = await kpi();
    h.equal('seen, ready, on paper', nums.slice(0, 3), [1, 2, 1]);
    h.check('no rule', nums[3] > 100, String(nums[3]));
    const rows = async () => (await names('aiCovGrid', 0)).map(x => x.match(/^\S+/)[0]);
    const cell = async (id, n) => h.eval((x, k) => [...document.querySelectorAll('#aiCovGrid tbody tr')].find(t => t.innerText.trim().startsWith(x + ' ')).cells[k].innerText.trim(), id, n);
    for (const [s, ids] of [['seen', ['T1059']], ['quiet', ['T1021', 'T1110']], ['unsure', ['T1003']]]) { await h.select('#covState', s); h.equal(s, (await rows()).sort(), ids); }
    h.equal('the word for it', await cell('T1003', 2), 'On paper only');
    await h.select('#covState', 'none');
    h.check('those without a rule', (await rows()).length === nums[3]);
    await h.click('#covPack');
    h.check('a pack would help', (await rows()).length > 0 && (await rows()).length < nums[3] && /jt-/.test((await names('aiCovGrid', 5)).join(' ')));
    await h.click('#covPack');
    await h.select('#covState', '');
    await h.select('#covTactic', 'Credential Access');
    h.check('one tactic', (await rows()).includes('T1003') && !(await rows()).includes('T1059'));
    h.check('marked in the chart', await h.eval(() => document.querySelector('.cov-row.active').dataset.tactic === 'Credential Access'));
    await h.click('.cov-row[data-tactic="Execution"]');
    h.equal('a row of the chart picks it', await h.value('#covTactic'), 'Execution');
    h.check('its techniques', (await rows()).includes('T1059') && !(await rows()).includes('T1003'));
    await h.click('.cov-row[data-tactic="Execution"]');
    h.equal('again: all of them', await h.value('#covTactic'), '');
    await h.click('#covSub');
    h.check('sub-techniques', (await rows()).includes('T1059.004'));
    await h.click('#covSub');
    h.check('and without', !(await rows()).includes('T1059.004'));
    await sorts('aiCovGrid', ['Rules', 'Alerts in 30 days'], x => Number(x.replace(/,/g, '')));
    await h.click({in: '#aiCovGrid thead', sel: 'th', text: 'Technique'});
    await h.click({in: '#aiCovGrid thead', sel: 'th', text: 'Result'});
    await h.fill('#covSearch', '100302');
    h.check('search by rule', (await rows()).every(x => /^T1003/.test(x)) && (await rows()).length === 2, String(await rows()));
    await h.fill('#covSearch', 'nothing like it');
    h.check('nothing', /Nothing matches the filter/.test(await h.text('#covGrid')));
    await h.fill('#covSearch', 't1003.001');
    await fault('POST /api/soc/coverage/refresh', 502, 'Indexer gone ' + ODD);
    allow(/soc\/coverage\/refresh/, 502, 'POST');
    await h.click({in: '#aiContent', text: 'Compute again'});
    h.check('told as text', (await h.toast(/Indexer gone/)).includes(ODD));
    await h.until(() => !!document.getElementById('aiCovGrid'));
    await h.clickApi({in: '#aiContent', text: 'Compute again'}, /soc\/coverage\/refresh/);
    await ready('Coverage');
    h.equal('the search stays', await h.value('#covSearch'), 't1003.001');
    const details = async id => { await h.fill('#covSearch', id); await h.click({in: '#aiCovGrid', text: 'Details'}); await h.modalOpen(new RegExp('^' + id + '$')); };
    await details('T1003.001');
    h.check('its rule and the silent file', /100302/.test(await h.text('#covDetail')) && /No alerts in 30 days/.test(await h.text('#covDetail')) && (await h.text('#covDetail')).includes('<b>'), await h.text('#covDetail'));
    await xss('one technique');
    h.equal('its page at MITRE, in a new window', (await h.follow('#modalFooter a[href*="mitre.org"]')).slice(0, 2), ['https://attack.mitre.org/techniques/T1003/001/', '_blank']);
    h.check('no records without alerts', !(await h.count('#modalFooter a[title]')));
    await h.click({in: F, text: 'Close'});
    await h.modalClosed();
    await details('T1059.004');
    h.check('6 alerts', /Alerts in 30 days\s*6/.test(await h.text('#covDetail')), await h.text('#covDetail'));
    const link = await h.follow({in: F, sel: 'a[title]'});
    h.check('its records in the dashboard', /^https:\/\/dash\.example\.com\/app\/data-explorer\/discover#/.test(link) && /T1059/.test(link), link);
    await h.click({in: F, text: 'Ask the AI chat'});
    await h.modalClosed();
    await asked(/ATT&CK technique T1059\.004/);
  });

  await h.test('the patch plan', async () => {
    await begin(ON);
    await set('indexer', null);
    await show('Patch');
    h.check('it says what is missing', /set up the read-only indexer connection under Settings/.test(await h.text('#aiContent')), await h.text('#aiContent'));
    await h.click({in: '#aiContent', text: 'Settings'});
    await ready('Settings');
    await set('indexer', 'good');
    await show('Patch');
await h.until(() => /openssl/.test((document.getElementById('aiPatchGrid') || {}).innerText));
    allow(/ai\/patch\/refresh/, 502, 'POST');
    await state({idx_fail: {status: 500, message: 'shard broken ' + ODD, times: 50}});
    await h.click({in: '#aiContent', text: 'Refresh plan'});
    await h.until(() => /shard broken|500/.test(document.getElementById('aiContent').textContent + [...document.querySelectorAll('.toast')].map(t => t.textContent).join()));
    await state({idx_fail: null});
    await show('Patch');
    await set('patch_plan', {days: 9});
    await h.eval(() => { aiPatch = null; });
    await show('Patch');
    await h.clickApi({in: '#aiContent', text: 'Refresh plan'}, /patch\/refresh$/);
    await ready('Patch');
    await h.until(() => /Priority 1/.test(document.querySelector('.arx-kpis').innerText));
    const kpi = await h.eval(() => Object.fromEntries([...document.querySelector('.arx-kpis').children].map(k => { const t = k.innerText.split('\n').map(x => x.trim()).filter(Boolean); return [t.find(x => /[A-Za-z]/.test(x)), Number(t.find(x => /^\d+$/.test(x)))]; })));
    h.check('the tiles', kpi['Priority 1'] === 1 && kpi['Hosts to update'] === 3 && kpi.Updated === 1 && kpi.Overdue >= 1, JSON.stringify(kpi));
    const total = (await pk()).length;
    h.check('the hostile package name is text', (await h.text('#aiPatchGrid')).includes(B.nasty));
    await xss('the patch plan');
    h.check('a package without a fix is only counted', !(await h.text('#aiPatchGrid')).includes('libfoo') && /1 CVEs on 1 hosts that have no fixed version/.test(await h.text('#aiContent')), await h.text('.pp-note'));
    h.check('what was updated', /curl/.test(await h.text('#ppClosed')) && /Updated/.test(await h.text('#ppClosed')) && /bash/.test(await h.text('#ppClosed')) && /Agent no longer reports/.test(await h.text('#ppClosed')), await h.text('#ppClosed'));
    const heads = id => h.eval(i => [...document.querySelectorAll('#' + i + ' th.sortable')].map(t => t.innerText.trim()), id);
    await sorts('aiPatchGrid', await heads('aiPatchGrid'));
    await sorts('aiPatchClosed', await heads('aiPatchClosed'));
    // filters
    const count = {};
    for (const v of ['1', '2', '3', '4', 'overdue', 'kev', 'exposed', 'listens', 'esm', '']) {
      await h.select('#ppFilter', v);
      count[v] = (await pk()).length;
      if (!count[v]) h.check('nothing found is said', /Nothing matches the filter/.test(await h.text('#ppGrid')));
    }
    h.check('each filter', count['1'] === 1 && count.kev === 1 && count.exposed === 0 && count.listens === 1 && count.esm === 1 && count[''] === total && count['1'] + count['2'] + count['3'] + count['4'] === total, JSON.stringify(count));
    await h.select('#ppFilter', 'listens');
    h.check('a program that listens on the network comes earlier', /postgresql-16/.test(await h.text('#aiPatchGrid')) && /Port 5432/.test(await h.text('#aiPatchGrid')) && /P2/.test(await h.text('#aiPatchGrid')), await h.text('#aiPatchGrid'));
    await h.click({in: '#aiPatchGrid', text: 'Details'});
    await h.modalOpen(/postgresql-16$/);
    h.check('and says why', /High in a program that listens on the network/.test(await h.text(M)) && /Listens on\s*5432/.test(await h.text(M)), await h.text(M));
    await h.click({in: F, text: 'Close'});
    await h.modalClosed();
    await h.select('#ppFilter', '');
    await h.fill('#ppSearch', 'OPENSSL');
    await packs(1);
    await h.downloads();
    await h.click({in: '#aiContent', text: 'Export CSV'});
    let f = (await h.downloads()).slice(-1)[0];
    h.check('the file holds what is shown', f.name === 'patch-plan.csv' && f.text.split('\n').length === 2 && /^priority,due,overdue,agent,/.test(f.text) && /"openssl"/.test(f.text) && /"CVE-2026-0002"/.test(f.text), f.text);
    await h.fill('#ppSearch', 'nothing ' + ODD);
    await packs(0);
    await h.click({in: '#aiContent', text: 'Export CSV'});
    await h.toast(/Nothing to export/);
    await h.fill('#ppSearch', '');
    await packs(total);
    await h.click({in: '#aiContent', text: 'Export CSV'});
    f = (await h.downloads()).slice(-1)[0];
    h.check('quotes in a name keep the columns', f.text.includes(`"${B.nasty.replace(/"/g, '""')}"`), f.text.slice(0, 1500));
    // a filter stays through a refresh; a failed one keeps the plan
    await h.fill('#ppSearch', 'openssl');
    await fault('POST /api/ai/patch/refresh', 502, 'Indexer gone ' + ODD);
    await h.click({in: '#aiContent', text: 'Refresh plan'});
    await h.toast(/Indexer gone/);
    await packs(1);
    h.equal('the search stays', await h.value('#ppSearch'), 'openssl');

    // one row
    await h.click({in: '#aiPatchGrid', text: 'Details'});
    await h.modalOpen(/^web-01 · openssl$/);
    const t = await h.text(M);
    h.check('the detail', /3\.0\.2-1/.test(t) && /3\.0\.2-9/.test(t) && /On CISA KEV \(exploited in the wild\): CVE-2026-0002/.test(t) && /CVE-2026-0001/.test(t), t);
    const cmd = await h.text('#modalBody .pp-cmd');
    await h.click({in: M, text: 'Copy'});
    await h.toast(/Copied/);
    h.equal('the command is copied', flat(await h.copied()), flat(cmd));
    await h.click({in: F, text: 'Close'});
    await h.modalClosed();
    await h.fill('#ppSearch', 'onerror');
    await packs(1);
    await h.click({in: '#aiPatchGrid', text: 'Details'});
    await h.modalOpen(/onerror/);
    h.check('a hostile name in the detail', (await h.text(M)).includes(B.nasty));
    await xss('the detail of a package');
    await h.click('.modal-close');
    await h.fill('#ppSearch', '');
  });

  await h.test('exposed hosts and days', async () => {
    await begin(ON);
    await set('patch_plan', {days: 0});
    await show('Patch');
    const openIt = async () => { await h.click({in: '#aiContent', text: 'Exposed hosts and days'}); await h.modalOpen(/^Exposed hosts and days$/); };
    await openIt();
    const days = await vals('ppSla1', 'ppSla2', 'ppSla3', 'ppSla4');
    h.check('the days of the start', days.every(d => Number(d) > 0), days.join());
    allow(/patch\/settings/, 400, 'POST');
    await h.fill('#ppExposed', 'web-01\n' + ODD);
    const save = {in: F, text: 'Save'};
    let r = await h.clickApi(save, PS);
    h.equal('a name that cannot be one is refused', r.status, 400);
    await h.until(() => document.querySelector('.toast'));
    h.equal('the form stays as typed', await h.value('#ppExposed'), 'web-01\n' + ODD);
    await h.fill('#ppExposed', 'web-01\n\n  mail-01 ');
    await h.fill('#ppSla1', '0');
    r = await h.clickApi(save, PS);
    h.equal('0 days are refused', r.status, 400);
    await h.fill('#ppSla1', '366');
    r = await h.clickApi(save, PS);
    h.equal('more than a year is refused', r.status, 400);
    await h.fill('#ppSla1', '2');
    await h.fill('#ppSla2', '5');
    await h.fill('#ppSla3', '20');
    await h.fill('#ppSla4', '');
    await h.eval(() => document.querySelectorAll('.toast').forEach(t => t.remove()));
    r = await h.clickApi(save, PS);
    h.equal('what is sent', r.json, {exposed: ['web-01', 'mail-01'], sla: {1: 2, 2: 5, 3: 20}});
    await h.toast(/Saved/);
    await h.modalClosed();
    await h.until(() => /web-01, mail-01/.test(document.getElementById('aiContent').innerText));
    h.check('the days are in the tiles', /2 days/.test(await h.text('.arx-kpis')) && /5 days/.test(await h.text('.arx-kpis')));
    await h.select('#ppFilter', 'exposed');
    h.check('the hosts are marked', (await pk()).length >= 3 && await h.count('#aiPatchGrid .pp-exp') >= 3);
    await openIt();
    h.equal('stored; an emptied day keeps its value', await vals('ppExposed', 'ppSla1', 'ppSla2', 'ppSla3', 'ppSla4'), ['web-01\nmail-01', '2', '5', '20', days[3]]);
    await h.fill('#ppExposed', 'never');
    await h.click({in: F, text: 'Cancel'});
    await h.modalClosed();
    for (const how of [() => h.click('.modal-close'), () => h.press('Escape')]) { await openIt(); await how(); await h.modalClosed(); }
    h.equal('Cancel, x and Escape store nothing', h.requests.filter(q => PS.test(q.method + ' ' + q.path) && /never/.test(JSON.stringify(q.json || q.body || ''))).length, 0);
    await openIt();
    await h.fill('#ppExposed', '');
    await h.clickApi(save, PS);
    await h.toast(/Saved/);
    await h.until(() => /none named/.test(document.getElementById('aiContent').innerText));
    await h.select('#ppFilter', '');
    await fault('GET /api/ai/patch$', 500, 'Broken ' + ODD);
    allow(/ai\/patch$/, 500, 'GET');
    await h.eval(() => { aiPatch = null; });
    await show('Patch');
    h.check('a plan that cannot be read is an error', /Broken/.test(await h.text('#aiContent .alert-error')));
    await h.click({in: '#aiContent', text: 'Settings'});
    await ready('Settings');
    await fault('GET /api/ai/settings$', 500, 'Broken ' + ODD);
    allow(/ai\/settings$/, 500, 'GET');
    await h.click({in: '#ai-panel', text: 'Refresh'});
    await h.until(() => /Broken/.test((document.querySelector('#aiContent .alert-error') || {}).textContent));
    await h.click({in: '#ai-panel', text: 'Refresh'});
    await ready('Settings');
  });

  /* ================================================ languages ================================================ */

  await h.test('the three languages', async () => {
    await begin(Object.assign({}, ON, INTEL), 'Incidents');
    await set('analysis', {});
    const seen = {};
    for (const lang of ['zh-TW', 'ja', 'en']) {
      await h.eval(l => localStorage.setItem('jtwz_lang', l), lang);
      await h.goto('/');
      await h.tab('ai');
      await show('Incidents');
      await rulesAre(['100200', '40112', '5763']);
      const names = [await h.text('#aiViewIncidents'), await h.text('#aiIncTable thead'), await h.text('#aiCaseBox')];
      await h.click({in: '#aiAnaTable tbody tr:nth-child(1)', sel: 'button'});
      await h.until(() => document.querySelector('#modalBody .ai-evidence'));
      names.push(await h.text('#modalTitle'));
      await h.click('.modal-close');
      await h.modalClosed();
      await show('Patch');
      names.push(await h.text('#aiContent'));
      await show('Settings');
      names.push(await h.text('.ai-sec[data-fold="limits"]'));
      await h.fill('#aiDaily', '5000');
      const r = await h.clickApi({in: '.ai-sec[data-fold="limits"]', sel: 'button.btn', nth: 0}, SETTINGS);
      h.equal(lang + ': saving works', [r.status, (r.json || {}).daily_tokens], [200, 5000]);
      await h.eval(() => document.querySelectorAll('.toast').forEach(t => t.remove()));
      await ready('Settings');
      seen[lang] = names;
    }
    for (const lang of ['zh-TW', 'ja']) seen[lang].forEach((t, i) => h.check(`${lang}: text ${i + 1} is translated`, t !== seen.en[i], t.slice(0, 80)));
  });
};
