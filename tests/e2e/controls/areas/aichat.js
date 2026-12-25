/* The AI chat tab: the bar, the conversation list, the header, the composer, sending and stopping, the messages and
   their buttons, live preview. The preview pane and the dialogs are in aichat2.js. The LLM server, the indexer and the
   conversations are in mock_ext/aichat.py; a word like E2E-late in a question chooses what the model does. */
const ODD = `<b>x</b>'"&`;
const wait = ms => new Promise(r => setTimeout(r, ms));

module.exports = async function (h) {
  const five = h.major === 5;
  const ctl = o => h.eval(x => fetch('/e2e-control', {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(x)}).then(r => r.json()), o);
  const state = () => h.eval(() => fetch('/e2e-control').then(r => r.json()));
  const answer = (match, status, body, more) => ctl(Object.assign({match, status, body}, more));
  let id = {};
  const row = cid => `.ai-conv-open[data-args="[${cid}]"]`;
  const inList = cid => h.count(row(cid));
  const button = async (cid, cls) => `.ai-conv:has(${row(cid)}) ${cls}`;     // a button of the row, which has no name of its own
  const title = () => h.text('#ai-head .ai-head-title');
  const message = () => h.eval(() => { const m = document.getElementById('ai-message'); return m.classList.contains('hidden') ? '' : m.textContent; });
  const isError = () => h.eval(() => { const m = document.getElementById('ai-message'); return !m.classList.contains('hidden') && m.classList.contains('pk-err'); });
  const messageIs = async (name, want) => {
    await h.until(() => !document.getElementById('ai-message').classList.contains('hidden')).catch(() => {});
    const m = await message();
    h.check(name, want instanceof RegExp ? want.test(m) : m === want, m);
  };
  const idle = () => h.until(() => document.getElementById('ai-stop').classList.contains('hidden'));
  const busy = () => h.until(() => !document.getElementById('ai-stop').classList.contains('hidden'));
  const open = async key => {
    const q = await h.clickApi(row(id[key]), new RegExp(`GET /api/ai/conversations/${id[key]}$`));
    await h.until(c => { const e = document.querySelector('.ai-conv-current .ai-conv-open'); return e && e.dataset.args === `[${c}]`; }, id[key]);
    return q;
  };
  const newChat = async () => { await h.click('.ai-new'); await h.until(() => !!document.querySelector('#ai-thread .ai-empty')); };
  const groups = () => h.eval(() => [...document.querySelectorAll('.ai-conv-group')].map(g => g.dataset.arg));
  const owned = () => h.eval(() => window.__owned === undefined ? null : window.__owned);

  await h.login();
  const enter = async () => {
    await h.tab('aichat');
    await h.until(() => document.querySelectorAll('#ai-convs .ai-conv').length > 0 && !!document.querySelector('#ai-thread .ai-empty, #ai-thread .ai-msg'));
  };
  await enter();
  id = (await state()).conversations;

  /* ---- the bar ---- */

  await h.test('the bar: state, server, user, tokens', async () => {
    const bar = await h.text('#ai-status');
    h.check('chat is on', /^AI chat on|^On/i.test(bar), bar);
    h.check('the user', bar.includes('soc-analyst'), bar);
    h.check('the model of the chosen server', (await h.eval(() => { const s = document.getElementById('ai-llm'); return s.options[s.selectedIndex].textContent; })) === 'Local · demo-model');
    h.check('the tokens used', /Site today [\d,]+ \/ this month [\d,]+ ?Mine today [\d,]+ \/ this month [\d,]+/.test(await h.text('#ai-usage')), await h.text('#ai-usage'));
    h.equal('the note on 5.x', await h.eval(() => !!document.querySelector('#aichat-panel .v5-ai-note').getClientRects().length), five);
    h.equal('no message', await message(), '');
  });

  await h.test('the LLM server of the next question', async () => {
    h.equal('the servers, as text', await h.eval(() => [...document.getElementById('ai-llm').options].map(o => o.value)), ['Local', 'Second ' + ODD]);
    const from = h.mark();
    await h.select('#ai-llm', 'Second ' + ODD);
    await h.api(/GET \/api\/ai\/chat\/status/, from);
    h.equal('stays chosen', await h.value('#ai-llm'), 'Second ' + ODD);
    await h.goto('/');
    await enter();
    h.equal('kept after a reload', await h.value('#ai-llm'), 'Second ' + ODD);
    await h.fill('#ai-input', 'who answers?');
    const q = await h.clickApi('#ai-send', /POST \/api\/ai\/chat$/);
    h.equal('sent with the question', q.json.llm, 'Second ' + ODD);
    await idle();
    h.equal('the header names the server', await h.text('#ai-head .ai-head-server'), 'Second ' + ODD);
    const used = (await state()).log.llm.slice(-1)[0];
    h.check('that server was asked', JSON.stringify(used).includes('other-model'), JSON.stringify(used).slice(0, 200));
    await newChat();
    await h.select('#ai-llm', 'Local');
    h.equal('back to the first', await h.value('#ai-llm'), 'Local');
  });

  await h.test('Settings opens the settings of the AI response tab', async () => {
    await h.click('#ai-status [data-act="aiOpenSettings"]');
    await h.until(() => document.getElementById('ai-panel').classList.contains('active') && !!document.getElementById('aiChatEnabled'));
    h.check('the chat fields are on screen', await h.eval(() => ['aiChatRounds', 'aiChatRange', 'aiChatKeep', 'aiDashUrl'].every(i => document.getElementById(i).getClientRects().length)));
    await enter();
  });

  await h.test('chat switched off, no server, no indexer', async () => {
    await ctl({settings: {chat_enabled: false}});
    await h.tab('agents');
    await enter();
    await h.until(() => /AI chat is off/.test(document.getElementById('ai-notice').textContent));
    h.check('Send is off', await h.eval(() => document.getElementById('ai-send').disabled));
    h.allowFailure(/^\/api\/ai\/chat$/, 409, 'POST');
    await h.fill('#ai-input', 'hello <b>');
    await h.press('Control', '#ai-input');
    await h.page.keyboard.down('Control'); await h.page.keyboard.press('Enter'); await h.page.keyboard.up('Control');
    await h.until(() => !document.getElementById('ai-message').classList.contains('hidden'));
    h.check('refused, in words', await isError(), await message());
    h.equal('the question is kept', await h.value('#ai-input'), 'hello <b>');
    await h.click('#ai-notice [data-act="aiOpenSettings"]');
    await h.until(() => document.getElementById('ai-panel').classList.contains('active'));
    await ctl({settings: {}, set: {indexer: ''}});
    await enter();
    await h.until(() => document.getElementById('ai-notice').classList.contains('hidden'));
    h.check('Send is on again', !(await h.eval(() => document.getElementById('ai-send').disabled)));
    await h.fill('#ai-input', '');
  });

  await h.test('the state of the chat cannot be read', async () => {
    h.allowFailure(/^\/api\/ai\/chat\/status$/, 500, 'GET');
    await answer('^GET /api/ai/chat/status$', 500, {error: ODD});
    await h.tab('agents');
    await h.tab('aichat');
    await messageIs('the error, as text', ODD);
    h.check('marked as an error', await isError());
    await newChat();
    h.equal('New chat clears it', await message(), '');
  });

  /* ---- an empty conversation ---- */

  await h.test('the examples and the incidents of an empty conversation', async () => {
    for (const n of [0, 1, 2]) {
      const text = await h.eval(i => document.querySelectorAll('#ai-thread .ai-ex:not(.ai-ex-inc)')[i].innerText.trim(), n);
      await h.click({in: '#ai-thread', sel: '.ai-ex:not(.ai-ex-inc)', nth: n});
      h.equal(`example ${n + 1} is put in the box`, await h.value('#ai-input'), text);
    }
    h.check('the box has the focus', await h.eval(() => document.activeElement.id === 'ai-input'));
    const n = await h.count('#ai-thread .ai-ex-inc');
    h.check('incidents of the last day, at most two', n >= 1 && n <= 2, n);
    for (let i = 0; i < n; i++) {
      const inc = await h.eval(async k => (await (await fetch('/api/ai/incidents?hours=24&min_level=12')).json()).incidents[k], i);
      await h.click({in: '#ai-thread', sel: '.ai-ex-inc', nth: i});
      h.equal(`incident ${i + 1}: rule, description and agent`, await h.value('#ai-input'),
        `Explain the alerts of rule ${inc.rule_id} (${inc.description}) on agent ${inc.agent_name} in the last 24 hours: what happened, where did it come from, is it an attack, and what should I check?`);
    }
    h.equal('nothing was sent', h.since(0, /POST \/api\/ai\/chat$/).filter(q => /Explain the alerts/.test(q.body || '')).length, 0);
    await h.fill('#ai-input', '');
  });

  await h.test('the prompt ideas', async () => {
    const shown = () => h.eval(() => getComputedStyle(document.getElementById('ai-tips-modal')).display !== 'none');
    await h.click('#ai-tips-btn');
    h.check('the dialog', await shown());
    h.equal('eighteen ideas', await h.count('#ai-tips-content .ai-ex'), 18);
    await h.click('#ai-tips-modal .aic-modal-x');
    h.check('closed by the cross', !(await shown()));
    await h.click('#ai-tips-btn');
    await h.click('#ai-tips-content p');
    await h.press('Escape');
    h.check('closed by Escape, also after a click on its text', !(await shown()));
    h.equal('the box is untouched', await h.value('#ai-input'), '');
    for (let i = 0; i < 18; i++) {
      await h.click('#ai-tips-btn');
      const text = await h.eval(k => document.querySelectorAll('#ai-tips-content .ai-ex')[k].innerText.trim(), i);
      await h.click({in: '#ai-tips-content', sel: '.ai-ex', nth: i});
      const got = [await h.value('#ai-input'), await shown(), await h.eval(() => document.activeElement.id)];
      if (i === 0 || JSON.stringify(got) !== JSON.stringify([text, false, 'ai-input'])) h.equal(`idea ${i + 1} is put in the box and the dialog closes`, got, [text, false, 'ai-input']);
    }
    await h.fill('#ai-input', '');
  });

  /* ---- the list ---- */

  await h.test('the groups fold and stay folded', async () => {
    h.equal('the groups', await groups(), ['today', 'yesterday', 'week', 'older']);
    for (const g of await groups()) {
      const rows = () => h.eval(x => { const b = document.querySelector(`.ai-conv-group[data-arg="${x}"]`); let n = 0, e = b; while ((e = e.nextElementSibling) && e.classList.contains('ai-conv')) n++; return n; }, g);
      const before = await rows();
      await h.click(`.ai-conv-group[data-arg="${g}"]`);
      await h.until(x => document.querySelector(`.ai-conv-group[data-arg="${x}"]`).getAttribute('aria-expanded') === 'false', g);
      h.check(`${g}: folded`, before > 0 && await rows() === 0, before);
    }
    await h.goto('/');
    await h.tab('aichat');
    await h.until(() => document.querySelectorAll('.ai-conv-group').length === 4);
    h.equal('all folded after a reload', await h.count('#ai-convs .ai-conv'), 0);
    for (const g of await groups()) {
      await h.click(`.ai-conv-group[data-arg="${g}"]`);
      await h.until(x => document.querySelector(`.ai-conv-group[data-arg="${x}"]`).getAttribute('aria-expanded') === 'true', g);
    }
    h.equal('fifty conversations again', await h.count('#ai-convs .ai-conv'), 50);
  });

  await h.test('older conversations', async () => {
    h.equal('the oldest is not shown yet', await inList(id.old59), 0);
    const q = await h.clickApi('.ai-conv-more', /GET \/api\/ai\/conversations\?/);
    h.check('asks for a hundred', /limit=100/.test(q.path), q.path);
    await h.until(() => !document.querySelector('.ai-conv-more'));
    h.equal('now it is', await inList(id.old59), 1);
  });

  await h.test('search', async () => {
    const found = async (text, want) => {
      await h.fill('#ai-conv-search', text);
      await h.until(w => [...document.querySelectorAll('#ai-convs .ai-conv-open')].map(e => e.getAttribute('title')).join('|') === w, want.join('|')).catch(() => {});
      h.equal('search ' + JSON.stringify(text), await h.eval(() => [...document.querySelectorAll('#ai-convs .ai-conv-open')].map(e => e.getAttribute('title'))), want);
    };
    await found('Talk of yes', ['Talk of yesterday']);
    await found('who is it?', ['Without an answer']);
    await found('<b>', ['Odd title ' + ODD]);
    await found('100%_', []);
    h.equal('nothing found, in words', await h.text('#ai-convs'), 'No conversation matches');
    await h.fill('#ai-conv-search', '');
    await h.until(() => document.querySelectorAll('#ai-convs .ai-conv').length > 50);
    h.equal('nothing of the titles ran', await owned(), null);
  });

  await h.test('the list cannot be read', async () => {
    h.allowFailure(/^\/api\/ai\/conversations\?/, 500, 'GET');
    await answer('^GET /api/ai/conversations\\?', 500, {error: 'store ' + ODD});
    await h.fill('#ai-conv-search', 'Talk');
    await messageIs('the error, as text', 'store ' + ODD);
    h.check('an error', await isError());
    h.check('it does not say that there are no conversations', !/No conversation/.test(await h.text('#ai-convs')), (await h.text('#ai-convs')).slice(0, 80));
    await h.fill('#ai-conv-search', '');
    await h.until(() => document.querySelectorAll('#ai-convs .ai-conv').length > 50);
    await newChat();
  });

  await h.test('pin and unpin', async () => {
    const pinned = () => h.eval(() => [...document.querySelectorAll('.ai-conv-pinned .ai-conv-open')].map(e => e.getAttribute('title')));
    const keys = ['pin0', 'pin1', 'pin2', 'pin3', 'odd'];
    for (const [n, k] of keys.entries()) {
      const q = await h.clickApi(await button(id[k], '.ai-conv-pin'), /PATCH \/api\/ai\/conversations\//);
      h.equal(k + ': sent', [q.json, q.status], [{pinned: true}, 200]);
      await h.until(c => document.querySelectorAll('.ai-conv-pinned').length === c, n + 1);
    }
    h.equal('in a group of their own, the newest first', await pinned(), ['Odd title ' + ODD, 'Pin candidate 3', 'Pin candidate 2', 'Pin candidate 1', 'Pin candidate 0']);
    h.equal('the first group', (await groups())[0], 'pinned');
    const full = await h.eval(c => { const b = document.querySelector(`.ai-conv-open[data-args="[${c}]"]`).closest('.ai-conv').querySelector('.ai-conv-pin'); return [b.disabled, b.title]; }, id.plain);
    h.equal('the sixth cannot be pinned', full, [true, 'At most 5 conversations can be pinned']);
    h.allowFailure(/^\/api\/ai\/conversations\/\d+$/, 409, 'PATCH');
    await answer('^PATCH /api/ai/conversations/', 409, {error: 'At most 5 conversations can be pinned'});
    await h.click(await button(id.pin0, '.ai-conv-pin'));
    await messageIs('a refusal is shown', 'At most 5 conversations can be pinned');
    h.equal('and nothing changed', (await pinned()).length, 5);
    for (const [n, k] of keys.entries()) {
      const q = await h.clickApi(await button(id[k], '.ai-conv-pin'), /PATCH \/api\/ai\/conversations\//);
      h.equal(k + ': unpinned', [q.json, q.status], [{pinned: false}, 200]);
      await h.until(c => document.querySelectorAll('.ai-conv-pinned').length === c, 4 - n);
    }
    h.equal('the message is gone', await message(), '');
  });

  await h.test('delete a conversation from the list', async () => {
    await open('plain');
    await h.click(await button(id.gone2, '.ai-conv-del'));
    await h.confirm(false);
    h.equal('Cancel keeps it', [await inList(id.gone2), h.since(0, /DELETE/).length], [1, 0]);
    h.allowFailure(new RegExp(`^/api/ai/conversations/${id.gone2}$`), 500, 'DELETE');
    await answer('^DELETE /api/ai/conversations/', 500, {error: 'locked ' + ODD});
    await h.click(await button(id.gone2, '.ai-conv-del'));
    await h.confirm(true);
    await messageIs('a refusal is shown, as text', 'locked ' + ODD);
    h.equal('it is still there', await inList(id.gone2), 1);
    const from = h.mark();
    await h.click(await button(id.gone2, '.ai-conv-del'));
    await h.confirm(true);
    const q = await h.api(/DELETE \/api\/ai\/conversations\//, from);
    h.equal('sent', [q.path, q.status], [`/api/ai/conversations/${id.gone2}`, 200]);
    await h.until(c => !document.querySelector(`.ai-conv-open[data-args="[${c}]"]`), id.gone2);
    h.equal('the open one stays open', await title(), 'Nothing to act on');
    h.equal('the error is gone', await message(), '');
  });

  await h.test('delete the open conversation', async () => {
    await open('gone');
    h.allowFailure(new RegExp(`^/api/ai/conversations/${id.gone}$`), 500, 'DELETE');
    await answer('^DELETE /api/ai/conversations/', 500, {error: 'locked'});
    await h.click(await button(id.gone, '.ai-conv-del'));
    await h.confirm(true);
    await messageIs('a refusal is shown', 'locked');
    h.equal('the conversation is still open', await title(), 'Talk to delete');
    await h.click(await button(id.gone, '.ai-conv-del'));
    await h.confirm(true);
    await h.until(() => !!document.querySelector('#ai-thread .ai-empty'));
    h.equal('the page is empty', await h.count('#ai-head'), 0);
    await h.until(c => !document.querySelector(`.ai-conv-open[data-args="[${c}]"]`), id.gone);
  });

  await h.test('the list folds away', async () => {
    const side = () => h.eval(() => [document.getElementById('ai-layout').classList.contains('ai-side-collapsed'), document.getElementById('ai-side-fold').getAttribute('aria-expanded')]);
    await h.click('#ai-side-fold');
    h.equal('folded', [await side(), await h.count('#ai-convs')], [[true, 'false'], 0]);
    await h.goto('/');
    await h.tab('aichat');
    await h.until(() => !!document.querySelector('#ai-thread .ai-empty'));
    h.equal('folded after a reload', await side(), [true, 'false']);
    await h.fill('#ai-input', 'keep this');
    await h.click('.ai-new-mini');
    h.equal('the small New chat button keeps the text', await h.value('#ai-input'), 'keep this');
    await h.fill('#ai-input', '');
    await h.click('#ai-side-fold');
    h.equal('unfolded', [await side(), await h.count('#ai-convs')], [[false, 'true'], 1]);
  });

  /* ---- the open conversation: title, rename, download ---- */

  await h.test('a slow answer for the conversation clicked first', async () => {
    await answer(`^GET /api/ai/conversations/${id.act}$`, undefined, undefined, {delay: 2});
    const from = h.mark();
    await h.click(row(id.act));
    await h.click(row(id.plain));
    await h.until(() => /Nothing to act on/.test((document.querySelector('#ai-head .ai-head-title') || {}).textContent || ''));
    await h.api(new RegExp(`GET /api/ai/conversations/${id.act}$`), from);
    await wait(300);
    h.equal('the last one clicked stays', await title(), 'Nothing to act on');
    await answer(`^GET /api/ai/conversations/${id.act}$`, undefined, undefined, {delay: 2});
    const then = h.mark();
    await h.click(row(id.act));
    await h.click('.ai-new');
    await h.api(new RegExp(`GET /api/ai/conversations/${id.act}$`), then);
    await wait(300);
    h.equal('New chat stays new', [await title(), await h.count('#ai-thread .ai-empty')], [null, 1]);
  });

  await h.test('a conversation that cannot be opened', async () => {
    await open('plain');
    h.allowFailure(new RegExp(`^/api/ai/conversations/${id.act}$`), 404, 'GET');
    await answer(`^GET /api/ai/conversations/${id.act}$`, 404, {error: 'Conversation not found'});
    await h.click(row(id.act));
    await messageIs('says so', 'Conversation not found');
    h.equal('the open one stays', await title(), 'Nothing to act on');
  });

  await h.test('rename', async () => {
    await open('rename');
    const patches = () => h.since(0, /PATCH/).length;
    const editing = () => h.count('#ai-rename');
    await h.click('[data-act="aiRenameStart"]');
    h.equal('the old title is in the field, with the focus', [await h.value('#ai-rename'), await h.eval(() => document.activeElement.id)], ['Title to change', 'ai-rename']);
    const n = patches();
    await h.fill('#ai-rename', 'never saved');
    await h.click('[data-act="aiRenameCancel"]');
    h.equal('Cancel', [await editing(), await title(), patches() - n], [0, 'Title to change', 0]);
    await h.click('[data-act="aiRenameStart"]');
    await h.fill('#ai-rename', 'never saved');
    await h.press('Escape', '#ai-rename');
    h.equal('Escape', [await editing(), await title(), patches() - n], [0, 'Title to change', 0]);
    await h.click('[data-act="aiRenameStart"]');
    h.allowFailure(/^\/api\/ai\/conversations\/\d+$/, 400, 'PATCH');
    await h.fill('#ai-rename', '   ');
    await h.click('[data-act="aiRenameSave"]');
    await messageIs('an empty title is refused', 'Give the conversation a title');
    h.check('as an error, and the field stays', await isError() && await editing() === 1);
    h.equal('no more than 200 characters fit', await h.eval(() => document.getElementById('ai-rename').maxLength), 200);
    await h.fill('#ai-rename', '  New   ' + ODD + ' $& ');
    await h.press('Enter', '#ai-rename');
    await h.until(() => !document.getElementById('ai-rename'));
    h.equal('saved with Enter, as text', [await title(), await message()], ['New ' + ODD + ' $&', '']);
    await h.until(c => document.querySelector(`.ai-conv-open[data-args="[${c}]"]`).title.startsWith('New '), id.rename);
    h.equal('the list too', await h.eval(c => document.querySelector(`.ai-conv-open[data-args="[${c}]"] .ai-conv-title`).textContent, id.rename), 'New ' + ODD + ' $&');
    await h.click('[data-act="aiRenameStart"]');
    await h.fill('#ai-rename', 'Second title');
    const q = await h.clickApi('[data-act="aiRenameSave"]', /PATCH/);
    h.equal('Save sends it', q.json, {title: 'Second title'});
    await h.until(() => !document.getElementById('ai-rename'));
    h.equal('and shows it', await title(), 'Second title');
  });

  await h.test('an answer that lands while a title is typed', async () => {
    await open('rename');
    await h.fill('#ai-input', 'E2E-late question while renaming');
    await h.clickApi('#ai-send', /POST \/api\/ai\/chat$/);
    await h.click('[data-act="aiRenameStart"]');
    await h.fill('#ai-rename', 'Typed meanwhile');
    await idle();
    await h.until(() => /The late answer/.test(document.getElementById('ai-thread').textContent));
    h.equal('the typed title is still there', await h.value('#ai-rename'), 'Typed meanwhile');
    await h.press('Enter', '#ai-rename');
    await h.until(() => !document.getElementById('ai-rename'));
    h.equal('and saved', await title(), 'Typed meanwhile');
  });

  await h.test('download the conversation', async () => {
    const get = async key => {
      await open(key);
      const n = (await h.downloads()).length;
      await h.click('[data-act="aiExportConv"]');
      await h.until(() => true);
      const d = await h.downloads();
      return d.length > n ? d[d.length - 1] : d[0];
    };
    const a = await get('act');
    h.equal('the name of the file', a.name, `jt-wazuh-mgr-chat-${id.act}.md`);
    h.check('title, question, answer and queries', a.text.startsWith('# Failed logins from outside') && /198\.51\.100\.7/.test(a.text) && /rule\.groups|data\.srcip/.test(a.text), a.text.slice(0, 300));
    const o = await get('odd');
    h.check('the odd title and the text as they are', o.text.includes('Odd title ' + ODD), o.text.slice(0, 200));
  });

  /* ---- asking ---- */

  await h.test('an empty question', async () => {
    await newChat();
    const n = h.since(0, /POST \/api\/ai\/chat$/).length;
    await h.fill('#ai-input', '');
    await h.click('#ai-send');
    await h.fill('#ai-input', '  \n ');
    await h.click('#ai-send');
    h.equal('is not sent', [h.since(0, /POST \/api\/ai\/chat$/).length - n, await h.count('#ai-thread .ai-empty')], [0, 1]);
    h.equal('at most 4000 characters fit', await h.eval(() => document.getElementById('ai-input').maxLength), 4000);
    await h.fill('#ai-input', 'line one');
    await h.press('Enter', '#ai-input');
    h.check('Enter is a new line, not a send', (await h.value('#ai-input')).includes('\n') && h.since(0, /POST \/api\/ai\/chat$/).length === n);
  });

  await h.test('ask, with the keyboard', async () => {
    await newChat();
    const text = `what is ${ODD}?\nsecond line`;
    await h.fill('#ai-input', text);
    const from = h.mark();
    await h.page.keyboard.down('Control'); await h.page.keyboard.press('Enter'); await h.page.keyboard.up('Control');
    const q = await h.api(/POST \/api\/ai\/chat$/, from);
    h.equal('what is sent', q.json, {message: text, conversation_id: null, lang: 'en', theme: await h.eval(() => document.documentElement.dataset.theme === 'dark' ? 'dark' : 'light'), llm: 'Local'});
    await idle();
    await h.until(() => !!document.querySelector('#ai-thread .ai-msg-bot'));
    h.equal('the question, as text', await h.eval(() => document.querySelector('#ai-thread .ai-user').innerText), text);
    h.check('the answer, as text', (await h.text('#ai-thread .ai-bot')).startsWith('You asked: second line'), await h.text('#ai-thread .ai-bot'));
    h.equal('the box is empty', await h.value('#ai-input'), '');
    h.check('the title is the question', (await title()).startsWith('what is ' + ODD), await title());
    h.equal('it is the current one of the list', await h.eval(() => document.querySelector('.ai-conv-current .ai-conv-open').title.startsWith('what is <b>x</b>')), true);
    h.equal('Send is on again', await h.eval(() => document.getElementById('ai-send').disabled), false);
    await h.fill('#ai-input', 'and then?');
    const next = await h.clickApi('#ai-send', /POST \/api\/ai\/chat$/);
    h.check('the next question goes to the same conversation', Number.isInteger(next.json.conversation_id), next.json);
    await idle();
    h.equal('four messages', await h.count('#ai-thread .ai-msg'), 4);
  });

  await h.test('the server refuses the question', async () => {
    await newChat();
    h.allowFailure(/^\/api\/ai\/chat$/, 429, 'POST');
    await answer('^POST /api/ai/chat$', 429, {error: 'The token budget of today is used up ' + ODD});
    await h.fill('#ai-input', 'too much');
    await h.click('#ai-send');
    await messageIs('the reason, as text', 'The token budget of today is used up ' + ODD);
    h.equal('the question is back in the box, nothing in the thread', [await h.value('#ai-input'), await h.count('#ai-thread .ai-empty')], ['too much', 1]);
    await h.click('#ai-send');
    await idle();
    await h.until(() => !!document.querySelector('#ai-thread .ai-msg-bot'));
    h.equal('sent again: the message is gone', await message(), '');
  });

  /* ---- the graphs under an answer ---- */

  await h.test('graphs', async () => {
    await open('graphs');
    await h.until(() => document.querySelectorAll('#ai-thread .ai-graph svg [data-node]').length === 6);
    const net = '#ai-thread section.ai-graph:nth-of-type(1)', view = n => h.eval(i => document.querySelectorAll('.ai-graph svg.ai-graph-svg')[i].getAttribute('viewBox'), n);
    const panel = n => h.eval(i => { const p = document.querySelectorAll('.ai-graph-panel')[i]; return p.classList.contains('hidden') ? null : p.innerText.replace(/\s+/g, ' '); }, n);
    const at = async sel => { const e = await h.page.$(sel); await e.evaluate(x => x.scrollIntoView({block: 'center'})); return e.boundingBox(); };
    // the mouse: zoom, move, the whole picture again
    const b = await at(net + ' svg.ai-graph-svg');
    const v0 = await view(0);
    await h.page.mouse.move(b.x + b.width - 12, b.y + b.height - 6);
    await h.page.mouse.wheel({deltaY: -200});
    await h.until(v => document.querySelector('.ai-graph svg.ai-graph-svg').getAttribute('viewBox') !== v, v0);
    const v1 = await view(0);
    h.check('the wheel zooms in', Number(v1.split(' ')[2]) < Number(v0.split(' ')[2]), [v0, v1]);
    await h.page.mouse.down();
    await h.page.mouse.move(b.x + b.width - 72, b.y + b.height - 26, {steps: 4});
    await h.page.mouse.up();
    const v2 = await view(0);
    h.check('dragging moves it', v2 !== v1 && v2.split(' ')[2] === v1.split(' ')[2], [v1, v2]);
    await h.page.mouse.move(b.x + b.width - 100, b.y + b.height - 40);
    h.equal('and ends with the button', await view(0), v2);
    await h.click({sel: '#ai-thread .ai-graph-fit', nth: 0});
    const v3 = await view(0);
    h.check('the whole graph', v3 !== v2 && await h.eval(() => {       // every host is inside the picture
      const r = document.querySelector('.ai-graph svg.ai-graph-svg').getBoundingClientRect();
      return [...document.querySelectorAll('.ai-graph')[0].querySelectorAll('[data-node]')].every(n => { const q = n.getBoundingClientRect(); return q.left >= r.left - 1 && q.right <= r.right + 1 && q.top >= r.top - 1 && q.bottom <= r.bottom + 1; });
    }), [v2, v3]);
    // a node: its facts as text, and closed again
    await h.click({sel: '#ai-thread .ai-graph svg [data-node="10.0.5.21"]'});
    let p = await panel(0);
    h.check('what a host did', p && p.includes('web-01 ' + ODD) && /198\.51\.100\.7/.test(p) && /:22, :443/.test(p), p);
    h.check('its lines stand out', await h.eval(() => document.querySelectorAll('.ai-graph path.ai-g-hot').length === 1 && document.querySelectorAll('.ai-graph path.ai-g-dim').length >= 1));
    await h.click('#ai-thread .ai-graph-close');
    h.equal('closed', [await panel(0), await h.eval(() => document.querySelectorAll('.ai-g-hot, .ai-g-dim, .ai-g-sel').length)], [null, 0]);
    for (const n of [0, 1]) if (await h.count('#ai-thread .ai-graph-tools .ai-call-open') > n) h.equal('the search in the dashboard', (await h.follow({sel: '#ai-thread .ai-graph-tools .ai-call-open', nth: n})).slice(1), ['_blank', 'noopener noreferrer']);
    // the process tree, with the keyboard
    await h.eval(() => document.querySelector('#ai-thread .ai-graph svg [data-node="p3"]').focus());
    await h.page.keyboard.press('Enter');
    p = await panel(1);
    h.check('a process', p && p.includes('powershell -enc AAAA') && /encoded command/.test(p) && /alice/.test(p), p);
    await h.click({sel: '#ai-thread .ai-graph svg [data-node="p2"]'});
    p = await panel(1);
    h.check('another one, its command line as text', p && p.includes('cmd /c "a&b" <b>x</b>'), p);
    await h.click({sel: '#ai-thread .ai-graph-close', nth: 0});
  });

  await h.test('the connection breaks before the question arrives', async () => {
    await newChat();
    await answer('^POST /api/ai/chat$', undefined, undefined, {drop: true});
    await h.fill('#ai-input', 'lost on the way');
    await h.click('#ai-send');
    await messageIs('says so', /^No answer: /);
    await idle();
    h.equal('a new conversation: the question is back in the box, nothing half open', [await h.value('#ai-input'), await h.count('#ai-thread .ai-empty'), await h.count('.ai-unanswered')], ['lost on the way', 1, 0]);
    await open('plain');
    const n = await h.count('#ai-thread .ai-msg');
    await answer('^POST /api/ai/chat$', undefined, undefined, {drop: true});
    await h.fill('#ai-input', 'lost again');
    await h.click('#ai-send');
    await messageIs('says so here too', /^No answer: /);
    await idle();
    await wait(400);
    h.equal('an old conversation: back in the box, the messages as before', [await h.value('#ai-input'), await h.count('#ai-thread .ai-msg'), await h.count('.ai-unanswered')], ['lost again', n, 0]);
    await h.fill('#ai-input', '');
  });

  await h.test('the model fails', async () => {
    await newChat();
    await h.fill('#ai-input', 'E2E-refuse this');
    await h.click('#ai-send');
    await messageIs('the reason, as text', /^No answer: LLM server answered HTTP 500: .*the model is not loaded <b>x<\/b>'\\"&/);
    h.check('an error', await isError());
    await idle();
    h.check('the question stands without an answer', /This question has no answer/.test(await h.text('.ai-unanswered')), await h.text('.ai-unanswered'));
    const q = await h.clickApi('[data-act="aiAnswerAgain"]', /POST \/api\/ai\/chat$/);
    h.equal('Answer it asks the same question again', [q.json.retry, q.json.message, Number.isInteger(q.json.conversation_id)], [true, '', true]);
    await messageIs('and fails again', /the model is not loaded/);
    await idle();
    h.equal('one question, not two', await h.count('#ai-thread .ai-msg'), 1);
  });

  await h.test('answer a question that was left without an answer', async () => {
    await open('open');
    h.equal('one question', [await h.count('#ai-thread .ai-msg-user'), await h.count('#ai-thread .ai-msg-bot')], [1, 0]);
    await h.click('[data-act="aiAnswerAgain"]');
    await busy();
    await h.until(() => document.querySelectorAll('#ai-progress .ai-tool-done').length > 0).catch(() => {});
    await idle();
    await h.until(() => /The top source is 198\.51\.100\.7/.test(document.getElementById('ai-thread').textContent));
    h.equal('answered', [await h.count('#ai-thread .ai-msg-user'), await h.count('#ai-thread .ai-msg-bot'), await h.count('.ai-unanswered')], [1, 1, 0]);
    h.check('with its queries', /Queries: 2/.test(await h.text('.ai-calls-toggle')), await h.text('.ai-calls-toggle'));
    h.check('the indexer was asked', (await state()).log.indexer.length > 0);
  });

  await h.test('stop', async () => {
    await newChat();
    await h.fill('#ai-input', 'E2E-slow talk');
    await h.click('#ai-send');
    await busy();
    h.equal('Send is off meanwhile', await h.eval(() => document.getElementById('ai-send').disabled), true);
    await h.until(() => (document.getElementById('ai-partial') || {textContent: ''}).textContent.length > 20);
    h.check('the time runs', /\d/.test(await h.text('#ai-elapsed')), await h.text('#ai-elapsed'));
    const q = await h.clickApi('#ai-stop', /POST \/api\/ai\/conversations\/\d+\/stop$/);
    h.equal('sent', q.status, 200);
    await idle();
    await messageIs('says so', 'Stopped.');
    h.check('not an error', !(await isError()));
    h.equal('the progress is gone', await h.count('#ai-progress'), 0);
    h.equal('Send is on again', await h.eval(() => document.getElementById('ai-send').disabled), false);
  });

  await h.test('stop at once', async () => {
    await newChat();
    await answer('^POST /api/ai/chat$', undefined, undefined, {delay: 1});
    await h.fill('#ai-input', 'E2E-slow start');
    const from = h.mark();
    await h.click('#ai-send');
    await h.click('#ai-stop');
    await h.api(/POST \/api\/ai\/conversations\/\d+\/stop$/, from, 12000);
    await idle();
    await messageIs('stopped before the server had answered', 'Stopped.');
  });

  await h.test('stop is refused', async () => {
    await newChat();
    await h.fill('#ai-input', 'E2E-slow again');
    await h.click('#ai-send');
    await h.until(() => !!(document.getElementById('ai-partial') || {textContent: ''}).textContent);
    h.allowFailure(/^\/api\/ai\/conversations\/\d+\/stop$/, 500, 'POST');
    await answer('/stop$', 500, {error: 'cannot stop ' + ODD});
    await h.click('#ai-stop');
    await messageIs('the reason, as text', 'cannot stop ' + ODD);
    h.check('it goes on', await h.count('#ai-stop') === 1);
    await h.click('#ai-stop');
    await idle();
    await messageIs('the second time it stops', 'Stopped.');
  });

  await h.test('leave a question while it is answered, and come back', async () => {
    await newChat();
    await h.fill('#ai-input', 'E2E-slow and left');
    await h.click('#ai-send');
    await h.until(() => !!document.querySelector('#ai-head .ai-head-title') && !!(document.getElementById('ai-partial') || {textContent: ''}).textContent);
    const cid = await h.eval(() => JSON.parse(document.querySelector('.ai-conv-current .ai-conv-open').dataset.args)[0]);
    await h.click(row(id.plain));
    await h.until(() => /Nothing to act on/.test((document.querySelector('#ai-head .ai-head-title') || {}).textContent || ''));
    h.equal('the other conversation is not busy', [await h.count('#ai-stop'), await h.count('#ai-partial'), await message()], [0, 0, '']);
    h.check('the list shows that it is being answered', /Answering/.test(await h.eval(c => document.querySelector(`.ai-conv-open[data-args="[${c}]"]`).innerText, cid)));
    await h.click(row(cid));
    await busy();
    await h.until(() => (document.getElementById('ai-partial') || {textContent: ''}).textContent.length > 20);
    h.check('its text goes on', true);
    await h.clickApi('#ai-stop', /POST \/api\/ai\/conversations\/\d+\/stop$/);
    await idle();
    await messageIs('stopped from here too', 'Stopped.');
    h.equal('the question has its mark or its text', await h.count('#ai-thread .ai-msg-user'), 1);
  });

  await h.test('the page is loaded again while a question is answered', async () => {
    await newChat();
    await h.fill('#ai-input', 'E2E-late after a reload');
    await h.clickApi('#ai-send', /POST \/api\/ai\/chat$/);
    await h.until(() => !!document.querySelector('.ai-conv-current'));
    const cid = await h.eval(() => JSON.parse(document.querySelector('.ai-conv-current .ai-conv-open').dataset.args)[0]);
    await h.goto('/?c=' + cid);
    await h.until(() => /The late answer/.test(document.getElementById('ai-thread').textContent));
    h.check('the link opens the tab and the answer arrives', await h.eval(() => document.getElementById('aichat-panel').classList.contains('active')));
    await idle();
  });

  await h.test('an incident with odd text', async () => {
    const text = 'cost $& of {a} $1 ' + ODD;
    await answer('^GET /api/ai/incidents', 200, {incidents: [{rule_id: '100001', level: 13, description: text, agent_id: '001', agent_name: 'web {r} $`', count: 1}]});
    await h.goto('/');
    await enter();
    await h.until(() => document.querySelectorAll('.ai-ex-inc').length === 1);
    h.check('on the button as it is', (await h.text('.ai-ex-inc')).includes(text), await h.text('.ai-ex-inc'));
    await h.click('.ai-ex-inc');
    const v = await h.value('#ai-input');
    h.check('and in the box', v.includes(text) && v.includes('100001') && v.includes('web {r} $`'), v);
    await h.goto('/');
    await enter();
  });

  await h.test('the connection breaks while the answer is written', async () => {
    // the reader of the page gets the start of the answer, then an error; the server goes on
    const breakOnce = () => h.eval(() => {
      const real = window.fetch;
      window.fetch = async (...a) => {
        const r = await real(...a);
        if (!/\/api\/ai\/chat$/.test(String(a[0]))) return r;
        window.fetch = real;
        const rd = r.body.getReader();
        return new Response(new ReadableStream({async pull(c) {
          if (window.__cut) { c.error(new TypeError('network error')); return; }
          const {value} = await rd.read();
          c.enqueue(value);
          window.__cut = true;
        }}), {status: 200, headers: r.headers});
      };
      window.__cut = false;
    });
    await newChat();
    await breakOnce();
    await h.fill('#ai-input', 'E2E-late with a break');
    await h.click('#ai-send');
    await messageIs('says so', /^No answer: network error/);
    await busy();
    h.check('the question is still being answered', await h.count('#ai-stop') === 1);
    await idle();
    await h.until(() => /The late answer/.test(document.getElementById('ai-thread').textContent));
    h.equal('the answer is there, once, and no message says that there is none', [await h.count('#ai-thread .ai-msg'), await message(), await h.value('#ai-input')], [2, '', '']);
  });

  await h.test('the conversation is busy in another window', async () => {
    await open('week');
    await h.eval(c => { window.__other = fetch('/api/ai/chat', {method: 'POST', headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({message: 'E2E-slow from another window', conversation_id: c, lang: 'en'})}); return window.__other.then(r => r.status); }, id.week);
    h.allowFailure(/^\/api\/ai\/chat$/, 409, 'POST');
    await h.fill('#ai-input', 'me too');
    await h.click('#ai-send');
    await messageIs('is refused', 'This conversation is still answering the previous question');
    h.equal('the question is back in the box', await h.value('#ai-input'), 'me too');
    h.equal('stopped there', await h.eval(async c => (await fetch(`/api/ai/conversations/${c}/stop`, {method: 'POST'})).status, id.week), 200);
    await h.fill('#ai-input', '');
  });

  await h.test('nothing is sent while an answer is written', async () => {
    await newChat();
    await h.fill('#ai-input', 'E2E-slow first');
    await h.clickApi('#ai-send', /POST \/api\/ai\/chat$/);
    await busy();
    const n = h.since(0, /POST \/api\/ai\/chat$/).length;
    await h.fill('#ai-input', 'the next one');
    await h.page.keyboard.down('Control'); await h.page.keyboard.press('Enter'); await h.page.keyboard.up('Control');
    await wait(200);
    h.equal('the text stays in the box', [h.since(0, /POST \/api\/ai\/chat$/).length - n, await h.value('#ai-input')], [0, 'the next one']);
    await h.click('#ai-stop');
    await idle();
    h.equal('also after the answer', await h.value('#ai-input'), 'the next one');
  });

  /* ---- the actions of a message ---- */

  // a click on a link, without leaving the page: where it would go
  const follow = async sel => {
    await h.eval(() => document.addEventListener('click', e => {
      const a = e.target.closest('a');
      if (a) { e.preventDefault(); window.__followed = [a.href, a.target, a.rel]; }
    }, {capture: true, once: true}));
    await h.click(sel);
    return h.eval(() => window.__followed);
  };
  const act = (role, name) => `#ai-thread .ai-msg-${role} [data-act="${name}"]`;

  await h.test('copy a question and an answer', async () => {
    await open('odd');
    await h.click(act('user', 'aiCopyMsg'));
    h.equal('the question', await h.copied(), 'Odd question <img src=x onerror="window.__owned=1"> ' + ODD);
    h.check('shown on the button', await h.count(act('user', 'aiCopyMsg') + '.ai-act-ok') === 1);
    await h.click(act('bot', 'aiCopyMsg'));
    h.check('the answer as Markdown', (await h.copied()).startsWith('# Head <script>') && (await h.copied()).includes('| Name <b>x</b> | N |'), await h.copied());
    await h.until(s => !document.querySelector(s), '#ai-thread .ai-act-ok');
    const icon = await h.eval(s => document.querySelector(s).innerHTML, act('user', 'aiCopyMsg'));
    await h.click(act('user', 'aiCopyMsg'));
    await h.click(act('user', 'aiCopyMsg'));
    await h.until(s => !document.querySelector(s), '#ai-thread .ai-act-ok');
    h.equal('two clicks: the copy icon comes back', await h.eval(s => document.querySelector(s).innerHTML, act('user', 'aiCopyMsg')), icon);
    await h.eval(() => { window.__e2e.refuseClipboard = true; window.__exec = document.execCommand; document.execCommand = () => false; });
    await h.click(act('user', 'aiCopyMsg'));
    await h.until(s => !!document.querySelector(s), act('user', 'aiCopyMsg') + '.ai-act-err');
    h.check('a clipboard that refuses is shown as an error', true);
    await h.eval(() => { document.execCommand = c => { window.__e2e.copied.push('the old way ' + document.activeElement.value); return true; }; });
    await h.click(act('user', 'aiCopyMsg'));
    await h.until(s => !!document.querySelector(s), act('user', 'aiCopyMsg') + '.ai-act-ok');
    h.check('without the clipboard of the browser the old way is used', (await h.copied()).startsWith('the old way Odd question'));
    h.equal('and nothing is left on the page', await h.eval(() => document.querySelectorAll('textarea.ai-clip').length), 0);
    await h.eval(() => { window.__e2e.refuseClipboard = false; document.execCommand = window.__exec; });
  });

  await h.test('an answer with odd content', async () => {
    await open('odd');
    h.equal('nothing of it ran', await owned(), null);
    h.equal('title, question and code as text', [await title(), await h.eval(() => document.querySelector('#ai-thread .ai-user').innerText)],
      ['Odd title ' + ODD, 'Odd question <img src=x onerror="window.__owned=1"> ' + ODD]);
    h.equal('no element came in', await h.eval(() => document.querySelectorAll('#ai-thread img, #ai-thread script, #ai-thread b:not([class]), #ai-thread [onclick], #ai-thread [onmouseover]').length), 0);
    h.equal('only the https link is a link', await h.eval(() => [...document.querySelectorAll('#ai-thread .ai-bot a')].map(a => a.textContent)), ['good']);
    const to = await follow('#ai-thread .ai-bot a');
    h.check('it opens in a new window, without a way back', to[0].startsWith('https://example.com/a?b=1&c=') && to[1] === '_blank' && /noopener/.test(to[2]), to);
    h.equal('the follow-up question, as text', await h.text('#ai-thread .ai-fus:not(.ai-charts) .ai-fu'), 'Why ' + ODD + '?');
    h.equal('the chart idea, as text', await h.text('#ai-thread .ai-charts .ai-fu'), 'Chart ' + ODD);
    h.equal('still nothing ran', await owned(), null);
  });

  await h.test('the blocks of an answer', async () => {
    await open('blocks');
    const folded = () => h.count('#ai-thread .ai-folded');
    h.equal('the long code is folded, the short one not', [await folded(), await h.count('#ai-thread .ai-fold-btn')], [1, 1]);
    const label = await h.text('#ai-thread .ai-fold-btn');
    h.check('with the number of lines', /22/.test(label), label);
    const small = await h.eval(() => document.querySelector('#ai-thread .ai-folded').getBoundingClientRect().height);
    await h.click('#ai-thread .ai-fold-btn');
    h.check('unfolded', await folded() === 0 && await h.eval(() => document.querySelector('#ai-thread pre').getBoundingClientRect().height) > small);
    h.check('the button folds again', await h.text('#ai-thread .ai-fold-btn') !== label);
    await h.click('#ai-thread .ai-fold-btn');
    h.equal('folded', [await folded(), await h.text('#ai-thread .ai-fold-btn')], [1, label]);
    const copies = '#ai-thread button.ai-block-copy, #ai-thread .ai-block-copies button';
    const boxes = await h.eval(s => [...document.querySelectorAll(s)].map(b => b.title || b.innerText), copies);
    h.check('a copy button for each block', boxes.length >= 8, boxes);
    const all = [];
    for (let k = 0; k < boxes.length; k++) {
      const n = await h.eval(() => window.__e2e.copied.length);
      await h.click({sel: copies, nth: k});
      await h.until(c => window.__e2e.copied.length > c, n);
      all.push(await h.copied());
    }
    h.check('the folded code is copied in full', all[0].split('\n').filter(x => x).length === 22, all[0].slice(-200));
    h.check('short code', all.includes('print("short")') || all.includes('print("short")\n'), all.map(x => x.slice(0, 30)));
    h.check('a table for a spreadsheet', all.includes('Source\tCount\n198.51.100.7\t40\n198.51.100.9\t20'), all.map(x => x.slice(0, 40)));
    h.check('and as Markdown', all.includes('| Source | Count |\n| --- | ---: |\n| 198.51.100.7 | 40 |\n| 198.51.100.9 | 20 |'), all.filter(x => x[0] === '|')[0]);
    h.equal('nothing of the pages ran here', await owned(), null);
  });

  await h.test('the queries of an answer', async () => {
    await open('act');
    const list = '#ai-thread .ai-calls';
    h.equal('folded at first', await h.count(list), 0);
    h.check('their number', /Queries: 5/.test(await h.text('.ai-calls-toggle')), await h.text('.ai-calls-toggle'));
    await h.click('.ai-calls-toggle');
    h.equal('open', [await h.count(list), await h.eval(() => document.querySelector('.ai-calls-toggle').getAttribute('aria-expanded'))], [1, 'true']);
    const rows = await h.eval(() => [...document.querySelectorAll('#ai-thread .ai-call')].map(x => x.innerText.replace(/\s+/g, ' ')));
    h.equal('each one', rows.length, 5);
    h.check('the failed one with its reason, as text', rows[4].includes('The query has an error ' + ODD), rows[4]);
    h.equal('nothing found, and failed, are marked', [await h.count('.ai-call-empty'), await h.count('.ai-call-err')], [1, 1]);
    await h.click({sel: '#ai-thread .ai-call-copy', nth: 3});
    h.equal('copy the query', await h.copied(), 'rule.id:5712 AND data.srcip:198.51.100.7 AND agent.name:web-01 AND NOT data.dstuser:nobody-of-them');
    const links = await h.eval(() => [...document.querySelectorAll('#ai-thread .ai-call-open')].map(a => a.href));
    h.check('links to the dashboard', links.length > 0, rows[0]);
    const to = await follow('#ai-thread .ai-call-open');
    h.check('with the query, in a new window', /discover/i.test(to[0]) && decodeURIComponent(to[0]).includes('198.51.100.7') && to[1] === '_blank', to);
    await h.click('.ai-calls-toggle');
    h.equal('folded again', [await h.count(list), await h.eval(() => document.querySelector('.ai-calls-toggle').getAttribute('aria-expanded'))], [0, 'false']);
  });

  await h.test('the More menu of an answer', async () => {
    await open('act');
    const menu = () => h.eval(() => [...document.querySelectorAll('.ai-more-btn')].map(b => b.getAttribute('aria-expanded')).join());
    h.equal('closed', await menu(), 'false');
    await h.click('.ai-more-btn');
    h.equal('open', await menu(), 'true');
    await h.click('.ai-more-btn');
    h.equal('closed with a second click', await menu(), 'false');
  });

  await h.test('edit a question', async () => {
    await open('odd');
    const n = h.since(0, /POST \/api\/ai\/chat$/).length;
    await h.click(act('user', 'aiEditMsg'));
    h.equal('it is in the box, with the focus, and not sent',
      [await h.value('#ai-input'), await h.eval(() => document.activeElement.id), h.since(0, /POST \/api\/ai\/chat$/).length - n],
      ['Odd question <img src=x onerror="window.__owned=1"> ' + ODD, 'ai-input', 0]);
    await h.fill('#ai-input', '');
  });

  await h.test('answer a question again', async () => {
    await open('plain');
    const n = await h.count('#ai-thread .ai-msg');
    const q = await h.clickApi(act('bot', 'aiRetryMsg'), /POST \/api\/ai\/chat$/);
    h.equal('the question before the answer is sent again', [q.json.message, q.json.conversation_id], ['What is Wazuh?', id.plain]);
    await idle();
    await h.until(k => document.querySelectorAll('#ai-thread .ai-msg').length >= k + 2, n);
    h.check('with a new answer', /You asked: What is Wazuh\?/.test(await h.text('#ai-thread .ai-msg:last-of-type')), await h.text('#ai-thread'));
  });

  await h.test('follow-up questions and chart ideas', async () => {
    await open('act');
    const q = await h.clickApi({sel: '#ai-thread .ai-fus:not(.ai-charts) .ai-fu', nth: 1}, /POST \/api\/ai\/chat$/);
    h.equal('the follow-up is asked in this conversation', [q.json.message, q.json.conversation_id], ['Is it known elsewhere?', id.act]);
    await idle();
    await h.until(() => /You asked: Is it known elsewhere/.test(document.getElementById('ai-thread').textContent));
    h.equal('they belong to the last answer only', await h.count('#ai-thread .ai-fu'), 0);
    await h.fill('#ai-input', 'E2E-search once more');
    await h.clickApi('#ai-send', /POST \/api\/ai\/chat$/);
    await idle();
    await h.until(() => document.querySelectorAll('#ai-thread .ai-fus:not(.ai-charts) .ai-fu').length === 2 && document.querySelectorAll('#ai-thread .ai-charts .ai-fu').length === 1);
    const idea = await h.text('#ai-thread .ai-charts .ai-fu');
    const c = await h.clickApi('#ai-thread .ai-charts .ai-fu', /POST \/api\/ai\/chat$/);
    h.equal('the chart idea is asked', [c.json.message, c.json.conversation_id], [idea, id.act]);
    await idle();
  });

  /* ---- long conversations and cut answers ---- */

  await h.test('a compressed conversation', async () => {
    await open('compact');
    h.equal('the summary is folded', await h.eval(() => document.querySelector('details.ai-compact').open), false);
    await h.click('details.ai-compact > summary');
    h.check('open, as text', await h.eval(() => document.querySelector('details.ai-compact').open) && (await h.text('details.ai-compact')).includes('Summary of the first part ' + ODD), await h.text('details.ai-compact'));
    await h.click('details.ai-compact > summary');
    h.equal('folded again', await h.eval(() => document.querySelector('details.ai-compact').open), false);
    h.check('an answer that was cut says so', await h.count('.ai-truncated:not(.ai-check)') === 1);
    h.check('and an answer without data', await h.count('.ai-check') >= 1 && !/ai_check_/.test(await h.text('.ai-check')), await h.text('#ai-thread'));
  });

  /* ---- what is seen while the answer is written ---- */

  await h.test('the thinking of the model', async () => {
    await newChat();
    h.equal('shown unless switched off', await h.eval(() => document.getElementById('ai-think-pref').checked), true);
    const ask = async () => {
      await h.fill('#ai-input', 'E2E-ponder about it');
      await h.click('#ai-send');
      await h.until(() => !!document.querySelector('#ai-partial .ai-think'));
      return h.eval(() => document.querySelector('#ai-partial .ai-think').open);
    };
    h.equal('open while it thinks', await ask(), true);
    const box = await h.eval(() => { const r = document.querySelector('#ai-partial .ai-think summary').getBoundingClientRect(); return [r.x + 40, r.y + r.height / 2]; });
    await h.page.mouse.move(box[0], box[1]);
    await h.page.mouse.down();
    await wait(700);                                     // a finger is slower than a script: text arrives meanwhile
    await h.page.mouse.up();
    await wait(400);
    h.equal('a click folds it, and it stays folded while text arrives',
      await h.eval(() => [document.querySelector('#ai-partial .ai-think').open, !!document.querySelector('#ai-partial .ai-bubble')]), [false, false]);
    await h.click('#ai-partial .ai-think summary');
    h.equal('and opens it', await h.eval(() => document.querySelector('#ai-partial .ai-think').open), true);
    await idle();
    await h.click('.ai-switch:has(#ai-think-pref)');
    h.equal('kept', await h.eval(() => localStorage.getItem('jtwz-ai-think')), 'fold');
    h.equal('off: folded from the start', await ask(), false);
    await idle();
    await h.click('.ai-switch:has(#ai-think-pref)');
    h.equal('on again', await h.eval(() => localStorage.getItem('jtwz-ai-think')), null);
  });

  await h.test('the searches of a running question', async () => {
    await newChat();
    await h.eval(() => {
      window.__seen = [];
      new MutationObserver(() => { const n = document.querySelectorAll('#ai-tools-done .ai-tool-done').length; if (n && !window.__seen.includes(n)) window.__seen.push(n); }).observe(document.getElementById('ai-progress'), {childList: true, subtree: true});
    });
    await h.fill('#ai-input', 'E2E-search who?');
    await h.click('#ai-send');
    await idle();
    await h.until(() => /The top source is/.test(document.getElementById('ai-thread').textContent));
    h.equal('each one is listed as it is done', await h.eval(() => [window.__seen.slice(-1)[0], document.querySelectorAll('#ai-tools-done .ai-tool-done').length <= 2]), [2, true]);
  });

  await h.test('a page shown while it is written', async () => {
    await newChat();
    await h.fill('#ai-input', 'E2E-draw please');
    await h.click('#ai-send');
    await h.until(() => !!document.querySelector('#ai-preview iframe'));
    const src = await h.eval(() => document.querySelector('#ai-preview iframe').getAttribute('src'));
    h.check('the page so far', /\/api\/ai\/conversations\/\d+\/live-preview\/0\?theme=\w+&lang=en/.test(src), src);
    h.check('in a sandbox', await h.eval(() => { const s = document.querySelector('#ai-preview iframe').getAttribute('sandbox'); return s !== null && !/allow-same-origin/.test(s); }));
    await idle();
    await h.until(() => /\/api\/ai\/messages\/\d+\/preview\/0/.test((document.querySelector('#ai-preview iframe') || {getAttribute: () => ''}).getAttribute('src')));
    h.check('then the finished page', true);
    await newChat();
    h.equal('New chat closes it', await h.count('#ai-preview iframe'), 0);
    await h.fill('#ai-input', 'E2E-draw once more');
    await h.click('#ai-send');
    await h.until(() => !!document.querySelector('#ai-preview iframe'));
    await h.click('#ai-preview [data-act="aiClosePreview"]');
    await idle();
    await wait(300);
    h.equal('closed by the reader: it stays closed', await h.count('#ai-preview iframe'), 0);
    h.equal('nothing of the page ran here', await owned(), null);
  });

  /* ---- the address of a conversation ---- */

  await h.test('a link to a conversation', async () => {
    await h.goto('/?c=' + id.plain);
    await h.until(() => /Nothing to act on/.test((document.querySelector('#ai-head .ai-head-title') || {}).textContent || ''));
    h.check('opens the tab with it', await h.count('#aichat-panel') === 1 && await h.count('#ai-thread .ai-msg') >= 2);
    h.allowFailure(/^\/api\/ai\/conversations\/99999999$/, 404, 'GET');
    await h.goto('/?c=99999999');
    await h.until(() => /not found/i.test(document.getElementById('ai-message').textContent));
    h.check('one that does not exist is an error', await isError() && await h.count('#ai-thread .ai-empty') === 1);
    await h.goto('/?c=%3Cb%3Ex');
    await h.until(() => document.readyState === 'complete' && !!document.querySelector('.tab, .nav-tab, [data-tab]'));
    h.equal('nonsense asks the server for nothing', h.since(0, /conversations\/(%3C|<|NaN)/).length, 0);
  });

  /* ---- the other two languages ---- */

  for (const [lang, q, words] of [['zh-TW', '測試問題', /[\u4e00-\u9fff]/], ['ja', '質問のテスト', /[\u3040-\u30ff]|^送信$/]]) {
    await h.test('the tab in ' + lang, async () => {
      await h.eval(l => localStorage.setItem('jtwz_lang', l), lang);
      await h.goto('/');
      await enter();
      h.check('the buttons', words.test(await h.text('.ai-new')) && words.test(await h.text('#ai-send')), [await h.text('.ai-new'), await h.text('#ai-send')]);
      const raw = await h.eval(() => (document.getElementById('aichat-panel').innerText.match(/\bai_[a-z_]+|\{[a-z]+\}/g) || []));
      h.equal('no name of a text shows', raw, []);
      await newChat();
      await h.fill('#ai-input', q);
      const r = await h.clickApi('#ai-send', /POST \/api\/ai\/chat$/);
      h.equal('the language goes along', r.json.lang, lang);
      await idle();
      await h.until(w => document.querySelector('#ai-thread .ai-bot') && document.querySelector('#ai-thread .ai-bot').textContent.includes(w), q);
      await h.click('[data-act="aiRenameStart"]');
      await h.press('Escape', '#ai-rename');
      await open('act');
      await h.click('.ai-calls-toggle');
      h.check('the queries', words.test(await h.text('.ai-calls-note')), await h.text('.ai-calls-note'));
      await h.click('[data-act="aiTipsOpen"]');
      h.check('the prompt ideas', words.test(await h.text('#ai-tips-modal')), (await h.text('#ai-tips-modal')).slice(0, 100));
      await h.page.keyboard.press('Escape');
      await h.fill('#ai-input', 'E2E-refuse');
      await h.click('#ai-send');
      await h.until(() => !!document.getElementById('ai-message').textContent);
      h.check('an error', words.test(await message()), await message());
      await idle();
    });
  }
  await h.eval(() => localStorage.setItem('jtwz_lang', 'en'));
//NEXT
};
