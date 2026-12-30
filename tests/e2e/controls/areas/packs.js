/* The Rule packs tab: the list, details, setup guide, install, update, removal, settings, schedule, dashboards
 * and active responses of the packs, and the Wazuh 5.x packs with their indexer connection. */
const ODD = `<b>x</b>'"&`;

module.exports = async function (h) {
  const five = h.major === 5;
  const ctl = o => h.eval(x => fetch('/e2e-control', {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(x)}).then(r => r.json()), o);
  const set = async (name, value) => (await ctl({set: name, value})).value;
  const flat = s => String(s).replace(/\s+/g, ' ').trim();
  const body = async () => flat(await h.text('#modalBody'));
  const title = () => h.text('#modalTitle');
  const table = five ? '#packs5View .p5-table tbody tr' : '#packsBody tr';
  const row = async id => {
    await h.until((sel, i) => [...document.querySelectorAll(sel)].some(r => r.innerText.split(/\s+/).includes(i)), table, id);   // the list may be loading
    return table + ':nth-child(' + (await h.eval((sel, i) => [...document.querySelectorAll(sel)].findIndex(r => r.innerText.split(/\s+/).includes(i)) + 1, table, id)) + ')';
  };
  const act = async (id, label) => h.click({in: await row(id), sel: 'button', text: label});
  const cells = async id => h.eval(sel => [...document.querySelector(sel).cells].map(c => c.innerText.replace(/\s+/g, ' ').trim()), await row(id));
  const footer = text => ({in: '#modalFooter', text});
  const settled = () => h.until(() => document.getElementById('modalBody').children.length > 0 && !document.querySelector('#modalBody .spinner'));
  const close = async () => { await h.click(footer('Close')); await h.modalClosed(); };
  /** The next request to this path never gets an answer: the tool behind the page was stopped. */
  const lost = re => h.eval(src => {
    const real = window.fetch;
    window.fetch = (u, o) => { if (!new RegExp(src).test(((o && o.method) || 'GET') + ' ' + u)) return real(u, o); window.fetch = real; return Promise.reject(new TypeError('Failed to fetch')); };
  }, re);
  /** A click on a link to another window, which is not opened: this page would stop drawing behind it. */
  const follow = async target => {
    const to = await (await h.find(target)).evaluate(a => { a.addEventListener('click', e => e.preventDefault()); return a.target + ' ' + a.rel; });
    await h.click(target);
    h.equal('the link opens a window of its own', to, '_blank noopener');
  };
  const refuse = async (method, path, status, answer) => {
    h.allowFailure(new RegExp('^/api' + path), status, method);
    await ctl({match: '^' + method + ' /api' + path, status, body: answer || {error: ODD}});
  };
  /** An answer that comes after its dialog was closed must not appear in the dialog that is open by then. */
  const late = async (name, method, path, open) => {
    await ctl({match: '^' + method + ' /api' + path, delay: 1.2});
    const from = h.mark();
    await open();
    await h.press('Escape');
    await h.modalClosed();
    await act(five ? 'jt-ai-agent' : 'jt-syslog-relay', five ? 'Porting notes' : 'Setup guide');
    await settled();
    const before = [await title(), await body(), await h.text('#modalFooter')];
    await h.api(new RegExp(method + ' /api' + path), from);
    await h.eval(() => new Promise(r => setTimeout(r, 300)));
    h.equal(name + ': a late answer leaves the dialog now open alone', [await title(), await body(), await h.text('#modalFooter')], before);
    await h.press('Escape');
    await h.modalClosed();
  };

  await h.login();
  if (five) await v5(); else await v4();

  await h.test('other languages', async () => {
    for (const lang of ['zh-TW', 'ja', 'en']) {
      await h.eval(l => { localStorage.setItem('jtwz_lang', l); }, lang);
      await h.goto('/');
      await h.until(() => document.querySelectorAll('#agentsBody tr').length > 5);
      await h.tab('packs');
      const same = (name, got, en) => h.check(lang + ': ' + name, lang === 'en' ? got === en : got && got !== en, got);
      if (five) {
        await connect();
        await h.until(l => { const b = document.querySelector('#packs5View .p5-table button'); return !!b && (l === 'en') === (b.textContent.trim() === 'Porting notes'); }, lang);
        same('state', await h.text('#p5ConnState'), 'Connected');
        same('button', await h.text('#packs5View .p5-table button'), 'Porting notes');
        await h.click('#packs5View .p5-table button');
        await settled();
        h.check(lang + ': the notes open', (await h.text('#modalBody .p5-notes')).length > 200);
      } else {
        await h.until(() => document.querySelectorAll('#packsBody tr').length > 5);
        await h.until(l => l === 'en' || document.querySelector('#packsBody .pack-actions span').textContent !== 'Details', lang);
        same('button', await h.text('#packsBody .pack-actions span'), 'Details');
        const c = await cells('jt-e2e');
        h.check(lang + ': the pack in the reader\'s language', c[0].startsWith(lang === 'zh-TW' ? '測試套件 ' + ODD : 'Test pack ' + ODD), c[0]);
        await h.click((await row('jt-e2e')) + ' .pack-actions button:nth-child(1)');
        await settled();
        await h.until(() => !!document.querySelector('#packArBox .pack-ar-item, #packArBox button, #packArBox .pack-chip'));
        const t = await body();
        h.check(lang + ': summary and note', lang === 'zh-TW' ? t.includes('摘要 ' + ODD) && t.includes('說明 ' + ODD) : t.includes('Summary ' + ODD) && t.includes('Note ' + ODD), t.slice(0, 300));
        await h.click('#modal .close, #modal .modal-close');
        await h.modalClosed();
        await h.click((await row('jt-e2e')) + ' .pack-actions button:nth-child(2)');
        await settled();
        const s = await body();
        h.check(lang + ': the steps', s.includes(lang === 'zh-TW' ? '管理端 ' + ODD : 'Manager step ' + ODD), s.slice(0, 300));
      }
      await h.press('Escape');
      await h.modalClosed();
    }
  });

  async function v4() {
    const list = async () => { await h.click('#packs-panel button[title="Refresh"]'); await h.until(() => document.querySelectorAll('#packsBody tr').length > 5); };
    const record = (id, change) => set('record', change === undefined ? {id} : {id, set: change});
    const ids = () => h.eval(() => [...document.querySelectorAll('#packsBody tr')].filter(r => r.cells.length === 7).map(r => r.cells[0].querySelector('span').textContent));
    const details = async id => { await act(id, 'Details'); await settled(); await h.until(() => document.querySelectorAll('#modalFooter button').length > 1); };
    const installed = async id => { await act(id, 'Install'); const q = await h.confirm(true); await h.toast(/Installed jt-/); await h.until(() => document.querySelectorAll('#packsBody tr').length > 5); return q; };

    await h.test('a manager without any install record of the tests', async () => {
      await h.tab('packs');
      await h.until(() => document.querySelectorAll('#packsBody tr').length > 5);
      h.equal('packs', await ids(), ['jt-ai-agent', 'jt-docker', 'jt-e2e', 'jt-oxidized', 'jt-pbs', 'jt-portable-detect', 'jt-syslog-relay']);
      h.equal('status line', flat(await h.text('#packsStatus')), '7 packs, 1 installed · 1 update(s) available');
      const c = await cells('jt-e2e');
      h.equal('texts of a pack are text', [c[0], c[1], c[2], c[3], c[4], c[5]], ['Test pack ' + ODD + ' jt-e2e', 'Summary ' + ODD, '190000-190099', '—', '2.0', 'Not installed']);
      const p = await cells('jt-portable-detect');
      h.check('an update is offered', p[3] === '3.1' && p[5] === 'Update available' && /Update/.test(p[6]), p);
    });

    await h.test('filters', async () => {
      const shows = async (text, want) => { await h.fill('#packsFilter', text); h.equal('filter ' + text, await ids(), want); };
      await shows('190042', ['jt-e2e']);
      await shows('TEST PACK', ['jt-e2e']);
      await shows('jt-pb', ['jt-pbs']);
      h.check('how many of them', /Showing 1 of 7$/.test(flat(await h.text('#packsStatus'))));
      await shows('nothing like this ' + ODD, []);
      h.equal('nothing found', await h.text('#packsBody'), 'No pack matches the filter.');
      await shows('', ['jt-ai-agent', 'jt-docker', 'jt-e2e', 'jt-oxidized', 'jt-pbs', 'jt-portable-detect', 'jt-syslog-relay']);
      await h.select('#packsStateFilter', 'update');
      h.equal('update available', await ids(), ['jt-portable-detect']);
      await h.select('#packsStateFilter', 'installed');
      h.equal('installed', await ids(), ['jt-portable-detect']);
      await h.select('#packsStateFilter', 'not-installed');
      h.equal('not installed', (await ids()).length, 6);
      await h.click({in: '#packsTable thead', sel: 'th', text: 'Pack'});
      await h.click({in: '#packsTable thead', sel: 'th', text: 'Pack'});
      h.equal('sorted by a click on the heading', (await ids())[0], 'jt-e2e');
      await list();
      h.equal('the filter stays after a refresh', (await ids()).length, 6);
      await h.select('#packsStateFilter', '');
    });

    await h.test('the list cannot be read', async () => {
      await refuse('GET', '/packs$', 500);
      await h.click('#packs-panel button[title="Refresh"]');
      await h.until(() => document.querySelectorAll('#packsBody tr').length === 1 && !document.querySelector('#packsBody .spinner'));
      h.check('the reason is shown as text', (await h.text('#packsBody')).includes(ODD), await h.text('#packsBody'));
      await h.fill('#packsFilter', 'x');
      h.check('and stays while a filter is typed', (await h.text('#packsBody')).includes(ODD) && !(await h.count('#packsUpdateAllBtn')), await h.text('#packsBody'));
      await h.fill('#packsFilter', '');
      await lost('GET /api/packs$');
      await h.click('#packs-panel button[title="Refresh"]');
      await h.until(() => /Backend Service Unavailable/.test(document.getElementById('packsBody').innerText));
      h.check('no answer at all is said too', !(await h.count('#packsBody .spinner')), await h.text('#packsBody'));
      await list();
    });

    await h.test('setup guide', async () => {
      await act('jt-e2e', 'Setup guide');
      await settled();
      h.equal('title', await title(), 'Test pack ' + ODD + ' · Setup guide');
      const t = await body();
      h.check('texts of the steps are text', ['Manager step ', 'Body ', 'Verify '].every(x => t.includes(x + ODD)), t);
      h.equal('marks', await h.eval(() => [...document.querySelectorAll('#modalBody .pack-chip')].map(c => c.textContent.trim()).filter(x => !/Manager|Linux/.test(x))), ['Required', 'Optional', 'New in 2.0']);
      await h.click('#modalBody .pack-copy');
      await h.toast(/Copied/);
      h.equal('the code as it is written', await h.copied(), `echo "${ODD}" > /tmp/x\nsecond line`);
      await h.eval(() => { window.__e2e.refuseClipboard = true; document.execCommand = () => false; });
      await h.click('#modalBody .pack-copy');
      await h.toast(/The browser did not copy it/);
      await h.eval(() => { window.__e2e.refuseClipboard = false; delete document.execCommand; });
      await h.click({in: '#modalBody', text: 'View file'});
      await h.until(() => !!document.querySelector('#modalBody .pack-file-view'));
      h.check('the file as text', (await h.text('#modalBody .pack-file-view')).includes(`echo "<b>x</b>'&"`), await h.text('#modalBody .pack-file-view'));
      await h.click({in: '#modalBody', sel: 'button', text: 'file', nth: 0});
      await h.until(() => ![...document.querySelectorAll('#modalBody .pack-file-view')].some(e => e.getClientRects().length));
      await h.click({in: '#modalBody', sel: 'a', text: 'Download'});
      await h.until(() => true);
      await close();
      await act('jt-e2e', 'Setup guide');
      await settled();
      await refuse('GET', '/packs/jt-e2e/file', 500);
      await h.click({in: '#modalBody', text: 'View file'});
      await h.until(o => document.getElementById('modalBody').innerText.split(o).length > 4 || [...document.querySelectorAll('.toast')].some(x => x.innerText.includes(o)), ODD);
      await h.press('Escape');
      await h.modalClosed();
      await refuse('GET', '/packs/jt-docker$', 500);
      await act('jt-docker', 'Setup guide');
      await settled();
      h.equal('refused by the server', await h.text('#modalBody .alert-error'), ODD);
      await close();
      await lost('GET /api/packs/jt-docker$');
      await act('jt-docker', 'Setup guide');
      await h.until(() => !!document.querySelector('#modalBody .alert-error'));
      await h.click('#modal .close, #modal .modal-close');
      await h.modalClosed();
      await late('setup guide', 'GET', '/packs/jt-docker$', () => act('jt-docker', 'Setup guide'));
    });

    await h.test('details of a pack that is not installed', async () => {
      await details('jt-e2e');
      h.equal('title', await title(), 'Test pack ' + ODD + ' · Details');
      const t = await body();
      h.check('texts are text', ['Summary ', 'Note ', 'Runs '].every(x => t.includes(x + ODD)), t);
      h.check('what it does besides the files', /Scheduled jobs.*e2e\.py.*5 \* \* \* \*/.test(t) && /Creates the agent group e2e/.test(t), t);
      await h.click({in: '#modalBody', sel: 'details.pack-files > summary', text: 'Files'});
      h.equal('its files', await h.eval(() => [...document.querySelectorAll('#modalBody details.pack-files tbody tr')].map(r => r.cells[1].innerText).slice(0, 3)), ['zz-190000-e2e.xml', 'e2e_decoders.xml', 'e2e-list']);
      await h.click({in: '#modalBody', sel: 'button', text: 'Setup guide'});
      await settled();
      h.check('to the setup guide', /Setup guide$/.test(await title()));
      await close();
      await details('jt-ai-agent');
      h.check('settings wait for the installation', await h.eval(() => document.querySelector('.pack-setting').disabled) && /Install the pack to change its settings/.test(await body()));
      await close();
      await refuse('GET', '/packs/jt-docker$', 500);
      await act('jt-docker', 'Details');
      await settled();
      h.equal('refused by the server', await h.text('#modalBody .alert-error'), ODD);
      await close();
      await lost('GET /api/packs/jt-docker$');
      await act('jt-docker', 'Details');
      await h.until(() => !!document.querySelector('#modalBody .alert-error'));
      await close();
      await late('details', 'GET', '/packs/jt-docker$', () => act('jt-docker', 'Details'));
    });

    await h.test('install', async () => {
      await act('jt-e2e', 'Install');
      let from = h.mark();
      h.check('the question names the pack', /Install pack "jt-e2e"\?/.test(await h.confirm(false)));
      h.equal('Cancel installs nothing', h.since(from, /POST \/api\/packs/).length, 0);

      const file = `etc/rules/<b>x<|b>'"&.xml`.replace('|', '');
      const odd = `etc/rules/<i>x'"&.xml`;
      await set('file', {path: odd, text: '<group name="x,">\n  <rule id="190001" level="3"><description>mine</description></rule>\n</group>\n'});
      await details('jt-e2e');
      h.check('the conflict is in the details', /Rule ID conflict with rules in other files:.*190001 \(.*<i>x'"&\.xml\)/.test(await body()), await body());
      from = h.mark();
      await h.click(footer('Install'));
      h.allowFailure(/^\/api\/packs\/jt-e2e\/install$/, 409, 'POST');
      await h.confirm(true);
      const q = await h.confirm(false);
      h.check('the file that holds the rule is text in the question', q.includes(`<i>x'"&.xml`) && /Install anyway/.test(q), q);
      h.equal('asked once', h.since(from, /POST .*install$/).length, 1);
      h.equal('and nothing was installed', await record('jt-e2e'), null);
      await act('jt-e2e', 'Install');
      from = h.mark();
      await h.confirm(true);
      await h.confirm(true);
      await h.toast(/Installed jt-e2e 2\.0/);
      h.equal('only the second request forces it', h.since(from, /POST .*install$/).map(q => q.json.force), [undefined, true]);
      await h.until(() => [...document.querySelectorAll('#packsBody tr')].some(r => /jt-e2e/.test(r.innerText) && /Installed/.test(r.innerText)));
      h.equal('list after it', (await cells('jt-e2e')).slice(3, 6), ['2.0', '2.0', 'Installed']);
      await set('file', {path: odd, text: null});

      // a list that another node cannot be told of: asked, and installed on this node only
      const alone = {error: 'Could not declare the CDB list on every cluster node: node-02. To install here only, repeat the request with local_only.', rolled_back: true};
      await refuse('POST', '/packs/jt-docker/install$', 400, alone);
      await act('jt-docker', 'Install');
      from = h.mark();
      await h.confirm(true);
      h.check('it asks', /Install on this node only/.test(await h.confirm(false)));
      h.equal('Cancel installs nothing there', [h.since(from, /POST .*install$/).length, await record('jt-docker')], [1, null]);
      await refuse('POST', '/packs/jt-docker/install$', 400, alone);
      await act('jt-docker', 'Install');
      from = h.mark();
      await h.confirm(true);
      await refuse('POST', '/packs/jt-docker/install$', 400, {error: 'Stopped here'});
      await h.confirm(true);
      await h.toast(/Stopped here/);
      h.equal('only the second request says so', h.since(from, /POST .*install$/).map(q => q.json.local_only), [undefined, true]);

      await refuse('POST', '/packs/jt-docker/install$', 400, {error: 'Ruleset validation failed: ' + ODD, rolled_back: true});
      await act('jt-docker', 'Install');
      await h.confirm(true);
      h.check('a refusal is an error', (await h.toast(/Ruleset validation failed/)).includes(ODD));
      h.equal('and the pack is still not installed', (await cells('jt-docker'))[5], 'Not installed');
      await act('jt-docker', 'Install');
      await lost('POST /api/packs/jt-docker/install');
      await h.confirm(true);
      await h.toast(/Backend Service Unavailable/);
      await act('jt-docker', 'Install');
      await ctl({match: '^POST /api/packs/jt-docker/install', delay: 1.5});
      from = h.mark();
      h.check('the question', /jt-docker/.test(await h.confirm(true)));
      await act('jt-docker', 'Install');
      await h.toast(/This pack is still being changed/);
      h.equal('one installation at a time', [h.since(from, /POST .*install$/).length, await h.count('#modal.show')], [1, 0]);
      await h.toast(/Installed jt-docker/);
      await h.until(() => document.querySelectorAll('#packsBody tr').length > 5);

      // the answer comes when something else is open: asked over it, and then it is back
      h.allowFailure(/^\/api\/packs\/jt-docker$/, 409, 'DELETE');
      await ctl({match: '^DELETE /api/packs/jt-docker$', delay: 1.2, status: 409, body: {error: 'x', modified: [ODD]}});
      await act('jt-docker', 'Remove');
      await h.confirm(true);
      await act('jt-syslog-relay', 'Setup guide');
      await settled();
      const open = [await title(), await body()];
      h.check('asked over the dialog', /Remove them anyway\?/.test(await h.confirm(false)));
      h.equal('which is back after the answer', [await title(), await body()], open);
      await close();
    });

    await h.test('schedule and settings', async () => {
      await details('jt-e2e');
      let q = await h.clickApi({in: '#modalBody', text: 'Rewrite schedule'}, /POST \/api\/packs\/jt-e2e\/schedule/);
      await h.toast(/Schedule already up to date/);
      h.check('the line of cron', /^5 \* \* \* \* .*e2e\.py/.test(await h.text('#packScheduleResult pre')), await h.text('#packScheduleResult'));
      await refuse('POST', '/packs/jt-e2e/schedule$', 500);
      await h.click({in: '#modalBody', text: 'Rewrite schedule'});
      await h.until(o => (document.querySelector('#packScheduleResult .alert-error') || {}).textContent === o, ODD);
      await close();

      await installed('jt-ai-agent');
      await details('jt-ai-agent');
      h.equal('the setting now', await h.value('.pack-setting'), 'off');
      q = await h.clickApi({in: '#modalBody', text: 'Save settings'}, /POST .*settings/);
      await h.toast(/Nothing changed\./);
      await h.select('.pack-setting', 'local');
      q = await h.clickApi({in: '#modalBody', text: 'Save settings'}, /POST .*settings/);
      h.equal('what is sent', q.json.values, {prompts: 'local'});
      await h.toast(/Settings saved/);
      h.check('and the result stays in the dialog', /Settings saved/.test(await h.text('#packSettingsStatus')));
      await refuse('POST', '/packs/jt-ai-agent/settings$', 400);
      await h.select('.pack-setting', 'wazuh');
      await h.click({in: '#modalBody', text: 'Save settings'});
      h.check('refused', (await h.toast(/<b>x/)).includes(ODD));
      h.equal('no old success text beside it', await h.text('#packSettingsStatus'), '');
      await close();
      await details('jt-ai-agent');
      h.equal('what is stored', await h.value('.pack-setting'), 'local');
      await close();
    });

    await h.test('versions and files that do not match', async () => {
      await record('jt-docker', {version: '9.9'});
      await record('jt-e2e', {undeclared_nodes: ['node-02' + ODD]});
      await list();
      const c = await cells('jt-docker');
      h.check('newer than this tool', c[3] === '9.9' && /older than installed/.test(c[4]) && c[5] === 'Installed' && !/Update/.test(c[6]), c);
      await details('jt-docker');
      h.check('said in the details', /The manager has a newer version/.test(await body()));
      await close();
      await details('jt-e2e');
      h.check('nodes without the list', (await body()).includes('node-02' + ODD), await body());
      await close();
      await record('jt-e2e', {undeclared_nodes: []});
      await record('jt-docker', null);
      await list();
      const u = await cells('jt-docker');
      h.check('files without a record', /1\.1(\.\d+)? files match, not recorded/.test(u[3]) && u[5] === 'Installed (untracked)', u);
      await details('jt-docker');
      h.check('explained', /They match this version exactly/.test(await body()));
      await close();
      const path = 'etc/rules/' + (await h.eval(() => fetch('/api/packs/jt-docker').then(r => r.json()).then(d => d.files.find(f => f.type === 'rule').name)));
      const text = await set('file', {path});
      await set('file', {path, text: text + '\n<!-- mine -->\n'});
      await list();
      h.check('files that differ', /Unknown files differ from this version/.test((await cells('jt-docker'))[3]), await cells('jt-docker'));
      await details('jt-docker');
      h.check('explained', /They differ from this version/.test(await body()));
      await close();
      await installed('jt-docker');
    });

    await h.test('one update', async () => {
      await record('jt-e2e', {version: '1.0'});
      const mine = 'etc/rules/zz-190000-e2e.xml', text = await set('file', {path: mine});
      await set('file', {path: mine, text: text + '<!-- mine -->\n'});
      await list();
      await act('jt-e2e', 'Update');
      await settled();
      h.equal('from and to', await title(), 'jt-e2e 1.0 → 2.0');
      const t = await body();
      h.check('the changed file is named and kept', /zz-190000-e2e\.xml/.test(t) && await h.eval(() => !document.getElementById('packOverwrite').checked), t);
      await h.click(footer('Cancel'));
      await h.modalClosed();
      h.equal('Cancel changes nothing', (await record('jt-e2e')).version, '1.0');

      await refuse('GET', '/packs/jt-e2e/update$', 500);
      await act('jt-e2e', 'Update');
      await settled();
      h.check('the plan is refused', (await body()).includes(ODD), await body());
      await h.click(footer('Cancel'));
      await h.modalClosed();
      await lost('GET /api/packs/jt-e2e/update');
      await act('jt-e2e', 'Update');
      await h.until(() => !!document.querySelector('#modalBody .alert-error'));
      await h.press('Escape');
      await h.modalClosed();
      await late('update plan', 'GET', '/packs/jt-e2e/update$', () => act('jt-e2e', 'Update'));

      // from the details, both buttons
      await details('jt-e2e');
      await h.click({in: '#modalBody .alert-warning', text: 'Update'});
      await h.modalOpen(/1\.0 → 2\.0/);
      await h.click(footer('Cancel'));
      await h.modalClosed();
      await details('jt-e2e');
      await h.click(footer('Update'));
      await h.modalOpen(/1\.0 → 2\.0/);
      await refuse('POST', '/packs/jt-e2e/update$', 409, {error: 'Rule ID conflict', conflicts: ['190001'], conflict_files: {190001: ODD}});
      await h.click('#packUpdateGo');
      const q = await h.confirm(false);
      h.check('the conflict is text', q.includes(ODD) && /Update anyway/.test(q), q);
      h.check('after Cancel the plan is still there', /1\.0 → 2\.0/.test(await title()) && await h.eval(() => !document.getElementById('packUpdateGo').disabled));
      await refuse('POST', '/packs/jt-e2e/update$', 400, {error: ODD, rolled_back: true});
      await h.tick('#packOverwrite', true);
      await h.click('#packUpdateGo');
      h.check('a refusal is an error', (await h.toast(/<b>x/)).includes(ODD));
      h.check('and the dialog can be used again', await h.eval(() => document.getElementById('modal').classList.contains('show') && !document.getElementById('packUpdateGo').disabled && document.getElementById('packOverwrite').checked));

      await ctl({match: '^POST /api/packs/jt-e2e/update', delay: 0.8});
      const from = h.mark();
      await h.click('#packUpdateGo');
      h.check('one update at a time', await h.eval(() => (document.getElementById('packUpdateGo') || {disabled: true}).disabled));
      await h.modalOpen(/^Pack updated$/);
      const sent = h.since(from, /POST .*update$/);
      h.equal('with the files replaced', [sent.length, sent[0].json.overwrite_modified === undefined ? Object.values(sent[0].json).includes(true) : sent[0].json.overwrite_modified], [1, true]);
      h.equal('the record', (await record('jt-e2e')).version, '2.0');
      h.equal('the file of the pack', await set('file', {path: mine}), text);
      await h.click(footer('Reload ruleset now'));
      await h.confirm(true);
      await h.modalOpen(/Reload Ruleset/);
      await h.press('Escape');
      await h.modalClosed();

      // the other node cannot be reached: only this one
      await record('jt-e2e', {version: '1.0', declared_lists: []});
      const conf = await set('file', {path: 'etc/ossec.conf'});
      await set('file', {path: 'etc/ossec.conf', text: conf.replace(/.*etc\/lists\/e2e-list.*\n/, '')});
      await set('peer', false);
      await list();
      await act('jt-e2e', 'Update');
      await settled();
      h.allowFailure(/^\/api\/packs\/jt-e2e\/(update)$/, 400, 'POST');
      await h.click('#packUpdateGo');
      h.check('asks whether to go on alone', /Update on this node only/.test(await h.confirm(false)));
      h.check('Cancel leaves the plan open', /1\.0 → 2\.0/.test(await title()));
      await h.click('#packUpdateGo');
      await h.confirm(true);
      await h.modalOpen(/^Pack updated$/);
      h.check('which node is missing', /node-02/.test(await body()), await body());
      await close();
      await set('peer', true);

      // closed while it works
      await record('jt-e2e', {version: '1.0'});
      await list();
      await late('update', 'POST', '/packs/jt-e2e/update$', async () => { await act('jt-e2e', 'Update'); await h.until(() => !!document.getElementById('packUpdateGo')); await h.click('#packUpdateGo'); });
      h.equal('the update was made', (await record('jt-e2e')).version, '2.0');
      await h.until(() => [...document.querySelectorAll('#packsBody tr')].some(r => /jt-e2e/.test(r.innerText) && /2\.0\s+2\.0/.test(r.innerText)));
    });

    await h.test('update all', async () => {
      await record('jt-e2e', {version: '1.0'});
      await record('jt-docker', {version: '1.0'});
      await list();
      h.check('three updates', /3 update\(s\) available/.test(await h.text('#packsStatus')), await h.text('#packsStatus'));
      await h.click('#packsUpdateAllBtn');
      await h.modalOpen(/^Update all packs$/);
      await h.until(() => !!document.querySelector('#packsUpdateAllGo'));
      h.check('their number', /3 packs have a newer version\./.test(await body()), await body());
      await h.click(footer('Cancel'));
      await h.modalClosed();
      await late('update all, the plans', 'GET', '/packs/jt-docker/update$', () => h.click('#packsUpdateAllBtn'));
      await lost('GET /api/packs/jt-docker/update');
      await h.click('#packsUpdateAllBtn');
      await h.until(() => !!document.querySelector('#packsUpdateAllGo') && !document.querySelector('#modalBody .spinner'));
      await h.press('Escape');
      await h.modalClosed();

      await ctl({match: '^POST /api/packs/jt-docker/update', delay: 1});
      await refuse('POST', '/packs/jt-portable-detect/update$', 400);
      await h.click('#packsUpdateAllBtn');
      await h.until(() => !!document.querySelector('#packsUpdateAllGo'));
      const from = h.mark();
      await h.click('#packsUpdateAllGo');
      h.check('one run at a time', await h.eval(() => { const b = document.getElementById('packsUpdateAllGo'); return !b || b.disabled; }));
      await h.until(() => /Updated \d of \d packs\./.test(document.getElementById('modalBody').innerText));
      const t = await body();
      h.check('two of three', /Updated 2 of 3 packs\./.test(t) && t.includes('jt-portable-detect: ' + ODD), t);
      h.equal('each one asked once', h.since(from, /POST .*update$/).length, 3);
      await h.click(footer('Reload ruleset now'));
      await h.confirm(false);
      await h.until(() => /1 update\(s\) available/.test(document.getElementById('packsStatus').innerText));

      // closed while it works: the rest is still updated, the result is a notice
      await record('jt-docker', {version: '1.0'});
      await list();
      await late('update all', 'POST', '/packs/jt-docker/update$', async () => { await h.click('#packsUpdateAllBtn'); await h.until(() => !!document.querySelector('#packsUpdateAllGo')); await h.click('#packsUpdateAllGo'); });
      await h.until(() => document.getElementById('packsUpdateAllBtn').getClientRects().length === 0 && document.querySelectorAll('#packsBody tr').length > 5);
      h.equal('every pack is up to date', flat(await h.text('#packsStatus')), '7 packs, 4 installed');

      // every one of them has a conflict
      await set('file', {path: 'etc/rules/other.xml', text: '<group name="x,">\n  <rule id="190001" level="3"><description>mine</description></rule>\n</group>\n'});
      await record('jt-e2e', {version: '1.0'});
      await list();
      await h.click('#packsUpdateAllBtn');
      await h.until(() => !!document.querySelector('#packsUpdateAllGo'));
      h.check('a conflict is updated on its own', /Rule ID conflict, update it on its own/.test(await body()) && await h.eval(() => document.getElementById('packsUpdateAllGo').disabled), await body());
      await h.click(footer('Cancel'));
      await h.modalClosed();
      await set('file', {path: 'etc/rules/other.xml', text: null});
      await record('jt-e2e', {version: '2.0'});
      await list();
    });

    const login = async (url, user, pass) => { await h.fill('#dashUrl', url); await h.fill('#dashUser', user); await h.fill('#dashPass', pass); };
    const dash = how => set('dash', how || {});
    const answer = () => h.until(() => !!document.querySelector('#dashResult .alert'));

    await h.test('dashboard of one pack', async () => {
      const url = (await dash()).url;
      await details('jt-e2e');
      await h.click({in: '#modalBody', sel: 'a', text: 'Download'});
      const first = {in: '#modalBody', text: 'Import into Wazuh dashboard'};
      await refuse('GET', '/packs/jt-e2e/dashboard$', 500);
      await h.click(first);
      await h.toast(/<b>x/);
      await h.click(first);
      await h.modalOpen(/^Import dashboard$/);
      h.check('address of this manager to start with', /^https:\/\//.test(await h.value('#dashUrl')));
      const go = async (a, b, c) => { await login(a, b, c); await h.click(footer('Import')); await h.until(() => !!document.querySelector('#dashResult .alert')); return h.text('#dashResult'); };
      const bad = (path, status) => h.allowFailure(new RegExp('^/api/packs/jt-e2e/dashboard' + path), status, 'POST');
      bad('$', 400);
      bad('$|x', 502);
      h.check('empty password', /Enter the user name and password/.test(await go(url, 'admin', '')));
      h.check('empty user name', /Enter the user name and password/.test(await go(url, '', 'dash-secret')));
      h.equal('the typed password stays when nothing was sent', await h.value('#dashPass'), 'dash-secret');
      h.check('not an address', /must look like https:\/\/host/.test(await go('javascript:' + ODD, 'admin', 'dash-secret')));
      h.check('wrong password', /refused the user name or password/.test(await go(url, 'admin', 'wrong')));
      h.equal('the password is not kept', await h.value('#dashPass'), '');
      h.check('nobody answers there', /Could not reach the dashboard/.test(await go('http://127.0.0.1:9', 'admin', 'dash-secret')), await h.text('#dashResult'));
      h.check('a certificate that is not of this installation', /certificate could not be verified/.test(await go(url.replace('http:', 'https:'), 'admin', 'dash-secret')), await h.text('#dashResult'));
      await h.tick('#dashVerify', false);
      await dash({drop: '_import'});
      h.check('cut off during the import', /Could not reach the dashboard/.test(await go(url, 'admin', 'dash-secret')), await h.text('#dashResult'));
      await dash({drop: '', pattern: false});
      h.check('no index pattern yet', /index pattern wazuh-alerts-\* does not exist yet/.test(await go(url, 'admin', 'dash-secret')));
      await dash({pattern: true, refuse: ODD});
      h.check('refused by the dashboard, as text', (await go(url, 'admin', 'dash-secret')).includes(ODD));
      await dash({refuse: '', delay: 0.6});
      await login(url, 'admin', 'dash-secret');
      const from = h.mark();
      await h.click(footer('Import'));
      h.check('one import at a time', await h.eval(() => [...document.querySelectorAll('#modalFooter button')].some(b => /Import/.test(b.textContent) && b.disabled)));
      await h.until(() => !!document.querySelector('#dashResult .alert-success'));
      const sent = h.since(from, /POST .*dashboard$/);
      h.equal('what is sent', [sent.length, sent[0].json.action, sent[0].json.verify_tls, sent[0].json.lang], [1, 'import', false, 'en']);
      h.equal('what the dashboard has now', (await dash({delay: 0})).objects, {'dashboard/jt-pack-jt-e2e-dashboard': 'en', 'visualization/e2e-vis': 'en'});
      h.equal('the link', await h.eval(() => document.querySelector('#dashResult a').getAttribute('href')), url + '/app/dashboards#/view/jt-pack-jt-e2e-dashboard');
      await follow('#dashResult a');
      await close();

      await details('jt-e2e');
      h.check('noted in the details', (await body()).includes('into ' + url), await body());
      await follow({in: '#modalBody', sel: 'a', text: 'Open dashboard'});
      await h.click({in: '#modalBody', text: 'Remove from dashboard'});
      await h.modalOpen(/^Remove dashboard$/);
      h.equal('address used before', await h.value('#dashUrl'), url);
      await h.tick('#dashVerify', false);
      await dash({keep: true});
      await login(url, 'admin', 'dash-secret');
      await h.click(footer('Remove'));
      await answer();
      h.check('refused', /Could not delete/.test(await h.text('#dashResult')), await h.text('#dashResult'));
      await dash({keep: false});
      await login(url, 'admin', 'dash-secret');
      await h.click(footer('Remove'));
      await h.until(() => /Dashboard removed/.test(document.getElementById('dashResult').innerText));
      h.equal('nothing left', (await dash()).objects, {});
      await close();

      await late('dashboard form', 'GET', '/packs/jt-e2e/dashboard$', async () => { await details('jt-e2e'); await h.click(first); });
      await dash({delay: 1.2});
      await late('dashboard import', 'POST', '/packs/jt-e2e/dashboard$', async () => {
        await details('jt-e2e');
        await h.click(first);
        await h.modalOpen(/^Import dashboard$/);
        await login(url, 'admin', 'dash-secret');
        await h.click(footer('Import'));
      });
      await dash({delay: 0});
    });

    await h.test('dashboards of all packs', async () => {
      const url = (await dash()).url;
      const open = async () => { await h.click('#packsDashAllBtn'); await h.modalOpen(/^Import all dashboards$/); };
      await refuse('GET', '/packs/dashboards$', 500);
      await h.click('#packsDashAllBtn');
      await h.toast(/<b>x/);
      await open();
      await login(url, '', 'dash-secret');
      await h.click('#dashImportBtn');
      await answer();
      h.check('empty user name', /Enter the user name and password/.test(await h.text('#dashResult')));
      h.equal('the typed password stays when nothing was sent', await h.value('#dashPass'), 'dash-secret');
      h.allowFailure(/^\/api\/packs\/[a-z0-9-]+\/dashboard$/, 400, 'POST');
      h.allowFailure(/^\/api\/packs\/[a-z0-9-]+\/(dashboard)$/, 502, 'POST');
      await login(url, 'admin', 'wrong');
      let from = h.mark();
      await h.click('#dashImportBtn');
      await answer();
      h.check('wrong password', /refused the user name or password/.test(await h.text('#dashResult')), await h.text('#dashResult'));
      h.equal('and not tried with every pack', h.since(from, /POST .*dashboard$/).length, 1);
      h.check('ready for another try', await h.eval(() => ['dashUrl', 'dashUser', 'dashPass', 'dashVerify', 'dashImportBtn'].every(i => !document.getElementById(i).disabled)));
      await dash({refuse: ODD});
      await login(url, 'admin', 'dash-secret');
      await h.tick('#dashVerify', false);
      await h.click('#dashImportBtn');
      await answer();
      let t = flat(await h.text('#dashResult'));
      h.check('every one refused', /Imported 0 of 4 dashboards\./.test(t) && t.includes(ODD) && !(await h.count('#dashResult a')), t);
      await dash({refuse: '', drop: '_import'});
      await login(url, 'admin', 'dash-secret');
      await h.click('#dashImportBtn');
      await h.until(() => /Could not reach the dashboard/.test(document.getElementById('dashResult').innerText) && !document.getElementById('dashImportBtn').disabled);
      h.check('cut off during each import', /Imported 0 of 4 dashboards\./.test(await h.text('#dashResult')), await h.text('#dashResult'));
      await login(url, 'admin', 'dash-secret');
      from = h.mark();
      await lost('POST /api/packs/jt-docker/dashboard');
      await h.click('#dashImportBtn');
      await h.until(() => /Backend Service Unavailable/.test(document.getElementById('dashResult').innerText));
      h.equal('a lost connection ends the run', h.since(from, /POST .*dashboard$/).length, 1);
      await dash({drop: '', delay: 0.5});
      await login(url, 'admin', 'dash-secret');
      from = h.mark();
      await h.click('#dashImportBtn');
      await h.until(() => /Importing .* \(2 of 4\)/.test(document.getElementById('dashResult').innerText));
      h.check('the form is locked', await h.eval(() => ['dashUrl', 'dashUser', 'dashPass', 'dashVerify', 'dashImportBtn'].every(i => document.getElementById(i).disabled)));
      await answer();
      t = flat(await h.text('#dashResult'));
      h.check('all of them', /Imported 4 of 4 dashboards\./.test(t), t);
      h.equal('link to the list', await h.eval(() => document.querySelector('#dashResult a').getAttribute('href')), url + '/app/dashboards#/list?filter=jt');
      await follow('#dashResult a');
      await close();

      // each way of closing the dialog stops the run after the pack at work
      for (const [how, shut] of [['Close', () => h.click(footer('Close'))], ['×', () => h.click('#modal .close, #modal .modal-close')], ['Escape', () => h.press('Escape')]]) {
        await open();
        await login(url, 'admin', 'dash-secret');
        await h.tick('#dashVerify', false);
        from = h.mark();
        await h.click('#dashImportBtn');
        await h.until(() => /Importing/.test(document.getElementById('dashResult').innerText));
        await shut();
        await h.modalClosed();
        await open();
        await h.eval(() => new Promise(r => setTimeout(r, 1300)));
        const n = h.since(from, /POST .*dashboard$/).length;
        h.check(how + ' stops the run', n <= 2, n + ' packs were asked');
        h.equal(how + ': the new dialog is empty', [await h.text('#dashResult'), await h.eval(() => document.getElementById('dashImportBtn').disabled)], ['', false]);
        await h.click(footer('Close'));
        await h.modalClosed();
      }
      await dash({delay: 0});
    });

    await h.test('active responses of a pack', async () => {
      const item = t => `#packArBox > *`;
      const ar = async () => { await details('jt-e2e'); await h.until(() => document.querySelectorAll('#packArBox .pack-chip').length > 0); return flat(await h.text('#packArBox')); };
      let t = await ar();
      h.check('texts are text', t.includes('Block it ' + ODD) && t.includes('Blocks ' + ODD), t);
      h.check('command that no node has', /e2e-missing/.test(t), t);
      h.check('response the pack no longer has', /gone/.test(t), t);
      const button = (label, nth) => h.click({in: '#packArBox', sel: 'button', text: label, nth: nth || 0});
      await button('Remove');
      await h.confirm(false);
      h.check('Cancel keeps the details open', /Details$/.test(await title()) && await h.count('#packArBox .pack-chip') > 0);
      await button('Remove');
      await h.confirm(true);
      await h.toast(/disabled|off|removed/i);
      await h.until(() => !!document.querySelector('#packArBox .pack-chip'));
      h.check('taken out of ossec.conf', !(await set('file', {path: 'etc/ossec.conf'})).includes('jt-e2e/gone'));

      await button('Enable');
      await h.modalOpen(/^Enable active response$/);
      h.equal('time the pack proposes', await h.value('#packArTimeout'), '600');
      await h.click(footer('Cancel'));
      await h.until(() => document.querySelectorAll('#packArBox .pack-chip').length > 0);
      await button('Enable');
      await h.modalOpen(/^Enable active response$/);
      await h.click('#modal .close, #modal .modal-close');
      await h.modalClosed();
      await ar();
      h.allowFailure(/^\/api\/packs\/jt-e2e\/active-response\/[a-z-]+$/, 400, 'POST');
      await button('Enable');
      await h.modalOpen(/^Enable active response$/);
      await h.fill('#packArTimeout', '5');
      await h.click(footer('Enable'));
      await h.toast(/60/);
      h.equal('the form stays with what was typed', await h.value('#packArTimeout'), '5');
      await h.fill('#packArTimeout', '900');
      let q = await h.clickApi(footer('Enable'), /POST .*active-response\/block-local/);
      h.equal('what is sent', [q.json.enabled, String(q.json.timeout)], [true, '900']);
      await h.toast(/It takes effect when the manager restarts/);
      await h.until(() => /Enabled/.test((document.getElementById('packArBox') || {}).innerText || ''));
      const conf = await set('file', {path: 'etc/ossec.conf'});
      h.check('in ossec.conf', /active-response jt-e2e\/block-local begin[\s\S]*<rules_id>190001<\/rules_id>[\s\S]*<timeout>900</.test(conf), conf.slice(-900));

      // it starts working with the restart
      await button('Restart node-01');
      await h.confirm(true);
      await h.modalOpen(/Restarting node-01/);
      await h.toast(/restarted successfully/);
      await h.press('Escape');
      await h.modalClosed();
      h.tolerate(/^\/api\/nodes\/node-02\/logs-info$/, 400, 'GET');   // asked again after a restart; the test has no SSH to node-02

      t = await ar();
      await button('Enable');
      await h.modalOpen(/^Enable active response$/);
      h.equal('one agent has to be named', await h.count('#packArAgent'), 1);
      await h.click(footer('Enable'));
      await h.toast(/give its agent ID/);
      await h.fill('#packArAgent', '003');
      q = await h.clickApi(footer('Enable'), /POST .*active-response\/on-one/);
      h.equal('the agent is sent', q.json.agent_id, '003');
      await h.toast(/It takes effect/);
      await h.until(() => document.querySelectorAll('#packArBox .pack-chip').length > 0);

      await h.press('Escape');
      await h.modalClosed();

      await set('peer', false);
      t = await ar();
      h.check('a node that cannot be read is named', t.includes(ODD + ' is not reachable') || t.includes('node-02'), t);
      h.allowFailure(/^\/api\/packs\/jt-e2e\/active-response\/[a-z-]+/, 409, 'POST');
      await button('Disable');
      h.check('the question', /Switch off this response on every node\?/.test(await h.confirm(true)));
      const alone = await h.confirm(false);
      h.check('the reason is text in the question', alone.includes(ODD) && /Apply it to this manager only\?/.test(alone), alone);
      h.check('Cancel keeps the details open', /Details$/.test(await title()));
      await button('Disable');
      await h.confirm(true);
      await h.confirm(true);
      await h.toast(/disabled|off/i);
      await h.until(() => !!document.querySelector('#packArBox .pack-chip'));

      // on this manager only, with the time that was typed
      await h.click({in: '#packArBox .pack-step:nth-of-type(1)', sel: 'button', text: 'Enable'}).catch(() => button('Enable'));
      await h.modalOpen(/^Enable active response$/);
      await h.fill('#packArTimeout', '1200');
      await h.click(footer('Enable'));
      await h.confirm(false);
      h.equal('Cancel keeps what was typed', [await title(), await h.value('#packArTimeout')], ['Enable active response', '1200']);
      await h.click(footer('Enable'));
      const mark = h.mark();
      await h.confirm(true);
      q = await h.api(/POST .*active-response\/block-local/, mark);
      h.equal('and it is what is sent', [q.json.enabled, q.json.timeout, q.json.local_only], [true, 1200, true]);
      await h.toast(/It takes effect/);
      await h.until(() => document.querySelectorAll('#packArBox .pack-chip').length > 0);
      await h.press('Escape');
      await h.modalClosed();
      await set('peer', true);
      await late('disabled', 'POST', '/packs/jt-e2e/active-response/block-local$', async () => { await ar(); await button('Disable'); await h.confirm(true); });

      await refuse('GET', '/packs/jt-e2e/active-response$', 500);
      await act('jt-e2e', 'Details');
      await h.until(o => (document.getElementById('packArBox') || {innerText: ''}).innerText.includes(o), ODD);
      await h.press('Escape');
      await h.modalClosed();
    });

    await h.test('removal', async () => {
      await act('jt-e2e', 'Remove');
      h.check('the question', /Remove pack "jt-e2e"\?/.test(await h.confirm(false)));
      h.equal('Cancel keeps it', (await record('jt-e2e')).version, '2.0');
      const text = await set('file', {path: 'etc/rules/zz-190000-e2e.xml'});
      await set('file', {path: 'etc/rules/zz-190000-e2e.xml', text: text + '<!-- mine -->\n'});
      await details('jt-e2e');
      h.allowFailure(/^\/api\/packs\/jt-e2e$/, 409, 'DELETE');
      await h.click(footer('Remove'));
      await h.confirm(true);
      let q = await h.confirm(false);
      h.check('files changed since then', /zz-190000-e2e\.xml/.test(q) && /Remove them anyway\?/.test(q), q);
      await refuse('DELETE', '/packs/jt-e2e$', 409, {error: 'x', modified: [ODD]});
      await act('jt-e2e', 'Remove');
      await h.confirm(true);
      q = await h.confirm(false);
      h.check('their names are text', q.includes(ODD), q);
      await act('jt-e2e', 'Remove');
      await h.confirm(true);
      const from = h.mark();
      await h.confirm(true);
      h.equal('the second request forces it', (await h.api(/DELETE \/api\/packs\/jt-e2e/, from)).json.force, true);
      await h.toast(/Removed/);
      await h.until(() => [...document.querySelectorAll('#packsBody tr')].some(r => /jt-e2e/.test(r.innerText) && /Not installed/.test(r.innerText)));
      h.equal('the rule file is gone', await set('file', {path: 'etc/rules/zz-190000-e2e.xml'}), null);
      await refuse('DELETE', '/packs/jt-docker$', 500);
      await act('jt-docker', 'Remove');
      await h.confirm(true);
      await h.toast(/<b>x/);
      h.equal('still installed', (await cells('jt-docker'))[5], 'Installed');
    });

    await h.test('the relay tab leads to its pack', async () => {
      await h.tab('relay');
      await h.click({in: '#relay-panel', sel: 'button', text: 'Open Rule Packs'});
      await h.until(() => document.getElementById('packs-panel').classList.contains('active'));
      h.check('the question', /jt-syslog-relay/.test(await installed('jt-syslog-relay')));
      h.equal('installed', (await record('jt-syslog-relay')).id, 'jt-syslog-relay');
      await h.tab('relay');
      await h.until(() => !/Open Rule Packs/.test(document.getElementById('relay-panel').innerText));
      await h.tab('packs');
    });

    await h.test('5.x packs seen from a 4.x manager', async () => {
      await h.select('#packsGen', '5');
      await h.until(() => !!document.querySelector('#packs5View table'));
      const t = flat(await h.text('#packs5View'));
      h.check('only to look at', /installing them needs a Wazuh 5\.x server/.test(t), t.slice(0, 300));
      h.equal('no 4.x controls', await h.eval(() => [...document.querySelectorAll('#packs-panel .p4only')].filter(e => e.getClientRects().length).length), 0);
      await h.click({in: '#packs5View table', sel: 'button:not([disabled])', text: 'Porting notes'});
      await settled();
      h.check('the notes', (await h.text('#modalBody .p5-notes')).length > 200);
      await close();
      await h.click('#packs-panel button[title="Refresh"]');
      await h.until(() => !!document.querySelector('#packs5View table'));
      await h.select('#packsGen', '4');
      await h.until(() => document.querySelectorAll('#packsBody tr').length > 5);
    });

    await h.test('a catalogue without packs', async () => {
      await ctl({match: '^GET /api/packs$', status: 200, body: {packs: []}});
      await h.click('#packs-panel button[title="Refresh"]');
      await h.until(() => /No packs available\./.test(document.getElementById('packsBody').innerText));
      await ctl({match: '^GET /api/packs/dashboards$', status: 200, body: {packs: []}});
      await h.click('#packsDashAllBtn');
      await h.toast(/No installed pack has a dashboard/);
      await list();
    });
  }

  async function connect(url, user, pass) {
    await h.until(() => !!document.querySelector('#p5Url'));
    await h.fill('#p5Url', url || 'https://10.0.1.20:9200');
    await h.fill('#p5User', user === undefined ? 'admin' : user);
    await h.fill('#p5Pass', pass === undefined ? 'idx-secret' : pass);
    await h.click('#packs5View .p5-conn button');
    if (url === undefined) await h.until(() => (document.querySelector('#p5ConnState') || {}).textContent !== '' && !!document.querySelector('#p5ConnState .ai-ok, #p5ConnState.ai-ok') && !!document.querySelector('#packs5View .p5-table .btn-success, #packs5View .p5-table button'));
  }

  async function v5() {
    const state = () => h.text('#p5ConnState');
    const ready = () => h.until(() => !!document.querySelector('#packs5View .p5-table tbody tr'));
    const bad = () => h.until(() => !!document.querySelector('#p5ConnState .ai-bad, #p5ConnState.ai-bad'));
    const buttons = async id => h.eval(sel => [...document.querySelectorAll(sel + ' button')].map(b => b.textContent.trim() + (b.disabled ? ' (off)' : '')), await row(id));

    await h.test('catalogue before the connection', async () => {
      await h.tab('packs');
      await ready();
      h.equal('5.x packs first', await h.value('#packsGen'), '5');
      h.check('packs with 5.x content only', !flat(await h.text('#packs5View')).includes('jt-e2e'));
      h.equal('without a connection there is only something to read', await buttons('jt-pbs'), ['Porting notes']);
      h.equal('a pack without notes', await buttons('jt-docker'), ['Porting notes (off)']);
      await act('jt-pbs', 'Porting notes');
      await settled();
      h.check('the notes', (await h.text('#modalBody .p5-notes')).length > 200);
      await close();
      await refuse('GET', '/packs5/jt-pbs/notes$', 500);
      await act('jt-pbs', 'Porting notes');
      await settled();
      h.check('refused', (await body()).includes(ODD), await body());
      await close();
      await lost('GET /api/packs5/jt-pbs/notes');
      await act('jt-pbs', 'Porting notes');
      await h.until(() => !!document.querySelector('#modalBody .alert-error'));
      await h.click('#modal .close, #modal .modal-close');
      await h.modalClosed();
      await late('porting notes', 'GET', '/packs5/jt-pbs/notes$', () => act('jt-pbs', 'Porting notes'));
    });

    await h.test('connection', async () => {
      h.allowFailure(/^\/api\/packs5\/status$/, 400, 'POST');
      h.allowFailure(/^\/api\/packs5\/(status)$/, 502, 'POST');
      const from = h.mark();
      await connect('https://10.0.1.20:9200', 'admin', '');
      await h.toast(/Enter the user name and password of an indexer administrator/);
      h.equal('nothing is sent without a password', h.since(from, /packs5\/status/).length, 0);
      const wrong = async (url, user, pass, re, what) => { await connect(url, user, pass); await bad(); h.check(what, re.test(await state()), await state()); };
      await wrong('10.0.1.20' + ODD, 'admin', 'idx-secret', /must look like https:\/\/host:9200/, 'not an address');
      h.equal('what was typed is still there', [await h.value('#p5Url'), await h.value('#p5User')], ['10.0.1.20' + ODD, 'admin']);
      await wrong('https://10.0.1.20:9200', 'admin', 'wrong', /401/, 'wrong password');
      await wrong('https://10.0.1.99:9200', 'admin', 'idx-secret', /Could not reach the indexer/, 'nobody answers there');
      await h.tick('#p5Verify', true);
      await wrong('https://10.0.1.21:9200', 'admin', 'idx-secret', /certificate could not be verified/, 'a certificate of someone else');

      await h.fill('#p5Url', 'https://10.0.1.55:9200');
      await h.fill('#p5User', 'typed');
      await h.click('#packs-panel button[title="Refresh"]');
      await ready();
      h.equal('Refresh keeps what is typed', [await h.value('#p5Url'), await h.value('#p5User')], ['https://10.0.1.55:9200', 'typed']);
      await refuse('GET', '/packs5$', 500);
      await h.click('#packs-panel button[title="Refresh"]');
      await h.until(o => document.getElementById('packs5View').innerText.includes(o), ODD);
      await lost('GET /api/packs5$');
      await h.click('#packs-panel button[title="Refresh"]');
      await h.until(o => !document.getElementById('packs5View').innerText.includes(o) && !document.querySelector('#packs5View .spinner') && document.querySelector('#packs5View').innerText, ODD);
      await h.click('#packs-panel button[title="Refresh"]');
      await ready();
      h.equal('and an error in between too', [await h.value('#p5Url'), await h.value('#p5User')], ['https://10.0.1.55:9200', 'typed']);
      await connect();
      h.equal('connected', await state(), 'Connected');
      h.equal('now packs can be installed', await buttons('jt-pbs'), ['Porting notes', 'Install']);
    });

    await h.test('install, update and remove', async () => {
      await act('jt-pbs', 'Install');
      let from = h.mark();
      h.check('the question', /5\.x content of jt-pbs \(beta\)/.test(await h.confirm(false)));
      h.equal('Cancel installs nothing', h.since(from, /POST/).length, 0);

      h.allowFailure(/^\/api\/packs5\/jt-pbs\/(install)$/, 400, 'POST');
      await set('down', {'GET /_plugins': 'cut off ' + ODD});
      await act('jt-pbs', 'Install');
      await h.confirm(true);
      await h.until(() => !!document.querySelector('#modalBody .alert-error'));
      h.check('the indexer went away: said as it is', /Could not reach the indexer/.test(await body()) && !/was installed/.test(await body()), await body());
      await close();
      await ready();
      await set('fail', {'POST /_plugins/_content_manager/decoders': 'refused ' + ODD});
      await act('jt-pbs', 'Install');
      await h.confirm(true);
      await h.until(() => !!document.querySelector('#modalBody .alert-error'));
      h.check('refused by the indexer, as text', (await body()).includes('refused ' + ODD), await body());
      await close();
      await ready();
      h.equal('not installed', await buttons('jt-pbs'), ['Porting notes', 'Install']);

      // while the indexer works, the form gets another text: the table still belongs to the connection
      await ctl({match: '^POST /api/packs5/jt-pbs/install', delay: 1});
      await act('jt-pbs', 'Install');
      await h.confirm(true);
      await h.modalOpen(/^Install - jt-pbs$/);
      h.equal('it can be closed meanwhile', await h.count('#modalFooter button'), 1);
      await h.until(() => !!document.querySelector('#modalBody .alert-success'));
      h.check('the steps', /Installed jt-pbs \(Wazuh 5\.x beta\)\./.test(await body()) && (await body()).length > 100, await body());
      await close();
      await h.until(() => /Installed/.test(document.querySelector('#packs5View .p5-table').innerText));
      const c = (await cells('jt-pbs')).join(' ');
      h.check('state in the list', /Installed/.test(c) && /Detector/.test(c) && /monitors/.test(c), c);
      const ix = await set('indexer', 1);
      h.check('what the indexer has', ix.custom >= 1 && ix.detectors === 1 && ix.monitors > 0, ix);
      h.equal('connection as before', [await state(), await h.value('#p5Url')], ['Connected', 'https://10.0.1.20:9200']);

      await act('jt-ai-agent', 'Install');
      await h.confirm(true);
      await h.until(() => !!document.querySelector('#modalBody .alert-success'));
      h.check('scripts of the manager', /manager scripts|scheduled/.test(await body()), await body());
      await close();

      await late('install', 'POST', '/packs5/jt-oxidized/install$', async () => { await act('jt-oxidized', 'Install'); await h.confirm(true); await h.modalOpen(/^Install - jt-oxidized$/); });
      await h.toast(/Installed jt-oxidized/);
      await h.until(() => [...document.querySelectorAll('#packs5View .p5-table tbody tr')].some(r => /jt-oxidized/.test(r.innerText) && /Remove/.test(r.innerText)));

      h.allowFailure(/^\/api\/packs5\/jt-oxidized\/remove$/, 502, 'POST');
      await set('down', {'GET /_plugins': 'cut off ' + ODD});
      await act('jt-oxidized', 'Remove');
      h.check('the question', /Remove the Wazuh 5\.x content of jt-oxidized/.test(await h.confirm(true)));
      h.check('the indexer went away', /Could not reach the indexer/.test(await h.toast(/indexer/)));
      await act('jt-oxidized', 'Remove');
      from = h.mark();
      await h.confirm(false);
      h.equal('Cancel removes nothing', h.since(from, /POST .*remove/).length, 0);
      await act('jt-oxidized', 'Remove');
      await h.fill('#p5Url', 'https://10.0.1.55:9200').catch(() => {});
      await h.confirm(true);
      await h.toast(/Removed jt-oxidized/);
      await h.until(sel => { const r = [...document.querySelectorAll(sel)].find(x => /jt-oxidized/.test(x.innerText)); return !!r && ![...r.querySelectorAll('button')].some(b => /Remove/.test(b.textContent)); }, table);
      h.equal('gone after the removal that was cut off, too', await buttons('jt-oxidized'), ['Porting notes', 'Install']);
    });

    await h.test('refreshed lists', async () => {
      h.check('no button without lists waiting', !(await buttons('jt-pbs')).includes('Upload lists'));
      await set('refreshed', 1);
      await h.click('#packs-panel button[title="Refresh"]');
      await h.until(() => /Upload lists/.test(document.getElementById('packs5View').innerText));
      await act('jt-pbs', 'Upload lists');
      await h.modalOpen(/^Refreshed lists/);
      await settled();
      const t = await body();
      h.check('the files', /jt-pbs-datastore-mounts/.test(t) && /Waiting/.test(t) && t.includes(ODD), t);
      await h.click(footer('Close'));
      await h.modalClosed();
      h.allowFailure(/^\/api\/packs5\/jt-pbs\/kvdbs$/, 502, 'POST');
      await act('jt-pbs', 'Upload lists');
      await settled();
      await set('down', {'GET /_plugins': 'cut off ' + ODD, 'PUT /_plugins': 'cut off ' + ODD, 'POST /_plugins': 'cut off ' + ODD});
      await h.click(footer('Upload'));
      await h.until(() => /Could not reach the indexer/.test(document.getElementById('modalBody').innerText + [...document.querySelectorAll('.toast')].map(x => x.innerText).join()));
      await set('down', {});
      await ctl({clear: 1});
      if (await h.count('#modal.show')) { await h.press('Escape'); await h.modalClosed(); }
      await late('refreshed lists', 'GET', '/packs5/jt-pbs/kvdbs$', () => act('jt-pbs', 'Upload lists'));
      await act('jt-pbs', 'Upload lists');
      await settled();
      await h.click(footer('Upload'));
      await h.until(() => /Uploaded 1 list\(s\) of jt-pbs\./.test(document.getElementById('modalBody').innerText));
      await h.press('Escape');
      await h.modalClosed();
      h.check('in the indexer', (await set('indexer', 1)).kvdbs.some(k => k && k['/mnt/a'] === 'x'));
      await h.until(() => !/Upload lists/.test(document.getElementById('packs5View').innerText));
    });

    await h.test('4.x packs seen from a 5.x server', async () => {
      h.allowFailure(/^\/api\/packs$/, 501);
      await h.select('#packsGen', '4');
      await h.until(() => document.querySelectorAll('#packsBody tr').length > 5 || /Not available on Wazuh 5/.test(document.getElementById('packsBody').innerText));
      h.check('their list or the reason why not', (await h.text('#packsBody')).length > 20);
      await h.click('#packs-panel button[title="Refresh"]');
      if (await h.count('#packsFilter')) {     // on a screen without packs they have nothing to do, and break nothing
        await h.fill('#packsFilter', 'jt-pbs');
        await h.select('#packsStateFilter', 'installed');
        await h.fill('#packsFilter', '');
        await h.select('#packsStateFilter', '');
        h.allowFailure(/^\/api\/packs\/dashboards$/, 501);
        await h.click('#packsDashAllBtn');
        await h.toast(/Not available on Wazuh 5/);
        h.check('the reason is still there, and nothing to update', /Not available on Wazuh 5/.test(await h.text('#packsBody')) && !(await h.count('#packsUpdateAllBtn')), await h.text('#packsBody'));
      }
      await h.select('#packsGen', '5');
      await ready();
      h.equal('still connected', await state(), 'Connected');
    });
  }
};
