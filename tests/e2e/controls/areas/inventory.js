/* The Inventory tab: search one category of the inventory across the agents.
 *
 * mock_ext/inventory.py serves the same inventory as a 4.x manager (/syscollector) and as the 5.x indexer,
 * so nearly every check holds for both. GET /__inventory?... makes a step fail.
 */
const {wait} = require('../harness.js');

const ODD = `<b>x</b>'"&`;

module.exports = async function (h) {
  const five = h.major === 5;
  const ACTIVE = five ? 10 : 9;     // the mock lists its manager among the agents; on 4.x the search leaves it out
  const allowed = new Set();
  const allow = (path, status) => { if (!allowed.has(path + status)) { allowed.add(path + status); h.allowFailure(path, status, 'GET'); } };
  const board = o => h.eval(u => fetch('/__inventory?' + u, {cache: 'no-store'}).then(r => r.json()), new URLSearchParams(o).toString());
  const queries = async () => (await board({get: 1})).queries;
  const SEARCH = /GET \/api\/inventory\/search/;
  const button = {in: '#inventory-panel .toolbar', text: 'Search', sel: 'button'};
  const clearToasts = () => h.eval(() => document.querySelectorAll('.toast').forEach(t => t.remove()));
  const table = () => h.eval(() => [...document.querySelectorAll('#invBody tr')].map(r => [...r.cells].map(c => c.innerText.trim())));
  const heads = () => h.eval(() => [...document.querySelectorAll('#invHead th')].map(t => t.textContent.trim()));
  const status = () => h.text('#invStatus');
  const warn = () => h.text('#invWarn');
  const cross = async () => { await h.click('.modal-close'); await h.modalClosed(); };
  const last = async () => { await h.until(() => window.__e2e.downloads.every(d => d.text !== null)); const d = await h.downloads(); return d[d.length - 1]; };
  const settled = async () => { const gone = () => h.until(() => !document.querySelector('#invBody .spinner')); await gone().catch(gone); };
  const params = q => Object.fromEntries(new URL('http://x' + q.path).searchParams);
  /** Types the text, presses Search, waits for the table; answers the question an empty text raises. */
  const search = async (type, text, scope) => {
    if (type && await h.value('#invType') !== type) await h.select('#invType', type);
    if (scope && await h.value('#invScope') !== scope) await h.select('#invScope', scope);
    await h.fill('#invQuery', text);
    const from = h.mark();
    await h.click(button);
    if (!text.trim()) await h.confirm(true);
    const q = await h.api(SEARCH, from);
    await settled();
    return q;
  };

  const hooks = [];
  await h.page.setRequestInterception(true);
  h.page.on('request', r => {
    const url = r.url().startsWith(h.base) ? r.url().slice(h.base.length) : r.url();
    const k = hooks.find(x => x.re.test(r.method() + ' ' + url));
    if (!k) return r.continue().catch(() => {});      // the page may be closing
    if (k.act === 'hold') { k.held.push(r); return undefined; }
    return r.abort();
  });
  const hook = (re, act) => { const k = {re, act, held: []}; hooks.push(k); return k; };
  const unhook = async k => { hooks.splice(hooks.indexOf(k), 1); for (const r of k.held) await r.continue(); };
  const held = async k => { for (let i = 0; i < 100 && !k.held.length; i++) await wait(50); if (!k.held.length) throw new Error('nothing held for ' + k.re); };

  const test = (name, fn) => h.test(name, async () => {
    while (hooks.length) await unhook(hooks[0]);
    await board({reset: 1});
    await clearToasts();
    await h.eval(() => { if (document.querySelector('#modal.show')) closeModal(); });
    if (!await h.eval(() => document.getElementById('inventory-panel').classList.contains('active'))) await h.tab('inventory');
    await fn();
  });

  await h.login();

  await test('the first look', async () => {
    h.check('what to do', /Pick a category and search/.test(await h.text('#invBody')));
    h.equal('the categories', await h.eval(() => [...document.querySelectorAll('#invType option')].map(o => o.value)),
      ['packages', 'ports', 'processes', 'services', 'users', 'hotfixes', 'netiface', 'os', 'browser_extensions']);
    await h.click({in: '#inventory-panel .toolbar', text: 'CSV'});
    await h.toast(/Nothing to export/);
    h.equal('no file', (await h.downloads()).length, 0);
  });

  /* ---- every category: headings, a text search, the cells ---- */

  const CASES = [
    ['packages', 'OpenSSL', ['Name', 'Version', 'Architecture', 'Vendor', 'Package format'],
      [['001', 'web-01', 'openssl', '3.0.13-0ubuntu3.4', 'amd64', 'Ubuntu Developers', 'deb'], ['002', 'db-01', 'openssl', '3.0.11-1~deb12u2', 'amd64', 'Debian OpenSSL Team', 'deb'],
        ['004', 'dc-01', 'OpenSSL', '3.0.15', 'x86_64', 'The OpenSSL Project', 'win']]],
    ['ports', 'nginx', ['Local port', 'Protocol', 'Local address', 'State', 'Process', 'PID'], [['001', 'web-01', '443', 'tcp', '192.0.2.11', 'listening', 'nginx', '3306']]],
    ['processes', 'mariadb', ['Process', 'PID', 'Parent PID', 'State', 'Command line'], [['002', 'db-01', 'mariadbd', '392', '1', 'S', '/usr/sbin/mariadbd']]],
    ['services', 'spool', ['Name', 'State', 'Start type', 'Description'], [['004', 'dc-01', 'Spooler', 'RUNNING', 'AUTO_START', 'Print, "queue" second line']]],
    ['users', 'nologin', ['User name', 'User ID', 'Home directory', 'Shell'], [['001', 'web-01', 'www-data', '33', '/var/www', '/usr/sbin/nologin']]],
    ['hotfixes', 'KB5000001', ['Hotfix'], [['004', 'dc-01', 'KB5000001'], ['005', 'file-01', 'KB5000001']]],
    ['netiface', 'ens', ['Name', 'MAC address', 'State', 'MTU', 'Type'], [['002', 'db-01', 'ens18', '02:00:00:00:00:02', 'up', '9000', 'ethernet']]],
    ['os', 'windows server', ['Operating system', 'OS version', 'Architecture', 'Host name'],
      [['004', 'dc-01', 'Microsoft Windows Server 2022', '10.0.20348', 'x86_64', 'dc-01'], ['005', 'file-01', 'Microsoft Windows Server 2019', '10.0.17763', 'x86_64', 'file-01']]],
    ['browser_extensions', 'blocker', ['Name', 'Browser', 'Version', 'Enabled'], [['008', 'laptop-07', 'Ad blocker', 'chrome', '1.10', five ? 'true' : '1']]],
  ];
  for (const [type, text, columns, rows] of CASES) {
    await test('category ' + type, async () => {
      if (type !== 'packages') {
        await h.select('#invType', type);
        await h.until(() => /Press Search/.test(document.getElementById('invBody').innerText));
        if (type === 'processes' && !five) columns[0] = 'Name';
        h.equal('the headings follow at once', await heads(), ['ID', 'Agent', ...columns]);
        h.equal('and the old status is gone', [await status(), await warn()], ['', '']);
      }
      const q = await search(type, text);
      h.equal('asked', params(q), {type, q: text, agents: 'active'});
      const got = (await table()).map(r => r.map(c => c.replace(/\s+/g, ' ')));
      h.equal('rows', got.sort((a, b) => a[0].localeCompare(b[0])), rows);
      h.equal('headings', await heads(), ['ID', 'Agent', ...columns]);
      h.equal('status', await status(), `${rows.length} results from ${rows.length} of ${ACTIVE} agents`);
      h.equal('no warning', await warn(), '');
      await h.click({in: '#inventory-panel .toolbar', text: 'CSV'});
      const d = await last();
      h.equal('the CSV is named after the category', d.name, `inventory_${type}.csv`);
      h.check('its header and rows', /^agent_id,agent_name,/.test(d.text) && d.text.includes(`"${rows[0][0]}","${rows[0][1]}"`), d.text.slice(0, 200));
      if (type === 'services') h.check('quotes, commas and line breaks survive', d.text.includes('"Print, ""queue""\nsecond line"'), d.text);
    });
  }

  await test('what the search matches', async () => {
    await search('ports', '3306');
    h.equal('a number means the port, not a part of one or a pid', (await table()).map(r => r[0] + ':' + r[2]), ['002:3306']);
    await search('processes', '443');
    h.equal('or the pid and the parent pid', (await table()).map(r => r[2]), ['nginx', 'worker']);
    await search('ports', '192.0.2.12');
    h.equal('an address', (await table()).map(r => r[2]).sort(), ['22', '3306']);
    await search('packages', '*');
    h.check('a star is only a star', /Nothing in the inventory matched/.test(await h.text('#invBody')), await h.text('#invBody'));
    h.equal('status', await status(), `0 results from 0 of ${ACTIVE} agents`);
    h.equal('the message spans the table', await h.eval(() => document.querySelector('#invBody td').colSpan), 7);
    const q = await search('packages', ODD);
    h.equal('odd text goes out as it is', params(q).q, ODD);
    h.equal('and comes back as text', (await table()).map(r => r[2]), ['postfix ' + ODD]);
    allow(/^\/api\/inventory\/search.*x{129}/, 400);
    await search('packages', 'x'.repeat(129));
    h.equal('too long', await h.text('#invBody'), 'Search text is too long');
    await search('packages', '  nginx  ');
    h.equal('spaces around are ignored', (await table()).length, 1);
  });

  await test('Enter searches', async () => {
    await h.select('#invType', 'packages');
    await h.fill('#invQuery', 'nginx', {keys: true});
    const from = h.mark();
    await h.press('Enter', '#invQuery');
    h.equal('asked', params(await h.api(SEARCH, from)).q, 'nginx');
    await settled();
    h.equal('one row', (await table()).length, 1);
  });

  await test('a search without text asks first', async () => {
    await h.fill('#invQuery', '');
    const from = h.mark();
    await h.click(button);
    h.check('the question', /No search text/.test(await h.confirm(false)));
    await h.click(button); await h.modalOpen(/^Confirm$/); await cross();
    await wait(200);
    h.equal('Cancel and the cross ask nothing', h.since(from, SEARCH).length, 0);
    await search('packages', '');
    h.equal('everything', (await table()).length, 5);
  });

  await test('which agents are asked', async () => {
    let q = await search('packages', 'openssl', 'all');
    h.equal('all', params(q).agents, 'all');
    h.equal('also the disconnected one', (await table()).map(r => r[0]).sort(), ['001', '002', '004', '007']);
    h.equal('status', await status(), `4 results from 4 of ${ACTIVE + 2} agents`);
    await h.eval(() => { selectedAgents.clear(); });
    await h.select('#invScope', 'selected');
    const from = h.mark();
    await h.click(button);
    await h.toast(/No agents selected on the Agents tab/);
    h.equal('nothing asked', h.since(from, SEARCH).length, 0);
    await h.tab('agents');
    await h.until(() => document.querySelectorAll('#agentsBody tr').length > 5);
    await h.tick('#agentsBody input[value="002"]', true);
    await h.tick('#agentsBody input[value="006"]', true);
    await h.tab('inventory');
    q = await search('packages', 'openssl', 'selected');
    h.equal('the selected ones', params(q).agents, '002,006');
    h.equal('rows', (await table()).map(r => r[0]), ['002']);
    h.equal('status', await status(), '1 results from 1 of 2 agents');
    await h.tab('agents');
    await h.until(() => document.querySelectorAll('#agentsBody tr').length > 5);
    await h.click('#btnClearSelection');
    await h.tab('inventory');
    await h.select('#invScope', 'active');
  });

  await test('the headings sort the table', async () => {
    await search('browser_extensions', '');
    const head = text => h.click({in: '#invHead', sel: 'th', text});
    const col = n => h.column('#invBody', n);
    await head('Version');
    h.equal('versions as versions', await col(4), ['1.9', '1.10']);
    await head('Version');
    h.equal('and down', await col(4), ['1.10', '1.9']);
    await search('ports', '', 'all');
    for (const [n, name] of [[0, 'ID'], [1, 'Agent'], [2, 'Local port'], [3, 'Protocol'], [4, 'Local address'], [5, 'State'], [6, 'Process'], [7, 'PID']]) {
      await head(name);
      const mark = await h.eval(i => document.querySelectorAll('#invHead th')[i].className, n);
      h.check(name + ' is marked', /asc|desc/.test(mark), mark);
      if (n === 2 || n === 7) { const c = (await col(n)).map(Number); const s = [...c].sort((a, b) => a - b); h.check(name + ' as numbers', JSON.stringify(c) === JSON.stringify(s) || JSON.stringify(c) === JSON.stringify(s.reverse()), c); }
    }
    await h.select('#invScope', 'active');
  });

  /* A long table is drawn in parts; sorting still covers every row. */
  const parts = async () => {
    const rows = () => h.count('#invBody tr[data-noi18n]');
    const ends = () => h.eval(() => { const r = [...document.querySelectorAll('#invBody tr[data-noi18n]')]; return [r[0], r[r.length - 1]].map(x => x.cells[2].textContent); });
    const n0 = await rows();
    h.check('a part is drawn', n0 >= 300 && n0 < 1500 && /^\d+ of 5000 rows are drawn/.test(await h.text('#invBody tr.jt-more')), n0);
    await h.eval(() => document.querySelector('#invBody tr.jt-more').scrollIntoView());
    await h.until(n => document.querySelectorAll('#invBody tr[data-noi18n]').length > n, n0);
    const by = i => h.eval(k => document.querySelectorAll('#invHead th')[k].click(), i);
    const all = await h.eval(() => inventoryRows.map(r => invCell(r, inventoryColumns[0])).sort());
    await by(2);
    h.equal('ascending, over all rows', (await ends())[0], all[0]);
    await by(2);
    h.equal('descending, over all rows', (await ends())[0], all[all.length - 1]);
    for (let i = 0; i < 60 && await h.count('#invBody tr.jt-more'); i++) {
      const n = await rows();
      await h.eval(() => { const m = document.querySelector('#invBody tr.jt-more'); if (m) m.scrollIntoView(); });
      await h.until(k => document.querySelectorAll('#invBody tr[data-noi18n]').length > k || !document.querySelector('#invBody tr.jt-more'), n);
    }
    h.equal('scrolling draws all of them', await rows(), 5000);
    h.equal('in order', await ends(), [all[all.length - 1], all[0]]);
    h.equal('nothing more to draw', await h.count('#invBody tr.jt-more'), 0);
    await by(0);
    h.check('sorting starts with a part again', await rows() < 1500);
    await h.eval(() => { delete jtSortState[jtSortKey(document.getElementById('invTable'))]; });
  };

  await test('incomplete results are called incomplete', async () => {
    await board({many: 700});
    if (!five) {
      await search('packages', 'pkg-0001', 'active');
      h.equal('a few matches are complete', await warn(), '');
      await h.tab('agents');
      await h.until(() => document.querySelectorAll('#agentsBody tr').length > 5);
      await h.tick('#agentsBody input[value="001"]', true);
      await h.tab('inventory');
      await search('packages', 'pkg', 'selected');
      h.equal('500 of one agent', await status(), '500 results from 1 of 1 agents');
      h.check('and it says that there are more', /1 agents have more results than the 500 read from each/.test(await warn()), await warn());
      await h.eval(() => { selectedAgents.clear(); updateSelectedUI(); });
      await search('packages', 'pkg', 'all');
      h.equal('5,000 rows', (await status()).split(' ')[0], '5000');
      h.check('it says so', /Only the first 5000 results are shown/.test(await warn()), await warn());
      await parts();
      await board({reset: 1});
      await board({agents: 350});
      await search('os', 'extra', 'active');
      h.equal('300 agents at most', await status(), '291 results from 291 of 300 agents');
      h.check('and it says how many there are', /stopped after 300 of 359 agents/.test(await warn()), await warn());
      await h.eval(() => { selectedAgents.clear(); selectedAgents.add('440'); });
      await search('os', 'extra', 'selected');
      h.equal('a selected agent far down the list is asked', await status(), '1 results from 1 of 1 agents');
      await h.eval(() => { selectedAgents.clear(); });
    } else {
      await search('packages', 'pkg', 'all');
      h.equal('5,000 rows', (await status()).split(' ')[0], '5000');
      h.check('it says so', /Only the first 5000 results are shown/.test(await warn()), await warn());
      await parts();
    }
    await h.select('#invScope', 'active');
  });

  await test('when something fails', async () => {
    await search('packages', 'openssl');
    h.equal('rows first', (await table()).length, 3);
    if (five) {
      allow(/^\/api\/inventory\/search/, 502);
      await board({refuse: ODD});
      await search('packages', 'openssl');
      h.equal('the reason, as text', await h.text('#invBody'), 'Indexer: ' + ODD);
      await board({refuse: ''});
    } else {
      await board({fail: '002:' + ODD});
      await search('packages', 'openssl');
      h.equal('the others still answer', (await table()).map(r => r[0]).sort(), ['001', '004']);
      h.check('and the missing one is counted', /1 agents returned no data/.test(await warn()), await warn());
      await board({fail: ''});
      allow(/^\/api\/inventory\/search.*agents=bad/, 400);
    }
    await search('packages', 'openssl');
    const d = hook(SEARCH, 'drop');
    await h.fill('#invQuery', 'openssl');
    await h.click(button);
    await h.until(() => /Backend Service Unavailable/.test(document.getElementById('invBody').innerText));
    await unhook(d);
    await clearToasts();
    const n = (await h.downloads()).length;
    await h.click({in: '#inventory-panel .toolbar', text: 'CSV'});
    await h.toast(/Nothing to export/);
    h.equal('the rows of the search before are not exported', (await h.downloads()).length, n);
    if (!five) await h.eval(() => fetch('/api/inventory/search?agents=bad'));
  });

  await test('an answer that comes too late', async () => {
    const k = hook(/GET \/api\/inventory\/search\?type=packages/, 'hold');
    await h.select('#invType', 'packages');
    await h.fill('#invQuery', 'openssl');
    await h.click(button); await held(k);
    h.check('it says what it does', /Querying agents/.test(await h.text('#invBody')));
    await h.select('#invType', 'users');
    await unhook(k); await wait(500);
    h.check('does not fill the next category', /Press Search/.test(await h.text('#invBody')), await h.text('#invBody'));
    h.equal('nor its headings', (await heads())[2], 'User name');
    const k2 = hook(/GET \/api\/inventory\/search.*q=www-data/, 'hold');
    await h.fill('#invQuery', 'www-data');
    await h.click(button); await held(k2);
    await search('users', 'root');
    await unhook(k2); await wait(500);
    h.equal('nor replaces a newer search', (await table()).map(r => r[2]), ['root', 'root']);
  });

  /* ---- 5.x without the connection to its indexer ---- */

  if (five) await test('without a connection to the indexer', async () => {
    await board({conn: 'off'});
    allow(/^\/api\/inventory\/search/, 501);
    await search('packages', 'openssl');
    h.check('it says what is needed', /Set up the read-only indexer connection .*indexer-ai\.json/.test(await h.text('#invBody')), await h.text('#invBody'));
    h.equal('nothing was asked', await queries(), []);
    await h.goto('/?again=1#inventory');
    await h.until(() => document.querySelectorAll('#agentsBody tr').length > 1);
    await wait(500);
    h.equal('after loading the page the tab is not offered', await h.count('.tab[data-tab="inventory"]'), 0);
    h.check('and another tab is open', !await h.eval(() => document.getElementById('inventory-panel').classList.contains('active')));
    await board({conn: 'on'});
    await h.goto('/');
    await h.until(() => document.querySelectorAll('#agentsBody tr').length > 1);
    h.equal('with a connection it is', await h.count('.tab[data-tab="inventory"]'), 1);
  });

  for (const lang of ['zh-TW', 'ja', 'en']) {
    await test('language ' + lang, async () => {
      await h.click('#langToggle');
      const at = ['en', 'zh-TW', 'ja'].indexOf(lang);
      const label = await h.eval(i => [...document.querySelectorAll('.jtwz-lang-menu:not(.jtwz-theme-menu) button')].map(b => b.textContent)[i], at);
      await h.click({in: '.jtwz-lang-menu:not(.jtwz-theme-menu)', sel: 'button', text: label.replace(/\s+/g, ' ').trim()});
      await h.until(l => localStorage.getItem('jtwz_lang') === l, lang);
      await wait(300);
      await h.click('.tab[data-tab="inventory"]');
      if (five) await board({conn: 'off'});
      const press = async () => { await h.click('#inventory-panel button.btn-primary'); await wait(100); if (await h.eval(() => document.getElementById('modal').classList.contains('show'))) await h.click('#modalFooter button:last-child'); await wait(200); await settled(); };
      const english = async (what, sel) => { const t = await h.eval(s => [...document.querySelectorAll(s)].map(e => e.innerText).join(' | '), sel); if (lang !== 'en') h.check(what + ': no English left', !/\b(Name|User|Home|results|agents|Search|Only|stopped|Nothing|Press|Wazuh 5\.x keeps|have more)\b/.test(t), t); };
      await h.select('#invType', 'users');
      await wait(300);
      await english('category', '#invBody, #invHead, #inventory-panel button');
      await h.fill('#invQuery', 'root');
      if (five) {
        allow(/^\/api\/inventory\/search/, 501);
        await press(); await english('no connection', '#invBody');
        await board({conn: 'on'});
      }
      await press(); await english('found', '#invHead, #invStatus');
      await h.fill('#invQuery', 'zzz'); await press(); await english('nothing', '#invBody');
      await h.select('#invType', 'packages');
      await board({many: 700});
      await h.fill('#invQuery', ''); await press(); await english('notes', '#invWarn');
      h.check('a note is there', (await warn()).length > 5);
    });
  }
  await h.page.setRequestInterception(false);
};
