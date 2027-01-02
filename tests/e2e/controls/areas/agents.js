/* The Agents tab: the list with its search, filters, columns, sorting, pages and exports, the bulk actions with
 * their dialogs, the details of an agent, registration, and the enrollment tokens of Wazuh 5.x.
 *
 * mock_ext/agents.py answers the way a real manager does and has a switchboard, POST /__agents.
 */
const {wait} = require('../harness.js');

const ODD = `<b>x</b>'"&`;

module.exports = async function (h) {
  const five = h.major === 5;
  const allowed = new Set();
  const allow = (path, status, method) => {
    const key = [path, status, method].join(' ');
    if (!allowed.has(key)) { allowed.add(key); h.allowFailure(path, status, method); }
  };
  const board = o => h.eval(b => fetch('/__agents', {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(b)}).then(r => r.json()), o);
  const calls = async () => (await board({calls: true})).calls;
  const sent = async (method, ep) => (await calls()).filter(c => c[0] === method && c[1] === ep);
  const answers = o => board({set: {answers: o}});
  const REFUSED = {title: 'Permission Denied', detail: 'Permission denied: ' + ODD, error: 4000};

  const foot = text => ({in: '#modalFooter', text});
  const body = () => h.text('#modalBody');
  const title = () => h.text('#modalTitle');
  const clean = () => h.eval(() => document.querySelectorAll('.toast').forEach(t => t.remove()));
  const cross = async () => { await clean(); await h.click('.modal-close'); await h.modalClosed(); };
  const open = () => h.eval(() => document.getElementById('modal').classList.contains('show'));

  const HEAD = ['id', 'name', 'ip', 'status', 'os', 'version', 'group', 'node_name', 'synced', 'queue_size'];
  const col = name => h.column('#agentsBody', HEAD.indexOf(name) + 2);
  const ids = () => col('id');
  const loaded = () => h.until(() => {
    const b = document.getElementById('agentsBody');
    return !b.querySelector('.spinner') && b.rows.length > 0 && b.rows[0].cells.length > 5;
  });
  const REFRESH = '#agents-panel button[onclick="refreshAgents()"]';
  const refresh = async () => { await h.clickApi(REFRESH, /GET \/api\/agents$/); await loaded(); };
  const box = id => `#agentsBody input[value="${id}"]`;
  const pick = async (...list) => { for (const id of list) await h.click(box(id)); };
  const selected = () => h.eval(() => [...selectedAgents].sort());
  const barShown = () => h.eval(() => document.getElementById('actionBar').classList.contains('visible'));
  const dry = on => h.eval(v => document.getElementById('dryRunMode').checked === v, on).then(same => same || h.click('.toggle-switch-box:has(#dryRunMode) .toggle-slider'));

  /* Requests the page sends can be held back, dropped or answered here. */
  const hooks = [];
  await h.login();
  await h.page.setRequestInterception(true);
  h.page.on('request', r => {
    const url = r.url().startsWith(h.base) ? r.url().slice(h.base.length) : r.url();
    const k = hooks.find(x => x.re.test(r.method() + ' ' + url));
    if (!k) return r.continue().catch(() => {});      // the page may be closing
    if (k.act === 'hold') { k.held.push(r); return undefined; }
    if (k.act === 'drop') return r.abort();
    return r.respond({status: k.status || 200, contentType: k.type || 'application/json', body: k.type ? k.act : JSON.stringify(k.act)});
  });
  const hook = (re, act, more) => { const k = Object.assign({re, act, held: []}, more); hooks.push(k); return k; };
  const unhook = async k => { hooks.splice(hooks.indexOf(k), 1); for (const r of k.held) await r.continue(); };
  const held = async k => { for (let i = 0; i < 100 && !k.held.length; i++) await wait(50); if (!k.held.length) throw new Error('nothing held for ' + k.re); };

  /* Every test starts with the same twelve agents, nothing selected, filtered or open. */
  const test = (name, fn, state) => h.test(name, async () => {
    while (hooks.length) await unhook(hooks[0]);
    await board(Object.assign({reset: true}, state));
    await clean();
    await h.eval(() => {
      if (document.querySelector('#modal.show')) closeModal();
      clearSelection();
      document.getElementById('dryRunMode').checked = false;
      document.getElementById('agentSearch').value = '';
      document.querySelectorAll('#agents-panel .toolbar .multi-select:not(#columnsFilterWrap) input').forEach(c => { c.checked = false; });
      onFilterChange();
      sortColumn = 'id'; sortDirection = 'asc';
      if (showQueueDB) { document.getElementById('toggleQueueDB').checked = false; toggleQueueDB(); }
      queueSizes = {};
    });
    if (!await h.eval(() => document.getElementById('agents-panel').classList.contains('active'))) await h.tab('agents');
    await refresh();
    await board({calls: true});
    await fn();
  });

  /* ---- the list ---- */

  await test('the list and its buttons', async () => {
    h.equal('ids', await ids(), ['000', '001', '002', '003', '004', '005', '006', '007', '008', '009', '010', '011']);
    const row = await h.eval(() => [...document.querySelectorAll('#agentsBody tr')[7].cells].slice(2, 11).map(c => c.innerText.trim().replace(/\s+/g, ' ')));
    h.equal('one row', row, ['007', 'build-01', '10.0.10.15', 'disconnected', 'Rocky Linux 9', 'v4.14.6', 'default', ...(five ? ['-', '-'] : ['node-01', 'synced'])]);
    h.equal('the figures in the header', await h.eval(() => ['totalAgents', 'activeAgents', 'disconnectedAgents', 'pendingAgents'].map(i => document.getElementById(i).innerText.trim())), ['12', '10', '2', '0']);
    h.equal('the range below', await h.text('#paginationInfo'), 'Showing 1 - 12 of 12');
    h.check('no action bar without a selection', !await barShown());
    await pick('001');
    const bar = await h.eval(() => [...document.querySelectorAll('#actionBar button')].filter(b => b.getClientRects().length).map(b => b.innerText.trim()));
    h.equal('the actions of this version', bar, ['Exit Selection', 'Add to Group', 'Remove from Group', 'Move to Node', 'Restart',
      ...(five ? ['Reload', 'Vulnerability scan', 'Upgrade'] : ['Reconnect', 'Upgrade', 'Active Response']), 'Clean Queue DB', 'Delete']);
    h.equal('Enrollment tokens is for 5.x', await h.count('#agents-panel button[data-needs="enrollment_tokens"]'), five ? 1 : 0);
    h.equal('Upgrade progress is for 4.x', await h.count('#btnUpgradeProgress'), five ? 0 : 1);
  });

  await test('agents that never connected and names with markup', async () => {
    const rows = await h.eval(() => [...document.querySelectorAll('#agentsBody tr')].slice(-2).map(r => [...r.cells].slice(2, 11).map(c => c.innerText.trim().replace(/\s+/g, ' '))));
    h.equal('a new agent', rows[0], ['100', 'new-box', 'any', 'never_connected', '-', '-', '-', ...(five ? ['-', '-'] : ['unknown', 'not synced'])]);
    h.equal('markup is text', rows[1], ['101', 'lab-' + ODD, '10.0.10.9', 'pending', ODD + ' 1', 'v4.15.0', 'web ' + ODD, ...(five ? ['-', '-'] : ['gone-' + ODD, 'not synced'])]);
    h.equal('no element came out of a name', await h.count('#agentsBody b'), 0);
    if (!five) {
      h.equal('only the node that is gone is struck out', await h.eval(() => [...document.querySelectorAll('#agentsBody [style*="line-through"]')].map(e => e.innerText)), ['gone-' + ODD]);
      h.check('older and newer than the manager', await h.eval(() => /^Older than manager/.test(document.querySelector('#agentsBody tr:nth-child(7) td:nth-child(8) span').title) && /^Newer than manager/.test(document.querySelector('#agentsBody tr:last-child td:nth-child(8) span').title)));
    }
    h.equal('pending is counted', await h.text('#pendingAgents'), '1');
    await h.click('.stat-item.pending');
    h.equal('and found by its figure', await ids(), ['101']);
  }, {odd: true});

  await test('search', async () => {
    const search = async (text, want, opts) => { await h.fill('#agentSearch', text, opts); h.equal('search ' + text, await ids(), want); };
    await search('MAIL', ['003'], {keys: true});
    await search('10.0.20.', ['004', '005']);
    await search('alpine', ['006']);
    await search('disconnected', ['007', '010']);
    await search('v4.13', ['010']);
    await search('windows', ['004', '005', '010']);
    await search('011', ['011']);
    if (!five) await search('node-02', ['004', '005', '008', '010']);
    await h.fill('#agentSearch', ODD);
    h.equal('nothing found', [await h.count('#agentsBody tr'), await h.text('#paginationInfo')], [0, 'No results']);
    await search('', await h.eval(() => agents.map(a => a.id)));
  });

  await test('filters', async () => {
    const menu = f => `#${f}Dropdown`, button = f => `#${f}Wrap .multi-select-btn`;
    const item = (f, text) => ({in: menu(f), sel: '.multi-select-item-text', text});
    const badge = f => h.eval(s => (document.querySelector(s + ' .filter-badge') || {textContent: ''}).textContent, button(f));
    const run = async (f, name, first, want1, second, want2) => {
      await h.click(button(f));
      h.equal(name + ': its list is open', await h.count('.multi-select-dropdown.show'), 1);
      await h.click(item(f, first));
      h.equal(`${name} ${first}`, await ids(), want1);
      if (second) {
        await h.click({in: menu(f), sel: `input[value="${second}"]`});
        h.equal(`${name} ${first} or ${second}`, await ids(), want2);
        h.equal(name + ': how many are chosen', await badge(f), '2');
        await h.click({in: menu(f), sel: `input[value="${second}"]`});
        h.equal(name + ': one taken back', await ids(), want1);
      }
      await h.click({in: menu(f), sel: '.multi-select-clear'});
      h.equal(name + ': cleared', [(await ids()).length, await badge(f)], [12, '']);
      await h.click(button(f));
      h.equal(name + ': closed', await h.count('.multi-select-dropdown.show'), 0);
    };
    await run('statusFilter', 'Status', 'Disconnected', ['007', '010'], 'active', ['000', '001', '002', '003', '004', '005', '006', '007', '008', '009', '010', '011']);
    await run('groupFilter', 'Group', 'mail', ['003'], 'db', ['002', '003']);
    await run('osFilter', 'OS', 'Debian 12', ['002', '011'], 'macOS 15.3', ['002', '008', '011']);
    await run('versionFilter', 'Version', 'v4.13.0', ['010'], 'v4.14.6', ['006', '007', '010']);
    if (!five) {
      await run('nodeFilter', 'Node', 'node-02', ['004', '005', '008', '010']);
      await run('syncFilter', 'Sync', 'synced', ['000', '001', '002', '003', '004', '005', '006', '007', '008', '009', '010', '011']);
    } else {
      h.equal('5.x does not say the node or the sync state: no filters for them', [await h.count('#nodeFilterWrap'), await h.count('#syncFilterWrap')], [0, 0]);
    }
    h.equal('versions from high to low', await h.eval(() => [...document.querySelectorAll('#versionFilterDropdown input')].map(c => c.value)), ['v4.14.8', 'v4.14.6', 'v4.13.0']);
    // two filters and the search together, kept by a refresh
    await h.click(button('statusFilter'));
    await h.click(item('statusFilter', 'Active'));
    await h.click(button('groupFilter'));
    h.equal('opening one closes the other', await h.eval(() => [...document.querySelectorAll('.multi-select-dropdown.show')].map(e => e.id)), ['groupFilterDropdown']);
    await h.click(item('groupFilter', 'windows'));
    h.equal('status and group', await ids(), ['004', '005']);
    await h.fill('#agentSearch', 'dc');
    h.equal('status, group and search', await ids(), ['004']);
    await refresh();
    h.equal('kept by a refresh', [await ids(), await badge('statusFilter'), await badge('groupFilter')], [['004'], '1', '1']);
    await h.click('#groupFilterWrap .multi-select-btn');
    await h.click('#paginationInfo');
    h.equal('a click elsewhere closes the list', await h.count('.multi-select-dropdown.show'), 0);
  });

  await test('an agent without a group, and states only some agents have', async () => {
    const choose = async (f, value) => { await h.click(`#${f}Wrap .multi-select-btn`); await h.click({in: `#${f}Dropdown`, sel: `input[value="${value}"]`}); };
    await choose('groupFilter', '(no group)');
    h.equal('no group', await ids(), ['000', '100']);
    await h.click({in: '#groupFilterDropdown', sel: '.multi-select-item-text', text: ODD});
    h.equal('or a group with markup', await ids(), ['000', '100', '101']);
    await h.click({in: '#groupFilterDropdown', sel: '.multi-select-clear'});
    await choose('statusFilter', 'never_connected');
    h.equal('never connected', await ids(), ['100']);
    await h.click({in: '#statusFilterDropdown', sel: 'input[value="pending"]'});
    h.equal('or pending', await ids(), ['100', '101']);
  }, {odd: true});

  await test('columns', async () => {
    const shown = () => h.eval(() => [...document.querySelectorAll('#agentsTable th[data-col]')].filter(t => t.getClientRects().length).map(t => t.dataset.col));
    const cells = () => h.eval(() => [...document.querySelector('#agentsBody tr').cells].filter(c => c.getClientRects().length).length);
    const all = HEAD.slice(0, five ? 7 : 9);
    h.equal('all at first', await shown(), all);
    await h.click('#columnsFilterWrap button');
    h.equal('the columns to choose from', await h.count('#columnsFilterDropdown .multi-select-item'), all.length);
    const labels = {id: 'ID', name: 'Name', ip: 'IP', status: 'Status', os: 'OS', version: 'Version', group: 'Group', node_name: 'Node', synced: 'Sync'};
    for (const c of all) {
      await h.click({in: '#columnsFilterDropdown', sel: '.multi-select-item-text', text: labels[c]});
      h.equal(c + ' hidden by its name', [await shown(), await cells()], [all.filter(x => x !== c), all.length + 1]);
      await h.click(`#columnsFilterDropdown input[data-col="${c}"]`);
      h.equal(c + ' back by its box', [await shown(), await cells()], [all, all.length + 2]);
    }
    await h.click('#columnsFilterDropdown input[data-col="ip"]');
    await h.goto('/');
    await loaded();
    h.equal('remembered', [await shown(), await cells()], [all.filter(x => x !== 'ip'), all.length + 1]);
    await h.click('#columnsFilterWrap button');
    h.equal('the box says so', await h.value('#columnsFilterDropdown input[data-col="ip"]'), false);
    await h.click('#columnsFilterDropdown input[data-col="ip"]');
    await h.click('#columnsFilterWrap button');
    h.equal('the list is closed by its button', await h.count('.multi-select-dropdown.show'), 0);
  });

  await test('sorting', async () => {
    const th = c => h.click(`#agentsTable th[data-sort="${c}"]`);
    const mark = c => h.eval(s => document.querySelector(`#agentsTable th[data-sort="${s}"]`).className.match(/\b(asc|desc)\b/)?.[0] || '', c);
    await th('name');
    h.equal('by name', [(await col('name')).slice(0, 3), await mark('name')], [['backup-01', 'build-01', 'db-01'], 'asc']);
    await th('name');
    h.equal('and back', [(await col('name'))[0], await mark('name')], ['web-01', 'desc']);
    await th('ip');
    h.equal('addresses by number', await col('ip'), ['10.0.0.1', '10.0.10.9', '10.0.10.11', '10.0.10.12', '10.0.10.13', '10.0.10.14', '10.0.10.15', '10.0.10.16', '10.0.20.10', '10.0.20.11', '10.0.30.24', '10.0.30.31', '127.0.0.1', 'any']);
    h.equal('the mark moved', [await mark('name'), await mark('ip')], ['', 'asc']);
    await th('ip');
    h.equal('addresses the other way', (await col('ip')).slice(0, 2), ['any', '127.0.0.1']);
    await th('version');
    h.equal('versions by number', await col('version'), ['-', 'v4.13.0', 'v4.14.6', 'v4.14.6', ...Array(9).fill('v4.14.8'), 'v4.15.0']);
    await th('version');
    h.equal('versions the other way', (await col('version')).slice(0, 2), ['v4.15.0', 'v4.14.8']);
    for (const c of ['status', 'os', 'group', ...(five ? [] : ['node_name', 'synced'])]) {
      const text = async () => (await col(c)).map(s => (s === '-' ? '' : s.replace(/\s+/g, c === 'group' ? ',' : ' ')).toLowerCase());
      await th(c);
      const up = await text();
      h.check(c + ' upwards', up.every((v, i) => !i || up[i - 1] <= v), up);
      await th(c);
      const down = await text();
      h.check(c + ' downwards', down.every((v, i) => !i || down[i - 1] >= v), down);
    }
    await th('id');
    h.equal('by id', (await ids())[0], '000');
    await th('id');
    h.equal('by id, the other way', (await ids())[0], '101');
    // the mark of another table is its own business
    await h.tab('groups');
    await h.click('#groupsTable th[data-sort="count"]');
    await h.tab('agents');
    await loaded();
    await th('os');
    h.equal('the mark in the Groups table stays', await h.eval(() => document.querySelector('#groupsTable th[data-sort="count"]').classList.contains('asc')), true);
  }, {odd: true});

  await test('pages', async () => {
    const at = async () => [await h.text('#paginationInfo'), await h.value('#pageInput'), await h.text('#totalPages'), (await ids())[0]];
    const enabled = () => h.eval(() => ['btnFirstPage', 'btnPrevPage', 'btnNextPage', 'btnLastPage'].map(i => !document.getElementById(i).disabled));
    h.equal('the first page', [await at(), await enabled()], [['Showing 1 - 100 of 262', '1', '3', '000'], [false, false, true, true]]);
    await h.click('#btnNextPage');
    h.equal('Next', [await at(), await enabled()], [['Showing 101 - 200 of 262', '2', '3', '1088'], [true, true, true, true]]);
    await h.click('#btnLastPage');
    h.equal('the last', [await at(), await enabled()], [['Showing 201 - 262 of 262', '3', '3', '1188'], [true, true, false, false]]);
    await h.click('#btnPrevPage');
    h.equal('Prev', (await at())[1], '2');
    await h.click('#btnFirstPage');
    h.equal('the first', (await at())[1], '1');
    for (const [typed, want] of [['3', '3'], ['0', '1'], ['99', '3'], ['-4', '1'], ['', '1'], ['2', '2']]) {
      await h.fill('#pageInput', typed, {keys: true});
      await h.press('Tab');
      h.equal('page ' + (typed || 'empty'), (await at())[1], want);
    }
    for (const [size, info, pages] of [['50', 'Showing 1 - 50 of 262', '6'], ['500', 'Showing 1 - 262 of 262', '1'], ['1000', 'Showing 1 - 262 of 262', '1'], ['5000', 'Showing 1 - 262 of 262', '1'], ['100', 'Showing 1 - 100 of 262', '3']]) {
      await h.select('#pageSizeSelect', size);
      h.equal(size + ' per page', (await at()).slice(0, 3), [info, '1', pages]);
    }
    await h.click('#btnLastPage');
    await h.fill('#agentSearch', 'bulk-000');
    h.equal('a search starts at the first page', (await at()).slice(0, 3), ['Showing 1 - 10 of 10', '1', '1']);
  }, {many: 250});

  await test('selection', async () => {
    const head = () => h.eval(() => { const s = document.getElementById('selectAll'); return s.indeterminate ? 'some' : s.checked; });
    const count = () => h.text('#selectedCount');
    await pick('1000', '003');
    h.equal('two', [await selected(), await count(), await head(), await barShown()], [['003', '1000'], 'Selected: 2', 'some', true]);
    h.check('the action bar leaves the table head free', await h.eval(() => document.getElementById('actionBar').getBoundingClientRect().bottom <= document.querySelector('#agentsTable thead').getBoundingClientRect().top));
    await pick('003');
    h.equal('one again', await selected(), ['1000']);
    await h.click('#selectAll');
    h.equal('all of this page', [await count(), await head()], ['Selected: 100', true]);
    await h.click('#btnNextPage');
    h.equal('the next page is not ticked', [await count(), await head(), await h.count('#agentsBody input:checked')], ['Selected: 100', false, 0]);
    await pick('1100');
    await h.click('#btnPrevPage');
    h.equal('the first page still is', [await count(), await head()], ['Selected: 101', true]);
    await h.click('#selectAll');
    h.equal('this page off, the other stays', [await selected(), await head()], [['1100'], false]);
    await h.fill('#agentSearch', 'mail');
    await h.click('#selectAll');
    h.equal('only what the search shows', await selected(), ['003', '1100']);
    await h.fill('#agentSearch', '');
    await refresh();
    h.equal('a refresh keeps it', [await selected(), await h.value(box('003'))], [['003', '1100'], true]);
    await h.click('#btnClearSelection');
    h.equal('Exit Selection', [await selected(), await barShown(), await h.count('#agentsBody input:checked'), await head()], [[], false, 0, false]);
    await pick('011');
    await h.eval(() => fetch('/api/agents', {method: 'DELETE', headers: {'Content-Type': 'application/json'}, body: '{"agent_ids":["011"]}'}));
    await refresh();
    h.equal('an agent that is gone is not selected any more', [await selected(), await barShown()], [[], false]);
  }, {many: 250});

  await test('the figures in the header and the distribution bar', async () => {
    await h.click('.stat-item.disconnected');
    h.equal('Disconnected', await ids(), ['007', '010']);
    await h.click('.stat-item.active');
    h.equal('Active', (await ids()).length, 10);
    await h.fill('#agentSearch', 'web');
    await h.click('.stat-item[title="Show all agents"]');
    h.equal('Total', [(await ids()).length, await h.value('#agentSearch')], [12, '']);
    // from another tab: it is a change of tab like any other
    await h.tab('groups');
    await h.click('.stat-item.disconnected');
    h.equal('from the Groups tab', [await h.eval(() => document.querySelector('.tab.active').dataset.tab), await h.eval(() => location.hash)], ['agents', '#agents']);
    await loaded();
    h.equal('with the filter', await ids(), ['007', '010']);
    await h.page.goBack();
    await h.until(() => document.getElementById('groups-panel').classList.contains('active'));
    await h.tab('agents');
    await loaded();
    h.check('Back goes to the tab before', true);

    const seg = text => ({in: '#distributionChart', sel: '.distribution-segment', text});
    const names = () => h.eval(() => [...document.querySelectorAll('.distribution-segment')].map(s => s.innerText.trim()));
    h.equal('by status', await names(), ['active (10)', 'disconnected (2)']);
    await h.click(seg('active (10)'));
    h.equal('a click filters', (await ids()).length, 10);
    await h.select('#distributionType', 'os');
    await h.click(seg('Windows Server (2)'));
    h.equal('by OS: both releases', await ids(), ['004', '005']);
    await h.select('#distributionType', 'version');
    await h.click(seg('v4.14.6 (2)'));
    h.equal('by version', await ids(), ['006', '007']);
    await h.select('#distributionType', 'group');
    h.check('each group is counted', (await names()).includes('windows (3)') && (await names()).includes('(no group) (1)'), await names());
    await h.click(seg('mail (1)'));
    h.equal('by group', await ids(), ['003']);
    await h.click(seg('(no group) (1)'));
    h.equal('by no group', await ids(), ['000']);
    if (five) {
      h.equal('5.x: not by node or sync', await h.eval(() => [...document.getElementById('distributionType').options].filter(o => o.style.display !== 'none').map(o => o.value)), ['status', 'os', 'version', 'group']);
      await h.page.click('#distributionType');
      await h.until(() => !!document.querySelector('.jt-select-panel'));
      h.equal('nor in the list that opens', await h.eval(() => [...document.querySelectorAll('.jt-select-panel .jt-select-option')].map(o => o.innerText.trim())), ['Status', 'OS', 'Version', 'Group']);
      await h.page.keyboard.press('Escape');
    } else {
      await h.select('#distributionType', 'node');
      h.equal('by node', await names(), ['node-01 (8)', 'node-02 (4)']);
      await h.click(seg('node-02 (4)'));
      h.equal('the agents of it', (await ids()).length, 4);
      await h.select('#distributionType', 'sync');
      await h.click(seg('synced (12)'));
      h.equal('by sync', (await ids()).length, 12);
    }
    await h.select('#distributionType', 'status');
  });

  await test('exports', async () => {
    const get = async kind => {
      await h.click('.export-dropdown > button');
      h.equal('the menu', await h.eval(() => [...document.querySelectorAll('#exportMenu.show .export-item')].map(e => e.innerText)), ['CSV', 'TSV', 'JSON']);
      await h.click({in: '#exportMenu', sel: '.export-item', text: kind});
      const note = await h.toast(/Exported|No data/);
      h.equal('the menu closed', await h.count('#exportMenu.show'), 0);
      const d = await h.downloads();
      return [d[d.length - 1], note, d.length];
    };
    const header = ['ID', 'Name', 'IP', 'Status', 'OS', 'Version', 'Group', ...(five ? [] : ['Node', 'Sync'])];
    let [d, note] = await get('CSV');
    let lines = d.text.split('\n');
    h.equal('CSV', [d.name, note, lines.length, lines[0], lines[2]], ['agents.csv', 'Exported 14 agents to agents.csv', 15, header.join(','), '001,web-01,10.0.10.11,active,Ubuntu 24.04,v4.14.8,"default,web"' + (five ? '' : ',node-01,synced')]);
    h.check('quotes are doubled', lines[14].includes(`"lab-<b>x</b>'""&"`), lines[14]);
    [d, note] = await get('TSV');
    lines = d.text.split('\n').map(l => l.split('\t'));
    h.equal('TSV', [d.name, lines[0], lines[14][1], lines[2][6]], ['agents.tsv', header, 'lab-' + ODD, 'default,web']);
    await h.fill('#agentSearch', 'lab-');
    [d, note] = await get('JSON');
    h.equal('JSON of what is filtered', [d.name, note, JSON.parse(d.text).map(a => [a.ID, a.Name])], ['agents.json', 'Exported 1 agents to agents.json', [['101', 'lab-' + ODD]]]);
    await h.fill('#agentSearch', 'nothing like this');
    const before = (await h.downloads()).length;
    const [, none, after] = await get('CSV');
    h.equal('nothing to export', [none, after], ['No data to export', before]);
    await h.click('.export-dropdown > button');
    await h.click('#paginationInfo');
    h.equal('a click elsewhere closes the menu', await h.count('#exportMenu.show'), 0);
  }, {odd: true});

  await test('when the list cannot be loaded', async () => {
    allow(/^\/api\/agents$/, 500, 'GET');
    await answers({'GET /agents': REFUSED});
    await h.click(REFRESH);
    h.check('the reason, as text', (await h.toast(/Failed to load agents/)).includes('Permission denied: ' + ODD));
    h.check('also in the table', (await h.text('#agentsBody')).includes('Permission denied: ' + ODD), await h.text('#agentsBody'));
    await answers({});
    const k = hook(/GET \/api\//, 'drop');      // everything: another answer would say the connection is back
    await h.click(REFRESH);
    await h.until(() => !!document.querySelector('#agentsBody .connection-error'));
    h.equal('Connection Lost', await h.text('.api-status'), 'Connection Lost');
    await unhook(k);
    await h.click('#agentsBody .retry-btn');
    await loaded();
    h.equal('Retry', [(await ids()).length, await h.text('.api-status')], [12, 'API Connected']);
    await h.toast(/Connection restored/);
    h.pageErrors = h.pageErrors.filter(e => !/^when the list cannot be loaded: refreshAgents error/.test(e));   // it writes the lost connection to the console
    const broken = hook(/GET \/api\/agents$/, '<html>', {type: 'text/html'});
    await h.click(REFRESH);
    await h.toast(/could not be read/);
    h.check('an answer that is no JSON', /could not be read/.test(await h.text('#agentsBody')), await h.text('#agentsBody'));
    await unhook(broken);
    h.pageErrors = h.pageErrors.filter(e => !/^when the list cannot be loaded: refreshAgents error/.test(e));
    await refresh();
  });

  await test('the figures follow by themselves', async () => {
    await board({change: {'001': {status: 'disconnected'}, '002': {status: 'pending'}}});
    const from = h.mark();
    await h.api(/GET \/api\/stats\/summary/, from, 13000);
    await h.until(() => document.getElementById('disconnectedAgents').innerText.trim() === '3');
    h.equal('in the header', await h.eval(() => ['totalAgents', 'activeAgents', 'disconnectedAgents', 'pendingAgents'].map(i => document.getElementById(i).innerText.trim())), ['12', '8', '3', '1']);
    h.equal('the table waits for a refresh', (await col('status'))[1], 'active');
    await refresh();
    h.equal('then it has it too', (await col('status')).slice(1, 3), ['disconnected', 'pending']);
  });

  await test('a notice can be closed', async () => {
    await h.fill('#agentSearch', 'nothing like this');
    await h.click('.export-dropdown > button');
    await h.click({in: '#exportMenu', sel: '.export-item', text: 'CSV'});
    await h.until(() => { const n = document.querySelector('.toast'); return !!n && n.getAnimations().every(x => x.playState === 'finished'); });   // it slides in
    await h.click('.toast .toast-close');
    h.equal('gone', await h.count('.toast'), 0);
  });

  /* ---- Queue DB ---- */

  const queueSwitch = on => h.eval(v => document.getElementById('toggleQueueDB').checked === v, on).then(same => same || h.click('.toggle-switch-box:has(#toggleQueueDB) .toggle-slider'));

  await test('the Queue DB column', async () => {
    h.equal('off at first', await h.count('#agentsTable th[data-sort="queue_size"]'), 0);
    await queueSwitch(true);
    h.equal('the worker cannot be read without SSH', await h.toast(/could not be read/), 'Queue DB could not be read on: node-02');
    await h.until(() => /2\.0 KB/.test(document.getElementById('agentsBody').innerText));
    const cells = async () => (await col('queue_size')).map(s => s.replace(/\s+/g, ' '));
    let q = await cells();
    h.equal('the sizes', [q[1], q[2], q[3]], ['2.0 KB node-01', '-', '3.0 KB node-01']);
    h.equal('agents of the other node', [q[4], q[8]], five ? ['-', '-'] : ['SSH required', 'SSH required']);
    if (!five) {
      await h.click({in: '#agentsBody', text: 'SSH required'});
      await h.modalOpen(/SSH/);
      h.check('how to set it up, for that node', /node-02/.test(await body()) && /10\.0\.1\.11/.test(await body()), (await body()).slice(0, 200));
      for (const [n, want] of [[0, 'ssh-keygen'], [1, 'ssh-copy-id -i /root/.ssh/wazuh_cluster_key.pub root@10.0.1.11'], [2, '"hostname"'], [3, 'node-02:\n      host: 10.0.1.11']]) {
        await h.click({in: '#modalBody', sel: 'button', nth: n});
        await h.toast(/Copied/);
        h.check('copies step ' + (n + 1), (await h.copied()).includes(want), await h.copied());
      }
      await cross();
    }
    await queueSwitch(false);
    h.equal('off again', await h.count('#agentsBody .queue-db-cell'), 0);
    await board({set: {ssh: true}});
    await refresh();
    await queueSwitch(true);
    h.equal('both nodes', await h.toast(/loaded/), 'Queue DB loaded from all nodes: node-01, node-02');
    await h.until(() => /2\.0 MB/.test(document.getElementById('agentsBody').innerText));
    q = await cells();
    h.equal('an agent on two nodes', [q[1], q[3], q[4]], ['2.0 KB node-01', '3.0 KB node-01 100.0 B node-02', '2.0 MB node-02']);
    await h.click('#agentsTable th[data-sort="queue_size"]');
    await h.click('#agentsTable th[data-sort="queue_size"]');
    h.equal('the largest first', (await ids()).slice(0, 3), ['004', '003', '001']);
    await h.click('#agentsTable th[data-sort="id"]');
    // the list was loaded again while the column was off: the sizes must not be gone
    await queueSwitch(false);
    await refresh();
    await queueSwitch(true);
    await h.until(() => /2\.0 MB/.test(document.getElementById('agentsBody').innerText));
    h.equal('off, refreshed, on', (await cells())[1], '2.0 KB node-01');
    await clean();
    await refresh();
    h.check('a refresh reads them again', /Queue DB loaded/.test(await h.toast(/Queue DB/)));
    await h.click('#agentsBody tr:nth-child(4) button');
    await h.until(() => /Queue DB Size/.test(document.getElementById('modalBody').innerText));
    h.check('the details have both', /3\.0 KB \(on node-01\)\s*100\.0 B \(on node-02\)/.test(await body()), await body());
    await cross();
    allow(/^\/api\/agents\/queue-size/, 500, 'GET');
    await board({set: {ssh: false}});
    const k = hook(/GET \/api\/agents\/queue-size/, {error: 'disk ' + ODD, queue_sizes: {}}, {status: 500});
    await refresh();
    h.equal('a failure is said', await h.toast(/Error/), 'Error: disk ' + ODD);
    await unhook(k);
  });

  await test('Clean Queue DB', async () => {
    await board({set: {ssh: true}});
    await queueSwitch(true);
    await h.toast(/loaded/);
    await pick('003', '004', '002');
    await h.click('#btnCleanQueueDB');
    const q = await h.confirm(false);
    h.check('the question names agents and files', /Clean Queue DB for 3 agent/.test(q) && /restart the agents/.test(q) && /003 \(mail-01\) - 3\.0 KB on node-01, 100\.0 B on node-02/.test(q) && /002 \(db-01\) - unknown size/.test(q), q);
    h.equal('Cancel: nothing happened', [(await calls()).length, (await board({files: true})).files], [0, {'node-01': ['001.db', '003.db'], 'node-02': ['003.db', '004.db']}]);

    await dry(true);
    await h.click('#btnCleanQueueDB');
    await h.confirm();
    await h.modalOpen(/^Clean Queue DB Results$/);
    let text = await body();
    h.check('Dry Run', /\[DRY-RUN\] Would clean/.test(text) && /3 file\(s\) would be deleted/.test(text) && /Would delete/.test(text) && /No DB file found/.test(text), text);
    h.equal('Dry Run changed nothing', [(await calls()).length, (await board({files: true})).files['node-01'].length, await selected()], [0, 2, ['002', '003', '004']]);
    await cross();
    await dry(false);

    await h.click('#btnCleanQueueDB');
    const r = await h.clickApi(foot('Confirm'), /POST \/api\/agents\/queue-db\/clean/);
    h.equal('what is sent', [r.json.agent_ids.sort(), ['002', '003', '004'].map(i => r.json.agent_nodes[i]), r.json.dry_run], [['002', '003', '004'], [[], ['node-01', 'node-02'], ['node-02']], false]);
    await h.modalOpen(/^Clean Queue DB Results$/);
    text = await body();
    h.check('the result', /Cleaned Queue DB for 3 agent\(s\) \(3 file\(s\) deleted, 0 error\(s\)\)/.test(text) && /Agent restart: 3 agent\(s\) restarted/.test(text), text);
    h.equal('the files are gone', (await board({files: true})).files, {'node-01': ['001.db'], 'node-02': []});
    h.equal('the agents were restarted', (await sent('PUT', '/agents/restart')).map(c => c[2].agents_list.split(',').sort()), [['002', '003', '004']]);
    await cross();
    h.equal('nothing is selected any more', await selected(), []);
    await h.until(() => !/2\.0 MB/.test(document.getElementById('agentsBody').innerText));
  });

  await test('Clean Queue DB with failures', async () => {
    allow(/queue-db\/clean/, 500, 'POST');
    await board({set: {ssh: true}});
    await queueSwitch(true);
    await h.toast(/loaded/);
    const run = async () => { await h.click('#btnCleanQueueDB'); await h.confirm(); await h.modalOpen(/^Clean Queue DB Results$/); const t = await body(); await cross(); return t; };
    await pick('004', '007');
    await board({ssh_fail: 'ssh: no route ' + ODD});
    let t = await run();
    h.check('the reason of the node, as text', t.includes('Error: ssh: no route ' + ODD) && /1 error\(s\)/.test(t), t);
    h.check('and of the agent that did not restart', /1 agent\(s\) restarted, 1 failed/.test(t) && /Agent 007: Cannot send request, agent is not active/.test(t), t);
    await board({ssh_fail: ''});
    await pick('001');
    await answers({'PUT /agents/restart': REFUSED});
    t = await run();
    h.check('the restart was refused', t.includes('Agent restart failed: Permission denied: ' + ODD) && !/0 agent\(s\) restarted/.test(t), t);
    await pick('002');
    await answers({'PUT /agents/restart': {$raise: 'no answer'}});
    t = await run();
    h.check('the restart got no answer', /Agent restart failed: no answer/.test(t), t);
    await pick('002');
    const k = hook(/queue-db\/clean/, {error: 'broken ' + ODD}, {status: 500});
    await h.click('#btnCleanQueueDB');
    await h.confirm();
    h.equal('a refusal of the server', [await h.toast(/broken/), await open(), await selected()], ['broken ' + ODD, false, ['002']]);
    await unhook(k);
  });

  /* ---- the details of one agent ---- */

  const details = async id => {
    await h.click(`#agentsBody tr:has(input[value="${id}"]) button`);
    await h.modalOpen(/^Agent Details$/);
    await h.until(() => !document.querySelector('#modalBody .spinner'));
  };

  await test('details', async () => {
    await details('001');
    const text = await body();
    h.check('name, address, groups, OS', /web-01/.test(text) && /10\.0\.10\.11/.test(text) && /default, web/.test(text) && /Ubuntu 24\.04/.test(text) && /x86_64/.test(text), text);
    h.check('dates', /2026\/1\/14/.test(text), text);
    h.equal('buttons', await h.eval(() => [...document.querySelectorAll('#modalFooter button')].map(b => b.innerText.trim())), [...(five ? [] : ['Running Config']), 'Agent Key', 'Close']);
    await h.click(foot('Close'));
    await h.modalClosed();
    await details('100');
    h.check('an agent that never connected', /new-box/.test(await body()) && /never_connected/.test(await body()) && !/undefined|null|NaN/.test(await body()), await body());
    await h.press('Escape');
    await h.modalClosed();
    await details('101');
    h.check('markup is text', (await body()).includes('lab-' + ODD) && (await body()).includes('web, ' + ODD) && await h.count('#modalBody b') === 0, await body());
    await cross();
  }, {odd: true});

  await test('details that cannot be loaded', async () => {
    allow(/^\/api\/agents\/0\d\d$/, 500, 'GET');
    allow(/^\/api\/agents\/0\d\d$/, 404, 'GET');
    await answers({'GET /agents': REFUSED});
    await details('001');
    h.equal('the reason, as text', await body(), 'Permission denied: ' + ODD);
    await cross();
    await answers({'GET /agents': {data: {affected_items: [], failed_items: []}, error: 0}});
    await details('001');
    h.equal('an agent that is gone', await body(), 'Agent not found');
    await cross();
    const k = hook(/GET \/api\/agents\/002$/, 'drop');
    await details('002');
    h.equal('no connection', await body(), 'Error: Backend Service Unavailable');
    await cross();
    await unhook(k);
    await answers({});
    await refresh();
  });

  await test('the agent key', async () => {
    allow(/\/key$/, 404, 'GET');
    await details('001');
    await h.click(foot('Agent Key'));
    await h.modalOpen(/^Agent Key - 001$/);
    h.equal('the key', await h.value('#agentKeyText'), 'REDACTED-DEMO-KEY');
    h.equal('it cannot be edited', await h.eval(() => document.getElementById('agentKeyText').readOnly), true);
    await h.fill('#agentKeyText', 'REDACTED-DEMO-KEY');
    await h.click(foot('Copy'));
    await h.toast(/Copied/);
    h.equal('copied', await h.copied(), 'REDACTED-DEMO-KEY');
    await h.click(foot('Close'));
    await h.modalClosed();
    await answers({'GET /agents/002/key': REFUSED});
    await details('002');
    await h.click(foot('Agent Key'));
    h.equal('a refusal', [await h.toast(/denied/), await title()], ['Permission denied: ' + ODD, 'Agent Details']);
    const k = hook(/\/002\/key$/, 'hold');
    await h.click(foot('Agent Key'));
    await held(k);
    await cross();
    await answers({});
    await unhook(k);
    await wait(400);
    h.check('a key that comes after the dialog was closed is not shown', !await open());
  });

  await test('the configuration an agent runs with', async () => {
    if (five) {
      allow(/runtime-config/, 501, 'GET');
      const r = await h.eval(() => fetch('/api/agents/001/runtime-config').then(async x => [x.status, (await x.json()).error]));
      h.check('5.x has none, and the server says so', r[0] === 501 && /Not available on Wazuh 5\.0\.0/.test(r[1]), r);
      return;
    }
    allow(/runtime-config/, 400, 'GET');
    await details('001');
    await h.click(foot('Running Config'));
    await h.modalOpen(/^Running Config - Agent 001$/);
    await h.until(() => /"client"/.test(document.getElementById('modalBody').innerText));
    h.check('markup is text', (await body()).includes('<b>x</b>'), await body());
    const from = h.mark();
    for (const v of ['agent|buffer', 'syscheck|syscheck', 'rootcheck|rootcheck', 'logcollector|localfile', 'wmodules|wmodules', 'agent|client']) {
      await h.select('#agentConfigSection', v);
      const [c, s] = v.split('|');
      const q = await h.api(new RegExp(`runtime-config\\?component=${c}&configuration=${s}`), from);
      await h.until(w => new RegExp('"' + w + '"').test(document.getElementById('modalBody').innerText), s);
      h.equal(v, [q.status, await h.value('#agentConfigSection')], [200, v]);
    }
    await h.select('#agentConfigSection', 'agent|labels');
    await h.until(() => /not configured on the agent/.test(document.getElementById('modalBody').innerText));
    await h.click(foot('Close'));
    await h.modalClosed();
    await details('007');
    await h.click(foot('Running Config'));
    await h.until(() => !!document.querySelector('#agentRuntimeBody .alert-error'));
    h.check('an agent that is not active: the reason, not its number', /Action only available for active agents/.test(await body()) && !/1740/.test(await body()), await body());
    await cross();
  });

  await test('a late answer does not write into another dialog', async () => {
    const k = hook(/GET \/api\/agents\/001$/, 'hold');
    await h.click('#agentsBody tr:nth-child(2) button');
    await held(k);
    await cross();
    await h.click('#agents-panel button[onclick="showRegisterAgentsModal()"]');
    await unhook(k);
    await wait(500);
    h.equal('Register Agents is still there', [await title(), await h.count('#registerNames')], ['Register Agents', 1]);
    await cross();
    if (!five) return;
    const t = hook(/GET \/api\/enrollment-tokens/, 'hold');
    await h.click('#agents-panel button[onclick="showEnrollmentTokens()"]');
    await held(t);
    await cross();
    await h.click('#agents-panel button[onclick="showRegisterAgentsModal()"]');
    await unhook(t);
    await wait(500);
    h.equal('nor do the tokens', [await title(), await h.count('#registerNames')], ['Register Agents', 1]);
    await cross();
  });

  /* ---- actions on the selection ---- */

  /* Restart, Reconnect, Reload: one question, one request. `call` is what must reach the Wazuh API. */
  const simple = async (button, route, call, question, done) => {
    await pick('001', '002');
    await h.click(button);
    h.equal('the question', await h.confirm(false), question);
    await h.click(button);
    await h.modalOpen(/^Confirm$/);
    await cross();
    h.equal('Cancel and the cross do nothing', [(await calls()).length, await selected()], [0, ['001', '002']]);
    await dry(true);
    await h.click(button);
    await h.modalOpen(/^Confirm$/);
    let q = await h.clickApi(foot('Confirm'), route);
    h.equal('Dry Run', [q.json.dry_run, /^\[DRY-RUN\] Would/.test(await h.toast(/DRY-RUN/)), (await calls()).length, await selected()], [true, true, 0, ['001', '002']]);
    await dry(false);
    await h.click(button);
    await h.modalOpen(/^Confirm$/);
    q = await h.clickApi(foot('Confirm'), route);
    h.equal('what is sent', q.json, {agent_ids: ['001', '002'], dry_run: false});
    const ok = await h.toast(/./);
    h.check('done', done.test(ok), ok);
    h.equal('the call', (await sent(...call)).map(c => c[2]), [{agents_list: '001,002'}]);
    await h.eval(() => clearSelection());
    await pick('001', '007');
    await h.click(button);
    await h.confirm();
    const note = await h.eval(() => new Promise(r => { const t = setInterval(() => { const e = document.querySelector('.toast'); if (e) { clearInterval(t); r([e.className, e.innerText.trim()]); } }, 50); }));
    h.check('one failed: a warning with the reason', /warning/.test(note[0]) && /1\/2.*007: Cannot send request, agent is not active/.test(note[1]), note);
    h.equal('what failed stays selected', await selected(), ['007']);
    await clean();
    await answers({[call.join(' ')]: REFUSED});
    await h.click(button);
    await h.confirm();
    const bad = await h.toast(/./);
    h.check('refused', bad.includes('Permission denied: ' + ODD) && !/success/i.test(bad), bad);
    await answers({[call.join(' ')]: {$raise: 'no answer'}});
    await h.click(button);
    await h.confirm();
    h.check('no answer', /no answer/.test(await h.toast(/./)));
    const k = hook(route, 'drop');
    await h.click(button);
    await h.confirm();
    h.equal('no connection', await h.toast(/./), 'Backend Service Unavailable');
    await unhook(k);
    await answers({});
    await refresh();
  };

  await test('Restart', async () => {
    allow(/^\/api\/agents\/restart/, 400, 'POST');
    allow(/^\/api\/agents\/restart/, 500, 'POST');
    await simple('#btnRestart', /POST \/api\/agents\/restart/, ['PUT', '/agents/restart'], 'Restart 2 agent(s)?', /^Restarted 2\/2 agents$/);
  });

  if (!five) await test('Reconnect', async () => {
    allow(/^\/api\/agents\/reconnect/, 400, 'POST');
    allow(/^\/api\/agents\/reconnect/, 500, 'POST');
    await simple('#btnReconnect', /POST \/api\/agents\/reconnect/, ['PUT', '/agents/reconnect'], 'Reconnect 2 agent(s)?', /^Reconnected 2\/2 agents$/);
  });

  if (five) await test('Reload', async () => {
    allow(/^\/api\/agents\/reload/, 400, 'POST');
    allow(/^\/api\/agents\/reload/, 500, 'POST');
    await simple('#btnReload5', /POST \/api\/agents\/reload/, ['PUT', '/agents/reload'], 'Reload 2 agent(s)? They re-read their configuration without restarting.', /^Reloaded 2\/2 agents$/);
  });

  if (five) await test('Vulnerability scan', async () => {
    allow(/scan-vulnerability/, 400, 'POST');
    await pick('001');
    await dry(true);
    await h.click('#btnScan5');
    h.check('Dry Run', /^\[DRY-RUN\] Would scan 1 agent/.test(await h.toast(/./)));
    h.equal('nothing sent', (await calls()).length, 0);
    await dry(false);
    const q = await h.clickApi('#btnScan5', /POST \/api\/agents\/scan-vulnerability/);
    h.equal('sent', [q.status, (await sent('PUT', '/agents/scan/vulnerability')).map(c => c[2])], [200, [{agents_list: '001'}]]);
    h.equal('done', [await h.toast(/./), await selected()], ['Scan requested for 1/1 agents', []]);
    await pick('001', '007');
    await h.click('#btnScan5');
    h.equal('one failed', [await h.toast(/./), await selected()], ['Scan requested for 1/2 agents. Errors: 007: Cannot send request, agent is not active', ['007']]);
    await answers({'PUT /agents/scan/vulnerability': REFUSED});
    await h.click('#btnScan5');
    h.equal('refused', await h.toast(/./), 'Scan request failed: Permission denied: ' + ODD);
  });

  await test('Delete asks twice', async () => {
    allow(/^\/api\/agents$/, 400, 'DELETE');
    await pick('010', '011');
    await h.click('#btnDelete');
    h.check('the first question', /DELETE 2 agent\(s\)\? This cannot be undone!/.test(await h.confirm(false)));
    await h.click('#btnDelete');
    await h.confirm();
    await h.until(() => /FINAL CONFIRMATION/.test(document.getElementById('modalBody').innerText));
    h.check('the second question', /permanently delete 2 agent/.test(await h.confirm(false)));
    h.equal('Cancel at either does nothing', [(await calls()).length, await selected()], [0, ['010', '011']]);
    const twice = async () => {
      await h.click('#btnDelete');
      await h.confirm();
      await h.until(() => /FINAL CONFIRMATION/.test(document.getElementById('modalBody').innerText));
      return h.clickApi(foot('Confirm'), /DELETE \/api\/agents$/);
    };
    await dry(true);
    await twice();
    h.equal('Dry Run', [await h.toast(/./), (await calls()).length, (await ids()).length], ['[DRY-RUN] Would delete 2 agents', 0, 12]);
    await dry(false);
    await answers({'DELETE /agents': REFUSED});
    await twice();
    h.equal('refused', [await h.toast(/./), await selected()], ['Delete failed: Permission denied: ' + ODD, ['010', '011']]);
    await answers({'DELETE /agents': {data: {affected_items: ['010'], failed_items: [{error: {code: 1731, message: 'Agent is not eligible'}, id: ['011']}]}, error: 2}});
    await twice();
    h.equal('one failed', [await h.toast(/./), await selected()], ['Deleted 1/2 agents. Errors: 011: Agent is not eligible', ['011']]);
    await answers({});
    await loaded();
    const q = await twice();
    h.equal('what is sent', q.json, {agent_ids: ['011'], dry_run: false});
    h.equal('done', await h.toast(/./), 'Deleted 1/1 agents');
    await loaded();
    h.check('it left the list', !(await ids()).includes('011') && !await barShown(), await ids());
  });

  await test('Add to Group', async () => {
    allow(/^\/api\/groups\/\w+\/agents/, 400, 'POST');
    await pick('001', '006');
    await h.click('#btnAddToGroup');
    await h.modalOpen(/^Add Agents to Group$/);
    h.equal('the groups', await h.eval(() => [...document.getElementById('targetGroup').options].map(o => o.value)), ['db', 'default', 'mail', 'web', 'windows']);
    h.check('how many', /Will add 2 agent\(s\)/.test(await body()) && !/Dry Run/.test(await body()));
    await h.click(foot('Cancel'));
    await h.modalClosed();
    await dry(true);
    await h.click('#btnAddToGroup');
    await h.modalOpen(/^Add Agents to Group$/);
    h.check('the dialog says Dry Run', /Dry Run Mode: No changes will be made/.test(await body()));
    await h.select('#targetGroup', 'db');
    await h.click(foot('Add to Group'));
    h.equal('Dry Run', [await h.toast(/./), (await calls()).length, await selected()], ["[DRY-RUN] Would add 2 agents to group 'db'", 0, ['001', '006']]);
    await dry(false);
    await answers({'PUT /agents/group': REFUSED});
    await h.click('#btnAddToGroup');
    await h.modalOpen(/^Add Agents to Group$/);
    await h.select('#targetGroup', 'db');
    await h.click(foot('Add to Group'));
    h.equal('refused: the dialog stays with the choice', [await h.toast(/./), await open(), await h.value('#targetGroup')], ['Add to group failed: Permission denied: ' + ODD, true, 'db']);
    await answers({'PUT /agents/group': {data: {affected_items: ['001'], failed_items: [{error: {code: 1737, message: 'Maximum number of groups per multigroup reached'}, id: ['006']}]}, error: 2}});
    await h.click(foot('Add to Group'));
    h.equal('one failed', [await h.toast(/./), await selected()], ["Added 1/2 agents to 'db'. Errors: 006: Maximum number of groups per multigroup reached", ['006']]);
    await answers({});
    await loaded();
    await h.click('#btnAddToGroup');
    await h.modalOpen(/^Add Agents to Group$/);
    await h.select('#targetGroup', 'web');
    const q = await h.clickApi(foot('Add to Group'), /POST \/api\/groups\/web\/agents/);
    h.equal('sent', q.json, {agent_ids: ['006'], dry_run: false});
    h.equal('done', await h.toast(/./), "Added 1/1 agents to 'web'");
    await loaded();
    h.equal('the list shows it', [(await col('group'))[6].split(/\s+/), await selected()], [['default', 'web'], []]);
  });

  await test('Remove from Group', async () => {
    allow(/^\/api\/groups\/\w+\/agents/, 400, 'DELETE');
    await h.click('#groupFilterWrap .multi-select-btn');
    await h.click({in: '#groupFilterDropdown', sel: 'input[value="windows"]'});
    await h.click('#groupFilterWrap .multi-select-btn');
    await h.click('#selectAll');
    await h.click('#btnRemoveFromGroup');
    await h.modalOpen(/^Remove Agents from Group$/);
    h.equal('the filtered group is chosen', await h.value('#targetGroup'), 'windows');
    await h.click(foot('Cancel'));
    await h.modalClosed();
    await dry(true);
    await h.click('#btnRemoveFromGroup');
    await h.modalOpen(/^Remove Agents from Group$/);
    h.check('the dialog says Dry Run', /Dry Run Mode/.test(await body()));
    await h.click(foot('Remove from Group'));
    h.equal('Dry Run', [await h.toast(/./), (await calls()).length], ["[DRY-RUN] Would remove 3 agents from group 'windows'", 0]);
    await dry(false);
    await h.click('#btnRemoveFromGroup');
    await h.modalOpen(/^Remove Agents from Group$/);
    await h.select('#targetGroup', 'mail');
    await h.click(foot('Remove from Group'));
    h.check('none is in that group', /^Remove from group failed: Error removing agent from group$/.test(await h.toast(/./)) && await open());
    await h.select('#targetGroup', 'windows');
    const q = await h.clickApi(foot('Remove from Group'), /DELETE \/api\/groups\/windows\/agents/);
    h.equal('sent', q.json, {agent_ids: ['004', '005', '010'], dry_run: false});
    h.equal('done', await h.toast(/./), "Removed 3/3 agents from 'windows'");
    await h.until(() => !document.querySelector('#agentsBody .spinner'));
    h.check('no agent has it any more', !(await h.eval(() => agents.map(a => a.group).join())).includes('windows'));
  });

  await test('the groups cannot be loaded', async () => {
    allow(/^\/api\/groups$/, 500, 'GET');
    await answers({'GET /groups': REFUSED});
    await h.eval(() => { groups = []; });
    await pick('001');
    for (const b of ['#btnAddToGroup', '#btnRemoveFromGroup']) {
      await h.click(b);
      h.equal(b, [await h.toast(/./), await open()], ['Permission denied: ' + ODD, false]);
    }
    await answers({});
    await h.click('#btnAddToGroup');
    await h.modalOpen(/^Add Agents to Group$/);
    h.equal('then they can', await h.count('#targetGroup'), 1);
    await cross();
  });

  await test('Move to Node says it is not there yet', async () => {
    await pick('001');
    await h.click('#btnMoveToNode');
    await h.modalOpen(/^Move Agents to Node$/);
    h.check('the text', /still under development/.test(await body()), await body());
    await cross();
    h.equal('nothing sent', (await calls()).length, 0);
  });

  if (!five) await test('Active Response keeps the selection on Cancel', async () => {
    await pick('001', '002');
    await h.click('#btnActiveResponse');
    await h.modalOpen(/^Active Response$/);
    h.check('its target', /Target: 2 agent/.test(await body()));
    await h.click(foot('Cancel'));
    h.equal('nothing sent', [(await calls()).length, await selected()], [0, ['001', '002']]);
  });

  /* ---- Upgrade ---- */

  const upgrade = async () => { await h.click('#btnUpgrade'); await h.modalOpen(/^Upgrade Agents$/); await h.until(() => !/Loading/.test(document.getElementById('upgradeWpkFile').innerText)); };
  const start = async (route, yes) => {
    await h.click(foot('Upgrade'));
    await h.modalOpen(/^Confirm$/);
    const q = await body();
    if (yes === false) { await h.click(foot('Cancel')); return q; }
    return h.clickApi(foot('Confirm'), route || /POST \/api\/agents\/upgrade$/);
  };
  const chosen = () => h.eval(() => ['latest', 'custom', 'wpk'][['upgradeLatest', 'upgradeCustom', 'upgradeWpk'].findIndex(i => document.getElementById(i).checked)]);
  const result = (agent, status, error) => ({agent, task_id: 1, status, error_message: error, create_time: '2026-12-25T10:00:00Z', update_time: '2026-12-25T10:01:00Z'});

  await test('Upgrade: the dialog', async () => {
    await pick('001', '006', '010');
    await upgrade();
    const text = await body();
    h.check('the versions of the agents', /v4\.14\.8 1 agent\(s\)/.test(text) && /v4\.14\.6 1 agent\(s\)/.test(text) && /v4\.13\.0 1 agent\(s\)/.test(text), text);
    h.check('the version of the manager', text.includes(five ? 'v5.0.0' : 'v4.14.8'), text);
    h.equal('the WPK files of the manager', await h.eval(() => [...document.getElementById('upgradeWpkFile').options].map(o => o.value)), ['wazuh_agent_v4.14.8_linux_x86_64.deb.wpk', 'wazuh_agent_v4.14.8_windows.wpk']);
    h.equal('manager version is the default', await chosen(), 'latest');
    await h.click('#customVersion');
    h.equal('a click in the version field chooses it', await chosen(), 'custom');
    await h.click(foot('Upgrade'));
    h.equal('a version is needed', [await h.toast(/./), await title()], ['Please enter a version number', 'Upgrade Agents']);
    await h.click('#upgradeLatest');
    h.equal('back to the manager version', await chosen(), 'latest');
    await h.select('#upgradeWpkFile', 'wazuh_agent_v4.14.8_windows.wpk');
    h.equal('choosing a file chooses WPK', await chosen(), 'wpk');
    const force = () => h.eval(() => document.getElementById('upgradeForce').disabled);
    h.equal('a file is sent whatever the version is: nothing to force', await force(), true);
    await h.click('#upgradeCustom');
    await h.fill('#customVersion', '4.14.7');
    h.equal('a version can be forced', await force(), false);
    await h.click('#upgradeForce');
    h.check('the question', /Upgrade 3 agent\(s\) to v4\.14\.7\?/.test(await start(null, false)));
    h.equal('Cancel goes back to the form as it was', [await title(), await h.value('#customVersion'), await h.value('#upgradeForce'), await chosen()], ['Upgrade Agents', '4.14.7', true, 'custom']);
    await h.click('#upgradeWpk');
    h.check('the question for a file', /Upgrade 3 agent\(s\) using wazuh_agent_v4\.14\.8_windows\.wpk\?/.test(await start(null, false)));
    await h.click(foot('Cancel'));
    await h.modalClosed();
    h.equal('nothing sent', (await calls()).length, 0);
    await h.click('#btnUpgrade');
    await h.modalOpen(/^Upgrade Agents$/);
    await cross();
  });

  await test('Upgrade: files that are not there', async () => {
    allow(/upgrade-files/, 500, 'GET');
    await pick('001');
    await board({remove: true});
    const shown = async () => { await upgrade(); const t = await h.text('#upgradeWpkFile'); await h.click('#upgradeWpk'); await h.click(foot('Upgrade')); const n = await h.toast(/./); await cross(); return [t, n]; };
    h.equal('none', await shown(), ['No WPK files uploaded', 'Please select a WPK file']);
    const k = hook(/upgrade-files/, {error: 'disk ' + ODD}, {status: 500});
    h.equal('not readable', await shown(), ['Error: disk ' + ODD, 'Please select a WPK file']);
    await unhook(k);
    await board({set: {no_nodes: true}});
    h.equal('no node', await shown(), ['No node available', 'Please select a WPK file']);
  });

  await test('Upgrade: Dry Run', async () => {
    await pick('001', '006');
    await dry(true);
    await upgrade();
    h.check('the dialog says so', /Dry Run Mode: No changes will be made/.test(await body()));
    let q = await start();
    h.equal('to the manager version', q.json, {agent_ids: ['001', '006'], version: null, force: false, dry_run: true});
    await h.toast(/DRY-RUN\] Would upgrade 2 agents to v/);
    await upgrade();
    await h.click('#upgradeWpk');
    q = await start(/POST \/api\/agents\/upgrade-custom/);
    h.equal('from a file', q.json, {agent_ids: ['001', '006'], file_path: 'wazuh_agent_v4.14.8_linux_x86_64.deb.wpk', dry_run: true});
    await h.toast(/DRY-RUN\] Would upgrade 2 agents using/);
    h.equal('nothing sent, no progress', [(await calls()).length, await open()], [0, false]);
  });

  await test('Upgrade: to a version, with its progress', async () => {
    await board({set: {results: [result('001', 'Updating'), result('006', 'In queue')]}});
    await pick('001', '006');
    await upgrade();
    await h.click('#upgradeCustom');
    await h.fill('#customVersion', ' v4.14.8 ');
    await h.click('#upgradeForce');
    const q = await start();
    h.equal('what is sent', q.json, {agent_ids: ['001', '006'], version: '4.14.8', force: true, dry_run: false});
    h.equal('one call per agent', (await sent('PUT', '/agents/upgrade')).map(c => c[2]), ['001', '006'].map(a => ({agents_list: a, force: 'true', upgrade_version: '4.14.8'})));
    await h.toast(/Upgrade initiated: 2 success, 0 failed/);
    if (five) {
      await h.modalOpen(/^Upgrades Started Here$/);   // 5.x gives no results to follow
      await h.until(() => /Waiting for the agent: 2/.test(document.getElementById('modalBody').innerText));
      await h.click(foot('Close'));
      await h.modalClosed();
      h.equal('and none is asked for', h.requests.filter(r => /upgrade-result/.test(r.path)).length, 0);
      return;
    }
    await h.modalOpen(/^Upgrade Progress$/);
    await h.until(() => /Updating/.test(document.getElementById('upgradeProgressContent').innerText));
    h.check('one is running, one waits', /In queue/.test(await body()) && /0 Updated/.test(await body()) && /2 In Progress/.test(await body()), await body());
    await board({set: {results: [result('001', 'Updated'), result('006', 'Error', 'SHA1 ' + ODD)]}});
    await h.clickApi(foot('Refresh'), /upgrade-result\?agent_ids=001,006/);
    await h.until(() => /1 Failed/.test(document.getElementById('upgradeProgressContent').innerText));
    h.check('done and failed, with the reason', /1 Updated/.test(await body()) && !/In Progress/.test(await body()) && (await body()).includes('SHA1 ' + ODD), await body());
    const from = h.mark();
    await wait(5600);
    h.equal('nothing is asked after the end', h.since(from, /upgrade-result/).length, 0);
    await h.clickApi(foot('Close'), /GET \/api\/agents$/);
    await h.modalClosed();
    await loaded();
  });

  if (!five) await test('Upgrade: the progress asks by itself until every agent has a last word', async () => {
    await board({set: {results: [result('001', 'Updating')]}});
    await pick('001', '002', '003');
    await upgrade();
    await start();
    await h.modalOpen(/^Upgrade Progress$/);
    await h.until(() => /Updating/.test(document.getElementById('upgradeProgressContent').innerText));
    await board({set: {results: [result('001', 'Legacy upgrade: check the result manually since the agent cannot report the result of the task'),
      result('002', 'Timeout reached while waiting for the response from the agent, check the result manually on the agent for more information'),
      result('003', 'The agent is outdated since the task could not start')]}});
    const from = h.mark();
    await h.api(/upgrade-result/, from, 7000);
    await h.until(() => /to check on the agent/.test(document.getElementById('upgradeProgressContent').innerText));
    const text = await body();
    h.check('the sentences of the manager', /Legacy upgrade: check the result manually/.test(text) && /Timeout reached while/.test(text) && /could not start/.test(text), text);
    h.check('counted as over', /0 Updated/.test(text) && /1 Failed/.test(text) && /2 to check on the agent/.test(text) && !/In Progress/.test(text), text);
    const again = h.mark();
    await wait(5600);
    h.equal('and it stops asking', h.since(again, /upgrade-result/).length, 0);
    await cross();
  });

  if (five) await test('the distribution: 5.x is recognized while the list is open', async () => {
    await h.eval(() => {       // as it is before /capabilities answers
      document.querySelectorAll('#distributionType option').forEach(o => { o.style.display = ''; });
      document.getElementById('distributionType').value = 'node';
    });
    const k = hook(/\/capabilities$/, 'hold');
    const done = h.eval(() => applyServerCapabilities());
    await held(k);
    await h.eval(() => document.body.classList.remove('version-unknown'));
    await h.page.click('#distributionType');
    await h.until(() => !!document.querySelector('.jt-select-panel'));
    await unhook(k);
    await done;
    h.equal('the list is closed and a choice 5.x has is taken', await h.eval(() => [document.querySelectorAll('.jt-select-panel').length, document.getElementById('distributionType').value]), [0, 'status']);
  });

  await test('the version answer leaves another open menu alone', async () => {
    await h.eval(() => toggleMultiSelect('statusFilter'));
    await h.eval(() => applyServerCapabilities());
    h.check('the status filter is still open', await h.eval(() => document.getElementById('statusFilterDropdown').classList.contains('show')));
    await h.eval(() => toggleMultiSelect('statusFilter'));
  });

  await test('Upgrade: some agents refused', async () => {
    await board({set: {results: [result('001', 'Updated'), result('007', 'Updated')]}});
    await pick('001', '007');
    await upgrade();
    await start();
    h.equal('the notice', await h.toast(/1 failed/), 'Upgrade: 1 success, 1 failed');
    if (five) {
      await h.modalOpen(/^Upgrades Started Here$/);
      await h.until(() => /001/.test((document.querySelector('#upgradesStarted tbody') || {}).innerText));
      h.check('the one that was started is in the list', !/007/.test(await h.text('#upgradesStarted tbody')));
      h.check('which one and why', /Not started:\s*007 build-01/.test(await body()) && /Agent must be active\/connected to upgrade \(current status: disconnected\)/.test(await body()), await body());
      await cross();
      return;
    }
    await h.modalOpen(/^Upgrade Progress$/);
    await h.until(() => /1 Updated/.test(document.getElementById('upgradeProgressContent').innerText));
    h.check('which one and why, not the result of an older upgrade', /1 Failed/.test(await body()) && /Agent must be active\/connected to upgrade \(current status: disconnected\)/.test(await body()) && !/In Progress/.test(await body()), await body());
    await cross();
  });

  if (!five) await test('Upgrade: the progress of one batch stays out of the dialog of the next', async () => {
    await board({set: {results: [result('001', 'Updated'), result('003', 'Updating')]}});
    const k = hook(/upgrade-result\?agent_ids=001$/, 'hold');
    await pick('001');
    await upgrade();
    await start();
    await h.modalOpen(/^Upgrade Progress$/);
    await held(k);
    await cross();
    await h.eval(() => clearSelection());
    await pick('003');
    await upgrade();
    await start();
    await h.modalOpen(/^Upgrade Progress$/);
    const text = () => h.text('#upgradeProgressContent');
    await h.until(() => /1 In Progress/.test(document.getElementById('upgradeProgressContent').innerText));
    await unhook(k);
    await wait(900);
    h.check('the agent of this batch', /003/.test(await text()) && !/001/.test(await text()), await text());
    h.equal('and it is still followed', await h.eval(() => upgradeProgressInterval !== null), true);
    await cross();
  });

  await test('Upgrade: all agents refused', async () => {
    allow(/^\/api\/nodes\/node-02\/logs-info/, 400, 'GET');       // the Nodes tab, without SSH to the worker
    await pick('007', '010');
    await upgrade();
    await start();
    await h.modalOpen(/^Upgrade Failed$/);
    h.check('both with the reason', /Upgrade failed for 2 agent\(s\)/.test(await body()) && /007 build-01 \(v4\.14\.6\)/.test(await body()) && /010/.test(await body()), await body());
    h.equal('no hint about WPK files', await h.count('#modalFooter button'), 0);
    await cross();
    await answers({'PUT /agents/upgrade': {$only: {'001': 'The WPK does not exist ' + ODD}}});
    await h.eval(() => clearSelection());
    await pick('001');
    await upgrade();
    await start();
    await h.modalOpen(/^Upgrade Failed$/);
    h.check('a missing WPK file is explained', /WPK File Required/.test(await body()) && await h.eval(m => !!document.querySelector(`#modalBody a[href="https://packages.wazuh.com/${m}.x/wpk/"]`), h.major), await body());
    h.equal('its site opens in another tab', (await h.follow('#modalBody a[href^="https://packages.wazuh.com/"]'))[1], '_blank');
    await h.click(foot('Go to Node Management'));
    await h.until(() => document.getElementById('nodes-panel').classList.contains('active') && !document.querySelector('#modal.show'));
    await h.tab('agents');
    await loaded();
    // a version the manager does not know
    await answers({});
    await upgrade();
    await h.click('#upgradeCustom');
    await h.fill('#customVersion', ODD);
    await start();
    await h.modalOpen(/^Upgrade Failed$/);
    h.check('a wrong version, as text', (await body()).includes(`'${ODD}' is not a 'wazuh_version'`), await body());
    await cross();
  });

  await test('Upgrade: from a WPK file', async () => {
    allow(/upgrade-custom/, 400, 'POST');
    await board({set: {results: [result('004', 'Updated')]}});
    const root = await board({});
    const go = async () => { await upgrade(); await h.select('#upgradeWpkFile', 'wazuh_agent_v4.14.8_windows.wpk'); return start(/POST \/api\/agents\/upgrade-custom/); };
    await pick('004', '010');
    await go();
    h.equal('the manager gets the full path', (await sent('PUT', '/agents/upgrade_custom')).map(c => c[2]), [{agents_list: '004,010', file_path: root.upgrade + '/wazuh_agent_v4.14.8_windows.wpk'}]);
    h.equal('the notice', await h.toast(/queued/), 'Custom upgrade queued for 1 agent(s)');
    await h.modalOpen(five ? /^Upgrades Started Here$/ : /^Upgrade Progress$/);
    await h.until(() => /agent is not active/.test(document.getElementById('modalBody').innerText));
    h.check('the refused one with its reason', five || /1 Updated/.test(await body()) && /1 Failed/.test(await body()), await body());
    await cross();
    await h.eval(() => clearSelection());
    await pick('010');
    await go();
    await h.modalOpen(/^Upgrade Failed$/);
    h.check('all refused', /Cannot send request, agent is not active/.test(await body()), await body());
    await cross();
    await answers({'PUT /agents/upgrade_custom': REFUSED});
    await go();
    h.equal('the call refused', await h.toast(/failed/), 'Upgrade failed: Permission denied: ' + ODD);
    h.check('no progress', !await open());
  });

  await test('the upgrades started here', async () => {
    allow(/agents\/upgrades$/, 500, 'GET');
    const view = async () => { await h.click('#btnUpgradesStarted'); await h.modalOpen(/^Upgrades Started Here$/); await h.until(() => !document.querySelector('#modalBody .spinner')); return body(); };
    const again = async want => { await h.clickApi(foot('Refresh'), /GET \/api\/agents\/upgrades$/); await h.until(s => new RegExp(s).test(document.getElementById('modalBody').innerText), want); };
    const table = () => h.eval(() => [...document.querySelectorAll('#upgradesStarted tbody tr')].map(r => [...r.cells].map(c => c.innerText.trim().replace(/\s+/g, ' '))).map(c => [...c.slice(0, 5), c[6]]));
    h.check('none yet', /No upgrade was started here in the last 30 days/.test(await view()));
    await h.click(foot('Close'));
    await h.modalClosed();
    await pick('001', '006', '008');
    await upgrade();
    await h.click('#upgradeCustom');
    await h.fill('#customVersion', '4.14.10');
    await start();
    await h.modalOpen(five ? /^Upgrades Started Here$/ : /^Upgrade Progress$/);
    await cross();
    const first = await view();
    h.check('all three wait, no advice yet', /Waiting for the agent: 3/.test(first) && !/On the host/.test(first), first);
    await board({started_ago: 20, change: {'001': {version: 'v4.14.10'}, '006': {status: 'disconnected'}}});
    await again('Did not come back: 1');
    const names = await h.eval(() => agents.map(a => [a.id, a.name]));
    const label = id => id + ' ' + names.find(n => n[0] === id)[1];
    const who = (await table())[0][5];
    h.equal('the worst first', (await table()).map(r => [r[0], r[1], r[2], r[4]]), [
      [label('006'), 'Did not come back', 'v4.14.6 disconnected', 'v4.14.10'],
      [label('008'), 'Still on the old version', 'v4.14.8', 'v4.14.10'],
      [label('001'), 'Upgraded', 'v4.14.10', 'v4.14.10']]);
    h.equal('the version before', (await table()).map(r => r[3]), ['v4.14.6', 'v4.14.8', 'v4.14.8']);
    h.check('who started it', who.length > 0, who);
    h.check('what to do on the host', /upgrade\/upgrade\.log on Windows/.test(await body()));
    await board({change: {'001': {version: 'v4.14.10'}}});
    await cross();
    await h.eval(() => clearSelection());
    await refresh();
    await pick('001', '010');       // has the version already; cannot be asked
    await upgrade();
    await h.click('#upgradeCustom');
    await h.fill('#customVersion', '4.14.10');
    await start();
    await h.modalOpen(five ? /^Upgrades Started Here$/ : /^Upgrade Progress$/);
    if (five) h.check('the refused one is named above the list', /Not started:\s*010 [^:]+: /.test(await body()), await body());
    await cross();
    await board({started_ago: 20});
    await view();
    h.check('the version proves nothing', /Not clear from the version: 1/.test(await body()) && /had this version before/.test(await body()), await body());
    const k = hook(/agents\/upgrades$/, {error: 'broken ' + ODD}, {status: 500});
    await again('Error: broken');
    h.check('the reason as text', (await body()).includes('broken ' + ODD));
    await unhook(k);
    const gone = hook(/agents\/upgrades$/, 'drop');
    await h.click(foot('Refresh'));
    await h.until(() => /Backend Service Unavailable/.test(document.getElementById('modalBody').innerText));
    await unhook(gone);
    await cross();
  });

  await test('Upgrade: a late answer leaves an editor alone', async () => {
    await pick('001', '010');
    await upgrade();
    await h.click(foot('Upgrade'));
    await h.modalOpen(/^Confirm$/);
    const k = hook(/POST \/api\/agents\/upgrade$/, 'hold');
    await h.click(foot('Confirm'));
    await held(k);
    await h.tab('groups');
    await h.click({in: '#groupsBody', text: 'agent.conf'});
    await h.modalOpen(/^agent\.conf - /);
    const at = await title();
    await clean();
    await unhook(k);
    h.check('the refusal is a notice', /must be active/.test(await h.toast(/010: /)), at);
    await wait(300);
    h.equal('the editor is still on screen', await title(), at);
    await cross();
    await h.tab('agents');
    await loaded();
    if (!five) h.equal('Upgrade Progress follows the new batch', await h.eval(() => [lastUpgradedAgentIds.join(), upgradeHistoryCleared, Object.keys(lastUpgradeRefused).join()]), ['001,010', false, '010']);
    if (!five) {
      await h.click('#btnUpgradeProgress');
      await h.modalOpen(/^Upgrade Progress$/);
      await h.until(() => /must be active/.test(document.getElementById('allUpgradeProgressContent').innerText));
      h.check('with the refused one', /010/.test(await h.text('#allUpgradeProgressContent')) && /1 Failed/.test(await h.text('#allUpgradeProgressContent')), await h.text('#allUpgradeProgressContent'));
      await cross();
      // the answer of an older batch does not take the place of a newer one
      h.equal('the newest batch is followed', await h.eval(() => { const was = [followedTurn, lastUpgradedAgentIds, lastUpgradeRefused]; followUpgrade(followedTurn - 1, ['099']); return lastUpgradedAgentIds === was[1] && lastUpgradeRefused === was[2]; }), true);
    }
    // the editor was asked for, but has not come yet
    await h.eval(() => clearSelection());
    await pick('003');
    await upgrade();
    await h.click(foot('Upgrade'));
    await h.modalOpen(/^Confirm$/);
    const u = hook(/POST \/api\/agents\/upgrade$/, 'hold'), c = hook(/GET \/api\/groups\/[^/]+\/config$/, 'hold');
    await h.click(foot('Confirm'));
    await held(u);
    await h.tab('groups');
    await h.click({in: '#groupsBody', text: 'agent.conf'});
    await held(c);
    await unhook(u);
    await wait(900);
    h.equal('no dialog comes before the editor', await h.count('#modal.show'), 0);
    await unhook(c);
    await h.modalOpen(/^agent\.conf - /);
    await cross();
    await h.tab('agents');
    await loaded();
    await h.click('#btnUpgradesStarted');
    await h.until(() => /001/.test((document.querySelector('#upgradesStarted tbody') || {}).innerText));
    h.check('the other one is in the list', !/010/.test(await h.text('#upgradesStarted tbody')));
    await cross();
  });

  await test('Upgrade: the server fails', async () => {
    allow(/^\/api\/agents\/upgrade$/, 500, 'POST');
    await pick('001');
    const k = hook(/POST \/api\/agents\/upgrade$/, {error: 'broken ' + ODD}, {status: 500});
    await upgrade();
    await start();
    h.equal('the reason', [await h.toast(/broken/), await open()], ['broken ' + ODD, false]);
    await unhook(k);
  });

  if (five) await test('what 5.x does not have is refused with the reason', async () => {
    allow(/reconnect|upgrade-result/, 501);
    const ask = (path, method) => h.eval((p, m) => fetch(p, {method: m, headers: {'Content-Type': 'application/json'}, body: m === 'POST' ? '{"agent_ids":["001"]}' : undefined}).then(async r => [r.status, (await r.json()).error]), path, method);
    for (const [p, m] of [['/api/agents/reconnect', 'POST'], ['/api/agents/upgrade-result', 'GET']]) {
      const r = await ask(p, m);
      h.check(p, r[0] === 501 && /^Not available on Wazuh 5\.0\.0: this needs/.test(r[1]), r);
    }
    h.equal('the manager is not asked', (await calls()).length, 0);
  });
  else await test('all recent upgrades', async () => {
    allow(/upgrade-result/, 400, 'GET');
    await h.eval(() => { lastUpgradedAgentIds = []; upgradeHistoryCleared = false; });
    const view = async () => { await h.click('#btnUpgradeProgress'); await h.modalOpen(/^Upgrade Progress$/); await h.until(() => !document.querySelector('#modalBody .spinner')); return body(); };
    h.check('none', /No recent upgrade tasks found/.test(await view()));
    await board({set: {results: [result('001', 'Updated'), result('002', 'Updating'), result('003', 'Error', 'disk ' + ODD), result('006', 'Legacy upgrade: check it')]}});
    await h.clickApi(foot('Refresh'), /upgrade-result$/);
    await h.until(() => /Total: 4/.test(document.getElementById('modalBody').innerText));
    const text = await body();
    h.check('each with its state', /1 Updated/.test(text) && /1 Failed/.test(text) && /1 In Progress/.test(text) && text.includes('disk ' + ODD) && /2026-12-25T10:01:00Z/.test(text) && /web-01/.test(text), text);
    await answers({'GET /agents/upgrade_result': REFUSED});
    await h.click(foot('Refresh'));
    await h.until(() => /Error:/.test(document.getElementById('modalBody').innerText));
    h.check('the reason, not the number', (await body()).includes('Permission denied: ' + ODD) && !/4000/.test(await body()), await body());
    await answers({});
    const k = hook(/upgrade-result/, 'drop');
    await h.click(foot('Refresh'));
    await h.until(() => /Backend Service Unavailable/.test(document.getElementById('modalBody').innerText));
    await unhook(k);
    await h.click('#modalFooter button[onclick="clearUpgradeHistory()"]');
    h.equal('cleared', [await h.toast(/cleared/), await open()], ['Upgrade history cleared', false]);
    h.check('and empty', /No recent upgrade tasks\. Upgrade history has been cleared/.test(await view()));
    await cross();
    await pick('001');
    await upgrade();
    await start();
    await h.modalOpen(/^Upgrade Progress$/);
    await cross();
    h.check('only what was upgraded last', /for 1 recent agent/.test(await view()) && /Total: 1/.test(await body()), await body());
    await h.press('Escape');
    await h.modalClosed();
    await refresh();
  });

  /* ---- new agents ---- */

  await test('Register Agents', async () => {
    allow(/^\/api\/agents\/register/, 400, 'POST');
    const show = () => h.click('#agents-panel button[onclick="showRegisterAgentsModal()"]');
    await show();
    await h.modalOpen(/^Register Agents$/);
    const go = foot('Register'), out = () => h.text('#registerResult');
    await h.click(go);
    h.equal('nothing typed', await out(), 'Enter at least one name');
    for (const [typed, want] of [['two words', /Invalid agent name: two words/], [ODD, /Invalid agent name/], ['x'.repeat(129), /Invalid agent name/], [Array.from({length: 101}, (_, i) => 'n' + i).join('\n'), /At most 100 agents/]]) {
      await h.fill('#registerNames', typed);
      await h.clickApi(go, /POST \/api\/agents\/register/);
      h.check('refused: ' + typed.slice(0, 12), want.test(await out()) && await h.count('#registerResult b') === 0, await out());
    }
    h.equal('nothing sent so far', (await calls()).length, 0);
    await h.fill('#registerNames', 'new-01\n\n  new-02  \nweb-01', {});
    const q = await h.clickApi(go, /POST \/api\/agents\/register/);
    h.equal('the names', q.json, {names: ['new-01', 'new-02', 'web-01']});
    await h.until(() => /Registered/.test(document.getElementById('registerResult').innerText));
    const text = await out();
    h.check('id and key of each new agent', /Registered 2 of 3 agent\(s\)/.test(text) && /100 new-01 KEY-OF-new-01/.test(text) && /101 new-02 KEY-OF-new-02/.test(text), text);
    h.check('and the one that exists', /web-01: There is an agent with the same name: web-01/.test(text), text);
    await h.click(foot('Close'));
    await h.modalClosed();
    await h.until(() => document.querySelectorAll('#agentsBody tr').length === 14);
    h.equal('they are in the list', (await col('name')).slice(-2), ['new-01', 'new-02']);
    await show();
    await answers({'POST /agents/insert/quick': REFUSED});
    await h.fill('#registerNames', 'new-03');
    await h.clickApi(go, /POST \/api\/agents\/register/);
    h.check('refused by the manager', (await out()).includes('Registered 0 of 1 agent(s)') && (await out()).includes('new-03: Permission denied: ' + ODD), await out());
    const k = hook(/\/api\/agents\/register/, 'drop');
    await h.click(go);
    await h.until(() => /Backend Service Unavailable/.test(document.getElementById('registerResult').innerText));
    await unhook(k);
    await cross();
    await refresh();
  });

  if (five) await test('Enrollment tokens', async () => {
    allow(/^\/api\/enrollment-tokens/, 400);
    const show = async () => { await h.click('#agents-panel button[onclick="showEnrollmentTokens()"]'); await h.modalOpen(/^Enrollment tokens$/); await h.until(() => !document.querySelector('#modalBody .spinner')); };
    const rows = () => h.eval(() => [...document.querySelectorAll('#etRows tr')].map(r => [...r.cells].map(c => c.innerText.trim())));
    const create = {in: '#modalBody', text: 'Create token'}, out = () => h.text('#etResult');
    await show();
    h.equal('none yet', await rows(), [['No tokens yet.']]);
    for (const [field, value, want] of [['#etAddr', '', /address must be/], ['#etAddr', ODD, /address must be/], ['#etTtl', '3 weeks', /^Lifetime:/], ['#etUses', '-1', /between 0 \(unlimited\) and 100000/], ['#etUses', '100001', /between 0/]]) {
      const old = await h.value(field);
      await h.fill(field, value);
      await h.clickApi(create, /POST \/api\/enrollment-tokens/);
      h.check(`${field} ${value || 'empty'}`, want.test(await out()), await out());
      await h.fill(field, old);
    }
    h.equal('the manager was not asked', (await calls()).length, 0);
    await h.fill('#etAddr', 'other.example.com');
    await h.clickApi(create, /POST \/api\/enrollment-tokens/);
    h.check('refused by the manager', /not in certificate SAN/.test(await out()), await out());
    await h.fill('#etAddr', '10.0.1.10');
    await h.fill('#etTtl', '12h');
    await h.fill('#etUses', '3');
    await h.fill('#etDesc', ODD);
    await h.click('#etCa');
    await board({calls: true});
    await h.clickApi(create, /POST \/api\/enrollment-tokens/);
    h.equal('sent', (await sent('POST', '/agents/enrollment-tokens'))[0][3], {address: '10.0.1.10', description: ODD, max_uses: 3, ttl: '12h'});
    h.equal('the token, once', await h.value('#etToken'), 'eyJ2ZXIiOjF9.e2e-demo-token');
    await h.fill('#etToken', 'eyJ2ZXIiOjF9.e2e-demo-token');
    await h.click({in: '#etResult', text: 'Copy'});
    await h.toast(/Copied/);
    h.equal('copied', await h.copied(), 'eyJ2ZXIiOjF9.e2e-demo-token');
    await h.until(() => document.querySelectorAll('#etRows button').length === 1);
    let r = await rows();
    h.equal('it is in the list, its text is not', [r[0][1], r[0][2], r[0][3], r[0][5]], ['10.0.1.10', ODD, '0 / 3', 'Usable']);
    const revoke = {in: '#etRows', text: 'Revoke'};
    await h.click(revoke);
    h.check('the question', /Revoke this token\?/.test(await h.confirm(false)));
    h.equal('Cancel goes back, the new token is still there', [await title(), await h.count('#etToken'), (await rows())[0][5]], ['Enrollment tokens', 1, 'Usable']);
    const tid = await h.eval(() => document.querySelector('#etRows button').dataset.id);
    await answers({['DELETE /agents/enrollment-tokens/' + tid]: REFUSED});
    await h.click(revoke);
    await h.confirm();
    h.equal('refused', [await h.toast(/./), await title(), (await rows())[0][5]], ['Revoke failed: Permission denied: ' + ODD, 'Enrollment tokens', 'Usable']);
    await answers({});
    await h.click(revoke);
    await h.confirm();
    await h.toast(/Token revoked/);
    await h.until(() => /Revoked/.test(document.getElementById('etRows').innerText));
    h.equal('no second time, and the new token is still on screen', [await h.count('#etRows button'), await h.count('#etToken')], [0, 1]);
    const purge = {in: '#modalBody', text: 'Remove revoked, expired and used up'};
    await answers({'DELETE /agents/enrollment-tokens': REFUSED});
    await h.click(purge);
    h.equal('removing refused', [await h.toast(/./), (await rows()).length], ['Purge failed: Permission denied: ' + ODD, 1]);
    await answers({});
    await h.clickApi(purge, /DELETE \/api\/enrollment-tokens\?status=dead/);
    await h.toast(/purged/);
    await h.until(() => /No tokens yet/.test(document.getElementById('etRows').innerText));
    await h.click(foot('Close'));
    await h.modalClosed();
    await board({tokens: [{id: 'A'.repeat(22), address: 'a.example.com', expires: '2026-01-01T00:00:00Z', max_uses: 0, uses: 4},
      {id: 'B'.repeat(22), address: 'b.example.com', expires: '2099-01-01T00:00:00Z', max_uses: 2, uses: 2}]});
    await show();
    r = await rows();
    h.equal('expired and used up', r.map(x => [x[1], x[3], x[5]]), [['a.example.com', '4 / ∞', 'Expired'], ['b.example.com', '2 / 2', 'Used up']]);
    await cross();
    await answers({'GET /agents/enrollment-tokens': REFUSED});
    await show();
    h.equal('the list refused', await body(), 'List failed: Permission denied: ' + ODD);
    await cross();
  });

  await test('the words in Chinese and Japanese', async () => {
    const choose = async lang => {          // the page is loaded again in the language
      await h.click('#langToggle');
      await Promise.all([h.page.waitForNavigation(), h.click(`.jtwz-lang-menu button[lang="${lang}"]`)]);
      await loaded();
    };
    await answers({'PUT /agents/restart': {$raise: 'no answer'}});
    for (const [lang, restart, question, failed] of [
      ['zh-TW', '重新啟動', '代理程式', '重新啟動代理程式失敗：no answer'],
      ['ja', '再起動', 'エージェント', 'エージェントの再起動に失敗しました：no answer']]) {
      await choose(lang);
      await pick('001');
      h.check(lang + ': the action bar', (await h.text('#btnRestart')).includes(restart), await h.text('#btnRestart'));
      await h.click('#btnCleanQueueDB');
      await h.until(() => document.querySelectorAll('#modal.show #modalFooter button').length === 2);
      h.check(lang + ': the question', (await body()).includes(question), await body());
      await h.click('#modalFooter button:nth-child(2)');
      await h.until(w => document.getElementById('modalBody').innerText.includes(w), failed);
      h.check(lang + ': why the restart failed', true);
      await cross();
    }
    await choose('en');
    h.equal('and back', await h.text('.api-status'), 'API Connected');
  });
};
