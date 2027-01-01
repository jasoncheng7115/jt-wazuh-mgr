/* The Nodes tab with every dialog it opens, the Statistics tab and the Logs tab.
 *
 * mock_ext/nodes.py gives the server two managers as directory trees and a switchboard, GET /__nodes?...,
 * which makes a step fail (ssh_fail=text, reconnect_fail=text ...) and tells what the server really did.
 */
const fs = require('fs');
const {wait} = require('../harness.js');

const ODD = `<b>x</b>'"&`;

module.exports = async function (h) {
  const five = h.major === 5;
  const CONF = five ? 'wazuh-manager.conf' : 'ossec.conf';
  const allowed = new Set();
  const allow = (path, status, method) => {
    const key = [path, status, method].join(' ');
    if (!allowed.has(key)) { allowed.add(key); h.allowFailure(path, status, method); }
  };
  const board = query => h.eval(u => fetch('/__nodes?' + u, {cache: 'no-store'}).then(r => r.json()), query);
  const set = o => board(new URLSearchParams(o).toString());
  const lay = (await (async () => { await h.login(); return board('layout=' + h.major); })()).layout;
  const root = (await board('reset=1')).root;
  const rel = path => path.slice(root.length + 1);          // a product path as the switchboard wants it
  const MASTER = '#nodesBody tr:nth-child(1)', WORKER = '#nodesBody tr:nth-child(2)';
  const node = (row, text) => h.click({in: row, text});
  const foot = text => ({in: '#modalFooter', text});
  const inBody = text => ({in: '#modalBody', text});
  const closeX = async () => { await h.eval(() => document.querySelectorAll('.toast').forEach(t => t.remove())); await h.click('.modal-close'); await h.modalClosed(); };
  const last = async () => { const d = await h.downloads(); return d[d.length - 1]; };
  const title = () => h.text('#modalTitle');

  /* Requests the page sends can be held back, dropped or answered here, for the states a mock server cannot give. */
  const hooks = [];
  await h.page.setRequestInterception(true);
  h.page.on('request', r => {
    const url = r.url().startsWith(h.base) ? r.url().slice(h.base.length) : r.url();
    const k = hooks.find(x => x.re.test(r.method() + ' ' + url));
    if (!k) return r.continue().catch(() => {});      // the page may be closing
    k.hits++;
    if (k.act === 'hold') { k.held.push(r); return undefined; }
    if (k.act === 'drop') return r.abort();
    return r.respond({status: 200, contentType: 'application/json', body: JSON.stringify(k.act)});
  });
  const hook = (re, act) => { const k = {re, act, held: [], hits: 0}; hooks.push(k); return k; };
  const unhook = async k => { hooks.splice(hooks.indexOf(k), 1); for (const r of k.held) await r.continue(); };
  const held = async k => { for (let i = 0; i < 100 && !k.held.length; i++) await wait(50); if (!k.held.length) throw new Error('nothing held for ' + k.re); };
  const online = () => h.until(() => !document.querySelector('#connectionStatus.disconnected'));

  /* Every step of refreshNodes() is done when the buttons for the log files are there. */
  const loaded = (rows) => h.until(n => {
    const t = [...document.querySelectorAll('#nodesBody tr')];
    return t.length === n && !document.querySelector('#nodesBody .icon-spin') && /alerts\.json/.test(document.getElementById('nodesBody').innerText);
  }, rows || 2);

  /* Every test starts with a mock without faults, no dialog and a filled table, whatever happened before it. */
  const test = (name, fn) => h.test(name, async () => {
    while (hooks.length) await unhook(hooks[0]);
    await board('reset=1');
    await h.eval(() => { document.querySelectorAll('.toast').forEach(t => t.remove()); if (document.querySelector('#modal.show')) closeModal(); });
    if (!/^(statistics|the Logs tab|without the editor|language)/.test(name)) {
      if (!await h.eval(() => document.getElementById('nodes-panel').classList.contains('active'))) await h.tab('nodes');
      else if (!/node-02/.test(await h.text('#nodesBody'))) await h.click('#nodes-panel .toolbar button.btn-primary');
      await loaded();
    }
    await fn();
  });

  allow(/^\/api\/nodes\/node-0[23]\/logs-info/, 400, 'GET');     // a worker without SSH access

  await test('the nodes table', async () => {
    h.check('the editor library is loaded', await h.eval(() => typeof CodeMirror !== 'undefined'));
    const row = await h.eval(() => [...document.querySelectorAll('#nodesBody tr')].map(r => [...r.cells].map(c => c.innerText.replace(/\s+/g, ' ').trim())));
    h.equal('names', row.map(r => r[0].split(' ')[0]), ['node-01', 'node-02']);
    h.equal('types', row.map(r => r[1].toLowerCase()), ['master', 'worker']);
    h.equal('addresses', row.map(r => r[3]), ['10.0.1.10', '10.0.1.11']);
    h.check('agents per node', row.every(r => Number(r[4]) > 0), row.map(r => r[4]));
    h.check('services', row.every(r => /analysis/i.test(r[5])), row.map(r => r[5]));
    h.equal('what the master is the reference for', row[0][6], five ? 'Groups Keys' : 'Rules Decoders Groups Keys Lists SCA');
    const buttons = n => h.eval(i => [...document.querySelectorAll('#nodesBody tr')][i].cells[7].innerText.split('\n').map(s => s.trim()).filter(Boolean), n);
    const logs = ['archives.log', 'archives.json', 'alerts.log', 'alerts.json'];
    h.equal('buttons of the master', await buttons(0), ['Restart', ...(five ? [] : ['Reconnect']), CONF, 'Health', ...(five ? [] : ['Email Alerts']), ...logs, 'cluster.key', 'WPK Files']);
    const some = ['Restart', ...(five ? [] : ['Reconnect']), CONF, 'Health'];
    h.equal('buttons of a worker without SSH access', await buttons(1), [...some, 'WPK Files']);
    await set({ssh: 'on'});
    await h.click({in: '#nodes-panel', text: 'Refresh'});
    await h.until(() => /alerts\.json/.test(document.querySelector('#nodesBody tr:nth-child(2)')?.innerText));
    h.equal('and with it', await buttons(1), [...some, ...logs, 'WPK Files']);
    h.equal('Reload manager is for 5.x', await h.count('#nodes-panel button[data-needs="cluster_reload"]'), five ? 1 : 0);
    const tip = await h.eval(() => document.querySelector('#nodes-panel .toolbar button').title);
    h.check('the tip names no file of the other version', !five || !/ossec\.conf/.test(tip), tip);
  });

  await test('the headers sort the table', async () => {
    for (const [n, label] of [[0, 'Name'], [1, 'Type'], [2, 'Version'], [3, 'IP'], [4, 'Agents'], [5, 'Services'], [6, 'Sync Status']]) {
      await h.click({in: '#nodesTable thead', sel: 'th', text: label});
      const up = await h.column('#nodesBody', n);
      await h.click({in: '#nodesTable thead', sel: 'th', text: label});
      const down = await h.column('#nodesBody', n);
      if (n === 0) h.check('Name turns round', up[0] !== down[0], [up, down]);
      if (n === 4) h.check('Agents by number', Number(up[0]) <= Number(up[1]) && Number(down[0]) >= Number(down[1]), [up, down]);
    }
    await h.click({in: '#nodesTable thead', sel: 'th', text: 'Name'});
    if ((await h.column('#nodesBody', 0))[0].indexOf('node-01') !== 0) await h.click({in: '#nodesTable thead', sel: 'th', text: 'Name'});
    h.check('back in order', /^node-01/.test((await h.column('#nodesBody', 0))[0]));
  });

  await test('refresh, step by step', async () => {
    const steps = [];
    for (const [re, want] of [[/GET \/api\/nodes$/, 'Loading nodes'], [/GET \/api\/nodes\/services/, 'Loading services'], [/GET \/api\/nodes\/sync-status/, 'Loading sync status'], [/GET \/api\/nodes\/node-02\/logs-info/, 'Loading logs info']]) {
      const k = hook(re, 'hold');
      steps.push([k, want]);
    }
    await h.click({in: '#nodes-panel', text: 'Refresh'});
    for (const [k, want] of steps) {
      await held(k);
      const seen = await h.text('#nodesBody');
      h.check(want, seen.includes(want), seen);
      await unhook(k);
    }
    await loaded();
    h.check('nothing left of the progress row', !/Loading/.test(await h.text('#nodesBody')));
  });

  await test('what refresh shows when something fails', async () => {
    const refresh = () => h.click({in: '#nodes-panel', text: 'Refresh'});
    await set({nodes_fail: ODD});
    await refresh();
    await h.until(() => !document.querySelector('#nodesBody .spinner'));
    h.check('the reason, as text', (await h.text('#nodesBody')).includes(ODD), await h.text('#nodesBody'));
    await set({nodes_fail: '', nodes: 'none'});
    await refresh();
    await h.until(() => /Cluster not configured/.test(document.getElementById('nodesBody').innerText));
    await set({nodes: 'away'});
    await refresh();
    await loaded(3);
    const names = await h.column('#nodesBody', 0);
    h.check('a disconnected node', /disconnected/i.test(names[1]), names);
    h.check('a node that is not in the cluster', /not in cluster/i.test(names[2]) && names[2].includes('(spare <b>03</b>)'), names);
    await set({nodes: ''});
    let k = hook(/GET \/api\/nodes$/, 'drop');
    await refresh();
    await h.until(() => !!document.querySelector('#nodesBody .connection-error'));
    await unhook(k);
    await h.click({in: '#nodesBody', sel: 'button'});
    await loaded();
    await online();
    // one step without an answer does not take the nodes off the screen
    k = hook(/GET \/api\/nodes\/sync-status/, 'drop');
    await refresh();
    await h.until(() => /alerts\.json/.test(document.getElementById('nodesBody').innerText));
    h.check('the nodes stay without the sync status', /node-02/.test(await h.text('#nodesBody')) && !/Loading/.test(await h.text('#nodesBody')), await h.text('#nodesBody'));
    await unhook(k);
    await refresh();
    await loaded();
    await online();
  });

  await test('the number of agents opens the agent list', async () => {
    await h.click(WORKER + ' td:nth-child(5) a');
    await h.until(() => document.getElementById('agents-panel').classList.contains('active') && document.querySelectorAll('#agentsBody tr').length > 1);
    const text = await h.text('#agentsBody');
    h.check('only agents of node-02', /dc-01/.test(text) && !/web-01/.test(text), text.slice(0, 300));
    await h.tab('nodes');
    await loaded();
  });

  /* ---- sync detail (needs SSH access to the worker) ---- */

  await test('sync detail', async () => {
    allow(/^\/api\/nodes\/node-02\/sync-detail/, 400, 'GET');
    const item = text => h.click({in: WORKER, sel: '.sync-item', text});
    await item('Groups');
    await h.modalOpen(/^Sync Detail: Groups$/);
    await h.until(() => /SSH not configured/.test(document.getElementById('modalBody').innerText));
    await closeX();
    await set({ssh: 'on'});
    await item('Groups');
    await h.until(() => /Not Synced/.test(document.getElementById('modalBody').innerText));
    const text = await h.text('#modalBody');
    h.check('only on the master', /Only on Master \(1\)/.test(text) && text.includes('+ linux/only-master <b>.conf'), text);
    h.check('only on the worker', /Only on Worker \(1\)/.test(text) && text.includes('- linux/only-worker.conf'), text);
    h.check('different', /Different Content \(1\)/.test(text) && text.includes('~ default/agent.conf'), text);
    h.check('path and node', text.includes(lay.shared) && /Worker Node: node-02/.test(text), text);
    await closeX();
    for (const name of five ? ['Keys'] : ['Keys', 'Rules', 'SCA']) {
      await item(name);
      await h.until(() => /All files are synchronized/.test(document.getElementById('modalBody').innerText));
      h.check(name + ': same on both', /Synced/.test(await h.text('#modalBody')));
      await h.press('Escape');
      await h.modalClosed();
    }
    if (!five) for (const [name, want] of [['Lists', /Only on Master \(1\)/], ['Decoders', /Different Content \(1\)/]]) {
      await item(name);
      await h.until(() => /Not Synced/.test(document.getElementById('modalBody').innerText));
      h.check(name, want.test(await h.text('#modalBody')), await h.text('#modalBody'));
      await closeX();
    }
    let k = hook(/\/sync-detail/, {error: ODD});
    await item('Groups');
    await h.until(() => !!document.querySelector('#modalBody .alert-error'));
    h.check('a refusal, as text', (await h.text('#modalBody')).includes(ODD), await h.text('#modalBody'));
    await closeX();
    await unhook(k);
  });

  await test('a late answer does not write into another dialog', async () => {
    await set({ssh: 'on'});
    const late = async (name, re, open) => {
      const k = hook(re, 'hold'), from = h.mark();
      await open();
      await held(k);
      await closeX();
      await node(MASTER, 'WPK Files');
      await h.until(() => !!document.getElementById('upgradeFilesTable'));
      await unhook(k);
      const q = h.since(from, re)[0];
      for (let i = 0; i < 100 && !q.status; i++) await wait(50);
      h.check(name + ': the answer came', q.status > 0, q);
      await wait(250);
      h.check(name, /^Agent Upgrade Files - node-01$/.test(await title()) && await h.count('#upgradeFilesTable') === 1, await title() + ' ' + (await h.text('#modalBody')).slice(0, 120));
      await closeX();
    };
    await late('sync detail', /\/sync-detail/, () => h.click({in: WORKER, sel: '.sync-item', text: 'Groups'}));
    await late('health', /\/node-02\/daemon-stats/, () => node(WORKER, 'Health'));
    await late('config diff', /\/config-diff/, () => h.click({in: '#nodes-panel', text: 'Config Diff'}));
    await late('files of the other node', /\/node-02\/upgrade-files/, () => node(WORKER, 'WPK Files'));
    // two files asked for, the first answer last: the second stays, and Save would write to its node
    const k = hook(/GET \/api\/nodes\/node-02\/config$/, 'hold');
    await h.click({in: WORKER, sel: 'button[onclick^="showConfigModal"]'});
    await held(k);
    await h.click({in: MASTER, sel: 'button[onclick^="showConfigModal"]'});
    await h.until(() => / - node-01$/.test(document.getElementById('modalTitle').textContent) && !!document.getElementById('configEditorArea'));
    const text = await h.eval(() => configText());
    await unhook(k);
    await wait(900);
    h.equal('the file opened last stays', [await title(), await h.eval(() => currentConfigNode), await h.eval(() => configText()) === text], [CONF + ' - node-01', 'node-01', true]);
    await closeX();
    const k2 = hook(/GET \/api\/nodes\/node-02\/config$/, 'hold');
    await h.click({in: WORKER, sel: 'button[onclick^="showConfigModal"]'});
    await held(k2);
    await h.tab('groups');
    await h.click({in: '#groupsBody', text: 'agent.conf'});
    await h.modalOpen(/^agent\.conf - /);
    const at = await title();
    await unhook(k2);
    await wait(900);
    h.equal('nor does a node replace the file of a group', await title(), at);
    await closeX();
    await h.tab('nodes');
    await loaded();
    await set({ssh: ''});
  });

  /* ---- actions on a node ---- */

  /* The dry-run box is on the agents tab and holds for the nodes as well. */
  const dryRun = async on => {
    const is = () => h.eval(() => document.getElementById('dryRunMode').checked);
    await h.tab('agents');
    if (await is() !== on) await h.click({in: '#agents-panel', sel: 'label.toggle-switch-box', text: 'Dry Run'});
    h.equal('the Dry Run box', await is(), on);
    await h.tab('nodes');
    await loaded();
  };

  if (!five) await test('reconnect the agents of a node', async () => {
    allow(/^\/api\/nodes\/node-0[12]\/reconnect$/, 500, 'POST');
    let from = h.mark();
    await node(WORKER, 'Reconnect');
    h.check('the question names the node', /Reconnect all agents on node "node-02"\?/.test(await h.confirm(false)));
    await h.modalClosed();
    h.equal('Cancel sends nothing', h.since(from, /reconnect/).length, 0);
    await dryRun(true);
    await node(WORKER, 'Reconnect');
    from = h.mark();
    await h.confirm(true);
    let q = await h.api(/POST \/api\/nodes\/node-02\/reconnect/, from);
    h.equal('dry run is sent', q.json, {dry_run: true});
    h.check('says it did nothing', /\[DRY-RUN\] Would reconnect \d+ agents/.test(await h.toast(/DRY-RUN/)));
    await dryRun(false);
    await node(MASTER, 'Reconnect');
    from = h.mark();
    await h.confirm(true);
    q = await h.api(/POST \/api\/nodes\/node-01\/reconnect/, from);
    h.equal('for real', q.json, {dry_run: false});
    h.check('says how many', /Reconnected (\d+)\/\1 agents/.test(await h.toast(/Reconnected/)));
    await set({reconnect_fail: ODD});
    await node(MASTER, 'Reconnect');
    await h.confirm(true);
    await h.until(() => !!document.querySelector('.toast'));
    h.equal('a refusal is an error', await h.eval(() => [...document.querySelectorAll('.toast')].map(t => t.className)), ['toast error']);
    h.check('with the reason, as text', (await h.toast(/x/)).includes(ODD));
    allow(/^\/api\/nodes\/node-01\/reconnect$/, 502, 'POST');
    await set({reconnect_fail: '', reconnect_none: ODD});
    await node(MASTER, 'Reconnect');
    await h.confirm(true);
    h.check('none of them reconnected: not a success', (await h.toast(/No agent on/)).includes("No agent on 'node-01' was reconnected: " + ODD));
    await set({reconnect_none: ''});
  });

  if (five) await test('reload the manager on every node', async () => {
    allow(/^\/api\/cluster\/reload$/, 500, 'POST');
    let from = h.mark();
    await h.click({in: '#nodes-panel', text: 'Reload manager'});
    h.check('the question', /Reload the manager on every node\?/.test(await h.confirm(false)));
    h.equal('Cancel sends nothing', h.since(from, /cluster\/reload/).length, 0);
    await h.click({in: '#nodes-panel', text: 'Reload manager'});
    from = h.mark();
    await h.confirm(true);
    const q = await h.api(/POST \/api\/cluster\/reload/, from);
    h.equal('every node', q.json, {nodes: []});
    await h.toast(/Restart request sent to all specified nodes/);
    await set({reload_fail: ODD});
    await h.click({in: '#nodes-panel', text: 'Reload manager'});
    await h.confirm(true);
    h.check('a refusal, as text', (await h.toast(/<b>x/)).includes(ODD));
    await set({reload_fail: ''});
  });

  await test('restart a node', async () => {
    allow(/^\/api\/nodes\/node-0[12]\/restart$/, 500, 'POST');
    allow(/^\/api\/nodes\/node-02\/restart$/, 400, 'POST');
    let from = h.mark();
    await node(MASTER, 'Restart');
    h.check('the question names the node', /on node "node-01"\?/.test(await h.confirm(false)));
    h.equal('Cancel sends nothing', h.since(from, /restart/).length, 0);
    // closing the question by its cross is a no as well, and the next one works
    await node(MASTER, 'Restart');
    await h.modalOpen(/^Confirm$/);
    await closeX();
    h.equal('the cross sends nothing', h.since(from, /restart/).length, 0);
    await board('get=commands');
    await set({services_down: 1});
    await node(MASTER, 'Restart');
    from = h.mark();
    await h.confirm(true);
    await h.modalOpen(/^Restarting node-01$/);
    await h.api(/POST \/api\/nodes\/node-01\/restart/, from);
    await h.toast(/Services restarted successfully on node-01/);
    await h.modalClosed();
    h.equal('what the server ran', (await board('get=commands')).commands.trim().split('\n').filter(l => /restart/.test(l)), ['systemctl restart wazuh-manager']);
    h.check('the state was asked for', h.since(from, /GET \/api\/nodes\/services/).length > 0, h.since(from).map(r => r.path));
    await loaded();
    // a user who closes the dialog and goes on is left alone
    await node(MASTER, 'Restart');
    await h.confirm(true);
    await h.until(() => /Services restarting|Waiting for services/.test(document.getElementById('modalBody').innerText));
    await closeX();
    await node(WORKER, 'Health');
    await h.toast(/Services restarted successfully on node-01/);
    h.check('the other dialog stays', /^Health - node-02$/.test(await title()) && await h.count('#modal.show') === 1, await title());
    await closeX();
    await loaded();
  });

  await test('a restart that fails', async () => {
    await set({systemctl_fail: ODD, control_fail: ODD});
    await node(MASTER, 'Restart');
    await h.confirm(true);
    h.check('the reason, as text', (await h.toast(/Error/)).includes(ODD));
    await h.modalClosed();
    await set({systemctl_fail: '', control_fail: ''});
    // no answer at all
    const k = hook(/POST \/api\/nodes\/node-01\/restart/, 'drop');
    await node(MASTER, 'Restart');
    await h.confirm(true);
    await h.toast(/Failed to restart services/);
    await h.modalClosed();
    await unhook(k);
    await node(MASTER, 'Health');
    await closeX();
    await online();
    // a worker without SSH access: the guide
    await node(WORKER, 'Restart');
    await h.confirm(true);
    await h.modalOpen(/^SSH Setup Guide - node-02$/);
    await closeX();
    // over SSH
    await set({ssh: 'on'});
    await board('get=commands');
    await node(WORKER, 'Restart');
    await h.confirm(true);
    await h.toast(/Services restarted successfully on node-02/);
    const ran = (await board('get=commands')).commands;
    h.check('on the worker over SSH', /ssh root@10\.0\.1\.11 systemctl restart wazuh-manager/.test(ran), ran);
    await set({ssh_fail: ODD});
    await node(WORKER, 'Restart');
    await h.confirm(true);
    await h.until(() => /SSH Setup Guide/.test(document.getElementById('modalTitle').textContent) || !!document.querySelector('.toast.error'));
    h.check('no success notice', !(await h.count('.toast.success')));
    await set({ssh: '', ssh_fail: ''});
    await loaded();
  });

  await test('a node that does not come back', async () => {
    // the page waits a minute; its two waiting times are shortened here
    await h.eval(() => { const real = window.__realTimeout = window.setTimeout; window.setTimeout = (f, t, ...a) => real(f, t === 2000 || t === 3000 ? 10 : t, ...a); });
    await set({services_down: 1000});
    await node(MASTER, 'Restart');
    const from = h.mark();
    await h.confirm(true);
    await h.toast(/may still be starting up/);
    await h.modalClosed();
    h.check('asked again and again', h.since(from, /GET \/api\/nodes\/services/).length >= 30);
    await h.eval(() => { window.setTimeout = window.__realTimeout; });
    await set({services_down: ''});
    await h.click({in: '#nodes-panel', text: 'Refresh'});
    await loaded();
  });

  /* ---- the manager configuration ---- */

  const editorText = () => h.eval(() => configEditor ? configEditor.getValue() : document.getElementById('configEditorArea').value);
  const openConfig = async row => {
    await node(row, CONF);
    await h.modalOpen(new RegExp('^' + CONF.replace('.', '\\.') + ' - node-0'));
    await h.until(() => !!document.querySelector('#modalBody .CodeMirror'));
  };
  const typeInEditor = async text => {          // at the end of the text, as a person does
    await h.click('#modalBody .CodeMirror');
    await h.page.keyboard.down('Control');
    await h.page.keyboard.press('End');
    await h.page.keyboard.up('Control');
    await h.page.keyboard.type(text);
    await wait(60);
  };
  const editing = async on => {
    h.equal(on ? 'editing: Cancel, Save, Undo, Redo' : 'reading: Edit only',
      [await h.count('#configEditBtn'), await h.count('#configCancelBtn'), await h.count('#configSaveBtn'), await h.count('#configToolbar')], on ? [0, 1, 1, 1] : [1, 0, 0, 0]);
  };

  await test('the configuration: read, edit, cancel', async () => {
    await openConfig(MASTER);
    const text = await editorText();
    h.check('the file of this node', /<node_name>node-01<\/node_name>/.test(text) && text.includes('<!-- <b>marker</b> of node-01 -->'), text.slice(0, 200));
    h.check('its path', (await h.text('#modalBody')).includes(lay.conf), await h.text('#modalBody'));
    await editing(false);
    await typeInEditor('no');
    h.equal('read only', await editorText(), text);
    await h.click(foot('Download'));
    let d = await last();
    h.equal('Download', [d.name, d.text === text], ['node-01_' + CONF, true]);
    await h.click(foot('Edit'));
    await h.toast(/Edit mode enabled/);
    await editing(true);
    await typeInEditor('<!-- mine -->');
    h.check('typed', (await editorText()).endsWith('<!-- mine -->'));
    await h.click({in: '#configToolbar', text: 'Undo'});
    h.check('Undo', !(await editorText()).endsWith('<!-- mine -->'));
    await h.click({in: '#configToolbar', text: 'Redo'});
    h.check('Redo', (await editorText()).endsWith('<!-- mine -->'));
    await h.click(foot('Download'));
    d = await last();
    h.check('Download gives the text on screen', d.text.endsWith('<!-- mine -->'));
    for (const [how, leave] of [['Cancel', () => h.click(foot('Cancel'))], ['the cross', () => h.click('.modal-close')], ['Escape', () => h.press('Escape')]]) {
      await leave();
      h.check(how + ' asks', /^Your changes are not saved\. Discard them\?$/.test(await h.confirm(false)));
      await h.modalOpen(/ - node-01$/);
      h.check(how + ': No keeps the text', (await editorText()).endsWith('<!-- mine -->'));
      await editing(true);
    }
    await h.click(foot('Cancel')); await h.confirm(true);
    await h.toast(/Edit cancelled/);
    h.equal('Cancel takes the changes back', await editorText(), text);
    await editing(false);
    await closeX();
    h.equal('nothing was saved', (await board('file=' + rel(lay.conf))).text, text);
  });

  /* what is saved, with the signature of what was opened checked for being there */
  const sent = q => { const {base, ...rest} = q.json; h.check('names what was opened', /^[0-9a-f]{64}$/.test(base), base); return rest; };
  await test('the configuration saved by two people', async () => {
    allow(/^\/api\/nodes\/node-01\/config$/, 409, 'PUT');
    await openConfig(MASTER);
    const before = await editorText();
    await h.click(foot('Edit'));
    await typeInEditor('<!-- mine -->');
    const put = text => h.eval(async t => (await fetch('/api/nodes/node-01/config', {method: 'PUT', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({content: t})})).status, text);
    h.equal('the other person saves', await put(before + '<!-- theirs -->'), 200);
    const file = async () => (await board('file=' + rel(lay.conf))).text;
    const again = () => h.until(() => /Replace their version with yours\? A copy of theirs/.test(document.getElementById('modalBody').innerText));
    await h.click(foot('Save')); await again();
    await h.click({in: '#modalFooter', text: 'Cancel'});
    await h.until(() => /Nothing was saved/.test((document.getElementById('configSaveResult') || {}).innerText || ''));
    h.check('No: their file stays, my text too', /theirs/.test(await file()) && /mine/.test(await editorText()));
    await h.click(foot('Save')); await again();
    await h.click({in: '#modalFooter', text: 'Confirm'});
    await h.until(() => /saved successfully/.test((document.getElementById('configSaveResult') || {}).innerText || ''));
    h.check('Yes: my text is the file', /mine/.test(await file()) && !/theirs/.test(await file()));
    await closeX();
    h.equal('put back', await put(before), 200);
  });

  await test('the configuration: save', async () => {
    await openConfig(MASTER);
    const before = await editorText();
    await h.click(foot('Edit'));
    await typeInEditor('<!-- <b>saved</b> -->\n');
    const text = await editorText();
    const dry = on => h.eval(v => { document.getElementById('dryRunMode').checked = v; }, on);
    await dry(true);
    h.equal('a dry run is asked for', sent(await h.clickApi(foot('Save'), /PUT \/api\/nodes\/node-01\/config$/)), {content: text, dry_run: true});
    await h.toast(/\[DRY-RUN\] Would save the config of node 'node-01'/);
    h.equal('it writes nothing and keeps the text', [(await board('file=' + rel(lay.conf))).text, await editorText()], [before, text]);
    await dry(false);
    const q = await h.clickApi(foot('Save'), /PUT \/api\/nodes\/node-01\/config$/);
    h.equal('sent', sent(q), {content: text, dry_run: false});
    await h.toast(/Config saved! Remember to restart services\./);
    const result = await h.text('#configSaveResult');
    h.check('says so, and where the backup is', /Config saved successfully!/.test(result) && result.includes('Backup: ' + lay.backup + '/' + CONF + '.'), result);
    h.equal('the file', (await board('file=' + rel(lay.conf))).text, text);
    const backup = result.match(/Backup: (\S+)/);
    h.equal('the backup is the old file', backup && (await board('file=' + rel(backup[1]))).text, before);
    // Cancel after saving goes back to what is saved, not to the text from before
    await typeInEditor('<!-- not saved -->');
    await h.click(foot('Cancel')); await h.confirm(true);
    await editing(false);
    h.equal('Cancel after Save', await editorText(), text);
    // somebody else saved, and the answer about it comes after the text was discarded: no question, nothing replaced
    allow(/^\/api\/nodes\/node-01\/config$/, 409, 'PUT');
    await h.click(foot('Edit'));
    const other = text + '<!-- other -->\n';
    await h.eval(t => fetch('/api/nodes/node-01/config', {method: 'PUT', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({content: t})}), other);
    await typeInEditor('<!-- gone -->');
    const late = hook(/PUT \/api\/nodes\/node-01\/config/, 'hold');
    await h.click(foot('Save')); await held(late);
    await h.click(foot('Cancel')); await h.confirm(true);
    await editing(false);
    await unhook(late); await wait(900);
    h.check('no question about a text that was discarded', /^ossec\.conf|node-01/.test(await h.text('#modalTitle')) && !/Replace their version/.test(await h.text('#modalBody')), await h.text('#modalTitle'));
    h.equal('their version stays', (await board('file=' + rel(lay.conf))).text, other);
    await h.eval(t => fetch('/api/nodes/node-01/config', {method: 'PUT', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({content: t})}), text);
    await h.click('.modal-close'); await h.modalClosed();
    await openConfig(MASTER);
    // refused
    await h.click(foot('Edit'));
    await h.eval(() => configEditor.setValue('   '));
    const from = h.mark();
    await h.click(foot('Save'));
    await h.toast(/Config cannot be empty/);
    h.equal('an empty text is not sent', h.since(from, /PUT/).length, 0);
    await h.eval(() => configEditor.setValue('<never saved/>'));
    let k = hook(/PUT \/api\/nodes\/node-01\/config$/, {error: ODD});
    await h.click(foot('Save'));
    await h.until(() => /x/.test(document.getElementById('configSaveResult').innerText));
    h.equal('the reason, as text', await h.text('#configSaveResult'), 'Error: ' + ODD);
    await unhook(k);
    k = hook(/PUT \/api\/nodes\/node-01\/config$/, 'drop');
    await h.click(foot('Save'));
    await h.until(() => /Failed to save config/.test(document.getElementById('configSaveResult').innerText));
    await unhook(k);
    h.equal('the file did not change', (await board('file=' + rel(lay.conf))).text, text);
    await h.press('Escape'); await h.confirm(true);
    await h.modalClosed();
    await online();
    await board('put=' + rel(lay.conf) + '&text=' + encodeURIComponent(before));
    await openConfig(MASTER);
    h.equal('the next dialog reads the file again', await editorText(), before);
    await closeX();
  });

  await test('the configuration: validate', async () => {
    allow(/^\/api\/nodes\/node-01\/config$/, 404, 'GET');
    await openConfig(MASTER);
    await h.click(foot('Validate'));
    await h.toast(/Configuration is valid/);
    h.equal('valid', await h.text('#configSaveResult'), 'Configuration is valid');
    await set({validation_fail: ODD});
    await h.click(foot('Validate'));
    await h.until(() => /Configuration is invalid|<b>x/.test(document.getElementById('configSaveResult').innerText));
    h.check('invalid, with the reason as text', (await h.text('#configSaveResult')).includes(ODD), await h.text('#configSaveResult'));
    await set({validation_fail: ''});
    const k = hook(/\/config\/validate/, 'drop');
    await h.click(foot('Validate'));
    await h.until(() => /Validation failed/.test(document.getElementById('configSaveResult').innerText));
    await unhook(k);
    await closeX();
    await online();
    // the file cannot be read
    await board('move=' + rel(lay.conf) + '&to=away.conf');
    await node(MASTER, CONF);
    const why = await h.toast(/not found|No such file|does not exist/i);
    h.check('names the file', why.includes(CONF), why);
    h.equal('no dialog', await h.count('#modal.show'), 0);
    await board('move=away.conf&to=' + rel(lay.conf));
  });

  await test('the configuration: reload the ruleset', async () => {
    await openConfig(MASTER);
    h.equal('only where the version can do it', await h.count('#modalFooter button[onclick^="reloadNodeRuleset"]'), five ? 0 : 1);
    if (five) { await closeX(); return; }
    allow(/^\/api\/nodes\/node-01\/reload-ruleset$/, 400, 'PUT');
    await h.click(foot('Edit'));
    await typeInEditor('<!-- unsaved -->');
    const text = await editorText();
    let from = h.mark();
    await h.click(foot('Reload Ruleset'));
    h.check('the question', /Reload the ruleset on "node-01"\?/.test(await h.confirm(false)));
    await h.modalOpen(/^ossec\.conf - node-01$/);
    h.equal('Cancel sends nothing', h.since(from, /reload-ruleset/).length, 0);
    h.equal('and the edited text is still there', await editorText(), text);
    await editing(true);
    await h.click(foot('Reload Ruleset'));
    from = h.mark();
    await h.confirm(true);
    await h.api(/PUT \/api\/nodes\/node-01\/reload-ruleset/, from);
    await h.toast(/Ruleset reloaded on node-01/);
    await h.modalOpen(/^ossec\.conf - node-01$/);
    h.equal('the edited text after the reload', await editorText(), text);
    await typeInEditor('!');
    h.equal('and it can be edited', await editorText(), text + '!');
    await set({reload_fail: ODD});
    await h.click(foot('Reload Ruleset'));
    await h.confirm(true);
    h.check('a refusal, as text', (await h.toast(/x/)).includes(ODD));
    await set({reload_fail: '', reload_warning: ODD});
    await h.modalOpen(/^ossec\.conf - node-01$/);
    await h.click(foot('Reload Ruleset'));
    await h.confirm(true);
    await h.until(() => /analysisd reported the following/.test(document.getElementById('configSaveResult').innerText));
    h.check('the warning, as text', (await h.text('#configSaveResult')).includes(ODD), await h.text('#configSaveResult'));
    h.equal('the edited text is still there', await editorText(), text + '!');
    await h.click('.modal-close'); await h.confirm(true); await h.modalClosed();
    await set({reload_warning: ''});
  });

  await test('the configuration of a worker', async () => {
    allow(/^\/api\/nodes\/node-02\/config$/, 400, 'GET');
    await node(WORKER, CONF);
    await h.modalOpen(/^SSH Setup Guide - node-02$/);
    await closeX();
    await set({ssh: 'on'});
    await openConfig(WORKER);
    h.check('its own file', /<node_name>node-02<\/node_name>/.test(await editorText()));
    await h.click(foot('Edit'));
    await typeInEditor('<!-- w -->\n');
    await h.clickApi(foot('Save'), /PUT \/api\/nodes\/node-02\/config$/);
    await h.toast(/Config saved!/);
    h.check('saved on the worker', (await board('file=worker/' + rel(lay.conf))).text.endsWith('<!-- w -->\n'));
    h.check('not on the master', !(await board('file=' + rel(lay.conf))).text.includes('<!-- w -->'));
    await closeX();
    await set({ssh: ''});
  });

  /* ---- SSH guide ---- */

  await test('the SSH guide and its copy buttons', async () => {
    await node(WORKER, CONF);
    await h.modalOpen(/^SSH Setup Guide - node-02$/);
    const copy = n => h.click({in: '#modalBody', sel: 'button[data-copy]', nth: n});
    const want = [/^ssh-keygen -t ed25519 /, /^ssh-copy-id .* root@10\.0\.1\.11$/, /root@10\.0\.1\.11 "hostname"$/,
      /^ssh:\n  enabled: true\n  key_file: \S+\n  nodes:\n    node-02:\n      host: 10\.0\.1\.11\n      user: root$/];
    for (let i = 0; i < 4; i++) {
      await copy(i);
      await h.toast(/Copied to clipboard/);
      h.check('copy ' + (i + 1), want[i].test(await h.copied()), await h.copied());
    }
    h.equal('four commands', await h.count('#modalBody button[data-copy]'), 4);
    // the browser refuses, and a page over plain HTTP has no clipboard object at all: the old way
    for (const [name, prepare] of [
      ['refused', () => { window.__e2e.refuseClipboard = true; }],
      ['no clipboard object', () => { Object.defineProperty(navigator, 'clipboard', {value: undefined, configurable: true}); }]]) {
      await h.eval(prepare);
      await h.eval(() => { window.__old = document.execCommand; document.execCommand = c => { window.__copiedOld = c + ':' + document.activeElement.value; return true; }; });
      await copy(1);
      await h.toast(/Copied to clipboard/);
      h.check(name + ': copied the old way', /^copy:ssh-copy-id /.test(await h.eval(() => window.__copiedOld)), await h.eval(() => window.__copiedOld));
      await h.eval(() => { document.execCommand = () => false; });
      await copy(2);
      await h.toast(/Failed to copy to clipboard/);
      await h.eval(() => { document.execCommand = window.__old; });
    }
    h.equal('no text field left behind', await h.eval(() => document.querySelectorAll('body > textarea').length), 0);
    await closeX();
    await h.goto('/');
    await h.tab('nodes');
    await loaded();
  });

  /* ---- e-mail alerts ---- */

  if (!five) await test('e-mail alerts: the list and the form', async () => {
    allow(/^\/api\/nodes\/node-01\/email-alerts$/, 400, 'PUT');
    await node(MASTER, 'Email Alerts');
    await h.modalOpen(/^Email Alerts - node-01$/);
    const rows = () => h.eval(() => [...document.querySelectorAll('#modalBody tbody tr')].map(r => [...r.cells].slice(0, 7).map(c => c.innerText.trim())));
    h.equal('the rule in the file', await rows(), [['noc@example.com', '501, 502', '', '', '', 'sms', 'no_delay']]);
    h.check('the global settings', /192\.0\.2\.25.*wazuh@example\.com.*soc@example\.com/.test(await h.text('#modalBody')), await h.text('#modalBody'));
    await h.click(inBody('Add Rule'));
    h.equal('the form', await h.text('#emailAlertFormTitle'), 'Add Rule');
    const save = {in: '#emailAlertFormArea', text: 'Save'};
    const why = async (name, want) => {
      const from = h.mark();
      await h.click(save);
      h.equal(name, await h.text('#emailAlertFormResult'), want);
      h.equal(name + ': not sent', h.since(from, /PUT/).length, 0);
    };
    await why('no recipient', 'Recipient email is required');
    await h.fill('#eaEmailTo', 'a@example.com, <b>no</b>');
    await why('a wrong recipient', 'Invalid email format: <b>no</b>');
    await h.fill('#eaEmailTo', 'a@example.com, b@example.com');
    await h.fill('#eaRuleId', '57x');
    await why('a wrong rule ID', 'Rule ID can only contain numbers and commas');
    await h.fill('#eaRuleId', '');
    for (const bad of ['0', '17']) {
      await h.fill('#eaLevel', bad);
      await why('level ' + bad, 'Level must be between 1 and 16');
    }
    await h.fill('#eaLevel', '');
    let q = await h.clickApi(save, /PUT \/api\/nodes\/node-01\/email-alerts/);
    h.check('no condition at all: refused by the server', q.status === 400 && /No filter specified/.test(await h.text('#emailAlertFormResult')), await h.text('#emailAlertFormResult'));
    await h.fill('#eaRuleId', '5760, 99');
    q = await h.clickApi(save, /PUT \/api\/nodes\/node-01\/email-alerts/);
    h.check('an unknown rule', q.status === 400 && /Rule ID 99 not found/.test(await h.text('#emailAlertFormResult')), await h.text('#emailAlertFormResult'));
    await h.fill('#eaRuleId', '');
    await h.fill('#eaGroup', '<b>none</b>');
    q = await h.clickApi(save, /PUT \/api\/nodes\/node-01\/email-alerts/);
    h.check('an unknown group, as text', q.status === 400 && (await h.text('#emailAlertFormResult')).includes('<b>none</b>'), await h.text('#emailAlertFormResult'));
    await h.fill('#eaGroup', '');
    await h.fill('#eaRuleId', '5760');
    await h.fill('#eaLevel', '7', {keys: true});
    await h.fill('#eaEventLocation', `web & <b>db</b>`);
    await h.select('#eaFormat', 'full');
    await h.tick('#eaDoNotDelay', true);
    await h.tick('#eaDoNotGroup', true);
    q = await h.clickApi(save, /PUT \/api\/nodes\/node-01\/email-alerts/);
    h.equal('sent', q.json.alerts[1], {email_to: ['a@example.com', 'b@example.com'], rule_id: '5760', level: 7, group: '', event_location: 'web & <b>db</b>', format: 'full', do_not_delay: true, do_not_group: true});
    await h.toast(/Email alert rule saved!/);
    const added = ['a@example.com, b@example.com', '5760', '7', '', 'web & <b>db</b>', 'full', 'no_delay, no_group'];
    h.equal('in the list', (await rows())[1], added);
    await closeX();
    await node(MASTER, 'Email Alerts');
    await h.modalOpen(/^Email Alerts/);
    h.equal('read back from the file', (await rows())[1], added);
    h.check('the rest of the file is untouched', /<!-- <b>marker<\/b> of node-01 -->/.test((await board('file=' + rel(lay.conf))).text));
  });

  if (!five) await test('e-mail alerts saved by two people', async () => {
    allow(/^\/api\/nodes\/node-01\/email-alerts$/, 409, 'PUT');
    const other = change => h.eval(async c => {
      const at = '/api/nodes/node-01/email-alerts', now = (await (await fetch(at)).json()).alerts;
      const put = await fetch(at, {method: 'PUT', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({alerts: c ? now.concat([{email_to: ['theirs@example.com'], rule_id: '5760'}]) : now.filter(x => x.email_to[0] !== 'theirs@example.com')})});
      return put.status;
    }, change);
    const count = () => h.count('#modalBody tbody tr');
    await node(MASTER, 'Email Alerts');
    await h.modalOpen(/^Email Alerts/);
    const n = await count();
    h.equal('the other person saves', await other(true), 200);
    await h.click({in: `#modalBody tbody tr:nth-child(${n})`, sel: 'button[title="Delete"]'});
    await h.confirm(true);
    await h.toast(/Someone else changed the e-mail alert rules after you opened them/);
    await h.until(k => document.querySelectorAll('#modalBody tbody tr').length === k, n + 1);
    h.check('nothing is lost, theirs is listed', (await h.text('#modalBody')).includes('theirs@example.com'));
    h.equal('put back', await other(false), 200);
    await closeX();
  });

  if (!five) await test('e-mail alerts: change and delete', async () => {
    await node(MASTER, 'Email Alerts');
    await h.modalOpen(/^Email Alerts/);
    const count = () => h.count('#modalBody tbody tr');
    const row = (n, what) => ({in: `#modalBody tbody tr:nth-child(${n})`, sel: `button[title="${what}"]`});
    await h.click(row(2, 'Edit'));
    h.equal('Edit Rule #2', await h.text('#emailAlertFormTitle'), 'Edit Rule #2');
    h.equal('the values', await h.eval(() => ['eaEmailTo', 'eaRuleId', 'eaLevel', 'eaGroup', 'eaEventLocation', 'eaFormat'].map(i => document.getElementById(i).value).concat([eaDoNotDelay.checked, eaDoNotGroup.checked])),
      ['a@example.com, b@example.com', '5760', '7', '', 'web & <b>db</b>', 'full', true, true]);
    await h.click({in: '#emailAlertFormArea', text: 'Cancel'});
    h.equal('Cancel hides the form', await h.count('#emailAlertFormArea'), 0);
    await h.click(row(2, 'Edit'));
    await h.fill('#eaLevel', '9');
    await h.select('#eaFormat', '');
    await h.tick('#eaDoNotGroup', false);
    let k = hook(/PUT .*email-alerts/, 'drop');
    await h.click({in: '#emailAlertFormArea', text: 'Save'});
    await h.until(() => /Failed to save/.test(document.getElementById('emailAlertFormResult').innerText));
    await unhook(k);
    const q = await h.clickApi({in: '#emailAlertFormArea', text: 'Save'}, /PUT .*email-alerts/);
    h.equal('the changed rule', [q.json.alerts.length, q.json.alerts[1].level, q.json.alerts[1].format, q.json.alerts[1].do_not_group], [2, 9, '', false]);
    await h.toast(/Email alert rule saved!/);
    // delete: No, refused, Yes; the list is there after each
    let from = h.mark();
    await h.click(row(2, 'Delete'));
    h.check('the question names the rule', /a@example\.com, b@example\.com \(Rule: 5760\)/.test(await h.confirm(false)));
    await h.modalOpen(/^Email Alerts/);
    h.equal('Cancel keeps it', [await count(), h.since(from, /PUT/).length], [2, 0]);
    k = hook(/PUT .*email-alerts/, {error: ODD});
    await h.click(row(2, 'Delete'));
    await h.confirm(true);
    h.check('a refusal, as text', (await h.toast(/<b>x/)).includes(ODD));
    await unhook(k);
    await h.modalOpen(/^Email Alerts/);
    h.equal('still two', await count(), 2);
    await h.click(row(2, 'Delete'));
    from = h.mark();
    await h.confirm(true);
    const del = await h.api(/PUT .*email-alerts/, from);
    h.equal('the other rule stays', del.json.alerts.map(a => a.rule_id), ['501, 502']);
    await h.toast(/Email alert rule deleted/);
    await h.modalOpen(/^Email Alerts/);
    h.equal('one left', await count(), 1);
    await h.click(row(1, 'Delete'));
    await h.confirm(true);
    await h.toast(/Email alert rule deleted/);
    await h.modalOpen(/^Email Alerts/);
    h.check('the empty list says what to do', /No email alert rules configured/.test(await h.text('#modalBody')));
    await h.click(inBody('Add Rule'));
    await h.fill('#eaEmailTo', 'noc@example.com');
    await h.fill('#eaRuleId', '501, 502');
    await h.click({in: '#emailAlertFormArea', text: 'Save'});
    await h.toast(/Email alert rule saved!/);
    await h.press('Escape');
    await h.modalClosed();
    await online();
  });

  if (!five) await test('e-mail alerts: copy to the workers', async () => {
    allow(/^\/api\/nodes\/node-02\/email-alerts$/, 400, 'PUT');
    await node(MASTER, 'Email Alerts');
    await h.modalOpen(/^Email Alerts/);
    const from = h.mark();
    await h.click(inBody('Sync to All Workers'));
    h.check('the question names the nodes', /node-02/.test(await h.confirm(false)));
    await h.modalOpen(/^Email Alerts/);
    h.equal('Cancel sends nothing', h.since(from, /PUT/).length, 0);
    await h.click(inBody('Sync to All Workers'));
    await h.confirm(true);
    h.check('the reason of the failure is shown', /node-02.*requires SSH/.test(await h.toast(/0 succeeded, 1 failed/)));
    await h.modalOpen(/^Email Alerts/);
    await set({ssh: 'on'});
    await h.click(inBody('Sync to All Workers'));
    await h.confirm(true);
    await h.toast(/Successfully synced to 1 worker node\(s\)!/);
    await h.modalOpen(/^Email Alerts/);
    h.check('in the file of the worker', /<email_alerts>[\s\S]*noc@example\.com[\s\S]*<\/email_alerts>/.test((await board('file=worker/' + rel(lay.conf))).text));
    await closeX();
    await set({ssh: ''});
  });

  if (!five) await test('e-mail alerts: other states of the file', async () => {
    allow(/^\/api\/nodes\/node-01\/email-alerts$/, 404, 'GET');
    const keep = (await board('file=' + rel(lay.conf))).text;
    await board('put=' + rel(lay.conf) + '&text=' + encodeURIComponent('<ossec_config>\n<global><email_notification>no</email_notification></global>\n</ossec_config>\n'));
    await node(MASTER, 'Email Alerts');
    await h.modalOpen(/^Email Alerts/);
    h.check('no mail server set up', /Global Email Not Configured/.test(await h.text('#modalBody')), await h.text('#modalBody'));
    await closeX();
    const k = hook(/GET .*email-alerts/, {error: ODD});
    await node(MASTER, 'Email Alerts');
    h.check('a refusal, as text', (await h.toast(/<b>x/)).includes(ODD));
    h.equal('no dialog', await h.count('#modal.show'), 0);
    await unhook(k);
    await board('move=' + rel(lay.conf) + '&to=away.conf');
    await node(MASTER, 'Email Alerts');
    await h.toast(/not found|No such file|not exist/i);
    await board('put=' + rel(lay.conf) + '&text=' + encodeURIComponent(keep));
  });

  /* ---- log viewer ---- */

  const logText = () => h.eval(() => logViewerEditor ? logViewerEditor.getValue() : document.getElementById('logViewerArea').value);
  const lines = async () => (await logText()).split('\n').filter(Boolean).length;
  const openLog = async (row, name) => {
    await node(row, name);
    await h.modalOpen(new RegExp('^' + name.replace('.', '\\.') + ' - node-0'));
    await h.until(() => !!document.querySelector('#modalBody .CodeMirror'));
  };

  await test('the log viewer: four files', async () => {
    for (const name of ['archives.log', 'archives.json', 'alerts.log', 'alerts.json']) {
      await openLog(MASTER, name);
      h.check(name + ': the last 100 lines', await lines() === 100 && /line 260 /.test(await logText()), await lines());
      h.check(name + ': its path', (await h.text('#modalBody')).includes(lay.logs + '/' + name.split('.')[0] + '/' + name), await h.text('#modalBody'));
      await h.click(foot('Download'));
      const d = await last();
      h.equal(name + ': Download', [d.name, d.text === await logText()], ['node-01_' + name, true]);
      await closeX();
    }
  });

  await test('the log viewer: lines, refresh, wrap', async () => {
    allow(/^\/api\/nodes\/node-01\/logs\/archives\/log/, 404, 'GET');
    await openLog(MASTER, 'archives.log');
    await h.select('#logLinesSelect', '500');
    await h.toast(/Content refreshed \(500 lines\)/);
    h.equal('all 260 lines', await lines(), 260);
    for (const n of ['1000', '5000', '10000', '100']) {
      const from = h.mark();
      await h.select('#logLinesSelect', n);
      await h.api(new RegExp('GET .*lines=' + n + '$'), from);
      await h.toast(new RegExp('Content refreshed \\(' + n + ' lines\\)'));
    }
    h.equal('100 again', await lines(), 100);
    h.equal('not wrapped', await h.eval(() => logViewerEditor.getOption('lineWrapping')), false);
    await h.tick('#logWrapToggle', true);
    h.equal('wrapped', await h.eval(() => logViewerEditor.getOption('lineWrapping')), true);
    await h.tick('#logWrapToggle', false);
    h.equal('and back', await h.eval(() => logViewerEditor.getOption('lineWrapping')), false);
    const file = rel(lay.logs) + '/archives/archives.log', keep = (await board('file=' + file)).text;
    await board('put=' + file + '&text=' + encodeURIComponent('one new line\n'));
    await h.click(inBody('Refresh'));
    await h.toast(/Content refreshed/);
    h.equal('the file as it is now', (await logText()).trim(), 'one new line');
    await board('move=' + file + '&to=away.log');
    await h.click(inBody('Refresh'));
    await h.toast(/not found/i);
    h.equal('the text stays when it fails', (await logText()).trim(), 'one new line');
    await closeX();
    await node(MASTER, 'archives.log');
    await h.toast(/not found/i);
    h.equal('no dialog', await h.count('#modal.show'), 0);
    await board('put=' + file + '&text=' + encodeURIComponent(keep));
    const k = hook(/GET .*\/logs\/archives\/log/, {error: ODD});
    await node(MASTER, 'archives.log');
    h.check('a refusal, as text', (await h.toast(/<b>x/)).includes(ODD));
    await unhook(k);
  });

  await test('the log viewer: a JSON line opens below itself', async () => {
    await openLog(MASTER, 'alerts.json');
    const visible = () => h.count('#modalBody .json-expand-marker');
    await h.until(() => document.querySelectorAll('#modalBody .json-expand-marker').length > 3);
    const opened = '#modalBody .json-expanded-widget';
    const nth = n => ({in: '#modalBody', sel: '.json-expand-marker', nth: n});
    const n = await visible();
    // the line before the last one is no JSON
    const bad = await h.eval(() => [...document.querySelectorAll('#modalBody .json-expand-marker')].filter(e => e.getClientRects().length).findIndex(e => /broken/.test(e.closest('.CodeMirror-gutter-wrapper').parentElement.innerText)));
    h.check('the broken line is on screen', bad >= 0, n);
    await h.click(nth(bad));
    await h.toast(/Invalid JSON/);
    h.equal('nothing opened', await h.count(opened), 0);
    await h.click(nth(bad - 1));
    await h.until(s => !!document.querySelector(s), opened);
    const text = await h.text(opened);
    h.check('every value', /"id": "5760"/.test(text) && /"level": 5/.test(text) && /"mail": false/.test(text) && /"note": null/.test(text), text);
    h.check('as text, not as page', text.includes('<img src=x onerror=window.__xss=1>') && !(await h.count(opened + ' img')) && !(await h.eval(() => window.__xss)), text);
    await h.click({in: '#modalBody', sel: '.json-expand-marker.expanded'});
    h.equal('closed again', await h.count(opened), 0);
    await h.click(nth(bad - 1));
    await h.until(s => !!document.querySelector(s), opened);
    await h.click(inBody('Refresh'));
    await h.toast(/Content refreshed/);
    h.equal('Refresh closes it', await h.count(opened), 0);
    await h.until(() => document.querySelectorAll('#modalBody .json-expand-marker').length > 3);
    await closeX();
  });

  await test('the log viewer: a worker', async () => {
    allow(/^\/api\/nodes\/node-02\/logs\/alerts\/log/, 400, 'GET');
    await set({ssh: 'on'});
    await h.click({in: '#nodes-panel', text: 'Refresh'});
    await h.until(() => /alerts\.json/.test(document.querySelector('#nodesBody tr:nth-child(2)')?.innerText));
    await set({ssh: ''});
    await node(WORKER, 'alerts.log');
    await h.modalOpen(/^SSH Setup Guide - node-02$/);
    h.check('the guide has the address', /root@10\.0\.1\.11/.test(await h.text('#modalBody')), (await h.text('#modalBody')).slice(0, 600));
    await closeX();
    await set({ssh: 'on'});
    await openLog(WORKER, 'alerts.log');
    h.equal('its file', await lines(), 100);
    await closeX();
    await set({ssh: ''});
  });

  /* ---- downloads, upgrade files ---- */

  await test('download the cluster key', async () => {
    allow(/^\/api\/nodes\/node-01\/download\/cluster-key$/, 404, 'GET');
    await node(MASTER, 'cluster.key');
    await h.until(() => window.__e2e.downloads.some(d => /cluster\.key/.test(d.name)));
    let d = await last();
    h.equal('name and content', [d.name, (d.text || '').trim()], ['node-01_cluster.key', '0123456789abcdef0123456789abcdef']);
    const keep = (await board('file=' + rel(lay.conf))).text;
    await board('put=' + rel(lay.conf) + '&text=' + encodeURIComponent(keep.replace(/<cluster>[\s\S]*<\/cluster>/, '')));
    await node(MASTER, 'cluster.key');
    const why = await h.toast(/No cluster key/);
    h.check('says what is missing, and in which file', why.includes(CONF) && why.includes('<cluster>') && why.includes('<key>'), why);
    await board('put=' + rel(lay.conf) + '&text=' + encodeURIComponent(keep));
    const k = hook(/download\/cluster-key/, 'drop');
    await node(MASTER, 'cluster.key');
    await h.toast(/Download failed/);
    await unhook(k);
  });

  const files = () => h.column('#upgradeFilesTable tbody', 0);
  const V10 = 'wazuh_agent_v4.14.10_linux_x86_64.deb.wpk', V9 = 'wazuh_agent_v4.9.2_windows.wpk';
  const openFiles = async row => {
    await node(row, 'WPK Files');
    await h.modalOpen(/^Agent Upgrade Files - node-0/);
    await h.until(() => !!document.getElementById('upgradeFilesTable'));
  };

  await test('upgrade files: list and sort', async () => {
    await openFiles(MASTER);
    h.equal('newest first', await files(), [V10, V9, 'odd.wpk']);
    h.check('the directory and the manager version', (await h.text('#upgradeFilesContent')).includes(lay.upgrade) && /Manager: v\d/.test(await h.text('#upgradeFilesContent')), await h.text('#upgradeFilesContent'));
    const by = async label => { await h.click({in: '#upgradeFilesTable thead', sel: 'th', text: label}); return files(); };
    h.equal('Version turned', await by('Version'), ['odd.wpk', V9, V10]);
    h.equal('Filename', await by('Filename'), ['odd.wpk', V10, V9]);
    h.equal('Filename turned', await by('Filename'), [V9, V10, 'odd.wpk']);
    h.equal('Size', await by('Size'), [V9, V10, 'odd.wpk']);
    h.equal('Size turned', await by('Size'), ['odd.wpk', V10, V9]);
    const p1 = await by('Platform'), p2 = await by('Platform');
    h.equal('Platform and turned', p2, p1.slice().reverse());
    h.equal('sizes', (await h.column('#upgradeFilesTable tbody', 3)).sort(), ['100 B', '2.9 KB', '48.8 KB']);
    // a real new tab would load a page of the Internet: the click is caught at the last moment
    await h.eval(() => document.addEventListener('click', e => { const a = e.target.closest('a'); if (a) { e.preventDefault(); window.__link = [a.href, a.target]; } }, {once: true}));
    await h.click(inBody('Official WPK List'));
    const link = await h.eval(() => window.__link);
    h.check('the list of Wazuh opens in its own tab', /^https:\/\/documentation\.wazuh\.com\//.test(link[0]) && link[1] === '_blank', link);
    await closeX();
  });

  const choose = async (name, text) => {
    fs.writeFileSync('/tmp/' + name, text);
    const [chooser] = await Promise.all([h.page.waitForFileChooser({timeout: 9000}), h.click(inBody('Upload WPK'))]);
    await chooser.accept(['/tmp/' + name]);
  };

  await test('upgrade files: upload', async () => {
    await openFiles(MASTER);
    let from = h.mark();
    await choose('note.txt', 'x');
    await h.toast(/Only \.wpk files are allowed/);
    h.equal('nothing sent', h.since(from, /POST/).length, 0);
    await choose('wazuh_agent_v4.14.11_macos.wpk', 'y'.repeat(2048));
    await h.toast(/wazuh_agent_v4\.14\.11_macos\.wpk.*(success|uploaded)/i);
    await h.until(() => /v?4\.14\.11/.test(document.querySelector('#upgradeFilesTable tbody')?.innerText));
    h.equal('first in the list', (await files())[0], 'wazuh_agent_v4.14.11_macos.wpk');
    h.equal('the file', (await board('file=' + rel(lay.upgrade) + '/wazuh_agent_v4.14.11_macos.wpk')).text.length, 2048);
    let k = hook(/POST .*upgrade-files/, {error: ODD});
    await choose('a.wpk', 'x');
    h.check('a refusal, as text', (await h.toast(/Upload failed/)).includes(ODD));
    await unhook(k);
    k = hook(/POST .*upgrade-files/, 'drop');
    await choose('a.wpk', 'x');
    await h.toast(/Upload failed/);
    await unhook(k);
    h.equal('the list is still there', (await files()).length, 4);
    await choose('a b;c.wpk', 'x');
    const answer = await h.toast(/a b;c\.wpk.*|Upload failed: .*/);
    h.check('an odd file name has an answer', !!answer, answer);
    await closeX();
  });

  await test('upgrade files: delete', async () => {
    allow(/^\/api\/nodes\/node-01\/upgrade-files\//, 404, 'DELETE');
    await openFiles(MASTER);
    const del = name => ({in: '#upgradeFilesTable tbody', sel: `button[onclick*="${name}"]`});
    const name = 'wazuh_agent_v4.14.11_macos.wpk';
    let from = h.mark();
    await h.click(del(name));
    h.check('the question names the file', (await h.confirm(false)).includes(name));
    await h.modalOpen(/^Agent Upgrade Files/);
    h.equal('Cancel deletes nothing', [h.since(from, /DELETE/).length, (await files()).includes(name)], [0, true]);
    await h.click(del(name));
    from = h.mark();
    await h.confirm(true);
    await h.api(/DELETE \/api\/nodes\/node-01\/upgrade-files\/wazuh_agent_v4\.14\.11_macos\.wpk/, from);
    await h.modalOpen(/^Agent Upgrade Files/);
    await h.until(n => { const t = document.querySelector('#upgradeFilesTable tbody'); return t && !t.innerText.includes(n); }, name);
    h.check('gone from the directory', !(await board('ls=' + rel(lay.upgrade))).ls.includes(name));
    await h.toast(/deleted/i);
    // somebody else was faster
    await board('move=' + rel(lay.upgrade) + '/odd.wpk&to=odd.wpk');
    await h.click(del('odd.wpk'));
    await h.confirm(true);
    await h.toast(/Delete failed/);
    await h.modalOpen(/^Agent Upgrade Files/);
    await board('move=odd.wpk&to=' + rel(lay.upgrade) + '/odd.wpk');
    const k = hook(/DELETE .*upgrade-files/, 'drop');
    await h.click(del('odd.wpk'));
    await h.confirm(true);
    await h.toast(/Delete failed/);
    await unhook(k);
    await h.modalOpen(/^Agent Upgrade Files/);
    await h.press('Escape');
    await h.modalClosed();
  });

  await test('upgrade files of a worker', async () => {
    allow(/^\/api\/nodes\/node-02\/upgrade-files/, 400, 'GET');
    await node(WORKER, 'WPK Files');
    await h.modalOpen(/^SSH Setup Guide - node-02$/);
    await closeX();
    await set({ssh: 'on'});
    await openFiles(WORKER);
    h.equal('its files', await files(), [V10, V9, 'odd.wpk']);
    await choose('w.wpk', 'worker file');
    await h.until(() => /w\.wpk/.test(document.querySelector('#upgradeFilesTable tbody')?.innerText));
    h.equal('sent over SSH', (await board('file=worker/' + rel(lay.upgrade) + '/w.wpk')).text, 'worker file');
    await h.click({in: '#upgradeFilesTable tbody', sel: 'button[onclick*="w.wpk"]'});
    await h.confirm(true);
    await h.until(() => { const t = document.querySelector('#upgradeFilesTable tbody'); return t && !/\bw\.wpk/.test(t.innerText); });
    h.check('deleted on the worker', !(await board('ls=worker/' + rel(lay.upgrade))).ls.includes('w.wpk'));
    await closeX();
    const k = hook(/GET .*upgrade-files/, {error: ODD});
    await node(WORKER, 'WPK Files');
    await h.until(() => /Error/.test(document.getElementById('modalBody').innerText));
    h.check('a refusal, as text', (await h.text('#modalBody')).includes(ODD));
    await closeX();
    await unhook(k);
    await set({ssh: ''});
  });

  /* ---- comparison and health ---- */

  // the dialog itself belongs to response.js; here only the button of this tab
  await test('the Active Response button', async () => {
    if (five) {     // Wazuh 5 has no endpoint for it
      h.check('no button on 5.x', !/Active Response/.test(await h.text('#nodes-panel .toolbar')));
      return;
    }
    const from = h.mark();
    await h.click({in: '#nodes-panel .toolbar', text: 'Active Response'});
    await h.modalOpen(/^Active response overview$/);
    await h.api(/GET \/api\/active-response\/overview/, from);
    await h.until(() => !document.querySelector('#modalBody .spinner'));
    h.check('an overview or a reason', (await h.text('#modalBody')).length > 20, await h.text('#modalBody'));
    await h.click(foot('Close'));
    await h.modalClosed();
  });

  await test('config diff', async () => {
    allow(/^\/api\/nodes\/config-diff$/, 502, 'GET');
    const open = async () => { await h.click({in: '#nodes-panel', text: 'Config Diff'}); await h.modalOpen(/^Node Config Diff$/); await h.until(() => !document.querySelector('#modalBody .spinner')); return h.text('#modalBody'); };
    let text = await open();
    h.check('the reference and the nodes', /node-01/.test(text) && /node-02/.test(text), text);
    h.check('the name of the file', text.includes(CONF), text);
    await h.click(foot('Close'));
    await h.modalClosed();
    await set({raw_fail: ODD});
    text = await open();
    h.check('a refusal, as text', text.includes(ODD), text);
    await set({raw_fail: ''});
    await closeX();
    let k = hook(/config-diff/, {reference: 'node-01', nodes: ['node-01', 'node-02'], diff_count: 2, errors: {'node-03': ODD},
      differences: [{node: 'node-02', section: 'ruleset', missing_on_node: ['list <b>m</b>'], extra_on_node: ['list <b>e</b>']}]});
    text = await open();
    h.check('both directions', /2 difference\(s\) found/.test(text) && text.includes('list <b>m</b>') && text.includes('list <b>e</b>') && text.includes('node-03: ' + ODD), text);
    await h.press('Escape');
    await unhook(k);
    k = hook(/config-diff/, {reference: 'node-01', nodes: ['node-01', 'node-02'], diff_count: 0, errors: {}, differences: []});
    text = await open();
    h.check('no difference', /All nodes match the master/.test(text), text);
    await closeX();
    await unhook(k);
    k = hook(/config-diff/, 'drop');
    text = await open();
    h.check('no answer', /Failed to compare/.test(text), text);
    await closeX();
    await unhook(k);
    await online();
  });

  await test('health', async () => {
    await node(MASTER, 'Health');
    await h.modalOpen(/^Health - node-01$/);
    await h.until(() => !document.querySelector('#modalBody .spinner'));
    h.check('the counters', /analysisd/.test(await h.text('#modalBody')) && await h.count('#modalBody pre') > 0, await h.text('#modalBody'));
    const from = h.mark();
    await h.click(foot('Refresh'));
    await h.api(/GET \/api\/nodes\/node-01\/daemon-stats/, from);
    await h.click(foot('Close'));
    await h.modalClosed();
    const once = async (name, act, want) => {
      const k = hook(/daemon-stats/, act);
      await node(MASTER, 'Health');
      await h.modalOpen(/^Health/);
      await h.until(() => !document.querySelector('#modalBody .spinner'));
      h.check(name, (await h.text('#modalBody')).includes(want), await h.text('#modalBody'));
      await closeX();
      await unhook(k);
    };
    await once('nothing returned', {node: 'node-01', daemons: []}, 'No daemon statistics returned.');
    await once('a refusal, as text', {error: ODD}, ODD);
    await once('part of it failed', {node: 'node-01', daemons: [{name: ODD, metrics: {a: ODD}}], errors: ['part ' + ODD]}, 'part ' + ODD);
    await once('no answer', 'drop', 'Failed to load');
    await online();
    await set({daemon_fail: ODD});
    await node(MASTER, 'Health');
    await h.modalOpen(/^Health/);
    await h.until(() => !document.querySelector('#modalBody .spinner'));
    h.check('what the Wazuh API says', (await h.text('#modalBody')).includes(ODD), await h.text('#modalBody'));
    await closeX();
    await set({daemon_fail: ''});
  });

  /* ---- statistics ---- */

  await test('statistics', async () => {
    await h.tab('stats');
    await h.until(() => document.querySelectorAll('#statsContent .stats-card').length === 5);
    const card = n => `#statsContent .stats-card:nth-of-type(${n})`;
    const col = (n, i) => h.eval((s, k) => [...document.querySelectorAll(s + ' tbody tr')].map(r => r.cells[k].innerText.trim()), card(n), i);
    for (const [n, name] of [[1, 'Status'], [2, 'OS'], [3, 'Version'], [4, 'Network'], [5, 'Group']]) {
      const names = (await col(n, 0)).slice().sort();
      for (const label of [name, 'Count', '%']) {
        const i = label === name ? 0 : label === 'Count' ? 2 : 3;
        await h.click({in: card(n) + ' thead', sel: 'th', text: label});
        const a = await col(n, i);
        await h.click({in: card(n) + ' thead', sel: 'th', text: label});
        const b = await col(n, i);
        const num = v => parseFloat(v);
        if (i) h.check(`${name} by ${label}`, [a, b].some(v => v.every((x, j) => !j || num(v[j - 1]) >= num(x))) && [a, b].some(v => v.every((x, j) => !j || num(v[j - 1]) <= num(x))), [a, b]);
        else h.equal(`${name} by name, turned`, b, a.slice().reverse());
      }
      h.equal(name + ': no row lost', (await col(n, 0)).slice().sort(), names);
    }
    const counts = (await col(1, 2)).map(Number);
    h.equal('the ring shows the sum', await h.text(card(1) + ' .stats-ring-c b'), String(counts.reduce((x, y) => x + y, 0)));
    await h.clickApi({in: '#stats-panel', text: 'Refresh'}, /GET \/api\/stats\/report/);
    await h.until(() => document.querySelectorAll('#statsContent .stats-card').length === 5);
    let k = hook(/stats\/report/, {error: ODD});
    await h.click({in: '#stats-panel', text: 'Refresh'});
    await h.until(() => !!document.querySelector('#statsContent .alert-error'));
    h.equal('a refusal, as text', await h.text('#statsContent .alert-error'), ODD);
    await unhook(k);
    k = hook(/stats\/report/, {by_status: [], by_os: [{os: ODD, count: 1, percentage: 100}], by_version: [], by_network: [], by_group: []});
    await h.click({in: '#stats-panel', text: 'Refresh'});
    await h.until(() => document.querySelectorAll('#statsContent .stats-card').length === 5);
    h.equal('an odd name, as text', await col(2, 0), [ODD]);
    await unhook(k);
    k = hook(/stats\/report/, 'drop');
    await h.click({in: '#stats-panel', text: 'Refresh'});
    await h.until(() => !!document.querySelector('#statsContent .connection-error'));
    await unhook(k);
    await h.click({in: '#statsContent', sel: 'button'});
    await h.until(() => document.querySelectorAll('#statsContent .stats-card').length === 5);
    await online();
  });

  /* ---- the log of this tool ---- */

  await test('the Logs tab', async () => {
    await h.tab('logs');
    const count = async () => (await h.eval(() => document.getElementById('logContent').innerText)).split('\n').filter(l => /line \d+/.test(l)).length;
    await h.until(() => /line 300/.test(document.getElementById('logContent').innerText));
    h.equal('100 lines', await count(), 100);
    h.check('as text', (await h.text('#logContent')).includes('line 300 <b>x</b>'));
    h.check('the file and how much of it', /wazuh_agent_mgr\.log/.test(await h.text('#logFilePath')) && /100 of 300/.test(await h.text('#logFileInfo')), [await h.text('#logFilePath'), await h.text('#logFileInfo')]);
    for (const [n, want] of [['50', 50], ['200', 200], ['500', 300], ['1000', 300], ['100', 100]]) {
      const from = h.mark();
      await h.select('#logLines', n);
      await h.api(new RegExp('GET /api/logs\\?lines=' + n + '$'), from);
      await h.until(w => document.getElementById('logContent').innerText.split('\n').filter(l => /line \d+/.test(l)).length === w, want);
    }
    await h.clickApi({in: '#logs-panel', text: 'Refresh'}, /GET \/api\/logs\?lines=100/);
    await h.click({in: '#logs-panel', text: 'Download Full Log'});
    const opened = await h.opened();
    h.check('Download Full Log', /\/api\/logs\/download/.test(JSON.stringify(opened[opened.length - 1])), opened);
    const got = await h.eval(() => fetch('/api/logs/download').then(async r => [r.status, r.headers.get('Content-Disposition'), (await r.text()).split('\n').length]));
    h.check('the whole file', got[0] === 200 && /attachment/.test(got[1]) && got[2] === 301, got);
    const failed = async (name, act, want) => {
      const k = hook(/GET \/api\/logs\?/, act);
      await h.click({in: '#logs-panel', text: 'Refresh'});
      await h.until(w => document.getElementById('logContent').innerText.includes(w), want);
      h.check(name, !(await h.count('#logContent b')), await h.text('#logContent'));
      await unhook(k);
    };
    await failed('a refusal, as text', {error: ODD}, ODD);
    await failed('an empty file', {content: '', path: '/x', total_lines: 0, showing: 0}, 'No log entries');
    const k = hook(/GET \/api\/logs\?/, 'drop');
    await h.click({in: '#logs-panel', text: 'Refresh'});
    await h.until(() => !!document.querySelector('#logContent .connection-error'));
    await unhook(k);
    await h.click({in: '#logContent', sel: 'button'});
    await h.until(() => /line 300/.test(document.getElementById('logContent').innerText));
    await online();
  });

  /* ---- a site without internet access: the editor library does not load ---- */

  await test('without the editor library', async () => {
    const cdn = hook(/^GET https?:\/\/(?!127\.0\.0\.1)/, 'drop');
    await h.page.setCacheEnabled(false);
    await h.goto('/');
    h.check('it was asked for and refused', cdn.hits > 0);
    h.check('the library is not there', await h.eval(() => typeof CodeMirror === 'undefined'));
    await h.tab('nodes');
    await loaded();
    await node(MASTER, CONF);
    await h.modalOpen(/ - node-01$/);
    const area = () => h.value('#configEditorArea');
    const before = await area();
    h.check('the text is there', /<node_name>node-01/.test(before));
    await h.fill('#configEditorArea', before, {});
    await h.click('#configEditorArea');
    await h.page.keyboard.type('no');
    h.equal('read only until Edit', await area(), before);
    await h.click(foot('Edit'));
    await editing(true);
    await h.fill('#configEditorArea', before + '<!-- plain -->\n');
    await h.press('Control', '#configEditorArea');
    await h.page.keyboard.type('z');
    const typed = await area();
    h.check('typed', typed.length === before.length + 16, typed.slice(-40));
    await h.click({in: '#configToolbar', text: 'Undo'});
    h.check('Undo', (await area()).length < typed.length, (await area()).slice(-40));
    await h.click({in: '#configToolbar', text: 'Redo'});
    h.equal('Redo', await area(), typed);
    await h.fill('#configEditorArea', before + '<!-- plain -->\n');
    await h.click(foot('Download'));
    h.check('Download gives the text on screen', (await last()).text.endsWith('<!-- plain -->\n'));
    const q = await h.clickApi(foot('Save'), /PUT \/api\/nodes\/node-01\/config$/);
    h.check('Save', q.status === 200 && q.json.content.endsWith('<!-- plain -->\n'), q);
    await h.toast(/Config saved!/);
    await h.fill('#configEditorArea', 'changed');
    await h.click(foot('Cancel')); await h.confirm(false);
    h.equal('No keeps the text', await area(), 'changed');
    await h.click(foot('Cancel')); await h.confirm(true);
    await h.modalOpen(/ - node-01$/);
    h.equal('Cancel', await area(), before + '<!-- plain -->\n');
    h.check('read only again', await h.eval(() => document.getElementById('configEditorArea').readOnly));
    await closeX();
    await board('put=' + rel(lay.conf) + '&text=' + encodeURIComponent(before));

    await node(MASTER, 'archives.log');
    await h.modalOpen(/^archives\.log/);
    const log = () => h.value('#logViewerArea');
    const first = await log();
    h.check('the log', /line 260 /.test(first));
    await h.click('#logViewerArea');
    await h.page.keyboard.type('no');
    h.equal('the log is read only', await log(), first);
    const wide = () => h.eval(() => { const s = getComputedStyle(document.getElementById('logViewerArea')); return s.whiteSpace; });
    h.equal('not wrapped', await wide(), 'pre');
    await h.tick('#logWrapToggle', true);
    h.equal('wrapped', await wide(), 'pre-wrap');
    await h.select('#logLinesSelect', '500');
    await h.toast(/Content refreshed \(500 lines\)/);
    h.equal('500 lines', (await log()).split('\n').filter(Boolean).length, 260);
    await h.click(foot('Download'));
    h.equal('Download', (await last()).text, await log());
    await closeX();
    await unhook(cdn);
    await h.page.setCacheEnabled(true);
    await h.goto('/');
    h.check('and with it again', await h.eval(() => typeof CodeMirror !== 'undefined'));
  });

  /* ---- the other two languages ---- */

  for (const lang of ['zh-TW', 'ja', 'en']) {
    await test('language ' + lang, async () => {
      await h.click('#langToggle');
      const at = ['en', 'zh-TW', 'ja'].indexOf(lang);
      const label = await h.eval(i => [...document.querySelectorAll('.jtwz-lang-menu:not(.jtwz-theme-menu) button')].map(b => b.textContent)[i], at);
      await h.click({in: '.jtwz-lang-menu:not(.jtwz-theme-menu)', sel: 'button', text: label.replace(/\s+/g, ' ').trim()});
      await h.until(l => localStorage.getItem('jtwz_lang') === l, lang);
      await h.click('.tab[data-tab="nodes"]');
      await loaded();
      const refresh = await h.text('#nodes-panel .toolbar button.btn-primary');
      await h.until(() => !document.querySelector('.toast'));       // the notice of 5.x lies over the first rows for a moment
      h.check('Refresh is translated', lang === 'en' ? refresh === 'Refresh' : refresh !== 'Refresh', refresh);
      for (const sel of ['showConfigModal', 'showDaemonStats', 'showUpgradeFiles', 'showLogViewerModal', ...(five ? [] : ['showEmailAlertsModal'])]) {
        await h.click(`${MASTER} button[onclick^="${sel}"]`);
        await h.modalOpen();
        await h.until(() => !document.querySelector('#modalBody .spinner'));
        if (lang !== 'en') h.check(sel + ': no English label left', !/\b(Download|Cancel|Edit|Save|Refresh|Close|Validate|Upload|Lines|File:)\b/.test(await h.text('#modalFooter') + ' ' + await h.eval(() => [...document.querySelectorAll('#modalBody button, #modalBody label, #modalBody strong')].map(e => e.innerText).join(' '))), await h.text('#modalFooter'));
        await closeX();
      }
      await h.click(`${MASTER} button[onclick^="restartNodeServices"]`);
      await h.modalOpen();
      const q = await h.text('#modalBody');
      h.check('the question', lang === 'en' ? /^Restart all/.test(q) : !/Restart all Wazuh services/.test(q), q);
      await h.click('#modalFooter button:first-child');
      await h.modalClosed();
      await h.click('.tab[data-tab="stats"]');
      await h.until(() => document.querySelectorAll('#statsContent .stats-card').length === 5);
      await h.click('.tab[data-tab="logs"]');
      await h.until(() => /line 300/.test(document.getElementById('logContent').innerText));
    });
  }
  await h.page.setRequestInterception(false);
};
