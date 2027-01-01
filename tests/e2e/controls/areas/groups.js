/* The Groups tab with every dialog it opens, and the two group dialogs of the Agents tab.
 *
 * mock_ext/groups.py keeps the group directories in a temporary place and answers the group calls as a
 * manager does, refusals included. GET /__groups?... makes a step fail and tells what the server did.
 */
const fs = require('fs');
const {wait} = require('../harness.js');

const ODD = `<b>x</b>'"&`;

module.exports = async function (h) {
  const allowed = new Set();
  const allow = (path, status, method) => {
    const key = [path, status, method].join(' ');
    if (!allowed.has(key)) { allowed.add(key); h.allowFailure(path, status, method); }
  };
  const board = o => h.eval(u => fetch('/__groups?' + u, {cache: 'no-store'}).then(r => r.json()), new URLSearchParams(o).toString());
  const calls = async () => (await board({get: 'calls'})).calls;
  const members = async () => (await board({get: 'groups'})).groups;
  const foot = text => ({in: '#modalFooter', text});
  const row = name => h.eval(n => { const t = [...document.querySelectorAll('#groupsBody tr')].findIndex(r => r.cells[0].innerText.trim() === n); return t < 0 ? null : `#groupsBody tr:nth-child(${t + 1})`; }, name);
  const act = async (name, text) => { const r = await row(name); if (!r) throw new Error('no group ' + name); return h.click({in: r, text, sel: 'button'}); };
  const names = () => h.column('#groupsBody', 0);
  const counts = async () => { const n = await names(), c = await h.column('#groupsBody', 1); return Object.fromEntries(n.map((x, i) => [x, Number(c[i])])); };
  const count = (name, n) => h.until((g, want) => { const r = [...document.querySelectorAll('#groupsBody tr')].find(x => x.cells[0].innerText.trim() === g); return !!r && r.cells[1].innerText.trim() === String(want); }, name, n);
  const clearToasts = () => h.eval(() => document.querySelectorAll('.toast').forEach(t => t.remove()));
  const toasts = () => h.eval(() => [...document.querySelectorAll('.toast')].map(t => t.textContent.trim()));
  const cross = async () => { await clearToasts(); await h.click('.modal-close'); await h.modalClosed(); };
  const isOpen = () => h.eval(() => document.getElementById('modal').classList.contains('show'));
  const last = async () => { const d = await h.downloads(); return d[d.length - 1]; };
  const refresh = () => h.click('#groups-panel .toolbar .btn-primary');
  const loaded = () => h.until(() => document.querySelectorAll('#groupsBody tr').length > 1 && !document.querySelector('#groupsBody .spinner'));
  const notice = () => h.count('#modalBody .dry-run-notice');

  /* Requests the page sends can be held back, dropped or answered here. */
  const hooks = [];
  await h.page.setRequestInterception(true);
  h.page.on('request', r => {
    const url = r.url().startsWith(h.base) ? r.url().slice(h.base.length) : r.url();
    const k = hooks.find(x => x.re.test(r.method() + ' ' + url));
    if (!k) return r.continue().catch(() => {});      // the page may be closing
    k.hits++;
    if (k.act === 'hold') { k.held.push(r); return undefined; }
    return r.abort();
  });
  const hook = (re, act) => { const k = {re, act, held: [], hits: 0}; hooks.push(k); return k; };
  const unhook = async k => { hooks.splice(hooks.indexOf(k), 1); for (const r of k.held) await r.continue(); };
  const held = async k => { for (let i = 0; i < 100 && !k.held.length; i++) await wait(50); if (!k.held.length) throw new Error('nothing held for ' + k.re); };

  /** The Dry Run switch lives on the Agents tab and counts on every tab. */
  const dry = async on => {
    if (await h.value('#dryRunMode') === on) return;
    const back = await h.eval(() => document.querySelector('.tab.active').dataset.tab);
    if (back !== 'agents') await h.tab('agents');
    await h.eval(() => document.querySelectorAll('.toast').forEach(t => t.remove()));      // a notice may lie over the switch for a moment
    await h.click('.toggle-switch-box:has(#dryRunMode)');
    h.equal('Dry Run is ' + (on ? 'on' : 'off'), await h.value('#dryRunMode'), on);
    if (back !== 'agents') { await h.tab(back); if (back === 'groups') await loaded(); }
  };

  /* Every test starts with the first state of the mock, no dialog, Dry Run off and the Groups tab. */
  const test = (name, fn) => h.test(name, async () => {
    while (hooks.length) await unhook(hooks[0]);
    await board({reset: 1});
    await clearToasts();
    await h.eval(() => { if (document.querySelector('#modal.show')) closeModal(); });
    await dry(false);
    if (!await h.eval(() => document.getElementById('groups-panel').classList.contains('active'))) await h.tab('groups');
    else await refresh();
    await loaded();
    await fn();
  });

  /* The editor of agent.conf. */
  async function ready(readOnly) {
    await h.until(ro => { const e = document.querySelector('#modalBody .CodeMirror'); return e && e.CodeMirror.getOption('readOnly') === ro && groupConfigEditor === e.CodeMirror; }, readOnly === undefined ? true : readOnly);
  }
  const editor = () => h.eval(() => groupConfigEditor.getValue());
  /** Types at the end of the text with the keyboard. */
  async function type(text) {
    await h.eval(() => { const c = document.querySelector('#modalBody .CodeMirror').CodeMirror; c.focus(); c.setCursor(c.lineCount(), 0); });
    await h.page.keyboard.type(text);
    await wait(60);
  }
  const openConf = async g => { await act(g, 'agent.conf'); await h.modalOpen(new RegExp('^agent\\.conf - ' + g.replace('.', '\\.') + '$')); await ready(); };

  await h.login();

  /* ---- the table ---- */

  await test('the groups table', async () => {
    h.equal('groups and their agents', await counts(), {db: 1, default: 11, 'empty-1': 0, mail: 1, 'odd.name_x-2': 0, web: 1, windows: 3});
    const state = async g => h.eval(s => [...document.querySelectorAll(s + ' button')].map(b => b.innerText.trim() + (b.disabled ? ' off' : '')), await row(g));
    h.equal('buttons of a group with agents', await state('web'), ['Files', 'Import CSV', 'Export CSV', 'Move Agents', 'Only This', 'Remove All', 'agent.conf', 'Rename', 'Delete']);
    h.equal('and of an empty one', await state('empty-1'), ['Files', 'Import CSV', 'Export CSV off', 'Move Agents off', 'Only This off', 'Remove All off', 'agent.conf', 'Rename', 'Delete']);
  });

  await test('the headers sort the table', async () => {
    const head = text => h.click({in: '#groupsTable thead', sel: 'th', text});
    await head('Agent Count');
    let c = (await h.column('#groupsBody', 1)).map(Number);
    h.equal('by count, as numbers', c, [...c].sort((a, b) => a - b));
    await head('Agent Count');
    c = (await h.column('#groupsBody', 1)).map(Number);
    h.equal('and down', c, [...c].sort((a, b) => b - a));
    h.equal('the arrow', await h.eval(() => [...document.querySelectorAll('#groupsTable th.desc')].map(t => t.dataset.sort)), ['count']);
    await head('Group Name');
    h.equal('by name', await names(), ['db', 'default', 'empty-1', 'mail', 'odd.name_x-2', 'web', 'windows']);
    await head('Group Name');
    h.equal('and down', (await names())[0], 'windows');
    await refresh(); await loaded();
    h.equal('the order survives Refresh', (await names())[0], 'windows');
    await head('Group Name');
  });

  await test('what the table shows when it cannot be filled', async () => {
    const k = hook(/GET \/api\/groups$/, 'hold');
    await refresh();
    await held(k);
    h.check('Loading', /Loading/.test(await h.text('#groupsBody')));
    await unhook(k); await loaded();
    allow(/^\/api\/groups$/, 500, 'GET');
    await board({groups_fail: ODD});
    await refresh();
    await h.until(() => /Error loading groups/.test(document.getElementById('groupsBody').innerText));
    h.check('the reason, as text', (await h.text('#groupsBody')).includes(ODD), await h.text('#groupsBody'));
    await board({groups_fail: '', no_groups: 1});
    await refresh();
    await h.until(() => /No groups found/.test(document.getElementById('groupsBody').innerText));
    await board({no_groups: ''});
    const d = hook(/GET \/api\/groups$/, 'drop');
    await refresh();
    await h.until(() => /Backend Service Unavailable/.test(document.getElementById('groupsBody').innerText));
    await unhook(d);
    await h.click({in: '#groupsBody', text: 'Retry'});
    await loaded();
    h.equal('Retry fills it', (await names()).length, 7);
  });

  await test('the count opens the agents of the group', async () => {
    await h.click({in: await row('windows'), sel: 'a'});
    await h.until(() => document.getElementById('agents-panel').classList.contains('active') && document.querySelectorAll('#agentsBody tr').length === 3);
    await wait(500);
    h.equal('only its agents', (await h.column('#agentsBody', 3)).sort(), ['dc-01', 'file-01', 'kiosk-02']);
    await h.tab('groups'); await loaded();
    await h.click({in: await row('empty-1'), sel: 'a'});
    await h.until(() => document.getElementById('agents-panel').classList.contains('active') && !document.querySelector('#agentsBody .spinner'));
    await wait(700);
    h.equal('none for an empty group', await h.count('#agentsBody input[type="checkbox"]'), 0);
    await h.click('#groupFilterWrap .multi-select-btn');
    await h.click({in: '#groupFilterDropdown', sel: '.multi-select-clear'});
    await h.until(() => document.querySelectorAll('#agentsBody tr').length > 5);
    await h.click('#agentSearch');
  });

  /* ---- create, rename, delete ---- */

  const openCreate = async () => { await h.click({in: '#groups-panel .toolbar', text: 'Create Group'}); await h.modalOpen(/^Create Group$/); };

  await test('create a group', async () => {
    await openCreate();
    h.equal('no notice without Dry Run', await notice(), 0);
    await h.fill('#newGroupName', 'never-1');
    await h.click(foot('Cancel')); await h.modalClosed();
    await openCreate();
    h.equal('a new dialog is empty', await h.value('#newGroupName'), '');
    await h.click(foot('Create'));
    await h.toast(/Please enter a group name/);
    await h.fill('#newGroupName', '   ');
    await h.click(foot('Create'));
    await h.toast(/Please enter a group name/);
    allow(/^\/api\/groups$/, 400, 'POST');
    for (const bad of [ODD, 'two words', 'a/b', '..', 'x'.repeat(129), 'all']) {
      await h.fill('#newGroupName', bad);
      h.equal(`"${bad.slice(0, 12)}" is refused`, (await h.clickApi(foot('Create'), /POST \/api\/groups$/)).status, 400);
      await h.toast(/Invalid group name/);
    }
    h.equal('and never reached the manager', await calls(), []);
    await h.fill('#newGroupName', 'web');
    await h.click(foot('Create'));
    h.check('a name that exists', /The group already exists: web/.test(await h.toast(/Create group failed/)));
    h.check('the dialog stays with the text', await isOpen() && await h.value('#newGroupName') === 'web');
    await board({create_fail: ODD});
    await h.fill('#newGroupName', 'new-1');
    await h.click(foot('Create'));
    h.check('the reason, as text', (await h.toast(/Create group failed/)).includes(ODD));
    await board({create_fail: '', get: 'calls'});
    await h.fill('#newGroupName', '  new-1 ');
    const q = await h.clickApi(foot('Create'), /POST \/api\/groups$/);
    h.equal('sent', q.json, {name: 'new-1', dry_run: false});
    await h.toast(/Group 'new-1' created/);
    await h.modalClosed();
    await count('new-1', 0);
    h.equal('the manager was asked once', await calls(), ['POST /groups new-1']);
    await openCreate();
    await h.fill('#newGroupName', 'never-2');
    await cross();
    h.check('the cross creates nothing', !(await names()).includes('never-2') && !(await calls()).length);
  });

  await test('rename a group', async () => {
    const open = async g => { await act(g, 'Rename'); await h.modalOpen(/^Rename Group$/); await wait(150); };
    const go = async v => { await h.fill('#newGroupNameInput', v); await h.click(foot('Rename')); };
    await open('windows');
    h.equal('the old name', await h.value('#modalBody input[disabled]'), 'windows');
    h.check('how many agents move', /Move 3 agent\(s\)/.test(await h.text('#modalBody')));
    h.equal('the field has the focus', await h.eval(() => document.activeElement.id), 'newGroupNameInput');
    await go(''); await h.toast(/Please enter a new group name/);
    await go('windows'); await h.toast(/same as current name/);
    await go('web'); await h.toast(/Group "web" already exists/);
    allow(/^\/api\/groups\/rename$/, 400, 'POST');
    await go(ODD); await h.toast(/Invalid group name/);
    await go('never'); await clearToasts().catch(() => {});
    await h.until(() => !document.querySelector('#modal.show'));
    await count('never', 3);
    h.check('the old one is gone', !(await names()).includes('windows'));
    h.equal('its agents', (await members()).never, ['004', '005', '010']);
    h.check('its agent.conf came along', /windows\.log/.test((await board({file: 'never/agent.conf'})).text));
    h.equal('create, add, delete', (await calls()).map(c => c.split(' ').slice(0, 2).join(' ')), ['POST /groups', 'PUT /agents/group', 'DELETE /groups']);

    await open('web'); await h.click(foot('Cancel')); await h.modalClosed();
    await open('web'); await cross();
    h.equal('Cancel and the cross change nothing', await calls(), []);

    await open('default'); await go('standard');
    await h.toast(/The group 'default' cannot be renamed/);
    h.check('the dialog stays', await isOpen());
    await cross();

    await board({refuse: '001:' + ODD});
    await open('web'); await go('web-2');
    const t = await h.toast(/Moving the agents failed/);
    h.check('why, and that nothing changed', t.includes(ODD) && /The group 'web' was not changed/.test(t), t);
    h.check('the new group is taken back', !('web-2' in await members()));
    await board({refuse: '', delete_fail: 'locked', delete_only: 'web'});
    await go('web-3');
    h.check('the old group cannot be deleted', /'web-3' was created with 1 agent\(s\), but the old group 'web' could not be deleted: locked/.test(await h.toast(/could not be deleted/)));
    await cross();
    await refresh(); await count('web-3', 1);

    // somebody else took the name after this page was drawn
    allow(/^\/api\/groups\/rename$/, 409, 'POST');
    await h.eval(() => fetch('/api/groups', {method: 'POST', headers: {'Content-Type': 'application/json'}, body: '{"name":"late-1"}'}));
    await open('mail'); await go('late-1');
    await h.toast(/Group 'late-1' already exists/);
    allow(/^\/api\/groups\/rename$/, 404, 'POST');
    await h.eval(() => fetch('/api/groups/empty-1', {method: 'DELETE', headers: {'Content-Type': 'application/json'}, body: '{}'}));
    await cross();
    await open('empty-1'); await go('late-2');
    await h.toast(/Group 'empty-1' does not exist/);
    await cross();
  });

  await test('delete a group', async () => {
    await act('mail', 'Delete');
    h.equal('the question', await h.confirm(false), 'Delete group "mail"?');
    await act('mail', 'Delete');
    await h.modalOpen(/^Confirm$/);
    await cross();
    h.equal('Cancel and the cross delete nothing', await calls(), []);
    allow(/^\/api\/groups\/default$/, 400, 'DELETE');
    await act('default', 'Delete'); await h.confirm(true);
    await h.toast(/Delete group failed: Default group is not deletable/);
    h.check('it is still there', (await names()).includes('default'));
    await calls();
    await act('mail', 'Delete');
    await h.confirm(true);
    await h.toast(/Group 'mail' deleted/);
    await h.until(() => ![...document.querySelectorAll('#groupsBody tr')].some(r => r.cells[0].innerText.trim() === 'mail') && document.querySelectorAll('#groupsBody tr').length > 1);
    h.equal('one call', await calls(), ['DELETE /groups groups_list=mail']);
  });

  /* ---- the agents of a group ---- */

  await test('move the agents of a group', async () => {
    const open = async g => { await act(g, 'Move Agents'); await h.modalOpen(/^Move Agents to Another Group$/); };
    await open('windows');
    h.equal('every other group with its count', await h.eval(() => [...document.querySelectorAll('#moveTargetGroup option')].map(o => o.textContent)),
      ['db (1 agents)', 'default (11 agents)', 'empty-1 (0 agents)', 'mail (1 agents)', 'odd.name_x-2 (0 agents)', 'web (1 agents)']);
    h.check('how many', /Move 3 agent\(s\) from "windows"/.test(await h.text('#modalBody')));
    await h.click(foot('Cancel')); await h.modalClosed();
    await open('windows'); await cross();
    h.equal('nothing changed', await calls(), []);
    await open('windows');
    await h.select('#moveTargetGroup', 'empty-1');
    const q = await h.clickApi(foot('Move'), /POST \/api\/groups\/windows\/move/);
    h.equal('sent', q.json, {target_group: 'empty-1', dry_run: false});
    await h.toast(/Moved 3\/3 agents from 'windows' to 'empty-1'/);
    await count('empty-1', 3); await count('windows', 0);
    h.equal('add first, then remove', (await calls()).map(c => c.split(' ')[0]), ['PUT', 'DELETE']);

    await board({refuse: '004:' + ODD, refuse_on: 'web'});
    await open('empty-1');
    await h.select('#moveTargetGroup', 'web');
    await h.click(foot('Move'));
    const t = await h.toast(/Moved 2\/3 agents/);
    h.check('part of it, with the reason', t.includes('004: ' + ODD), t);
    await count('empty-1', 1); await count('web', 3);
    h.equal('the refused agent keeps its group', (await members())['empty-1'], ['004']);
    allow(/^\/api\/groups\/empty-1\/move$/, 400, 'POST');
    await open('empty-1');
    await h.select('#moveTargetGroup', 'web');
    await h.click(foot('Move'));
    await h.toast(/Move failed/);
    h.check('the dialog stays', await isOpen());
    await cross();
  });

  await test('Only This', async () => {
    await act('windows', 'Only This');
    const q = await h.confirm(false);
    h.check('the question', /Set "windows" as exclusive group for 3 agent\(s\)\?/.test(q) && /REMOVE these agents from ALL other groups/.test(q), q);
    h.equal('Cancel changes nothing', await calls(), []);
    await act('windows', 'Only This'); await h.confirm(true);
    await h.toast(/Removed 3 agent\(s\) from other groups: default/);
    await count('default', 8); await count('windows', 3);
    await act('windows', 'Only This'); await h.confirm(true);
    await h.toast(/All agents in 'windows' already belong only to this group/);
    await board({refuse: '*:' + ODD});
    allow(/^\/api\/groups\/web\/exclusive$/, 400, 'POST');
    await act('web', 'Only This'); await h.confirm(true);
    h.check('a refusal with its reason', (await h.toast(/Remove from group failed/)).includes(ODD));
    await count('default', 8);
  });

  await test('Remove All', async () => {
    await act('windows', 'Remove All');
    h.equal('the question', await h.confirm(false), 'Remove all 3 agent(s) from group "windows"?');
    h.equal('Cancel changes nothing', await calls(), []);
    await board({refuse: '005:' + ODD});
    await act('windows', 'Remove All'); await h.confirm(true);
    const t = await h.toast(/Removed 2\/3 agents from group 'windows'/);
    h.check('part of it, with the reason', t.includes('005: ' + ODD), t);
    await count('windows', 1);
    allow(/^\/api\/groups\/windows\/agents\/all$/, 400, 'DELETE');
    await act('windows', 'Remove All'); await h.confirm(true);
    await h.toast(/Remove from group failed/);
    await count('windows', 1);
    await board({refuse: ''});
    await act('windows', 'Remove All'); await h.confirm(true);
    await h.toast(/Removed 1\/1 agents/);
    await count('windows', 0);
    h.check('and its buttons are off', await h.eval(s => [...document.querySelectorAll(s + ' button')].filter(b => b.disabled).length, await row('windows')) === 4);
    // the page still showed agents that somebody else had moved away meanwhile
    await h.eval(() => fetch('/api/groups/web/agents/all', {method: 'DELETE', headers: {'Content-Type': 'application/json'}, body: '{}'}));
    await act('web', 'Remove All'); await h.confirm(true);
    await h.toast(/No agents in group 'web'/);
    await count('web', 0);
  });

  await test('add and remove agents from the Agents tab', async () => {
    await h.tab('agents');
    const pick = async (...ids) => {
      await h.until(() => document.querySelectorAll('#agentsBody tr').length > 5 && !document.querySelector('#agentsBody .spinner'));
      if (await h.eval(() => selectedAgents.size)) await h.click('#btnClearSelection');
      for (const id of ids) await h.tick(`#agentsBody input[value="${id}"]`, true);
    };
    const open = async what => { await h.click(what === 'Add' ? '#btnAddToGroup' : '#btnRemoveFromGroup'); await h.modalOpen(what === 'Add' ? /^Add Agents to Group$/ : /^Remove Agents from Group$/); };
    await pick('006', '007');
    await open('Add');
    h.check('how many', /Will add 2 agent\(s\)/.test(await h.text('#modalBody')));
    await h.click(foot('Cancel')); await h.modalClosed();
    await open('Add'); await cross();
    h.equal('nothing changed', await calls(), []);
    await open('Add');
    await h.select('#targetGroup', 'web');
    const q = await h.clickApi(foot('Add to Group'), /POST \/api\/groups\/web\/agents/);
    h.equal('sent', q.json, {agent_ids: ['006', '007'], dry_run: false});
    await h.toast(/Added 2\/2 agents to 'web'/);
    await h.modalClosed();
    h.equal('members', (await members()).web, ['001', '006', '007']);

    await board({refuse: '007:' + ODD});
    await pick('006', '007');
    await open('Remove');
    await h.click(foot('Cancel')); await h.modalClosed();
    await open('Remove'); await cross();
    await open('Remove');
    await h.select('#targetGroup', 'web');
    await h.click(foot('Remove from Group'));
    const t = await h.toast(/Removed 1\/2 agents from 'web'/);
    h.check('part of it, with the reason', t.includes('007: ' + ODD), t);
    h.equal('the refused agent stays selected', await h.eval(() => [...selectedAgents]), ['007']);
    allow(/^\/api\/groups\/web\/agents$/, 400);
    await h.until(() => document.querySelectorAll('#agentsBody tr').length > 5);
    for (const what of ['Remove', 'Add']) {
      await open(what);
      await h.select('#targetGroup', 'web');
      await h.click(foot(what === 'Add' ? 'Add to Group' : 'Remove from Group'));
      await h.toast(what === 'Add' ? /Add to group failed/ : /Remove from group failed/);
      h.check(what + ': the dialog stays', await isOpen());
      await cross();
    }
    await board({refuse: ''});
    await h.click('#btnClearSelection');
    await h.tab('groups'); await loaded();
    h.equal('the Groups tab counts them', (await counts()).web, 2);
  });

  /* ---- Dry Run ---- */

  await test('Dry Run changes nothing anywhere', async () => {
    await dry(true);
    const before = await members();
    await openCreate();
    h.equal('Create says so', await notice(), 1);
    await h.fill('#newGroupName', 'dry-1');
    h.equal('sent', (await h.clickApi(foot('Create'), /POST \/api\/groups$/)).json, {name: 'dry-1', dry_run: true});
    await h.toast(/\[DRY-RUN\] Would create group 'dry-1'/); await h.modalClosed();
    await act('windows', 'Rename'); await h.modalOpen(/^Rename/); await wait(150);
    h.equal('Rename says so', await notice(), 1);
    await h.fill('#newGroupNameInput', 'dry-2'); await h.click(foot('Rename'));
    await h.toast(/\[DRY-RUN\] Would rename 'windows' to 'dry-2' \(3 agents, 1 config files\)/); await h.modalClosed();
    await act('windows', 'Move Agents'); await h.modalOpen(/^Move/);
    h.equal('Move says so', await notice(), 1);
    await h.select('#moveTargetGroup', 'web'); await h.click(foot('Move'));
    await h.toast(/\[DRY-RUN\] Would move 3 agents from 'windows' to 'web'/); await h.modalClosed();
    for (const [button, text] of [['Only This', /\[DRY-RUN\] Would remove 3 agent\(s\) from other groups: default/],
      ['Remove All', /\[DRY-RUN\] Would remove 3 agents from group 'windows'/], ['Delete', /\[DRY-RUN\] Would delete group 'windows'/]]) {
      await act('windows', button); await h.confirm(true); await h.toast(text);
    }
    h.equal('the manager was asked nothing', await calls(), []);
    h.equal('and nothing changed', await members(), before);

    const conf = (await board({file: 'web/agent.conf'})).text;
    await act('web', 'agent.conf'); await h.modalOpen(/^agent\.conf - web$/); await ready();
    h.equal('no notice while it is only shown', await notice(), 0);
    await h.click(foot('Edit')); await ready(false);
    h.equal('the editor says so', await notice(), 1);
    await type('<!-- dry -->');
    const q = await h.clickApi(foot('Save'), /PUT \/api\/groups\/web\/config/);
    h.equal('the switch is sent', q.json.dry_run, true);
    await h.toast(/\[DRY-RUN\] Would save the config of group 'web'/);
    h.equal('nothing says it was saved', [await h.text('#groupConfigSaveResult'), (await toasts()).length], ['', 0]);
    h.check('the text stays in the editor', /dry/.test(await editor()));
    h.equal('the file is as before', (await board({file: 'web/agent.conf'})).text, conf);
    h.equal('and no backup was made', (await board({get: 'backups'})).backups, {});
    allow(/^\/api\/groups\/db\/config$/, 404, 'PUT');
    await clearToasts(); await h.click('.modal-close');
    h.check('a Dry Run saved nothing, so closing asks', /not saved/.test(await h.confirm(true))); await h.modalClosed();
    await act('db', 'agent.conf'); await h.modalOpen(/ - db$/); await ready();
    await h.click(foot('Edit')); await ready(false);
    await h.click(foot('Save'));
    await h.until(() => /Error: Group 'db' does not exist/.test(document.getElementById('groupConfigSaveResult').innerText));
    await cross();

    await h.tab('agents');
    await h.tick('#agentsBody input[value="006"]', true);
    for (const [button, title, text] of [['#btnAddToGroup', /^Add/, /\[DRY-RUN\] Would add 1 agents to group 'web'/], ['#btnRemoveFromGroup', /^Remove/, /\[DRY-RUN\] Would remove 1 agents from group 'web'/]]) {
      await h.click(button); await h.modalOpen(title);
      h.equal('the dialog says so', await notice(), 1);
      await h.select('#targetGroup', 'web');
      await h.click('#modalFooter button:last-child');
      await h.toast(text); await h.modalClosed();
    }
    h.equal('still selected', await h.eval(() => [...selectedAgents]), ['006']);
    await h.click('#btnClearSelection');
    h.equal('nothing changed', await members(), before);
    await h.tab('groups'); await loaded();
  });

  /* ---- agent.conf ---- */

  await test('agent.conf: show, edit, undo, save', async () => {
    const before = (await board({file: 'web/agent.conf'})).text;
    await openConf('web');
    h.equal('the file, marks and quotes as they are', await editor(), before);
    h.check('its path', /\/web\/agent\.conf$/.test(await h.text('#modalBody code')));
    await type('no');
    h.equal('read only', await editor(), before);
    h.equal('buttons', await h.eval(() => [...document.querySelectorAll('#modalFooter button')].map(b => b.innerText.trim())), ['Edit', 'Download']);
    await h.click(foot('Edit')); await ready(false);
    h.check('whom it concerns', /applied to all agents in group "web"/.test(await h.text('#modalBody')));
    h.equal('no notice without Dry Run', await notice(), 0);
    await type(ODD);
    const typed = await editor();
    h.check('typed', typed !== before && typed.includes("<b>x"), typed.slice(-40));
    await h.click({in: '#groupConfigToolbar', text: 'Undo'});
    h.equal('Undo', await editor(), before);
    await h.click({in: '#groupConfigToolbar', text: 'Redo'});
    h.equal('Redo', await editor(), typed);
    await h.click(foot('View')); await ready();
    h.equal('View keeps the text', await editor(), typed);
    await h.click(foot('Edit')); await ready(false);
    h.equal('and so does Edit', await editor(), typed);
    const q = await h.clickApi(foot('Save'), /PUT \/api\/groups\/web\/config/);
    h.equal('sent', {content: q.json.content, dry_run: q.json.dry_run}, {content: typed, dry_run: false});
    await h.toast(/Group config saved!/);
    h.check('the result', /Config saved successfully! Backup: .*agent\.conf\.web\.\d+_\d+\.bak Agents will receive updated config/.test(await h.text('#groupConfigSaveResult')), await h.text('#groupConfigSaveResult'));
    h.equal('the file', (await board({file: 'web/agent.conf'})).text, typed);
    h.equal('the backup holds the former text', Object.values((await board({get: 'backups'})).backups), [before]);
    await h.click(foot('Download'));
    await h.until(() => window.__e2e.downloads.some(d => d.name === 'agent.conf.web' && d.text !== null));
    h.equal('Download', (await last()).text, typed);
    await cross();

    await openConf('windows');
    await h.click(foot('Edit')); await ready(false);
    await type('<!-- lost -->');
    // Cancel, the cross and Escape ask first, and No keeps the text
    const typedText = await editor();
    for (const [how, leave] of [['Cancel', () => h.click(foot('Cancel'))], ['the cross', () => h.click('.modal-close')], ['Escape', () => h.press('Escape')]]) {
      await leave();
      h.check(how + ' asks', /^Your changes are not saved\. Discard them\?$/.test(await h.confirm(false)));
      await h.modalOpen(/^agent\.conf - windows$/);
      h.equal(how + ': No keeps the text', await editor(), typedText);
    }
    const leaves = () => h.eval(() => window.dispatchEvent(new Event('beforeunload', {cancelable: true})));
    await h.click('.modal-close'); await h.modalOpen(/^Confirm$/);
    h.check('the browser asks too while the question is open', !await leaves());
    await h.confirm(false);
    await type('!');
    h.equal('and it can be edited', await editor(), typedText + '!');
    await h.click(foot('View')); await ready();
    await h.click('.modal-close');
    h.check('View does not hide that it is unsaved', /not saved/.test(await h.confirm(false)));
    await h.click('.modal-close');
    await h.press('Escape');                       // closes the question: the answer is no
    await h.modalOpen(/^agent\.conf - windows$/);
    await h.click(foot('Edit')); await ready(false);
    h.check('the browser asks before the page is left', await h.eval(() => !window.dispatchEvent(new Event('beforeunload', {cancelable: true}))));
    await h.click(foot('Cancel')); await h.confirm(true); await h.modalClosed();
    await openConf('windows'); await h.click(foot('Edit')); await ready(false);
    await h.eval(() => groupConfigEditor.setValue('\n' + groupConfigEditor.getValue()));
    await h.click('.modal-close');
    h.check('one empty line at the top is a change', /not saved/.test(await h.confirm(true))); await h.modalClosed();
    h.check('and not without unsaved text', await h.eval(() => window.dispatchEvent(new Event('beforeunload', {cancelable: true}))));
    await openConf('windows');
    h.check('Cancel wrote nothing', !/lost/.test(await editor()) && !/lost/.test((await board({file: 'windows/agent.conf'})).text));
    await h.click(foot('Download')); await h.downloads();
    h.equal('Download while it is shown', (await last()).name, 'agent.conf.windows');
    await cross();
  });

  await test('agent.conf of a group without one', async () => {
    await openConf('mail');
    h.check('a template', /agent\.conf for group: mail/.test(await editor()));
    const n = (await h.downloads()).length;
    await h.click(foot('Download'));
    await h.toast(/This group has no agent\.conf yet/);
    h.equal('nothing to download', (await h.downloads()).length, n);
    await h.click(foot('Edit')); await ready(false);
    await h.click(foot('Download'));
    await h.toast(/This group has no agent\.conf yet/);
    await h.click(foot('Save'));
    await h.toast(/Group config saved!/);
    h.check('saved, without a backup', !/Backup/.test(await h.text('#groupConfigSaveResult')));
    h.check('the file exists', /for group: mail/.test((await board({file: 'mail/agent.conf'})).text));
    await cross();
  });

  await test('agent.conf saved by two people', async () => {
    allow(/^\/api\/groups\/web\/config$/, 409, 'PUT');
    await openConf('web');
    await h.click(foot('Edit')); await ready(false);
    await type('<!-- mine -->');
    const other = await h.eval(async () => {
      const text = (await (await fetch('/api/groups/web/config')).json()).content + '<!-- theirs -->';
      await fetch('/api/groups/web/config', {method: 'PUT', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({content: text})});
      return text;
    });
    const file = async () => (await board({file: 'web/agent.conf'})).text;
    const again = () => h.until(() => /Replace their version with yours\? A copy of theirs/.test(document.getElementById('modalBody').innerText));
    await h.click(foot('Save')); await again();
    await h.click({in: '#modalFooter', text: 'Cancel'});
    await h.until(() => /Someone else changed this file after you opened it\. Nothing was saved\./.test((document.getElementById('groupConfigSaveResult') || {}).innerText || ''));
    h.equal('No: their file stays', await file(), other);
    h.check('and my text too', /mine/.test(await editor()) && !/theirs/.test(await editor()));
    await h.click(foot('Save')); await again();
    await h.click({in: '#modalFooter', text: 'Confirm'});
    await h.until(() => /saved successfully/.test((document.getElementById('groupConfigSaveResult') || {}).innerText || ''));
    h.check('Yes: my text is the file', /mine/.test(await file()) && !/theirs/.test(await file()));
    await h.click(foot('Save'));
    await h.until(() => /saved successfully/.test((document.getElementById('groupConfigSaveResult') || {}).innerText || ''));
    h.check('saving again asks nothing', await h.count('#groupConfigSaveResult') === 1);

    // the answer "somebody else changed it" comes while another question is on screen: one after the other, the text stays
    await type('<!-- late -->');
    await h.eval(() => fetch('/api/groups/web/config', {method: 'PUT', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({content: groupConfigEditor.getValue() + '<!-- third -->'})}));
    const late = hook(/PUT \/api\/groups\/web\/config/, 'hold');
    await h.click(foot('Save')); await held(late);
    await h.click('.modal-close'); await h.modalOpen(/^Confirm$/);
    await unhook(late); await wait(900);
    h.check('the first question stays', /^Your changes are not saved/.test(await h.text('#modalBody')), await h.text('#modalBody'));
    await h.click({in: '#modalFooter', text: 'Cancel'});
    await again();
    await h.click({in: '#modalFooter', text: 'Cancel'});
    await h.modalOpen(/^agent\.conf - web$/);
    h.check('and then my text is there', /late/.test(await editor()) && !/third/.test(await editor()));

    // a late answer about one group is not taken for the group opened meanwhile
    const slow = hook(/PUT \/api\/groups\/web\/config/, 'hold');
    await h.click(foot('Save')); await held(slow);
    await h.click('.modal-close'); await h.confirm(true); await h.modalClosed();
    await openConf('windows'); await h.click(foot('Edit')); await ready(false);
    await type('<!-- windows -->');
    await unhook(slow); await wait(900);
    h.equal('no question about a text that was discarded', await h.text('#modalTitle'), 'agent.conf - windows');
    await h.toast(/Someone else changed this file after you opened it/);
    await h.click('.modal-close');
    h.check('the other text still counts as unsaved', /not saved/.test(await h.confirm(true))); await h.modalClosed();
    await openConf('web');
    await cross();
  });

  await test('agent.conf when something fails', async () => {
    allow(/^\/api\/groups\/(db)\/config$/, 404, 'PUT');
    await openConf('db');
    await h.click(foot('Edit')); await ready(false);
    await h.click(foot('Save'));
    await h.until(() => /Error: Group 'db' does not exist/.test(document.getElementById('groupConfigSaveResult').innerText));
    h.check('no success notice', !(await toasts()).some(t => /saved/i.test(t)), await toasts());
    await cross();

    allow(/^\/api\/groups\/web\/config$/, 500);
    await openConf('web');
    await h.click(foot('Edit')); await ready(false);
    await type('<!-- kept -->');
    await board({break: 'web'});
    await h.click(foot('Save'));
    await h.until(() => /^Error: /.test(document.getElementById('groupConfigSaveResult').innerText));
    h.check('no success notice', !(await toasts()).some(t => /saved/i.test(t)), await toasts());
    h.check('the text stays', /kept/.test(await editor()));
    await clearToasts();
    await h.click(foot('Download'));
    await h.toast(/Is a directory|Errno/);
    const k = hook(/PUT \/api\/groups\/web\/config/, 'hold');
    await h.click(foot('Save')); await held(k);
    h.check('Saving', /Saving/.test(await h.text('#groupConfigSaveResult')));
    await clearToasts(); await h.click('.modal-close'); await h.confirm(true); await h.modalClosed();
    await unhook(k);
    await h.toast(/Is a directory|Errno/);
    h.check('a failure is told after the dialog was closed', true);
    await act('web', 'agent.conf');
    await h.toast(/Is a directory|Errno/);
    h.check('no dialog', !await isOpen());
    const d = hook(/GET \/api\/groups\/windows\/config/, 'drop');
    await act('windows', 'agent.conf');
    await h.toast(/Backend Service Unavailable/);
    await unhook(d);
    await h.until(() => !document.querySelector('#connectionStatus.disconnected')).catch(() => {});
  });

  await test('agent.conf: a late answer never lands in another group', async () => {
    const k = hook(/GET \/api\/groups\/web\/config/, 'hold');
    await act('web', 'agent.conf'); await held(k);
    await openConf('windows');
    await unhook(k); await wait(500);
    h.equal('the dialog', await h.text('#modalTitle'), 'agent.conf - windows');
    h.check('its text', /windows\.log/.test(await editor()));
    await h.click(foot('Edit')); await ready(false);
    const q = await h.clickApi(foot('Save'), /PUT \/api\/groups\/\w+\/config/);
    h.check('Save writes the group in the title', /\/windows\//.test(q.path) && /windows\.log/.test(q.json.content), q.path);
    await h.toast(/saved/);
    h.check('the other one is untouched', /web\.log/.test((await board({file: 'web/agent.conf'})).text));
    await cross();
    // two dialogs in a row: the buttons of the second never read the text of the first
    await openConf('web'); await cross();
    await act('windows', 'agent.conf'); await h.modalOpen(/windows$/);
    h.check('the editor is never the one of the last dialog', await h.eval(() => !groupConfigEditor || /windows\.log/.test(groupConfigEditor.getValue())));
    await cross();
  });

  /* ---- the files of a group ---- */

  await test('the files of a group', async () => {
    const open = async g => { await act(g, 'Files'); await h.modalOpen(new RegExp('^Group Files - ' + g)); await h.until(() => !document.querySelector('#modalBody .spinner')); };
    const fileRow = name => h.eval(n => `#modalBody tbody tr:nth-child(${[...document.querySelectorAll('#modalBody tbody tr')].findIndex(r => r.cells[0].textContent === n) + 1})`, name);
    await open('web');
    h.equal('every file, its name as text', (await h.column('#modalBody tbody', 0)).sort(), ['agent.conf', "it's <b>.txt", 'merged.mg', 'notes.txt']);
    h.check('its hash', (await h.column('#modalBody tbody', 1)).every(x => /^[0-9a-f]{32}$/.test(x)));
    await h.click({in: '#modalBody thead', sel: 'th', text: 'File'});
    const up = await h.column('#modalBody tbody', 0);
    await h.click({in: '#modalBody thead', sel: 'th', text: 'File'});
    h.equal('the headings sort the list', await h.column('#modalBody tbody', 0), [...up].reverse());
    await h.click({in: '#modalBody thead', sel: 'th', text: 'Hash'});
    await h.click({in: await fileRow('notes.txt'), text: 'View'});
    await h.modalOpen(/^notes\.txt - web$/);
    await h.until(() => /first line/.test(document.getElementById('modalBody').innerText));
    h.check('the text as it is', (await h.eval(() => document.querySelector('#modalBody .CodeMirror').CodeMirror.getValue())).includes(ODD));
    h.check('its path', /\/web\/notes\.txt$/.test(await h.text('#modalBody code')));
    await h.click(foot('Back'));
    await h.modalOpen(/^Group Files - web$/);
    await h.until(() => document.querySelectorAll('#modalBody tbody tr').length === 4);
    await h.click({in: await fileRow('merged.mg'), text: 'View'});
    await h.modalOpen(/^merged\.mg - web$/);
    await h.click(foot('Close')); await h.modalClosed();
    await open('web');
    allow(/^\/api\/groups\/web\/files\/it/, 400, 'GET');
    await h.click({in: await fileRow("it's <b>.txt"), text: 'View'});
    await h.toast(/Invalid file name/);
    await h.click({in: await fileRow('agent.conf'), text: 'View'});
    await h.modalOpen(/^agent\.conf - web$/); await ready();
    await cross();
    await open('web');
    allow(/^\/api\/groups\/web\/files\/notes/, 400, 'GET');
    await board({files_fail: ODD});
    await h.click({in: await fileRow('notes.txt'), text: 'View'});
    h.equal('a file that cannot be read', await h.toast(/x/), ODD);
    await h.click(foot('Close')); await h.modalClosed();
    allow(/^\/api\/groups\/web\/files$/, 500, 'GET');
    await open('web');
    h.equal('a list that cannot be read', await h.text('#modalBody'), ODD);
    await cross();
    await board({files_fail: ''});
    await open('mail');
    h.equal('no files', await h.text('#modalBody'), 'This group has no files.');
    await h.click(foot('Close')); await h.modalClosed();
    const k = hook(/GET \/api\/groups\/web\/files$/, 'hold');
    await act('web', 'Files'); await held(k); await cross();
    await openCreate();
    await unhook(k); await wait(300);
    h.check('a late list does not write into another dialog', await h.count('#newGroupName') === 1);
    await cross();
  });

  /* ---- CSV ---- */

  const csv = async text => { fs.writeFileSync('/tmp/agents.csv', text); await (await h.page.$('#csvFileInput')).uploadFile('/tmp/agents.csv'); await wait(60); };
  const openCsv = async g => { await act(g, 'Import CSV'); await h.modalOpen(/^Import Agents from CSV$/); };

  await test('import from CSV: what is refused', async () => {
    await openCsv('web');
    h.check('the group', /into group "web"/.test(await h.text('#modalBody')));
    await h.click({in: '#modalBody', text: 'Download CSV Template'});
    await h.toast(/Template downloaded/);
    const t = await last();
    h.check('the template', t.name === 'agent_import_template.csv', t.name);
    await h.until(() => window.__e2e.downloads.every(d => d.text !== null));
    h.equal('its header', (await last()).text.split('\n')[0], 'ID,Name,IP');
    await h.click(foot('Preview')); await h.toast(/Please select a CSV file/);
    for (const [text, why] of [['', /empty or has no data rows/], ['ID,Name\n\n', /empty or has no data rows/], ['a,b\n1,2\n', /must have at least one of/], ['ID,Note\n,x\n', /No valid data rows/]]) {
      await csv(text); await h.click(foot('Preview')); await h.toast(why);
    }
    h.check('the dialog stays', await isOpen());
    await h.click(foot('Cancel')); await h.modalClosed();
    await openCsv('web'); await cross();
    h.equal('nothing changed', await calls(), []);
  });

  await test('import from CSV: preview and import', async () => {
    const text = `Note,"Host_Name",ID\r\n"a, b",db-01,\r\nx,PROXY-01,\r\nx,,7\r\nx,web-01,\r\nx,"${ODD.replace(/"/g, '""')}",\r\nx,db-01,2\r\n`;
    await openCsv('web'); await csv(text);
    const q = await h.clickApi(foot('Preview'), /POST \/api\/groups\/web\/import/);
    h.equal('only looked up', q.json.dry_run, true);
    await h.modalOpen(/^Import Preview - web$/);
    const body = await h.text('#modalBody');
    h.check('will be added', /Will be added: 002 \(db-01\) 006 \(proxy-01\) 007 \(build-01\)/.test(body), body);
    h.check('already in the group', /Already in group \(will skip\): 001 \(web-01\)/.test(body), body);
    h.check('not found, as text', body.includes(ODD), body);
    h.equal('the figures', await h.eval(() => [...document.querySelectorAll('#modalBody div[style*="font-size:24px"]')].map(d => d.textContent)), ['3', '1', '1']);
    await h.click(foot('Cancel')); await h.modalClosed();
    await openCsv('web'); await csv(text); await h.click(foot('Preview')); await h.modalOpen(/^Import Preview/); await cross();
    h.equal('nothing changed', await calls(), []);

    await board({refuse: '006:' + ODD});
    await openCsv('web'); await csv(text); await h.click(foot('Preview')); await h.modalOpen(/^Import Preview/); await clearToasts();
    await h.click(foot('Confirm Import (3)'));
    const t = await h.toast(/Added 2 agents to group 'web'/);
    h.check('part of it, with the reason', t.includes('006: ' + ODD), t);
    await count('web', 3);
    allow(/^\/api\/groups\/web\/import$/, 400, 'POST');
    await openCsv('web'); await csv('ip\n10.0.10.14\n'); await h.click(foot('Preview')); await h.modalOpen(/^Import Preview/); await clearToasts();
    await h.click(foot('Confirm Import (1)'));
    h.check('a refusal with its reason', (await h.toast(/Import failed/)).includes(ODD));
    h.check('the dialog stays', await isOpen());
    await board({refuse: ''});
    await h.click(foot('Confirm Import (1)'));
    await h.toast(/Successfully added 1 agent\(s\) to group/);
    await count('web', 4);
    await openCsv('web'); await csv('id\n999\n'); await h.click(foot('Preview')); await h.modalOpen(/^Import Preview/);
    h.equal('nothing to import, no button for it', await h.eval(() => [...document.querySelectorAll('#modalFooter button')].map(b => b.innerText.trim())), ['Cancel']);
    await h.click(foot('Cancel')); await h.modalClosed();
    await dry(true); await calls();
    await openCsv('web'); await csv('id\n11\n'); await h.click(foot('Preview')); await h.modalOpen(/^Import Preview/);
    h.equal('Dry Run says so', await notice(), 1);
    await clearToasts();
    await h.click(foot('Confirm Import (1)'));
    await h.toast(/\[DRY-RUN\] Would add 1 agent\(s\) to the group/);
    h.equal('and adds nothing', [await calls(), (await counts()).web], [[], 4]);
  });

  await test('export to CSV', async () => {
    await h.tab('agents'); await h.until(() => document.querySelectorAll('#agentsBody tr').length > 5);
    await h.tab('groups'); await loaded();
    await act('windows', 'Export CSV');
    await h.toast(/Exported 3 agents to CSV/);
    await h.until(() => window.__e2e.downloads.every(d => d.text !== null));
    const d = await last();
    h.equal('the file', [d.name, d.text], ['windows_agents.csv', 'ID,Name,IP\n"004","dc-01","10.0.20.10"\n"005","file-01","10.0.20.11"\n"010","kiosk-02","10.0.30.31"\n']);
    await openCsv('mail'); await csv(d.text); await h.click(foot('Preview')); await h.modalOpen(/^Import Preview/);
    h.check('it can be imported again', await h.count('#modalFooter .btn-success') === 1);
    await cross();
  });

  /* ---- the other two languages, and a site without the editor library ---- */

  for (const lang of ['zh-TW', 'ja', 'en']) {
    await test('language ' + lang, async () => {
      await h.click('#langToggle');
      const at = ['en', 'zh-TW', 'ja'].indexOf(lang);
      const label = await h.eval(i => [...document.querySelectorAll('.jtwz-lang-menu:not(.jtwz-theme-menu) button')].map(b => b.textContent)[i], at);
      await h.click({in: '.jtwz-lang-menu:not(.jtwz-theme-menu)', sel: 'button', text: label.replace(/\s+/g, ' ').trim()});
      await h.until(l => localStorage.getItem('jtwz_lang') === l, lang);
      await wait(300);
      if (lang !== 'en') await dry(true);
      const english = /\b(Group|Groups|Agents?|Cancel|Create|Rename|Move|Remove|Delete|Files?|Close|View|Edit|Save|Download|Undo|Redo|Preview|Select|Name|Hash|Dry Run|Will|This)\b/;
      const clean = async what => {
        const t = await h.eval(() => [...document.querySelectorAll('#modalTitle, #modalBody label, #modalBody p, #modalBody li, #modalBody th, #modalBody button, #modalBody .dry-run-notice, #modalFooter button')].filter(e => e.getClientRects().length).map(e => e.innerText).join(' | '));
        if (lang !== 'en') h.check(what + ': no English left', !english.test(t.replace(/\b(ID|IP|CSV|agent\.conf|merged\.mg|Name|Hostname|Address)\b/g, '')), t);
      };
      const panel = await h.text('#groups-panel');
      if (lang !== 'en') h.check('the tab: no English left', !/\b(Create|Refresh|Group|Agent|Move|Remove|Rename|Delete|Import|Export|Files)\b/.test(panel), panel.slice(0, 300));
      else h.check('the tab is English again', /Create Group/.test(panel));
      await h.click('#groups-panel .toolbar .btn-success'); await h.modalOpen(); await clean('Create'); await cross();
      const w = await row('windows');
      for (const fn of ['showGroupFiles', 'showImportCsvModal', 'showMoveGroupAgentsModal', 'setExclusiveGroup', 'removeAllFromGroup', 'showGroupAgentConfModal', 'showRenameGroupModal', 'deleteGroup']) {
        await h.click(`${w} button[onclick^="${fn}"]`); await h.modalOpen();
        await h.until(() => !document.querySelector('#modalBody .spinner'));
        if (fn === 'showGroupAgentConfModal') {
          await ready(); await clean(fn);
          await h.click('#modalFooter .btn-primary'); await ready(false);
          if (lang !== 'en') {
            await clearToasts();
            await h.click('#modalFooter .btn-success');
            await h.until(() => document.querySelector('.toast'));
            const t = (await toasts())[0];
            h.check('the Dry Run notice', !/Would save/.test(t) && /windows/.test(t), t);
          }
        }
        await clean(fn); await cross();
      }
    });
  }

  await test('without the editor library', async () => {
    const cdn = hook(/^GET https?:\/\/(?!127\.0\.0\.1)/, 'drop');
    await h.page.setCacheEnabled(false);
    await h.goto('/');
    h.check('the library is not there', await h.eval(() => typeof CodeMirror === 'undefined'));
    await h.tab('groups'); await loaded();
    const area = '#groupConfigEditorArea', text = () => h.value(area);
    const open = async () => { await act('web', 'agent.conf'); await h.modalOpen(/^agent\.conf - web$/); await h.until(() => !!groupConfigEditor); };
    await open();
    const before = await text();
    await h.click(area); await h.page.keyboard.type('no');
    h.equal('read only', await text(), before);
    await h.click(foot('Edit')); await h.until(() => groupConfigEditor && !document.getElementById('groupConfigEditorArea').readOnly);
    await h.click(area);
    await h.page.keyboard.sendCharacter('zz');      // one step for Undo, however slow the machine is
    const typed = await text();
    h.check('typed', typed !== before && typed.includes('zz'));
    await h.click({in: '#groupConfigToolbar', text: 'Undo'});
    h.equal('Undo', await text(), before);
    await h.click({in: '#groupConfigToolbar', text: 'Redo'});
    h.equal('Redo', await text(), typed);
    await h.fill(area, before + '<!-- plain -->');
    await h.click(foot('Save')); await h.toast(/Group config saved!/);
    h.equal('saved', (await board({file: 'web/agent.conf'})).text, before + '<!-- plain -->');
    await cross();
    await act('web', 'Files'); await h.modalOpen(/^Group Files/);
    await h.until(() => document.querySelectorAll('#modalBody tbody tr').length === 4);
    await h.click('#modalBody tbody tr:last-child button');
    await h.modalOpen(/^notes\.txt/);
    await h.until(() => document.querySelector('#modalBody pre.xml-view'));
    h.check('a file as text', (await h.text('#modalBody pre')).includes(ODD), await h.text('#modalBody pre'));
    await h.click(foot('Close')); await h.modalClosed();
    await unhook(cdn);
    await h.page.setCacheEnabled(true);
  });

  await h.page.setRequestInterception(false);
};
