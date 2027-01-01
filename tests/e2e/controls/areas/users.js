/* The API Users tab with the dialogs Create API User, Edit User Roles and the question before a deletion.
 * mock_ext/login_shared.py answers as the security part of the Wazuh API; GET /__login is its switchboard. */
const {wait} = require('../harness.js');

const ODD = `<b>x</b>'"&`;
const NAME = `<i>x'"&`;      // no slash: that would be another address
const GOOD = 'Str0ng!pass';

module.exports = async function (h) {
  const board = o => h.eval(u => fetch('/__login?' + u, {cache: 'no-store'}).then(r => r.json()), new URLSearchParams(o).toString());
  const fault = f => board({fault: f ? JSON.stringify(f) : 'null'});
  const calls = async () => (await board({get: 'calls'})).calls.filter(c => c[0] !== 'AUTH');
  const foot = text => ({in: '#modalFooter', text});
  const rowOf = name => h.eval(n => [...document.querySelectorAll('#usersBody tr')].findIndex(r => r.cells[0].firstChild.nodeValue.trim() === n), name);
  const inRow = async (name, text) => ({in: `#usersBody tr:nth-child(${await rowOf(name) + 1})`, text});
  const row = async name => h.eval(n => { const r = [...document.querySelectorAll('#usersBody tr')].find(x => x.cells[0].firstChild.nodeValue.trim() === n); return r && [...r.cells].map(c => c.innerText.replace(/\s+/g, ' ').trim()); }, name);
  const loaded = () => h.until(() => !document.querySelector('#usersBody .spinner') && document.querySelectorAll('#usersBody tr').length > 0);
  const refresh = async () => { const q = await h.clickApi({in: '#users-panel .toolbar', text: 'Refresh'}, /GET \/api\/users$/); await loaded(); return q; };
  const role = name => ({in: '#roleCheckboxes', sel: '.multi-select-item', text: name});
  const ticked = () => h.eval(() => [...document.querySelectorAll('#roleCheckboxes input:checked')].map(c => c.nextElementSibling.textContent));
  const create = async () => { await h.click({in: '#users-panel .toolbar', text: 'Create User'}); await h.modalOpen(/^Create API User$/); };
  const edit = async name => { await h.click(await inRow(name, 'Edit Roles')); await h.modalOpen(/^Edit User Roles$/); };
  const cross = async () => { await h.click('.modal-close'); await h.modalClosed(); };

  /* The page is loaded again, and the recorder's notes with it: a first click is kept from doing anything. */
  const language = async text => {
    const target = {in: '.jtwz-lang-menu', text};
    await h.eval(() => addEventListener('click', e => e.stopImmediatePropagation(), {once: true, capture: true}));
    await h.click(target);
    await h.take();
    await Promise.all([h.page.waitForNavigation({waitUntil: 'networkidle2'}), h.click(target)]);
  };

  const hooks = [];
  await h.page.setRequestInterception(true);
  h.page.on('request', r => {
    const k = hooks.find(x => x.re.test(r.method() + ' ' + r.url().slice(h.base.length)));
    if (!k) return r.continue().catch(() => {});      // the page may be closing
    k.hits++;
    return k.act === 'drop' ? r.abort() : k.act === 'hold' ? k.held.push(r) : r.respond({status: 200, contentType: 'text/html', body: k.act});
  });
  const hook = (re, act) => { const k = {re, act, held: [], hits: 0}; hooks.push(k); return k; };
  const unhook = async k => { hooks.splice(hooks.indexOf(k), 1); for (const r of k.held) await r.continue(); };

  await h.login();
  const test = (name, fn) => h.test(name, async () => {
    while (hooks.length) await unhook(hooks[0]);
    await board({reset: 1, add_role: ODD, add_user: NAME});
    await h.eval(() => document.querySelectorAll('.toast').forEach(t => t.remove()));
    if (!await h.eval(() => document.getElementById('users-panel').classList.contains('active'))) await h.tab('users'); else await refresh();
    await loaded();
    await board({get: 'calls'});
    await fn();
  });

  await test('the table', async () => {
    h.equal('a system user', await row('wazuh'), ['wazuh (system - API admin)', 'administrator', 'No', 'Protected']);
    h.equal('the one of the Dashboard', await row('wazuh-wui'), ['wazuh-wui (system - Dashboard)', 'administrator readonly', 'Yes', 'Protected']);
    h.equal('an API user', await row('soc-analyst'), ['soc-analyst (API user)', 'agents_admin', 'No', 'Edit Roles Delete']);
    h.equal('a name with markup, no role', await row(NAME), [NAME + ' (API user)', 'none', 'No', 'Edit Roles Delete']);
    h.equal('no markup came to life', await h.count('#usersBody i'), 0);
    h.equal('system users have no buttons', await h.eval(() => [...document.querySelectorAll('#usersBody tr')].filter(r => /system/.test(r.innerText)).map(r => r.querySelectorAll('button').length)), [0, 0]);
  });

  await test('the headers sort the table', async () => {
    for (const [n, label] of [[0, 'Username'], [1, 'Roles'], [2, 'Allow Run As']]) {
      await h.click({in: '#usersTable thead', sel: 'th', text: label});
      const up = await h.column('#usersBody', n);
      await h.click({in: '#usersTable thead', sel: 'th', text: label});
      const down = await h.column('#usersBody', n);
      h.check(label + ' turns round', up[0] === down[down.length - 1] && up[0] !== down[0], [up, down]);
    }
    const before = await h.column('#usersBody', 0);
    await h.click({in: '#usersTable thead', sel: 'th', text: 'Actions'});
    h.equal('Actions does not sort', await h.column('#usersBody', 0), before);
  });

  await test('refresh', async () => {
    await board({add_user: 'made-elsewhere'});
    const k = hook(/GET \/api\/users$/, 'hold');
    await h.click({in: '#users-panel .toolbar', text: 'Refresh'});
    h.equal('says that it loads', await h.text('#usersBody'), 'Loading...');
    await unhook(k);
    await loaded();
    h.check('shows the new user', !!await row('made-elsewhere'));
  });

  await test('the list cannot be read', async () => {
    h.allowFailure(/^\/api\/users$/, 500, 'GET');
    await fault({match: 'GET /security/users$', body: {title: 'Permission Denied', detail: ODD, error: 4000}});
    await refresh();
    h.equal('the reason, as text', await h.text('#usersBody'), 'Error: ' + ODD);
    await fault({match: 'GET /security/users$', raise: 'connection refused by the API'});
    await refresh();
    h.check('the API is away', /^Error: connection refused by the API/.test(await h.text('#usersBody')), await h.text('#usersBody'));
    await fault({match: 'GET /security/users$', body: {data: {affected_items: []}, error: 0}});
    await refresh();
    h.equal('nobody', await h.text('#usersBody'), 'No users found');
    await fault(null);
    let k = hook(/GET \/api\/users$/, '<html>proxy</html>');
    await refresh();
    h.check('an answer that is no JSON', /Error loading users: The server sent an answer that could not be read \(HTTP 200\)/.test(await h.text('#usersBody')), await h.text('#usersBody'));
    await unhook(k);
    k = hook(/GET \/api\/users$/, 'drop');
    await h.click({in: '#users-panel .toolbar', text: 'Refresh'});
    await h.until(() => !!document.querySelector('#usersBody .connection-error'));
    h.equal('the header says so', await h.text('.api-status'), 'Connection Lost');
    await unhook(k);
    await h.clickApi({in: '#usersBody', text: 'Retry'}, /GET \/api\/users$/);
    await loaded();
    await h.toast(/^\s*Connection restored/);
    h.check('back again', !!await row('soc-analyst'));
  });

  await test('the roles cannot be read', async () => {
    await fault({match: 'GET /security/roles', body: {title: 'Permission Denied', detail: 'no', error: 4000}});
    await refresh();
    h.check('a warning', /Could not fetch the roles/.test(await h.toast(/roles/)));
    h.equal('the roles by their number', (await row('soc-analyst'))[1], 'role_3');
    await create();
    h.check('Create says what to do', /Roles will be assigned after creation using "Edit Roles"/.test(await h.text('#modalBody')), await h.text('#modalBody'));
    h.equal('no boxes', await h.count('#roleCheckboxes input'), 0);
    await h.click(foot('Cancel'));
    await h.modalClosed();
    await edit('soc-analyst');
    h.check('Edit says why it is empty', /Could not fetch the roles from the Wazuh API/.test(await h.text('#roleCheckboxes')));
    h.equal('nothing to save, which would take all roles away', await h.eval(() => [...document.querySelectorAll('#modalFooter button')].map(b => b.innerText.trim())), ['Cancel']);
    await h.click(foot('Cancel'));
    await h.modalClosed();
  });

  await test('Create: every field, wrong and empty', async () => {
    await create();
    h.equal('the roles offered', await h.eval(() => [...document.querySelectorAll('#roleCheckboxes .multi-select-item')].map(e => e.innerText.trim())), ['administrator', 'readonly', 'agents_admin', 'agents_readonly', ODD]);
    h.equal('the password is hidden', await h.eval(() => document.getElementById('newPassword').type), 'password');
    const from = h.mark();
    const refuse = async (name, user, pass, want) => {
      await h.fill('#newUsername', user);
      await h.fill('#newPassword', pass);
      await h.click(foot('Create'));
      await h.toast(want);
      h.check(name + ': nothing else is said', await h.count('.toast') === 0);
    };
    await refuse('no name', '', GOOD, /^\s*Username is required/);
    await refuse('only spaces', '   ', GOOD, /^\s*Username is required/);
    await refuse('no password', 'new-user', '', /^\s*Password is required/);
    for (const [name, p] of [['no capital', 'str0ng!pass'], ['no small letter', 'STR0NG!PASS'], ['no digit', 'Strong!pass'], ['no special character', 'Str0ngpass'], ['too short', 'S0!rt']])
      await refuse('password: ' + name, 'new-user', p, /^\s*Password must contain/);
    h.equal('nothing was sent', h.since(from, /POST/).length, 0);
    h.allowFailure(/^\/api\/users$/, 400, 'POST');
    for (const bad of [ODD, 'two words', 'a/../b', '使用者']) {
      await refuse('name ' + bad, bad, GOOD, /^\s*Invalid username/);
      h.equal('the text stays in the field: ' + bad, await h.value('#newUsername'), bad);
    }
    h.equal('Wazuh was not asked', await calls(), []);
    await h.click(foot('Cancel'));
    await h.modalClosed();
    h.equal('no user', (await board({})).users.length, 4);
  });

  await test('Create without a role, and with roles', async () => {
    await create();
    await h.fill('#newUsername', '  plain.user_1-a ', {keys: true});
    await h.fill('#newPassword', GOOD, {keys: true});
    let q = await h.clickApi(foot('Create'), /POST \/api\/users$/);
    h.equal('sent', q.json, {username: 'plain.user_1-a', password: GOOD, role_names: []});
    await h.toast(/^\s*User 'plain\.user_1-a' created successfully/);
    await h.modalClosed();
    await h.until(() => /plain\.user_1-a/.test(document.getElementById('usersBody').innerText));
    h.equal('in the table', (await row('plain.user_1-a'))[1], 'none');
    await create();
    h.equal('an empty form again', [await h.value('#newUsername'), await h.value('#newPassword'), await ticked()], ['', '', []]);
    await h.fill('#newUsername', 'with-roles');
    await h.fill('#newPassword', `Aa1 <b>'"&`);
    await h.click(role('readonly'));
    await h.click(role('agents_admin'));
    await h.click(role(ODD));
    await h.click(role('agents_admin'));
    await h.click({in: '#roleCheckboxes', sel: 'input', nth: 3});
    h.equal('by the line and by the box', await ticked(), ['readonly', 'agents_readonly', ODD]);
    await calls();
    q = await h.clickApi(foot('Create'), /POST \/api\/users$/);
    h.equal('the names of the roles', q.json, {username: 'with-roles', password: `Aa1 <b>'"&`, role_names: ['readonly', 'agents_readonly', ODD]});
    await h.toast(/^\s*User 'with-roles' created successfully/);
    const done = await calls();
    h.equal('what Wazuh was asked', done.map(c => c.slice(0, 2).join(' ').replace(/\d+/, 'N')), ['POST /security/users', ...Array(3).fill('POST /security/users/N/roles')]);
    h.equal('the password as it was typed', done[0][2].password, `Aa1 <b>'"&`);
    await h.until(() => /with-roles/.test(document.getElementById('usersBody').innerText));
    h.equal('the table shows them', (await row('with-roles'))[1], 'readonly agents_readonly ' + ODD);
  });

  await test('Create is refused by Wazuh', async () => {
    await create();
    await h.fill('#newUsername', 'soc-analyst');
    await h.fill('#newPassword', GOOD);
    await h.click(role('readonly'));
    let q = await h.clickApi(foot('Create'), /POST \/api\/users$/);
    h.equal('exists already', [q.status, await h.toast(/User already exists/)], [400, 'User already exists']);
    h.equal('the form is still there', [await h.value('#newUsername'), await ticked()], ['soc-analyst', ['readonly']]);
    h.equal('the other user kept its roles', (await board({})).users[2].roles, [3]);
    await fault({match: 'POST /security/users$', status: 400, body: {title: 'Bad Request', detail: ODD}});
    await h.click(foot('Create'));
    h.equal('the reason, as text', await h.toast(/<b>/), ODD);
    await fault(null);
    const k = hook(/POST \/api\/users$/, 'drop');
    await h.click(foot('Create'));
    await h.toast(/^\s*Backend Service Unavailable/);
    await unhook(k);
    h.check('and still open', await h.eval(() => document.getElementById('modal').classList.contains('show')));
    // the user is made, a role is not
    await h.fill('#newUsername', 'half-done');
    await fault({match: 'POST /security/users/\\d+/roles', body: {title: 'Permission Denied', detail: ODD, error: 4000}});
    q = await h.clickApi(foot('Create'), /POST \/api\/users$/);
    await h.until(() => /half-done/.test(document.getElementById('toastContainer').innerText));
    const kind = await h.eval(() => [...document.querySelectorAll('.toast')].find(t => /half-done/.test(t.textContent)).className);
    const said = await h.toast(/half-done/);
    h.check('a warning, not a success', /warning/.test(kind) && said.includes('created, but roles are missing: ') && said.includes(ODD), [kind, said]);
    await h.modalClosed();
    await h.until(() => /half-done/.test(document.getElementById('usersBody').innerText));
    h.equal('without the role', (await row('half-done'))[1], 'none');
  });

  await test('Create is left by the cross and by Escape', async () => {
    await create();
    await h.fill('#newUsername', 'never');
    await cross();
    await create();
    await h.press('Escape', '#newUsername');
    await h.modalClosed();
    h.equal('no user', (await board({})).users.length, 4);
  });

  await test('Edit Roles', async () => {
    await edit('soc-analyst');
    h.check('says whose', /^Roles for user "soc-analyst"/.test(await h.text('#modalBody')), await h.text('#modalBody'));
    h.equal('the roles of now', await ticked(), ['agents_admin']);
    await h.click(role('readonly'));
    await h.click(role('agents_admin'));
    let q = await h.clickApi(foot('Save'), /PUT \/api\/users\/soc-analyst\/roles$/);
    h.equal('sent', q.json, {role_ids: [2]});
    await h.toast(/^\s*Roles updated for user 'soc-analyst'/);
    await h.modalClosed();
    h.equal('first the new one, then the old one', (await calls()).map(c => [c[0], c[3].role_ids]), [['POST', 2], ['DELETE', 3]]);
    await h.until(() => /soc-analyst \(API user\)\s+readonly/.test(document.getElementById('usersBody').innerText));
    await loaded();
    await edit('soc-analyst');
    h.equal('the dialog shows the new state', await ticked(), ['readonly']);
    await h.tick({in: '#roleCheckboxes', sel: 'input', nth: 1}, false);
    q = await h.clickApi(foot('Save'), /PUT \/api\/users\/soc-analyst\/roles$/);
    h.equal('no role at all', q.json, {role_ids: []});
    await h.toast(/^\s*Roles updated/);
    await h.until(() => /soc-analyst \(API user\)\s+none/.test(document.getElementById('usersBody').innerText));
    for (const leave of [() => h.click(foot('Cancel')), cross, () => h.press('Escape')]) {
      await loaded();
      const from = h.mark();
      await edit('soc-analyst');
      await h.click(role('administrator'));
      await leave();
      await h.modalClosed();
      h.equal('left without saving', h.since(from, /PUT/).length, 0);
    }
    h.equal('no change', (await board({})).users[2].roles, []);
  });

  await test('Edit Roles is refused', async () => {
    h.allowFailure(/^\/api\/users\/[^/]+\/roles$/, 400, 'PUT');
    h.allowFailure(/^\/api\/users\/soc-analyst\/roles$/, 404, 'PUT');
    await edit('soc-analyst');
    await h.click(role('readonly'));
    await h.click(role('agents_admin'));
    await fault({match: 'POST /security/users/\\d+/roles', body: {title: 'Permission Denied', detail: ODD, error: 4000}});
    await h.click(foot('Save'));
    h.equal('the new role', await h.toast(/Role/), 'Role 2 could not be assigned, no role was removed: ' + ODD);
    h.equal('the choice stays', await ticked(), ['readonly']);
    h.equal('the old role stays', (await board({})).users[2].roles, [3]);
    await fault({match: 'DELETE /security/users/\\d+/roles', body: {title: 'Permission Denied', detail: 'no', error: 4000}});
    await h.click(foot('Save'));
    h.equal('the old role', await h.toast(/Role/), 'Role 3 could not be removed: no');
    await fault(null);
    let k = hook(/PUT /, 'drop');
    await h.click(foot('Save'));
    await h.toast(/^\s*Backend Service Unavailable/);
    await unhook(k);
    await fault({match: 'GET /security/users$', body: {data: {affected_items: []}, error: 0}});
    await h.click(foot('Save'));
    h.equal('the user is gone', await h.toast(/not found/), `User 'soc-analyst' not found`);
    await fault(null);
    await h.click(foot('Save'));
    await h.toast(/^\s*Roles updated/);
    await h.modalClosed();
    await loaded();
    await edit(NAME);
    h.check('a name with markup, as text', (await h.text('#modalBody')).startsWith(`Roles for user "${NAME}"`) && await h.count('#modalBody i') === 0, await h.text('#modalBody'));
    await h.click(foot('Save'));
    await h.toast(/^\s*Invalid username/);
    await h.click(foot('Cancel'));
    await h.modalClosed();
  });

  await test('Delete', async () => {
    h.allowFailure(/^\/api\/users\//, 400, 'DELETE');
    const from = h.mark();
    await h.click(await inRow('soc-analyst', 'Delete'));
    h.equal('the question', await h.confirm(false), 'Delete user "soc-analyst"?');
    await h.modalClosed();
    await h.click(await inRow('soc-analyst', 'Delete'));
    await h.modalOpen(/^Confirm$/);
    await cross();
    await h.click(await inRow('soc-analyst', 'Delete'));
    await h.modalOpen(/^Confirm$/);
    await h.press('Escape');
    await h.modalClosed();
    h.equal('nothing was sent', h.since(from, /DELETE/).length, 0);
    await fault({match: 'DELETE /security/users', body: {data: {affected_items: [], failed_items: [{error: {code: 5008, message: ODD}, id: [100]}]}, error: 1}});
    await h.click(await inRow('soc-analyst', 'Delete'));
    await h.confirm();
    h.equal('refused, as text', await h.toast(/<b>/), ODD);
    h.check('still in the table', !!await row('soc-analyst'));
    await fault(null);
    const k = hook(/DELETE /, 'drop');
    await h.click(await inRow('soc-analyst', 'Delete'));
    await h.confirm();
    await h.toast(/^\s*Backend Service Unavailable/);
    await unhook(k);
    await h.click(await inRow('soc-analyst', 'Delete'));
    const at = h.mark();
    await h.confirm();
    const q = await h.api(/DELETE \/api\/users\/soc-analyst$/, at);
    h.equal('done', q.status, 200);
    await h.toast(/^\s*User 'soc-analyst' deleted successfully/);
    await h.until(() => !/soc-analyst/.test(document.getElementById('usersBody').innerText));
    h.equal('only that one', (await board({})).users.map(u => u.username), ['wazuh', 'wazuh-wui', NAME]);
    await loaded();
    await h.click(await inRow(NAME, 'Delete'));
    h.equal('a name with markup, as text', await h.confirm(), `Delete user "${NAME}"?`);
    await h.toast(/^\s*Invalid username/);
  });

  await test('gone in the meantime', async () => {
    await board({reset: 1});
    await h.click(await inRow(NAME, 'Edit Roles'));
    await h.click(foot('Cancel'));
    await board({add_user: 'short-lived'});
    await refresh();
    await board({reset: 1});
    await h.click(await inRow('short-lived', 'Delete'));
    await h.confirm();
    h.equal('says so', await h.toast(/not found/), 'User "short-lived" not found');
  });

  for (const [lang, name] of [['zh-TW', '繁體中文'], ['ja', '日本語']]) {
    await test('in ' + lang, async () => {
      await h.eval(() => document.querySelectorAll('.toast').forEach(t => t.remove()));      // they lie over the header
      await h.click('#langToggle');
      await language(name);
      if (!await h.eval(() => document.getElementById('users-panel').classList.contains('active'))) await h.tab('users');
      await loaded();
      const odd = [];
      // words of the page itself that are still English: everything but names and roles
      const english = async where => { const t = await h.eval(s => document.querySelector(s).innerText, where); for (const l of t.split('\n')) if (/[A-Za-z]{3,} [A-Za-z]{3,}/.test(l.replace(/API|Wazuh|Dashboard|administrator readonly/g, ''))) odd.push(l); };
      await english('#users-panel');
      await h.click('#users-panel .btn-success');
      await h.until(() => document.getElementById('modal').classList.contains('show'));
      await h.click('#modalFooter button:first-child');
      await h.modalClosed();
      await h.click('#users-panel .btn-success');
      await h.until(() => document.getElementById('modal').classList.contains('show'));
      await english('.modal-content');
      await h.click('#modalFooter .btn-success');
      await wait(150);
      await english('#toastContainer');
      await h.fill('#newUsername', 'lang-' + lang);
      await h.fill('#newPassword', GOOD);
      await fault({match: 'POST /security/users/\\d+/roles', body: {title: 'x', detail: 'y', error: 4000}});
      await h.click({in: '#roleCheckboxes', sel: 'input', nth: 1});
      await h.clickApi('#modalFooter .btn-success', /POST \/api\/users$/);
      await wait(150);
      await english('#toastContainer');
      await h.modalClosed();
      await fault(null);
      await h.until(u => document.getElementById('usersBody').innerText.includes(u), 'lang-' + lang);
      await h.click(`#usersBody button[data-user="lang-${lang}"].btn-warning`);
      await wait(100);
      await h.click('#modalFooter button:first-child');
      await h.modalClosed();
      await h.click(`#usersBody button[data-user="lang-${lang}"].btn-warning`);
      await wait(100);
      await english('.modal-content');
      await h.clickApi('#modalFooter .btn-primary', /PUT /);
      await wait(150);
      await english('#toastContainer');
      await h.modalClosed();
      await loaded();
      await h.click(`#usersBody button[data-user="lang-${lang}"].btn-danger`);
      await wait(100);
      await english('.modal-content');
      await h.clickApi('#modalFooter .btn-danger', /DELETE /);
      await wait(150);
      await english('#toastContainer');
      const k = hook(/GET \/api\/users$/, '<html>');
      await h.click('#users-panel .toolbar .btn-primary');
      await loaded();
      await english('#usersBody');
      await unhook(k);
      h.equal('no English sentence', odd, []);
      await h.eval(() => document.querySelectorAll('.toast').forEach(t => t.remove()));      // they lie over the header
      await h.click('#langToggle');
      await language('English');
      await h.tab('users');
      await loaded();
    });
  }
};
