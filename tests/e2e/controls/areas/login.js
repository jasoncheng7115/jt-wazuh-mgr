/* The login page, and what the page header holds: tabs, figures, language, theme, Settings, state of the
 * connection, the countdown of the session, Logout. The lockout comes last: it is for the whole address.
 * mock_ext/login_shared.py answers as the authentication of the Wazuh API; GET /__login is its switchboard. */
const {wait} = require('../harness.js');

const ODD = `<b>x</b>'"&`;
const SUBMIT = '.btn-login';
const AGENTS = '#agents-panel .toolbar button.btn-primary[title="Refresh agent list"]';

module.exports = async function (h) {
  const five = h.major === 5;
  const page = h.page;
  const board = o => h.eval(u => fetch('/__login?' + u, {cache: 'no-store'}).then(r => r.json()), new URLSearchParams(o).toString());
  const where = () => h.eval(() => location.pathname + location.search + location.hash);
  const clearToasts = () => h.eval(() => document.querySelectorAll('.toast').forEach(t => t.remove()));

  /* A refusal that comes only when the page is still open at that moment: it is the other areas that test it. */
  const mayFail = (path, status) => h.expected.push({path, status, hits: 1});
  mayFail(/^\/api\/nodes\/node-02\/logs-info/, 400);        // a worker without SSH access
  mayFail(/^\/api\/ai\/incidents/, 409);                   // no indexer is set up

  const hooks = [];
  await page.setRequestInterception(true);
  page.on('request', r => {
    const k = hooks.find(x => x.re.test(r.method() + ' ' + r.url().slice(h.base.length)));
    if (!k) return r.continue().catch(() => {});      // the page may be closing
    k.hits++;
    return k.act === 'drop' ? r.abort() : k.held.push(r);
  });
  const hook = (re, act) => { const k = {re, act, held: [], hits: 0}; hooks.push(k); return k; };
  const unhook = async k => { hooks.splice(hooks.indexOf(k), 1); for (const r of k.held) await r.continue(); };

  /* A click that leaves the page. What the recorder notes would be lost with the page, so a first click is kept from leaving. */
  const leave = async target => {
    await h.eval(() => addEventListener('click', e => { e.preventDefault(); e.stopImmediatePropagation(); }, {once: true, capture: true}));
    await h.click(target);
    await h.take();
    await Promise.all([page.waitForNavigation({waitUntil: 'networkidle2'}), h.click(target)]);
  };
  /* Fills in and sends the form; returns what was sent. */
  const send = async (user, password) => {
    if (user !== undefined) await h.fill('#username', user);
    if (password !== undefined) await h.fill('#password', password);
    const from = h.mark();
    await leave(SUBMIT);
    return Object.fromEntries(new URLSearchParams(h.since(from, /POST \/login$/)[0].body));
  };
  const said = () => h.text('.error-message');
  const inApp = () => h.until(() => document.querySelectorAll('#agentsBody tr').length > 1);
  // over an empty page: the application asks for its figures by itself, and is sent to the login meanwhile
  const signedOut = async () => { await h.take(); await page.goto('about:blank'); await h.goto('/logout'); await h.find('#username'); };
  const pick = async (menu, text) => { await clearToasts(); await h.click(menu); await leave({in: '.jtwz-lang-menu', text}); };
  /* Waits until the page has stopped going from one address to another. */
  const SLOW = Number(process.env.E2E_SLOW) || 1;
  const settled = async () => {
    let loads = 0;
    const count = f => { if (f === page.mainFrame()) loads++; };
    page.on('framenavigated', count);
    for (let quiet = 0, last = 0, i = 0; quiet < 12 && i < 60; i++) { await wait(100); if (loads === last) quiet++; else { quiet = 0; last = loads; } }
    await h.until(() => document.readyState === 'complete');
    page.off('framenavigated', count);
    return loads;
  };

  // back at the login form; on a busy host that can take longer than settled() waits for the next page
  const formBack = () => page.waitForFunction(() => location.pathname === '/login' && !!document.getElementById('username'), {timeout: 9000 * SLOW, polling: 60});

  /* Every test starts signed out, or signed in when its name begins with "in the app". */
  const test = (name, fn) => h.test(name, async () => {
    while (hooks.length) await unhook(hooks[0]);
    await signedOut();
    await board({reset: 1});
    if (/^in the app/.test(name)) { await h.login(); await wait(300); await clearToasts(); }
    await fn();
  });

  /* ---- the login page ---- */

  await test('the form', async () => {
    h.check('name and version', /^jt-wazuh-mgr v\d+\.\d+/.test(await h.text('.logo')), await h.text('.logo'));
    h.equal('how long a session lasts', await h.text('#password + p'), 'Session expires after 120 minutes');
    h.check('the server', /^API: localhost:55000/.test(await h.text('.info-text')), await h.text('.info-text'));
    h.equal('the password is hidden', await h.eval(() => document.getElementById('password').type), 'password');
    const from = h.mark();
    await h.click(SUBMIT);
    await h.fill('#username', 'soc-analyst');
    await h.click(SUBMIT);
    await h.fill('#username', '');
    await h.fill('#password', 'demo-password');
    await h.click(SUBMIT);
    h.equal('nothing is sent while a field is empty', h.since(from, /POST/).length, 0);
    h.equal('no error yet', await said(), null);
  });

  await test('a right password', async () => {
    await h.fill('#username', 'soc-analyst', {keys: true});
    await h.fill('#password', 'demo-password', {keys: true});
    const sent = await send();
    h.equal('sent', [sent.username, sent.password, sent.host, sent.port], ['soc-analyst', 'demo-password', 'localhost', '55000']);
    await inApp();
    h.equal('in the application', await where(), '/#agents');
    h.equal('who', await h.text('.user-meta strong'), 'soc-analyst');
    await h.goto('/login');
    h.equal('the login page sends a signed-in user back', await where(), '/#agents');
  });

  await test('Enter sends the form', async () => {
    await h.fill('#username', 'soc-analyst');
    await h.fill('#password', 'demo-password');
    await Promise.all([page.waitForNavigation({waitUntil: 'networkidle2'}), h.press('Enter', '#password')]);
    await inApp();
  });

  await test('a wrong password', async () => {
    await send(ODD, 'wrong');
    h.equal('counted', await said(), 'Invalid username or password. 2 attempt(s) remaining.');
    h.equal('the name stays, the password does not', [await h.value('#username'), await h.value('#password')], [ODD, '']);
    await send('soc-analyst', `demo-password `);
    h.equal('a space more is another password', await said(), 'Invalid username or password. 1 attempt(s) remaining.');
    await send('soc-analyst', 'demo-password');
    await inApp();
    await signedOut();
    await send('soc-analyst', 'wrong');
    h.equal('a login starts the count again', await said(), 'Invalid username or password. 2 attempt(s) remaining.');
    await board({auth: 'empty'});
    await send('soc-analyst', 'demo-password');
    h.equal('an answer without a token', await said(), 'Authentication failed. 1 attempt(s) remaining.');
    await board({auth: ''});
    await send('soc-analyst', 'demo-password');
    await inApp();
  });

  const TROUBLE = [
    ['403', 'Connection failed: Access forbidden - check user permissions'],
    ['500', 'Connection failed: API returned status 500'],
    ['timeout', 'Connection timeout - Wazuh API at localhost:55000 is not responding'],
    ['connect_timeout', 'Connection timeout - Wazuh API at localhost:55000 is not responding'],
    ['ssl', 'SSL certificate error - certificate verify failed: ' + ODD],
  ];
  await test('the Wazuh API has trouble', async () => {
    for (const [how, want] of TROUBLE) {
      await board({auth: how});
      await send('soc-analyst', 'demo-password');
      h.equal(how, await said(), want);
    }
    h.equal('no markup came to life', await h.count('.error-message b'), 0);
    await board({auth: ''});
    await send('soc-analyst', 'wrong');
    h.equal('trouble is no failed attempt', await said(), 'Invalid username or password. 2 attempt(s) remaining.');
    await send('soc-analyst', 'demo-password');
    await inApp();
  });

  await test('Settings: host and port', async () => {
    h.equal('folded', await h.count('#advancedSettings'), 0);
    await h.click({in: '.info-text', text: 'Settings'});
    h.equal('open, with the present values', [await h.value('#hostInput'), await h.value('#portInput')], ['localhost', '55000']);
    await h.click({in: '.info-text', text: 'Settings'});
    h.equal('folded again', await h.count('#advancedSettings'), 0);
    const other = async (host, port) => {
      if (!await h.count('#advancedSettings')) await h.click({in: '.info-text', text: 'Settings'});
      await h.fill('#hostInput', host);
      await h.fill('#portInput', port);
      const sent = await send('soc-analyst', 'demo-password');
      h.equal(`sent ${host}:${port}`, [sent.host, sent.port], [host, port]);
      return said();
    };
    h.equal('a closed port', await other('127.0.0.1', '1'), 'Cannot connect to Wazuh API at 127.0.0.1:1 - check if the service is running');
    h.check('the page names that server', /^API: 127\.0\.0\.1:1 /.test(await h.text('.info-text') + ' '), await h.text('.info-text'));
    await h.click({in: '.info-text', text: 'Settings'});
    h.equal('the values stay', [await h.value('#hostInput'), await h.value('#portInput'), await h.value('#username')], ['127.0.0.1', '1', 'soc-analyst']);
    h.equal('no port', await other('localhost', ''), 'Invalid port number.');
    h.check('a port that does not exist', /^(Connection failed|Cannot connect)/.test(await other('127.0.0.1', '99999')), await said());
    h.check('no host', /^Connection failed/.test(await other('', '55000')), await said());
    h.check('a host with markup', /^(Connection failed|Cannot connect)/.test(await other(ODD, '55000')) && await h.count('.login-container b') === 0, await said());
    await h.click({in: '.info-text', text: 'Settings'});
    h.equal('shown again as text', await h.value('#hostInput'), ODD);
    h.equal('and back to a server that answers', await other('localhost', '55000'), null);
    await inApp();
  });

  await test('the form is too old', async () => {
    h.allowFailure(/^\/login$/, 400, 'POST');
    await page.deleteCookie(...await page.cookies());
    await send('soc-analyst', 'demo-password');
    h.equal('says so', await said(), 'Your session expired. Please try again.');
    h.equal('the name stays', await h.value('#username'), 'soc-analyst');
    await send(undefined, 'demo-password');
    await inApp();
  });

  await test('a link from a notification opens after the login', async () => {
    await h.goto('/?c=12&case=x&next=//example.com');
    h.check('first the login', /^\/login/.test(await where()), await where());
    h.allowFailure(/^\/api\/ai\/conversations\/12/, 404);
    const from = h.mark();
    await send('soc-analyst', 'demo-password');
    await h.api(/GET \/api\/ai\/conversations\/12/, from);
    await h.until(() => document.getElementById('aichat-panel').classList.contains('active'));
  });

  for (const [lang, name, words] of [
    ['zh-TW', '繁體中文', ['Wazuh 認證', '帳號或密碼錯誤']],
    ['ja', '日本語', ['認証', 'パスワードが正しくありません']]]) {
    await test('the login page in ' + lang, async () => {
      await pick('#langToggle', name);
      const english = [];
      const look = async () => { for (const l of (await h.eval(() => document.querySelector('.login-container').innerText)).split('\n')) if (/[A-Za-z]{3,} [A-Za-z]{3,}/.test(l.replace(/API|Wazuh/g, ''))) english.push(l); };
      await look();
      h.equal('the language of the page', await h.eval(() => document.documentElement.lang), lang);
      await send('soc-analyst', 'wrong');
      h.check('the error', (await said()).includes(words[1]), await said());
      for (const how of ['timeout', '500', '403', 'empty']) { await board({auth: how}); await send('soc-analyst', 'demo-password'); await look(); }
      await board({auth: ''});
      await page.deleteCookie(...await page.cookies());
      h.allowFailure(/^\/login$/, 400, 'POST');
      await send('soc-analyst', 'demo-password');
      await look();
      h.equal('no English sentence', english, []);
      await send('soc-analyst', 'demo-password');
      await inApp();
      h.check('the application has the same language', await h.eval(() => document.documentElement.lang) === lang);
      h.check('the countdown too', /：/.test(await h.text('#sessionTimer')), await h.text('#sessionTimer'));
      await signedOut();
      await pick('#langToggle', 'English');
      h.check('English again', /Login with your Wazuh credentials/.test(await h.text('.logo')));
    });
  }

  /* ---- menus, on both pages ---- */

  const themes = async () => {
    await clearToasts();
    const now = () => h.eval(() => [document.documentElement.dataset.themePref, document.documentElement.dataset.theme]);
    for (const [text, want] of [['Light', ['light', 'light']], ['Dark', ['dark', 'dark']]]) {
      await h.click('#themeToggle');
      await h.click({in: '.jtwz-theme-menu', text});
      h.equal(text, await now(), want);
      h.equal(text + ': menu closed', await h.count('.jtwz-theme-menu'), 0);
    }
    await page.emulateMediaFeatures([{name: 'prefers-color-scheme', value: 'light'}]);
    await h.click('#themeToggle');
    await h.click({in: '.jtwz-theme-menu', text: 'Follow system'});
    h.equal('Follow system', await now(), ['system', 'light']);
    await page.emulateMediaFeatures([{name: 'prefers-color-scheme', value: 'dark'}]);
    await h.until(() => document.documentElement.dataset.theme === 'dark');
    await h.click('#themeToggle');
    h.equal('the mark is on the choice', await h.eval(() => document.querySelector('.jtwz-theme-menu [aria-checked="true"]').dataset.themeChoice), 'system');
    await h.take();
    await page.reload({waitUntil: 'networkidle2'});
    await clearToasts();
    h.equal('kept over a reload', await now(), ['system', 'dark']);
    await h.click('#themeToggle');
    await h.click({in: '.jtwz-theme-menu', text: 'Dark'});
  };
  const menus = async () => {
    const open = () => h.eval(() => ['.jtwz-lang-menu:not(.jtwz-theme-menu)', '.jtwz-theme-menu'].map(s => !document.querySelector(s).hidden));
    await h.click('#langToggle');
    h.equal('the language menu', await open(), [true, false]);
    h.equal('each under its own name', await h.eval(() => [...document.querySelectorAll('.jtwz-lang-menu:not(.jtwz-theme-menu) button')].map(b => b.innerText.replace('✓', '').trim())), ['English', '繁體中文', '日本語']);
    await h.click('#themeToggle');
    h.equal('only one is open', await open(), [false, true]);
    await h.press('Escape');
    h.equal('Escape', await open(), [false, false]);
    h.equal('back on the button', await h.eval(() => document.activeElement.id), 'themeToggle');
    await h.click('#langToggle');
    await h.press('ArrowDown');
    h.equal('arrow down', await h.eval(() => document.activeElement.lang), 'zh-TW');
    await h.press('ArrowUp');
    await h.press('ArrowUp');
    h.equal('arrow up goes round', await h.eval(() => document.activeElement.lang), 'ja');
    await h.click(await h.count('.user-meta') ? '.user-meta' : '.logo');
    h.equal('a click elsewhere', await open(), [false, false]);
    await h.click('#langToggle');
    await h.click('#langToggle');
    h.equal('the button closes it', await open(), [false, false]);
    await h.click('#langToggle');
    await h.click({in: '.jtwz-lang-menu', text: 'English'});
    h.equal('the present language only closes it', await open(), [false, false]);
  };
  await test('theme on the login page', themes);
  await test('menus on the login page', menus);
  await test('in the app: theme', themes);
  await test('in the app: menus', menus);
  await test('in the app: language', async () => {
    await h.tab('users');
    await pick('#langToggle', '日本語');
    h.equal('stays on the tab', await where(), '/#users');
    h.check('Japanese', /ログアウト/.test(await h.text('header')), await h.text('header'));
    await pick('#langToggle', '繁體中文');
    h.check('Chinese', /登出/.test(await h.text('header')), await h.text('header'));
    await pick('#langToggle', 'English');
    h.check('English', /Logout/.test(await h.text('header')));
  });

  /* ---- the header ---- */

  await test('in the app: the title', async () => {
    const link = await h.eval(() => { const a = document.querySelector('header h1 a'); return [a.innerText, a.href, a.target, a.rel]; });
    h.check('version and licence', /^v\d+\.\d+\.\d+ · AGPL-3\.0$/.test(link[0]), link[0]);
    h.equal('the source', link.slice(1), ['https://github.com/jasoncheng7115/jt-wazuh-mgr', '_blank', 'noopener']);
    h.equal('beta is said on 5.x', await h.text('#v5Badge'), five ? 'Wazuh 5.0.0 · beta' : null);
  });

  await test('in the app: tabs', async () => {
    const names = await h.eval(() => [...document.querySelectorAll('.tab')].filter(t => t.getClientRects().length).map(t => t.dataset.tab));
    const src = await h.follow('header h1 a');
    h.check('the source code of this version, in another tab', /^https:\/\/github\.com\/.+\/jt-wazuh-mgr/.test(src[0]) && src[1] === '_blank', src);
    h.check('the tabs of this version', names.length >= 12 && names.includes('inventory') === !five, names);
    for (const n of names) {
      await h.tab(n);
      h.equal(n, await h.eval(() => [location.hash, [...document.querySelectorAll('.tab.active')].map(t => t.dataset.tab).join(), [...document.querySelectorAll('.panel')].filter(p => p.getClientRects().length).map(p => p.id).join()]), ['#' + n, n, n + '-panel']);
    }
    await h.tab('users');
    await h.tab('groups');
    await page.goBack();
    await h.until(() => document.getElementById('users-panel').classList.contains('active'));
    await page.goForward();
    await h.until(() => document.getElementById('groups-panel').classList.contains('active'));
    await h.take();
    await page.reload({waitUntil: 'networkidle2'});
    h.check('a reload stays on the tab', await h.eval(() => document.getElementById('groups-panel').classList.contains('active')));
  });

  await test('in the app: the figures', async () => {
    const figure = id => h.until(i => /^\d+$/.test(document.getElementById(i).innerText.trim()), id).then(async () => Number(await h.text('#' + id)));
    const all = await figure('totalAgents'), sum = [];
    for (const [id, label] of [['activeAgents', 'Active'], ['disconnectedAgents', 'Disconnected'], ['pendingAgents', 'Pending']]) {
      await h.tab('users');
      await h.click({in: '#statsBar', sel: '.stat-item', text: label});
      await h.until(() => document.getElementById('agents-panel').classList.contains('active'));
      const n = await figure(id);
      sum.push(n);
      const states = await h.eval(() => [...document.querySelectorAll('#agentsBody tr')].filter(r => r.cells.length > 5).map(r => r.innerText));
      h.equal(label + ': as many rows', states.length, n);
      h.equal(label + ': the address is the one of the tab', await h.eval(() => location.hash), '#agents');
      h.check(label + ': no other tab stays marked', await h.count('.tab.active') === 1);
    }
    h.equal('the sum', sum.reduce((a, b) => a + b), all);
    await h.click({in: '#statsBar', sel: '.stat-item', text: 'Total Agents'});
    h.equal('all again', await h.eval(() => [...document.querySelectorAll('#agentsBody tr')].filter(r => r.cells.length > 5).length), all);
  });

  await test('in the app: Settings', async () => {
    const k = hook(/GET \/api\/settings$/, 'hold');
    await h.click({in: 'header', text: 'Settings'});
    await h.modalOpen(/^Settings$/);
    h.equal('loads', await h.text('#modalBody'), 'Loading...');
    await unhook(k);
    await h.until(() => /Repository/.test(document.getElementById('modalBody').innerText));
    const text = await h.text('#modalBody');
    for (const want of [/Host localhost/, /Port 55000/, /Username soc-analyst/, /SSL Verify (Enabled|Disabled)/, /Status (Enabled|Disabled)/, /Version v\d+\.\d+/, /License AGPL-3\.0/])
      h.check(String(want), want.test(text), text);
    h.equal('links to the source', await h.eval(() => [...document.querySelectorAll('#modalBody a')].map(a => a.href + ' ' + a.target)), Array(2).fill('https://github.com/jasoncheng7115/jt-wazuh-mgr _blank'));
    await h.click('.modal-close');
    await h.modalClosed();
    await h.click({in: 'header', text: 'Settings'});
    await h.until(() => /Repository/.test(document.getElementById('modalBody').innerText));
    await h.press('Escape');
    await h.modalClosed();
    await h.click({in: 'header', text: 'Settings'});
    await h.click({in: '#modalBody', text: 'Setup Guide'});
    await h.modalOpen(/SSH/);
    h.check('the guide', /ssh-keygen/.test(await h.text('#modalBody')));
    await h.click('.modal-close');
    await h.modalClosed();
    const d = hook(/GET \/api\/settings$/, 'drop');
    await h.click({in: 'header', text: 'Settings'});
    await h.until(() => !!document.querySelector('#modalBody .alert-error'));
    h.equal('without the server', await h.text('#modalBody'), 'Error loading settings: Backend Service Unavailable');
    await unhook(d);
    await h.click('.modal-close');
    await h.modalClosed();
  });

  await test('a user name that looks like a script', async () => {
    const name = '`${window.__hit=1}<b>x</b>\'"\\';
    await send(name, 'demo-password');
    await inApp();
    h.equal('in the header', await h.text('.user-meta strong'), name);
    await h.until(() => !document.querySelector('.toast'));       // on 5.x a notice lies over the header at first
    await h.click({in: 'header', text: 'Settings'});
    await h.until(() => /Repository/.test(document.getElementById('modalBody').innerText));
    h.check('in Settings', (await h.text('#modalBody')).includes('Username ' + name), await h.text('#modalBody'));
    h.equal('it is no script', await h.eval(() => window.__hit), undefined);
    await h.click('.modal-close');
  });

  await test('in the app: a narrow window', async () => {
    for (const width of [1920, 1280, 1000, 800, 420, 360]) {
      await page.setViewport({width, height: 900});
      await wait(250);
      const over = await h.eval(() => { const x = document.querySelector('header'); return [x.scrollWidth - x.clientWidth, document.documentElement.scrollWidth - innerWidth]; });
      h.check(`${width}: nothing sticks out`, over[0] <= 1 && over[1] <= 1, over);
      await h.click('#themeToggle');
      const box = await h.eval(() => { const r = document.querySelector('.jtwz-theme-menu').getBoundingClientRect(); return [Math.round(r.left), Math.round(r.right)]; });
      h.check(`${width}: the menu is in the window`, box[0] >= 0 && box[1] <= width, box);
      await h.click('#themeToggle');
      h.check(`${width}: Logout can be reached`, await h.eval(() => { const r = document.querySelector('a.btn-logout').getBoundingClientRect(); return r.left >= 0 && r.right <= innerWidth && r.width > 0; }));
    }
    await page.setViewport({width: 1440, height: 1000});
  });

  await test('in the app: a notice is closed by its cross', async () => {
    await h.tab('users');
    await h.click({in: '#users-panel', text: 'Create User'});
    await h.click({in: '#modalFooter', text: 'Create'});
    await h.until(() => !!document.querySelector('.toast'));
    await h.click('.toast .toast-close');
    h.equal('gone', await h.count('.toast'), 0);
    await h.click({in: '#modalFooter', text: 'Create'});
    await h.until(() => !!document.querySelector('.toast'));
    await wait(5000);
    h.equal('or by itself', await h.count('.toast'), 0);
    await h.click({in: '#modalFooter', text: 'Cancel'});
  });

  /* ---- connection, token, end of the session ---- */

  await test('in the app: the connection is lost and comes back', async () => {
    const state = () => h.eval(() => { const s = document.querySelector('.api-status'); return [s.textContent, s.title, s.className]; });
    h.equal('connected', await state(), ['API Connected', 'API Connected', 'api-status connected']);
    const k = hook(/\/api\/agents$/, 'drop');
    await h.click(AGENTS);
    await h.until(() => !!document.querySelector('#agentsBody .connection-error'));
    h.equal('lost', await state(), ['Connection Lost', 'Connection Lost', 'api-status disconnected']);
    await h.click({in: '#agentsBody', text: 'Retry'});
    await h.until(() => !!document.querySelector('#agentsBody .connection-error'));
    h.equal('still lost', (await state())[0], 'Connection Lost');
    await unhook(k);
    await h.click({in: '#agentsBody', text: 'Retry'});
    await h.toast(/^\s*Connection restored/);
    await inApp();
    h.pageErrors = h.pageErrors.filter(e => !/refreshAgents error/.test(e));      // reported on the console, on purpose
    h.equal('back', await state(), ['API Connected', 'API Connected', 'api-status connected']);
  });

  await test('in the app: the countdown', async () => {
    const app = page.url();
    // a late answer would bring the old session cookie back; a request cut off by the test before never counts as finished
    // (every answer renews the cookie, so the icon the browser asks for by itself has to be in first)
    const away = async () => { await page.goto(new URL('/static/ai_chat.js', app).href, {waitUntil: 'networkidle0'}); await wait(1500); };
    h.tolerate(/^\/favicon\.ico$/, 404);
    const left = async () => { const m = /^Expires: (?:(\d+):)?(\d+):(\d\d)$/.exec(await h.text('#sessionTimer')); return m ? (m[1] || 0) * 3600 + m[2] * 60 + Number(m[3]) : null; };
    const a = await left();
    await wait(2100);
    const b = await left();
    h.check('two hours, running down', a > 7100 && a <= 7200 && b < a && a - b <= 5 * (Number(process.env.E2E_SLOW) || 1), [a, b]);
    const colour = () => h.eval(() => { const s = document.querySelector('#sessionTimer span'); return s && s.getAttribute('style'); });
    h.equal('no colour', await colour(), null);
    for (const [s, want] of [[170, 'color:var(--warning);'], [55, 'color:var(--danger);']]) {
      await away();
      await board({session_in: s});
      await h.take();
      await page.goto(app, {waitUntil: 'networkidle2'});
      h.check(`${s} seconds left`, await left() <= s && await left() > s - 40, await h.text('#sessionTimer'));
      h.equal(`${s} seconds: colour`, await colour(), want);
    }
    await away();
    const secs = Math.ceil(7 * SLOW);                          // the page has to be loaded before it ends
    await board({session_in: secs});
    await h.take();
    await page.goto(app, {waitUntil: 'domcontentloaded'});     // not network idle: the page itself leaves two seconds after the end
    const end = await h.eval(() => sessionExp - Date.now() / 1000);
    h.check('the short session is the one the page has', end <= secs, end);
    await page.waitForFunction(() => document.getElementById('sessionTimer') && document.getElementById('sessionTimer').innerText === 'Session expired', {timeout: 9000 * SLOW + secs * 1000, polling: 60});
    h.equal('says so', await h.toast(/expired/), 'Session expired. Redirecting to login...');
    await h.until(() => location.pathname === '/login' && !!document.getElementById('username'));
    await h.login();
  });

  await test('in the app: the session has ended on the server first', async () => {
    h.allowFailure(/^\/api\/agents/, 401);
    await board({session_in: -5});
    await h.click(AGENTS);
    await settled();
    h.equal('the login form', [await where(), await h.count('#username')], ['/login', 1]);
  });

  await test('the token is renewed before it ends', async () => {
    await board({ttl: 60});
    const from = h.mark();
    await h.login();
    const q = await h.api(/POST \/api\/session\/refresh/, from);
    h.equal('renewed', q.status, 200);
    await board({ttl: ''});
    await h.until(() => apiTokenExp - Date.now() / 1000 > 800);
    const at = h.mark();
    await wait(2500);
    h.equal('then left alone', h.since(at, /refresh/).length, 0);
  });

  await test('the token cannot be renewed', async () => {
    h.allowFailure(/^\/api\/session\/refresh$/, 500, 'POST');
    await board({ttl: 100});
    const k = hook(/session\/refresh/, 'hold');
    await h.login();
    await board({auth: '401'});
    const from = h.mark();
    await unhook(k);
    await h.until(() => refreshFailCount >= maxRefreshFails);
    await wait(2500);
    const asked = h.since(from, /refresh/).length;
    h.check('three times, no more', asked === 2 || asked === 3, asked);
    h.check('the page still works', (await h.clickApi(AGENTS, /GET \/api\/agents$/)).status === 200);
    // the page reports this on the console, on purpose
    h.pageErrors = h.pageErrors.filter(e => !/Token refresh permanently failed/.test(e));
  });

  await test('in the app: Wazuh no longer accepts the token', async () => {
    h.allowFailure(/^\/api\//, 401);
    await board({revoke: 1});      // what a change of the user's roles does
    await h.click(AGENTS);
    const loads = await settled();
    h.check('comes to rest', loads <= 3, loads + ' page loads');
    await inApp();
    h.equal('with a new token the work goes on', await h.text('.user-meta strong'), 'soc-analyst');
    await board({revoke: 1, auth: '401'});     // the user was deleted, or has another password
    await h.click(AGENTS);
    await formBack();
    const again = await settled();
    h.check('comes to rest as well', again <= 3, again + ' page loads');
    h.equal('the login form says why', [await h.count('#username'), await said()], [1, 'Session expired. Please login again.']);
    await board({auth: ''});
    await send('soc-analyst', 'demo-password');
    await inApp();
    await board({refuse_all: 1});              // every token is refused, new ones too
    await h.click(AGENTS);
    await formBack();
    const last = await settled();
    h.check('and no circle here', last <= 6, last + ' page loads');
    h.equal('the login form', await h.count('#username'), 1);
    await board({refuse_all: ''});
    h.pageErrors = h.pageErrors.filter(e => !/refreshAgents error/.test(e));      // a request cut off by the change of page
  });

  await test('in the app: Logout', async () => {
    h.allowFailure(/^\/api\/agents$/, 401, 'GET');
    await leave('a.btn-logout');
    h.equal('the login form', [await where(), await h.count('#username')], ['/login', 1]);
    h.equal('the session is over', await h.eval(() => fetch('/api/agents').then(r => r.status)), 401);
    await h.goto('/');
    h.equal('the address of the application leads to the login', await where(), '/login');
    await page.goBack({waitUntil: 'networkidle2'}).catch(() => {});
    await settled();
    h.equal('Back shows nothing of it', await h.count('#agentsBody'), 0);
  });

  /* ---- last: it locks this address ---- */

  await test('the lockout', async () => {
    await send('soc-analyst', 'wrong');
    await send('someone-else', 'wrong');
    h.equal('counted over all names', await said(), 'Invalid username or password. 1 attempt(s) remaining.');
    await send('soc-analyst', 'wrong');
    h.equal('locked', await said(), 'Too many failed attempts. IP locked for 30 minutes.');
    await board({get: 'calls'});
    await send('soc-analyst', 'demo-password');
    h.equal('the right password does not help', await said(), 'IP locked due to too many failed attempts. Try again in 30 minute(s).');
    h.equal('Wazuh is not asked', (await board({get: 'calls'})).calls, []);
    h.equal('the name stays', await h.value('#username'), 'soc-analyst');
    await h.goto('/login');
    h.check('said on opening the page as well', /^IP locked/.test(await said()), await said());
    for (const [name, want] of [['繁體中文', '分鐘後再試'], ['日本語', '分後に再試行']]) {
      await pick('#langToggle', name);
      h.check(name, (await said()).includes(want), await said());
    }
    await pick('#langToggle', 'English');
    await board({lock_over: 1});
    await h.goto('/login');
    h.equal('after half an hour', await said(), null);
    await send('soc-analyst', 'wrong');
    h.equal('three attempts again', await said(), 'Invalid username or password. 2 attempt(s) remaining.');
    await send('soc-analyst', 'demo-password');
    await inApp();
  });
};
