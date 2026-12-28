/*
 * End-to-end journeys through the web UI, in a real browser.
 *
 * The unit tests reach Flask routes and can only check that the front end
 * parses. Everything a person actually does -- switching a tab, ticking rows,
 * confirming a dialog, reading a table -- runs code nothing else touches. These
 * journeys drive that code and assert on the DOM it produces.
 *
 * The API behind it is mocked and stateful (see mock_api.py), so a journey can
 * act and then assert on the result of its own action, and no Wazuh manager is
 * involved. Failures are collected rather than thrown, so one broken journey
 * does not hide the state of the rest.
 */
const puppeteer = require('puppeteer');

const BASE = process.env.E2E_BASE || 'http://127.0.0.1:5178';
// run.sh raises this on a busy host, where a page needs longer than the fixed waits below allow
const SLOW = Math.max(1, Number(process.env.E2E_SLOW) || 1);
const wait = ms => new Promise(r => setTimeout(r, ms * SLOW));

let page, browser;
const results = [];
let currentJourney = null;

function check(name, condition, detail) {
  results.push({ journey: currentJourney, name, ok: !!condition, detail: detail || '' });
}

async function journey(name, fn) {
  currentJourney = name;
  try {
    await fn();
  } catch (e) {
    results.push({ journey: name, name: 'journey completed', ok: false, detail: String(e).slice(0, 300) });
  }
}

/* ---------- helpers ---------- */

const text = async sel => page.$eval(sel, el => el.textContent.trim()).catch(() => null);
const count = async sel => page.$$eval(sel, els => els.length).catch(() => 0);
const visible = async sel => page.$eval(sel, el => {
  const s = getComputedStyle(el);
  return s.display !== 'none' && s.visibility !== 'hidden' && el.offsetParent !== null;
}).catch(() => false);

async function tab(name, settle) {
  await page.click(`[data-tab="${name}"]`);
  await wait(settle || 1200);
}

/** Click the Confirm button of the app's own dialog, as a person would. */
async function confirmDialog() {
  await page.waitForSelector('#modal.show', { timeout: 5000 });
  const clicked = await page.evaluate(() => {
    const btns = [...document.querySelectorAll('#modalFooter button')];
    const yes = btns.find(b => /confirm|yes|ok|install|remove|delete/i.test(b.textContent));
    if (yes) { yes.click(); return true; }
    return false;
  });
  await wait(900);
  return clicked;
}

async function closeModal() {
  await page.evaluate(() => { if (window.closeModal) closeModal(); });
  await wait(300);
}

async function login() {
  await page.goto(BASE + '/login', { waitUntil: 'networkidle2' });
  await page.evaluate(() => {
    const s = (n, v) => { const e = document.querySelector(`input[name="${n}"]`); if (e) e.value = v; };
    s('host', '127.0.0.1'); s('port', '55000');
    s('username', 'soc-analyst'); s('password', 'demo-password');
  });
  await Promise.all([
    page.waitForNavigation({ waitUntil: 'networkidle2' }),
    page.click('button[type="submit"]'),
  ]);
  await wait(2200);
}

/* ---------- journeys ---------- */

async function run() {
  browser = await puppeteer.launch({
    args: ['--no-sandbox', '--disable-dev-shm-usage'],
    defaultViewport: { width: 1440, height: 1000 },
  });
  page = await browser.newPage();

  const pageErrors = [];
  const badResponses = [];
  const expectedFailures = [];
  page.on('pageerror', e => pageErrors.push('uncaught: ' + String(e).slice(0, 200)));
  page.on('console', m => {
    // A failed request also reaches the console; the response hook below records
    // it with its URL, so keep the console list to genuine script errors.
    if (m.type() === 'error' && !/Failed to load resource/.test(m.text())) {
      pageErrors.push(m.text().slice(0, 200));
    }
  });
  // Some failures are the documented behaviour rather than a defect: reading a
  // worker's logs needs SSH, which is optional, so the nodes tab gets a 400 for
  // every worker on a manager that has not configured it. Those are listed here
  // with the reason; anything else is a genuine finding.
  const EXPECTED_FAILURES = [
    { pattern: /\/api\/nodes\/[^/]+\/logs-info$/, status: 400,
      why: 'reading a worker log needs the optional SSH configuration' },
    { pattern: /\/api\/relays$/, status: 400,
      why: 'J29 saves a wrong device line on purpose' },
  ];
  page.on('response', r => {
    if (r.status() < 400) return;
    const url = r.url();
    const expected = EXPECTED_FAILURES.some(e => e.pattern.test(url) && e.status === r.status());
    (expected ? expectedFailures : badResponses)
      .push(`${r.status()} ${r.request().method()} ${url}`);
  });

  await journey('J1 login and land on the agent list', async () => {
    await page.goto(BASE + '/login', { waitUntil: 'networkidle2' });
    check('login form is served', await visible('input[name="username"]'));
    check('password field is a password field',
      await page.$eval('input[name="password"]', e => e.type) === 'password');
    await login();
    // the tab is in the address (#agents) since 1.57.2, so Back moves between tabs
    check('reached the application', page.url().replace(/#.*$/, '').replace(/\/$/, '') === BASE.replace(/\/$/, ''),
      'url=' + page.url());
    check('agent rows are rendered', await count('#agents-panel tbody tr') > 5,
      'rows=' + await count('#agents-panel tbody tr'));
    check('an invented host name is shown, not a real one',
      (await page.content()).includes('web-01'));
  });

  await journey('J2 rejected credentials do not create a session', async () => {
    // A new page in the same browser shares the cookie jar, so it would still
    // be the logged-in session. An isolated context is what "anonymous" means.
    const ctx = await browser.createBrowserContext();
    const fresh = await ctx.newPage();
    const resp = await fresh.goto(BASE + '/api/agents', { waitUntil: 'domcontentloaded' });
    check('an anonymous API call is refused', resp.status() === 401, 'status=' + resp.status());
    const pageResp = await fresh.goto(BASE + '/', { waitUntil: 'domcontentloaded' });
    check('an anonymous page request lands on the login form',
      /login/.test(fresh.url()) || pageResp.status() === 401, 'url=' + fresh.url());
    await ctx.close();
  });

  await journey('J3 every tab opens and renders', async () => {
    for (const [name, settle] of [['agents', 1500], ['groups', 1500], ['nodes', 6000],
                                  ['rules', 1800], ['packs', 1800], ['arx', 2500], ['inventory', 1200],
                                  ['stats', 2000], ['users', 1500], ['logs', 2000]]) {
      await tab(name, settle);
      const shown = await visible(`#${name}-panel`);
      check(`${name} panel is visible`, shown);
      const body = await page.$eval(`#${name}-panel`, el => el.innerText.trim().length).catch(() => 0);
      check(`${name} panel has content`, body > 40, 'chars=' + body);
    }
  });

  await journey('J4 agents can be filtered and searched', async () => {
    await tab('agents', 1500);
    const all = await count('#agents-panel tbody tr');
    // The status filter is a custom multi-select, not a <select>: open it and
    // tick an option, which is what a person does.
    await page.click('#statusFilterWrap .multi-select-btn');
    await wait(400);
    check('the filter menu opens', await visible('#statusFilterDropdown'));
    await page.evaluate(() => {
      const item = [...document.querySelectorAll('#statusFilterDropdown input')]
        .find(i => i.value === 'disconnected');
      if (item) item.click();
    });
    await wait(1600);
    const filtered = await count('#agents-panel tbody tr');
    check('the status filter narrows the list', filtered > 0 && filtered < all,
      `all=${all} filtered=${filtered}`);
    await page.evaluate(() => {
      const item = [...document.querySelectorAll('#statusFilterDropdown input:checked')];
      item.forEach(i => i.click());
    });
    await wait(1400);
    check('clearing the filter restores the list',
      await count('#agents-panel tbody tr') === all);
  });

  await journey('J5 selecting agents enables the actions', async () => {
    await tab('agents', 1400);
    await page.evaluate(() => {
      const boxes = document.querySelectorAll('#agents-panel tbody input[type="checkbox"]');
      [1, 2].forEach(i => boxes[i] && boxes[i].click());
    });
    await wait(900);
    const selected = await count('#agents-panel tbody input[type="checkbox"]:checked');
    check('two agents are selected', selected === 2, 'selected=' + selected);
    const enabled = await page.evaluate(() =>
      [...document.querySelectorAll('#agents-panel button')]
        .filter(b => /restart|delete|upgrade/i.test(b.textContent) && !b.disabled).length);
    check('agent actions become available', enabled > 0, 'enabled=' + enabled);
  });

  await journey('J6 restarting agents goes through a confirmation', async () => {
    const restart = await page.evaluate(() => {
      const b = [...document.querySelectorAll('#agents-panel button')]
        .find(x => /^\s*restart/i.test(x.textContent) && !x.disabled);
      if (b) { b.click(); return true; }
      return false;
    });
    check('a restart control was found', restart);
    if (restart) {
      const asked = await page.waitForSelector('#modal.show', { timeout: 4000 })
        .then(() => true).catch(() => false);
      check('a confirmation is required before restarting', asked);
      if (asked) {
        await confirmDialog();
        check('the dialog closes after confirming', !(await visible('#modal.show')));
      }
    }
    // The restart result arrives well after the dialog closes and repaints the
    // modal -- body and footer both, and the footer can come back empty. Left
    // running it lands on top of the next journey's dialog, which then has a
    // body to type into and no button to press. Wait it out and clear it.
    await wait(4000);
    await closeModal();
    await page.evaluate(() => {
      document.querySelectorAll('#agents-panel tbody input[type="checkbox"]:checked')
        .forEach(b => b.click());
    });
    await wait(600);
  });

  await journey('J7 a group can be created and appears in the list', async () => {
    await tab('groups', 1600);
    const before = await count('#groups-panel tbody tr');
    const opened = await page.evaluate(() => {
      if (window.showCreateGroupModal) { showCreateGroupModal(); return true; }
      const b = [...document.querySelectorAll('#groups-panel button')]
        .find(x => /create|add|new/i.test(x.textContent));
      if (b) { b.click(); return true; }
      return false;
    });
    check('a create-group control exists', opened);
    if (opened) {
      await wait(700);
      const dryRun = await page.evaluate(() => {
        const d = document.getElementById('dryRunMode');
        return d ? d.checked : null;
      });
      check('a dry-run switch exists and is off by default', dryRun === false,
        'dryRunMode=' + dryRun);

      // Fill and submit in one evaluation. The interface refreshes on a timer,
      // and a refresh that lands between typing and pressing repaints the modal
      // -- the dialog looked right when checked a moment earlier and had no
      // button left by the time it was pressed. Worth knowing about the UI, and
      // worth not racing here.
      const posts = [];
      const watch = r => { if (r.method() === 'POST' && /\/api\/groups$/.test(r.url())) posts.push(r.url()); };
      page.on('request', watch);
      const submitted = await page.evaluate(() => {
        const d = document.getElementById('dryRunMode');
        if (d && d.checked) d.click();
        const inp = document.getElementById('newGroupName');
        if (!inp) return 'no input';
        inp.value = 'e2e-probe';
        inp.dispatchEvent(new Event('input', { bubbles: true }));
        const btn = [...document.querySelectorAll('#modalFooter button')]
          .find(b => /create/i.test(b.textContent));
        if (!btn) return 'no create button';
        btn.click();
        return 'submitted';
      });
      check('the create dialog was filled in and submitted', submitted === 'submitted',
        submitted);
      await wait(2000);
      page.off('request', watch);
      check('a create request was sent', posts.length === 1, 'posts=' + posts.length);
      const after = await count('#groups-panel tbody tr');
      check('the new group is listed', after >= before, `before=${before} after=${after}`);

      // Separate "the server took it" from "the table shows it". Without that
      // split a failure here says only that a name is missing, and cannot say
      // whether the create failed or the table simply did not catch up.
      const onServer = await page.evaluate(async () => {
        const r = await fetch('/api/groups');
        const j = await r.json();
        const rows = j.groups || (j.data && j.data.affected_items) || [];
        return rows.map(g => g.name || g);
      });
      check('the server has the new group', onServer.includes('e2e-probe'),
        JSON.stringify(onServer));

      // The table refreshes asynchronously after the create; give it a bounded
      // number of tries rather than one fixed sleep.
      let shown = false, panel = '';
      for (let i = 0; i < 6 && !shown; i++) {
        panel = await page.$eval('#groups-panel', e => e.innerText);
        shown = panel.includes('e2e-probe');
        if (!shown) await wait(700);
      }
      if (!shown) {
        // Ask the page to refresh once, to tell a lost update from a lost render.
        await page.evaluate(() => { if (window.refreshGroups) refreshGroups(); });
        await wait(1500);
        panel = await page.$eval('#groups-panel', e => e.innerText);
        const afterRefresh = panel.includes('e2e-probe');
        check('the group appears without needing a manual refresh', false,
          afterRefresh ? 'it appeared only after refreshGroups() was called again'
                       : 'it never appeared: ' + panel.replace(/\s+/g, ' ').slice(0, 160));
      } else {
        check('the group appears without needing a manual refresh', true);
      }
    }
  });

  await journey('J8 node tab shows both cluster nodes and their services', async () => {
    await tab('nodes', 7000);
    const body = await page.$eval('#nodes-panel', e => e.innerText);
    check('the master node is listed', body.includes('node-01'));
    check('the worker node is listed', body.includes('node-02'));
    check('the per-node daemons are listed',
      /Analysis/.test(body) && /Remote/.test(body), body.slice(0, 120));
    check('per-node actions are offered',
      /Restart/.test(body) && /ossec\.conf/.test(body));
  });

  await journey('J9 rules can be browsed and searched by id and by file name', async () => {
    await tab('rules', 2000);
    await page.evaluate(() => {
      const e = document.getElementById('ruleIdSearch');
      if (e) e.value = '5760';
      if (window.searchRuleHierarchy) searchRuleHierarchy();
    });
    await wait(2000);
    let body = await page.$eval('#rules-panel', e => e.innerText);
    check('searching by rule id finds the rule', body.includes('5760'));
    await page.evaluate(() => {
      const e = document.getElementById('ruleIdSearch');
      if (e) e.value = 'sshd';
      if (window.searchRuleHierarchy) searchRuleHierarchy();
    });
    await wait(2000);
    body = await page.$eval('#rules-panel', e => e.innerText);
    check('searching by file name fragment finds the file',
      /sshd/i.test(body), body.slice(0, 120));
  });

  await journey('J10 pack detail states what installing will do', async () => {
    await tab('packs', 1800);
    const listed = await page.$eval('#packs-panel', e => e.innerText);
    check('packs are listed', /jt-/.test(listed));
    // the filter: a rule ID finds the pack whose range holds it; a name narrows the list
    const byRule = await page.evaluate(() => {
      document.getElementById('packsFilter').value = '131205'; renderPacks();
      return [...document.querySelectorAll('#packsBody tr')].map(tr => tr.textContent);
    });
    check('a rule ID filters to the pack that owns it', byRule.length === 1 && /jt-proxmox/.test(byRule[0]), byRule.length + ' rows');
    const byName = await page.evaluate(() => {
      document.getElementById('packsFilter').value = 'zimbra'; renderPacks();
      const rows = document.querySelectorAll('#packsBody tr').length;
      document.getElementById('packsFilter').value = ''; renderPacks();
      return rows;
    });
    check('a name narrows the list', byName >= 1 && byName < 5, byName + ' rows');
    const opened = await page.evaluate(() => {
      if (window.showPackDetail) { showPackDetail('jt-ioc'); return true; }
      return false;
    });
    check('a pack detail can be opened', opened);
    if (opened) {
      await wait(1800);
      const body = await page.$eval('#modalBody', e => e.innerText);
      check('the detail names the files it installs', /\.xml|list/i.test(body));
      check('a scheduled job is disclosed before installing',
        /schedul|cron|updater/i.test(body), body.slice(0, 160));
      await closeModal();
    }
  });

  await journey('J11 the log viewer renders lines', async () => {
    await tab('logs', 2500);
    const body = await page.$eval('#logs-panel', e => e.innerText);
    check('log lines are shown', /wazuh-analysisd|INFO/.test(body), body.slice(0, 120));
  });

  await journey('J12 statistics render without an empty panel', async () => {
    await tab('stats', 2500);
    const body = await page.$eval('#stats-panel', e => e.innerText);
    check('the summary has numbers', /\d/.test(body));
  });

  await journey('J13 API users can be listed and one added', async () => {
    await tab('users', 1800);
    const before = await count('#users-panel tbody tr');
    check('existing users are listed', before >= 2, 'rows=' + before);
    const body = await page.$eval('#users-panel', e => e.innerText);
    check('no password or hash is rendered', !/password|hash|secret/i.test(body));
  });

  await journey('J14 inventory search reaches across agents', async () => {
    await tab('inventory', 1500);
    await page.evaluate(() => {
      const inp = document.querySelector('#inventory-panel input[type="text"], #inventorySearch');
      if (inp) { inp.value = 'openssl'; inp.dispatchEvent(new Event('input', { bubbles: true })); }
      const b = [...document.querySelectorAll('#inventory-panel button')]
        .find(x => /search/i.test(x.textContent));
      if (b) b.click();
    });
    await wait(2500);
    const body = await page.$eval('#inventory-panel', e => e.innerText);
    check('a cross-agent result is shown', /openssl/i.test(body), body.slice(0, 120));
  });

  await journey('J15 the interface translates to zh-TW and keeps values intact', async () => {
    await tab('agents', 1500);
    // Only the identity columns must survive translation. A status word is
    // display text and is supposed to change.
    const idCells = () => page.$$eval('#agents-panel tbody tr', rows =>
      rows.slice(0, 4).map(r => [...r.querySelectorAll('td')].slice(2, 5).map(c => c.textContent.trim())));
    const before = await idCells();
    // The language control is a menu: open it, then pick the language by its
    // own name. Choosing one reloads the page.
    const opened = await page.evaluate(() => {
      const b = document.getElementById('langToggle');
      if (!b) return false;
      b.click();
      return true;
    });
    check('a language control exists', opened);
    let switched = false;
    if (opened) {
      switched = await page.evaluate(() => {
        const item = document.querySelector('.jtwz-lang-menu [lang="zh-TW"]');
        if (!item) return false;
        item.click();
        return true;
      });
      check('the menu offers zh-TW by name', switched);
    }
    if (switched) {
      await page.waitForNavigation({ waitUntil: 'networkidle2' }).catch(() => {});
      await wait(2200);
      const html = await page.content();
      check('Chinese text appears', /[一-鿿]/.test(html));
      const after = await idCells();
      check('agent names and addresses are not translated',
        JSON.stringify(before) === JSON.stringify(after),
        JSON.stringify({ before, after }).slice(0, 200));
      await Promise.all([
        page.waitForNavigation({ waitUntil: 'networkidle2' }).catch(() => {}),
        page.evaluate(() => window.jtwzSetLang && jtwzSetLang('en')),
      ]);
      await wait(2200);
    }
  });

  await journey('J20 the language button opens a menu instead of cycling', async () => {
    await tab('agents', 1200);
    await page.click('#langToggle');
    await wait(300);
    const menu = await page.evaluate(() => {
      const m = document.querySelector('.jtwz-lang-menu');
      if (!m) return null;
      return { hidden: m.hidden, items: [...m.querySelectorAll('button')].map(b => b.textContent.trim()),
               checked: (m.querySelector('[aria-checked="true"]') || {}).textContent };
    });
    check('clicking opens a menu', menu && !menu.hidden, JSON.stringify(menu));
    check('every language is listed under its own name',
      menu && ['English', '繁體中文', '日本語'].every(n => menu.items.some(i => i.includes(n))),
      JSON.stringify(menu && menu.items));
    check('the current language is marked', menu && /English/.test(menu.checked || ''));
    check('the page did not switch language on the first click',
      await page.evaluate(() => localStorage.getItem('jtwz_lang') !== 'zh-TW'));
    await page.keyboard.press('Escape');
    await wait(200);
    check('Escape closes the menu', await page.evaluate(() => document.querySelector('.jtwz-lang-menu').hidden));
    await page.click('#langToggle');
    await wait(200);
    await Promise.all([
      page.waitForNavigation({ waitUntil: 'networkidle2' }).catch(() => {}),
      page.click('.jtwz-lang-menu [lang="ja"]'),
    ]);
    await wait(2200);
    check('choosing 日本語 shows Japanese', /[぀-ゟ゠-ヿ]/.test(await page.content()));
    await Promise.all([
      page.waitForNavigation({ waitUntil: 'networkidle2' }).catch(() => {}),
      page.evaluate(() => window.jtwzSetLang && jtwzSetLang('en')),
    ]);
    await wait(2200);
  });

  await journey('J21 a pack shows its setup guide and the agent files it needs', async () => {
    await tab('packs', 1800);
    const hasButton = await page.evaluate(() => [...document.querySelectorAll('#packs-panel button')]
      .some(b => /Setup guide/.test(b.textContent)));
    check('packs with agent-side steps offer a setup guide', hasButton);
    await page.evaluate(() => showPackSetup('jt-portable-detect'));
    await wait(1800);
    const body = await page.$eval('#modalBody', e => e.innerText);
    check('the guide lists numbered steps', /Sysmon/.test(body) && /auditd/.test(body), body.slice(0, 160));
    check('required and optional steps are marked', /Required/.test(body) && /Optional/.test(body));
    check('commands are shown as copyable code', (await count('#modalBody .pack-code pre')) >= 3);
    const fontPx = await page.$eval('#modalBody .pack-detail', e => parseFloat(getComputedStyle(e).fontSize));
    check('the guide is set at a readable size', fontPx >= 14, 'font-size ' + fontPx);
    await page.evaluate(() => {
      const b = [...document.querySelectorAll('#modalBody button')].find(x => /View file/.test(x.textContent)
        && x.closest('.pack-step').textContent.includes('sysmon-jt-portable.xml'));
      if (b) b.click();
    });
    await wait(1500);
    const shown = await page.$eval('#modalBody', e => e.innerText);
    check('the Sysmon fragment can be read in place', /FileExecutableDetected/.test(shown));
    const dl = await page.evaluate(() => (document.querySelector('#modalBody a[href*="download=1"]') || {}).href || '');
    check('agent files can be downloaded', /\/api\/packs\/jt-portable-detect\/file\?download=1/.test(dl), dl);
    await closeModal();
  });

  await journey('J22 an installed pack is updated from its plan', async () => {
    await tab('packs', 1800);
    const offered = await page.evaluate(() => [...document.querySelectorAll('#packs-panel tr')]
      .some(tr => /jt-portable-detect/.test(tr.textContent) && [...tr.querySelectorAll('button')].some(b => /Update/.test(b.textContent))));
    check('an outdated install offers Update', offered);
    const row = await page.evaluate(() => [...document.querySelectorAll('#packs-panel tr')]
      .filter(tr => /jt-portable-detect/.test(tr.textContent)).map(tr => tr.textContent).join(' '));
    check('the row shows the installed and the available version', /3\.1/.test(row) && /3\.\d/.test(row.replace('3.1', '')) && /Update available/.test(row), row.slice(0, 200));
    check('the list counts the updates', /update\(s\) available/.test(await page.$eval('#packsStatus', e => e.textContent)));
    await page.evaluate(() => updatePack('jt-portable-detect'));
    await wait(1800);
    const plan = await page.$eval('#modalBody', e => e.innerText);
    check('the plan says what happens to each file', /Files on the manager/.test(plan) && /Will be added|Will be updated/.test(plan), plan.slice(0, 200));
    check('site data is left alone', /Site data, left as it is/.test(plan));
    check('agent-side steps new since the installed version are listed',
      /Agent-side steps new in this version/.test(plan) && /Defender/.test(plan) && /New in 3\.4/.test(plan), plan.slice(-300));
    const title = await page.$eval('#modalTitle', e => e.textContent);
    // the shipped version moves with every release; read it rather than pin it
    const shipped = await page.evaluate(async () => ((await api('/packs/jt-portable-detect')) || {}).manifest.version);
    check('the dialog names both versions', /3\.1/.test(title) && title.includes(shipped), title + ' / ' + shipped);
    await page.evaluate(() => { const b = document.getElementById('packUpdateGo'); if (b) b.click(); });
    await wait(2500);
    const done = await page.$eval('#modalBody', e => e.innerText);
    check('the update reports completion', /Update complete/.test(done), done.slice(0, 200));
    check('the result offers to reload the ruleset', await page.evaluate(() =>
      [...document.querySelectorAll('#modalFooter button')].some(b => /Reload ruleset now/.test(b.textContent))));
    await closeModal();
    await wait(1500);
    const after = await page.evaluate(() => [...document.querySelectorAll('#packs-panel tr')]
      .filter(tr => /jt-portable-detect/.test(tr.textContent)).map(tr => tr.textContent).join(' '));
    check('the list no longer offers an update', !/Update available/.test(after) && !/3\.1/.test(after) && /Installed/.test(after), after.slice(0, 160));
  });

  await journey('J23 a pack response is switched on and off for every node', async () => {
    await tab('packs', 1800);
    const inst = await page.evaluate(async () => (await api('/packs/jt-proxmox/install', 'POST', {})) || {});
    check('the pack installs', inst.success, JSON.stringify(inst).slice(0, 160));
    const before = await page.evaluate(async () => await api('/packs/jt-proxmox/active-response'));
    const offered = before.responses || [];
    check('installing switched no response on', offered.length > 0 && offered.every(r => !(r.enabled_on || []).length),
      JSON.stringify(before).slice(0, 200));
    await page.evaluate(() => showPackDetail('jt-proxmox'));
    await wait(2200);
    const detail = await page.$eval('#modalBody', e => e.innerText);
    check('the detail lists the response as not enabled', /Active response/.test(detail) && /Not enabled/.test(detail), detail.slice(0, 200));
    check('the addresses that are never blocked are shown', /white_list/.test(detail));
    const arId = (offered[0] || {}).id;
    await page.evaluate(id => enablePackAr('jt-proxmox', id), arId);
    await wait(800);
    check('enabling asks for the block time first', await page.evaluate(() => !!document.getElementById('packArTimeout')));
    // fill and press in one evaluation: the auto-refresh can redraw the dialog in between
    await page.evaluate(() => {
      document.getElementById('packArTimeout').value = '900';
      const b = [...document.querySelectorAll('#modalFooter button')].find(x => /Enable/.test(x.textContent));
      if (b) b.click();
    });
    await wait(2800);
    const after = await page.evaluate(async () => await api('/packs/jt-proxmox/active-response'));
    const on = (after.responses || []).find(x => x.id === arId) || {};
    check('the response is on for both nodes', (on.enabled_on || []).length === 2, JSON.stringify(on.enabled_on));
    check('the chosen block time is kept', on.record && on.record.timeout === 900, JSON.stringify(on.record));
    const shown = await page.$eval('#modalBody', e => e.innerText);
    check('the detail says a manager restart is still needed', /restarts on/.test(shown) && /Enabled/.test(shown), shown.slice(0, 300));
    // not awaited: it waits for the confirmation below
    await page.evaluate(id => { disablePackAr('jt-proxmox', id); }, arId);
    await confirmDialog();
    await wait(2800);
    const offNow = await page.evaluate(async () => await api('/packs/jt-proxmox/active-response'));
    const off = (offNow.responses || []).find(x => x.id === arId) || {};
    check('disabling takes it off every node', !(off.enabled_on || []).length, JSON.stringify(off.enabled_on));
    await closeModal();
  });

  await journey('J24 the theme menu switches to light and the choice survives a reload', async () => {
    await page.evaluate(() => { try { localStorage.removeItem('jtwz_theme'); } catch (e) {} });
    await page.reload({ waitUntil: 'networkidle2' });
    await wait(1500);
    const theme = () => page.evaluate(() => document.documentElement.getAttribute('data-theme'));
    const bg = () => page.evaluate(() => getComputedStyle(document.body).backgroundColor);
    check('dark is the default', await theme() === 'dark', await theme());
    check('the dark page keeps its original background', await bg() === 'rgb(26, 26, 46)', await bg());
    const order = await page.evaluate(() => [...document.querySelectorAll('.header-buttons > *')]
      .map(e => (e.querySelector('button') || e).id || e.className).join(','));
    check('the theme button sits right after the language button', /^langToggle,themeToggle,/.test(order), order);
    await page.click('#themeToggle');
    await wait(300);
    check('the theme menu opens', await page.evaluate(() => !document.querySelector('.jtwz-theme-menu').hidden));
    await page.click('.jtwz-theme-menu [data-theme-choice="light"]');
    await wait(400);
    check('choosing light switches without a reload', await theme() === 'light', await theme());
    check('the page background turns light', await bg() !== 'rgb(26, 26, 46)', await bg());
    check('the choice is stored', await page.evaluate(() => localStorage.getItem('jtwz_theme')) === 'light');
    await page.reload({ waitUntil: 'networkidle2' });
    await wait(1500);
    check('the light theme survives a reload', await theme() === 'light', await theme());
    check('the menu marks light as current', await page.evaluate(() =>
      document.querySelector('.jtwz-theme-menu [data-theme-choice="light"]').getAttribute('aria-checked')) === 'true');
    await page.evaluate(() => jtwzSetTheme('dark'));
    check('switching back restores dark', await theme() === 'dark' && await bg() === 'rgb(26, 26, 46)', await bg());
  });

  await journey('J25 the pack dialogs carry no untranslated interface sentence', async () => {
    // The pack dialogs are built from HTML strings split around <code>, so a
    // sentence becomes several text nodes and each needs its own dictionary
    // key. One that is missing shows through as English in the middle of a
    // translated dialog; the "Agent group" section did for months. Opens every
    // dialog of every pack and reports any text node with two English words
    // and no Chinese or Japanese that is not pack-supplied data: every string
    // the pack's own API responses carry (names, notes, file names, steps,
    // rule IDs) is taken out first, so a manifest without a _zh field, which
    // is shown as written, does not count.
    const sweep = async () => page.evaluate(async () => {
      const SKIP = { SCRIPT: 1, STYLE: 1, TEXTAREA: 1, CODE: 1, PRE: 1, svg: 1, SVG: 1 };
      const ASIAN = /[぀-ヿ㐀-鿿＀-￯]/;
      const TWO_WORDS = /[A-Za-z]{2,}[,.;:]?\s+[A-Za-z]{2,}/;
      const norm = s => String(s).replace(/\s+/g, ' ').trim();
      const strings = (v, out) => {
        if (typeof v === 'string') { if (v.trim().length >= 4) out.push(norm(v)); }
        else if (Array.isArray(v)) v.forEach(x => strings(x, out));
        else if (v && typeof v === 'object') Object.values(v).forEach(x => strings(x, out));
        return out;
      };
      const settle = () => new Promise(r => setTimeout(r, 30));
      const leftovers = [];
      const collect = (where, data) => {
        const own = strings(data, []).sort((a, b) => b.length - a.length);
        const root = document.getElementById('modal');
        const w = document.createTreeWalker(root, NodeFilter.SHOW_TEXT, null);
        let n;
        while ((n = w.nextNode())) {
          let skip = false;
          for (let p = n.parentNode; p && p !== root; p = p.parentNode) {
            if (SKIP[p.tagName] || (p.hasAttribute && p.hasAttribute('data-noi18n'))) { skip = true; break; }
          }
          let t = norm(n.nodeValue);
          if (skip || ASIAN.test(t) || !TWO_WORDS.test(t)) continue;
          for (const s of own) if (t.includes(s)) t = t.split(s).join(' | ');
          if (TWO_WORDS.test(t)) leftovers.push(where + ': ' + norm(n.nodeValue).slice(0, 90));
        }
      };
      const list = (await api('/packs')).packs || [];
      for (const p of list) {
        const d = await api('/packs/' + encodeURIComponent(p.id));
        const hasAr = ((d.manifest || {}).active_response || []).length > 0;
        const ar = hasAr ? await api('/packs/' + encodeURIComponent(p.id) + '/active-response') : {};
        const data = [p, d, ar];
        await showPackDetail(p.id);
        if (hasAr) await loadPackAr(p.id);
        await settle();
        collect(p.id + ' detail', data);
        if (hasAr && d.installed) {
          for (const r of ar.responses || []) {
            enablePackAr(p.id, r.id);
            await settle();
            collect(p.id + ' enable ' + r.id, data);
          }
        }
        if ((d.setup || []).length) {
          await showPackSetup(p.id);
          await settle();
          collect(p.id + ' setup guide', data);
        }
        if (d.installed) {
          const plan = await api('/packs/' + encodeURIComponent(p.id) + '/update');
          await updatePack(p.id);
          await settle();
          collect(p.id + ' update plan', data.concat([plan]));
        }
        closeModal();
      }
      return { packs: list.length, leftovers };
    });
    const groupSentence = async () => {
      await page.evaluate(async () => { await showPackDetail('jt-container-vuln'); await new Promise(r => setTimeout(r, 30)); });
      const t = await page.$eval('#modalBody', e => e.innerText);
      await closeModal();
      return t;
    };
    const setLang = async lang => {
      await page.evaluate(l => localStorage.setItem('jtwz_lang', l), lang);
      await page.reload({ waitUntil: 'networkidle2' });
      await wait(1500);
      await tab('packs', 1500);
    };

    // The detector has to see English when there is English to see; without
    // this an empty result would also come from a detector that matches nothing.
    await setLang('en');
    const english = await sweep();
    check('the sweep finds English sentences on an English page',
      english.leftovers.some(l => /Creates the agent group/.test(l)), english.leftovers.length + ' found');
    for (const [lang, expected] of [['zh-TW', '這個 agent 群組'], ['ja', 'エージェントグループ']]) {
      await setLang(lang);
      const res = await sweep();
      check(`${lang}: every pack dialog was opened`, res.packs >= 20, res.packs + ' packs');
      check(`${lang}: the pack dialogs carry no untranslated interface sentence`,
        res.leftovers.length === 0, res.leftovers.length + ' -- ' + res.leftovers.slice(0, 6).join(' / '));
      check(`${lang}: the agent group section is translated`, (await groupSentence()).includes(expected));
    }
    await setLang('en');
  });

  await journey('J27 the active response tab reads at a glance, in every language', async () => {
    // v1.59.0: a customer asked for automatic response that can be seen at a glance.
    const sample = {
      days: 7, events_source: 'indexer', events_error: null,
      ai: { enabled: true, auto_block: true, service_account: false }, nodes: [{ name: 'n1', error: null, restart_pending: null }],
      totals: { block: 2, unblock: 1, waf_block: 1, quarantine: 1, run: 0 },
      open_blocks: [{ kind: 'block', srcip: '198.51.100.23', agent: 'mail-01', time: new Date().toISOString(), duration: 600, seconds_left: 300, trigger_desc: 'brute force' }],
      daily: [{ day: '2026-12-17', block: 2, waf_block: 1, quarantine: 1, unblock: 1 }],
      protections: [
        { enabled: true, category: 'malware', command: 'jt-yara-quarantine', location: 'local', timeout: 0, runs: 1, problems: [], pack: '', title: 'Quarantine', title_zh: '隔離', summary: '', summary_zh: '' },
        { enabled: true, category: 'login', command: 'firewall-drop', location: 'defined-agent', agent_name: 'proxy-01', timeout: 600, runs: 2, problems: [], pack: 'jt-x', pack_name: 'X', title: 'Block', title_zh: '封鎖', summary: '', summary_zh: '' },
        { enabled: false, category: 'login', command: 'opnsense-fw', location: 'local', timeout: 600, runs: 0, problems: [], needs_command_on: ['n1'], pack: 'jt-y', pack_name: 'Y', title: 'Edge', title_zh: '邊界', summary: '', summary_zh: '' }],
      events: [{ time: new Date().toISOString(), kind: 'quarantine', file: '/var/www/x.php', agent: 'web-01', description: 'YARA quarantine' }],
    };
    const show = async lang => {
      await page.evaluate(l => localStorage.setItem('jtwz_lang', l), lang);
      await page.reload({ waitUntil: 'networkidle2' });
      await wait(1200);
      await tab('arx', 2500);
      check(`${lang}: the tab draws from the server`, await count('#arxContent .arx-kpi') === 5, String(await count('#arxContent .arx-kpi')));
      await page.evaluate(s => { arxData = s; renderArx(); }, sample);
      await wait(1200);
      return page.$eval('#arxContent', el => el.innerText);
    };
    const en = await show('en');
    check('en: blocked addresses, protections and actions are shown',
      /Blocked right now/.test(en) && /What is protected/.test(en) && /Recent actions/.test(en) && /198\.51\.100\.23/.test(en));
    check('en: an AI auto-block without a service account is pointed out', /no service account exists yet/.test(en));
    for (const [lang, expect] of [['zh-TW', '目前封鎖中的位址'], ['ja', '現在ブロック中のアドレス']]) {
      const t = await show(lang);
      check(`${lang}: headings are translated`, t.includes(expect), t.slice(0, 120));
      const left = ['Blocked right now', 'What is protected', 'Recent actions', 'Responses on', 'Blocks for', 'Runs on', 'Available but off', 'Files quarantined']
        .filter(w => t.includes(w));
      check(`${lang}: no interface English is left`, left.length === 0, left.join(', '));
    }
    await page.evaluate(() => localStorage.setItem('jtwz_lang', 'en'));
    await page.reload({ waitUntil: 'networkidle2' });
    await wait(1200);
  });

  await journey('J28 the patch plan lists what to update, in every language', async () => {
    // v1.61.0: fixable vulnerable packages in priority order, drawn from a sample plan
    const now = Date.now() / 1000;
    const item = (p, agent, pkg, extra) => Object.assign({ key: agent + '|' + pkg, agent_id: '001', agent, package: pkg,
      version: '1.0', type: 'deb', os: 'Ubuntu 24.04', platform: 'ubuntu', target: '1.1', inclusive: false, cves: 3,
      cve_ids: ['CVE-2026-0001'], kev: [], severity: 'High', score: 7.5, exposed: false, priority: p, esm: false,
      command: "apt-get update && apt-get install --only-upgrade '" + pkg + "'  # needs 1.1 or newer",
      first_seen: now - 86400, due: now + 86400 * 20, overdue: false, state: 'open' }, extra || {});
    const sample = {
      indexer: true, sla: { 1: 7, 2: 14, 3: 30, 4: 90 }, exposed: ['proxy-01'],
      meta: { refreshed: now, source: 'auto', kev_source: 'jt-kev', nofix: { rows: 10, cves: 8, agents: 2 } },
      summary: { open: 3, by_priority: { 1: 1, 2: 1, 3: 1, 4: 0 }, overdue: 1, agents: 2, kev: 1, fixed_30d: 1 },
      items: [item(1, 'proxy-01', 'openssl', { kev: ['CVE-2026-0001'], severity: 'Critical', exposed: true, overdue: true, due: now - 3600 }),
              item(2, 'mail-01', 'libsmbclient', { esm: true, severity: 'Critical' }), item(3, 'mail-01', 'curl')],
      closed: [item(3, 'web-01', 'zlib', { state: 'fixed', closed_at: now - 7200 })],
    };
    const show = async lang => {
      await page.evaluate(l => localStorage.setItem('jtwz_lang', l), lang);
      await page.reload({ waitUntil: 'networkidle2' });
      await wait(1200);
      await tab('ai', 1500);
      // the tab loads its own overview first; wait for each answer, not for a fixed time (a busy host is slow)
      const loaded = () => page.waitForFunction(() => {
        const t = (document.querySelector('#aiContent') || {}).innerText || '';
        return t.trim() && !/Loading|載入中|読み込み/.test(t);
      }, { timeout: 30000 }).catch(() => {});
      await loaded();
      await page.evaluate(() => setAIView('patch'));
      await wait(300);
      await loaded();
      const first = await page.$eval('#aiContent', el => el.innerText);
      await page.evaluate(s => { aiPatch = s; drawAIPatch(); }, sample);
      await wait(1200);
      return { first, text: await page.$eval('#aiContent', el => el.innerText) };
    };
    const en = await show('en');
    check('en: without an indexer connection the page says what to set up', /indexer connection/.test(en.first), en.first.slice(0, 160));
    check('en: priorities, rows and the updated list are shown',
      /Priority 1/.test(en.text) && /openssl/.test(en.text) && /KEV/.test(en.text) && /Updated in the last 30 days/.test(en.text) && /zlib/.test(en.text));
    check('en: a fix only in Ubuntu Pro is marked', /Ubuntu Pro/.test(en.text));
    await page.evaluate(() => ppDetail('proxy-01|openssl'));
    await wait(600);
    const det = await page.$eval('#modal', el => el.innerText).catch(() => '');
    check('en: the details show the command to run', /apt-get install --only-upgrade 'openssl'/.test(det), det.slice(0, 160));
    await page.evaluate(() => closeModal());
    for (const [lang, expect] of [['zh-TW', '修補計畫'], ['ja', 'パッチ計画']]) {
      const t = (await show(lang)).text;
      check(`${lang}: the page is translated`, t.includes(expect), t.slice(0, 120));
      const left = ['Hosts to update', 'To update', 'Updated in the last 30 days', 'Fixed in', 'Refresh plan', 'Exposed hosts and days', 'Overdue']
        .filter(w => t.includes(w));
      check(`${lang}: no interface English is left`, left.length === 0, left.join(', '));
    }
    await page.evaluate(() => localStorage.setItem('jtwz_lang', 'en'));
    await page.reload({ waitUntil: 'networkidle2' });
    await wait(1200);
  });

  await journey('J29 a syslog relay is set up, scripted, checked and tested, in every language', async () => {
    // v1.65.0: devices without an agent, through one Linux agent (pack jt-syslog-relay)
    await tab('relay', 2500);
    const first = await page.$eval('#relayContent', el => el.innerText);
    check('the page says the pack is needed first', /Rule pack/.test(first) && /Install/.test(first), first.slice(0, 200));
    await page.evaluate(async () => {
      await api('/packs/jt-syslog-relay/install', 'POST', {});
      await api('/groups', 'POST', { name: 'syslog-relay' });
      await refreshRelay();
    });
    await page.waitForFunction(() => document.getElementById('rlDevices'), { timeout: 10000 });
    const fill = text => page.evaluate(async t => {
      rlPick('');
      document.getElementById('rlAgent').value = '011';
      document.getElementById('rlDevices').value = t;
      await rlSave();
    }, text);
    await fill('192.0.2.1 fw-hq\nnot-an-address');
    const err = await page.$eval('#rlSaveError', el => el.innerText);
    check('a wrong device line is refused and named', /2/.test(err) && /not-an-address/.test(err), err.slice(0, 160));
    await fill('192.0.2.1 fw-hq\n192.0.2.2 sw-core\n192.0.2.3 nas1 json 0');
    await page.waitForFunction(() => document.getElementById('rlTestId'), { timeout: 10000 });
    const text = await page.$eval('#relayContent', el => el.innerText);
    check('each device shows whether its records arrive', /fw-hq[^\n]*Arrives/.test(text.replace(/\t+/g, ' ')) && /Stopped sending/.test(text), text.slice(0, 200));
    const script = await page.evaluate(async () => {
      const r = await fetch('/api/relays/011/script?lang=en');
      return { type: r.headers.get('content-disposition') || '', text: await r.text() };
    });
    check('the script is offered as a file with the devices in it',
      /jt-syslog-relay\.sh/.test(script.type) && /^#!/.test(script.text) && /192\.0\.2\.3/.test(script.text), script.type);
    await page.evaluate(async () => { document.getElementById('rlTestId').value = '9LXVFUGD'; await rlLookUp(); });
    const found = await page.$eval('#rlStatusBox', el => el.innerText);
    check('a test record is found, and the devices without one are named', /arrived/i.test(found) && /sw-core, nas1/.test(found), found.slice(-300));
    await page.evaluate(async () => {
      document.getElementById('rlTryLines').value = '%ASA-4-106023: Deny tcp src outside:198.51.100.7/4711 dst inside:192.0.2.10/22\nplain words nobody knows';
      await rlDiagnose();
    });
    const tried = await page.$eval('#relayContent', el => el.innerText);
    check('a device line shows what the relay writes and the rule it reaches', /cisco-asa/.test(tried) && /4386/.test(tried));
    check('an unknown line is reported as not decoded', /No decoder/.test(tried), tried.slice(-300));
    for (const [lang, expect] of [['zh-TW', 'syslog 中繼'], ['ja', 'syslog 中継']]) {
      await page.evaluate(l => localStorage.setItem('jtwz_lang', l), lang);
      await page.reload({ waitUntil: 'networkidle2' });
      await wait(1200);
      await tab('relay', 3000);
      const t = await page.$eval('body', el => el.innerText);
      check(`${lang}: the page is translated`, t.includes(expect), t.slice(0, 120));
      const left = ['Add a relay', 'Line format', 'Stopped sending', 'Read by the agent', 'Download the script', 'Join the group', 'Try a device line', 'Keep files']
        .filter(w => t.includes(w));
      check(`${lang}: no interface English is left`, left.length === 0, left.join(', '));
    }
    await page.evaluate(() => localStorage.setItem('jtwz_lang', 'en'));
    await page.reload({ waitUntil: 'networkidle2' });
    await wait(1200);
  });

  await journey('J30 a list of 300,000 entries opens by page, is searched, and one entry is changed', async () => {
    // v1.65.0: the whole list used to go into one text box, and the browser stopped answering
    const get = s => page.$eval(s, el => el.innerText);
    const open = async name => {
      await tab('rules', 1500);
      await page.evaluate(() => switchRulesMode('lists'));
      await page.waitForFunction(() => /demo-hashes/.test(document.getElementById('rules-panel').innerText), { timeout: 10000 });
      await page.evaluate(n => { editCdbList(n); }, name);
      await page.waitForFunction(() => /\d/.test((document.getElementById('cvPages') || {}).innerText || ''), { timeout: 15000 });
    };
    const search = async (q, field) => {
      await page.evaluate((t, f) => { document.getElementById('cvQ').value = t; document.getElementById('cvField').value = f; cvSearch(); }, q, field);
      await wait(1200);
      return get('#cvCount');
    };
    await open('demo-hashes');
    check('the number of entries is shown', /300,000/.test(await get('#cvCount')), await get('#cvCount'));
    const shown = await page.evaluate(() => document.querySelectorAll('#cvRows tr').length);
    check('only one page is in the browser', shown > 50 && shown <= 101, String(shown));
    const both = await search('sample-29999', 'both');
    check('a search over key and value finds the entries', /\b11\b/.test(both), both);
    const inKey = await search('sample-29999', 'key');
    check('a search in the keys only does not look at the values', !/\b11\b/.test(inKey), inKey);
    await page.evaluate(() => { cvClear(); cvGo(3000); });
    await wait(1200);
    check('the last page opens', /3,000/.test(await get('#cvPages')), await get('#cvPages'));
    await page.evaluate(() => { cvEdit(-1); document.getElementById('cvKey').value = 'e2e-key'; document.getElementById('cvValue').value = 'first'; cvSave(); });
    await wait(1500);
    await search('e2e-key', 'both');
    check('an entry is added', /e2e-key/.test(await get('#cvRows')), await get('#cvRows'));
    await page.evaluate(() => { cvEdit(0); document.getElementById('cvValue').value = 'second'; cvSave(); });
    // writing 300,000 entries takes longer on a busy machine
    await page.waitForFunction(() => /second/.test(document.getElementById('cvRows').innerText), { timeout: 20000 }).catch(() => {});
    check('an entry is changed', /second/.test(await get('#cvRows')), await get('#cvRows'));
    await page.evaluate(() => { cvAskDelete(0); cvDelete(0); });
    await page.waitForFunction(() => !/e2e-key/.test(document.getElementById('cvRows').innerText), { timeout: 20000 }).catch(() => {});
    check('an entry is deleted', !/e2e-key/.test(await get('#cvRows')), await get('#cvRows'));
    await page.evaluate(() => { cvClear(); closeModal(); });
    check('the dialog closes while a page is still loading', await page.evaluate(() => !document.getElementById('modal').classList.contains('show')));
    for (const [lang, expect] of [['zh-TW', '鍵'], ['ja', 'キー']]) {
      await page.evaluate(l => localStorage.setItem('jtwz_lang', l), lang);
      await page.reload({ waitUntil: 'networkidle2' });
      await wait(1200);
      await open('demo-hashes');
      await wait(300);
      const t = await page.evaluate(() => document.getElementById('cvRows').closest('.modal').innerText);
      check(`${lang}: the dialog is translated`, t.includes(expect), t.slice(0, 160));
      const left = t.match(/\b(Key|Value|Search|entries|Add|Edit|Delete|Close|Page|Previous|Next)\b/g) || [];
      check(`${lang}: no interface English is left`, left.length === 0, left.join(', '));
      await page.evaluate(() => closeModal());
    }
    await page.evaluate(() => localStorage.setItem('jtwz_lang', 'en'));
    await page.reload({ waitUntil: 'networkidle2' });
    await wait(1200);
  });

  await journey('J31 the hierarchy shows decoders as well as rules', async () => {
    const get = s => page.$eval(s, el => el.innerText);
    const openTree = async () => {
      await tab('rules', 1500);
      await page.evaluate(() => { switchRulesMode('hierarchy'); setHierarchyKind('decoders'); });
      await wait(1500);
    };
    await openTree();
    const all = await get('#ruleTreeContainer');
    check('the root decoders are listed', /sshd/.test(all) && /sudo/.test(all) && /demo-app/.test(all), all.slice(0, 200));
    await page.evaluate(() => { document.getElementById('ruleIdSearch').value = 'sshd-failed'; searchRuleHierarchy(); });
    await wait(1200);
    const found = await get('#ruleTreeContainer');
    check('a child decoder is found under its parent', /sshd[\s\S]*sshd-failed/.test(found) && !/sudo/.test(found), found.slice(0, 200));
    for (const [lang, expect] of [['zh-TW', '解碼器'], ['ja', 'デコーダー']]) {
      await page.evaluate(l => localStorage.setItem('jtwz_lang', l), lang);
      await page.reload({ waitUntil: 'networkidle2' });
      await wait(1200);
      await openTree();
      const t = await get('#rules-panel');
      check(`${lang}: the decoder hierarchy is translated`, t.includes(expect), t.slice(0, 160));
      const left = t.match(/\b(Rules|Decoders|root|Expand all|Collapse all|Search|children|Hierarchy)\b/g) || [];
      check(`${lang}: no interface English is left`, left.length === 0, left.join(', '));
    }
    await page.evaluate(() => { localStorage.setItem('jtwz_lang', 'en'); });
    await page.reload({ waitUntil: 'networkidle2' });
    await wait(1200);
    await tab('rules', 1200);
    await page.evaluate(() => { switchRulesMode('hierarchy'); setHierarchyKind('rules'); document.getElementById('ruleIdSearch').value = '5760'; searchRuleHierarchy(); });
    await wait(1200);
    check('the rule hierarchy still works', /5760/.test(await get('#ruleTreeContainer')));
  });

  await journey('J16 security headers are present on a real response', async () => {
    const resp = await page.goto(BASE + '/login', { waitUntil: 'networkidle2' });
    const h = resp.headers();
    check('X-Content-Type-Options', h['x-content-type-options'] === 'nosniff', h['x-content-type-options']);
    check('X-Frame-Options is set', !!h['x-frame-options'], h['x-frame-options']);
    check('a content security policy is sent', !!h['content-security-policy']);
    check('the server header does not carry a version',
      !/\d+\.\d+/.test(h['server'] || ''), h['server']);
  });

  await journey('J17 nothing failed quietly during the whole run', async () => {
    check('no uncaught script errors', pageErrors.length === 0,
      pageErrors.slice(0, 3).join(' | '));
    check('no unexpected request failure',
      badResponses.length === 0, badResponses.slice(0, 4).join(' | '));
    // Assert the known one really happens, so the allowance cannot quietly
    // start covering a different failure.
    check('the documented worker-log failure still behaves as documented',
      expectedFailures.some(f => f.includes('/logs-info')), 'none seen');
  });


  await journey('J18 a 5.x server shows its own views and hides what it cannot serve', async () => {
    const base5 = process.env.E2E_BASE5;
    if (!base5) { check('a 5.x server was started to test against', false, 'E2E_BASE5 not set'); return; }

    const ctx = await browser.createBrowserContext();
    const p5 = await ctx.newPage();
    await p5.goto(base5 + '/login', { waitUntil: 'networkidle2' });
    await p5.evaluate(() => {
      const s = (n, v) => { const e = document.querySelector(`input[name="${n}"]`); if (e) e.value = v; };
      s('host', '127.0.0.1'); s('port', '55000'); s('username', 'soc-analyst'); s('password', 'demo');
    });
    await Promise.all([
      p5.waitForNavigation({ waitUntil: 'networkidle2' }),
      p5.click('button[type="submit"]'),
    ]);
    await wait(3000);

    const caps = await p5.evaluate(async () => {
      const r = await fetch('/api/capabilities');
      return r.json();
    });
    check('the server version was detected at connection time',
      caps.server_version === '5.0.0', JSON.stringify(caps.server_version));
    check('5.x is recognised as a different generation', caps.server_major === 5);

    // 5.0 removed the manager inventory (it lives in the indexer): hidden until an indexer is set.
    const tabShown = t => p5.evaluate(x => {
      const el = document.querySelector('.tab[data-tab="' + x + '"]');
      return el ? el.style.display !== 'none' : false;
    }, t);
    check('the inventory tab is hidden on 5.x without an indexer', !(await tabShown('inventory')));
    // The rest stays, and rules, packs and active response switch to their 5.x views.
    for (const tab of ['agents', 'groups', 'nodes', 'rules', 'packs', 'arx', 'relay', 'users', 'logs']) {
      check(`the ${tab} tab is offered on 5.x`, await tabShown(tab));
    }
    // the "this server does not provide" toast lies over the tab bar at this width
    // (on a busy machine it can appear between the two calls: once more then)
    for (let i = 0; i < 2; i++) {
      await p5.evaluate(() => document.querySelectorAll('.toast').forEach(t => t.remove()));
      await p5.click('.tab[data-tab="rules"]');
      if (await p5.waitForFunction(() => /beta/.test((document.getElementById('rules5View') || {}).innerText || ''), { timeout: 15000 }).then(() => true, () => false)) break;
    }
    const r5 = await p5.evaluate(() => {
      const b = document.getElementById('rules5View');
      return { shown: !!b && b.style.display !== 'none', text: b ? b.innerText : '', form: !!document.getElementById('r5User') || !!document.querySelector('#rules5View input[type="password"]') };
    });
    check('the rules tab shows the 5.x ruleset view, marked beta', r5.shown && /beta/.test(r5.text), r5.text.slice(0, 120));
    check('the 5.x ruleset view asks for an indexer connection', r5.form);
    await p5.click('.tab[data-tab="packs"]');
    await p5.waitForFunction(() => document.querySelectorAll('#packs5View tbody tr').length > 0, { timeout: 10000 }).catch(() => {});
    const pk = await p5.evaluate(() => {
      const b = document.getElementById('packs5View');
      const gen = document.getElementById('packsGen');
      return { shown: !!b && b.style.display !== 'none', rows: b ? b.querySelectorAll('tbody tr').length : 0,
               gen: gen ? gen.value : '', text: b ? b.innerText : '' };
    });
    check('the packs tab opens on the 5.x packs', pk.shown && pk.gen === '5', JSON.stringify({ shown: pk.shown, gen: pk.gen }));
    check('the 5.x pack catalogue lists the ported packs', pk.rows >= 7, 'rows=' + pk.rows);
    check('the 5.x packs are marked beta', /beta/.test(pk.text));
    await p5.click('.tab[data-tab="arx"]');
    await wait(1500);
    const ax = await p5.evaluate(() => document.getElementById('arx-panel').innerText);
    check('the active response tab explains the 5.x model', /active_response/.test(ax), ax.slice(0, 120));

    // And the 4.x routes refuse clearly rather than 404.
    const refusal = await p5.evaluate(async () => {
      const r = await fetch('/api/packs');
      return { status: r.status, body: await r.json() };
    });
    check('a removed feature answers 501, not a confusing 404',
      refusal.status === 501, 'status=' + refusal.status);
    check('the refusal names the server version',
      /5\.0\.0/.test((refusal.body || {}).error || ''), JSON.stringify(refusal.body));

    await ctx.close();
  });

  await journey('J26 a 5.x server offers its own features, marked beta', async () => {
    const base5 = process.env.E2E_BASE5;
    if (!base5) { check('a 5.x server was started to test against', false, 'E2E_BASE5 not set'); return; }
    const ctx = await browser.createBrowserContext();
    const p5 = await ctx.newPage();
    const errs = [];
    p5.on('pageerror', e => errs.push(String(e)));
    await p5.goto(base5 + '/login', { waitUntil: 'networkidle2' });
    await p5.evaluate(() => {
      const s = (n, v) => { const e = document.querySelector(`input[name="${n}"]`); if (e) e.value = v; };
      s('host', '127.0.0.1'); s('port', '55000'); s('username', 'soc-analyst'); s('password', 'demo');
    });
    await Promise.all([p5.waitForNavigation({ waitUntil: 'networkidle2' }), p5.click('button[type="submit"]')]);
    await wait(3000);

    const badge = await p5.evaluate(() => (document.getElementById('v5Badge') || {}).textContent || '');
    check('the header says the 5.x support is beta', /beta/.test(badge) && /5\.0\.0/.test(badge), badge);
    const shown = id => p5.evaluate(i => { const e = document.getElementById(i); return !!e && e.style.display !== 'none'; }, id);
    check('Reconnect is not offered (5.0 removed it)', !(await shown('btnReconnect')));
    check('Active Response is not offered (5.0 removed it)', !(await shown('btnActiveResponse')));
    check('Reload and Vulnerability scan are offered', (await shown('btnReload5')) && (await shown('btnScan5')));

    // enrollment token: create (shown once), list, revoke
    await p5.evaluate(() => showEnrollmentTokens());
    await wait(800);
    await p5.evaluate(() => { document.getElementById('etAddr').value = '127.0.0.1'; createEnrollmentToken(); });
    await wait(800);
    const tok = await p5.evaluate(() => (document.getElementById('etToken') || {}).value || '');
    check('a new token is shown once, to copy', tok.startsWith('eyJ'), tok.slice(0, 12));
    const listed = await p5.evaluate(async () => (await (await fetch('/api/enrollment-tokens')).json()).tokens || []);
    check('the token is listed without its text', listed.length === 1 && !('token' in listed[0]), JSON.stringify(listed).slice(0, 120));
    const revoked = await p5.evaluate(async id => {
      await api('/enrollment-tokens/' + id, 'DELETE');      // the page's own request helper
      return ((await (await fetch('/api/enrollment-tokens')).json()).tokens || [])[0];
    }, listed[0] && listed[0].id);
    check('a token can be revoked', revoked && revoked.revoked === true, JSON.stringify(revoked));
    await p5.evaluate(() => closeModal());

    // nodes: 5.0 reports each daemon as an object; it must read as running, not unknown
    await p5.click('.tab[data-tab="nodes"]');
    await wait(2000);
    const nodesText = await p5.evaluate(() => document.getElementById('nodes-panel').innerText);
    check('the nodes show the 5.x daemons', /manager-analysisd|analysisd/i.test(nodesText), nodesText.slice(0, 160));
    check('the reload-manager button is offered', await p5.evaluate(() =>
      [...document.querySelectorAll('#nodes-panel [data-needs="cluster_reload"]')].some(e => e.style.display !== 'none')));

    // AI: the page says what does not work yet instead of showing empty tables
    await p5.click('.tab[data-tab="ai"]');
    await wait(1200);
    check('the AI tab explains the 5.x limits', await p5.evaluate(() =>
      [...document.querySelectorAll('#ai-panel .v5-ai-note')].some(e => e.style.display !== 'none')));

    // inventory without an indexer connection: a clear answer, not a 404
    const inv = await p5.evaluate(async () => { const r = await fetch('/api/inventory/search?type=packages&q=x'); return { s: r.status, b: await r.json() }; });
    check('the inventory says it needs the indexer connection', inv.s === 501 && inv.b.needs_indexer === true, JSON.stringify(inv).slice(0, 160));

    // decoders and key-value databases of the indexer: the hierarchy, and one page of entries
    await p5.click('.tab[data-tab="rules"]');
    await wait(1200);
    await p5.evaluate(() => { document.getElementById('r5Pass').value = 'x'; r5Connect(); });
    await wait(1500);
    await p5.evaluate(() => r5Set('kind', 'kvdbs'));
    await wait(1000);
    await p5.evaluate(() => { r5View(0); });
    await wait(1200);
    const kv = await p5.$eval('#cvCount', el => el.innerText);
    check('a key-value database opens by page', /1,500/.test(kv) && await p5.evaluate(() => document.querySelectorAll('#cvRows tr').length <= 101), kv);
    await p5.evaluate(() => { closeModal(); r5Set('kind', 'decoders'); });
    await wait(1000);
    await p5.evaluate(() => r5Set('tree', true));
    await wait(1000);
    await p5.evaluate(() => r5Fold(false));
    const tree5 = await p5.$eval('#rules5View .r5-tree', el => el.innerText);
    check('the 5.x decoder hierarchy is shown', /demo-root/.test(tree5) && tree5.trim().split('\n').length >= 3, tree5.slice(0, 200));
    check('no script error on the 5.x pages', errs.length === 0, errs.join(' | ').slice(0, 300));
    await ctx.close();
  });

  await journey('J19 a 4.x server keeps every tab', async () => {
    await page.goto(BASE + '/', { waitUntil: 'networkidle2' });
    await wait(2500);
    const caps = await page.evaluate(async () => (await fetch('/api/capabilities')).json());
    check('4.x is detected', caps.server_major === 4, JSON.stringify(caps.server_version));
    for (const tab of ['rules', 'packs', 'inventory']) {
      const shown = await page.evaluate(t => {
        const el = document.querySelector('.tab[data-tab="' + t + '"]');
        return el ? el.style.display !== 'none' : false;
      }, tab);
      check(`the ${tab} tab is offered on 4.x`, shown);
    }
  });

  await browser.close();

  /* ---------- report ---------- */
  const byJourney = {};
  for (const r of results) (byJourney[r.journey] = byJourney[r.journey] || []).push(r);
  let pass = 0, fail = 0;
  for (const [name, checks] of Object.entries(byJourney)) {
    const bad = checks.filter(c => !c.ok);
    console.log((bad.length ? 'FAIL  ' : 'ok    ') + name);
    for (const c of checks) {
      if (!c.ok) console.log('        x ' + c.name + (c.detail ? '  -- ' + c.detail : ''));
    }
    pass += checks.length - bad.length; fail += bad.length;
  }
  console.log(`\n${pass} checks passed, ${fail} failed, across ${Object.keys(byJourney).length} journeys`);
  process.exit(fail ? 1 : 0);
}

run().catch(e => { console.error('harness error:', e); process.exit(2); });
