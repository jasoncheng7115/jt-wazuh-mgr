/* The Active response tab, the overview of every node, and running a response by hand from the agents table. */
const ODD = `<b>x</b>'"&`;

module.exports = async function (h) {
  const five = h.major === 5;
  const ctl = o => h.eval(x => fetch('/e2e-control', {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(x)}).then(r => r.json()), o);
  const box = () => h.text('#arxContent');
  const refresh = () => h.click({in: '#arx-panel', text: 'Refresh'});
  const flat = s => String(s).replace(/\s+/g, ' ');

  h.tolerate(/^\/api\/nodes\/node-02\/logs-info$/, 400, 'GET');       // the nodes list is read in the background; the mock has no SSH to node-02
  await h.login();
  if (five) await v5(); else await v4();

  await h.test('other languages', async () => {
    for (const lang of ['zh-TW', 'ja', 'en']) {
      await h.eval(l => { localStorage.setItem('jtwz_lang', l); }, lang);
      await h.goto('/');
      await h.until(() => document.querySelectorAll('#agentsBody tr').length > 5);
      await h.tab('arx');
      const same = (name, got, en) => h.check(lang + ': ' + name, lang === 'en' ? got === en : got && got !== en, got);
      if (five) {
        await h.fill('#a5Url', 'https://10.0.1.20:9200');
        await h.fill('#a5User', 'admin');
        await h.fill('#a5Pass', 'idx-secret');
        await h.click('#arxContent .p5-conn button');
        await h.until(() => !!document.querySelector('#arxContent .arx-tile'));
        same('state', await h.text('#a5ConnState'), 'Connected');
        same('card', await h.text('#arxContent .ai-card h4 span'), 'Response channels');
      } else {
        await h.until(() => !!document.querySelector('#arxExcGrid'));
        await h.until(l => l === 'en' || document.querySelector('.arx-kpi-top span').textContent !== 'Responses on', lang);
        same('KPI', await h.text('.arx-kpi-top span'), 'Responses on');
        same('kind', await h.text('#arxEvents .arx-kind'), 'Blocked');
        await h.select('#arxKind', 'unblock');
        h.equal(lang + ': the filter works', await h.count('#arxEvents tbody tr'), 1);
        await h.select('#arxKind', '');
        await h.click('#arx-panel button.a4only');
        await h.until(() => !!document.querySelector('#modalBody table'));
        same('overview', await h.text('#modalTitle'), 'Active response overview');
        await h.click('#modalFooter button');
        await h.modalClosed();
      }
    }
  });

  async function v4() {
    const grid = () => h.eval(() => [...document.querySelectorAll('#arxEvents tbody tr')].map(r => [...r.cells].map(c => c.innerText.trim())));
    const exc = () => h.eval(() => [...document.querySelectorAll('#arxExcGrid tbody tr')].map(r => [...r.cells].map(c => c.innerText.replace(/\s+/g, ' ').trim())));
    const loaded = () => h.until(() => !!document.getElementById('arxExcGrid'));

    await h.test('what is protected, blocked and happened', async () => {
      await h.tab('arx');
      await loaded();
      const t = flat(await box());
      h.check('the problems come first', /Some responses have a problem and may not run/.test(t), t.slice(0, 400));
      h.check('where the history comes from', /History comes from this node's alerts only/.test(t), t.slice(0, 600));
      const kpi = await h.eval(() => [...document.querySelectorAll('.arx-kpi')].map(k => k.querySelector('.arx-kpi-val').textContent));
      const now = await h.eval(() => [...document.querySelectorAll('.arx-block-ip')].map(e => e.textContent));
      h.equal('addresses blocked right now', now, [ODD, '192.0.2.10', '198.51.100.30', ]);
      h.equal('and their number', kpi[1], '3');
      const why = await h.eval(() => [...document.querySelectorAll('.arx-block')].map(e => [e.querySelector('.arx-block-why').textContent, e.querySelector('.arx-block-why').title, e.innerText.replace(/\s+/g, ' ')]));
      h.equal('odd text stays text', why[0][0], ODD);
      h.equal('a WAF block says it short', why[2][0], 'Scans for exposed files');
      h.check('and whole in its title', why[2][1].includes('/.env') && why[2][1].includes('<b>x</b>'), why[2][1]);
      h.check('time left', /23 h \d+ min left/.test(why[0][2]) && /49 min left|50 min left/.test(why[1][2]), why.map(w => w[2]));
      const g = await grid();
      h.check('two days are there', ['203.0.113.50', '203.0.113.30', '192.0.2.11'].every(ip => g.some(r => r[2] === ip)), g);
      h.check('a file name is text', g.some(r => r[1] === 'Quarantined' && r[2] === '/var/www/<b>shell</b>.php'), g);
      h.check('a file that could not be moved is listed too', g.some(r => r[2] === '/srv/upload/two.bin'), g);
      h.check('a restart is an action', g.some(r => r[1] === 'Ran' && r[2] === 'restart-wazuh' && r[3] === 'mail-01'), g);
      h.check('nothing became markup', !(await h.eval(() => !!document.querySelector('#arxContent td b, #arxContent .arx-block-why b, #arxContent .arx-block-ip b'))));
      const tiles = await h.eval(() => [...document.querySelectorAll('.arx-group .arx-tile')].map(e => e.innerText.replace(/\s+/g, ' ')));
      h.check('the feed response fired', tiles.some(x => /Block threat-feed addresses that got in/i.test(x) && /Blocks for 1 day/.test(x) && /Fired/.test(x) && / On/.test(x)), tiles);
      h.check('a response with a problem says which', tiles.some(x => /Problem/.test(x) && /does not allow one/.test(x) && /web-01/.test(x)), tiles);
      h.check('a command name is text', tiles.some(x => /my-(<|&lt;)b(>|&gt;)script/.test(x)), tiles);
      h.check('the chart has a bar', (await h.count('.arx-chart rect[style]')) > 0);
    });

    await h.test('the period', async () => {
      let from = h.mark();
      await h.select('#arxDays', '1');
      let q = await h.api(/GET \/api\/active-response\/dashboard/, from);
      h.check('asks for one day', /days=1$/.test(q.path), q.path);
      await h.until(() => /in the last 24 hours/.test(document.getElementById('arxContent').innerText));
      let g = await grid();
      h.check('yesterday is out', !g.some(r => /^203\.0\.113/.test(r[2])) && g.some(r => r[2] === '192.0.2.11'), g);
      from = h.mark();
      await h.select('#arxDays', '30');
      q = await h.api(/GET \/api\/active-response\/dashboard/, from);
      h.check('asks for 30', /days=30$/.test(q.path), q.path);
      await h.until(() => /in the last 30 days/.test(document.getElementById('arxContent').innerText));
      await h.select('#arxDays', '7');
      await h.until(() => /in the last 7 days/.test(document.getElementById('arxContent').innerText));
    });

    await h.test('the kind of action, and sorting', async () => {
      await loaded();
      const all = (await grid()).length;
      for (const [kind, n, label] of [['block', 5, 'Blocked'], ['waf_block', 1, 'Blocked at the WAF'], ['quarantine', 2, 'Quarantined'], ['unblock', 1, 'Unblocked'], ['run', 1, 'Ran']]) {
        await h.select('#arxKind', kind);
        const g = await grid();
        h.check(label, g.length === n && g.every(r => r[1] === label), g);
        h.equal(label + ': still chosen', await h.value('#arxKind'), kind);
      }
      await h.select('#arxKind', '');
      h.equal('all again', (await grid()).length, all);
      for (const [key, col] of [['Time', 0], ['Action', 1], ['Address or file', 2], ['Agent', 3]]) {
        const head = {in: '#arxEvents', sel: 'th.sortable', text: key};
        await h.click(head);
        const up = (await grid()).map(r => r[col]);
        h.equal(key + ': ascending', await h.count('#arxEvents th.asc'), 1);
        await h.click(head);
        const down = (await grid()).map(r => r[col]);
        h.equal(key + ': descending', await h.count('#arxEvents th.desc'), 1);
        h.equal(key + ': turned around', [up[0], up[up.length - 1]].join() !== [down[0], down[down.length - 1]].join() && [...up].sort().join() === [...down].sort().join(), true);
      }
    });

    await h.test('nothing happened', async () => {
      const d = await h.eval(() => api('/active-response/dashboard?days=7'));
      await ctl({match: '^GET /api/active-response/dashboard', status: 200, body: {...d, events: [], open_blocks: [], protections: [], events_error: ODD,
        nodes: [{name: ODD, error: ODD}, {name: 'node-01', restart_pending: true}], ai: {auto_block: true, service_account: false}}});
      await refresh();
      await h.until(() => /Nothing is blocked right now/.test(document.getElementById('arxContent').innerText));
      await loaded();
      const t = flat(await box());
      h.check('an unreadable node, as text', t.includes(ODD + ': Could not read this node ' + ODD), t.slice(0, 500));
      h.check('a restart is needed', /node-01: Changes take effect after the manager restarts/.test(t), t.slice(0, 500));
      h.check('the AI cannot block', /no service account exists yet/.test(t) && /Needs a service account/.test(t), t.slice(0, 900));
      h.check('empty lists say so', /Nothing happened in this period/.test(t), t.slice(-400));
      await refresh();
      await h.until(() => document.querySelectorAll('.arx-block').length === 3);
    });

    await h.test('the server cannot answer', async () => {
      h.allowFailure(/^\/api\/active-response\/dashboard/, 500);
      await ctl({match: '^GET /api/active-response/dashboard', status: 500, body: {error: ODD}});
      await refresh();
      await h.until(() => !!document.querySelector('#arxContent > .alert-error'));
      h.equal('the error, as text', await box(), ODD);
      await refresh();
      await loaded();
      h.allowFailure(/^\/api\/active-response\/exceptions/, 500, 'GET');
      await ctl({match: '^GET /api/active-response/exceptions', status: 500, body: {error: ODD}});
      await refresh();
      await h.until(() => !!document.querySelector('#arxExcBox .alert-error'));
      h.equal('the exceptions alone', await h.text('#arxExcBox'), ODD);
      await refresh();
      await loaded();
    });

    await h.test('a response that is available but off', async () => {
      await h.click('#arxContent details.arx-off summary');
      await h.until(() => document.querySelector('details.arx-off').open);
      const off = await h.eval(() => [...document.querySelectorAll('details.arx-off .arx-tile')].map(e => e.innerText.replace(/\s+/g, ' ')));
      h.check('what a pack needs first', off.some(t => /Needs the command jt-nginx-deny defined on node-01, node-02/.test(t)), off);
      const n = await h.eval(() => [...document.querySelectorAll('details.arx-off button')].map(b => b.getAttribute('onclick')).findIndex(x => /jt-proxmox/.test(x)));
      await h.click({in: 'details.arx-off', text: 'Turn on in the rule pack', nth: n});
      await h.modalOpen(/Details/);
      h.check('the pack', /Proxmox/.test(await h.text('#modalTitle')), await h.text('#modalTitle'));
      await h.click({in: '#modalFooter', text: 'Close'});
      await h.modalClosed();
    });

    await h.test('exceptions: wrong and empty addresses', async () => {
      const first = await exc();
      h.check('Wazuh\'s own entries', first.some(r => r[0] === '127.0.0.1') && first.some(r => /localhost/.test(r[0]) && /Wazuh setting/.test(r[1])), first);
      h.check('and they cannot be removed', first.every(r => r[4] === ''), first);
      const from = h.mark();
      await h.click('#arxExcBox button.btn-success');
      await h.toast(/Enter an address or network/);
      await h.fill('#arxExcValue', '   ');
      await h.click('#arxExcBox button.btn-success');
      await h.toast(/Enter an address or network/);
      h.equal('nothing was sent', h.since(from, /POST/).length, 0);
      h.allowFailure(/^\/api\/active-response\/exceptions/, 400, 'POST');
      await h.fill('#arxExcNote', 'my note ' + ODD);
      for (const [v, why] of [['300.1.2.3', /Not an address or network/], [ODD, /Not an address or network/], ['192.0.2.0/33', /Not an address or network/], ['10.0.0.0/8', /Too wide/], ['0.0.0.0/0', /Too wide/], ['2001:db8::/16', /Too wide/]]) {
        await h.fill('#arxExcValue', v);
        const q = await h.clickApi('#arxExcBox button.btn-success', /POST \/api\/active-response\/exceptions/);
        const t = await h.toast(why);
        h.check(v + ': refused, as text', q.status === 400 && (v !== ODD || t.includes(ODD)), t);
        h.equal(v + ': still in the field', [await h.value('#arxExcValue'), await h.value('#arxExcNote')], [v, 'my note ' + ODD]);
      }
      h.equal('the list is the same', (await exc()).length, first.length);
    });

    await h.test('what is typed survives a redraw', async () => {
      const typed = async (name) => h.equal(name, [await h.value('#arxExcValue'), await h.value('#arxExcNote')], ['192.0.2.77/28', 'scanner ' + ODD]);
      await h.fill('#arxExcValue', '192.0.2.77/28');
      await h.fill('#arxExcNote', 'scanner ' + ODD);
      let from = h.mark();
      await h.select('#arxKind', 'block');
      await h.api(/GET \/api\/active-response\/exceptions/, from);
      await loaded();
      await typed('after choosing a kind');
      await h.select('#arxKind', '');
      from = h.mark();
      await refresh();
      await h.api(/GET \/api\/active-response\/exceptions/, from);
      await loaded();
      await typed('after Refresh');
    });

    await h.test('add and remove an exception', async () => {
      let from = h.mark();
      let q = await h.clickApi('#arxExcBox button.btn-success', /POST \/api\/active-response\/exceptions/);
      h.equal('sent', q.json, {action: 'add', value: '192.0.2.77/28', note: 'scanner ' + ODD});
      await h.toast(/Added\. It takes effect after the managers restart/);
      await h.api(/GET \/api\/active-response\/exceptions/, from);
      await h.until(() => /192\.0\.2\.64\/28/.test(document.getElementById('arxExcGrid').innerText));
      const row = (await exc()).find(r => r[0] === '192.0.2.64/28');
      h.check('the network, its note as text, where and who', row && row[1] === 'scanner ' + ODD && row[2] === 'Wazuh AI' && /^soc-analyst /.test(row[3]) && row[4] === 'Remove', row);
      h.equal('the fields are empty again', [await h.value('#arxExcValue'), await h.value('#arxExcNote')], ['', '']);
      h.check('written into ossec.conf', (await ctl({set: 'white_list'})).value.includes('192.0.2.64/28'));
      h.check('says which managers to restart', /restarts on node-01, node-02/.test(flat(await h.text('#arxExcBox .alert-warning'))), await h.text('#arxExcBox .alert-warning'));
      // the same again only changes the note
      await h.fill('#arxExcValue', '192.0.2.70/28');
      await h.fill('#arxExcNote', 'second');
      await h.click('#arxExcBox button.btn-success');
      await h.toast(/^\W*Added\W*$/);
      await h.until(() => /second/.test(document.getElementById('arxExcGrid').innerText));
      h.equal('listed once', (await exc()).filter(r => /^192\.0\.2\.64/.test(r[0])).length, 1);
      await h.fill('#arxExcValue', '2001:db8::5');
      await h.click('#arxExcBox button.btn-success');
      await h.toast(/Added\./);
      await h.until(() => /2001:db8::5/.test(document.getElementById('arxExcGrid').innerText));
      for (const [key, col] of [['Address or network', 0], ['Note', 1], ['Added by', 3]]) {
        const head = {in: '#arxExcGrid', sel: 'th.sortable', text: key};
        await h.click(head);
        h.equal(key + ': ascending', await h.count('#arxExcGrid th.asc'), 1);
        const up = (await exc()).map(r => r[col]);
        await h.click(head);
        const down = (await exc()).map(r => r[col]);
        h.check(key + ': turned around', up.length === down.length && up.join() !== down.join(), [up, down]);
      }
      // taking one away: no, a refusal, yes
      const remove = async () => {
        const i = await h.eval(() => [...document.querySelectorAll('#arxExcGrid button')].findIndex(b => b.closest('tr').cells[0].innerText.trim() === '192.0.2.64/28'));
        await h.click({in: '#arxExcGrid', text: 'Remove', nth: i});
      };
      await h.fill('#arxExcValue', '192.0.2.99');
      from = h.mark();
      await remove();
      h.check('asks first', /Remove 192\.0\.2\.64\/28 from the exceptions/.test(await h.confirm(false)));
      h.equal('nothing sent', h.since(from, /POST/).length, 0);
      h.allowFailure(/^\/api\/active-response\/exceptions/, 409, 'POST');
      await ctl({set: 'peer', value: false});
      await remove();
      await h.confirm();
      await h.toast(/Cannot read ossec\.conf on node-02/);
      await ctl({set: 'peer', value: true});
      h.check('still listed', (await exc()).some(r => r[0] === '192.0.2.64/28'));
      await remove();
      from = h.mark();
      await h.confirm();
      q = await h.api(/POST \/api\/active-response\/exceptions/, from);
      h.equal('sent', q.json, {action: 'remove', value: '192.0.2.64/28'});
      await h.toast(/Removed\. It takes effect/);
      await h.until(() => !/192\.0\.2\.64/.test(document.getElementById('arxExcGrid').innerText));
      h.equal('what was being typed is still there', await h.value('#arxExcValue'), '192.0.2.99');
      h.check('gone from ossec.conf', !(await ctl({set: 'white_list'})).value.includes('192.0.2.64/28'));
    });

    await h.test('a node refuses the new configuration', async () => {
      h.allowFailure(/^\/api\/active-response\/exceptions/, 422, 'POST');
      const before = (await ctl({set: 'white_list'})).value;
      await h.fill('#arxExcValue', '192.0.2.99');
      await ctl({wazuh: 'GET /cluster/configuration/validation', answer: {error: 0, data: {affected_items: [{name: 'node-02', status: 'ERROR', details: ['bad']}], failed_items: []}}});
      await h.click('#arxExcBox button.btn-success');
      await h.toast(/The configuration on node-02 did not validate, so every node was put back as it was/);
      h.equal('put back', (await ctl({set: 'white_list'})).value, before);
      h.equal('can be tried again', await h.value('#arxExcValue'), '192.0.2.99');
      await h.fill('#arxExcValue', '');
    });

    await h.test('restart the managers', async () => {
      const btn = '#arxExcBox .alert-warning button';
      let from = h.mark();
      await h.click(btn);
      h.check('names them', /node-01, node-02/.test(await h.confirm(false)));
      h.equal('No sends nothing', h.since(from, /POST/).length, 0);
      h.allowFailure(/^\/api\/nodes\/node-02\/restart/, 500, 'POST');
      await ctl({match: '^POST /api/nodes/node-02/restart', status: 500, body: {error: 'node-02 said ' + ODD}});
      from = h.mark();
      await h.click(btn);
      await h.confirm();
      const t = await h.toast(/node-02 said/);
      h.check('the refusal, as text', t.includes(ODD), t);
      h.equal('the master was left alone', h.since(from, /POST .*restart/).map(q => q.path), ['/api/nodes/node-02/restart']);
      from = h.mark();
      await h.click(btn);
      await h.confirm();
      await h.toast(/Managers restarted/);
      h.equal('the worker first', h.since(from, /POST .*restart/).map(q => q.path), ['/api/nodes/node-02/restart', '/api/nodes/node-01/restart']);
      await h.until(() => !document.querySelector('#arxExcBox .alert-warning'));
    });

    await h.test('the overview of every node', async () => {
      await h.click({in: '#arx-panel', text: 'Technical details'});
      await h.modalOpen(/Active response overview/);
      await h.until(() => /Recent runs/.test(document.getElementById('modalBody').innerText));
      let t = flat(await h.text('#modalBody'));
      h.check('counts', /7 active response\(s\) on 2 node\(s\); 3 with a problem/.test(t), t.slice(0, 200));
      h.check('each problem', /never undone/.test(t) && /unknown location/.test(t) && /it never fires/.test(t) && /is not in active-response\/bin/.test(t), t.slice(0, 2500));
      h.check('who manages it', /pack jt-fail2ban \/ share-repeat-offender/.test(t) && /disabled/.test(t), t.slice(0, 2500));
      h.check('commands without a time limit', /restart-wazuh \(no timeout\)/.test(t), t.slice(0, 3500));
      h.check('nothing is markup', !(await h.eval(() => !!document.querySelector('#modalBody td b'))));
      h.check('24 hours: no older run', /Last 24 hours/.test(t) && !/203\.0\.113/.test(t), t.slice(-900));
      for (const [hours, want] of [[72, 72], [168, 168], [24, 24]]) {
        const q = await h.clickApi({in: '#modalBody', text: hours + ' h'}, /GET \/api\/active-response\/overview/);
        h.check(hours + ' h asked', q.path.endsWith('hours=' + want), q.path);
        await h.until(n => new RegExp('Last ' + n + ' hours').test(document.getElementById('modalBody').innerText), hours);
        t = flat(await h.text('#modalBody'));
        h.check(hours + ' h: the days before', hours === 24 ? !/203\.0\.113/.test(t) : /203\.0\.113\.30/.test(t) && /203\.0\.113\.50/.test(t), t.slice(-1200));
        h.check(hours + ' h: its button is off', await h.eval(n => [...document.querySelectorAll('#modalBody button')].find(b => b.textContent.trim() === n + ' h').disabled, hours));
      }
      await h.click({in: '#modalFooter', text: 'Close'});
      await h.modalClosed();
    });

    await h.test('the overview, when things are missing', async () => {
      await ctl({set: 'touch'});
      await ctl({set: 'peer', value: false});
      await h.click({in: '#arx-panel', text: 'Technical details'});
      await h.until(() => /Could not read this node/.test(document.getElementById('modalBody').innerText));
      const t = flat(await h.text('#modalBody'));
      h.check('the unreadable node, as text', t.includes(ODD) && /no SSH configuration/.test(t), t.slice(0, 3000));
      h.check('a changed file needs a restart', /ossec\.conf changed after analysisd started/.test(t), t.slice(0, 600));
      await ctl({set: 'peer', value: true});
      await h.press('Escape');
      await h.modalClosed();
      h.allowFailure(/^\/api\/active-response\/overview/, 500);
      await ctl({match: '^GET /api/active-response/overview', status: 500, body: {error: ODD}});
      await h.click({in: '#arx-panel', text: 'Technical details'});
      await h.until(() => !!document.querySelector('#modalBody .alert-error'));
      h.equal('the error, as text', await h.text('#modalBody'), ODD);
      await h.click('#modal .modal-close, #modal .close');
      await h.modalClosed();
      const o = await h.eval(() => api('/active-response/overview?hours=24'));
      await ctl({match: '^GET /api/active-response/overview', status: 200, body: {...o, blocks: [], history: [], history_error: ODD, nodes: [{name: 'n1', responses: [], commands: []}]}});
      await h.click({in: '#arx-panel', text: 'Technical details'});
      await h.until(() => /No active response ran in this period/.test(document.getElementById('modalBody').innerText));
      const e = flat(await h.text('#modalBody'));
      h.check('empty lists say so', /No active response is configured/.test(e) && /No address is blocked/.test(e) && e.includes(ODD), e);
      await h.click({in: '#modalFooter', text: 'Close'});
    });

    await h.test('an answer that comes after the dialog was closed', async () => {
      await ctl({match: '^GET /api/active-response/overview', delay: 1.5});
      const from = h.mark();
      await h.click({in: '#arx-panel', text: 'Technical details'});
      await h.modalOpen(/Active response overview/);
      await h.click({in: '#modalFooter', text: 'Close'});
      await h.modalClosed();
      await h.click('details.arx-off summary');
      await h.click({in: 'details.arx-off', text: 'Turn on in the rule pack'});
      await h.until(() => /Details/.test(document.getElementById('modalTitle').textContent) && !document.querySelector('#modalBody .spinner'));
      await h.api(/GET \/api\/active-response\/overview/, from, 9000);
      await h.until(() => true);
      const t = await h.text('#modalBody');
      h.check('leaves the next dialog alone', !/active response\(s\) on/.test(t), t.slice(0, 200));
      await h.click({in: '#modalFooter', text: 'Close'});
    });

    await h.test('run a response by hand', async () => {
      await h.goto('/');
      await h.until(() => document.querySelectorAll('#agentsBody tr').length > 5);
      const btn = '#btnActiveResponse';
      const pick = id => h.click('#agentsBody tr input[type="checkbox"][onclick*="\'' + id + '\'"], #agentsBody tr input[type="checkbox"][onchange*="\'' + id + '\'"], #agentsBody input[value="' + id + '"]');
      const sent = async () => (await ctl({set: 'sent'})).value;
      await pick('001');
      await pick('002');
      await h.click(btn);
      await h.modalOpen(/^Active Response$/);
      h.check('how many', /Target: 2 agent\(s\)/.test(await h.text('#modalBody')));
      h.equal('the choices', await h.eval(() => [...document.getElementById('arCommand').options].map(o => o.value)), ['firewall-drop', 'restart-wazuh', 'host-deny', 'disable-account', '__custom']);
      await h.select('#arCommand', '__custom');
      const send = {in: '#modalFooter', text: 'Send'};
      await h.click(send);
      await h.toast(/A command is required/);
      // a command that needs an address is not sent without one
      let from = h.mark();
      await h.select('#arCommand', 'firewall-drop');
      await h.click(send);
      const q0 = await h.eval(() => document.getElementById('modalTitle').textContent);
      if (q0 === 'Confirm') { await h.confirm(false); await h.until(() => !!document.getElementById('arCommand')); }
      h.check('an address is asked for', q0 === 'Active Response', q0);
      // thinking again gives the form back
      await h.fill('#arArgs', '192.0.2.44');
      await h.click(send);
      let q = await h.confirm(false);
      h.check('says what and how many', /Run "firewall-drop" on 2 agent\(s\)\?/.test(q), q);
      await h.until(() => !!document.getElementById('arCommand') && document.getElementById('modal').classList.contains('show'));
      h.equal('what was typed is still there', [await h.value('#arCommand'), await h.value('#arArgs')], ['firewall-drop', '192.0.2.44']);
      h.equal('nothing sent', h.since(from, /POST/).length, 0);
      await h.click(send);
      from = h.mark();
      await h.confirm();
      let r = await h.api(/POST \/api\/active-response$/, from);
      h.equal('sent', r.json, {agent_ids: ['001', '002'], command: 'firewall-drop', arguments: ['192.0.2.44'], dry_run: false});
      await h.toast(/Command sent to 2 agent\(s\)/);
      h.equal('reached Wazuh', await sent(), [{data: {arguments: ['192.0.2.44'], command: 'firewall-drop'}, params: {agents_list: '001,002'}}]);
      // presets that need nothing, several arguments
      const run = async (cmd, custom, args) => {
        // after a refusal the form is still open, with what was typed
        if (!(await h.eval(() => !!document.getElementById('arCommand') && document.getElementById('modal').classList.contains('show')))) await h.click(btn);
        await h.modalOpen(/^Active Response$/);
        await h.select('#arCommand', cmd);
        await h.fill('#arCustom', custom);
        await h.fill('#arArgs', args);
        await h.click(send);
        const question = await h.confirm();
        return question;
      };
      await run('restart-wazuh', '', '');
      await h.toast(/Command sent to 2/);
      await run('__custom', '!my-script.sh', ' a  b ');
      await h.toast(/Command sent to 2/);
      h.equal('arguments one by one', (await sent()).slice(1).map(x => x.data), [{command: 'restart-wazuh'}, {arguments: ['a', 'b'], command: '!my-script.sh'}]);
      h.allowFailure(/^\/api\/active-response$/, 400, 'POST');
      q = await run('__custom', ODD, '');
      h.check('an odd name is text in the question', q.includes(ODD), q);
      await h.toast(/Invalid active response command/);
      await run('host-deny', '', '192.0.2.4;reboot');
      await h.toast(/Invalid argument: 192\.0\.2\.4;reboot/);
      h.equal('a refusal leaves the form as it was', [await h.value('#arCommand'), await h.value('#arArgs')], ['host-deny', '192.0.2.4;reboot']);
      await run('host-deny', '', 'a '.repeat(17));
      await h.toast(/Invalid arguments/);
      h.equal('none of them reached Wazuh', (await sent()).length, 3);
      // the dry run
      await h.click({in: '#modalFooter', text: 'Cancel'});
      await h.modalClosed();
      await h.click('label:has(#dryRunMode)');
      await h.until(() => document.getElementById('dryRunMode').checked);
      await run('disable-account', '', 'mallory');
      await h.toast(/\[DRY-RUN\] Would run 'disable-account' on 2 agent\(s\)/);
      h.equal('a dry run sends nothing', (await sent()).length, 3);
      await h.click('label:has(#dryRunMode)');
      await h.until(() => !document.getElementById('dryRunMode').checked);
      // Wazuh reaches one, none, or refuses
      const item = (ids, bad) => ({error: bad.length ? 2 : 0, message: 'x', data: {affected_items: ids, failed_items: bad.map(i => ({error: {code: 1651, message: 'Agent is not active ' + ODD}, id: [i]}))}});
      await ctl({wazuh: 'PUT /active-response', answer: item(['001'], ['002'])});
      await run('restart-wazuh', '', '');
      let t = await h.toast(/Command sent to 1 agent\(s\)/);
      h.check('the one that failed is named', /1 failed/.test(t) && t.includes('Agent is not active ' + ODD), t);
      h.allowFailure(/^\/api\/active-response$/, 502, 'POST');
      await ctl({wazuh: 'PUT /active-response', answer: item([], ['001', '002'])});
      await run('restart-wazuh', '', '');
      t = await h.toast(/not active|sent to 0/);
      h.check('none: an error, not a success', !/sent to 0/.test(t), t);
      await ctl({wazuh: 'PUT /active-response', answer: {error: 4000, detail: 'Permission denied ' + ODD}});
      await run('restart-wazuh', '', '');
      t = await h.toast(/Permission denied|sent to 0/);
      h.check('a refusal is an error, as text', t.includes('Permission denied ' + ODD), t);
      await h.modalOpen(/^Active Response$/);
      await h.click({in: '#modalFooter', text: 'Cancel'});
      await h.modalClosed();
      // the overview has a second button among the nodes
      await h.tab('nodes');
      await h.click({in: '#nodes-panel', text: 'Active Response'});
      await h.until(() => /Recent runs/.test(document.getElementById('modalBody').innerText));
      await h.click({in: '#modalFooter', text: 'Close'});
    });
  }

  async function v5() {
    const connect = async (user, password, url) => {
      if (url !== undefined) await h.fill('#a5Url', url);
      await h.fill('#a5User', user);
      await h.fill('#a5Pass', password);
      await h.click('#arxContent .p5-conn button');
    };
    const state = () => h.text('#a5ConnState');

    await h.test('what 4.x has is not here', async () => {
      h.equal('no button to run one', await h.eval(() => [...document.querySelectorAll('#btnActiveResponse, #agents-panel button[onclick="showActiveResponseOverview()"]')].filter(e => e.getClientRects().length).length), 0);
      await h.tab('arx');
      await h.until(() => !!document.getElementById('a5Url'));
      h.check('beta', /beta/.test(await box()));
      h.equal('no period, no technical details', await h.eval(() => [...document.querySelectorAll('#arx-panel .a4only')].filter(e => e.getClientRects().length).length), 0);
      h.equal('nothing listed before connecting', await h.count('#arxContent .ai-card'), 0);
    });

    await h.test('connecting that fails', async () => {
      const from = h.mark();
      await connect('admin', '');
      await h.toast(/Enter the user name and password/);
      await connect('', 'x');
      await h.toast(/Enter the user name and password/);
      h.equal('nothing sent', h.since(from, /POST/).length, 0);
      h.allowFailure(/^\/api\/active-response5\/overview/, 400);
      await connect('admin', 'x', 'nonsense');
      await h.toast(/must look like https:\/\/host:9200/);
      h.allowFailure(/^\/api\/active-response5\/overview/, 502);
      for (const [password, url, why] of [['wrong', 'https://10.0.1.20:9200', /401|refused|user name/i], ['idx-secret', 'https://10.0.9.9:9200', /Could not reach the indexer/]]) {
        const mark = h.mark();
        await connect('admin', password, url);
        await h.toast(why);
        await h.api(/POST \/api\/active-response5\/overview/, mark);
        h.check(password + ': not connected', !/Connected/.test(await state()), await state());
        h.equal(password + ': what was typed stays', [await h.value('#a5Url'), await h.value('#a5Pass')], [url, password]);
        h.equal(password + ': asked once', h.since(mark, /POST/).length, 1);
      }
      await h.tab('relay');
      await h.tab('packs');
      await h.until(() => !!document.getElementById('p5ConnState'));
      h.check('the rule packs do not think so either', !/Connected/.test(await h.text('#p5ConnState')), await h.text('#p5ConnState'));
      await h.tab('arx');
      await h.until(() => !!document.getElementById('a5Url'));
      h.equal('and back: still typed', await h.value('#a5Pass'), 'idx-secret');
    });

    await h.test('channels and what ran', async () => {
      let q;
      const mark = h.mark();
      await h.tick('#a5Verify', true);
      await h.tick('#a5Verify', false);
      await connect('admin', 'idx-secret', 'https://10.0.1.20:9200');
      q = await h.api(/POST \/api\/active-response5\/overview/, mark);
      h.equal('sent', q.json, {url: 'https://10.0.1.20:9200', username: 'admin', password: 'idx-secret', verify_tls: false});
      await h.until(() => document.querySelectorAll('#arxContent .arx-tile').length === 2);
      h.equal('connected', await state(), 'Connected');
      const tiles = await h.eval(() => [...document.querySelectorAll('#arxContent .arx-tile')].map(e => e.innerText.replace(/\s+/g, ' ')));
      h.check('a channel in use', /ch-1 On/i.test(tiles[0]) && tiles[0].includes('Blocks ' + ODD) && tiles[0].includes('jt-fail2ban · high ' + ODD) && /\[jt-web\] scans/.test(tiles[0]) && /1 hour/.test(tiles[0]), tiles[0]);
      h.check('one that is off and unused', /ch-2 Off/i.test(tiles[1]) && tiles[1].includes(ODD) && tiles[1].includes('run-' + ODD) && /defined-agent 001/.test(tiles[1]) && /No detector or monitor/.test(tiles[1]), tiles[1]);
      const row = flat(await h.text('#arxContent table.data-table tbody'));
      h.check('what ran', row.includes('192.0.2.10') && row.includes(ODD), row);
      h.check('nothing is markup', !(await h.eval(() => !!document.querySelector('#arxContent .arx-tile b, #arxContent td b'))));
      await h.tab('packs');
      await h.until(() => /Connected/.test((document.getElementById('p5ConnState') || {}).textContent || ''));
      await h.until(() => [...document.querySelectorAll('#packs5View button')].some(b => b.textContent.trim() === 'Install'));
      h.check('the rule packs know the connection', true);
      await h.tab('arx');
    });

    await h.test('Refresh reads again', async () => {
      await h.until(() => document.querySelectorAll('#arxContent .arx-tile').length === 2);
      await ctl({set: 'history', value: false});
      await ctl({set: 'channels', value: false});
      await refresh();
      await h.until(() => /Nothing ran yet/.test(document.getElementById('arxContent').innerText));
      h.check('no channel', /No active_response channel yet/.test(await box()));
      await ctl({set: 'history', value: true});
      await ctl({set: 'channels', value: true});
      await ctl({match: '^POST /api/active-response5/overview', status: 502, body: {error: 'busy ' + ODD}});
      await refresh();
      const t = await h.toast(/busy/);
      h.check('an error, as text', t.includes(ODD), t);
      await refresh();
      await h.until(() => document.querySelectorAll('#arxContent .arx-tile').length === 2);
      await h.click({in: '#arxContent', text: 'Reconnect'});
      await h.until(() => document.querySelectorAll('#arxContent .arx-tile').length === 2);
      h.equal('still connected', await state(), 'Connected');
    });
  }
};
