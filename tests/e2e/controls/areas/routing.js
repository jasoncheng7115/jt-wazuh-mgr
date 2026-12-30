/* Agent routing in the Nodes tab: the rules, the HAProxy servers, the setup script, applying and the state. */
const ODD = `<b>x</b>'"&`;

module.exports = async function (h) {
  const five = h.major === 5;
  const ctl = o => h.eval(x => fetch('/e2e-control', {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(x)}).then(r => r.json()), o);
  const set = async (name, value) => (await ctl({set: name, value})).value;
  const state = v => set('state', v);
  const box = () => h.text('#routingBox');
  const rules = () => h.column('#rtRules', 0);
  const allowed = new Set();
  const allow = (path, status, method) => { const k = path + status + method; if (!allowed.has(k)) { allowed.add(k); h.allowFailure(path, status, method); } };
  const ready = () => h.until(() => !!document.getElementById('rtSave') || /at least two nodes|alert-error/.test(document.getElementById('routingBox').innerHTML));
  const reload = async () => { await h.click({in: '#nodes-panel', text: 'Refresh'}); await ready(); };
  const settled = () => h.until(() => { const e = document.getElementById('rtStatus'); return e && e.children.length && !e.querySelector('.spinner'); });
  const pick = (sel, n, v) => (/^\.rt-(node|else)/.test(sel) ? h.select : h.fill).call(h, {in: '#routingBox', sel, nth: n}, v);
  const save = async () => { const r = await h.clickApi('#rtSave', /POST \/api\/routing$/); if (r.status === 200) { await h.toast(/Saved/); await h.until(() => !!document.getElementById('rtDelete')); } return r; };

  await h.login();
  const port = await set('port');
  allow(/logs-info$/, 400, 'GET');      // the nodes list below the page reads what the mock lacks

  await h.test('open and close', async () => {
    await h.tab('nodes');
    await h.click('#routingOpen');
    await ready();
    h.check('the nodes are hidden', await h.eval(() => !document.getElementById('nodesBox').getClientRects().length));
    h.check('the nodes of the cluster', /node-01/.test(await box()) && /node-02/.test(await box()));
    h.check('nothing to install before the first save', !(await h.count('#rtScript')) && !(await h.count('#rtDelete')) && !(await h.count('#rtApply')));
    h.check('the certificate only on 5.x', (await h.count('.rt-tls') > 0) === five && (await h.count('#rtMaster') === 1) === !five);
    await h.click('#routingOpen');
    h.check('the nodes are back', await h.eval(() => !!document.getElementById('nodesBox').getClientRects().length));
    await h.click('#routingOpen');
    await ready();
  });

  await h.test('the page cannot be read', async () => {
    allow(/^\/api\/routing$/, 500, 'GET');
    await ctl({match: '^GET /api/routing$', status: 500, body: {error: ODD}});
    await h.click({in: '#nodes-panel', text: 'Refresh'});
    await h.until(() => !!document.querySelector('#routingBox .alert-error'));
    h.equal('the error, as text', await h.text('#routingBox .alert-error'), ODD);
    await ctl({clear: 1});
    await reload();
  });

  await h.test('rules', async () => {
    await h.click('#rtAddRule');
    await h.toast(/There is no such group/);
    await h.fill('#rtTarget', 'windows');
    await h.select('#rtNewNode', 'node-02');
    await h.select('#rtNewElse', 'none');
    await h.click('#rtAddRule');
    await h.fill('#rtTarget', 'windows');
    await h.click('#rtAddRule');
    await h.toast(/already a rule/);
    await h.fill('#rtTarget', 'default');
    await h.select('#rtNewElse', 'other');
    await h.click('#rtAddRule');
    await h.select('#rtKind', 'agent');
    h.equal('the name is emptied', await h.value('#rtTarget'), '');
    await h.fill('#rtTarget', '999');
    await h.click('#rtAddRule');
    await h.toast(/There is no such agent/);
    await h.fill('#rtTarget', '001');
    await h.select('#rtNewNode', 'node-02');
    await h.click('#rtAddRule');
    h.check('three rules', (await rules()).length === 3 && /^Agent 001 web-01/.test((await rules())[2]), String(await rules()));
    h.check('not saved yet', await h.count('#rtUnsaved') === 1);
    await h.click({in: '#rtRules tr:nth-child(2)', sel: 'button[title="Move up"]'});
    h.check('moved up', /default/.test((await rules())[0]), String(await rules()));
    await pick('.rt-node', 0, 'node-01');
    await pick('.rt-else', 0, 'none');
    await pick('.rt-else', 0, 'other');
    await h.click('#rtRules tr:nth-child(2) .btn-danger');
    h.equal('one removed, the others keep what was chosen', [(await rules()).length, await h.value('#rtRules .rt-node')], [2, 'node-01']);
  });

  await h.test('servers and wrong values', async () => {
    allow(/^\/api\/routing$/, 400, 'POST');
    await h.click('#rtAddHap');
    const refused = async (want) => { const r = await h.clickApi('#rtSave', /POST \/api\/routing$/); h.equal('refused', r.status, 400); await h.until(x => new RegExp(x).test(document.getElementById('rtError').innerText), want.source); h.check('says why ' + want, want.test(await h.text('#rtError'))); };
    await refused(/HAProxy: empty is not an address/);
    await pick('.rt-host', 0, ODD);
    await refused(/<b>x<\/b>/);
    await pick('.rt-host', 0, '127.0.0.1');
    await pick('.rt-port', 0, '0');
    await pick('.rt-port', 0, '70000');
    await refused(/between 1 and 65535/);
    await pick('.rt-port', 0, String(port));
    await pick('.rt-addr', 0, '10.0.0.300');
    await refused(/Node node-01: 10\.0\.0\.300/);
    await pick('.rt-addr', 0, '10.0.0.11');
    await pick('.rt-addr', 1, '10.0.0.12');
    if (five) { await pick('.rt-tls', 0, 'mgr-1.example.com'); } else { await h.select('#rtMaster', 'node-02'); await h.select('#rtMaster', 'node-01'); }
    await h.click('#rtAddHap');
    await h.click({in: '#routingBox', sel: 'tr:has(.rt-host[value=""]) .btn-danger'});
    const r = await save();
    h.equal('what is sent', [r.json.rules, r.json.balancers], [[{kind: 'group', target: 'default', node: 'node-01', else: 'other'}, {kind: 'agent', target: '001', node: 'node-02', else: 'other'}], [{address: '127.0.0.1', port: String(port)}]]);
    if (five) h.equal('the certificate name', r.json.nodes[0].tls_name, 'mgr-1.example.com');
    await settled();
    h.check('to be applied', /Press Apply/.test(await h.text('#rtStatus')));
  });

  await h.test('the setup script', async () => {
    await h.click('#rtScript');
    const text = await h.eval(() => fetch('/api/routing/script?lang=en').then(r => r.text()));
    h.check('for this generation', text.includes(five ? 'bind :1517 ssl crt' : 'bind :1514') && text.includes('server node-02 10.0.0.12:' + (five ? 1517 : 1514)));
    h.check('the control entrance asks for a certificate', /bind :\d+ ssl crt \S+ ca-file \S+ verify required/.test(text) && /BEGIN (EC )?PRIVATE KEY/.test(text));
    await h.click({in: '#routingBox', sel: '.pack-copy'});
    await h.toast(/Copied/);
    h.equal('copied', await h.copied(), 'bash jt-agent-lb.sh install' + (five ? ' --cert /root/agents.pem' : ''));
    await h.fill('#rtTarget', 'web');
    await h.click('#rtAddRule');
    h.check('nothing to download or apply while something is not saved', await h.eval(() => document.getElementById('rtScript').classList.contains('disabled') && document.getElementById('rtApply').disabled));
    await h.click('#rtRules tr:nth-child(3) .btn-danger');
    await reload();
    await settled();
  });

  await h.test('apply', async () => {
    await h.click('#rtApply');
    await h.modalOpen();
    await h.click({in: '#modalFooter', text: 'Cancel'});
    await h.modalClosed();
    h.equal('nothing was sent', (await state()).map, {});
    const go = async () => { await h.click('#rtApply'); await h.modalOpen(); const r = await h.clickApi({in: '#modalFooter', sel: '.btn-primary, .btn-danger'}, /POST \/api\/routing\/apply$/); await h.modalClosed(); return r; };
    await go();
    await h.toast(/Applied\. Agents that change node: \d+/);
    await settled();
    const now = await state();
    h.equal('the map', now.map['001'], 'jt_node-02_first');
    h.check('agents of the group', Object.values(now.map).includes('jt_node-01_first') && !now.map['000']);
    h.check(five ? 'no reconnect on 5.x' : 'asked to connect again', five ? !now.reconnected.length : now.reconnected.includes('001'), String(now.reconnected));
    h.check('up to date', /Up to date/.test(await h.text('#rtHapGrid')) && !/Press Apply/.test(await h.text('#rtStatus')));
    h.check('the nodes with their connections', /node-01 Up 8/.test(await h.text('#rtNodeGrid')), await h.text('#rtNodeGrid'));
    const grid = await h.text('#rtAgentGrid');
    h.check('001 by its own rule', /001 web-01 Agent node-02/.test(grid), grid.slice(0, 300));
    h.check('where it is', five ? !/Node now/.test(grid) : /On another node|On its node/.test(grid), grid.slice(0, 300));
    await state({down: 'node-01', fixed: '002'});
    await h.click('#rtCheck');
    await settled();
    h.check('a node that is down', /node-01 Down/.test(await h.text('#rtNodeGrid')));
    h.check('fixed address', /cannot go through HAProxy/.test(await h.text('#rtStatus')) && /002/.test(await h.text('#rtStatus .alert-warning')));
    await state({map: {'001': 'jt_other'}, down: '', fixed: ''});
    await h.click('#rtCheck');
    await settled();
    h.check('changed behind our back', /Has other rules/.test(await h.text('#rtHapGrid')));
    await state({fail: 'Permission denied ' + ODD});
    await go();
    await h.toast(/did not accept a new agent map/);
    await settled();
    h.check('no answer', /No answer/.test(await h.text('#rtHapGrid')));
    await state({fail: ''});
    if (!five) {
      await state({reconnect_error: 'Agent is not active ' + ODD});
      await h.eval(() => { rt.form.rules[1].node = 'node-01'; rt.dirty = true; routingDraw(); });
      await save();
      await settled();
      await go();
      h.check('the API refused the reconnect, as text', (await h.toast(/Agent is not active/)).includes(ODD));
      await state({reconnect_error: ''});
    }
    await ctl({match: '^GET /api/routing/status$', status: 502, body: {error: ODD}});
    allow(/^\/api\/routing\/status$/, 502, 'GET');
    await h.click('#rtCheck');
    await settled();
    h.equal('the state cannot be read, as text', await h.text('#rtStatus .alert-error'), ODD);
    await ctl({clear: 1});
    await reload();
  });

  await h.test('no permission, and delete', async () => {
    allow(/^\/api\/routing/, 403, 'POST');
    allow(/^\/api\/routing/, 403, 'DELETE');
    await state({deny: true});
    const r = await h.clickApi('#rtSave', /POST \/api\/routing$/);
    h.equal('refused', r.status, 403);
    await h.until(() => /may not change the cluster/.test(document.getElementById('rtError').innerText));
    await h.click('#rtDelete');
    await h.modalOpen();
    await h.click({in: '#modalFooter', sel: '.btn-danger'});
    await h.toast(/may not change the cluster/);
    await h.modalClosed();
    await state({deny: false});
    await h.click('#rtDelete');
    await h.modalOpen();
    await h.click({in: '#modalFooter', text: 'Cancel'});
    await h.modalClosed();
    h.check('still there', await h.count('#rtDelete') === 1);
    await h.click('#rtDelete');
    await h.modalOpen();
    await h.click({in: '#modalFooter', sel: '.btn-danger'});
    await h.toast(/Deleted/);
    await h.until(() => !document.getElementById('rtDelete'));
    h.equal('no rule', await rules(), ['No rule yet']);
    await set('certs');
  });
};
