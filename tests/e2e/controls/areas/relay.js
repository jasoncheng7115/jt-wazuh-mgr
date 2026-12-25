/* The Syslog relay tab: the device list, the script, what arrived, and trying a line. */
const LIST = '192.0.2.1 fw-hq\n192.0.2.2 sw-core\n192.0.2.3 nas1 json 0';
const ASA = '%ASA-4-106023: Deny tcp src outside:198.51.100.7/4711 dst inside:192.0.2.10/22 by access-group "outside_in"';
const ODD = `<b>x</b>'"&`;

module.exports = async function (h) {
  const five = h.major === 5;
  const ctl = o => h.eval(x => fetch('/e2e-control', {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(x)}).then(r => r.json()), o);
  const box = () => h.text('#relayContent');
  const connect = async (password) => {
    await h.fill('#rlUser', 'admin');
    await h.fill('#rlPass', password || 'idx-secret');
    await h.click({in: '#relayContent', text: 'Connect'});
  };
  const saved = () => h.until(() => !!document.getElementById('rlScript'));

  await h.login();

  await h.test('the rule pack is missing', async () => {
    await h.tab('relay');
    await h.until(() => /Open Rule Packs/.test(document.getElementById('relayContent').innerText));
    h.check('says what is missing', /Not installed/.test(await box()), await box());
    await h.click({in: '#relayContent', text: 'Open Rule Packs'});
    await h.until(() => document.getElementById('packs-panel').classList.contains('active'));
    await ctl({set: 'pack', value: true});
    await h.tab('relay');
    await h.until(() => !/Open Rule Packs/.test(document.getElementById('relayContent').innerText));
    h.check('the pack is there now', /The pack “Syslog Relay” is installed/.test(await box()));
  });

  await h.test('the list of relays cannot be read', async () => {
    h.allowFailure(/^\/api\/relays$/, 500, 'GET');
    await ctl({match: '^GET /api/relays$', status: 500, body: {error: ODD}});
    await h.click({in: '#relay-panel', text: 'Refresh'});
    await h.until(() => !!document.querySelector('#relayContent .alert-error'));
    h.equal('the error, as text', await h.text('#relayContent .alert-error'), ODD);
    await h.click({in: '#relay-panel', text: 'Refresh'});
    await h.until(() => !!document.getElementById('rlDevices'));
  });

  await h.test('only Linux agents can be chosen', async () => {
    const names = await h.eval(() => [...document.getElementById('rlAgent').options].map(o => o.textContent));
    h.check('Linux agents', names.some(n => /^backup-01 \(011, /.test(n)) && names.some(n => /^web-01/.test(n)), names);
    h.check('no Windows, macOS or BSD agent, no manager', !names.some(n => /dc-01|file-01|laptop-07|firewall-01|\(000/.test(n)), names);
  });

  await h.test('wrong and empty values are refused one by one', async () => {
    h.allowFailure(/^\/api\/relays$/, 400, 'POST');
    const send = async (want, name) => {
      const q = await h.clickApi('#rlSave', /POST \/api\/relays$/);
      h.equal(name + ': refused', q.status, 400);
      const got = await h.eval(() => [...document.querySelectorAll('#rlSaveError .rl-errors div')].map(e => e.textContent));
      h.check(name + ': message', want.every(w => got.some(g => g.includes(w))), got);
      h.check(name + ': can be sent again', !(await h.eval(() => document.getElementById('rlSave').disabled)));
      return q;
    };
    await send(['Choose the agent that is the relay'], 'no agent');
    await h.select('#rlAgent', '011');
    await send(['The device list is empty'], 'no device');
    await h.fill('#rlDevices', '# only a comment\n\n');
    await send(['The device list is empty'], 'only comments');
    await h.fill('#rlDevices', `300.1.1.1 fw\n192.0.2.1\n192.0.2.2 ${ODD}\n192.0.2.3 a\n192.0.2.3 b\n192.0.2.4 c xml\n192.0.2.5 d 99999\n10.0.1.61 self`);
    await send(['Line 1: 300.1.1.1 is not an IP address', 'Line 2: the device name is missing', `Line 3: ${ODD} cannot be used as a name`,
      'Line 5: 192.0.2.3 is already on line 4', 'Line 6: xml is neither a format', 'Line 7: 99999 is neither'], 'wrong lines');
    h.check('the text stays', (await h.value('#rlDevices')).startsWith('300.1.1.1 fw'));
    h.equal('the agent stays', await h.value('#rlAgent'), '011');
    await h.fill('#rlDevices', '192.0.2.1 FW\n192.0.2.2 fw');
    await send(['differ only in upper and lower case'], 'names alike');
    await h.fill('#rlDevices', LIST);
    for (const [id, bad, text] of [['#rlPort', ['', '0', '65536', '-1', '5.5'], 'Port: enter a number from 1 to 65535'],
      ['#rlKeep', ['', '0', '366'], 'Days to keep: enter a number from 1 to 365'],
      ['#rlMax', ['', '9', '10001'], 'enter a number from 10 to 10000'],
      ['#rlSilent', ['', '-1', '10081'], 'enter a number from 0 to 10080']]) {
      const good = await h.value(id);
      for (const v of bad) { await h.fill(id, v); await send([text], `${id} "${v}"`); }
      await h.fill(id, good);
    }
    await h.tick('#rlUdp', false);
    await h.tick('#rlTcp', false);
    await send(['Choose UDP, TCP or both'], 'no protocol');
    await h.tick('#rlTcp', true);
    await h.tick('#rlUdp', true);
  });

  await h.test('what was typed stays when the page is drawn again', async () => {
    await h.fill('#rlDevices', '192.0.2.77 typed <b>');
    await h.fill('#rlPort', '5140');
    await h.tick('#rlTcp', false);
    await h.fill('#rlTryName', 'typed-name');
    if (five) { await h.fill('#rlUrl', 'https://10.0.1.20:9201'); await h.fill('#rlUser', 'typed-user'); await h.fill('#rlPass', 'typed-pass'); await h.tick('#rlVerify', true); }
    const look = async what => {
      h.equal(what + ': devices', await h.value('#rlDevices'), '192.0.2.77 typed <b>');
      h.equal(what + ': port, protocols, agent', [await h.value('#rlPort'), await h.value('#rlTcp'), await h.value('#rlUdp'), await h.value('#rlAgent')], ['5140', false, true, '011']);
      h.equal(what + ': name of the line test', await h.value('#rlTryName'), 'typed-name');
      if (five) h.equal(what + ': connection', [await h.value('#rlUrl'), await h.value('#rlUser'), await h.value('#rlPass'), await h.value('#rlVerify')], ['https://10.0.1.20:9201', 'typed-user', 'typed-pass', true]);
    };
    let from = h.mark();
    await h.click({in: '#relay-panel', text: 'Refresh'});
    await h.api(/GET \/api\/relays$/, from);
    await look('Refresh');
    await h.tab('agents');
    from = h.mark();
    await h.tab('relay');
    await h.api(/GET \/api\/relays$/, from);
    await look('another tab and back');
    // typing while the answer is on its way
    await ctl({match: '^GET /api/relays$', delay: 1});
    from = h.mark();
    await h.click({in: '#relay-panel', text: 'Refresh'});
    await h.fill('#rlPort', '5141');
    await h.api(/GET \/api\/relays$/, from);
    h.equal('typed while the page loads', await h.value('#rlPort'), '5141');
    if (five) { await h.tick('#rlVerify', false); await h.fill('#rlUrl', 'https://10.0.1.20:9200'); }
  });

  await h.test('saving a relay', async () => {
    await h.fill('#rlDevices', LIST);
    await h.fill('#rlPort', '1514');
    await h.fill('#rlKeep', '14');
    await h.fill('#rlMax', '200');
    await h.fill('#rlSilent', '30');
    await h.tick('#rlTcp', true);
    if (five) h.allowFailure(/^\/api\/relays\/\d+\/status$/, 501);    // not connected yet
    const q = await h.clickApi('#rlSave', /POST \/api\/relays$/);
    h.equal('sent', q.json, {agent_id: '011', devices: LIST, port: '1514', udp: true, tcp: true, keep_days: '14', max_mb: '200', silent: '30', lang: 'en'});
    await h.toast(/Saved/);
    await saved();
    h.equal('the values are shown again', [await h.value('#rlDevices'), await h.value('#rlPort'), await h.value('#rlKeep'), await h.value('#rlMax'), await h.value('#rlSilent')], [LIST, '1514', '14', '200', '30']);
    h.check('the host is fixed now', /Relay host backup-01 011/.test(await box()), await box());
  });

  await h.test('the agent is put in the group', async () => {
    h.allowFailure(/^\/api\/groups\/syslog-relay\/agents$/, 400, 'POST');
    await ctl({wazuh: '^PUT /agents/group', answer: {error: 1753, message: 'Agent is not eligible'}});
    await h.click('#rlJoin');
    h.check('a refusal is shown as one', /1753|eligible/.test(await h.toast(/./)));
    h.check('and the button works again', !(await h.eval(() => document.getElementById('rlJoin').disabled)));
    await ctl({wazuh: '^PUT /agents/group', answer: {error: 0, data: {affected_items: [], failed_items: [{id: ['011'], error: {code: 1701, message: 'Agent does not exist'}}], total_failed_items: 1}}});
    await h.click('#rlJoin');
    h.check('nobody was added', /Agent does not exist/.test(await h.toast(/./)));
    await h.until(() => { const b = document.getElementById('rlJoin'); return b && !b.disabled; });
    const q = await h.clickApi('#rlJoin', /POST \/api\/groups\/syslog-relay\/agents/);
    h.equal('sent', q.json, {agent_ids: ['011']});
    await h.toast(/The agent is in the group/);
    await h.until(() => /In the group/.test(document.getElementById('relayContent').innerText));
    h.equal('the button is gone', await h.count('#rlJoin'), 0);
  });

  await h.test('the script and the commands', async () => {
    const href = await h.eval(() => document.getElementById('rlScript').getAttribute('href'));
    h.equal('address', href, '/api/relays/011/script?lang=en');
    const text = await h.eval(u => fetch(u).then(r => r.text()), href);
    h.check('the script holds the devices and the port', /^#!/.test(text) && ['192.0.2.1', 'fw-hq', 'nas1', '1514'].every(x => text.includes(x)), text.slice(0, 200));
    await h.click('#rlScript');
    for (const [n, want] of [[0, 'bash jt-syslog-relay.sh install\njt-syslog-relay check']]) {
      await h.click({in: '#relayContent', sel: '.pack-copy', nth: n});
      await h.toast(/Copied/);
      h.equal('copied', await h.copied(), want);
    }
    await h.eval(() => { window.__e2e.refuseClipboard = true; document.execCommand = () => false; });
    await h.click({in: '#relayContent', sel: '.pack-copy'});
    h.check('says when copying is refused', /did not copy it/.test(await h.toast(/./)));
    await h.eval(() => { window.__e2e.refuseClipboard = false; delete document.execCommand; });
  });

  if (five) {
    await h.test('connecting to the indexer', async () => {
      h.check('says what is needed', /Connect to the indexer above to see what arrived/.test(await box()));
      h.check('a line cannot be tried yet', await h.eval(() => document.getElementById('rlTryRun').disabled));
      await h.fill('#rlPass', '');
      await h.click({in: '#relayContent', text: 'Connect'});
      await h.toast(/Enter the user name and password/);
      await h.fill('#rlPass', 'x');
      await h.fill('#rlUser', '');
      await h.click({in: '#relayContent', text: 'Connect'});
      await h.toast(/Enter the user name and password/);
      await h.fill('#rlUser', 'admin');
      h.allowFailure(/^\/api\/packs5\/status$/, 400);
      h.allowFailure(/^\/api\/packs5\/status$/, 502);
      await h.fill('#rlUrl', 'ftp://nowhere');
      await h.click({in: '#relayContent', text: 'Connect'});
      await h.toast(/must look like/);
      await h.fill('#rlUrl', 'https://10.0.1.99:9200');
      await h.click({in: '#relayContent', text: 'Connect'});
      await h.toast(/Could not reach the indexer/);
      h.equal('the address stays', await h.value('#rlUrl'), 'https://10.0.1.99:9200');
      await h.fill('#rlUrl', 'https://10.0.1.20:9200');
      await connect('wrong');
      await h.toast(/401/);
      h.check('still not connected', await h.eval(() => document.getElementById('rlTryRun').disabled));
      await h.tick('#rlVerify', true);
      await h.tick('#rlVerify', false);
      const from = h.mark();
      await connect();
      const q = await h.api(/POST \/api\/packs5\/status/, from);
      h.equal('sent', q.json, {url: 'https://10.0.1.20:9200', username: 'admin', password: 'idx-secret', verify_tls: false});
      await h.api(/POST \/api\/relays\/011\/status/, from);
      h.equal('the form is gone', await h.count('#rlUrl'), 0);
      h.check('a line can be tried', !(await h.eval(() => document.getElementById('rlTryRun').disabled)));
    });
  }

  await h.test('what arrived', async () => {
    await h.until(() => !!document.querySelector('.rl-table'));
    const rows = await h.eval(() => [...document.querySelector('#rlStatusBox .rl-table tbody').rows].map(r => [...r.cells].map(c => c.innerText.trim())));
    const by = n => rows.find(r => r[0] === n) || [];
    if (five) {
      h.equal('fw-hq', [by('fw-hq')[1], by('fw-hq')[3], by('fw-hq').slice(-1)[0]], ['192.0.2.1', '4,210', 'Arrives']);
      h.equal('nas1', [by('nas1')[2], by('nas1')[3], by('nas1').slice(-1)[0]], ['JSON', '0', 'Nothing yet']);
      h.check('an odd name is text', (await h.text('#rlStatusBox')).includes('<b>x</b>'));
    } else {
      h.equal('fw-hq', [by('fw-hq')[1], by('fw-hq')[3], by('fw-hq')[4], by('fw-hq').slice(-1)[0]], ['192.0.2.1', '4,210', '3', 'Arrives']);
      h.equal('nas1', [by('nas1')[2], by('nas1')[3], by('nas1')[4], by('nas1').slice(-1)[0]], ['JSON', '37', '0', 'Read, no alert yet']);
    }
    h.equal('sw-core', by('sw-core').slice(-1)[0], 'Stopped sending');
    h.check('what the relay reported', /What the relay reported/.test(await box()) && /Stopped sending sw-core/.test(await box()), await box());
    if (!five) {
      await ctl({set: 'alert_name', value: ODD});
      const q = await h.clickApi({in: '#rlStatusBox', text: 'Refresh'}, /POST \/api\/relays\/011\/status/);
      h.equal('Refresh asks for everything', q.json, {});
      await h.until(t => document.getElementById('rlStatusBox').innerText.includes(t), ODD);
      h.equal('odd text is text', await h.eval(() => document.querySelectorAll('#rlStatusBox tbody td:nth-child(3) b').length), 0);
    } else {
      await h.clickApi({in: '#rlStatusBox', text: 'Refresh'}, /POST \/api\/relays\/011\/status/);
    }
  });

  await h.test('looking up a test record', async () => {
    await h.fill('#rlTestId', '');
    await h.click('#rlTestRun');
    await h.toast(/Enter the test ID the script printed/);
    h.allowFailure(/^\/api\/relays\/011\/status$/, 400);
    await h.fill('#rlTestId', 'abc');
    await h.clickApi('#rlTestRun', /POST \/api\/relays\/011\/status/);
    await h.until(() => /8 letters and digits/.test(document.getElementById('rlTestOut').innerText));
    if (five) await ctl({set: 'arrived', value: false});
    await h.fill('#rlTestId', 'ABCDEFGH');
    await h.clickApi('#rlTestRun', /POST \/api\/relays\/011\/status/);
    await h.until(() => /No record with this ID has arrived/.test(document.getElementById('rlTestOut').innerText));
    if (five) await ctl({set: 'arrived', value: true});
    await h.fill('#rlTestId', '9lxvfugd', {keys: true});
    const from = h.mark();
    await h.press('Enter', '#rlTestId');
    const q = await h.api(/POST \/api\/relays\/011\/status/, from);
    h.equal('Enter looks it up, in capitals', q.json.test, '9LXVFUGD');
    await h.until(() => /The test records arrived/.test(document.getElementById('rlTestOut').innerText));
    const out = await h.text('#rlTestOut');
    h.check('which device and how', /fw-hq · UDP/.test(out), out);
    h.check('which are missing', /Not arrived: sw-core, nas1/.test(out), out);
    await h.fill('#rlTestId', 'KLMNPQRS');
    const again = h.mark();
    await h.click({in: '#rlStatusBox', text: 'Refresh'});
    await h.api(/POST \/api\/relays\/011\/status/, again);
    h.equal('Refresh keeps a typed ID', await h.value('#rlTestId'), 'KLMNPQRS');
    await h.click({in: '#rlStatusBox', sel: '.pack-copy'});
    await h.toast(/Copied/);
    h.equal('the command', await h.copied(), 'jt-syslog-relay test');
  });

  await h.test('restarting the agent', async () => {
    const q = await h.clickApi({in: '#rlStatusBox', text: 'Restart the agent'}, /POST \/api\/agents\/restart/);
    h.equal('sent', q.json, {agent_ids: ['011']});
    await h.toast(/The agent is restarting/);
    h.allowFailure(/^\/api\/agents\/restart$/, 400, 'POST');
    await ctl({wazuh: '^PUT /agents/restart', answer: {error: 1, data: {affected_items: [], failed_items: [{id: ['011'], error: {code: 1707, message: 'Agent is not active'}}], total_failed_items: 1}}});
    await h.click({in: '#rlStatusBox', text: 'Restart the agent'});
    const t = await h.toast(/./);
    h.check('nothing was restarted: not a success', !/is restarting/.test(t), t);
  });

  await h.test('the status cannot be read', async () => {
    h.allowFailure(/^\/api\/relays\/011\/status$/, 502);
    if (five) await ctl({set: 'down', value: {'POST /wazuh-events-v5-': 'x'}});
    else await ctl({match: '^POST /api/relays/011/status', status: 502, body: {error: 'Indexer: ' + ODD}});
    await h.click({in: '#rlStatusBox', text: 'Refresh'});
    await h.until(() => !!document.querySelector('#rlStatusBox > .alert-error'));
    const t = await h.text('#rlStatusBox > .alert-error');
    h.check('the reason', five ? /Could not reach the indexer/.test(t) : t === 'Indexer: ' + ODD, t);
    await h.click({in: '#relay-panel', text: 'Refresh'});
    await h.until(() => !!document.querySelector('#rlStatusBox .rl-table'));
  });

  await h.test('a second relay', async () => {
    await h.click({in: '#relayContent', text: 'Add a relay'});
    h.equal('an empty form', [await h.value('#rlDevices'), await h.value('#rlAgent'), await h.value('#rlPort')], ['', '', '514']);
    h.check('a relay host is not offered twice', !(await h.eval(() => [...document.getElementById('rlAgent').options].some(o => o.value === '011'))));
    h.allowFailure(/^\/api\/relays$/, 404, 'POST');
    await h.select('#rlAgent', '001');
    await h.fill('#rlDevices', '192.0.2.9 ap-1 raw');
    await ctl({match: '^POST /api/relays$', status: 404, body: {error: 'Agent 001 was not found'}});
    await h.click('#rlSave');
    await h.until(() => /was not found/.test(document.getElementById('rlSaveError').innerText));
    await h.click('#rlSave');
    await h.toast(/Saved/);
    await h.until(() => document.querySelectorAll('.rl-tabs button').length === 3);
    await h.until(() => document.getElementById('rlDevices').value === '192.0.2.9 ap-1 raw');
    await h.until(() => /not in the group syslog-relay/.test(document.getElementById('rlStatusBox').innerText));
    await h.click({in: '.rl-tabs', text: 'backup-01'});
    h.equal('the first relay again', await h.value('#rlDevices'), LIST);
    await h.click({in: '.rl-tabs', text: 'web-01'});
    h.equal('and the second', await h.value('#rlDevices'), '192.0.2.9 ap-1 raw');
  });

  await h.test('deleting a relay', async () => {
    let from = h.mark();
    await h.click({in: '#relayContent', text: 'Delete'});
    h.check('says what goes on', /The host keeps relaying/.test(await h.confirm(false)));
    h.equal('Cancel deletes nothing', h.since(from, /^DELETE/).length, 0);
    h.allowFailure(/^\/api\/relays\/001$/, 500, 'DELETE');
    await ctl({match: '^DELETE /api/relays/001', status: 500, body: {error: 'Could not save the relay: ' + ODD}});
    await h.click({in: '#relayContent', text: 'Delete'});
    await h.confirm();
    h.check('a refusal, as text', (await h.toast(/Could not save/)).includes(ODD));
    h.equal('still there', await h.value('#rlDevices'), '192.0.2.9 ap-1 raw');
    from = h.mark();
    await h.click({in: '#relayContent', text: 'Delete'});
    await h.confirm();
    await h.api(/DELETE \/api\/relays\/001/, from);
    await h.until(l => document.getElementById('rlDevices').value === l && document.querySelectorAll('.rl-tabs button').length === 2, LIST);
  });

  await h.test('trying a line', async () => {
    const out = () => h.text('#rlTryOut');
    await h.fill('#rlTryLines', '  ');
    let from = h.mark();
    await h.click('#rlTryRun');
    await h.toast(/Enter one log line/);
    h.equal('nothing is sent', h.since(from, /diagnose/).length, 0);
    await h.fill('#rlTryLines', ASA);
    await h.fill('#rlTryName', 'bad name');
    h.allowFailure(/^\/api\/relays\/diagnose$/, 400);
    await h.click('#rlTryRun');
    await h.until(() => /Unknown format or device name/.test(document.getElementById('rlTryOut').innerText));
    await h.fill('#rlTryName', 'fw-hq');
    await h.select('#rlTryFormat', 'syslog');
    if (five) {
      let q = await h.clickApi('#rlTryRun', /POST \/api\/relays\/diagnose/);
      h.equal('sent', [q.json.lines, q.json.format, q.json.name], [ASA, 'syslog', 'fw-hq']);
      await h.until(() => /switched off/.test(document.getElementById('rlTryOut').innerText));
      await h.click({in: '#rlTryOut', text: 'Switch it on'});
      from = h.mark();
      h.check('asks first', /for every agent/.test(await h.confirm(false)));
      h.equal('Cancel changes nothing', h.since(from, /integration/).length, 0);
      h.allowFailure(/^\/api\/relays\/integration$/, 400);
      await ctl({set: 'fail', value: {'PUT /_plugins/_content_manager/integrations/': 'HTTP 403 ' + ODD}});
      await h.click({in: '#rlTryOut', text: 'Switch it on'});
      await h.confirm();
      h.check('a refusal, as text', (await h.toast(/403/)).includes(ODD));
      from = h.mark();
      await h.click({in: '#rlTryOut', text: 'Switch it on'});
      await h.confirm();
      q = await h.api(/POST \/api\/relays\/integration/, from);
      h.equal('which one', q.json.integration, 'cisco-asa');
      await h.toast(/Switched on/);
      await h.api(/POST \/api\/relays\/diagnose/, from, 12000);     // tests the line again by itself
    } else {
      const q = await h.clickApi('#rlTryRun', /POST \/api\/relays\/diagnose/);
      h.equal('sent', q.json, {lines: ASA, format: 'syslog', name: 'fw-hq'});
    }
    await h.until(() => /Decoded by cisco-asa/.test(document.getElementById('rlTryOut').innerText.replace(/\s+/g, ' ')));
    let t = await out();
    h.check('rule and fields', /4386/.test(t) && /198\.51\.100\.7/.test(t), t);
    if (five) h.check('odd text is text', t.includes('<b>deny</b>') && t.includes('Denied <b>x</b>'), t);
    // unchanged, a line with its own header gets a second one, which no decoder expects
    await h.fill('#rlTryLines', 'Dec 23 10:00:00 fw-hq ' + ASA);
    await h.select('#rlTryFormat', 'raw');
    await h.click('#rlTryRun');
    await h.until(() => /when the device has this format/.test(document.getElementById('rlTryOut').innerText));
    await h.fill('#rlTryLines', 'nothing knows <b>this</b>');
    await h.select('#rlTryFormat', 'auto');
    await h.click('#rlTryRun');
    await h.until(() => /No decoder recognises this line/.test(document.getElementById('rlTryOut').innerText));
    h.check('the line is text', (await out()).includes('<b>this</b>'));
    await h.fill('#rlTryLines', Array(11).fill('x').join('\n'));
    await h.click('#rlTryRun');
    await h.until(() => /At most 10 lines/.test(document.getElementById('rlTryOut').innerText));
    h.allowFailure(/^\/api\/relays\/diagnose$/, 502);
    await ctl({match: '^POST /api/relays/diagnose', status: 502, body: {error: 'Wazuh API: ' + ODD}});
    await h.fill('#rlTryLines', ASA);
    await h.click('#rlTryRun');
    await h.until(() => /Wazuh API:/.test(document.getElementById('rlTryOut').innerText));
    h.equal('the server refuses, as text', await out(), 'Wazuh API: ' + ODD);
  });

  await h.test('the pack went away', async () => {
    await ctl({set: 'pack', value: false});
    await h.click({in: '#relay-panel', text: 'Refresh'});
    await h.until(() => /Open Rule Packs/.test(document.getElementById('relayContent').innerText));
    h.check('without the group nobody can join it', await h.eval(() => document.getElementById('rlJoin').disabled));
    await ctl({set: 'pack', value: true});
  });

  await h.test('other languages', async () => {
    for (const lang of ['zh-TW', 'ja', 'en']) {
      await h.eval(l => { localStorage.setItem('jtwz_lang', l); }, lang);
      await h.goto('/');
      await h.until(() => document.querySelectorAll('#agentsBody tr').length > 5);
      await h.tab('relay');
      await saved();
      const t = await h.text('#rlSave');
      h.check(lang + ': the button is translated', lang === 'en' ? t === 'Save' : t !== 'Save', t);
      h.equal(lang + ': the script speaks it too', await h.eval(() => document.getElementById('rlScript').getAttribute('href')), '/api/relays/011/script?lang=' + lang);
      const from = h.mark();
      await h.click('#rlSave');
      const q = await h.api(/POST \/api\/relays$/, from);
      h.equal(lang + ': saved', [q.status, q.json.lang], [200, lang]);
      await saved();
    }
  });
};
