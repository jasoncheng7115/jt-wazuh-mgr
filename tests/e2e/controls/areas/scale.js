/* The console on a manager with 3,000 more agents: nothing is cut short without a word, and no step keeps a person
 * waiting. The times are upper bounds for a slow test machine, not what to expect.
 */
const SLOW = Math.max(1, Number(process.env.E2E_SLOW) || 1);

module.exports = async function (h) {
  const N = 3000;
  await h.login();
  /** Runs one step and says how long it took. */
  const within = async (name, seconds, step) => {
    const t = Date.now();
    await step();
    const s = (Date.now() - t) / 1000;
    h.check(`${name}: ${s.toFixed(1)} s`, s < seconds * SLOW);
  };
  const shown = () => h.text('#paginationInfo');
  const count = () => h.eval(() => selectedAgents.size);

  await h.test('agents', async () => {
    const all = await h.eval(() => agents.length);
    h.check('all of them are read', all >= N, all);
    h.check('and counted', (await h.text('#agents-panel')).includes(String(all)) , all);
    await within('reading them again', 8, () => h.clickApi('#agents-panel button[onclick="refreshAgents()"]', /GET \/api\/agents$/));
    await within('a search', 3, async () => { await h.fill('#agentSearch', 'edge-29'); await h.until(() => / of 100$/.test(document.getElementById('paginationInfo').textContent)); });
    await h.fill('#agentSearch', 'edge-');
    await h.until(n => document.getElementById('paginationInfo').textContent.endsWith(' of ' + n), N);
    await h.click('#selectAll');
    const page = await count();
    h.check('the box in the head ticks the page', page > 0 && page < N, page);
    await within('all that match', 3, () => h.click({in: '#actionBar', text: 'Select all 3000 that match'}));
    h.equal('selects every one', await count(), N);
    h.equal('and is gone then', await h.count('#btnSelectMatching'), 0);
    h.check('the count says so', /3000/.test(await h.text('#selectedCount')), await h.text('#selectedCount'));
    await within('a dialog about all of them', 6, async () => { await h.click('#btnAddToGroup'); await h.modalOpen(); });
    await h.click('.modal-close');
    await h.modalClosed();
    await h.click('#selectAll');
    h.equal('unticking the page leaves the others', await count(), N - page);
    h.equal('a page that is not ticked offers nothing', await h.count('#btnSelectMatching'), 0);
    await h.click('#btnClearSelection');
    await h.fill('#agentSearch', '');
    h.check('back to all', (await shown()).endsWith(' of ' + all), await shown());
  });

  await h.test('groups', async () => {
    await within('the list', 6, async () => { await h.tab('groups'); await h.until(() => /site-39/.test(document.getElementById('groups-panel').innerText)); });
    h.check('with the size of each', /site-07\s+75/.test(await h.text('#groups-panel')), (await h.text('#groups-panel')).slice(0, 300));
  });

  await h.test('statistics', async () => {
    await within('the page', 10, async () => { await h.tab('stats'); await h.until(() => !document.querySelector('#stats-panel .spinner')); });
  });
};
