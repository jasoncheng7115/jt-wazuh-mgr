/*
 * The Rules tab. 4.x: hierarchy, all rules, decoders, CDB lists, log test, reload of the ruleset.
 * 5.x: the content of the indexer (integrations, decoders, rules, KVDBs) and its log test.
 * mock_ext/rules.py holds the data and answers POST /e2e/rules, with which a test scripts a refusal or a slow answer.
 */
const http = require('http');
const {wait} = require('../harness.js');

const ODD = `<b>x</b>'"&`;

module.exports = async function (h) {
  /** Scripts answers of the server: script({http: [...], api: [...]}); always starts from an empty script. */
  const script = (set, keep) => new Promise((done, failed) => {
    const body = JSON.stringify({clear: !keep, set: set || {}});
    const q = http.request(h.base + '/e2e/rules', {method: 'POST', headers: {'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(body)}}, r => {
      let s = '';
      r.on('data', d => { s += d; });
      r.on('end', () => { try { done(JSON.parse(s)); } catch (e) { failed(new Error('/e2e/rules: ' + s.slice(0, 200))); } });
    });
    q.on('error', failed);
    q.end(body);
  });
  const state = () => script({}, true);
  /** One test; it begins without answers scripted by the test before. */
  const step = (name, fn) => h.test(name, async () => { await script(); await fn(); });
  const has = (sel, re) => h.until((s, src, flags) => {
    const e = document.querySelector(s);
    return !!e && new RegExp(src, flags).test(e.innerText.replace(/\s+/g, ' '));
  }, sel, re.source, re.flags);
  const offline = async fn => {
    await h.page.setOfflineMode(true);
    try { await fn(); } finally { await h.page.setOfflineMode(false); }
  };
  /** Text of the nodes of a tree that can be seen: a folded branch has no height. */
  const shown = sel => h.eval(s => [...document.querySelectorAll(s)].filter(e => {
    for (let u = e.closest('ul'); u; u = u.parentElement.closest('ul')) if (!u.clientHeight) return false;
    return e.getClientRects().length > 0;
  }).map(e => e.innerText.replace(/\s+/g, ' ').trim()), sel);
  const noInjection = async (name, sel) => h.equal(name, await h.eval(s => document.querySelectorAll(s + ' b').length, sel), 0);
  const noSuccess = async name => h.equal(name + ': no success notice', await h.eval(() => [...document.querySelectorAll('.toast.success')].map(e => e.textContent.trim())), []);
  const closeWith = async (how, unsaved) => {
    if (how === 'x') await h.click('#modal .modal-close');
    else if (how === 'Escape') await h.press('Escape');
    else await h.click({in: '#modalFooter', text: how});
    if (unsaved) h.check(how + ' asks before the text is lost', /^Your changes are not saved\. Discard them\?$/.test(await h.confirm(true)));
    await h.modalClosed();
  };

  /* ================================ 4.x ================================ */

  async function four() {
    await hierarchyRules();
    await hierarchyDecoders();
    await allRules();
    await decoders();
    await lists();
    await entries();
    await listText();
    await logtest();
    await reload();
  }

  const mode = async name => {
    await h.click({in: '#rules-panel .rules-mode-toggle', text: name});
    await h.until(n => [...document.querySelectorAll('#rules-panel .rules-mode-toggle button.active')].some(b => b.textContent.includes(n)), name);
  };
  const tree = '#ruleTreeContainer';
  const node = id => ({sel: tree + ' .rule-node', text: id});
  const ids = () => h.eval(() => [...document.querySelectorAll('#ruleTreeContainer .rule-node > .rule-id')].map(e => e.textContent.trim()));
  const findRule = async (q, key) => {
    await h.fill('#ruleIdSearch', q);
    const from = h.mark();
    if (key) await h.press('Enter', '#ruleIdSearch');
    else await h.click({in: '#rules-panel .toolbar', text: 'Search'});
    return h.api(/GET \/api\/rules\/hierarchy/, from);
  };

  async function hierarchyRules() {
    await step('hierarchy: search by ID', async () => {
      const q = await findRule('5760');
      h.check('the ID is sent', q.path.endsWith('rule_id=5760'), q.path);
      await has('#ruleSearchStatus', /^Found \d+ related rules$/);
      const seen = await ids();
      h.check('parent and rule are shown', seen.includes('5700') && seen.includes('5760') && seen.includes('100010'), seen);
      h.check('the parent comes first', seen.indexOf('5700') < seen.indexOf('5760') && seen.indexOf('5760') < seen.indexOf('100010'), seen);
      h.equal('the rule itself is marked', await h.eval(() => [...document.querySelectorAll('#ruleTreeContainer .rule-node.highlight .rule-id')].map(e => e.textContent)), ['5760']);
      h.check('level and file are shown', /L5 .*sshd: authentication failed\./.test(await h.text(tree)), await h.text(tree));
    });

    await step('hierarchy: rule with several parents, by group and with odd text', async () => {
      await findRule('720000', true);
      await has(tree, /720000/);
      const seen = await ids();
      for (const id of ['720001', '720002', '720003', '720004', '720005', '720006', '740000', '740001']) h.check(id + ' hangs below 720000', seen.includes(id), seen);
      h.check('an overwritten rule has the text of the site', /Site text of an overwritten rule/.test(await h.text(tree)), '');
      h.check('special characters are shown as text', (await h.text(tree)).includes(`Odd ${ODD} text`), await h.text(tree));
      await noInjection('no HTML comes out of a description', tree);
      await findRule('720003');
      await has(tree, /720003/);
      const own = await ids();
      h.check('both parents of a rule with two if_sid', own.includes('720001') || own.includes('720002'), own);
      h.check('the top parent too', own.includes('720000'), own);
    });

    await step('hierarchy: content and copy', async () => {
      await findRule('5760');
      await has('#ruleSearchStatus', /Found/);
      const q = await h.clickApi(node('5760'), /GET \/api\/rules\/5760/);
      h.equal('content was read', q.status, 200);
      await has(tree + ' .rule-content.show', /<rule id="5760" level="5">/);
      await h.click({in: tree + ' .rule-content.show', text: 'Copy'});
      h.check('the XML is copied', /^\s*<rule id="5760"[\s\S]*<\/rule>\s*$/.test(await h.copied()), await h.copied());
      h.equal('the button says so', await h.text(tree + ' .rule-copy-btn'), 'Copied!');
      await h.eval(() => { window.__e2e.refuseClipboard = true; });
      await h.click(tree + ' .rule-copy-btn');
      await h.toast(/Failed to copy to clipboard/);
      await h.eval(() => { window.__e2e.refuseClipboard = false; });
      const from = h.mark();
      await h.click(node('5760'));
      h.equal('a second click closes it', await h.count(tree + ' .rule-content.show'), 0);
      await h.click(node('5760'));
      h.equal('a third click opens it again', await h.count(tree + ' .rule-content.show'), 1);
      h.equal('without reading it again', h.since(from, /\/api\/rules\//).length, 0);
    });

    await step('hierarchy: content of an overwritten rule and of one with the ID second', async () => {
      await findRule('720000');
      await has(tree, /720006/);
      await h.click(node('720006'));
      await has(tree + ' .rule-content.show', /overwrite="yes"/);
      h.check('the rule in force is shown', /Site text of an overwritten rule/.test(await h.text(tree + ' .rule-content.show')), await h.text(tree + ' .rule-content.show'));
      await h.click(node('720006'));
      const q = await h.clickApi(node('720005'), /GET \/api\/rules\/720005/);
      h.equal('a rule whose level stands first is found', q.status, 200);
      await has(tree + ' .rule-content.show', /The level stands before the ID/);
    });

    await step('hierarchy: content that cannot be read', async () => {
      await findRule('5760');
      await has('#ruleSearchStatus', /Found/);
      h.allowFailure(/\/api\/rules\/5700$/, 500, 'GET');
      await script({http: [{match: 'GET /api/rules/5700$', answer: {status: 500, json: {error: 'cannot read the rule ' + ODD}}}]});
      await h.click(node('5700'));
      await has(tree + ' .rule-content.show', /cannot read the rule/);
      h.check('the reason is text', (await h.text(tree + ' .rule-content.show')).includes(ODD), await h.text(tree + ' .rule-content.show'));
      await h.click(node('5700'));
      await h.click(node('5700'));
      await has(tree + ' .rule-content.show', /<rule id="5700"/);
      await h.click(node('5700'));
      await offline(async () => {
        await h.click(node('100010'));
        await has(tree + ' .rule-content.show', /Error loading rule|not reachable|Unavailable/i);
      });
    });

    await step('hierarchy: groups', async () => {
      await findRule('720004');
      await has(tree, /720004/);
      const seen = await h.text(tree);
      h.check('the group of if_group is a node', /demo_failed/.test(seen), seen);
      const group = {sel: tree + ' .rule-node.group', text: 'demo_failed'};
      const from = h.mark();
      h.allowFailure(/\/api\/rules\/720001$/, 500, 'GET');
      await script({http: [{match: 'GET /api/rules/720001$', answer: {status: 500, json: {error: 'member not readable'}}}]});
      await h.click(group);
      await has(tree + ' .rule-content.show', /member not readable/);
      h.check('its rules are read', h.since(from, /GET \/api\/rules\/720001$/).length === 1, h.since(from).map(r => r.path));
      await h.click(group);
      h.equal('closed again', await h.count(tree + ' .rule-content.show'), 0);
      await h.click(group);
      await has(tree + ' .rule-content.show', /Rule 720001 <rule id="720001"/);
    });

    await step('hierarchy: search by file name, fold and unfold', async () => {
      const q = await findRule('parents_rules');
      h.equal('found', q.status, 200);
      await has('#ruleSearchStatus', /^Found \d+ rules in 1 file$/);
      h.check('the file is the top node', (await ids())[0].includes('0510-parents_rules.xml'), await ids());
      const visible = async () => (await shown(tree + ' .rule-node')).length;
      const all = await visible();
      await h.click({in: '#rules-panel .toolbar', text: 'Collapse'});
      h.equal('collapsed to the file', await visible(), 1);
      await h.click(tree + ' .rule-node.group');
      const some = await visible();
      h.check('the file opens by a click', some > 1 && some < all, [some, all]);
      await h.click({in: '#rules-panel .toolbar', text: 'Expand'});
      h.equal('expanded', await visible(), all);
      await h.click(tree + ' li li .rule-expand');
      const less = await visible();
      h.check('the arrow folds one rule', less < all && less > 1, [less, all]);
      h.equal('and does not open its content', await h.count(tree + ' .rule-content.show'), 0);
      await h.click(tree + ' li li .rule-expand');
      h.equal('and unfolds it', await visible(), all);
      await h.click(node('720002'));
      await has(tree + ' .rule-content.show', /720002/);
      await h.click({in: '#rules-panel .toolbar', text: 'Collapse'});
      h.equal('collapse closes the content too', await h.count(tree + ' .rule-content.show'), 0);
      await h.click({in: '#rules-panel .toolbar', text: 'Expand'});
      h.equal('expand shows the content that was read', await h.count(tree + ' .rule-content.show'), 1);
      await findRule('_rules.xml');
      await has('#ruleSearchStatus', /rules in \d+ files/);
      await findRule('bulk_rules');
      await has('#ruleSearchStatus', /^Found 260 rules in 1 file/);
      h.equal('the tree of a long file is not cut off', await h.eval(() => {
        const last = [...document.querySelectorAll('#ruleTreeContainer .rule-node')].pop();
        last.scrollIntoView({block: 'center'});
        const box = last.getBoundingClientRect(), at = document.elementFromPoint(box.left + 8, box.top + box.height / 2);
        return !!at && last.contains(at);
      }), true);
    });

    await step('hierarchy: wrong and empty input', async () => {
      await h.fill('#ruleIdSearch', '  ');
      const from = h.mark();
      await h.click({in: '#rules-panel .toolbar', text: 'Search'});
      await h.toast(/Enter a rule ID, or part of a rule file name/);
      h.equal('nothing is sent', h.since(from, /rules\/hierarchy/).length, 0);
      h.allowFailure(/rule_id=999999$/, 404);
      await findRule('999999');
      await has(tree, /Rule 999999 not found/);
      h.equal('no old count stays', await h.text('#ruleSearchStatus'), '');
      h.allowFailure(/rule_id=no-such-file$/, 404);
      await findRule('no-such-file', true);
      await has(tree, /No rule file matches "no-such-file"/);
      h.allowFailure(/rule_id=%3Cb%3E/, 400);
      await findRule(ODD);
      await has(tree, /Enter a rule ID or part of a rule file name/);
      await noInjection('no HTML from the search', tree);
      await h.click({in: '#rules-panel .toolbar', text: 'Clear'});
      h.equal('Clear empties the field', await h.value('#ruleIdSearch'), '');
      h.check('and shows the hint', /Enter a Rule ID to view its hierarchy/.test(await h.text(tree)), await h.text(tree));
      await h.fill('#ruleIdSearch', '5760');
      await offline(async () => {
        await h.press('Enter', '#ruleIdSearch');
        await has(tree, /not reachable|Unavailable|Error/i);
      });
    });

    await step('hierarchy: a late answer does not replace a newer view', async () => {
      await script({http: [{match: 'GET /api/rules/hierarchy.rule_id=720000', delay: 1.2}]});
      const from = h.mark();
      await h.fill('#ruleIdSearch', '720000');
      await h.press('Enter', '#ruleIdSearch');
      await h.fill('#ruleIdSearch', '501');
      await h.press('Enter', '#ruleIdSearch');
      await h.api(/rule_id=501/, from);
      await has(tree, /501/);
      await h.api(/rule_id=720000/, from);
      await wait(150);
      h.check('the newer search stays', !(await ids()).includes('720000') && (await ids()).includes('501'), await ids());
      await script({http: [{match: 'GET /api/rules/hierarchy.rule_id=720000', delay: 1}]});
      const again = h.mark();
      await h.fill('#ruleIdSearch', '720000');
      await h.press('Enter', '#ruleIdSearch');
      await h.click({in: '#rules-panel .toolbar', text: 'Clear'});
      await h.api(/rule_id=720000/, again);
      await wait(150);
      h.equal('Clear is not undone by the answer', [await ids(), await h.text('#ruleSearchStatus')], [[], '']);
      await script({http: [{match: 'GET /api/rules/hierarchy.rule_id=720000', delay: 1}]});
      const third = h.mark();
      await h.fill('#ruleIdSearch', '720000');
      await h.press('Enter', '#ruleIdSearch');
      await h.click('#hierKind button[data-kind="decoders"]');
      await h.api(/rule_id=720000/, third);
      await wait(150);
      h.check('the decoders stay when a rule search ends late', (await ids()).includes('sshd') && !(await ids()).includes('720000'), await ids());
      await h.click('#hierKind button[data-kind="rules"]');
      await script();
    });
  }

  async function hierarchyDecoders() {
    const inTree = name => ({sel: tree + ' .rule-node', text: name});
    await step('decoder tree', async () => {
      const q = await h.clickApi('#hierKind button[data-kind="decoders"]', /GET \/api\/decoders\/hierarchy/);
      h.equal('read', q.status, 200);
      await has('#ruleSearchStatus', /^\d+ decoders · \d+ top-level decoders/);
      h.check('the help changes', await h.count('#hierHelpDecoders') === 1 && await h.count('#hierHelpRules') === 0, '');
      h.check('children start folded', !(await shown(tree + ' .rule-node')).some(t => t.includes('sshd-failed')), await shown(tree + ' .rule-node'));
      await h.click(tree + ' li.collapsed .rule-expand');
      await h.click({in: '#rules-panel .toolbar', text: 'Expand'});
      h.check('a child is shown', (await shown(tree + ' .rule-node')).some(t => t.includes('sshd-failed')), await shown(tree + ' .rule-node'));
      const c = await h.clickApi({sel: tree + ' .rule-node', text: "odd'name"}, /GET \/api\/decoders\?name=/);
      h.equal('its definition is read', c.status, 200);
      await has(tree + ' .rule-content.show', /etc\/decoders\/local_decoder\.xml/);
      h.check('the pattern is shown as text', (await h.text(tree + ' .rule-content.show')).includes(ODD), await h.text(tree + ' .rule-content.show'));
      const f = await h.clickApi({in: tree + ' .rule-content.show', text: 'View file'}, /GET \/api\/decoders\/file/);
      h.check('the file is asked for', f.path.endsWith('filename=local_decoder.xml'), f.path);
      await h.modalOpen(/^Decoder - local_decoder\.xml$/);
      await has('#modalBody', /<decoder/);
      await closeWith('Close');
      await h.click({sel: tree + ' .rule-node', text: "odd'name"});
      h.equal('a second click closes it', await h.count(tree + ' .rule-content.show'), 0);
    });

    await step('decoder tree: search', async () => {
      await h.fill('#ruleIdSearch', 'sshd');
      let from = h.mark();
      await h.press('Enter', '#ruleIdSearch');
      const q = await h.api(/GET \/api\/decoders\/hierarchy/, from);
      h.check('the words are sent', q.path.endsWith('q=sshd'), q.path);
      await has('#ruleSearchStatus', /^\d+ match(es)? · /);
      const marked = await shown(tree + ' .rule-node.highlight');
      h.check('matches are marked and unfolded', marked.length === Number((await h.text('#ruleSearchStatus')).split(' ')[0]) && marked.some(t => t.includes('sshd')), marked);
      await h.fill('#ruleIdSearch', ODD);
      from = h.mark();
      await h.click({in: '#rules-panel .toolbar', text: 'Search'});
      await h.api(/GET \/api\/decoders\/hierarchy/, from);
      await has(tree, /No decoders match\./);
      from = h.mark();
      await h.click({in: '#rules-panel .toolbar', text: 'Clear'});
      await h.api(/decoders\/hierarchy\?q=$/, from);
      await has('#ruleSearchStatus', /top-level decoders/);
      h.allowFailure(/decoders\/hierarchy\?q=broken/, 500);
      await script({http: [{match: 'GET /api/decoders/hierarchy.q=broken', answer: {status: 500, json: {error: 'no decoders ' + ODD}}}]});
      await h.fill('#ruleIdSearch', 'broken');
      await h.press('Enter', '#ruleIdSearch');
      await has(tree, /no decoders <b>x<\/b>/);
      h.allowFailure(/decoders\?name=sshd$/, 500);
      await h.click({in: '#rules-panel .toolbar', text: 'Clear'});
      await has('#ruleSearchStatus', /top-level decoders/);
      await script({http: [{match: 'GET /api/decoders.name=sshd', answer: {status: 500, json: {error: 'definition not readable'}}}]});
      await h.click(inTree('sshd'));
      await has(tree + ' .rule-content.show', /definition not readable/);
    });

    await step('decoder tree: a late answer does not replace a newer search', async () => {
      await script({http: [{match: 'GET /api/decoders/hierarchy.q=sshd', delay: 1.2}]});
      const from = h.mark();
      await h.fill('#ruleIdSearch', 'sshd');
      await h.press('Enter', '#ruleIdSearch');
      await h.fill('#ruleIdSearch', 'demo-old');
      await h.press('Enter', '#ruleIdSearch');
      await h.api(/q=demo-old/, from);
      await has(tree, /demo-old/);
      await h.api(/q=sshd/, from);
      await wait(150);
      h.equal('the newer search stays', await ids(), ['demo-old']);
      await script();
      await h.click('#hierKind button[data-kind="rules"]');
      h.check('back to rules', /Enter a Rule ID/.test(await h.text(tree)), await h.text(tree));
    });
  }

  async function allRules() {
    const body = '#rulesAllBody';
    const info = () => h.text('#rulesPaginationInfo');
    const total = async () => Number((/of (\d+)$/.exec(await info()) || [0, 0])[1]);
    const search = async text => {
      await h.fill('#rulesAllSearch', text);
      await h.until(() => {      // the search runs 0.3 s after the last key
        const want = getFilteredRulesAll().slice(0, 100).map(r => String(r.id)), got = [...document.querySelectorAll('#rulesAllBody tr')].map(r => r.cells.length > 1 ? r.cells[0].innerText.trim() : '').filter(Boolean);
        return rulesCurrentPage === 1 && want.join() === got.join();
      });
    };

    await step('all rules: list and paging', async () => {
      const from = h.mark();
      await mode('All Rules');
      await h.api(/GET \/api\/rules$/, from);
      await h.until(() => document.querySelectorAll('#rulesAllBody tr').length === 100);
      const n = await total();
      h.check('all rules are counted', n > 260 && await h.text('#rulesAllStatus') === `${n} / ${n} rules`, [n, await h.text('#rulesAllStatus')]);
      const pages = Math.ceil(n / 100);
      h.equal('pages', await h.text('#rulesTotalPages'), String(pages));
      const pager = text => ({in: '#rulesPagination', text});
      const at = async (name, page) => h.equal(name, [await h.value('#rulesPageInput'), await info()], [String(page), `${(page - 1) * 100 + 1}-${Math.min(page * 100, n)} of ${n}`]);
      await h.click(pager('Next ›'));
      await at('Next', 2);
      await h.click('#rulesPagination [title="Last"]');
      await at('Last', pages);
      await h.click(pager('Next ›'));
      await at('Next on the last page stays', pages);
      await h.click(pager('‹ Prev'));
      await at('Previous', pages - 1);
      await h.click('#rulesPagination [title="First"]');
      await at('First', 1);
      await h.click(pager('‹ Prev'));
      await at('Previous on the first page stays', 1);
      for (const [typed, page] of [['2', 2], ['0', 1], ['-3', 1], ['99999', pages], ['', 1], ['1.9', 1]]) {
        await h.fill('#rulesPageInput', typed);
        await at(`page "${typed}"`, page);
      }
      await h.fill('#rulesPageInput', 'e', {keys: true});
      await h.press('Tab');
      await at('page "e"', 1);
      await h.select('#rulesPageSizeSelect', '50');
      h.equal('50 on a page', [await info(), (await h.column(body, 0)).length], [`1-50 of ${n}`, 50]);
      for (const size of [200, 500]) {
        await h.select('#rulesPageSizeSelect', String(size));
        h.equal(size + ' on a page', await info(), `1-${Math.min(size, n)} of ${n}`);
      }
      await h.select('#rulesPageSizeSelect', '100');
    });

    await step('all rules: filters', async () => {
      await search('bulk rule number 007');
      h.equal('by description', await h.column(body, 0), ['710007']);
      await search('720006');
      h.equal('an overwritten rule stands once', await h.column(body, 0), ['720006']);
      await search(ODD);
      h.equal('special characters', await h.column(body, 0), ['740000']);
      h.check('are shown as text', (await h.column(body, 2))[0].includes(ODD), await h.column(body, 2));
      h.check('in the groups too', /odd<b>/.test((await h.column(body, 3))[0]), await h.column(body, 3));
      await noInjection('no HTML in the table', body);
      await search('nothing has this text');
      h.check('nothing found', /No rules match the current filters\./.test(await h.text(body)) && await info() === '0 rules', await info());
      await search('');
      await h.fill('#rulesPageInput', '3');
      await h.fill('#rulesLevelMin', '12');
      const levels = (await h.column(body, 1)).map(Number);
      h.check('minimum level', levels.length > 0 && levels.every(l => l >= 12), levels);
      h.equal('a filter starts at the first page', await h.value('#rulesPageInput'), '1');
      await h.fill('#rulesLevelMax', '12');
      h.check('maximum level', (await h.column(body, 1)).every(l => l === '12') && (await h.column(body, 0)).includes('740000'), await h.column(body, 1));
      await h.fill('#rulesLevelMin', '');
      await h.fill('#rulesLevelMax', '0');
      h.check('level 0 alone', (await h.column(body, 1)).length > 0 && (await h.column(body, 1)).every(l => l === '0'), await h.column(body, 1));
      await h.fill('#rulesLevelMin', '9');
      await h.fill('#rulesLevelMax', '3');
      h.equal('minimum above maximum', await info(), '0 rules');
      await h.fill('#rulesLevelMin', '');
      await h.fill('#rulesLevelMax', '');
      await h.select('#rulesTypeFilter', 'custom');
      h.check('custom only', (await h.column(body, 5)).length > 0 && (await h.column(body, 5)).every(t => t === 'Custom'), await h.column(body, 5));
      await h.select('#rulesFileFilter', 'site_odd_rules.xml');
      h.equal('one file', (await h.column(body, 0)).sort(), ['720006', '740000', '740001']);
      await h.select('#rulesTypeFilter', 'builtin');
      h.equal('custom file with built-in only', await info(), '0 rules');
      await h.select('#rulesFileFilter', '');
      h.check('built-in only', (await h.column(body, 5)).every(t => t === 'Built-in'), '');
      await h.select('#rulesTypeFilter', '');
      h.check('all again', await total() > 260, await info());
    });

    await step('all rules: sorting', async () => {
      const cols = {ID: 0, Level: 1, Description: 2, Groups: 3, File: 4};
      await h.fill('#rulesLevelMin', '9');
      for (const [name, n] of Object.entries(cols)) {
        const head = `#rulesAllTable th.sortable:nth-child(${n + 1})`;
        if (await h.eval(s => document.querySelector(s).classList.contains('asc'), head)) await h.click(head);
        const read = async () => (await h.column(body, n)).map(v => n < 2 ? Number(v) : v.toLowerCase());
        const sorted = (a, dir) => a.every((v, i) => !i || (n < 2 ? (v - a[i - 1]) * dir >= 0 : dir * (a[i - 1] <= v ? 1 : -1) > 0 || a[i - 1] === v));
        await h.click(head);
        const way = await h.eval(s => document.querySelector(s).classList.contains('asc') ? 1 : -1, head);
        if (n !== 3) h.check(`${name} one way`, sorted(await read(), way), (await read()).slice(0, 8));
        await h.click(head);
        h.equal(`${name} turns round`, await h.eval(s => document.querySelector(s).classList.contains('asc') ? 1 : -1, head), -way);
        if (n !== 3) h.check(`${name} the other way`, sorted(await read(), -way), (await read()).slice(0, 8));
      }
      await h.click('#rulesAllTable th.sortable:nth-child(1)');
      await h.fill('#rulesLevelMin', '');
    });

    await step('all rules: search in the rule text', async () => {
      const go = async (words, how) => {
        await h.fill('#rulesContentSearch', words);
        const from = h.mark();
        if (how) await h.press('Enter', '#rulesContentSearch');
        else await h.click({in: '#rules-panel .toolbar', text: 'Content'});
        return h.api(/GET \/api\/rules\/search/, from);
      };
      await h.select('#rulesContentMatch', 'all');
      await go('needle-in-the-body');
      await has('#rulesAllStatus', /^1 matched: needle-in-the-body$/);
      h.equal('found by its body', await h.column(body, 0), ['740000']);
      const text = (await h.column(body, 2))[0];
      h.check('the description reads like in the table', text.startsWith(`Odd ${ODD} text`), text);
      h.check('the place is shown', /needle-in-the-body/.test(text), text);
      await noInjection('no HTML in the result', body);
      const all = await go('needle-in-the-body 5700', true);
      h.check('all words', /match=all/.test(all.path), all.path);
      await has('#rulesAllBody', /No rules match the current filters/);
      await h.select('#rulesContentMatch', 'any');
      const any = await go('needle-in-the-body 5700', true);
      h.check('any word', /match=any/.test(any.path), any.path);
      await h.until(() => document.querySelectorAll('#rulesAllBody tr').length > 1);
      h.check('any finds both', (await h.column(body, 0)).includes('740000') && (await h.column(body, 0)).includes('5760'), await h.column(body, 0));
      await h.fill('#rulesContentSearch', '   ');
      const from = h.mark();
      await h.click({in: '#rules-panel .toolbar', text: 'Content'});
      await h.toast(/Enter one or more keywords/);
      h.equal('nothing is sent', h.since(from, /rules\/search/).length, 0);
      h.allowFailure(/rules\/search\?q=x{600}/, 400);
      await go('x'.repeat(600));
      await has(body, /Search query is too long/);
      await script({http: [{match: 'GET /api/rules/search.q=many', answer: {status: 200, json: {rules: [{id: '501', level: 3, description: 'one', file: 'a.xml', group: 'g', is_custom: false, snippet: 'many'}], keywords: ['many'], truncated: true, max_results: 1000}}}]});
      await go('many');
      await h.toast(/Too many matches, showing first 1000/);
      h.equal('the cut result is shown', await h.column(body, 0), ['501']);
      const r = await h.clickApi('#rulesAllControls [title="Refresh"]', /GET \/api\/rules$/);
      h.equal('Refresh brings all rules back', r.status, 200);
      await has('#rulesAllStatus', /^(\d+) \/ \1 rules$/);
    });

    await step('all rules: files that cannot be parsed', async () => {
      await has('#rulesParseWarn', /1 rule file could not be parsed/);
      for (const how of ['Close', 'x', 'Escape']) {
        await h.click('#rulesParseWarn a');
        await h.modalOpen(/^Rule Files That Could Not Be Parsed$/);
        h.check('the file is named', /0520-broken_rules\.xml/.test(await h.text('#modalBody')), await h.text('#modalBody'));
        await closeWith(how);
      }
    });

    await step('all rules: errors and late answers', async () => {
      h.allowFailure(/\/api\/rules$/, 500);
      await script({http: [{match: 'GET /api/rules$', answer: {status: 500, json: {error: 'rules not readable ' + ODD}}}]});
      await h.click('#rulesAllControls [title="Refresh"]');
      await has(body, /rules not readable <b>x<\/b>/);
      h.equal('the message fills the row', await h.eval(() => document.querySelector('#rulesAllBody td').colSpan), 7);
      h.check('the old count is gone', !/^\d+ \/ \d+ rules$/.test(await h.text('#rulesAllStatus')), await h.text('#rulesAllStatus'));
      await offline(async () => {
        await h.click('#rulesAllControls [title="Refresh"]');
        await has(body, /not reachable|Unavailable|Error/i);
        h.check('in words', !/BACKEND_UNAVAILABLE/.test(await h.text(body)), await h.text(body));
        await h.fill('#rulesContentSearch', 'sshd');
        await h.click({in: '#rules-panel .toolbar', text: 'Content'});
        await h.until(() => !document.querySelector('#rulesAllBody .spinner'));
        h.check('the search too', !/BACKEND_UNAVAILABLE/.test(await h.text(body)), await h.text(body));
      });
      await script({http: [{match: 'GET /api/rules/search.q=sshd', delay: 1.2}]});
      const from = h.mark();
      await h.click({in: '#rules-panel .toolbar', text: 'Content'});
      await h.click('#rulesAllControls [title="Refresh"]');
      await h.api(/GET \/api\/rules$/, from);
      await has('#rulesAllStatus', /^(\d+) \/ \1 rules$/);
      await h.api(/rules\/search\?q=sshd/, from);
      await wait(150);
      h.check('the refresh stays when an older search ends late', /^(\d+) \/ \1 rules$/.test(await h.text('#rulesAllStatus')), await h.text('#rulesAllStatus'));
      await script();
    });

    await step('all rules: jump to the hierarchy', async () => {
      await mode('Hierarchy');
      await h.click('#hierKind button[data-kind="decoders"]');
      await has(tree, /sshd/);
      await mode('All Rules');
      await search('5760');
      const q = await h.clickApi({in: body, text: '5760', sel: 'a'}, /\/hierarchy/);
      h.equal('the rule is searched among the rules', q.path, '/api/rules/hierarchy?rule_id=5760');
      await has(tree, /100010/);
      h.equal('the switch shows rules', await h.eval(() => document.querySelector('#hierKind button.active').dataset.kind), 'rules');
      h.equal('the ID stands in the field', await h.value('#ruleIdSearch'), '5760');
      await mode('All Rules');
      await h.clickApi({in: body, text: 'Details'}, /rules\/hierarchy\?rule_id=5760/);
      await has(tree, /100010/);
      await mode('All Rules');
      await search('');
    });
  }

  async function decoders() {
    const body = '#decodersBody';
    await step('decoders: list and search', async () => {
      let from = h.mark();
      await mode('Decoders');
      await h.api(/GET \/api\/decoders$/, from);
      await has('#decoderStatus', /^\d+ decoders$/);
      const names = await h.column(body, 0);
      h.check('names as text', names.includes("odd'name") && names.includes('sshd-failed'), names);
      h.equal('parent', (await h.column(body, 2))[names.indexOf('sshd-failed')], 'sshd');
      h.equal('type', (await h.column(body, 4))[names.indexOf("odd'name")], 'Custom');
      await h.fill('#decoderSearch', 'sudo');
      from = h.mark();
      await h.press('Enter', '#decoderSearch');
      const q = await h.api(/GET \/api\/decoders\?search=/, from);
      h.check('the word is sent', q.path.endsWith('search=sudo'), q.path);
      await h.until(() => [...document.querySelectorAll('#decodersBody tr')].every(r => /sudo/.test(r.textContent)));
      await h.fill('#decoderSearch', 'no such decoder ' + ODD);
      await h.click({in: '#rules-panel .toolbar', text: 'Search'});
      await has(body, /No decoders match\./);
      await h.click({in: '#rules-panel .toolbar', text: 'Clear'});
      await h.until(n => document.querySelectorAll('#decodersBody tr').length === n, names.length);
      h.equal('Clear empties the field', await h.value('#decoderSearch'), '');
    });

    await step('decoders: details', async () => {
      await h.click({in: body, sel: 'a', text: 'sshd-failed'});
      await h.modalOpen(/^Decoder - sshd-failed$/);
      h.check('definition', /Definition/.test(await h.text('#modalBody')) && /Parent sshd/.test(await h.text('#modalBody')), await h.text('#modalBody'));
      await h.click({in: '#modalBody', sel: 'a', text: 'sshd'});
      await h.modalOpen(/^Decoder - sshd$/);
      h.check('children', /Child decoders/.test(await h.text('#modalBody')) && /sshd-success/.test(await h.text('#modalBody')), await h.text('#modalBody'));
      await h.click({in: '#modalBody .kv-children', sel: 'a', text: "odd'name"});
      await h.modalOpen(/^Decoder - odd'name$/);
      h.check('the pattern as text', (await h.text('#modalBody')).includes(ODD), await h.text('#modalBody'));
      await noInjection('no HTML in the pattern', '#modalBody .dec-fields');
      for (const how of ['Close', 'x', 'Escape']) {
        await closeWith(how);
        await h.click({in: body, sel: 'tr button', text: 'Details'});
        await h.modalOpen(/^Decoder - /);
      }
      await closeWith('Close');
    });

    await step('decoders: file and hierarchy of a name with a quote', async () => {
      const open = async () => {
        await h.click({in: body, sel: 'a', text: "odd'name"});
        await h.modalOpen(/^Decoder - odd'name$/);
      };
      await open();
      const f = await h.clickApi({in: '#modalFooter', text: 'View file'}, /GET \/api\/decoders\/file/);
      h.check('the file is asked for', f.path.endsWith('filename=local_decoder.xml'), f.path);
      await has('#modalBody', /<decoder/);
      await closeWith('Close');
      h.allowFailure(/decoders\/file/, 400);
      await script({raw: [{match: 'GET /decoders/files/', answer: [false, 'Permission denied: ' + ODD]}]});
      await open();
      await h.click({in: '#modalFooter', text: 'View file'});
      await has('#modalBody', /Permission denied: <b>x<\/b>/);
      await closeWith('x');
      await open();
      await offline(async () => {
        await h.click({in: '#modalFooter', text: 'View file'});
        await h.until(() => !document.querySelector('#modalBody .spinner'));
        h.check('the loss of the server is said', /not reachable|Unavailable|Failed/i.test(await h.text('#modalBody')), await h.text('#modalBody'));
      });
      await closeWith('Escape');
      await script({http: [{match: 'GET /api/decoders/file', delay: 1}]});
      const from = h.mark();
      await open();
      await h.click({in: '#modalFooter', text: 'View file'});
      await h.modalOpen(/local_decoder\.xml$/);
      await closeWith('Escape');
      await h.click({in: body, sel: 'a', text: 'sshd-failed'});
      await h.api(/decoders\/file/, from);
      await wait(150);
      h.equal('a late file does not replace the dialog opened since', await h.text('#modalTitle'), 'Decoder - sshd-failed');
      await closeWith('Close');
      await script();
      await open();
      const t = await h.clickApi({in: '#modalFooter', text: 'Show hierarchy'}, /decoders\/hierarchy/);
      h.check('the name is searched', new URLSearchParams(t.path.split('?')[1]).get('q') === "odd'name", t.path);
      await has(tree, /odd'name/);
      h.equal('in the decoder tree', await h.eval(() => document.querySelector('#hierKind button.active').dataset.kind), 'decoders');
      await h.click('#hierKind button[data-kind="rules"]');
      await mode('Decoders');
    });

    await step('decoders: errors and late answers', async () => {
      h.allowFailure(/\/api\/decoders\?search=broken/, 400);
      await script({http: [{match: 'GET /api/decoders.search=broken', answer: {status: 400, json: {error: 'refused ' + ODD}}}]});
      await h.fill('#decoderSearch', 'broken');
      await h.press('Enter', '#decoderSearch');
      await has(body, /refused <b>x<\/b>/);
      h.equal('no old count', await h.text('#decoderStatus'), '');
      await offline(async () => {
        await h.press('Enter', '#decoderSearch');
        await h.until(() => !document.querySelector('#decodersBody .spinner'));
        h.check('the loss of the server is said', /not reachable|Unavailable|Failed/i.test(await h.text(body)), await h.text(body));
      });
      await script({http: [{match: 'GET /api/decoders.search=sudo', delay: 1.2}]});
      const from = h.mark();
      await h.fill('#decoderSearch', 'sudo');
      await h.press('Enter', '#decoderSearch');
      await h.fill('#decoderSearch', 'demo-old');
      await h.press('Enter', '#decoderSearch');
      await h.api(/search=demo-old/, from);
      await h.api(/search=sudo/, from);
      await wait(150);
      h.equal('the newer search stays', await h.column(body, 0), ['demo-old']);
      await script();
      await h.click({in: '#rules-panel .toolbar', text: 'Clear'});
      await has('#decoderStatus', /^\d+ decoders$/);
    });
  }

  const listRow = name => `#cdbBody td.cdb-count[data-list="${name}"]`;
  const openList = async name => {
    await h.click({in: '#cdbBody', sel: 'a', text: name});
    await h.modalOpen(/^CDB List - /);
    await h.until(() => !document.querySelector('#modalBody .spinner'));
  };
  /** A button in the row of a list. */
  const listButton = async (name, text) => {
    const n = (await h.column('#cdbBody', 0)).indexOf(name);
    if (n < 0) throw new Error('no list ' + name);
    return {in: `#cdbBody tr:nth-child(${n + 1})`, text};
  };

  async function lists() {
    await step('lists: table', async () => {
      const from = h.mark();
      await mode('CDB Lists');
      await h.api(/GET \/api\/lists$/, from);
      await has('#cdbStatus', /^\d+ lists$/);
      await h.api(/GET \/api\/lists\/counts/, from);
      await h.until(s => document.querySelector(s).textContent === '250', listRow('demo-paged'));
      h.equal('counts', [await h.text(listRow('demo-small')), await h.text(listRow('demo-empty')), await h.text(listRow('demo-remote'))], ['5', '0', '—']);
      const again = await h.clickApi('#rulesListsControls button[title="Refresh"]', /GET \/api\/lists$/);
      h.equal('Refresh', again.status, 200);
      await has('#cdbStatus', /^\d+ lists$/);
    });

    await step('lists: errors of the table', async () => {
      h.allowFailure(/\/api\/lists$/, 400);
      await script({http: [{match: 'GET /api/lists$', answer: {status: 400, json: {error: 'lists refused ' + ODD}}}]});
      await h.click('#rulesListsControls button[title="Refresh"]');
      await has('#cdbBody', /lists refused <b>x<\/b>/);
      h.equal('no old count', await h.text('#cdbStatus'), '');
      await offline(async () => {
        await h.click('#rulesListsControls button[title="Refresh"]');
        await h.until(() => !document.querySelector('#cdbBody .spinner'));
        h.check('the loss of the server is said', /not reachable|Unavailable|Failed/i.test(await h.text('#cdbBody')), await h.text('#cdbBody'));
      });
      await script({http: [{match: 'GET /api/lists$', answer: {status: 200, json: {lists: [{filename: `odd'"<b>x</b>`, relative_dirname: 'etc/lists', is_custom: true}]}}}]});
      await h.click('#rulesListsControls button[title="Refresh"]');
      await has('#cdbStatus', /^1 lists$/);
      h.equal('a strange name is text', (await h.column('#cdbBody', 0))[0], `odd'"<b>x</b>`);
      h.allowFailure(/lists\/entries\?filename=odd/, 400);
      const q = await h.clickApi({in: '#cdbBody', text: 'Edit'}, /lists\/entries/);
      h.equal('and is sent unchanged', new URLSearchParams(q.path.split('?')[1]).get('filename'), `odd'"<b>x</b>`);
      await has('#modalBody', /Invalid|not/i);
      await closeWith('Close');
      await h.click({in: '#cdbBody', text: 'Delete'});
      h.equal('the question shows it as text', await h.confirm(false), `Delete CDB list "odd'"<b>x</b>"?`);
      await script({http: [{match: 'GET /api/lists$', answer: {status: 200, json: {lists: []}}}]});
      await h.click('#rulesListsControls button[title="Refresh"]');
      await has('#cdbBody', /No CDB lists found\./);
      await script();
      await h.click('#rulesListsControls button[title="Refresh"]');
      await has('#cdbStatus', /^\d\d? lists$/);
      await h.until(s => !!document.querySelector(s), listRow('demo-small'));
    });
  }

  const rowsOf = async () => h.eval(() => [...document.querySelectorAll('#cvRows tbody tr:not(.cv-form)')].map(r => [...r.cells].slice(0, 2).map(c => c.innerText.trim())));
  const settled = () => h.until(() => !document.querySelector('#cvCount .spinner'));

  /** The parts of the entries dialog that 4.x lists and 5.x key-value databases share. */
  async function entriesPaging(api, size, last) {
    const pages = Math.ceil(size / 100);
    const at = async (name, page) => {
      await settled();
      await h.until(p => document.getElementById('cvPage').value === p, String(page)).catch(() => {});
      h.equal(name, [await h.value('#cvPage'), (await rowsOf()).length], [String(page), page < pages ? 100 : size - (pages - 1) * 100]);
    };
    const pager = text => ({in: '#cvPages', text});
    await at('opens on the first page', 1);
    h.check('First and Previous are off', await h.eval(() => [...document.querySelectorAll('#cvPages button')].slice(0, 2).every(b => b.disabled)), '');
    await h.click(pager('Next'));
    await at('Next', 2);
    await h.click(pager('Previous'));
    await at('Previous', 1);
    await h.click(pager('Last'));
    await at('Last', pages);
    h.check('Next and Last are off', await h.eval(() => [...document.querySelectorAll('#cvPages button')].slice(2).every(b => b.disabled)), '');
    h.equal('the last entry', (await rowsOf()).pop()[0], last);
    await h.click(pager('First'));
    await at('First', 1);
    for (const [typed, page] of [['2', 2], ['0', 1], ['-1', 1], ['999', pages], ['', 1]]) {
      const from = h.mark();
      await h.fill('#cvPage', typed);
      const q = await h.api(api, from);
      h.equal(`page "${typed}" is answered`, q.status, 200);
      await at(`page "${typed}"`, page);
    }
  }

  async function entries() {
    await step('list entries: paging and search', async () => {
      await openList('demo-paged');
      h.check('the count', /^250 entries$/.test(await h.text('#cvCount')), await h.text('#cvCount'));
      await entriesPaging(/GET \/api\/lists\/entries/, 250, 'host-249');
      const search = async (text, how) => {
        await h.fill('#cvQ', text);
        const from = h.mark();
        if (how) await h.press('Enter', '#cvQ'); else await h.click({in: '.cv-bar', text: 'Search'});
        const q = await h.api(/GET \/api\/lists\/entries/, from);
        await settled();
        return new URLSearchParams(q.path.split('?')[1]);
      };
      const q = await search('host-01', true);
      h.equal('what is sent', [q.get('filename'), q.get('q'), q.get('field'), q.get('offset')], ['demo-paged', 'host-01', 'both', '0']);
      h.equal('matches', [(await rowsOf()).length, await h.text('#cvCount')], [10, '10 matches · 250 entries']);
      let from = h.mark();
      await h.select('#cvField', 'value');
      await h.api(/field=value/, from);
      await settled();
      h.check('no such value', /No entries match\./.test(await h.text('#cvRows')), await h.text('#cvRows'));
      await h.select('#cvField', 'key');
      await settled();
      h.equal('key only', (await rowsOf()).length, 10);
      await search('  ' + ODD + '  ');
      h.check('a strange text finds nothing', /No entries match\./.test(await h.text('#cvRows')), '');
      await h.click({in: '.cv-bar', text: 'Clear'});
      await settled();
      h.equal('Clear', [await h.value('#cvQ'), (await rowsOf()).length], ['', 100]);
      from = h.mark();
      await h.select('#cvField', 'both');
      h.equal('the field alone asks nothing', h.since(from, /entries/).length, 0);
      await script({http: [{match: 'GET /api/lists/entries.*q=host-24', delay: 1}]});
      await h.fill('#cvQ', 'host-24');
      from = h.mark();
      await h.press('Enter', '#cvQ');
      await h.fill('#cvQ', 'host-007');
      await h.press('Enter', '#cvQ');
      await h.api(/q=host-007/, from);
      await settled();
      await wait(1200);
      h.equal('an older search does not come back', (await rowsOf()).map(r => r[0]), ['host-007']);
      await script();
      await closeWith('Close');
      await openList('demo-hashes');
      await h.fill('#cvQ', 'a');
      await h.press('Enter', '#cvQ');
      await settled();
      h.check('a large list says when there are more matches', /matches/.test(await h.text('#cvCount')), await h.text('#cvCount'));
      h.equal('and has no text editor', await h.count('#cvFoot button'), 0);
      await closeWith('Escape');
    });

    await step('list entries: add, change, delete', async () => {
      await openList('demo-small');
      h.equal('special entries are text', await rowsOf(), [['10.0.0.1', 'gateway'], ['10.0.0.2', 'printer'], ['2001:db8::1', 'ipv6 host'], ['space key', 'a value'], ['angle', ODD.replace('"', '')]]);
      await noInjection('no HTML in an entry', '#cvRows');
      const save = async (key, value, how) => {
        await h.fill('#cvKey', key);
        await h.fill('#cvValue', value);
        const from = h.mark();
        if (how) await h.press('Enter', how); else await h.click({in: '#cvRows', text: 'Save'});
        const q = await h.api(/POST \/api\/lists\/entry/, from);
        await settled();
        return q;
      };
      await h.click({in: '.cv-bar', text: 'Add entry'});
      h.equal('the cursor is in the key', await h.eval(() => document.activeElement.id), 'cvKey');
      await h.click({in: '#cvRows', text: 'Cancel'});
      h.equal('Cancel closes the form', await h.count('#cvKey'), 0);
      const texts = async () => (await state()).lists['demo-small'];
      const before = await texts();
      await h.click({in: '.cv-bar', text: 'Add entry'});
      h.allowFailure(/lists\/entry$/, 400, 'POST');
      await save('', 'x');
      await has('#cvNote .alert-error', /A key is required/);
      h.equal('the typed value stays', await h.value('#cvValue'), 'x');
      await save('a"b', 'x');
      await has('#cvNote .alert-error', /quotation mark/);
      await save('10.0.0.1', 'again');
      await has('#cvNote .alert-error', /already in the list/);
      h.equal('nothing was written', await texts(), before);
      const q = await save('fe80::1', "it's <i>new</i> & a:b", '#cvValue');
      h.check('what is sent', q.json.action === 'add' && q.json.key === 'fe80::1' && q.json.value === "it's <i>new</i> & a:b" && q.json.filename === 'demo-small', q.json);
      await has('#cvNote .alert-success', /Saved\. The ruleset must be reloaded/);
      h.check('the entry is shown as typed', (await rowsOf()).some(r => r[0] === 'fe80::1' && r[1] === "it's <i>new</i> & a:b"), await rowsOf());
      h.check('and quoted in the file', (await texts()).includes(`"fe80::1":"it's <i>new</i> & a:b"`), await texts());
      await h.until(s => document.querySelector(s).textContent === '6', listRow('demo-small'));
      const row = async key => `#cvRows tbody tr:nth-child(${(await rowsOf()).findIndex(r => r[0] === key) + 1})`;
      await h.click({in: await row('10.0.0.2'), text: 'Edit'});
      h.equal('the form holds the entry', [await h.value('#cvKey'), await h.value('#cvValue')], ['10.0.0.2', 'printer']);
      const e = await save('10.0.0.22', '', '#cvKey');
      h.check('an edit is sent with its line', e.json.action === 'edit' && e.json.line !== undefined && !!e.json.signature, e.json);
      h.check('an empty value is allowed', (await rowsOf()).some(r => r[0] === '10.0.0.22' && r[1] === ''), await rowsOf());
      await h.click({in: await row('angle'), text: 'Edit'});
      h.equal('special characters come back in the form', await h.value('#cvValue'), ODD.replace('"', ''));
      await h.click({in: '#cvRows', text: 'Cancel'});
      await h.click({in: await row('10.0.0.22'), text: 'Delete'});
      await has('#cvRows', /Delete this entry\?/);
      await h.click({in: '#cvRows', text: 'Cancel'});
      h.check('Cancel keeps it', (await rowsOf()).some(r => r[0] === '10.0.0.22') && !/Delete this entry/.test(await h.text('#cvRows')), '');
      const at = await row('10.0.0.22');
      await h.click({in: at, text: 'Delete'});
      const d = await h.clickApi({in: at, text: 'Delete'}, /POST \/api\/lists\/entry/);
      h.equal('delete is sent', d.json.action, 'delete');
      await settled();
      h.check('it is gone', !(await texts()).includes('10.0.0.22') && !(await rowsOf()).some(r => r[0] === '10.0.0.22'), await texts());
    });

    await step('list entries: changed by somebody else, refused, offline', async () => {
      h.allowFailure(/lists\/entry$/, 409, 'POST');
      const say = json => script({http: [{match: 'POST /api/lists/entry', answer: {status: json.changed ? 409 : 400, json}}]});
      await say({error: 'The list was changed meanwhile', changed: true});
      await h.click({in: '.cv-bar', text: 'Add entry'}, {timeout: 500}).catch(async () => { await openList('demo-small'); await h.click({in: '.cv-bar', text: 'Add entry'}); });
      await h.fill('#cvKey', 'typed-key');
      await h.fill('#cvValue', 'typed-value');
      const from = h.mark();
      await h.click({in: '#cvRows', text: 'Save'});
      await has('#cvNote .alert-error', /changed meanwhile/);
      await h.api(/GET \/api\/lists\/entries/, from);
      await settled();
      h.equal('the entry being added is not lost', [await h.value('#cvKey'), await h.value('#cvValue')], ['typed-key', 'typed-value']);
      await say({error: 'Permission denied: ' + ODD});
      await h.click({in: '#cvRows', text: 'Save'});
      await has('#cvNote .alert-error', /Permission denied: <b>x<\/b>/);
      await noSuccess('refused entry');
      await script();
      await offline(async () => {
        await h.click({in: '#cvRows', text: 'Save'});
        await h.until(() => /not reachable|Unavailable|failed/i.test(document.getElementById('cvNote').textContent));
        h.check('in words', !/BACKEND_UNAVAILABLE/.test(await h.text('#cvNote')), await h.text('#cvNote'));
      });
      await closeWith('Escape');
      h.allowFailure(/lists\/entries/, 400, 'GET');
      await script({http: [{match: 'GET /api/lists/entries', answer: {status: 400, json: {error: 'cannot read ' + ODD}}}]});
      await openList('demo-small');
      await has('#cvRows', /cannot read <b>x<\/b>/);
      await closeWith('x');
      await script();
      await openList('demo-empty');
      h.check('an empty list', /The list is empty\./.test(await h.text('#cvRows')), await h.text('#cvRows'));
      await closeWith('Close');
    });

    await step('list entries: reload from the note', async () => {
      await openList('demo-empty');
      await h.click({in: '.cv-bar', text: 'Add entry'});
      await h.fill('#cvKey', 'first');
      await h.click({in: '#cvRows', text: 'Save'});
      await has('#cvNote .alert-success', /Saved/);
      await h.click({in: '#cvNote', text: 'Reload Ruleset'});
      const from = h.mark();
      await h.confirm(true);
      await h.api(/POST \/api\/cluster\/reload-ruleset/, from, 20000);
      await h.modalOpen(/^Reload Ruleset$/);
      await closeWith('Close');
    });
  }

  async function listText() {
    await step('list as text: new list', async () => {
      await h.click({in: '#rules-panel .toolbar', text: 'New List'});
      await h.modalOpen(/^New CDB List$/);
      let from = h.mark();
      await h.click({in: '#modalFooter', text: 'Save'});
      await has('#cdbSaveResult', /A list name is required/);
      h.equal('nothing is sent', h.since(from, /PUT/).length, 0);
      h.allowFailure(/lists\/file$/, 400, 'PUT');
      await h.fill('#cdbName', '../' + ODD);
      await h.fill('#cdbContent', 'a:b');
      await h.click({in: '#modalFooter', text: 'Save'});
      await has('#cdbSaveResult', /Invalid|name/i);
      h.equal('the text stays', await h.value('#cdbContent'), 'a:b');
      for (const how of ['Cancel', 'x', 'Escape']) {
        if (how !== 'Cancel') await h.fill('#cdbContent', 'a:b');
        await h.click('#modal .modal-close');
        h.check('No: nothing is lost', /not saved/.test(await h.confirm(false)));
        h.equal('the text is still there', await h.value('#cdbContent'), 'a:b');
        await closeWith(how, true);
        await h.click({in: '#rules-panel .toolbar', text: 'New List'});
        await h.modalOpen(/^New CDB List$/);
        h.equal('it opens empty after ' + how, [await h.value('#cdbName'), await h.value('#cdbContent')], ['', '']);
      }
      await h.fill('#cdbName', 'site-new');
      await h.fill('#cdbContent', 'one:1\n"two:2":' + ODD.replace('"', '') + '\n');
      const q = await h.clickApi({in: '#modalFooter', text: 'Save'}, /PUT \/api\/lists\/file/);
      h.equal('what is sent', q.json.filename, 'site-new');
      await h.toast(/Saved site-new\. Reload the ruleset/);
      await h.modalClosed();
      await h.until(s => !!document.querySelector(s) && document.querySelector(s).textContent === '2', listRow('site-new'));
    });

    await step('list as text: a new list does not replace an existing one', async () => {
      const before = (await state()).lists['demo-small'];
      h.allowFailure(/lists\/file$/, 409, 'PUT');
      await h.click({in: '#rules-panel .toolbar', text: 'New List'});
      await h.modalOpen(/^New CDB List$/);
      await h.fill('#cdbName', 'demo-small');
      await h.fill('#cdbContent', 'gone:1\n');
      await h.click({in: '#modalFooter', text: 'Save'});
      await has('#cdbSaveResult', /already exists/);
      h.equal('the old content is kept', (await state()).lists['demo-small'], before);
      await closeWith('Cancel', true);
    });

    await step('list as text: edit, refusal, large, offline', async () => {
      await openList('site-new');
      const g = await h.clickApi({in: '#cvFoot', text: 'Edit as text'}, /GET \/api\/lists\/file/);
      h.equal('read', g.status, 200);
      await h.until(() => !!document.getElementById('cdbContent'));
      h.equal('the content as it is', await h.value('#cdbContent'), 'one:1\n"two:2":' + ODD.replace('"', '') + '\n');
      h.check('the name is fixed', await h.eval(() => document.getElementById('cdbName').readOnly), '');
      await h.fill('#cdbContent', 'one:1\nthree:3\n');
      await script({raw: [{match: 'PUT /lists/files/site-new', answer: [false, 'Wazuh refused ' + ODD]}]});
      await h.click({in: '#modalFooter', text: 'Save'});
      await has('#cdbSaveResult', /Wazuh refused <b>x<\/b>/);
      await noSuccess('refused list');
      await offline(async () => {
        await h.click({in: '#modalFooter', text: 'Save'});
        await h.until(() => /not reachable|Unavailable|Save failed/i.test(document.getElementById('cdbSaveResult').textContent));
      });
      h.equal('the text stays', await h.value('#cdbContent'), 'one:1\nthree:3\n');
      await script({http: [{match: 'PUT /api/lists/file', delay: 0.6}]});
      const from = h.mark();
      await h.click({in: '#modalFooter', text: 'Save'}, {clickCount: 2});
      h.check('nothing can be typed while it is saved', await h.eval(() => document.getElementById('cdbContent').readOnly));
      await h.api(/PUT/, from);
      await h.toast(/Saved site-new/);
      h.equal('a double click saves once', h.since(from, /PUT/).length, 1);
      await h.until(() => !document.getElementById('modal').classList.contains('show'));
      h.equal('saved', (await state()).lists['site-new'], 'one:1\nthree:3\n');
      await script();
      const q = await h.clickApi({in: '#cdbBody', sel: 'a', text: 'demo-remote'}, /lists\/entries/);
      h.equal('a list of another host', q.status, 200);
      await h.until(() => !!document.getElementById('cdbContent'));
      h.equal('opens as text', await h.value('#cdbContent'), 'only:elsewhere\n');
      await closeWith('Cancel');
      h.allowFailure(/lists\/file\?/, 400, 'GET');
      await openList('site-new');
      await script({raw: [{match: 'GET /lists/files/site-new', answer: [false, 'not today ' + ODD]}]});
      await h.click({in: '#cvFoot', text: 'Edit as text'});
      await has('#modalBody', /not today <b>x<\/b>/);
      await closeWith('Cancel');
      await script();
    });

    await step('list as text, saved by two people', async () => {
      h.allowFailure(/lists\/file/, 409, 'PUT');
      await openList('site-new');
      await h.click({in: '#cvFoot', text: 'Edit as text'});
      await h.until(() => !!document.getElementById('cdbContent'));
      const text = await h.value('#cdbContent');
      const put = t => h.eval(async x => (await fetch('/api/lists/file?filename=site-new', {method: 'PUT', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({filename: 'site-new', content: x})})).status, t);
      h.equal('the other person saves', await put(text + 'theirs:1\n'), 200);
      await h.fill('#cdbContent', text + 'mine:1\n');
      const again = () => h.until(() => /Replace their version with yours\?/.test(document.getElementById('modalBody').innerText));
      await h.click({in: '#modalFooter', text: 'Save'}); await again();
      await h.click({in: '#modalFooter', text: 'Cancel'});
      await has('#cdbSaveResult', /Nothing was saved/);
      h.check('No: their list stays, my text too', /theirs:1/.test((await state()).lists['site-new']) && /mine:1/.test(await h.value('#cdbContent')));
      await h.click({in: '#modalFooter', text: 'Save'}); await again();
      await h.click({in: '#modalFooter', text: 'Confirm'});
      await h.toast(/Saved site-new/);
      h.equal('Yes: my text is the list', (await state()).lists['site-new'], text + 'mine:1\n');
      h.equal('put back', await put(text), 200);
    });

    await step('lists: delete', async () => {
      await h.click(await listButton('site-new', 'Delete'));
      h.equal('it asks', await h.confirm(false), 'Delete CDB list "site-new"?');
      h.check('Cancel keeps it', 'site-new' in (await state()).lists, '');
      h.allowFailure(/lists\/file\?filename=site-new$/, 502, 'DELETE');
      for (const [name, answer, words] of [
        ['time-out', {error: 'timeout'}, /timeout/],
        ['refused by role', {title: 'Permission Denied', detail: 'Permission denied: lists:delete', error: 4000}, /Permission denied: lists:delete/],
      ]) {
        await script({api: [{match: 'DELETE /lists/files/', answer}]});
        await h.click(await listButton('site-new', 'Delete'));
        const from = h.mark();
        await h.confirm(true);
        await h.api(/DELETE/, from);
        await wait(100);
        const seen = await h.eval(() => [...document.querySelectorAll('.toast')].map(e => [e.className, e.textContent.trim()]));
        h.check(name + ' is an error', seen.some(t => /error/.test(t[0]) && words.test(t[1])) && !seen.some(t => /success/.test(t[0])), seen);
        await h.eval(() => document.querySelectorAll('.toast').forEach(e => e.remove()));
      }
      h.allowFailure(/lists\/file\?filename=site-new$/, 400, 'DELETE');
      await script({api: [{match: 'DELETE /lists/files/', answer: {data: {affected_items: [], failed_items: [{error: {code: 1906, message: 'File does not exist'}}]}, error: 1}}]});
      await h.click(await listButton('site-new', 'Delete'));
      await h.confirm(true);
      await h.toast(/File does not exist/);
      await script();
      await offline(async () => {
        await h.click(await listButton('site-new', 'Delete'));
        await h.confirm(true);
        await h.toast(/not reachable|Unavailable|Delete failed/i);
      });
      await h.click(await listButton('site-new', 'Delete'));
      const from = h.mark();
      await h.confirm(true);
      const q = await h.api(/DELETE/, from);
      h.equal('sent', q.path, '/api/lists/file?filename=site-new');
      await h.toast(/Deleted site-new/);
      await h.until(s => !document.querySelector(s) && !!document.querySelector('#cdbBody td.cdb-count'), listRow('site-new'));
    });
  }

  async function logtest() {
    const out = '#logtestResult';
    const run = async line => {
      if (line !== undefined) await h.fill('#logtestEvent', line);
      return h.clickApi({in: '#rulesLogtestView', text: 'Run Test'}, /POST \/api\/logtest/);
    };
    await step('log test: a line that matches', async () => {
      await mode('Log Test');
      const from = h.mark();
      await h.fill('#logtestEvent', '   ');
      await h.click({in: '#rulesLogtestView', text: 'Run Test'});
      await h.toast(/Paste a log line first/);
      h.equal('nothing is sent', h.since(from, /POST/).length, 0);
      await h.select('#logtestFormat', 'json');
      await h.fill('#logtestLocation', '/var/log/demo');
      const line = `Failed password for "alice" from 10.0.0.5 \\ ${ODD}`;
      const q = await run(line);
      h.equal('what is sent', [q.json.event, q.json.log_format, q.json.location, q.json.token], [line, 'json', '/var/log/demo', undefined]);
      await has(out, /Matched rule 5760/);
      h.check('rule, decoder and level', /sshd: authentication failed\./.test(await h.text(out)) && /Decoder sshd/.test(await h.text(out)), await h.text(out));
      h.equal('the session is shown', await h.text('#logtestStatus'), 'session e2etoken1');
      for (const format of await h.eval(() => [...document.getElementById('logtestFormat').options].map(o => o.value))) await h.select('#logtestFormat', format);
      await h.select('#logtestFormat', 'syslog');
      await h.fill('#logtestLocation', '   ');
      const again = await run('odd-user with-message');
      h.equal('the session is used again', again.json.token, 'e2etoken1');
      h.equal('an empty location becomes stdin', (await state()).seen.pop().location, 'stdin');
      h.check('fields and messages', /Extracted fields/.test(await h.text(out)) && (await h.text(out)).includes('<b>x</b>') && /WARNING: \(7003\)/.test(await h.text(out)), await h.text(out));
      await noInjection('no HTML in the result', out);
      await run('nothing-matches');
      await has(out, /No rule matched this log line\./);
    });

    await step('log test: refusal, offline, late answer, clear', async () => {
      h.allowFailure(/\/api\/logtest$/, 502, 'POST');
      await script({api: [{match: 'PUT /logtest', answer: {title: 'Permission Denied', detail: 'Permission denied: logtest:run ' + ODD, error: 4000}}]});
      await run('x');
      await has(out, /Wazuh API: .*Permission denied: logtest:run <b>x<\/b>/);
      await script({api: [{match: 'PUT /logtest', answer: {error: 'timeout'}}]});
      await run('x');
      await has(out, /timeout/);
      await offline(async () => {
        await h.click({in: '#rulesLogtestView', text: 'Run Test'});
        await h.until(() => !document.querySelector('#logtestResult .spinner'));
        h.check('the loss of the server is said', /not reachable|Unavailable|failed/i.test(await h.text(out)), await h.text(out));
      });
      await script({http: [{match: 'POST /api/logtest', body: 'first-line', delay: 1.2}]});
      const from = h.mark();
      await h.fill('#logtestEvent', 'first-line');
      await h.click({in: '#rulesLogtestView', text: 'Run Test'});
      await run('nothing-matches');
      await has(out, /No rule matched/);
      await h.until(() => true);
      const first = h.since(from, /POST \/api\/logtest$/)[0];
      for (let i = 0; i < 60 && !first.status; i++) await wait(50);
      await wait(150);
      h.check('the newer test stays', /No rule matched/.test(await h.text(out)), await h.text(out));
      await script({http: [{match: 'POST /api/logtest', delay: 0.8}]});
      const mark = h.mark();
      await h.fill('#logtestEvent', 'x');
      await h.click({in: '#rulesLogtestView', text: 'Run Test'});
      const del = await h.clickApi({in: '#rulesLogtestView', text: 'Clear'}, /DELETE \/api\/logtest\/session/);
      h.equal('the session is ended', del.path, '/api/logtest/session/e2etoken1');
      await h.api(/POST \/api\/logtest$/, mark);
      await wait(150);
      h.equal('Clear is not undone by a late answer', [await h.value('#logtestEvent'), await h.text(out), await h.text('#logtestStatus')], ['', '', '']);
      await script();
      const q = await run('Failed password');
      h.check('a new session begins', q.json.token === undefined, q.json);
      await has(out, /Matched rule/);
      await offline(async () => { await h.click({in: '#rulesLogtestView', text: 'Clear'}); });
      h.equal('Clear works without the server', await h.text(out), '');
      await run('Failed password');
      await has(out, /Matched rule/);
      const j = await h.clickApi({in: out, sel: 'a', text: '5760'}, /\/hierarchy/);
      h.equal('the rule opens in the hierarchy', j.path, '/api/rules/hierarchy?rule_id=5760');
      await has(tree, /100010/);
    });
  }

  async function reload() {
    const button = {in: '#rules-panel .toolbar', text: 'Reload Ruleset'};
    const go = async () => {
      await h.click(button);
      const from = h.mark();
      h.check('it asks', /^Reload the ruleset on every cluster node\?/.test(await h.confirm(true)), '');
      return h.api(/POST \/api\/cluster\/reload-ruleset/, from, 20000);
    };
    await step('reload the ruleset', async () => {
      const from = h.mark();
      await h.click(button);
      await h.confirm(false);
      h.equal('Cancel sends nothing', h.since(from, /POST/).length, 0);
      const q = await go();
      h.equal('done', q.status, 200);
      await h.modalOpen(/^Reload Ruleset$/);
      h.check('every node is listed', /reloaded/.test(await h.text('#modalBody table')), await h.text('#modalBody'));
      await closeWith('Close');
      await script({http: [{match: 'POST /api/cluster/reload-ruleset', answer: {status: 200, json: {scope: 'cluster', ok_count: 1, fail_count: 1, errors: ['node02: ' + ODD], warnings: [], message: 'Ruleset reloaded on 1 node(s), 1 failed', nodes: [{node: 'node01', ok: true, warnings: ['list ' + ODD + ' not loaded']}, {node: 'node02', ok: false, warnings: []}]}}}]});
      await go();
      await h.modalOpen(/^Reload Ruleset$/);
      const text = await h.text('#modalBody');
      h.check('a failed node is an error', await h.count('#modalBody .alert-error') === 1 && /node02 failed/.test(text), text);
      h.check('warnings are text', text.includes(`list ${ODD} not loaded`), text);
      await noInjection('no HTML in the result', '#modalBody');
      await closeWith('x');
    });

    await step('reload: errors of Wazuh', async () => {
      h.allowFailure(/cluster\/reload-ruleset$/, 502, 'POST');
      for (const [name, api, words] of [
        ['time-out of the reload', [{match: 'PUT /(cluster|manager)/analysisd/reload', answer: {error: 'timeout'}}], /timeout/],
        ['no permission', [{match: 'PUT /(cluster|manager)/analysisd/reload', answer: {title: 'Permission Denied', detail: 'Permission denied: cluster:restart', error: 4000}}], /Permission denied: cluster:restart/],
        ['the cluster status cannot be read', [{match: 'GET /cluster/status', answer: {error: 'no status'}}], /no status/],
      ]) {
        await script({api});
        const q = await go();
        h.equal(name + ' is no success', q.status, 502);
        await h.toast(words);
        h.equal(name + ' opens no result', await h.count('#modal.show'), 0);
      }
      await script();
      await offline(async () => {
        await h.click(button);
        await h.confirm(true);
        await h.toast(/not reachable|Unavailable|Reload failed/i);
      });
    });
  }

  /* ================================ 5.x ================================ */

  async function five() {
    await connect5();
    await browse5();
    await tree5();
    await kvdb5();
    await logtest5();
  }

  const view = '#rules5View';
  const table = view + ' .r5-table tbody';
  const browse = /POST \/api\/rules5\/browse/;
  const count5 = () => h.text(view + ' .r5-count');
  const kind5 = async name => {
    const from = h.mark();
    await h.click({in: view + ' .rules-mode-toggle', text: name});
    const q = await h.api(/POST \/api\/rules5\//, from);
    await h.until(n => [...document.querySelectorAll('#rules5View .rules-mode-toggle button.active')].some(b => b.textContent === n), name);
    await wait(50);
    return q;
  };
  const search5 = async (text, key) => {
    await h.fill('#r5Q', text);
    const from = h.mark();
    if (key) await h.press('Enter', '#r5Q'); else await h.click({in: view + ' .r5-bar', text: 'Search'});
    const q = await h.api(/POST \/api\/rules5\//, from);
    await wait(50);
    return q;
  };

  async function connect5() {
    const button = {in: view + ' .p5-conn', text: 'Connect'};
    await step('5.x: connect to the indexer', async () => {
      await h.until(() => !!document.getElementById('r5Url'));
      h.equal('the 4.x modes are hidden', await h.count('#rulesModeHierarchy'), 0);
      h.equal('nothing is listed yet', await h.count(view + ' .r5-bar'), 0);
      h.equal('the usual administrator is filled in', await h.value('#r5User'), 'admin');
      const from = h.mark();
      await h.click(button);
      await h.toast(/Enter the user name and password of an indexer administrator/);
      await h.fill('#r5Pass', 'secret "&<b>');
      await h.fill('#r5User', '');
      await h.click(button);
      await h.toast(/Enter the user name and password/);
      h.equal('nothing is sent', h.since(from, /rules5/).length, 0);
      await h.fill('#r5User', 'jt-admin');
      await h.fill('#r5Url', 'https://192.0.2.9:9200');
      await h.tick('#r5Verify', false);
      const form = async () => [await h.value('#r5Url'), await h.value('#r5User'), await h.value('#r5Pass'), await h.eval(() => document.getElementById('r5Verify').checked)];
      const typed = ['https://192.0.2.9:9200', 'jt-admin', 'secret "&<b>', false];
      await h.tab('agents');
      await h.tab('rules');
      h.equal('typed values survive a change of the tab', await form(), typed);
      h.allowFailure(/rules5\/browse/, 400, 'POST');
      await script({indexer: [{match: '_search', answer: {error: 'The indexer refused the login ' + ODD}}]});
      const q = await h.clickApi(button, browse);
      h.equal('what is sent', [q.json.url, q.json.username, q.json.password, q.json.verify_tls, q.json.kind, q.json.space, q.json.offset], [typed[0], typed[1], typed[2], false, 'rules', 'custom', 0]);
      h.check('the reason is shown as text', (await h.toast(/The indexer refused the login/)).includes(ODD), '');
      h.equal('the typed values stay after a refusal', await form(), typed);
      h.equal('and it is not connected', await h.count(view + ' .r5-bar'), 0);
      h.allowFailure(/rules5\/browse/, 502, 'POST');
      await script({indexer: [{match: '_search', answer: {network: true}}]});
      await h.click(button);
      await h.toast(/Could not reach the indexer/);
      h.equal('and after a lost connection', await form(), typed);
      await script();
      await offline(async () => {
        await h.click(button);
        await h.toast(/not reachable|Unavailable|Failed/i);
      });
      h.equal('and without the server', await form(), typed);
      await h.fill('#r5Url', 'https://192.0.2.10:9200');
      await h.tick('#r5Verify', true);
      const ok = await h.clickApi(button, browse);
      h.equal('connected', [ok.status, ok.json.url, ok.json.verify_tls], [200, 'https://192.0.2.10:9200', true]);
      await has('#r5ConnState', /^Connected$/);
      const re = await h.clickApi({in: view + ' .p5-conn', text: 'Reconnect'}, browse);
      h.equal('Reconnect', re.status, 200);
      await has(view + ' .r5-count', /items/);
    });
  }

  async function browse5() {
    const rows = () => h.eval(() => document.querySelectorAll('#rules5View .r5-table tbody tr').length);
    await step('5.x: rules, paging and search', async () => {
      const n = Number(/^(\d+) items/.exec(await count5())[1]);
      h.check('the first hundred', new RegExp(`^${n} items · showing 1-100 `).test(await count5()) && await rows() === 100, await count5());
      const next = {in: view + ' .r5-count', text: 'Next'};
      const previous = {in: view + ' .r5-count', text: 'Previous'};
      const q = await h.clickApi(next, browse);
      h.equal('the next page is asked for', q.json.offset, 100);
      await has(view + ' .r5-count', /showing 101-200/);
      await h.clickApi(next, browse);
      await has(view + ' .r5-count', new RegExp(`showing 201-${n}`));
      h.equal('no Next on the last page', /Next/.test(await count5()), false);
      await h.clickApi(previous, browse);
      await has(view + ' .r5-count', /showing 101-200/);
      const s = await search5(' ' + ODD + ' ', true);
      h.equal('a search starts at the first page', [s.json.offset, s.json.q], [0, ODD]);
      await has(view + ' .r5-count', /^1 items/);
      h.check('title as text', (await h.column(table, 0))[0].includes(ODD), await h.column(table, 0));
      await noInjection('no HTML in the table', table);
      await h.click({in: table, text: 'View'});
      await h.modalOpen(/Demo <b>x<\/b>/);
      await h.until(() => /name:/.test(document.getElementById('modalBody').innerText));
      h.check('the content is shown', (await h.text('#modalBody')).includes(ODD), await h.text('#modalBody'));
      for (const how of ['Close', 'x', 'Escape']) {
        await closeWith(how);
        if (how !== 'Escape') { await h.click({in: table, text: 'View'}); await h.modalOpen(/Demo/); }
      }
      await search5('no such item');
      await has(table, /Nothing here\./);
      await search5('');
      await has(view + ' .r5-count', new RegExp(`^${n} items`));
      h.check('a disabled rule is marked', await h.count(table + ' tr.r5-off') === 1, await h.count(table + ' tr.r5-off'));
    });

    await step('5.x: spaces and kinds', async () => {
      let from = h.mark();
      await h.select('#r5Space', 'draft');
      h.equal('the space is sent', (await h.api(browse, from)).json.space, 'draft');
      await has(table, /Nothing here\./);
      from = h.mark();
      await h.select('#r5Space', 'standard');
      await h.api(browse, from);
      await has(view + ' .r5-count', /^2 items/);
      from = h.mark();
      await h.select('#r5Space', 'test');
      await h.api(browse, from);
      await h.select('#r5Space', 'custom');
      await has(view + ' .r5-count', /showing/);
      const i = await kind5('Integrations');
      h.equal('kind', i.json.kind, 'integrations');
      await has(table, /demo-app/);
      h.check('a disabled integration is marked', await h.count(table + ' tr.r5-off') === 1, '');
      await h.click({in: table, text: 'View'});
      await h.modalOpen(/./);
      await closeWith('Close');
      const d = await kind5('Decoders');
      h.equal('kind', d.json.kind, 'decoders');
      await has(table, /decoder\/demo-off\/0/);
      await kind5('Rules');
      await has(view + ' .r5-count', /showing/);
    });

    await step('5.x: errors and late answers', async () => {
      await script({indexer: [{match: '_search', answer: {error: 'no such index'}}]});
      await search5('demo');
      await h.toast(/no such index/);
      h.equal('the connection stays', await h.count(view + ' .r5-bar'), 2 - (await h.count('#r5LtEvent') ? 0 : 1));
      h.equal('no old rows below another search', await h.count(table + ' tr'), 0);
      await script();
      await search5('');
      await has(view + ' .r5-count', /showing/);
      await script({http: [{match: 'POST /api/rules5/browse', body: '"space": ?"standard"', delay: 1.2}]});
      const from = h.mark();
      await h.select('#r5Space', 'standard');
      await h.select('#r5Space', 'draft');
      await has(table, /Nothing here\./);
      const first = h.since(from, browse)[0];
      for (let i = 0; i < 80 && !first.status; i++) await wait(50);
      await wait(150);
      h.check('an older space does not come back', /Nothing here\./.test(await h.text(table)) && await h.value('#r5Space') === 'draft', await h.text(table));
      await h.select('#r5Space', 'custom');
      await has(view + ' .r5-count', /showing/);
      await script({http: [{match: 'POST /api/rules5/browse', body: '"kind": ?"integrations"', delay: 1}]});
      const mark = h.mark();
      await h.click({in: view + ' .rules-mode-toggle', text: 'Integrations'});
      await h.tab('agents');
      await h.tab('rules');
      await h.api(browse, mark);
      await has(table, /demo-app/);
      h.check('a redraw meanwhile does no harm', (await h.column(table, 0)).includes('demo-app'), await h.column(table, 0));
      await kind5('Rules');
      await script();
    });
  }

  async function tree5() {
    await step('5.x: decoder tree', async () => {
      await kind5('Decoders');
      const from = h.mark();
      await h.click({in: view + ' .rules-mode-toggle', text: 'Hierarchy'});
      const q = await h.api(/POST \/api\/rules5\/decoders/, from);
      h.equal('read', q.status, 200);
      await has(view + ' .r5-count', /decoders · \d+ top-level/);
      const visible = async () => (await shown(view + ' .r5-tree .rule-node')).length;
      await h.click({in: view + ' .r5-count', text: 'Expand'});
      const all = await visible();
      await h.click({in: view + ' .r5-count', text: 'Collapse'});
      h.check('Collapse leaves the top', await visible() < all, [await visible(), all]);
      await h.click({in: view + ' .r5-count', text: 'Expand'});
      h.equal('Expand', await visible(), all);
      const arrow = view + ' .r5-tree .rule-expand';
      await h.click(arrow);
      h.check('the arrow folds one branch', await visible() < all, [await visible(), all]);
      await h.click(arrow);
      h.equal('and opens it again', await visible(), all);
      h.allowFailure(/rules5\/item/, 400, 'POST');
      await script({indexer: [{match: '_search', answer: {error: 'item not readable ' + ODD}}]});
      const node5 = {sel: view + ' .r5-tree .rule-node', text: 'decoder/demo-off/0'};
      const c = await h.clickApi(node5, /POST \/api\/rules5\/item/);
      h.equal('its content is asked for', c.status, 400);
      await has(view + ' .r5-tree .rule-content.show', /item not readable <b>x<\/b>/);
      await script();
      await h.click(node5);
      await h.click(node5);
      await has(view + ' .r5-tree .rule-content.show', /name: decoder\/demo-off\/0/);
      h.check('content as text', (await h.text(view + ' .r5-tree .rule-content.show')).includes(ODD), await h.text(view + ' .r5-tree .rule-content.show'));
      await search5('demo-off', true);
      await has(view + ' .r5-count', /1 match/);
      await search5('no such decoder');
      await has(view + ' .r5-tree', /No decoders match\./);
      await search5('');
      const back = h.mark();
      await h.click({in: view + ' .rules-mode-toggle', text: 'List'});
      await h.api(browse, back);
      await has(table, /decoder\/demo-off\/0/);
    });
  }

  async function kvdb5() {
    const openDb = async name => {
      const n = (await h.column(table, 0)).indexOf(name);
      await h.click({in: `${table} tr:nth-child(${n + 1})`, text: 'View'});
      await h.modalOpen(/./);
      await settled();
    };
    await step('5.x: key-value databases', async () => {
      await kind5('KVDBs');
      await has(table, /demo-addresses/);
      await openDb('demo-addresses');
      h.equal('read only', [await h.count({in: '.cv-bar', text: 'Add entry'}).catch(() => 0), await h.count('#cvFoot button')], [0, 0]);
      h.check('all entries are counted', /1,?500 entries/.test(await h.text('#cvCount')), await h.text('#cvCount'));
      await h.click({in: '#cvPages', text: 'Next'});
      await settled();
      h.equal('Next', await h.value('#cvPage'), '2');
      await h.click({in: '#cvPages', text: 'Last'});
      await settled();
      h.equal('Last', await h.value('#cvPage'), '15');
      await h.click({in: '#cvPages', text: 'Previous'});
      await settled();
      await h.click({in: '#cvPages', text: 'First'});
      await settled();
      for (const [typed, page] of [['3', '3'], ['0', '1'], ['-1', '1'], ['99', '15'], ['', '1']]) {
        await h.fill('#cvPage', typed);
        await settled();
        await h.until(p => document.getElementById('cvPage').value === p, page).catch(() => {});
        h.equal(`page "${typed}"`, await h.value('#cvPage'), page);
      }
      await h.fill('#cvQ', 'source-3');
      await h.press('Enter', '#cvQ');
      await settled();
      h.check('search in values', (await rowsOf()).length > 0 && (await rowsOf()).every(r => r[1] === 'source-3'), (await rowsOf()).slice(0, 3));
      await h.select('#cvField', 'key');
      await settled();
      h.check('key only', /No entries match\./.test(await h.text('#cvRows')), await h.text('#cvRows'));
      await h.select('#cvField', 'value');
      await settled();
      await h.click({in: '.cv-bar', text: 'Clear'});
      await settled();
      h.equal('Clear', (await rowsOf()).length, 100);
      await h.fill('#cvQ', '198.51');
      await h.select('#cvField', 'both');
      await h.click({in: '.cv-bar', text: 'Search'});
      await settled();
      await closeWith('Close');
      await openDb('demo-small5');
      h.check('special entries are text', (await h.text('#cvRows')).includes('colon:key') && (await h.text('#cvRows')).includes('<b>x</b>'), await h.text('#cvRows'));
      await noInjection('no HTML in an entry', '#cvRows');
      await closeWith('x');
      h.allowFailure(/rules5\/entries/, 400, 'POST');
      await script({indexer: [{match: '_search', answer: {error: 'refused ' + ODD}}]});
      await openDb('demo-small5');
      await has('#modalBody', /refused <b>x<\/b>/);
      await closeWith('Escape');
      await script();
      await kind5('Rules');
    });
  }

  async function logtest5() {
    const button = {in: view + ' .r5-bar', text: 'Log Test'};
    const test = {in: view + ' .r5-lt', text: 'Test'};
    const out = '#r5LtOut';
    const run = async line => {
      if (line !== undefined) await h.fill('#r5LtEvent', line);
      return h.clickApi(test, /POST \/api\/rules5\/logtest/);
    };
    await step('5.x log test', async () => {
      await h.click(button);
      const from = h.mark();
      await h.click(test);
      await h.toast(/Enter one log line/);
      h.equal('nothing is sent', h.since(from, /logtest/).length, 0);
      h.equal('default location', await h.value('#r5LtLoc'), '/var/log/syslog');
      await h.fill('#r5LtLoc', '/var/log/demo');
      await h.select('#r5LtSpace', 'test');
      const line = `a line ${ODD} odd-user`;
      const q = await run(line);
      h.equal('what is sent', [q.json.event, q.json.location, q.json.space], [line, '/var/log/demo', 'test']);
      await has(out, /Decoded by demo-app · Rules matched 1/);
      h.check('rule and fields are text', (await h.text(out)).includes(`Demo ${ODD} rule`) && (await h.text(out + ' .kv-table')).includes(ODD), await h.text(out));
      await noInjection('no HTML in the match', out + ' .r5-match b');
      await noInjection('no HTML in the fields', out + ' .kv-table');
      await run('no-rule');
      await has(out, /Rules matched 0/);
      await run('nobody-knows');
      await has(out, /No decoder took the line\./);
      for (const s of ['standard', 'draft', 'custom']) await h.select('#r5LtSpace', s);
    });

    await step('5.x log test: what is typed stays, errors', async () => {
      await h.fill('#r5LtEvent', 'typed and not tested');
      await h.fill('#r5LtLoc', '/var/log/other');
      await h.select('#r5LtSpace', 'draft');
      await search5('demo');
      const form = async () => [await h.value('#r5LtEvent'), await h.value('#r5LtLoc'), await h.value('#r5LtSpace')];
      h.equal('after a search', await form(), ['typed and not tested', '/var/log/other', 'draft']);
      await h.tab('agents');
      await h.tab('rules');
      h.equal('after a change of the tab', await form(), ['typed and not tested', '/var/log/other', 'draft']);
      await h.fill('#r5Q', 'half a sea');
      await h.tab('agents');
      await h.tab('rules');
      h.equal('the search text too', await h.value('#r5Q'), 'half a sea');
      await search5('');
      h.allowFailure(/rules5\/logtest/, 400, 'POST');
      await script({indexer: [{match: 'logtest', answer: {error: 'the engine refused ' + ODD}}]});
      await run('x');
      await has(out, /the engine refused <b>x<\/b>/);
      await search5('demo');
      h.check('an older result does not come back', !/Decoded by/.test(await h.text(out)), await h.text(out));
      await search5('');
      await script();
      await offline(async () => {
        await h.click(test);
        await h.until(() => !document.querySelector('#r5LtOut .spinner'));
        h.check('the loss of the server is said', /not reachable|Unavailable|Failed/i.test(await h.text(out)), await h.text(out));
      });
      await script({http: [{match: 'POST /api/rules5/logtest', body: 'slow-line', delay: 1}]});
      const from = h.mark();
      await h.fill('#r5LtEvent', 'slow-line');
      await h.click(test);
      await search5('demo');
      await h.api(/rules5\/logtest/, from);
      await has(out, /Decoded by demo-app/);
      h.check('a result arrives although the list was searched meanwhile', true, '');
      await search5('');
      await h.click(button);
      h.equal('the button closes it', await h.count('#r5LtEvent'), 0);
      await h.click(button);
      h.equal('and opens it', await h.count('#r5LtEvent'), 1);
      await h.click(button);
      await script();
    });
  }

  /* ============================== languages ============================= */

  async function languages() {
    for (const code of ['zh-TW', 'ja', 'en']) {
      await step('language ' + code, async () => {
        h.take();
        const before = h.pageErrors.length;
        await h.click('#langToggle');
        await h.click(`.jtwz-lang-menu button[lang="${code}"]`);
        await h.until(c => localStorage.getItem('jtwz_lang') === c && document.readyState === 'complete', code);
        // the page is loaded again on #rules: the right view must appear without another click on the tab
        await h.until(five => document.querySelector('.tab.active').dataset.tab === 'rules' && serverInfo
          && document.getElementById('rules5View').getClientRects().length === (five ? 1 : 0)
          && document.getElementById('ruleIdSearch').getClientRects().length === (five ? 0 : 1), h.major === 5);
        if (h.major === 5) {
          await h.until(() => !!document.getElementById('r5Pass'));
          await h.fill('#r5Pass', 'secret');
          await h.clickApi(view + ' .p5-conn button', browse);
          await h.until(() => !!document.querySelector('#rules5View .r5-table'));
          await h.clickApi(view + ' .r5-bar [onclick*="kvdbs"]', browse);
          await h.until(() => /demo-addresses/.test(document.querySelector('#rules5View .r5-table').textContent));
          await h.click(table + ' tr:last-child button');
          await settled();
          h.check('entries', (await rowsOf()).length > 0, '');
          await h.click('#modalFooter button[onclick="closeModal()"]');
          await h.modalClosed();
          await h.click(view + ' [onclick="r5ShowLogtest()"]');
          await h.fill('#r5LtEvent', 'a line');
          await h.clickApi(view + ' .r5-lt button', /rules5\/logtest/);
          await has('#r5LtOut', /demo-app/);
        } else {
          await h.fill('#ruleIdSearch', '5760');
          await h.press('Enter', '#ruleIdSearch');
          await has(tree, /100010/);
          await h.click('#rulesModeAll');
          await h.until(() => document.querySelectorAll('#rulesAllBody tr').length > 50);
          await h.click('#rulesModeDecoders');
          await has('#decodersBody', /sshd/);
          await h.click('#rulesModeLists');
          await has('#cdbBody', /demo-small/);
          await openListAny('demo-small');
          h.check('entries', (await rowsOf()).length > 0, '');
          await h.click('#modalFooter button[onclick="closeModal()"]');
          await h.modalClosed();
          await h.click('#rulesModeLogtest');
          await h.fill('#logtestEvent', 'Failed password');
          await h.clickApi('#rulesLogtestView .btn-primary', /POST \/api\/logtest/);
          await has('#logtestResult', /5760/);
        }
        h.equal('no script error', h.pageErrors.slice(before), []);
      });
    }
  }

  async function openListAny(name) {
    await h.click({in: '#cdbBody', sel: 'a', text: name});
    await h.until(() => document.getElementById('modal').classList.contains('show') && !document.querySelector('#modalBody .spinner'));
  }

  await script();
  await h.login();
  await h.tab('rules');
  if (h.major === 5) await five(); else await four();
  await languages();
};
