/* SPDX-License-Identifier: Apache-2.0 */
// Pure logic of the owner dashboard shell and Settings modal, run under node:vm without a DOM.
'use strict';
const assert = require('node:assert/strict'), fs = require('node:fs'), vm = require('node:vm');
const noop = () => {};
const sandbox = {console, Intl, Date, URLSearchParams, setTimeout, clearTimeout, performance,
  location: {hash: '', search: ''}, addEventListener: noop,
  document: {addEventListener: noop, documentElement: {dataset: {}}},
  localStorage: {getItem: () => null, setItem: noop}};
sandbox.window = sandbox;
vm.createContext(sandbox);
for (const f of ['core.js', 'store.js', 'strings.js', 'shell.js', 'settings.js'])
  vm.runInContext(fs.readFileSync('plugins/dashboard-starter/' + f, 'utf8'), sandbox, {filename: f});
const BM = sandbox.BM, S = BM.settings.logic, H = BM.shell.logic;
const plain = v => JSON.parse(JSON.stringify(v));

// appearance: browser override wins, auto follows the device, anything else is dark
assert.equal(S.resolveMode('dark', 'box', false), 'dark');
assert.equal(S.resolveMode('light', 'box', true), 'light');
assert.equal(S.resolveMode('auto', 'box', true), 'dark');
assert.equal(S.resolveMode('auto', 'box', false), 'light');
assert.equal(S.resolveMode('dark', 'light', true), 'light');
assert.equal(S.resolveMode('light', 'dark', false), 'dark');
assert.equal(S.resolveMode(undefined, null, false), 'dark');

// themes: built-ins without a catalog; custom ones kept; bad ids dropped
assert.deepEqual(plain(S.themeList(null).map(t => t.id)), ['graphite', 'fathom', 'sodium', 'phosphor']);
const list = S.themeList({themes: [{id: 'graphite', name: 'Graphite', builtin: true}, {id: 'my-theme'}, {id: '../x'}, {id: 'bad', error: 'x'}]});
assert.deepEqual(plain(list), [{id: 'graphite', name: 'Graphite', builtin: true, error: false},
  {id: 'my-theme', name: 'My theme', builtin: false, error: false}, {id: 'bad', name: 'Bad', builtin: false, error: true}]);

// off-site status line: masked values only, never the secret
const now = Date.parse('2026-12-18T06:00:00Z');
const offsite = {configured: true, inline: false, backend: 'b2', bucket: 'my-bucket', path: 'box1', key_id: '****0001', key: 'set',
  max_age: '35d', last_success: '2026-12-18T03:00:12Z', failing_since: null};
let line = S.offsiteLine(offsite, now);
assert.equal(line.text, 'B2 · my-bucket · last 3 h ago'); assert.equal(line.tone, 'ok');
assert.doesNotMatch(JSON.stringify(line), /0001|set\b/);
assert.equal(S.offsiteLine({...offsite, backend: 's3', provider: 'Wasabi'}, now).text, 'Wasabi · my-bucket · last 3 h ago');
assert.equal(S.offsiteLine({...offsite, inline: true}, now).text, 'Custom remote · last 3 h ago');
assert.equal(S.offsiteLine({...offsite, last_success: null}, now).tone, 'stale');
assert.equal(S.offsiteLine({...offsite, failing_since: '2026-12-17T03:00:00Z'}, now).tone, 'danger');
assert.equal(S.offsiteLine({configured: false}).text, 'Off');
assert.equal(S.alertsLine({configured: true, user_key: '****wxyz', app_token: 'set'}).text, 'Pushover · ****wxyz');
assert.equal(S.alertsLine(null).text, 'Off');

// off-site params: trimmed, one retention choice, S3 extras only for S3, empty required fields refused
const base = {backend: 'b2', bucket: ' b ', path: 'p', key_id: 'k', key: 's', max_age: '35d', region: 'r', lifecycle_external: false};
assert.deepEqual(plain(S.offsiteParams(base)), {backend: 'b2', bucket: 'b', path: 'p', key_id: 'k', key: 's', max_age: '35d'});
assert.deepEqual(plain(S.offsiteParams({...base, lifecycle_external: true})), {backend: 'b2', bucket: 'b', path: 'p', key_id: 'k', key: 's', lifecycle_external: true});
assert.equal(S.offsiteParams({...base, backend: 's3', endpoint: ''}).region, 'r');
assert.throws(() => S.offsiteParams({...base, backend: 's3', region: ' '}), /Region/);
assert.throws(() => S.offsiteParams({...base, key: ''}), /Secret key/);
// the S3 provider is sent as chosen (shown in the passkey text); B2 never sends one
assert.equal(S.offsiteParams({...base, backend: 's3', provider: 'Wasabi'}).provider, 'Wasabi');
assert.equal('provider' in S.offsiteParams({...base, provider: 'Wasabi'}), false);
const selected = html => [...html.matchAll(/<option value="([^"]+)"( selected)?/g)].filter(m => m[2]).map(m => m[1]);
assert.deepEqual(selected(S.providerOptions('')), ['AWS']);
assert.deepEqual(selected(S.providerOptions('Cloudflare')), ['Cloudflare']);
assert.match(S.providerOptions(''), /value="Wasabi"/);
assert.match(S.providerOptions(''), /value="Other"/);
assert.deepEqual(selected(S.providerOptions('Minio')), ['Minio']);   // a CLI-set provider is kept, not rewritten

// access in words: the level this dashboard has, and only the consent levels it still lacks
const actions = [{name: 'project.get'}, {name: 'project.deploy'}, {name: 'app.action'}, {name: 'app.catalog'}];
const tiers = {shop: {'project.get': 'observe', 'app.catalog': 'observe', 'app.action': 'operate'}, wiki: {'project.get': 'observe', 'project.deploy': 'manage'},
  blog: {'project.get': 'observe', 'app.catalog': 'observe'}, newapp: {'project.get': 'observe'}, billing: {}};
const tierOf = (n, p) => tiers[p][n] || null;
const can = (n, p) => { const t = tierOf(n, p); return !!t && (n === 'app.action' ? ['operate', 'manage'].includes(t) : n.startsWith('project.') && n !== 'project.get' ? t === 'manage' : true); };
const acc = p => { const a = plain(S.access(actions, tierOf, can, p)); return [a.level, a.words, a.offer, a.levels.map(l => l.id).join(',')]; };
assert.deepEqual(acc('wiki'), ['manage', 'Can view and act', null, '']);
assert.deepEqual(acc('shop'), ['operate', 'Can view and run app actions', 'Allow actions', 'manage']);
assert.deepEqual(acc('blog'), ['observe', 'Can view', 'Allow actions', 'operate,manage']);
assert.deepEqual(acc('newapp'), ['status', 'Can view status', 'Allow app data', 'observe,operate,manage']);
assert.deepEqual(acc('billing'), ['none', 'No access', 'Allow viewing', 'observe,operate,manage']);
assert.ok(S.access(actions, tierOf, can, 'shop').levels.every(l => l.label && l.help));
assert.equal(S.pluginName('plugin:dashboard'), 'dashboard');
assert.equal(S.pluginName('operator:ssh'), null);
assert.equal(S.pluginName(undefined), null);
assert.equal(S.grantLine('dashboard', 'operate'), 'plugins: {allow: {dashboard: operate}}');
assert.equal(H.boxNameOf('dashboard.vps-01.example.com'), 'vps-01.example.com');
assert.equal(H.boxNameOf('ops.example.com'), 'ops.example.com');
assert.equal(H.boxNameOf('127.0.0.1'), '127.0.0.1');
assert.equal(H.boxNameOf(''), '');

// claim window
assert.equal(S.claimLine({checks: [{name: 'dashboard-claim', status: 'ok'}]}), null);
assert.match(S.claimLine({checks: [{name: 'dashboard-claim', status: 'warn', detail: 'switches off at 2026-12-20 10:30 UTC'}]}), /^Switches off at 20 Dec, 10:30 unless you sign in$/);
assert.match(S.claimLine({checks: [{name: 'dashboard-claim', status: 'warn', detail: 'x'}]}), /unless you sign in/);

// shell: live button, job pill, rail
assert.equal(H.liveView('live', false).label, 'Live');
assert.equal(H.liveView('live', true).state, 'paused');
assert.equal(H.liveView('connecting', false).label, 'Connecting');
assert.equal(H.liveView('off', true).label, 'Offline');
// A section the box says is out of date shows on the live button, with the box's reason.
const delayed = H.liveView('live', false, [{section: 'health', reason: 'The slow health checks last ran 4 min ago.'}]);
assert.equal(delayed.state, 'stale'); assert.equal(delayed.label, 'Delayed');
assert.match(delayed.tip, /Box checks: The slow health checks last ran 4 min ago\./);
assert.equal(H.liveView('live', true, [{section: 'jobs', reason: 'x'}]).state, 'paused');
assert.equal(H.liveView('live', false, []).state, 'live');
const snapJobs = {jobs: [{id: 'a', action: 'project.backup', project: 'wiki', state: 'failed', created_at: '1'},
  {id: 'b', action: 'project.deploy', project: 'shop', state: 'running', created_at: '2'}]};
assert.deepEqual(plain(H.activeJobs(snapJobs, null).map(j => j.id)), ['b']);
const tracked = new Map([['b', {id: 'b', state: 'running', action: 'project.deploy', project: 'shop', created_at: '2'}], ['c', {id: 'c', state: 'queued', action: 'project.backup', project: 'blog', created_at: '3'}]]);
assert.deepEqual(plain(H.activeJobs(snapJobs, tracked).map(j => j.id)), ['c', 'b']);
assert.deepEqual(plain(H.activeJobs(snapJobs, [...tracked.values()]).map(j => j.id)), ['c', 'b']);
assert.deepEqual(plain(H.activeJobs(snapJobs, new Map([...tracked].map(([k, job]) => [k, {job, spec: {}}]))).map(j => j.id)), ['c', 'b']);
assert.equal(H.pillView([]), null);
assert.equal(H.pillView(H.activeJobs(snapJobs)).title, 'Deploying shop');
assert.equal(H.pillView(H.activeJobs(snapJobs)).job, 'b');
assert.equal(H.pillView(H.activeJobs(snapJobs, tracked)).title, '2 jobs running');
const needs = [{project: 'billing', tone: 'danger', icon: 'quar', title: 'billing is offline'}, {project: 'billing', tone: 'warn', icon: 'warn', title: 'later'}, {project: null, claim: true}];
assert.equal(H.needByProject(needs).get('billing').icon, 'quar');
assert.equal(H.needByProject(needs).size, 1);
const rail = H.railMarkup([{project: 'billing', status: 'quarantined'}, {project: 'shop', status: 'ok'}], needs, 'shop');
assert.match(rail, /href="#\/p\/shop" aria-current="page"/);
assert.match(rail, /data-i="quar"/);
assert.match(rail, /dot c-ok/);
assert.doesNotMatch(rail, /quarantined/);
assert.match(H.railMarkup([], [], null), /href="#\/" aria-current="page"/);
assert.equal(H.crumbsMarkup(null), '<b>Box</b>');
assert.match(H.crumbsMarkup('a<b'), /a&lt;b/);
console.log('starter settings + shell: ok');
