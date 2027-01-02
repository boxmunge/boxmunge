/* SPDX-License-Identifier: Apache-2.0 */
/* Pure logic of the Project screen: the generic app-data renderer, params_schema -> form fields,
   release rows and backup rows. Run: node tests/starter_project.cjs */
'use strict';
const assert = require('node:assert/strict'), fs = require('node:fs'), vm = require('node:vm');
const dir = __dirname + '/../plugins/dashboard-starter/';
const noop = () => {};
const sandbox = {console, Intl, Date, URLSearchParams, JSON, Math, Number, String, Array, Object, Set, Map, setTimeout, clearTimeout,
  location: {hash: '#/'}, document: {addEventListener: noop}, addEventListener: noop, performance: {now: () => 0}};
sandbox.window = sandbox;
vm.createContext(sandbox);
const load = f => vm.runInContext(fs.readFileSync(dir + f, 'utf8'), sandbox, {filename: f});
load('core.js');
vm.runInContext(`BM.http = {q: (p, o) => p + '?' + new URLSearchParams(Object.entries(o || {}).filter(([, v]) => v != null))};
  BM.cache = {peek: () => undefined}; BM.store = {can: () => true, tier: () => 'observe', entry: () => null, snap: {}, metrics: {projects: new Map()}};`, sandbox);
load('strings.js'); load('appdata.js'); load('project.js');
const {appdata, project} = sandbox.BM;
const plain = v => JSON.parse(JSON.stringify(v));

const text = html => html.replace(/<[^>]*>/g, ' ').replace(/\s+/g, ' ').trim();
const noJson = html => { assert.doesNotMatch(text(html), /[{}]/, 'JSON braces leaked: ' + text(html)); assert.doesNotMatch(html, /\[object Object\]/); };

/* table: array of objects, humanised headers, max 8 columns, numbers right-aligned, nested summarised */
{
  const rows = [{order_id: '#1', customer: 'Ada', items: 3, total_gbp: 64, lines: [{a: 1}, {a: 2}, {a: 3}], meta: {x: 1, y: 2}, c7: 1, c8: 2, c9: 'dropped'}];
  const html = appdata.render(rows);
  assert.match(html, /<table class="tbl wide">/, 'app tables keep their columns and scroll sideways on a phone');
  assert.match(html, /<th data-tip="order_id">Order ID<\/th>/, 'the raw key is on hover'); assert.match(html, /<th class="r" data-tip="total_gbp">Total gbp<\/th>/);
  assert.match(html, /<th>customer<\/th>|<th data-tip="customer">Customer<\/th>/);
  assert.equal((html.match(/<th[ >]/g) || []).length, 8, 'max 8 columns');
  assert.doesNotMatch(html, /dropped|C9/);
  assert.match(text(html), /3 items/); assert.match(text(html), /2 values/);
  noJson(html);
}
/* object: scalar tiles, nested row lists as sub-tables, other nested as key/value summaries; next_cursor hidden */
{
  const html = appdata.render({count: 12, fixture: true, updated_at: '2026-12-18T22:02:37Z', recent: [{id: 1}, {id: 2}], tags: ['a', 'b'], config: {deep: {deeper: 1}}, empty: [], next_cursor: 'abc'});
  assert.match(html, /class="stats"/);
  assert.match(text(html), /Count 12/); assert.match(text(html), /Fixture Yes/);
  assert.match(html, /class="when"/, 'timestamps are relative with the absolute time on hover');
  assert.match(html, /<div class="subh">Recent/); assert.match(html, /<table class="tbl wide">/);
  assert.match(html, /<ul class="vlist">/);
  assert.match(text(html), /Config 1 value/); assert.match(text(html), /Empty Nothing/);
  assert.doesNotMatch(html, /abc|Next cursor/);
  noJson(html);
}
/* scalars and odd shapes */
{
  assert.match(text(appdata.render(42, 'Queue')), /^Queue 42$/);
  assert.match(text(appdata.render(null, 'Queue')), /Queue –/);
  assert.match(text(appdata.render([])), /Nothing yet/);
  assert.match(text(appdata.render([1, 'two', {x: 1}, [1, 2]])), /1 two 1 value 2 items/);
  assert.equal(appdata.summarise([1, 2, 3]), '3 items'); assert.equal(appdata.summarise({a: 1}), '1 value');
  for (const v of [{a: {b: {c: {d: 1}}}}, [[1, [2]]], [{a: [{b: {c: 1}}]}]]) noJson(appdata.render(v));
}
/* hostile strings are escaped everywhere: keys, values, list items */
{
  const evil = '<img src=x onerror=alert(1)>"\'&';
  const html = appdata.render({[evil]: evil, rows: [{[evil]: evil}], list: [evil]}) + appdata.render([{[evil]: evil}]) + appdata.render(evil, evil);
  assert.doesNotMatch(html, /<img/); assert.doesNotMatch(html, /onerror=alert\(1\)>"/);
  assert.match(html, /&lt;img src=x onerror=alert\(1\)&gt;&quot;&#39;&amp;/);
}
/* column-aware cells, with values a real app sent: epoch times, ids, hostnames, counts, long text */
{
  process.env.TZ = 'UTC';
  const td = (html, cls) => (html.match(new RegExp(`<td class="${cls}">(.*?)</td>`, 'g')) || []).map(text);
  const quakes = Array.from({length: 289}, (_, i) => ({GroupId: 1364 + i, N: 1364, Ts: 1797616459599}));
  const html = appdata.render({quakes});
  assert.match(text(html), /Quakes 289 rows/, 'the row count stays visible');
  assert.match(html, /<div class="tbl-x tall">/, 'more than 15 rows sit in their own scroll box');
  assert.match(text(html), /Showing 200 of 289/);
  assert.equal(td(html, 'idc')[0], '1364', 'ids get no grouping');
  assert.match(html, /<td class="idc"><span class="id">1364<\/span>/, 'ids are mono and truncate');
  assert.equal(td(html, 'r nw')[0], '1,364', 'counts keep grouping');
  assert.match(td(html, 'nw')[0], /^18 Dec( 2026)? 17:54$/, 'epoch ms shows as a local date and time');
  assert.match(html, /data-tip="2026-12-18T17:54:19.599Z"/, 'the full ISO time is on hover');
  assert.doesNotMatch(text(html), /1,797,616,459,599|1797616459599/);
  assert.equal(appdata.stamp(1797616459599, Date.UTC(2026, 0, 1)), '18 Dec 17:54');
  assert.equal(appdata.stamp(1803831858000, Date.UTC(2026, 0, 1)), '28 Feb 2027 16:24', 'another year names the year');

  const certs = [
    {Env: 'prod', Host: 'uat.studio.g.dog', Commit: '641cd3e2b4580565', CertExpiryTs: 1803831858000, LastTs: 1797616459, Count: 1364,
      LastError: 'unreachable: dial tcp 194.164.17.99:443: connect: connection refused'},
    {Env: 'uat', Host: 'studio.g.dog', Commit: '2b45805', CertExpiryTs: 0, LastTs: null, Count: 2, LastError: ''},
  ];
  const kinds = Object.fromEntries(Object.keys(certs[0]).map(k => [k, appdata.kindOf(k, certs.map(r => r[k]))]));
  assert.deepEqual(plain(kinds), {Env: 'token', Host: 'token', Commit: 'id', CertExpiryTs: 'time', LastTs: 'time', Count: 'num', LastError: 'text'});
  const t = appdata.render(certs);
  assert.doesNotMatch(t, /class="tbl-x tall"/, 'short tables are not boxed');
  assert.match(t, /<td class="nw">prod<\/td><td class="nw">uat\.studio\.g\.dog<\/td>/, 'short words and hostnames never wrap mid-word');
  assert.match(t, /<td class="idc"><span class="id">641cd3e2b4580565<\/span><\/td>/, 'hex values are ids');
  assert.match(t, /data-tip="2027-02-28T16:24:18.000Z">28 Feb (2027 )?16:24</, 'epoch ms (the year shows only in another year; stamp() above pins that)');
  assert.match(t, /data-tip="2026-12-18T17:54:19.000Z"/, 'epoch seconds');
  assert.equal((t.match(/<td class="nw">–<\/td>/g) || []).length, 2, 'a zero or missing time shows a dash');
  assert.match(t, /<td class="txt"><span class="clamp" data-tip="unreachable: dial tcp 194\.164\.17\.99:443: connect: connection refused">/, 'long text clamps with the full text on hover');
  assert.equal(appdata.cellHtml('time', 0), '–'); assert.equal(appdata.cellHtml('time', null), '–');
  noJson(t);

  // Keys decide only with values to match: out-of-range "times" and lookalike keys stay numbers with grouping.
  assert.equal(appdata.kindOf('Time', [1500]), 'num'); assert.equal(appdata.kindOf('Format', [1797616459]), 'num');
  assert.equal(appdata.kindOf('paid', [1234]), 'num'); assert.equal(appdata.kindOf('user_id', [1234]), 'id');
  assert.equal(appdata.kindOf('updated_at', ['2026-12-18T22:02:37Z']), 'token');
  assert.equal(appdata.kindOf('ref', ['1b4e28ba-2fa1-11d2-883f-0016d3cca427']), 'id');
  const long = 'sha256:' + 'ab12'.repeat(16);
  assert.match(appdata.cellHtml('id', long), new RegExp(`data-tip="${long}"`), 'a long id has its full value on hover');
  // Tiles and key/values use the same rules.
  const o = appdata.render({LastTs: 1797616459599, GroupId: 1364, Total: 1364, detail: {a: 1}, CertExpiryTs: 0});
  assert.match(text(o), /Last 18 Dec( 2026)? 17:54/); assert.match(text(o), /Group ID 1364/); assert.match(text(o), /Total 1,364/);
  assert.match(text(o), /Cert expiry –/); assert.match(o, /<div class="l" data-tip="CertExpiryTs">Cert expiry<\/div>/);

  // Headers in words: camelCase splits, a time drops its Ts/At/Time suffix, a bare "Ts" is "Time"; the raw key is on hover.
  const heads = html => (html.match(/<th[^>]*>[^<]*<\/th>/g) || []);
  assert.deepEqual(heads(appdata.render(quakes.slice(0, 2))), ['<th data-tip="GroupId">Group ID</th>', '<th class="r">N</th>', '<th data-tip="Ts">Time</th>']);
  assert.match(t, /<th data-tip="CertExpiryTs">Cert expiry<\/th><th data-tip="LastTs">Last<\/th>/);
  assert.match(t, /<th data-tip="LastError">Last error<\/th>/);
  for (const [key, kind, want] of [['CertExpiryTs', 'time', 'Cert expiry'], ['LastTs', 'time', 'Last'], ['Ts', 'time', 'Time'], ['At', 'time', 'Time'],
    ['created_at', 'time', 'Created'], ['updatedAt', 'time', 'Updated'], ['ts', 'time', 'Time'], ['GroupId', 'id', 'Group ID'],
    ['UserID', 'id', 'User ID'], ['HTTPStatus', 'num', 'HTTP status'], ['LastTs', 'num', 'Last ts'], ['order_id', 'id', 'Order ID']]) assert.equal(appdata.label(key, kind), want, key);

  // The scroll box starts above 15 rows.
  const n = k => appdata.render(Array.from({length: k}, (_, i) => ({N: i})));
  assert.doesNotMatch(n(15), /tall/); assert.match(n(16), /class="tbl-x tall"/);
}
/* names in words: camelCase splits only as a single token, never into one-letter words; named forms stay */
{
  const h = sandbox.BM.fmt.humanise;
  assert.deepEqual(['CertExpiryTs', 'GroupId', 'iPhone', 'IPv6', 'GitHub', 'OAuth', 'Server Name', 'X-Forwarded-For'].map(h),
    ['Cert expiry ts', 'Group ID', 'iPhone', 'IPv6', 'Git hub', 'OAuth', 'Server Name', 'X-Forwarded-For']);
  assert.deepEqual(['config-drift', 'order_id', 'UserID', 'HTTPStatus', 'customer', ''].map(h), ['Config drift', 'Order ID', 'User ID', 'HTTP status', 'Customer', '']);
}
/* long unbroken strings (URLs, tokens) are cut short with the whole value on hover, in any column */
{
  const url = 'https://uat.studio.g.dog/api/v2/health/probe?region=eu-west-2&verbose=true';
  const jwt = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c';
  const t = appdata.render([{Env: 'prod', Url: url, Token: jwt, Note: 'short words here'}, {Env: 'uat', Url: '/health', Token: 'none', Note: 'see ' + url}]);
  assert.match(t, new RegExp(`<span class="cut" data-tip="${url.replace(/[?.&/]/g, '\\$&').replace(/&/g, '&amp;')}">`), 'a long URL is cut with the whole URL on hover');
  assert.match(t, new RegExp(`<span class="cut" data-tip="${jwt.replace(/\./g, '\\.')}">`), 'a JWT is cut with the whole token on hover');
  assert.match(t, /<td class="nw">\/health<\/td>/, 'short tokens in the same column stay whole');
  assert.match(t, /<span class="clamp" data-tip="see https/, 'text with spaces still wraps at words');
}
/* two columns with the same words: the time one keeps its suffix */
{
  const t = appdata.render([{created: 'by Ada', createdAt: 1797616459599, LastTs: 1797616459599}]);
  assert.match(t, /<th data-tip="created">Created<\/th><th data-tip="createdAt">Created at<\/th><th data-tip="LastTs">Last<\/th>/);
}
/* paging merges rows */
{
  assert.deepEqual(JSON.parse(JSON.stringify(appdata.merge([1], [2]))), [1, 2]);
  const m = appdata.merge({rows: [{a: 1}], total: 1}, {rows: [{a: 2}], total: 2});
  assert.equal(m.rows.length, 2); assert.equal(m.total, 2);
  const p = appdata.page({json: '{"rows":[1]}', next_cursor: 'c2'}); assert.equal(p.cursor, 'c2'); assert.equal(p.value.rows[0], 1);
  assert.equal(appdata.page({json: '[]'}).cursor, null);
  assert.throws(() => appdata.page({json: '{bad'}), /could not be read/);
}
/* params_schema -> fields */
{
  const schema = JSON.stringify({type: 'object', additionalProperties: false, required: ['amount', 'mode'], properties: {
    amount: {type: 'integer', minimum: 1, maximum: 10}, ratio: {type: 'number', description: 'How much'}, note: {type: 'string', maxLength: 40, minLength: 2},
    dry_run: {type: 'boolean', default: true}, mode: {type: 'string', enum: ['fast_lane', 'slow']}, user_name: {type: ['string', 'null'], title: 'Who'}}});
  const {fields, blocked} = appdata.fields(schema);
  assert.equal(blocked, false);
  const by = Object.fromEntries(fields.map(f => [f.name, f]));
  assert.deepEqual(plain(by.amount), {name: 'amount', label: 'Amount', required: true, type: 'integer', min: 1, max: 10});
  assert.equal(by.ratio.type, 'number'); assert.equal(by.ratio.help, 'How much'); assert.equal(by.ratio.required, false);
  assert.equal(by.note.maxLength, 40); assert.equal(by.note.minLength, 2);
  assert.equal(by.dry_run.type, 'boolean'); assert.equal(by.dry_run.value, true); assert.equal(by.dry_run.label, 'Dry run');
  assert.equal(by.mode.type, 'enum'); assert.deepEqual(plain(by.mode.options.map(o => o.label)), ['Fast lane', 'Slow']); assert.deepEqual(plain(by.mode.options.map(o => o.value)), ['fast_lane', 'slow']);
  assert.equal(by.user_name.label, 'Who'); assert.equal(by.user_name.type, 'string');
  assert.equal(appdata.fields(JSON.stringify({type: 'object', required: ['x'], properties: {x: {type: 'object'}}})).blocked, true);
  const opt = appdata.fields(JSON.stringify({type: 'object', properties: {x: {type: 'array'}, y: {type: 'integer'}}}));
  assert.equal(opt.blocked, false); assert.deepEqual(plain(opt.fields.map(f => f.name)), ['y']);
  for (const bad of [undefined, '', '{nope', '[]', 'null']) assert.deepEqual(JSON.parse(JSON.stringify(appdata.fields(bad))), {fields: [], blocked: false});
}
/* release rows */
{
  const p = {deploy: {current_ref: 'shop-2026-12-18T220237', deployed_at: '2026-12-18T22:02:37Z', history: [
      {ref: 'shop-2026-12-10T220237', deployed_at: '2026-12-10T22:02:37Z'}, {ref: 'shop-2026-12-15T220237', deployed_at: '2026-12-15T22:02:37Z'},
      {ref: 'shop-2026-12-18T220237', deployed_at: '2026-12-18T22:02:37Z'}]},
    staging: {active: true, ref: 'shop-2026-12-19T000237', state: 'ready'}};
  const rows = project.releaseRows(p);
  assert.deepEqual(plain(rows.map(r => r.state)), ['staged', 'live', 'old', 'old'], 'the live ref is not repeated from history');
  assert.equal(rows[0].ready, true); assert.equal(rows[0].at, Date.UTC(2026, 11, 19, 0, 2, 37));
  assert.equal(rows[2].ref, 'shop-2026-12-15T220237'); assert.equal(rows[2].rollback, true);
  assert.equal(rows[3].rollback, false, 'only the previous release can be rolled back to');
  const withNotes = project.releaseRows({deploy: {current_ref: 'r2', deployed_at: '2026-12-18T00:00:00Z', message: 'Gift cards\nmore', git_sha: 'abcdef0123456789',
    history: [{ref: 'r1', deployed_at: '2026-12-17T00:00:00Z', change: 'Fix VAT', commit: '91d6f47aa'}]}});
  assert.equal(withNotes[0].change, 'Gift cards'); assert.equal(withNotes[0].commit, 'abcdef0'); assert.equal(withNotes[1].change, 'Fix VAT'); assert.equal(withNotes[1].commit, '91d6f47');
  assert.equal(rows[1].change, null); assert.equal(rows[1].commit, null);
  assert.equal(project.siteHost({hostname: null}, {domains: ['https://shop.example.com/x']}), 'shop.example.com');
  assert.equal(project.siteHost({hostname: 'not a host'}, {}), null); assert.equal(project.siteHost(null, undefined), null);
  assert.equal(project.siteHost({domain: 'javascript:alert(1)'}), null);
  assert.deepEqual(project.releaseRows({deploy: {}, staging: {active: false, ref: null}}).length, 0);
  assert.deepEqual(project.releaseRows(null).length, 0);
  assert.ok(Number.isNaN(project.refTime('main')));
  const meta = {by: 'agent:mcp(claude)', via: 'deploy', outcome: 'failed', duration_s: 75, change: 'Fix VAT\nbody', commit: 'c'.repeat(40)};
  const recorded = project.releaseRows({deploy: {current_ref: 'r2', deployed_at: '2026-12-18T00:00:00Z', meta,
    history: [{ref: 'r1', deployed_at: '2026-12-17T00:00:00Z', meta: null}]}});
  assert.equal(recorded[0].by, 'agent claude'); assert.equal(recorded[0].failed, true); assert.equal(recorded[0].took, 75);
  assert.equal(recorded[0].change, 'Fix VAT'); assert.equal(recorded[0].commit, 'ccccccc'); assert.equal(recorded[0].via, 'deploy');
  assert.equal(recorded[1].by, null); assert.equal(recorded[1].failed, false); assert.equal(recorded[1].took, null, 'an old record renders without details');
  assert.equal(project.byWords('operator:ssh'), 'the owner'); assert.equal(project.byWords('plugin:webui'), 'plugin webui'); assert.equal(project.byWords(null), null);
  assert.equal(project.byWords('timer:boxmunge-container-update'), 'automatic (update)'); assert.equal(project.byWords('agent:mcp(mcp-serve)'), 'an agent');
  assert.equal(project.refLabel('a'.repeat(40)), 'aaaaaaa'); assert.equal(project.refLabel('shop-2026-12-18T220237'), 'shop-2026-12-18T220237');
}
/* backup rows and health */
{
  const rows = project.backupRows({snapshots: [
    {name: 'a', kind: 'nightly', taken_at: '2026-12-18T19:02:37Z', size: 4096, status: 'signed'},
    {name: 'b', kind: 'predeploy', taken_at: '2026-12-18T22:02:37Z', size: 2.5e8, status: 'unsigned'},
    {name: 'c', kind: 'weird_kind', taken_at: '2026-12-16T23:02:37Z', size: null, status: 'bad'}]});
  assert.deepEqual(plain(rows.map(r => r.name)), ['b', 'a', 'c']);
  assert.equal(rows[0].kind, 'Before deploy'); assert.equal(rows[0].size, '250 MB'); assert.equal(rows[0].status, null, 'unsigned shows nothing'); assert.equal(rows[0].unsigned, true); assert.equal(rows[0].restorable, false); assert.equal(rows[1].restorable, true); assert.equal(rows[2].restorable, false);
  assert.equal(rows[1].status.label, 'Verified'); assert.equal(rows[2].kind, 'Weird kind'); assert.equal(rows[2].size, null); assert.equal(rows[2].status.tone, 'danger');
  const failedAfter = [{project: 'shop', action: 'project.backup', state: 'failed', created_at: '2026-12-18T23:00:00Z', finished_at: '2026-12-18T23:01:00Z'}];
  assert.equal(project.backupHealth(rows, failedAfter, 'shop').failing, true);
  const failedBefore = [{project: 'shop', action: 'project.backup', state: 'failed', created_at: '2026-12-18T20:00:00Z', finished_at: '2026-12-18T20:01:00Z'}];
  assert.equal(project.backupHealth(rows, failedBefore, 'shop').failing, false);
  assert.equal(project.backupHealth(rows, failedAfter, 'wiki').latest, rows[0].at);
  assert.equal(project.backupHealth([], failedAfter, 'shop').failing, true);
  assert.equal(project.backupRows(null).length, 0);
}
/* activity and vulnerabilities */
{
  const snap = {jobs: {jobs: Array.from({length: 7}, (_, i) => ({id: 'j' + i, project: i === 6 ? 'wiki' : 'shop', created_at: `2026-12-1${i}T00:00:00Z`}))}};
  assert.deepEqual(plain(project.jobsFor(snap, 'shop').map(j => j.id)), ['j5', 'j4', 'j3', 'j2', 'j1']);
  const v = project.vulnSummary({findings: [{disposition: 'quarantine'}, {disposition: 'still_running_at_risk'}, {disposition: 'awaiting_fix'}, {disposition: 'informational'}, {disposition: 'suppressed'}]});
  assert.deepEqual(plain(v.c), {risk: 2, waiting: 1, info: 1, handled: 1}); assert.equal(v.top.length, 3);
}
{
  // App read failures: a known project state reads as the box says it; a raw relay error never collapses to nothing.
  const staged = {code: 'conflict', details: {state: 'staged'}, message: "compere isn't live yet, so there's no production app to read from."};
  assert.ok(appdata.offline(staged)); assert.equal(appdata.sayErr(staged), staged.message);
  assert.ok(!appdata.offline({code: 'conflict', message: 'Busy.'})); assert.ok(!appdata.offline({code: 'app_unreachable', details: {state: 'paused'}}));
  // A path ending a sentence keeps that sentence's full stop, so the SSH advice after it is dropped on its own.
  const raw = 'App admin declaration is unavailable: Manifest not found: /opt/boxmunge/projects/compere/manifest.yml. Run validate compere over SSH and fix its manifest.';
  assert.equal(appdata.sayErr({message: raw}), 'App admin declaration is unavailable: Manifest not found.');
  assert.equal(appdata.sayErr({message: 'Run logs x over SSH.'}), "Could not read the app's data. Open the project's logs to see why.");
}
console.log('starter_project: ok');
