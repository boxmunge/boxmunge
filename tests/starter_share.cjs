/* SPDX-License-Identifier: Apache-2.0 */
'use strict';
// Box screen "By project" donuts: colours, grouping, percentages, System, geometry, coverage and the three chart models.
const vm = require('node:vm'), fs = require('node:fs'), assert = require('node:assert/strict');
const noop = () => {};
const context = {console, Intl, URLSearchParams, location: {hash: '#/'}, addEventListener: noop, matchMedia: () => ({matches: false}),
  document: {addEventListener: noop}, setTimeout: () => 1, clearTimeout: noop, setInterval: () => 2, clearInterval: noop};
context.window = context; vm.createContext(context);
for (const f of ['core.js', 'strings.js', 'share-model.js']) vm.runInContext(fs.readFileSync('plugins/dashboard-starter/' + f, 'utf8'), context, {filename: f});
const S = context.BM.shareModel;
const plain = v => JSON.parse(JSON.stringify(v));
const same = (a, b, m) => assert.deepEqual(plain(a), plain(b), m);

// FNV-1a 32-bit reference values.
assert.equal(S.fnv1a(''), 0x811c9dc5);
assert.equal(S.fnv1a('a'), 0xe40c292c);
assert.equal(S.fnv1a('foobar'), 0xbf9cf968);

// Colours: six or fewer get six distinct full-strength hues; the seventh spills into tier 2; adding a project keeps the others.
const six = ['blog', 'shop', 'api', 'wiki', 'notes', 'crm'];
const c6 = S.assignColors(six);
assert.equal(new Set(c6.values()).size, 6);
for (const v of c6.values()) assert.match(v, /^var\(--bm-series-[1-6]\)$/);
const c7 = S.assignColors([...six, 'zeta']);
assert.equal([...c7.values()].filter(v => v.startsWith('color-mix')).length, 1);
for (const n of six) if (n < 'zeta') assert.equal(c7.get(n), c6.get(n), n);
assert.equal(new Set(S.assignColors([...Array(12)].map((_, i) => 'p' + i)).values()).size, 12);
assert.equal(S.assignColors([...Array(13)].map((_, i) => 'p' + i)).size, 13);
same([...S.assignColors(['b', 'a']).entries()], [...S.assignColors(['a', 'b']).entries()]);

// Grouping: up to 6 measured each get a slice; 7+ gives top 5 and Other of 2 or more; zero and null never get slices.
const items = n => [...Array(n)].map((_, i) => ({name: 'p' + String(i).padStart(2, '0'), value: 100 - i}));
for (const [n, own, other] of [[1, 1, 0], [6, 6, 0], [7, 5, 2], [12, 5, 7]]) {
  const g = S.group(items(n));
  assert.equal(g.own.length, own, `N=${n}`); assert.equal(g.other.length, other, `N=${n}`);
  assert.notEqual(g.other.length, 1);
}
const g = S.group([{name: 'b', value: 5}, {name: 'a', value: 5}, {name: 'z', value: 0}, {name: 'u', value: null}]);
same(g.own.map(p => p.name), ['a', 'b']);
same(g.zero.map(p => p.name), ['z']); same(g.unmeasured.map(p => p.name), ['u']);

// Percentages: largest remainder sums to 100; a sliver above 0 reads <1%.
for (const vals of [[1, 1, 1], [33.3, 33.3, 33.4], [1, 2, 3, 4, 5, 6, 7], [1000, 1, 1]]) assert.equal(S.percents(vals).reduce((a, b) => a + b, 0), 100);
same((S.percents([1, 1, 1])), [34, 33, 33]);
same((S.percents([0, 0])), [0, 0]);
const p = S.percents([1000, 1]);
assert.equal(S.pctText(p[1], 1), '<1%'); assert.equal(S.pctText(0, 0), '0%');


// Geometry: 2-unit gaps, a 2-unit minimum slice, no gap for a single slice, arcs tile the circle.
const geo = S.geometry([50, 50, 0.0001]);
assert.ok(Math.abs(geo[0].arc - geo[0].len - S.GAP) < 1e-9);
assert.equal(geo[2].len, S.MIN);
assert.ok(Math.abs(geo.reduce((a, x) => a + x.arc, 0) - S.C) < 1e-9);
assert.equal(geo[1].start, geo[0].arc);
const one = S.geometry([0, 7]);
assert.equal(one[1].len, S.C); assert.equal(one[0].len, 0);
assert.ok(S.geometry([0, 0]).every(x => x.len === 0));

// Coverage: full within tolerance; "so far" while history is young; "of 24 h" when the box missed time.
const now = Date.parse('2026-12-19T12:00:00Z');
assert.equal(S.coverage(0, '24h', '2026-12-19T11:00:00Z', now).state, 'collecting');
assert.equal(S.coverage(86400 - 600, '24h', '2026-12-01T00:00:00Z', now).state, 'full');
const young = S.coverage(3 * 3600, '24h', '2026-12-19T09:00:00Z', now);
assert.equal(young.chip, '3 h so far'); assert.equal(young.sub, 'in 3 h so far'); assert.match(young.tip, /Counting began/);
const gappy = S.coverage(12 * 3600, '7d', '2026-11-01T00:00:00Z', now);
assert.equal(gappy.chip, '12 h of 7 d'); assert.match(gappy.tip, /not recorded/);
assert.equal(S.coverage(300, '24h', '2026-12-19T11:55:00Z', now).chip, '5 min so far');

// Memory: System is used minus user projects; Free last; stopped and unmeasured become notes, not slices.
const GB = 1e9, colors = S.assignColors(['blog', 'shop', 'api', 'wiki']);
const mem = S.memory({used: 5 * GB, total: 8 * GB, colors, detail: true,
  users: [{name: 'blog', value: 2 * GB}, {name: 'shop', value: 1 * GB}, {name: 'wiki', value: 0}, {name: 'api', value: null, reason: 'cgroup unreadable'}],
  sys: [{name: 'dashboard', value: 0.5 * GB}]});
assert.equal(mem.state, 'ok');
same(mem.items.map(i => i.key), ['p:blog', 'p:shop', 'system', 'free']);
assert.equal(mem.items.find(i => i.key === 'system').value, 2 * GB);
assert.equal(mem.items.at(-1).value, 3 * GB);
assert.equal(mem.items.reduce((a, i) => a + i.pct, 0), 100);
same((mem.items.find(i => i.key === 'system').children.map(c => [c.label, c.value])), [['dashboard', 0.5 * GB], ['Linux and the rest', 1.5 * GB]]);
same(mem.notes.map(n => n.text), ['Not measured: api', 'Stopped: wiki']);
same((mem.meta.map(m => m.text)), ['Now', '1 not measured']);
assert.equal(mem.lookup.get('p:wiki').pct, 'stopped'); assert.equal(mem.lookup.get('p:api').pct, 'not measured');
assert.equal(mem.lookup.get('p:blog').slice, 'p:blog');
assert.equal(mem.rest.l3, 'of 8.0 GB');
assert.match(mem.summary, /^5\.0 GB of 8\.0 GB used\. Largest: blog, 2\.0 GB\. 3\.0 GB free\.$/);
// System detail is off unless asked for: no children, so the row is not a disclosure.
assert.equal(S.memory({used: 5 * GB, total: 8 * GB, colors, users: [], sys: [{name: 'dashboard', value: GB}]}).items.find(i => i.key === 'system').children, null);
// No projects: System and Free with a note.
const none = S.memory({used: GB, total: 2 * GB, colors, users: [], sys: []});
same(none.items.map(i => i.key), ['system', 'free']); same(none.notes.map(n => n.text), ['No projects yet.']);
// Cache-heavy projects add up past used memory: the ring builds on the larger, System drops out, Free is what is left,
// and a note says why. Never a problem state.
const cachey = S.memory({used: 4 * GB, total: 8 * GB, colors, users: [{name: 'blog', value: 3 * GB}, {name: 'shop', value: 2 * GB}]});
assert.equal(cachey.state, 'ok');
same(cachey.items.map(i => [i.key, i.value]), [['p:blog', 3 * GB], ['p:shop', 2 * GB], ['free', 3 * GB]]);
assert.equal(cachey.items.reduce((a, i) => a + i.pct, 0), 100);
assert.match(cachey.notes[0].text, /file cache the system can reclaim/);
assert.equal(cachey.rest.v.n, '4.0');
assert.ok(!S.memory({used: 4 * GB, total: 8 * GB, colors, users: [{name: 'blog', value: 3 * GB}]}).notes.some(n => /file cache/.test(n.text)));
// Only impossible data is a problem: more in use than the box has, by projects or by the box itself.
assert.equal(S.memory({used: GB, total: 2 * GB, colors, users: [{name: 'blog', value: 2.1 * GB}]}).state, 'mismatch');
assert.equal(S.memory({used: 2.1 * GB, total: 2 * GB, colors, users: []}).state, 'mismatch');
assert.equal(S.memory({used: 2.02 * GB, total: 2 * GB, colors, users: []}).state, 'ok');
// Loading, failed, stale and paused.
assert.equal(S.memory({used: null, total: null, colors, users: []}).state, 'loading');
assert.equal(S.memory({used: null, total: null, colors, users: [], failed: 'Live charts stopped.'}).state, 'off');
assert.equal(S.memory({used: GB, total: 2 * GB, colors, users: [], asOf: {time: '14:02', reason: 'x'}}).meta[0].text, 'As of 14:02');
assert.equal(S.memory({used: GB, total: 2 * GB, colors, users: [], paused: true}).meta[0].text, 'Paused');

// Twelve projects: top 5, Other of 7 with children in value order, its members lit through Other.
const twelve = [...Array(12)].map((_, i) => ({name: 'p' + String(i).padStart(2, '0'), value: (12 - i) * 1e8}));
const m12 = S.memory({used: 8 * GB, total: 10 * GB, colors: S.assignColors(twelve.map(p => p.name)), users: twelve, sys: []});
same(m12.items.map(i => i.kind), ['project', 'project', 'project', 'project', 'project', 'other', 'system', 'free']);
const other = m12.items[5];
assert.equal(other.label, '7 others'); assert.equal(other.children.length, 7); assert.equal(other.children[0].name, 'p05');
assert.equal(m12.lookup.get('p:p09').slice, 'other:mem'); assert.match(m12.lookup.get('p:p09').pct, /^in Other · \d+%$/);

// Usage: traffic counts requests; boxmunge's own hosts and system projects are "boxmunge" (not System), requests for no
// site are Unmatched (hatched, last); absent projects have no requests.
const doc = {window: '24h', since: '2026-12-19T09:00:00Z', covered_s: 10800,
  cpu: {projects: [{project: 'blog', env: 'production', cpu_seconds: 2160}, {project: 'shop', env: 'production', cpu_seconds: 1080}, {project: 'dashboard', env: 'production', cpu_seconds: 540}],
    other_seconds: 1080, total_busy_seconds: 4860, cpus: 4, covered_s: 10800},
  traffic: {projects: [{project: 'blog', env: 'production', requests: 3000, bytes_out: 5e8}, {project: 'shop', env: 'production', requests: 1000, bytes_out: 1e8}, {project: 'dashboard', env: 'production', requests: 50, bytes_out: 1e6}],
    platform_requests: 200, platform_bytes_out: 4e6, other_requests: 950, other_bytes_out: 2e6, covered_s: 10800}};
const base = {doc, window: '24h', users: ['blog', 'shop', 'wiki'], systemNames: new Set(['dashboard']), colors, now, detail: true};
const web = S.usage('web', base);
assert.equal(web.state, 'ok');
same(web.items.map(i => [i.key, i.kind, i.label, i.value]), [['p:blog', 'project', 'blog', 3000], ['p:shop', 'project', 'shop', 1000],
  ['platform', 'system', 'boxmunge', 250], ['unmatched', 'free', 'Unmatched', 950]]);
same(web.items.map(i => i.pct), [58, 19, 5, 18]);
assert.ok(!web.items.some(i => i.key === 'system'));
same(web.items[2].children.map(c => [c.label, c.value]), [['dashboard', 50], ['Dashboard and sign-in', 200]]);   // its own hosts' row comes last, like Linux on CPU
assert.equal(web.lookup.get('sys:dashboard').pct, 'in boxmunge · 1%');
assert.match(web.items[3].tip, /^Requests for no site on this box: mostly scanners and bots/);
assert.equal(web.items[0].extra, '500 MB');
same(web.notes.map(n => n.text), ['No requests: wiki']);
assert.equal(web.rest.v.n, '5.2k'); assert.equal(web.rest.l3, 'in 3 h so far');
assert.equal(web.meta[0].text, '3 h so far'); assert.equal(web.meta[0].chip, true);
assert.match(web.items[0].tip, /^3,000 requests in 3 h so far, 58% of all\. 500 MB sent\.$/);
assert.match(web.items[2].tip, /boxmunge's own pages/);
// CPU: out of the box's capacity (cpus x covered seconds); Idle is what was left, hatched like Free and always last.
const cpu = S.usage('cpu', base);
same(cpu.items.map(i => [i.key, i.kind]), [['p:blog', 'project'], ['p:shop', 'project'], ['system', 'system'], ['idle', 'free']]);
assert.equal(cpu.items[3].value, 4 * 10800 - 4860); assert.equal(cpu.items[3].label, 'Idle');
same(cpu.items[3].v, {n: '3.55', u: 'vCPU'});
assert.equal(cpu.items.reduce((a, i) => a + i.pct, 0), 100);
assert.equal(cpu.items[0].pctText, '5%');
same((cpu.items[0].v), {n: '0.20', u: 'vCPU'});
same((cpu.rest), {l1: 'Busy', v: {n: '11', u: '%'}, l3: 'of 4 vCPU'});
same(cpu.notes.map(n => n.text), ['No CPU use: wiki']);
assert.equal(cpu.basis, "of the box's CPU");
assert.match(cpu.items[0].tip, /^0\.20 vCPU on average over 3 h so far: 5% of the box's 4 vCPU, 44% of the CPU used\.$/);
assert.equal(cpu.lookup.get('p:wiki').pct, 'no CPU use');
// No CPU count: the busy-only ring, shares of CPU use, no Idle.
const nocpus = S.usage('cpu', {...base, doc: {...doc, cpu: {...doc.cpu, cpus: null}}});
same(nocpus.items.map(i => i.key), ['p:blog', 'p:shop', 'system']);
assert.equal(nocpus.basis, 'of CPU use'); assert.match(nocpus.items[0].tip, /45% of the CPU used\.$/);
// Busy a little past capacity (counter jitter): Idle drops out, no problem. Well past it: the figures are wrong.
const busyDoc = busy => ({...doc, cpu: {...doc.cpu, cpus: 1, covered_s: 4800, total_busy_seconds: busy}});
const jitter = S.usage('cpu', {...base, doc: busyDoc(4860)});
assert.equal(jitter.state, 'ok'); assert.ok(!jitter.items.some(i => i.key === 'idle'));
assert.equal(S.usage('cpu', {...base, doc: busyDoc(5100)}).state, 'mismatch');
// Under a minute of CPU history covered_s rounding can put busy past capacity: that is still waiting, not wrong.
const early = {...doc, cpu: {...doc.cpu, cpus: 1, covered_s: 8, total_busy_seconds: 9}};
assert.equal(S.usage('cpu', {...base, doc: early}).state, 'collecting');
assert.equal(S.usage('web', {...base, doc: {...early, traffic: {...doc.traffic, covered_s: 8}}}).state, 'ok');
// A box that did nothing: only Idle, with the idle note.
const still = S.usage('cpu', {...base, doc: {...doc, cpu: {...doc.cpu, projects: [], other_seconds: 0, total_busy_seconds: 0}}});
same(still.items.map(i => i.key), ['idle']); assert.ok(still.notes.some(n => n.text === 'The box was idle.'));
// Collecting, an off source, a failed read, a stale read and nothing to share.
const empty = {...doc, cpu: {...doc.cpu, covered_s: 0}, traffic: {...doc.traffic, covered_s: 0}};
assert.equal(S.usage('cpu', {...base, doc: empty}).state, 'collecting');
assert.equal(S.usage('cpu', {...base, doc: empty}).note, 'Waiting for the first reading.');
same((S.usage('web', {...base, doc: empty, offText: 'Traffic counting is not switched on yet.'})).problem, 'Traffic counting is not switched on yet.');
const failed = S.usage('cpu', {...base, doc: null, error: 'The usage history cannot be read.'});
assert.equal(failed.state, 'off'); assert.equal(failed.problem, 'The usage history cannot be read.');
assert.equal(S.usage('cpu', {...base, doc: null}).state, 'loading');
const stale = S.usage('web', {...base, stale: {time: '14:02', reason: 'Could not be read.'}});
assert.equal(stale.stale, true); assert.equal(stale.meta[0].text, 'As of 14:02');
const quiet = {...doc, traffic: {...doc.traffic, projects: [], platform_requests: 0, other_requests: 0}};
const qw = S.usage('web', {...base, doc: quiet});
same(qw.items, []); same(qw.notes.map(n => n.text), ['No requests: blog, shop, wiki', 'No requests in the last 24 h.']);
// A full window reads "Last 24 h" and "in 24 h".
const full = {...doc, since: '2026-11-01T00:00:00Z', cpu: {...doc.cpu, covered_s: 86400}, traffic: {...doc.traffic, covered_s: 86400}};
assert.equal(S.usage('web', {...base, doc: full}).meta[0].text, 'Last 24 h');
assert.equal(S.usage('web', {...base, doc: full}).rest.l3, 'in 24 h');

// Staging: its own row and slice right after its project's, a lighter mix of the project's colour, never in System.
const stagingColor = S.stagingColor('var(--bm-series-2)');
assert.equal(stagingColor, 'color-mix(in oklab, var(--bm-series-2) 70%, var(--bm-surface-solid))');
const sm = S.memory({used: 5 * GB, total: 8 * GB, colors, users: [{name: 'blog', value: 2 * GB}, {name: 'blog', env: 'staging', value: 0.5 * GB},
  {name: 'shop', value: 2.2 * GB}, {name: 'wiki', value: 0}, {name: 'wiki', env: 'staging', value: null, reason: 'Starting.'}], sys: []});
same(sm.items.map(i => [i.key, i.label]), [['p:blog', 'blog'], ['s:blog', 'blog · staging'], ['p:shop', 'shop'], ['system', 'System'], ['free', 'Free']]);
assert.equal(sm.items[1].color, S.stagingColor(colors.get('blog'))); assert.equal(sm.items[1].name, 'blog');
assert.equal(sm.items.find(i => i.key === 'system').value, 0.3 * GB);   // used minus production and staging
same(sm.notes.map(n => n.text), ['Not measured: wiki · staging', 'Production stopped: wiki']);   // its staging runs, so say which part stopped
assert.equal(sm.lookup.get('s:wiki').label, 'wiki · staging'); assert.match(sm.items[1].tip, /^Staging: /);
// Grouping keeps a project's rows together: whole projects take slices while they fit in 5; Other holds 2 rows or more.
const rowsOf = (name, prod, stg) => [{name, value: prod}, ...(stg == null ? [] : [{name, env: 'staging', value: stg}])];
const g7 = S.group([...rowsOf('a', 50, 40), ...rowsOf('b', 60), ...rowsOf('c', 30, 5), ...rowsOf('d', 20), ...rowsOf('e', 10)]);
same(g7.own.map(r => [r.name, r.env || 'production']), [['a', 'production'], ['a', 'staging'], ['b', 'production'], ['c', 'production'], ['c', 'staging']]);
same(g7.other.map(r => r.name), ['d', 'e']);
const tight = S.group([...rowsOf('a', 9), ...rowsOf('b', 8), ...rowsOf('c', 7), ...rowsOf('d', 6), ...rowsOf('e', 3, 2.5), ...rowsOf('f', 1)]);
same(tight.own.map(r => r.name), ['a', 'b', 'c', 'd']); same(tight.other.map(r => r.name + (r.env ? '·s' : '')), ['e', 'e·s', 'f']);
for (const gr of [g7, tight]) assert.ok(gr.other.length === 0 || gr.other.length >= 2);
assert.equal(S.group([...rowsOf('a', 9, 1), ...rowsOf('b', 8, 1), ...rowsOf('c', 7)]).other.length, 0);   // 5 rows: all own
// Usage: a user project's staging rows are its own; a system project's are part of boxmunge on Traffic.
const sdoc = {...doc, traffic: {...doc.traffic, projects: [...doc.traffic.projects, {project: 'blog', env: 'staging', requests: 500, bytes_out: 2e6},
  {project: 'dashboard', env: 'staging', requests: 50, bytes_out: 1e6}].sort((a, b) => a.project.localeCompare(b.project) || a.env.localeCompare(b.env))}};
const sw = S.usage('web', {...base, doc: sdoc});
same(sw.items.map(i => [i.key, i.value]), [['p:blog', 3000], ['s:blog', 500], ['p:shop', 1000], ['platform', 300], ['unmatched', 950]]);
assert.equal(sw.items[1].extra, '2.0 MB'); assert.match(sw.items[1].tip, /^Staging: 500 requests/);
same(sw.items.find(i => i.key === 'platform').children.map(c => [c.label, c.value]), [['dashboard', 100], ['Dashboard and sign-in', 200]]);

console.log('starter_share ok');
