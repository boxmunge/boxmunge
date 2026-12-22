/* SPDX-License-Identifier: Apache-2.0 */
'use strict';
// Box readings in layouts: BM.select paths, ready-made readings, the usage/metrics read query, and the donut panel.
const assert = require('node:assert/strict'), fs = require('node:fs'), vm = require('node:vm');
class Element {
  constructor(tag) { this.tagName = tag.toUpperCase(); this.children = []; this.dataset = {}; this.attributes = {}; this.className = ''; this._text = '';
    const style = {}; this.style = {setProperty: (key, value) => { style[key] = value; }, get: key => style[key]}; }
  set textContent(value) { this._text = String(value); this.children = []; } get textContent() { return this._text + this.children.map(c => c.textContent).join(''); }
  get childNodes() { return this.children; }
  append(...values) { this.children.push(...values); } replaceChildren(...values) { this.children = []; this._text = ''; this.append(...values); }
  setAttribute(key, value) { this.attributes[key] = String(value); } addEventListener() {}
  all() { return this.children.flatMap(c => [c, ...c.all()]); }
  querySelector(selector) { return this.byClass(selector.slice(1))[0] || null; }
  byClass(name) { return this.all().filter(c => (c.className || c.attributes.class || '').split(' ').includes(name)); }
}
const fetched = [];
const context = {MutationObserver: class { observe() {} }, setInterval: () => 1, clearInterval() {}, console, Intl, Date, URLSearchParams, setTimeout, clearTimeout,
  AbortController, document: {createElement: tag => new Element(tag), createElementNS: (ns, tag) => new Element(tag)},
  fetch: async path => { fetched.push(path); return {ok: true, status: 200, text: async () => JSON.stringify({ok: true, data: context.reply})}; }};
context.window = context; vm.createContext(context);
for (const name of ['layout.js', 'share-model.js', ...fs.readdirSync('plugins/dashboard-starter/panels').map(n => 'panels/' + n)])
  vm.runInContext(fs.readFileSync('plugins/dashboard-starter/' + name, 'utf8'), context, {filename: name});
const BM = context.BM, plain = v => JSON.parse(JSON.stringify(v));

(async () => {
  // select: dotted paths, list indexes (-1 is the last), and a name after a list reads that field of every item
  const metrics = {samples: [{at: 100, box: {cpu_pct: 10}, projects: [{project: 'a'}]}, {at: 160, box: {cpu_pct: 30}, projects: [{project: 'b'}]}]};
  assert.equal(BM.select(metrics, 'samples.-1.box.cpu_pct'), 30);
  assert.equal(BM.select(metrics, 'samples.0.box.cpu_pct'), 10);
  assert.deepEqual(plain(BM.select(metrics, 'samples.box.cpu_pct')), [{t: 100, v: 10}, {t: 160, v: 30}]);
  assert.deepEqual(plain(BM.select(metrics, 'samples.-1.projects')), [{project: 'b'}]);
  assert.deepEqual(plain(BM.select({xs: ['a', 'b']}, 'xs.length')).map(p => p.t), [0, 1]); // a string's inherited `at` is not a time
  assert.equal(BM.select(metrics, 'samples.nothing.here').every(p => p.v === undefined), true);
  assert.equal(BM.select(metrics, ''), metrics);
  assert.equal(BM.select({a: {b: 1}}, 'a.b'), 1); assert.equal(BM.select({a: null}, 'a.b'), undefined);
  assert.equal(BM.select(JSON.parse('{"__proto__":{"x":1}}'), '__proto__.x'), 1); // an own key is still read
  assert.equal(BM.select({a: 1}, '__proto__'), undefined); assert.equal(BM.select({a: 1}, 'constructor'), undefined);
  assert.equal(BM.select({a: 'text'}, 'a.length'), undefined);
  const traffic = {windows: [{window: '15m'}, {window: '24h', box: {requests: 9, status: {'5xx': 2}}, series: [{at: 1, box: {requests: 4, '5xx': 1}}, {at: 2, box: {requests: 5, '5xx': 1}}]}]};
  assert.equal(BM.select(traffic, 'windows.1.box.status.5xx'), 2);
  assert.deepEqual(plain(BM.select(traffic, 'windows.1.series.box.requests')), [{t: 1, v: 4}, {t: 2, v: 5}]);

  // chart and sparkline plot a mapped series; a stat reads the latest sample
  const body = new Element('div'), ctx = {node: BM.node, protectedText: BM.protectedText};
  BM.types.get('chart').render(body, metrics, {title: 'CPU', show: 'samples.box.cpu_pct', format: 'percent'}, ctx);
  assert.match(body.all().find(n => n.tagName === 'DESC').textContent, /Min: 10%\. Max: 30%\. Last: 30%/);
  const stat = new Element('div'); BM.types.get('stat').render(stat, metrics, {title: 's', show: 'samples.-1.box.cpu_pct', format: 'percent'}, ctx);
  assert.equal(stat.textContent, '30%');

  // readings: each panel type is offered the ones that fit; every one reads through a route and names a screen-safe source
  for (const type of ['stat', 'chart', 'sparkline', 'table', 'donut']) {
    const list = BM.readingsFor(type); assert.ok(list.length > 0, type);
    for (const item of list) {
      assert.ok(BM.readRoutes[item.source.box], item.label); assert.ok(BM.READING_SOURCES.has(item.source.box));
      assert.match(item.defaults.show, /^[a-zA-Z0-9_.-]{1,128}$/, 'show must pass the layout schema');
      assert.ok(!('project' in (item.params || {})), 'no project parameter on a reading');
    }
  }
  assert.deepEqual(plain(BM.readingsFor('heading')), []);
  assert.ok(BM.readingsFor('donut').every(item => item.source.box === 'usage.get' && ['24h', '7d', '30d'].includes(item.params.window)));
  assert.ok(BM.readingsFor('chart').every(item => item.defaults.format));

  // a usage reading sends its window; a project goes along for metrics; other reads send the project only
  let grid = new Element('section');
  const read = (panel, extra = {}) => BM.renderLayout({document: {grid: {columns: 12, density: 'regular'}, panels: [
    {id: 'p', title: 'T', at: {x: 0, y: 0, w: 6, h: 2}, ...panel}]}}, (grid = new Element('section')), {projects: [{project: 'shop'}], snapshot: {}, catalog: {actions: []}, ...extra});
  const usage = {window: '24h', since: 0, covered_s: 86400,
    cpu: {projects: [{project: 'shop', env: 'production', cpu_seconds: 600}, {project: 'blog', env: 'production', cpu_seconds: 300}, {project: 'shop', env: 'staging', cpu_seconds: 100}],
      other_seconds: 100, total_busy_seconds: 1100, cpus: 2, covered_s: 86400},
    traffic: {projects: [{project: 'shop', env: 'production', requests: 1500, bytes_out: 4096}], platform_requests: 100, platform_bytes_out: 0, other_requests: 400, other_bytes_out: 0, covered_s: 86400}};
  context.reply = usage;
  await read({type: 'donut', source: {box: 'usage.get'}, params: {window: '7d'}, show: 'cpu_seconds'});
  assert.deepEqual(fetched.splice(0), ['/api/usage?window=7d']);
  const rows = grid.byClass('bm-donut__row');
  assert.equal(rows.length, 4, 'shop, blog, shop staging, other');
  assert.deepEqual(rows.map(r => r.children[1].textContent), ['shop', 'shop · staging', 'blog', 'Other']);
  const percents = rows.map(r => Number(/(\d+)%/.exec(r.children[2].textContent)[1]));
  assert.equal(percents.reduce((a, b) => a + b, 0), 100, 'whole percentages add up');
  assert.equal(grid.byClass('bm-donut__arc').length, 4);
  assert.match(grid.byClass('bm-donut__arc')[0].attributes['stroke-dasharray'], /^[\d.]+ [\d.]+$/);
  assert.equal(grid.byClass('bm-donut__swatch').length, 4);

  await read({type: 'donut', source: {box: 'usage.get'}, params: {window: '24h'}, show: 'requests'}); fetched.length = 0;
  assert.deepEqual(grid.byClass('bm-donut__row').map(r => r.children[1].textContent), ['shop', 'Other']);
  assert.match(grid.byClass('bm-donut__row')[0].children[2].textContent, /75% · 1\.5k/);
  await read({type: 'donut', source: {box: 'usage.get'}, params: {window: '24h'}, show: 'bytes_out'});
  assert.match(grid.textContent, /4\.0 KiB/);

  // owner-only names never reach text unescaped; a missing section or an unknown field is a broken panel with words
  context.reply = {...usage, cpu: {...usage.cpu, projects: [{project: '<b>x</b>', env: 'production', cpu_seconds: 5}]}};
  await read({type: 'donut', source: {box: 'usage.get'}, params: {window: '24h'}});
  assert.equal(grid.byClass('bm-donut__name')[0].dataset.protected, '');
  context.reply = {window: '24h'};
  await read({type: 'donut', source: {box: 'usage.get'}, params: {window: '24h'}});
  assert.match(grid.textContent, /needs usage data/);
  context.reply = usage;
  await read({type: 'donut', source: {box: 'usage.get'}, params: {window: '24h'}, show: 'bogus'});
  assert.match(grid.textContent, /does not support|Choose what the donut shares/);
  context.reply = {...usage, cpu: {...usage.cpu, covered_s: 0}};
  await read({type: 'donut', source: {box: 'usage.get'}, params: {window: '24h'}});
  assert.match(grid.textContent, /Waiting for the first reading/);
  context.reply = {...usage, cpu: {projects: [], other_seconds: 0, total_busy_seconds: 0, cpus: 2, covered_s: 100}};
  await read({type: 'donut', source: {box: 'usage.get'}, params: {window: '24h'}});
  assert.match(grid.textContent, /No CPU time in this period/);

  // metrics keep project and limit; the project goes only where the source names it
  context.reply = metrics; fetched.length = 0;
  await read({type: 'stat', source: {box: 'metrics.get', project: 'shop'}, params: {limit: 5}, show: 'samples.-1.box.cpu_pct'});
  assert.deepEqual(fetched.splice(0), ['/api/metrics?limit=5&project=shop']);
  await read({type: 'stat', source: {box: 'traffic.get'}, show: 'x'});
  assert.deepEqual(fetched.splice(0), ['/api/traffic']);

  // the wall loads the donut and its model, and the gate serves them
  const wall = fs.readFileSync('plugins/dashboard-starter/wall.html', 'utf8');
  assert.ok(wall.indexOf('share-model.js') < wall.indexOf('panels/donut.js'));
  assert.match(fs.readFileSync('plugins/dashboard-starter/wall.js', 'utf8'), /"feed", "donut"\]/);
  assert.match(fs.readFileSync('plugins/dashboard-starter/panels/donut.js', 'utf8').replace(/\/\*[\s\S]*?\*\//g, ''), /^(?![\s\S]*(animation|transition|setInterval|requestAnimationFrame))/);
  console.log('starter_boxreadings ok');
})().catch(error => { console.error(error); process.exitCode = 1; });
