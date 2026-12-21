/* SPDX-License-Identifier: Apache-2.0 */
'use strict';
const fs = require('node:fs'), vm = require('node:vm'), assert = require('node:assert/strict');
class Element {
  constructor(tag = 'div') { this.tagName = tag.toUpperCase(); this.children = []; this.dataset = {}; this.style = {}; this.attributes = {}; this._text = ''; this.hidden = false; }
  get childNodes() { return this.children; }
  set textContent(value) { this._text = String(value); this.children = []; }
  get textContent() { return this._text + this.children.map(child => child.textContent).join(''); }
  append(...items) { for (const item of items) { item.parent = this; this.children.push(item); } }
  replaceChildren(...items) { this._text = ''; this.children = []; this.append(...items); }
  replaceWith(next) { this.parent.children[this.parent.children.indexOf(this)] = next; next.parent = this.parent; }
  remove() { if (this.parent) this.parent.children.splice(this.parent.children.indexOf(this), 1); }
  setAttribute(key, value) { this.attributes[key] = value; }
  getAttribute(key) { return this.attributes[key]; }
  addEventListener() {}
  all() { return this.children.flatMap(child => [child, ...child.all()]); }
  querySelectorAll(selector) { return this.all().filter(child => selector === '*' || selector.split(',').some(s => s.trim().startsWith('.') ? child.className?.split(' ').includes(s.trim().slice(1)) : child.tagName === s.trim().toUpperCase())); }
  querySelector(selector) { return this.querySelectorAll(selector)[0] || null; }
}
const tick = async () => { for (let i = 0; i < 20; i++) await new Promise(setImmediate); };
function spec(id, type, source, extra = {}) { return {id, type, title: id, at: {x: 0, y: 0, w: 4, h: 1}, source, ...extra}; }
async function scenario({theme = 'graphite', days = 6, endAt = null, expired = false, fail = false, hangAt = null, terminal = 401, html = false, badGrid = false, badPanel = false, refuse = 422} = {}) {
  const nodes = new Map(), timers = new Map(), calls = [], errors = [];
  const get = id => { if (!nodes.has(id)) nodes.set(id, new Element()); return nodes.get(id); };
  const panels = [spec('value', 'stat', {app: 'shop', data: 'summary'}, {show: 'totals.orders', format: 'number'}),
    spec('health', 'health-strip', {box: 'health.get'}), spec('status', 'status-grid', {box: 'status.get'}),
    spec('jobs', 'timeline', {box: 'jobs.list'}), spec('table', 'table', {app: 'shop', data: 'summary'}),
    spec('project', 'table', {box: 'project.get', project: 'shop'}),
    spec('chart', 'chart', {app: 'shop', data: 'series'}, {show: 'point'}),
    spec('sparkline', 'sparkline', {app: 'shop', data: 'series'}, {show: 'point'}),
    spec('feed', 'feed', {app: 'shop', data: 'events'}),
    spec('denied', 'table', {box: 'security.project'}), spec('heading', 'heading', {box: 'status.get'}),
    {...spec('action', 'action'), source: undefined, action: 'project.pause', risk: 'high'}];
  for (const panel of panels) delete panel.source;
  if (badPanel) panels[0].at.w = '4; color:red';
  const data = {value: {rows: [{'totals.orders': 42}], omitted_fields: 1, notice: '1 fields not shown on a status screen'},
    health: {checks: [{status: 'ok'}]}, status: {projects: [{status: 'healthy'}]}, jobs: {jobs: [{id: 'j', action: 'project.backup', state: 'running'}]},
    project: {project: 'shop', lifecycle: 'deployed', health: {status: 'ok'}},
    chart: {rows: [{point: 2}, {point: 4}]}, sparkline: {rows: [{point: 2}, {point: 4}]}, feed: {rows: [{message: 'Updated'}]},
    table: {rows: [{orders: 42}], omitted_fields: 0}, heading: {projects: []}};
  const c = {document: {getElementById: get, head: new Element('head'), createElement: tag => new Element(tag), createElementNS: (ns, tag) => new Element(tag)},
    Date, Intl, Math: Object.assign(Object.create(Math), {random: () => 0.5}), // fixed jitter: polls are exactly 15 s minus elapsed
     URLSearchParams, AbortController, console: {error: e => errors.push(e), log() {}},
    setTimeout: (fn, ms) => { const id = {}; timers.set(id, {fn, ms}); return id; }, clearTimeout: id => timers.delete(id),
    setInterval: () => { throw Error('Use a cancellable poll timeout'); }, clearInterval() {},
    fetch: async (path, options) => {
      calls.push(path); assert.equal(options.redirect, 'error');
      if (path === hangAt) return new Promise((resolve, reject) => options.signal.addEventListener('abort', () => reject(Error('Read timed out'))));
      if (path === endAt) return {status: terminal, ok: false, headers: {get: () => 'text/html'}, text: async () => '<h1>Ended</h1>'};
      if ((typeof fail === 'function' ? fail(path) : fail && path.endsWith('/value'))) throw Error('Read unavailable');
      if (html) return {status: 503, ok: false, text: async () => '<h1>private HTML</h1>'};
      const layout = {document: {id: 'office', title: 'Office', grid: {columns: badGrid ? '12); color:red' : 12, density: 'regular'}, panels}};
      const value = path.endsWith('/layout') ? {layout, appearance: {theme, mode: 'dark'}, expires: new Date(Date.now() + days * 86400000).toISOString()} : data[path.split('/').pop()];
      const envelope = expired ? {ok: false, error: {code: 'wall_expired'}} : path.endsWith('/denied') ? {ok: false, error: {code: 'forbidden', message: 'Not shown on a status screen; sensitive reads need a passkey each time.'}} : {ok: true, data: value};
      return {status: path.endsWith('/denied') ? refuse : 200, ok: true, headers: {get: () => 'application/json'}, text: async () => JSON.stringify(envelope)};
    }};
  c.window = c; vm.createContext(c);
  for (const name of ['layout.js', ...['stat', 'chart', 'sparkline', 'heading', 'health-strip', 'status-grid', 'table', 'timeline', 'feed'].map(n => 'panels/' + n + '.js'), 'wall.js']) {
    vm.runInContext(fs.readFileSync('plugins/dashboard-starter/' + name, 'utf8'), c, {filename: name});
  }
  await tick(); return {get, timers, calls, errors, c};
}
(async () => {
  for (const theme of ['graphite', 'fathom', 'sodium', 'phosphor']) {
    const s = await scenario({theme});
    assert.deepEqual(s.errors, []); assert.equal(s.get('wall').dataset.theme, theme);
    const grid = s.get('wall-grid'); assert.match(grid.textContent, /42/); assert.match(grid.textContent, /1 fields not shown/);
    assert.match(grid.textContent, /passkey each time/); assert.match(grid.textContent, /Run this from the dashboard/);
    // Panels show words, never JSON, raw enums or check ids.
    assert.doesNotMatch(grid.textContent, /[{}[\]"]|\bhealthy\b|\bsucceeded\b|project\.backup/);
    assert.equal(grid.querySelectorAll('pre').length, 0);
    assert.match(grid.textContent, /Running/); assert.match(grid.textContent, /Back up/i);
    for (const panel of grid.children) if (panel.dataset.panelId !== 'denied') assert.notEqual(panel.dataset.state, 'broken', panel.textContent);
    assert.doesNotMatch(grid.children.find(p => p.dataset.panelId === 'project').textContent, /Staging|Release/);
    assert.equal(grid.querySelectorAll('button,a,input,details,summary,select').length, 0);
    assert.match(s.get('wall-expiry').textContent, /This status screen stops on .+\. Extend it from the dashboard\./);
    assert.equal(s.get('wall-expiry').hidden, false);
    assert.equal(s.calls.filter(p => p.endsWith('/action')).length, 0);
    assert.ok(s.calls.every(p => /^\/api\/wall\/(layout|panel\/[a-z]+)$/.test(p)));
    const poll = [...s.timers.values()].find(t => t.ms > 12000 && t.ms <= 16500); assert.ok(poll); await poll.fn(); await tick();
    assert.equal(s.calls.filter(p => p === '/api/wall/layout').length, 2);
  }
  assert.equal((await scenario({days: 8})).get('wall-expiry').hidden, true);
  for (const options of [{endAt: '/api/wall/layout'}, {endAt: '/api/wall/panel/health'}, {expired: true}, {endAt: '/api/wall/layout', terminal: 403}, {endAt: '/api/wall/panel/health', terminal: 403}]) {
    const s = await scenario(options); assert.equal(s.timers.size, 0); assert.match(s.get('wall-state').textContent, /This status screen (was turned off by the owner|has expired)/);
    assert.equal(s.get('wall-grid').children.length, 0);
    assert.ok(!s.calls.includes('/api/wall/panel/table'), 'ended responses cancel queued reads');
  }
  for (const refuse of [422, 403]) {
    const refused = await scenario({refuse});
    for (let poll = 0; poll < 7; poll++) {
      const [id, timer] = [...refused.timers.entries()].find(([, t]) => t.ms !== 20000 && t.ms > 10000); refused.timers.delete(id); await timer.fn(); await tick();
    }
    assert.ok(refused.timers.size > 0, 'a refused panel never ends the screen');
    assert.match(refused.get('wall-grid').textContent, /passkey each time/); assert.match(refused.get('wall-grid').textContent, /42/);
    assert.ok([...refused.timers.values()].every(t => t.ms <= 16500), 'refused panels do not slow polling');
  }
  const malformed = await scenario({badPanel: true});
  assert.match(malformed.get('wall-grid').textContent, /invalid.*position/i);
  assert.ok(!malformed.calls.includes('/api/wall/panel/value'));
  assert.match((await scenario({badGrid: true})).get('wall-state').textContent, /invalid.*grid/i);
  for (const options of [{html: true}, {fail: path => path.endsWith('/value')}]) {
    const failing = await scenario(options);
    if (options.html) assert.match(failing.get("wall-state").textContent + failing.get("wall-grid").textContent, /restarting/);
    assert.doesNotMatch(failing.get('wall-state').textContent, /Unexpected token|private HTML/);
    let delay = 0;
    for (let attempt = 1; attempt < 5; attempt++) {
      const [id, timer] = [...failing.timers.entries()].find(([, t]) => t.ms !== 20000 && t.ms > 10000);
      assert.ok(timer.ms > delay, 'Consecutive failed polls use growing delays'); delay = timer.ms;
      failing.timers.delete(id); await timer.fn(); await tick();
    }
    assert.equal(failing.timers.size, 0);
    assert.equal(failing.get('wall-state').textContent, 'This status screen lost contact with the box. Reload to try again.');
  }
  const s = await scenario({fail: true}); assert.match(s.get('wall-grid').textContent, /Updating/); assert.ok([...s.timers.values()].some(t => t.ms > 24000 && t.ms <= 33000));
  const custom = await scenario({theme: 'custom'}); assert.equal(custom.c.document.head.children.at(-1).href, '/wall/theme/custom.css');
  let failing = false;
  const stale = await scenario({fail: path => failing && path.endsWith('/value')});
  failing = true;
  await [...stale.timers.values()].find(t => t.ms > 12000 && t.ms <= 16500).fn(); await tick();
  const retained = stale.get('wall-grid').children.find(panel => panel.dataset.panelId === 'value');
  assert.equal(retained.dataset.state, 'stale'); assert.match(retained.textContent, /42/); assert.match(retained.textContent, /Stale.*Updating/);
  const link = custom.c.document.head.children.at(-1); link.onload(); assert.equal(custom.get('wall').dataset.theme, 'custom');
  link.onerror(); assert.equal(custom.get('wall-theme-state').hidden, false);
  assert.equal(custom.get('wall').dataset.theme, 'graphite', 'a failed stylesheet uses readable default tokens');
  const hanging = await scenario({hangAt: '/api/wall/layout'});
  const deadline = [...hanging.timers.values()].find(t => t.ms === 20000); assert.ok(deadline);
  deadline.fn(); await tick(); assert.match(hanging.get('wall-state').textContent, /Updating/);
  assert.ok([...hanging.timers.values()].some(t => t.ms > 24000 && t.ms <= 33000));
  console.log('Starter wall: four themes, projections, read-only panels, expiry, 15 s polling, ended cancellation and failures passed');
})().catch(error => { console.error(error); process.exitCode = 1; });
