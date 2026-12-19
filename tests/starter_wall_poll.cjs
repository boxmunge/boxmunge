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
(async () => {
  let slow = false;
  const layoutDoc = JSON.parse(fs.readFileSync('plugins/dashboard-starter/layouts/project-ops.json', 'utf8'));
  const nodes = new Map(), timers = new Map(), calls = [], errors = [];
  let now = Date.parse('2026-01-01T00:00:00Z');
  class Clock extends Date { constructor(...a) { super(...(a.length ? a : [now])); } static now() { return now; } }
  const get = id => { if (!nodes.has(id)) nodes.set(id, new Element()); return nodes.get(id); };
  const data = {release: {project: 'shop', lifecycle: 'deployed', health: {status: 'ok'}}, timeline: {project: 'shop', lifecycle: 'deployed', deploy: {deployed_at: '2026-01-01T00:00:00Z'}},
    backups: {backups: []}, events: {project: 'shop', lifecycle: 'deployed'}};
  const c = {document: {getElementById: get, head: new Element('head'), createElement: tag => new Element(tag), createElementNS: (ns, tag) => new Element(tag)},
    Date: Clock, Intl, URLSearchParams, AbortController, console: {error: e => errors.push(e), log() {}},
    setTimeout: (fn, ms) => { const id = {}; timers.set(id, {fn, due: now + ms, ms}); return id; }, clearTimeout: id => timers.delete(id),
    fetch: async path => {
      calls.push(path);
      if (slow && path.endsWith('/layout')) now += 14500; // a poll that nearly fills the 15 s cadence
      const value = path.endsWith('/layout') ? {layout: {document: layoutDoc}, appearance: {theme: 'graphite', mode: 'dark'}, expires: new Date(now + 30 * 86400000).toISOString()} : data[path.split('/').pop()];
      return {status: 200, ok: true, headers: {get: () => 'application/json'}, text: async () => JSON.stringify({ok: true, data: value})};
    }};
  c.window = c; vm.createContext(c);
  for (const name of ['layout.js', ...['stat', 'chart', 'sparkline', 'heading', 'health-strip', 'status-grid', 'table', 'timeline', 'feed'].map(n => 'panels/' + n + '.js'), 'wall.js']) {
    vm.runInContext(fs.readFileSync('plugins/dashboard-starter/' + name, 'utf8'), c, {filename: name});
  }
  await tick();
  const start = now, intervals = new Set();

  while (now - start < 600000) {
    const [id, timer] = [...timers.entries()].sort((a, b) => a[1].due - b[1].due)[0];
    assert.ok(timer.ms <= 16500 || timer.ms === 20000, 'normal polls keep the 15 s cadence within its jitter');
    if (timer.ms !== 20000) assert.ok(timer.ms >= 12000, 'jitter is at most 10 percent (less the time the poll took)'), intervals.add(timer.ms);
    now = Math.max(now, timer.due); timers.delete(id); await timer.fn(); await tick();
    assert.equal(get('wall-state').hidden, true, get('wall-state').textContent);
  }
  slow = true;
  const [slowId, slowTimer] = [...timers.entries()].sort((a, b) => a[1].due - b[1].due)[0];
  now = Math.max(now, slowTimer.due); timers.delete(slowId); await slowTimer.fn(); await tick();
  slow = false;
  const next = [...timers.values()].filter(t => t.ms !== 20000);
  assert.ok(next.length && next.every(t => t.ms >= 5000), 'a slow poll still leaves at least 5 s before the next');
  assert.deepEqual(errors, []);
  assert.ok(calls.filter(p => p === '/api/wall/layout').length >= 35, 'about 40 polls in 10 minutes');
  assert.equal(get('wall-grid').children.length, layoutDoc.panels.length);
  const broken = get('wall-grid').children.filter(panel => panel.dataset.state === 'broken').map(panel => panel.dataset.panelId);
  assert.deepEqual(broken, ['apps'], 'only the owner-dashboard app panel is unsupported on a status screen');
  assert.ok([...timers.values()].some(t => t.ms <= 16500), 'polling continues');
  assert.ok(intervals.size > 5, 'poll intervals are jittered so screens do not move in lockstep');
  console.log('Starter wall poll: project-ops screen survives 10 minutes of 15 s polling');
})().catch(error => { console.error(error); process.exitCode = 1; });
