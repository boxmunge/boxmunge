/* SPDX-License-Identifier: Apache-2.0 */
'use strict';
const fs = require('node:fs'), vm = require('node:vm'), assert = require('node:assert/strict');
class Element {
  constructor(tag = 'div') { this.tagName = tag.toUpperCase(); this.children = []; this.dataset = {}; this.style = {}; this.attributes = {}; this.listeners = new Map(); this._text = ''; }
  get childNodes() { return this.children; }
  get parentNode() { return this.parent; }
  set textContent(value) { this._text = String(value); this.children = []; }
  get textContent() { return this._text + this.children.map(child => child.textContent).join(''); }
  append(...items) { for (const item of items) { item.parent = this; this.children.push(item); } }
  replaceChildren(...items) { this._text = ''; this.children = []; this.append(...items); }
  replaceWith(next) { this.parent.children[this.parent.children.indexOf(this)] = next; next.parent = this.parent; }
  setAttribute(key, value) { this.attributes[key] = value; }
  getAttribute(key) { return this.attributes[key]; }
  addEventListener(name, fn) { this.listeners.set(name, fn); }
  querySelectorAll(selector) { return this.children.flatMap(child => [child, ...child.querySelectorAll('*')]).filter(child => selector === '*' || (selector.startsWith('.') ? child.className?.split(' ').includes(selector.slice(1)) : child.tagName === selector.toUpperCase())); }
  querySelector(selector) { return this.querySelectorAll(selector)[0]; }
}
const tick = () => new Promise(setImmediate);
(async () => {
  const timers = new Map(), callbacks = [], events = [];
  const c = {document: {createElement: tag => new Element(tag)}, URLSearchParams, AbortController, Date, Intl, console,
    CustomEvent: class { constructor(type) { this.type = type; } }, dispatchEvent: event => events.push(event.type),
    setTimeout: (fn, ms) => { const token = {}; timers.set(token, {fn, ms}); return token; }, clearTimeout: token => timers.delete(token)};
  c.window = c; vm.createContext(c);
  vm.runInContext(fs.readFileSync('plugins/dashboard-starter/layout.js', 'utf8'), c);
  let finish, aborted = false, retry = 0, timeouts = 0, current = true, slowPanel;
  c.fetch = (path, options) => new Promise(resolve => { options.signal.addEventListener('abort', () => { aborted = true; }); finish = () => resolve({ok: true, status: 200, text: async () => JSON.stringify({ok: true, data: {value: 99}})}); });
  c.BM.register({name: 'slow', optionsSchema: {}, sources: ['box'], render(body, value) { body.append(c.BM.node('p', value.value)); }});
  const spec = id => ({id, type: 'slow', title: id, at: {x: 0, y: 0, w: 6, h: 1}, source: {box: 'project.get', project: 'shop'}});
  const grid = new Element(), record = {document: {grid: {columns: 12}, panels: [spec('a'), spec('b')]}};
  const context = {projects: [{project: 'shop'}], catalog: {actions: []}, current: () => current,
    panelReady: () => callbacks.push(grid.children.length), onTimeout: spec => { timeouts++; slowPanel = spec?.title; }, retry: () => retry++};
  const pending = c.BM.renderLayout(record, grid, context);
  await tick();
  assert.equal(callbacks.length > 0, true, 'editor hooks run before slow reads finish');
  const deadline = [...timers.values()].filter(timer => timer.ms <= 10000);
  assert.ok(deadline.length, 'each render has a bounded wait');
  for (const timer of deadline) timer.fn();
  await pending;
  assert.equal(grid.attributes['aria-busy'], 'false');
  assert.match(grid.textContent, /taking longer|did not finish/i);
  assert.equal(timeouts, 1); assert.equal(aborted, true, 'timed out reads are cancelled before retry');
  assert.equal(slowPanel, 'a', 'the grid banner can name the panel that reached its deadline');
  grid.querySelector('button').listeners.get('click')(); assert.equal(retry, 1);
  const before = grid.textContent; finish(); await tick(); assert.equal(grid.textContent, before, 'late reads cannot overwrite the timeout');
  c.fetch = async () => ({ok: true, status: 200, text: async () => JSON.stringify({ok: true, data: {value: 42}})});
  await c.BM.renderLayout(record, grid, context); assert.match(grid.textContent, /42/); assert.equal(grid.attributes['aria-busy'], 'false');
  // API failures retain structured permission information for the source picker.
  c.fetch = async () => ({ok: false, status: 403, text: async () => JSON.stringify({ok: false, error: {code: 'forbidden', message: 'Add plugins: allow'}})});
  await assert.rejects(c.BM.api('/api/app-catalog'), error => error.code === 'forbidden' && error.status === 403);
  // Cancelling a read still in the browser queue must not send it later.
  const sent = [], releases = [];
  c.fetch = path => { sent.push(path); return new Promise(resolve => releases.push(() => resolve({ok: true}))); };
  const first = c.BM.get('/one'), second = c.BM.get('/two'), controller = new AbortController();
  const queued = c.BM.get('/cancelled', {signal: controller.signal});
  controller.abort(); await assert.rejects(queued, error => error.name === 'AbortError');
  releases[0](); releases[1](); await Promise.all([first, second]);
  assert.deepEqual(sent, ['/one', '/two']);
  console.log('Starter render wait: early hooks, deadline, cancellation, late completion, retry and structured errors passed');
})().catch(error => { console.error(error); process.exitCode = 1; });
