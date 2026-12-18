/* SPDX-License-Identifier: Apache-2.0 */
'use strict';
const assert = require('node:assert/strict'), fs = require('node:fs'), vm = require('node:vm');
let document;
class Element {
  constructor(tag = 'div') { this.tagName = tag.toUpperCase(); this.children = []; this.dataset = {}; this.style = {}; this.attributes = {}; this.listeners = new Map(); this.value = ''; this._text = ''; this.hidden = false; this.disabled = false; this.className = ''; this.classList = {toggle: (name, on) => { this.className = this.className.split(' ').filter(v => v && v !== name).concat(on ? [name] : []).join(' '); }}; }
  set textContent(v) { this._text = String(v); this.children = []; }
  get textContent() { return this._text + this.children.map(c => c.textContent).join(''); }
  get childNodes() { return this.children; }
  append(...values) { for (const v of values) { if (v.parentElement) v.remove(); v.parentElement = this; this.children.push(v); } }
  replaceChildren(...values) { this._text = ''; this.children = []; this.append(...values); }
  get parentNode() { return this.parentElement; }
  replaceWith(next) { const p = this.parentElement; p.children[p.children.indexOf(this)] = next; next.parentElement = p; }
  remove() { this.parentElement.children = this.parentElement.children.filter(c => c !== this); }
  setAttribute(k, v) { this.attributes[k] = String(v); }
  removeAttribute(k) { delete this.attributes[k]; }
  getAttribute(k) { return this.attributes[k]; }
  addEventListener(k, fn) { if (!this.listeners.has(k)) this.listeners.set(k, []); this.listeners.get(k).push(fn); }
  async emit(k, extras = {}) { const e = {target: this, type: k, preventDefault() {}, stopImmediatePropagation() { this.stopped = true; }, ...extras}; for (const fn of this.listeners.get(k) || []) { await fn(e); if (e.stopped) break; } return e; }
  all() { return this.children.flatMap(c => [c, ...c.all()]); }
  matches(s) { if (s[0] === '.') return this.className.split(' ').includes(s.slice(1)); if (s[0] === '[') return Object.hasOwn(this.dataset, s.slice(6, -1).replace(/-([a-z])/g, (_, c) => c.toUpperCase())); return this.tagName === s.toUpperCase(); }
  querySelectorAll(s) { return this.all().filter(c => s.split(',').some(part => c.matches(part.trim()))); }
  querySelector(s) { return this.querySelectorAll(s)[0] || null; }
  closest(s) { return this.matches(s) ? this : this.parentElement?.closest(s); }
  contains(el) { return this === el || this.all().includes(el); }
  click() { return this.emit('click'); }
  focus() { document.activeElement = this; }
  scrollIntoView() { this.scrolled = true; }
  showModal() { this.open = true; }
  close() { this.open = false; }
  setPointerCapture(id) { this.capture = id; }
  releasePointerCapture() { this.capture = null; }
  getBoundingClientRect() { return {width: this.width || 1200, height: 200}; }
}
const nodes = new Map();
document = {createElement: tag => new Element(tag), activeElement: null, getElementById: id => nodes.get(id)};
const observations = [];
let reply = null;
const context = {document, URLSearchParams, console, Intl, Date, Blob, URL, setTimeout, clearTimeout,
  getComputedStyle: () => ({columnGap: '0px', rowGap: '0px', gridAutoRows: '160px'}),
  ResizeObserver: class { observe() {} },
  MutationObserver: class { constructor(fn) { this.callback = fn; } observe(target, options) { observations.push({target, options, callback: this.callback}); } }, addEventListener() {},
  fetch: async (path, init = {}) => { if (reply && init.method) { const r = reply; reply = null; return {ok: false, status: r.status, json: async () => ({ok: false, error: r.error}), text: async () => JSON.stringify(({ok: false, error: r.error}))}; }
    return {ok: true, json: async () => ({ok: true, data: {revision: 'r2', id: 'copy', json: '{"orders":42}'}}), text: async () => JSON.stringify(({ok: true, data: {revision: 'r2', id: 'copy', json: '{"orders":42}'}}))}; }};
context.window = context; vm.createContext(context);
for (const file of ['layout.js', 'panels/stat.js', 'panels/action.js', 'panels/chart.js', 'editor-strings.js', 'editor-grid.js', 'editor-form.js', 'editor.js']) vm.runInContext(fs.readFileSync('plugins/dashboard-starter/' + file, 'utf8'), context, {filename: file});
const BM = context.BM, S = BM.editorStrings;
BM.register({name: 'custom', sources: ['app'], optionsSchema: {properties: {show: {type: 'string'}, format: {enum: ['number', 'text']}, kind: {enum: ['line', 'bar']}, enabled: {type: 'boolean'}, count: {type: 'integer', minimum: 1, maximum: 5}}}, render(body, data, spec) { body.append(BM.node('p', spec.title)); }});
const clone = value => JSON.parse(JSON.stringify(value));
const spec = (id, x, y) => ({id, type: 'stat', title: id, at: {x, y, w: 3, h: 1}, source: {box: 'health.get'}, ext: {vendor: [false, {keep: '@scope'}]}, future: {keep: 4}});
const record = {id: 'shop', revision: 'r1', differs: true, status: 'override', document: {format: 'boxmunge.layout/1', id: 'shop', title: 'Shop', grid: {columns: 12, density: 'regular'}, ext: {root: [1, null]}, future: 'keep', panels: [spec('first', 0, 0), spec('second', 6, 0), {...spec('act', 0, 3), type: 'action', source: undefined, action: 'project.pause', params: {project: 'shop'}}]}};
const ctx = {projects: [{project: 'shop'}], project: 'shop', snapshot: {health: {value: 42}}, catalog: {actions: [{name: 'project.pause', risk: 'low', project_tiers: {shop: 'manage'}}]}};
const button = (root, text) => root.all().find(n => n.tagName === 'BUTTON' && (n.textContent === text || text === S.edit && n.textContent === S.done));
const field = (root, name) => root.all().find(n => n.name === name);
const tick = () => new Promise(setImmediate);

(async () => {
  const failures = [];
  async function check(name, fn) { try { await fn(); } catch (error) { failures.push(name + ': ' + error.message.split('\n')[0]); } }
  await check('Enter while catalogue is pending', async () => {
    const parent = new Element(); let finish, submitted = 0, prevented = false;
    const pending = BM.editorForm.panel(parent, BM.types.get('custom'), null, ctx,
      () => new Promise(resolve => { finish = resolve; }), () => { submitted++; }, () => {}, () => {});
    field(parent, 'title').value = 'Unsaved title';
    // Enter in a single text input invokes the form's implicit submit default action.
    const form = parent.querySelector('form');
    await form.emit('submit', {submitter: null, preventDefault() { prevented = true; }});
    finish({data: [], actions: []}); await pending;
    assert.equal(prevented, true, 'implicit submit must be cancelled before the catalogue loads');
    assert.equal(submitted, 0);
  });
  await check('Enter while initial source read is pending', async () => {
    const parent = new Element(); let finish, prevented = false, submitted = 0;
    const existing = {...spec('value', 0, 0), show: 'value'};
    const pending = BM.editorForm.panel(parent, BM.types.get('stat'), existing, {...ctx, snapshot: {}},
      async path => path.startsWith('/api/app-catalog') ? {data: [], actions: []} : new Promise(resolve => { finish = resolve; }),
      () => { submitted++; }, () => {}, () => {});
    await tick(); await parent.querySelector('form').emit('submit', {preventDefault() { prevented = true; }});
    finish({value: 42}); await pending;
    assert.equal(prevented, true, 'implicit submit must be cancelled before the initial source read'); assert.equal(submitted, 0);
  });
  async function setup(reload = async () => {}) {
    const host = new Element(), grid = new Element(), item = clone(record); let control;
    const draw = async () => { await BM.renderLayout(control.viewRecord(item), grid, {...ctx, editing: control.editing}); control.rendered(); };
    control = BM.createEditor({host, grid, container: new Element(), context: () => ctx, render: draw, reload});
    control.viewRecord(item); await button(host, S.edit).click(); await tick();
    await grid.children[0].emit('keydown', {key: 'ArrowRight'});
    return {host, grid, control};
  }
  await check('Discard cannot race Save and exit', async () => {
    let finish, nexts = 0;
    const {host, control} = await setup(() => new Promise(resolve => { finish = resolve; }));
    await control.leave(() => { nexts++; }); const dialog = host.querySelector('dialog');
    const originalFetch = context.fetch; let send;
    context.fetch = (...args) => new Promise(resolve => { send = async () => resolve(await originalFetch(...args)); });
    const saving = button(dialog, S.saveExit).click();
    try {
      assert.equal(control.busy, true);
      assert.equal(dialog.querySelectorAll('button').every(control => control.disabled), true);
      await button(dialog, S.cancel).click(); assert.equal(dialog.open, true);
      await dialog.emit('cancel'); assert.equal(dialog.open, true);
      await button(dialog, S.discard).click();
      assert.equal(dialog.open, true, 'Discard must keep the saving dialog open'); assert.equal(nexts, 0);
      await send(); await tick();
      await button(dialog, S.discard).click(); assert.equal(nexts, 0, 'Discard must also wait for reload');
      finish(); await saving; assert.equal(nexts, 1);
    } finally { context.fetch = originalFetch; }
  });
  await check('leave respects an existing dialog', async () => {
    const {host, control} = await setup(); let first = 0, second = 0;
    await control.leave(() => { first++; }); await control.leave(() => { second++; });
    const dialog = host.querySelector('dialog');
    assert.equal(dialog.querySelectorAll('button').filter(b => b.textContent === S.saveExit).length, 1);
    await button(dialog, S.saveExit).click(); assert.equal(first, 1); assert.equal(second, 0);
  });
  await check('overflow updates on retained panel completion', async () => {
    const {grid, control} = await setup(), body = grid.children[0].querySelector('.bm-panel__body');
    body.clientHeight = 100; body.scrollHeight = 200; control.rendered();
    assert.equal(grid.children[0].querySelector('.bm-editor-overflow').hidden, false);
    body.scrollHeight = 80; control.rendered();
    assert.equal(grid.children[0].querySelector('.bm-editor-overflow').hidden, true);
    assert.equal(grid.children[0].querySelectorAll('.bm-editor-overflow').length, 1);
  });
  await check('overflow follows content changes without a render hook', async () => {
    const {grid} = await setup(), body = grid.children[0].querySelector('.bm-panel__body');
    const observer = observations.find(item => item.target === grid && !item.options.attributes);
    assert.ok(observer, 'content changes need an observer that does not observe hint attributes');
    assert.equal(observer.options.childList, true); assert.equal(observer.options.characterData, true);
    assert.equal(observer.options.subtree, true);
    body.clientHeight = 100; body.scrollHeight = 250; observer.callback();
    assert.equal(grid.children[0].querySelector('.bm-editor-overflow').hidden, false);
    body.scrollHeight = 80; observer.callback();
    assert.equal(grid.children[0].querySelector('.bm-editor-overflow').hidden, true);
  });
  await check('already shipped is distinct from revision conflict', async () => {
    const {host} = await setup();
    reply = {status: 409, error: {code: 'already_shipped', message: 'Already the shipped layout; nothing to revert.'}};
    await button(host, S.revert).click(); await button(host.querySelector('dialog'), S.revert).click();
    assert.match(host.textContent, /Already the shipped layout/); assert.doesNotMatch(host.textContent, /changed elsewhere/);
    assert.equal(button(host, S.keepMine), undefined);
  });
  assert.deepEqual(failures, []);
  console.log('Editor round 4: early Enter, single exit, retained overflow and already-shipped response passed');
})().catch(error => { console.error(error); process.exitCode = 1; });
