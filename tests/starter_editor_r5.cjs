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
  removeAttribute(k) { delete this.attributes[k]; if (k === 'tabindex') this.tabIndex = -1; }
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
  for (const project of [undefined, null]) await check('unresolved scope: ' + project, async () => {
    const parent = new Element();
    await BM.editorForm.panel(parent, BM.types.get('custom'), {...spec('value', 0, 0), type: 'custom', source: {app: '@scope', data: 'stats'}}, {...ctx, project}, async () => ({data: [], actions: []}), () => {}, () => {}, () => {});
    assert.ok(parent.textContent.includes(S.unavailableBinding));
    assert.doesNotMatch(parent.textContent, /Project .*not allowed/);
  });
  await check('named project outside grant stays not allowed', async () => {
    const parent = new Element();
    await BM.editorForm.panel(parent, BM.types.get('custom'), {...spec('value', 0, 0), type: 'custom', source: {app: 'secret', data: 'stats'}}, ctx, async () => ({data: [], actions: []}), () => {}, () => {}, () => {});
    assert.match(parent.textContent, /Project secret is not allowed/);
  });
  await check('view mode drops retained panel tab stops immediately', async () => {
    const host = new Element(), grid = new Element(), item = clone(record); let control, retain = false;
    const draw = async () => { if (retain) return; await BM.renderLayout(control.viewRecord(item), grid, {...ctx, editing: control.editing}); control.rendered(); };
    control = BM.createEditor({host, grid, container: new Element(), context: () => ctx, render: draw, reload: draw});
    control.viewRecord(item); await button(host, S.edit).click(); await tick();
    assert.equal(grid.children[0].tabIndex, 0); retain = true;
    await control.toggle(); await tick();
    assert.equal(control.editing, false);
    assert.ok(grid.children.every(panel => panel.tabIndex !== 0), 'view mode panels leave the Tab sequence even while retained');
  });
  for (const selected of ['second', null]) await check('Save focus: ' + (selected || 'first panel fallback'), async () => {
    const host = new Element(), grid = new Element(), item = clone(record); let control;
    const draw = async () => { control.beforeRender(); await BM.renderLayout(control.viewRecord(item), grid, {...ctx, editing: control.editing, panelReady: () => control.rendered()}); control.rendered(); };
    control = BM.createEditor({host, grid, container: new Element(), context: () => ctx, render: draw, reload: draw});
    control.viewRecord(item); await button(host, S.edit).click(); await tick();
    await grid.children[0].emit('keydown', {key: 'ArrowRight'});
    if (selected) control.select(selected);
    const save = button(host, S.save); save.focus(); await save.click();
    const expected = selected || 'first';
    assert.equal(document.activeElement.dataset.panelId, expected, 'Save focuses the selected or first saved panel');
    await draw(); assert.equal(document.activeElement.dataset.panelId, expected, 'focus survives a later panel replacement');
    assert.ok(grid.contains(document.activeElement));
  });
  assert.deepEqual(failures, []);
  console.log('Editor round 5: unresolved scope, denied project, view mode tab stops and exact Save focus passed');
})().catch(error => { console.error(error); process.exitCode = 1; });
