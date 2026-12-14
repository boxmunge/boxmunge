/* SPDX-License-Identifier: Apache-2.0 */
'use strict';
const assert = require('node:assert/strict'), fs = require('node:fs'), vm = require('node:vm');
let document;
class Element {
  constructor(tag = 'div') { this.tagName = tag.toUpperCase(); this.children = []; this.dataset = {}; this.style = {}; this.attributes = {}; this.listeners = new Map(); this.value = ''; this._text = ''; this.hidden = false; this.disabled = false; this.className = ''; this.classList = {toggle: (name, on) => { this.className = this.className.split(' ').filter(v => v && v !== name).concat(on ? [name] : []).join(' '); }}; }
  set textContent(v) { this._text = String(v); this.children = []; }
  get textContent() { return this._text + this.children.map(c => c.textContent).join(''); }
  get childNodes() { return this.children; }
  append(...values) { for (const v of values) { v.parentElement = this; this.children.push(v); } }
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
  showModal() { this.open = true; }
  close() { this.open = false; }
  setPointerCapture(id) { this.capture = id; }
  releasePointerCapture() { this.capture = null; }
  getBoundingClientRect() { return {width: this.width || 1200, height: 200}; }
}
const nodes = new Map();
document = {createElement: tag => new Element(tag), activeElement: null, getElementById: id => nodes.get(id)};
let widthObserver, calls = [], reply = null, catalogs = [], downloads = [];
const context = {document, URLSearchParams, console, Intl, Date, Blob, URL: {createObjectURL(blob) { downloads.push(blob); return 'blob:draft'; }, revokeObjectURL() {}}, setTimeout, clearTimeout,
  getComputedStyle: () => ({columnGap: '0px', rowGap: '0px', gridAutoRows: '160px'}),
  ResizeObserver: class { constructor(fn) { widthObserver = fn; } observe() {} }, addEventListener() {},
  fetch: async (path, init = {}) => { if (init.method) calls.push({path, ...init}); if (reply && init.method) { const r = reply; reply = null; return {ok: false, status: r.status, json: async () => ({ok: false, error: r.error}), text: async () => JSON.stringify(({ok: false, error: r.error}))}; }
    return {ok: true, json: async () => ({ok: true, data: {revision: 'r2', id: 'copy', json: '{"orders":42}'}}), text: async () => JSON.stringify(({ok: true, data: {revision: 'r2', id: 'copy', json: '{"orders":42}'}}))}; }};
context.window = context; vm.createContext(context);
for (const file of ['layout.js', 'panels/stat.js', 'panels/action.js', 'panels/chart.js', 'editor-strings.js', 'editor-grid.js', 'editor-form.js', 'editor.js']) vm.runInContext(fs.readFileSync('plugins/dashboard-starter/' + file, 'utf8'), context, {filename: file});
const BM = context.BM, S = BM.editorStrings;
BM.register({name: 'custom', sources: ['app'], optionsSchema: {properties: {show: {type: 'string'}, format: {enum: ['number', 'text']}, kind: {enum: ['line', 'bar']}, enabled: {type: 'boolean'}, count: {type: 'integer', minimum: 1, maximum: 5}}}, render(body, data, spec) { body.append(BM.node('p', spec.title)); }});
const clone = value => JSON.parse(JSON.stringify(value));
const spec = (id, x, y) => ({id, type: 'stat', title: id, at: {x, y, w: 3, h: 1}, source: {box: 'health.get'}, ext: {vendor: [false, {keep: '@scope'}]}, future: {keep: 4}});
const record = {id: 'shop', revision: 'r1', differs: true, status: 'override', document: {format: 'boxmunge.layout/1', id: 'shop', title: 'Shop', grid: {columns: 12, density: 'regular'}, ext: {root: [1, null]}, future: 'keep', panels: [spec('first', 0, 0), spec('second', 6, 0), {...spec('act', 0, 3), type: 'action', source: undefined, action: 'project.pause', params: {project: 'shop'}}]}};
const ctx = {projects: [{project: 'shop'}], project: 'shop', snapshot: {health: {value: 42}}, catalog: {actions: [{name: 'project.pause', risk: 'low', project_tiers: {shop: 'manage'}}]}};
const host = new Element(), grid = new Element('section'), container = new Element();
let editor, draws = 0, reloads = 0, selected;
async function draw() { draws++; const rec = editor.viewRecord(record); await BM.renderLayout(rec, grid, {...ctx, editing: editor.editing}); editor.rendered(); }
const button = (root, text) => root.all().find(n => n.tagName === 'BUTTON' && n.textContent === text);
const field = (root, name) => root.all().find(n => n.name === name);
const tick = () => new Promise(setImmediate);
(async () => {
  // Only manage offers platform bindings; operate continues to offer app actions.
  for (const tier of ['manage', 'operate']) {
    const formHost = new Element(), grants = {actions: ['project.pause', 'app.action'].map(name => ({name, project_tiers: {shop: tier}}))};
    await BM.editorForm.panel(formHost, BM.types.get('action'), null, {...ctx, catalog: grants},
      async () => ({data: [], actions: [{name: 'recount', params_schema: '{}'}]}), () => {}, () => {}, error => { throw error; });
    const choices = field(formHost, 'binding');
    const pause = choices.children.find(n => n.textContent.includes('project.pause'));
    assert.equal(pause.disabled, tier !== 'manage', 'unallowed actions stay listed but disabled');
    assert.equal(pause.textContent.includes('(needs manage)'), tier !== 'manage');
    assert.equal(choices.children.find(n => n.textContent.includes('recount')).disabled, false);
    assert.equal(choices.value, String(choices.children.findIndex(n => !n.disabled)), 'default is the first enabled entry');
    assert.equal(choices.textContent.includes('recount'), true);
  }
  editor = BM.createEditor({host, grid, container, context: () => ctx, render: draw, reload: async id => { reloads++; selected = id; }, api: async path => { catalogs.push(path); return {data: [{name: 'summary'}], actions: []}; }});
  editor.viewRecord(record); await draw();
  assert.equal(button(host, S.save).disabled, true); await button(host, S.edit).emit('click'); await tick();
  assert.equal(editor.editing, true); assert.equal(button(host, S.edit).attributes['aria-pressed'], 'true');
  const action = grid.children.find(n => n.dataset.panelId === 'act'); assert.equal(action.querySelector('.bm-panel__body').inert, true); assert.equal(action.querySelector('button').disabled, true);
  assert.ok(button(host, 'custom')); assert.equal(editor.dirty, false);
  const prevented = await grid.emit('click', {target: action.querySelector('button')}); assert.equal(prevented.stopped, true);
  let first = grid.children.find(n => n.dataset.panelId === 'first');
  await first.emit('keydown', {key: 'ArrowRight'}); assert.equal(editor.draft.panels[0].at.x, 1);
  await first.emit('keydown', {key: 'ArrowDown', shiftKey: true}); assert.equal(editor.draft.panels[0].at.h, 2);
  await first.emit('keydown', {key: 'ArrowLeft'}); await first.emit('keydown', {key: 'ArrowLeft'}); assert.equal(editor.draft.panels[0].at.x, 0);
  for (let i = 0; i < 4; i++) await first.emit('keydown', {key: 'ArrowRight'});
  assert.equal(editor.draft.panels[0].at.x, 3); assert.match(host.textContent, /overlap/i);
  await first.emit('keydown', {key: 'ArrowRight', shiftKey: true}); assert.equal(editor.draft.panels[0].at.w, 3);
  const bounded = BM.editorGrid.place({grid: {columns: 12}, panels: []}, 'none', {x: 500, y: 500, w: 3, h: 100});
  assert.deepEqual(clone(bounded), {x: 9, y: 255, w: 3, h: 64});
  const handle = first.querySelector('.bm-handle');
  await handle.emit('pointerdown', {pointerId: 2, button: 0, clientX: 100, clientY: 100});
  await handle.emit('pointermove', {pointerId: 2, clientX: -178, clientY: 261});
  await handle.emit('pointerup', {pointerId: 2}); assert.equal(editor.draft.panels[0].at.x, 0); assert.equal(editor.draft.panels[0].at.y, 1);
  first = grid.children.find(n => n.dataset.panelId === 'first');
  const resize = first.querySelector('.bm-resize'); await resize.emit('pointerdown', {pointerId: 3, button: 0, clientX: 0, clientY: 0});
  await resize.emit('pointermove', {pointerId: 3, clientX: 1500, clientY: -1000}); await resize.emit('pointerup', {pointerId: 3});
  assert.equal(editor.draft.panels[0].at.w, 12); assert.equal(editor.draft.panels[0].at.h, 1);
  assert.equal(record.document.panels[0].at.x, 0); assert.equal(record.document.panels[0].at.y, 0);
  await button(host, 'custom').emit('click'); await tick();
  const form = host.querySelector('form'); assert.ok(form); assert.deepEqual(catalogs, ['/api/app-catalog?project=shop']);
  const source = field(form, 'binding'); assert.ok(source.children.some(n => n.textContent.includes('@scope'))); assert.equal(source.textContent.includes('outside'), false);
  field(form, 'title').value = 'Orders'; source.value = source.children[0].value; field(form, 'show').value = 'orders'; field(form, 'format').value = 'number'; field(form, 'kind').value = 'bar'; field(form, 'enabled').checked = true; field(form, 'count').value = '3';
  await form.emit('submit'); await tick(); const added = editor.draft.panels.at(-1);
  assert.equal(added.title, 'Orders'); assert.equal(added.kind, 'bar'); assert.equal(added.enabled, true); assert.equal(added.count, 3); assert.equal(added.source.app, 'shop'); assert.equal(added.source.data, 'summary');
  assert.equal(added.show, 'orders'); assert.equal(added.format, 'number'); assert.equal(added.at.y, 2);
  const before = clone(editor.draft);
  await button(host, S.save).emit('click'); await tick(); const saved = calls.at(-1);
  assert.equal(saved.method, 'PUT'); assert.equal(saved.path, '/api/layouts/shop'); assert.equal(saved.headers['Content-Type'], 'application/json');
  const body = JSON.parse(saved.body); assert.equal(body.base_revision, 'r1'); assert.equal(body.merge, true); assert.deepEqual(body.layout, before);
  assert.deepEqual(body.layout.ext, clone(record.document.ext)); assert.equal(body.layout.future, 'keep'); assert.deepEqual(body.layout.panels[0].future, {keep: 4}); assert.deepEqual(body.layout.panels.map(p => p.id), before.panels.map(p => p.id));
  assert.equal(editor.dirty, false); assert.equal(button(host, S.save).disabled, true);
  assert.equal(BM.editorForm.identifier.test('copy\n'), false, 'ID uses an absolute end boundary');
  first = grid.children[0]; await first.emit('keydown', {key: 'ArrowLeft', shiftKey: true});
  reply = {status: 409, error: {message: 'changed'}}; const start = calls.length; await button(host, S.save).emit('click'); await tick();
  assert.equal(calls.length, start + 1); assert.equal(editor.dirty, true); assert.match(host.textContent, /changed elsewhere/i); assert.ok(button(host, S.downloadMine)); assert.ok(button(host, S.reload));
  await button(host, S.reload).emit('click'); await button(host.querySelector('dialog'), S.cancel).emit('click'); assert.equal(editor.dirty, true);
  await button(host, S.downloadMine).emit('click'); assert.equal(downloads.length, 1); assert.deepEqual(JSON.parse(await downloads[0].text()), clone(editor.draft));
  reply = {status: 422, error: {message: 'Invalid layout.', reasons: ['panels[0].at must fit', 'Panel ids must be unique within a layout.']}};
  await button(host, S.save).emit('click'); await tick(); assert.match(grid.children.find(n => n.dataset.panelId === editor.draft.panels[0].id).textContent, /panels\[0\].at must fit/); assert.match(host.textContent, /Panel ids must be unique/);
  await button(host, S.download).emit('click'); assert.ok(host.all().some(n => n.tagName === 'A' && n.href === '/api/layouts/shop/download'));
  await button(host, S.edit).emit('click'); assert.equal(editor.editing, true); let dialog = host.querySelector('dialog'); assert.equal(dialog.open, true);
  await button(dialog, S.cancel).emit('click'); assert.equal(editor.dirty, true);
  await button(host, S.revert).emit('click'); dialog = host.querySelector('dialog'); await button(dialog, S.revert).emit('click'); await tick();
  assert.equal(calls.at(-1).method, 'DELETE'); assert.deepEqual(JSON.parse(calls.at(-1).body), {base_revision: 'r2'}); assert.equal(reloads, 2);
  await button(host, S.duplicate).emit('click'); let copyForm = host.querySelector('dialog').querySelector('form'); field(copyForm, 'new_id').value = 'BAD ID'; field(copyForm, 'title').value = 'Copy'; const prior = calls.length;
  await copyForm.emit('submit'); assert.equal(calls.length, prior); assert.match(host.textContent, /lowercase/i);
  field(copyForm, 'new_id').value = 'copy'; await copyForm.emit('submit'); await tick(); assert.equal(calls.at(-1).path, '/api/layouts/shop/duplicate'); assert.equal(calls.at(-1).method, 'POST'); assert.deepEqual(JSON.parse(calls.at(-1).body), {new_id: 'copy', title: 'Copy'}); assert.equal(selected, 'copy');
  await editor.leave(() => {}); await button(host, S.edit).emit('click'); await tick(); await grid.children[0].emit('keydown', {key: 'ArrowLeft', shiftKey: true}); const kept = clone(editor.draft);
  widthObserver([{contentRect: {width: 719}}]); await tick(); assert.equal(editor.editing, false); assert.equal(button(host, S.edit).disabled, true); assert.match(host.textContent, /wider window/i); assert.deepEqual(clone(editor.draft), kept);
  await button(host, S.edit).emit('click'); assert.equal(editor.editing, false);
  widthObserver([{contentRect: {width: 720}}]); await button(host, S.edit).emit('click'); await tick(); assert.equal(editor.editing, true); assert.deepEqual(clone(editor.draft), kept);
  await button(grid.children[0], S.remove).emit('click'); dialog = host.querySelector('dialog'); await button(dialog, S.cancel).emit('click'); assert.equal(editor.draft.panels.length, record.document.panels.length);
  await button(grid.children[0], S.remove).emit('click'); await button(host.querySelector('dialog'), S.remove).emit('click'); await tick(); assert.equal(editor.draft.panels.length, record.document.panels.length - 1);
  await button(grid.children[0], S.settings).emit('click'); await tick();
  let settings = host.querySelector('form'); field(settings, 'show').value = 'value'; await settings.emit('submit'); await tick();
  await button(grid.children[0], S.settings).emit('click'); await tick(); settings = host.querySelector('form'); field(settings, 'show').value = ''; await settings.emit('submit'); await tick();
  assert.equal(Object.hasOwn(editor.draft.panels[0], 'show'), false, 'clearing a field removes its owned value');
  await button(host, 'action').emit('click'); await tick();
  const actionForm = host.querySelector('form'); field(actionForm, 'title').value = 'Pause'; await actionForm.emit('submit'); await tick();
  assert.equal(editor.draft.panels.at(-1).action, 'project.pause'); assert.deepEqual(clone(editor.draft.panels.at(-1).params), {project: 'shop'});
  await chartEditorRoundTrip();
  if (process.argv.includes('--chart-save')) return;
  await deletionControls();
  await appIntegration();
  console.log('Starter editor: 18 behavioral groups passed');
})().catch(error => { console.error(error); process.exitCode = 1; });

async function appIntegration() {
  const elements = new Map(), get = id => { if (!elements.has(id)) elements.set(id, new Element()); return elements.get(id); };
  const app = new Element(); let resizeApp, mutations = [], live;
  document = {createElement: tag => new Element(tag), getElementById: get, querySelector: () => app, addEventListener() {}, activeElement: null};
  let records = ['overview', 'project-ops'].map(id => ({id, revision: 'one', differs: false, document: {format: 'boxmunge.layout/1', id, title: id, grid: {columns: 12, density: 'regular'}, panels: [{id: 'stat', type: 'stat', title: 'Value', at: {x: 0, y: 0, w: 3, h: 1}, source: {box: 'health.get'}, show: 'value'}]}}));
  class Stream { constructor() { live = this; this.listeners = new Map(); } addEventListener(k, fn) { this.listeners.set(k, fn); } close() {} emit(value) { this.listeners.get('snapshot')({data: JSON.stringify({ok: true, data: {status: {projects: [{project: 'shop'}]}, health: {value}, jobs: {jobs: []}}})}); } }
  const c = {document, console, URLSearchParams, Intl, Date, setTimeout, clearTimeout, EventSource: Stream, getComputedStyle: context.getComputedStyle,
    ResizeObserver: class {constructor(fn) { resizeApp = fn; } observe() {}}, addEventListener() {},
    fetch: async (path, init = {}) => {
      if (init.method) { mutations.push({path, ...init}); const body = JSON.parse(init.body); records[0] = {...records[0], document: body.layout, revision: 'two', differs: true}; }
      const data = path === '/api/layouts' ? {layouts: clone(records)} : path === '/api/catalog' ? {actions: [{name: 'project.get', project_tiers: {shop: 'observe'}}]} : {revision: 'two'};
      return {ok: true, json: async () => ({ok: true, data}), text: async () => JSON.stringify(({ok: true, data}))};
    }};
  c.window = c; vm.createContext(c);
  for (const file of ['layout.js', 'panels/stat.js', 'editor-strings.js', 'editor-grid.js', 'editor-form.js', 'editor.js', 'app.js']) vm.runInContext(fs.readFileSync('plugins/dashboard-starter/' + file, 'utf8'), c, {filename: file});
  await tick(); live.emit(42); await tick();
  const host = get('layout-editor'), grid = get('layout-grid'); assert.match(grid.textContent, /42/);
  await button(host, S.edit).emit('click'); await tick(); const panel = grid.children[0]; panel.focus();
  await panel.emit('keydown', {key: 'ArrowRight'}); live.emit(99); await tick();
  assert.match(grid.textContent, /99/); assert.equal(grid.children[0].style.gridColumn, '2 / span 3'); assert.equal(document.activeElement, grid.children[0]);
  await button(host, S.save).emit('click'); await tick(); assert.equal(mutations.length, 1); assert.equal(get('layout-override').hidden, false);
  await grid.children[0].emit('keydown', {key: 'ArrowRight'}); grid.children[0].focus();
  resizeApp([{contentRect: {width: 719}}]); await tick();
  assert.equal(grid.children[0].querySelector('.bm-handle'), null, 'narrow transition renders viewing state even with panel focus');
  assert.equal(grid.children[0].style.gridColumn, '3 / span 3');
  resizeApp([{contentRect: {width: 900}}]); await button(host, S.edit).emit('click'); await tick();
  get('layout-picker').value = 'project-ops'; await get('layout-picker').emit('change'); await tick();
  assert.equal(get('layout-picker').value, 'overview'); assert.equal(host.querySelector('dialog').open, true);
  await button(host.querySelector('dialog'), S.cancel).emit('click'); assert.equal(get('layout-title').textContent, 'overview');
  get('layout-picker').value = 'project-ops'; await get('layout-picker').emit('change'); await button(host.querySelector('dialog'), S.discard).emit('click'); await tick();
  assert.equal(get('layout-title').textContent, 'project-ops'); assert.equal(get('layout-picker').value, 'project-ops');
}


async function chartEditorRoundTrip() {
  await button(host, 'chart').emit('click'); await tick();
  const form = host.querySelector('form');
  field(form, 'title').value = 'Orders chart'; field(form, 'kind').value = 'area'; field(form, 'y').value = 'auto';
  await form.emit('submit'); await tick();
  await button(host, S.save).emit('click'); await tick();
  const payload = JSON.parse(calls.at(-1).body), panel = payload.layout.panels.find(p => p.type === 'chart');
  assert.equal(panel.kind, 'area'); assert.equal(panel.y, 'auto'); assert.equal(payload.merge, true);
  // Send the actual form-generated chart to the Python store without unrelated custom panels.
  if (process.argv.includes('--chart-save')) console.log('CHART_SAVE ' + JSON.stringify({...payload, layout: {...payload.layout, panels: [panel]}}));
}

async function deletionControls() {
  for (const status of ['local-only', 'override']) {
    for (const dirty of [false, true]) {
      const local = status === 'local-only', label = local ? 'Delete' : 'Revert';
      const host = new Element(), grid = new Element('section'), container = new Element();
      const item = clone(record); item.status = status; item.revision = 'r1';
      let control;
      const render = async () => { await BM.renderLayout(control.viewRecord(item), grid, {...ctx, editing: control.editing}); control.rendered(); };
      control = BM.createEditor({host, grid, container, context: () => ctx, render, reload: async () => { control.viewRecord({...item, revision: 'r3', status: 'repo'}); }});
      control.viewRecord(item); await render();
      const action = button(host, label); assert.ok(action, status + ' action label');
      if (dirty) { await button(host, S.edit).emit('click'); await tick(); await grid.children[0].emit('keydown', {key: 'ArrowLeft', shiftKey: true}); assert.equal(control.dirty, true); }
      await action.emit('click');
      const dialog = host.querySelector('dialog'); assert.equal(dialog.open, true);
      if (local) {
        assert.match(dialog.querySelector('h2').textContent, /delete.*permanently/i);
        assert.match(dialog.textContent, /layout will be deleted permanently/i);
        assert.match(dialog.textContent, /download.*first/i);
      } else assert.equal(dialog.querySelector('h2').textContent, dirty ? S.revertUnsaved : S.revertTitle);
      await button(dialog, S.cancel).emit('click'); assert.equal(dialog.open, false);
      const before = calls.length;
      await action.emit('click'); await button(dialog, label).emit('click'); await tick();
      assert.equal(calls.length, before + 1); assert.equal(calls.at(-1).method, 'DELETE');
      assert.deepEqual(JSON.parse(calls.at(-1).body), {base_revision: 'r1'});
      assert.equal(host.all().find(n => n.attributes.role === 'status').textContent, local ? 'Layout deleted' : 'Layout reverted');
    }
  }
}
