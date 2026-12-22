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
const button = (root, text) => root.all().find(n => n.tagName === 'BUTTON' && (n.textContent === text || text === S.edit && n.textContent === S.done));
const field = (root, name) => root.all().find(n => n.name === name);
const tick = () => new Promise(setImmediate);
(async () => {
  if (process.argv.includes('--polish-form')) { await polishFormStates(); console.log('Editor polish form passed'); return; }
  if (process.argv.includes('--polish-states')) { await polishStates(); console.log('Editor polish states passed'); return; }
  if (process.argv.includes('--polish-app')) { await customiseIntegration(); console.log('Editor polish app passed'); return; }
  if (process.argv.includes('--polish-actions')) { await polishActions(); console.log('Editor polish actions passed'); return; }
  if (process.argv.includes('--fix-states')) { await fixStates(); console.log('Polish fix states passed'); return; }
  if (process.argv.includes('--r3')) { await roundThree(); console.log('Polish round 3 states passed'); return; }
  await roundThree();
  await fixStates();
  await polishContracts();
  await polishFormStates();
  await polishStates();
  if (process.argv.includes('--polish')) { console.log('Editor polish contracts passed'); return; }
  // Only manage offers platform bindings; operate continues to offer app actions.
  for (const tier of ['manage', 'operate']) {
    const formHost = new Element(), grants = {actions: ['project.pause', 'app.action'].map(name => ({name, project_tiers: {shop: tier}}))};
    await BM.editorForm.panel(formHost, BM.types.get('action'), null, {...ctx, catalog: grants},
      async () => ({data: [], actions: [{name: 'recount', params_schema: '{}'}]}), () => {}, () => {}, error => { throw error; });
    const choices = field(formHost, 'binding');
    const pause = choices.querySelectorAll('option').find(n => n.textContent.includes('Pause'));
    assert.equal(pause.disabled, tier !== 'manage', 'unallowed actions stay listed but disabled');
    assert.equal(pause.textContent.includes('(needs manage)'), tier !== 'manage');
    assert.equal(choices.querySelectorAll('option').find(n => n.textContent.includes('Recount')).disabled, false);
    assert.equal(choices.value, '', 'an owner chooses the source');
    assert.equal(choices.textContent.includes('Recount'), true);
  }
  editor = BM.createEditor({host, grid, container, context: () => ctx, render: draw, reload: async id => { reloads++; selected = id; }, api: async path => { catalogs.push(path); return path.startsWith('/api/app-data') ? {json: '{"orders":42,"readings":[1,2,3]}'} : {data: [{name: 'summary'}], actions: []}; }});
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
  const source = field(form, 'binding'); assert.equal(source.textContent.includes('Selected project'), false, 'views name their project; there is no selected project'); assert.equal(source.textContent.includes('outside'), false);
  field(form, 'title').value = 'Orders'; source.value = source.querySelectorAll('option').find(n => n.textContent.includes('summary')).value; await source.emit('change'); field(form, 'show').value = 'orders'; field(form, 'format').value = 'number'; field(form, 'kind').value = 'bar'; field(form, 'enabled').checked = true; field(form, 'count').value = '3';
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
  widthObserver([{contentRect: {width: 720}}]); await tick(); assert.equal(editor.editing, true); assert.deepEqual(clone(editor.draft), kept);
  await button(grid.children[0], S.remove).emit('click'); dialog = host.querySelector('dialog'); await button(dialog, S.cancel).emit('click'); assert.equal(editor.draft.panels.length, record.document.panels.length);
  await button(grid.children[0], S.remove).emit('click'); await button(host.querySelector('dialog'), S.remove).emit('click'); await tick(); assert.equal(editor.draft.panels.length, record.document.panels.length - 1);
  await button(grid.children[0], S.settings).emit('click'); await tick();
  let settings = host.querySelector('form'); field(settings, 'show').value = 'value'; await settings.emit('submit'); await tick();
  await button(grid.children[0], S.settings).emit('click'); await tick(); settings = host.querySelector('form'); field(settings, 'show').value = ''; await settings.emit('submit'); await tick();
  assert.equal(editor.draft.panels[0].show, 'value', 'an object cannot be saved without a scalar field');
  await button(host, 'Action').emit('click'); await tick();
  const actionForm = host.querySelector('form'); field(actionForm, 'title').value = 'Pause'; const actionSource = field(actionForm, 'binding'); actionSource.value = actionSource.querySelectorAll('option').find(n => n.textContent.includes('Pause')).value; await actionSource.emit('change'); await actionForm.emit('submit'); await tick();
  assert.equal(editor.draft.panels.at(-1).action, 'project.pause'); assert.deepEqual(clone(editor.draft.panels.at(-1).params), {project: 'shop'});
  await chartEditorRoundTrip();
  if (process.argv.includes('--chart-save')) return;
  await deletionControls();
  await polishActions();
  await customiseIntegration();
  console.log('Starter editor: 18 behavioral groups passed');
})().catch(error => { console.error(error); process.exitCode = 1; });

async function polishContracts() {
  const parent = new Element(), errors = [], submissions = [];
  const mixed = {...ctx, projects: [{project: 'shop'}, {project: 'billing'}, {project: 'newapp'}]};
  const api = async path => {
    if (path.includes('billing')) throw Object.assign(new Error('Forbidden /private/server/config'), {status: 403});
    if (path.includes('newapp')) throw new Error('Manifest not found: /private/server/manifest.yml');
    if (path.startsWith('/api/app-data')) return {json: JSON.stringify({orders: 42, readings: [1, 2, 3]})};
    return {data: [{name: 'summary'}], actions: []};
  };
  await BM.editorForm.panel(parent, BM.types.get('chart'), null, mixed, api, value => submissions.push(value), () => {}, value => errors.push(value));
  assert.match(parent.textContent, /billing.*not allowed/i);
  assert.match(parent.textContent, /newapp.*unavailable/i);
  assert.doesNotMatch(parent.textContent, /private|manifest.yml/);
  assert.match(parent.textContent, /Add chart panel/i);
  const source = field(parent, 'binding');
  assert.equal(source.value, '', 'source requires an explicit choice');
  assert.equal(source.textContent.includes('status.get'), false, 'chart excludes incompatible box reads');
  assert.ok(source.querySelector('optgroup'), 'sources are grouped');
  await parent.querySelector('form').emit('submit'); assert.equal(submissions.length, 0);
  source.value = source.querySelectorAll('option').find(n => n.textContent.includes('summary') && !n.disabled).value;
  await source.emit('change'); await tick();
  assert.match(parent.textContent, /readings/);
  field(parent, 'title').value = 'Readings'; field(parent, 'show').value = 'orders';
  await parent.querySelector('form').emit('submit'); assert.equal(submissions.length, 0, 'wrong chart shape refused');
  field(parent, 'show').value = 'readings'; await parent.querySelector('form').emit('submit'); assert.equal(submissions.length, 1);
  const stat = new Element();
  await BM.editorForm.panel(stat, BM.types.get('stat'), {...spec('bad', 0, 0), source: {app: 'secret', data: 'summary'}}, ctx, api, value => submissions.push(value), () => {}, value => errors.push(value));
  assert.equal(field(stat, 'binding').value, '', 'forbidden binding is never restored as a valid choice');
  assert.match(stat.textContent, /not allowed|unavailable/i);
  const statSource = field(stat, 'binding');
  statSource.value = statSource.querySelectorAll('option').find(n => n.textContent.includes('summary') && !n.disabled).value;
  await statSource.emit('change'); await tick();
  field(stat, 'title').value = 'Orders'; await stat.querySelector('form').emit('submit');
  assert.equal(submissions.length, 1, 'stat object requires a value field');
  field(stat, 'show').value = 'orders'; await stat.querySelector('form').emit('submit'); assert.equal(submissions.length, 2);
  const host = new Element(), grid = new Element(), container = new Element();
  let control; const item = clone(record); item.status = 'repo'; item.override = false; item.differs = false;
  const render = async () => { control.beforeRender(); await BM.renderLayout(control.viewRecord(item), grid, {...ctx, editing: control.editing}); control.rendered(); };
  control = BM.createEditor({host, grid, container, context: () => ctx, render, reload: async () => {}, api});
  control.viewRecord(item); await render();
  assert.equal(button(host, S.revert).disabled, true); assert.match(host.textContent, /nothing to reset|original/i);
  await button(host, S.edit).click(); await tick(); assert.match(host.textContent, /arrow keys/i);
  assert.equal(host.all().filter(n => ['alert', 'status'].includes(n.attributes.role)).length, 1);
  assert.equal(grid.children[0].querySelector('.bm-panel__body').inert, true);
  const settings = button(grid.children[0], S.settings); assert.match(settings.attributes['aria-label'], /first/);
  await button(host, S.duplicate).click(); const copy = host.querySelector('dialog').querySelector('form');
  assert.equal(field(copy, 'new_id').value, 'shop-copy'); assert.equal(field(copy, 'title').value, 'Shop copy');
  field(copy, 'title').value = 'My next layout'; await field(copy, 'title').emit('input'); assert.equal(field(copy, 'new_id').value, 'my-next-layout');
  await button(host.querySelector('dialog'), S.cancel).click();
  widthObserver([{contentRect: {width: 719}}]); await tick(); assert.doesNotMatch(host.textContent, /unsaved changes kept/i);
  widthObserver([{contentRect: {width: 900}}]); await tick(); assert.equal(control.editing, true, 'editing resumes');
  await button(host, 'Chart').click(); await tick(); const drawer = host.querySelector('.bm-editor-drawer');
  assert.equal(drawer.scrolled, true); await drawer.emit('keydown', {key: 'Escape'}); assert.equal(drawer.hidden, true);
}

async function polishActions() {
  const host = new Element(), grid = new Element(), container = new Element(), item = clone(record);
  item.document.panels = [spec('first', 0, 0), spec('second', 6, 0), {...spec('act', 0, 3), type: 'action', source: undefined, action: 'project.pause', params: {project: 'shop'}}];
  let control, lastSaved = null, reads = [], statusClears = [];
  const savedTimeout = context.setTimeout;
  context.setTimeout = (fn, ms) => ms === 6000 ? (statusClears.push(fn), {unref() {}}) : savedTimeout(fn, ms);
  const fresh = {...clone(item), revision: 'fresh-revision'}; fresh.document.panels[0].title = 'Changed elsewhere';
  const api = async path => { reads.push(path); return path === '/api/layouts' ? {layouts: [fresh]} : path.startsWith('/api/app-data') ? {json: '[1,2,3]'} : {data: [{name: 'readings'}], actions: []}; };
  const render = async () => { control.beforeRender(); await BM.renderLayout(control.viewRecord(item), grid, {...ctx, editing: control.editing}); control.rendered(); };
  control = BM.createEditor({host, grid, container, context: () => ctx, render, reload: async () => { if (lastSaved) Object.assign(item, lastSaved); }, api});
  control.viewRecord(item); await render(); await button(host, S.edit).click(); await tick();
  await (button(host, 'Chart') || button(host, 'chart')).click(); await tick(); const form = host.querySelector('form');
  field(form, 'title').value = 'New chart'; const source = field(form, 'binding'); source.value = source.querySelectorAll('option').find(n => n.textContent.includes('readings')).value; await source.emit('change'); await form.emit('submit'); await tick();
  const added = grid.children.find(n => n.dataset.panelId === control.draft.panels.at(-1).id);
  assert.ok(document.activeElement === added, 'new panel takes focus'); assert.equal(added.scrolled, true); assert.equal(added.dataset.selected, '');
  assert.equal(host.all().filter(n => n.attributes.role === 'status').length, 1);
  assert.match(host.textContent, /Panel added/); statusClears.at(-1)(); assert.doesNotMatch(host.textContent, /Panel added/);
  const settings = button(added, S.settings); settings.focus(); await settings.click(); await tick();
  await host.querySelector('.bm-editor-drawer').emit('keydown', {key: 'Escape'}); assert.equal(document.activeElement, added);
  const remove = button(added, S.remove); remove.focus(); await remove.click(); const dialog = host.querySelector('dialog');
  assert.match(dialog.querySelector('h2').textContent, /New chart/); assert.equal(button(dialog, S.remove).dataset.variant, 'danger');
  await button(dialog, S.cancel).click(); assert.equal(document.activeElement, added);
  await button(added, S.remove).click(); await button(dialog, S.remove).click(); await tick();
  assert.ok(grid.contains(document.activeElement)); assert.equal(document.activeElement.dataset.panelId, control.draft.panels.at(-1).id);
  await grid.children[0].emit('keydown', {key: 'ArrowRight'});
  assert.match(grid.children[0].textContent, /column 2, row 1/);
  control.viewRecord(fresh); await tick();
  assert.match(host.textContent, /changed elsewhere/i, 'new saved revision warns before Save');
  assert.match(host.textContent, /Changed elsewhere/, 'conflict names changed panels');
  await button(host, S.edit).click(); assert.ok(button(dialog, S.saveExit));
  reply = {status: 422, error: {message: 'Refused', reasons: ['Choose another source.']}};
  await button(dialog, S.saveExit).click(); assert.equal(dialog.open, true); assert.equal(control.editing, true); assert.equal(control.dirty, true);
  assert.match(dialog.textContent, /Choose another source/);
  await button(dialog, S.cancel).click();
  reply = {status: 409, error: {message: 'changed'}}; await button(host, S.save).click(); await tick();
  assert.ok(button(host, S.keepMine)); assert.ok(reads.includes('/api/layouts'));
  await button(host, S.keepMine).click(); assert.match(dialog.textContent, /replaced/);
  await button(dialog, S.keepMine).click(); await tick();
  assert.equal(JSON.parse(calls.at(-1).body).base_revision, 'fresh-revision');
  await grid.children[0].emit('keydown', {key: 'ArrowRight'}); await button(host, S.edit).click(); await button(dialog, S.saveExit).click(); await tick();
  assert.equal(control.editing, false); assert.equal(control.dirty, false);
  // An unknown module remains removable and can be replaced through a typed form.
  const unknown = clone(item); unknown.id = 'unknown'; unknown.document.id = 'unknown'; unknown.document.panels = [{...spec('gauge', 0, 0), type: 'gauge'}];
  const unknownHost = new Element(), unknownGrid = new Element(); let unknownEditor;
  const unknownRender = async () => { await BM.renderLayout(unknownEditor.viewRecord(unknown), unknownGrid, {...ctx, editing: unknownEditor.editing}); unknownEditor.rendered(); };
  unknownEditor = BM.createEditor({host: unknownHost, grid: unknownGrid, container, context: () => ctx, render: unknownRender, reload: async () => {}, api});
  unknownEditor.viewRecord(unknown); await unknownRender(); await button(unknownHost, S.edit).click(); await tick();
  assert.ok(button(unknownGrid.children[0], S.changeType)); assert.match(unknownGrid.children[0].textContent, /unavailable.*Change type.*Remove/);
  await button(unknownGrid.children[0], S.changeType).click(); await button(unknownHost.querySelector('.bm-editor-drawer'), 'Stat').click(); await tick();
  const changeForm = unknownHost.querySelector('form'); field(changeForm, 'show').value = 'value'; await changeForm.emit('submit'); await tick();
  assert.equal(unknownEditor.draft.panels[0].type, 'stat'); assert.equal(unknownEditor.draft.panels[0].id, 'gauge');
  context.setTimeout = savedTimeout;
}

async function polishStates() {
  const failures = [];
  async function check(name, test) {
    const host = new Element(), grid = new Element(), container = new Element(), item = clone(record); item.status = 'repo'; item.override = false;
    item.document.panels = [spec('first', 0, 0), spec('second', 6, 0)];
    let control;
    const render = async () => { await BM.renderLayout(control.viewRecord(item), grid, {...ctx, editing: control.editing}); control.rendered(); };
    control = BM.createEditor({host, grid, container, context: () => ctx, render, reload: async () => {}, api: async () => ({data: [], actions: []})});
    control.viewRecord(item); await render(); await button(host, S.edit).click(); await tick();
    try { await test({host, grid, control, item}); } catch (error) { failures.push(name + ': ' + error.message.split('\n')[0]); }
  }
  await check('DP-03', ({host}) => assert.ok(host.textContent.includes(S.hint)));
  await check('DP-04', ({host}) => assert.ok(host.textContent.includes(S.nothingSave)));
  await check('DP-14', ({grid}) => assert.ok(button(grid.children[0], S.settings).attributes['aria-label']?.includes('first')));
  await check('DP-15', async ({grid}) => { await grid.children[0].emit('keydown', {key: 'ArrowRight'}); assert.ok(grid.children[0].textContent.includes('column 2, row 1')); });
  await check('DP-17', async ({host, grid}) => {
    await grid.children[0].emit('keydown', {key: 'ArrowRight'}); await button(host, S.save).click();
    assert.equal(host.all().find(n => n.attributes.role === 'status').parentElement.className, 'bm-editbar');
  });
  await check('DP-18', async ({host}) => { await button(host, S.duplicate).click(); assert.equal(field(host.querySelector('dialog'), 'new_id').value, 'shop-copy'); });
  await check('DP-20', async ({host, grid, control}) => { await grid.children[0].emit('keydown', {key: 'ArrowRight'}); await button(host, S.revert).click(); assert.ok(host.querySelector('dialog').textContent.includes(control.draft.title)); assert.equal(button(host.querySelector('dialog'), S.revert).dataset.variant, 'danger'); });
  await check('DP-21', ({host}) => assert.equal(button(host, S.revert).disabled, true));
  await check('DP-22', async ({host, grid, control, item}) => { await grid.children[0].emit('keydown', {key: 'ArrowRight'}); control.viewRecord({...item, revision: 'elsewhere'}); assert.ok(button(host, S.keepMine)); });
  await check('DP-25', async ({grid, control}) => { control.draft.panels[0].type = 'gauge'; await control.refresh(); assert.ok(button(grid.children[0], S.changeType)); });
  await check('DP-27', async ({host, grid}) => { await grid.children[0].emit('keydown', {key: 'ArrowRight'}); await button(host, S.edit).click(); assert.ok(button(host.querySelector('dialog'), S.saveExit)); });
  await check('DP-28', ({host}) => assert.equal(host.all().filter(n => ['alert', 'status'].includes(n.attributes.role)).length, 1));
  await check('DP-29', async ({control}) => { widthObserver([{contentRect: {width: 719}}]); await tick(); widthObserver([{contentRect: {width: 900}}]); await tick(); assert.equal(control.editing, true); });
  assert.deepEqual(failures, []);
}

async function polishFormStates() {
  const failures = [], api = async path => path.startsWith('/api/app-data') ? {json: '{"readings":[1,2],"orders":42}'} : {data: [{name: 'summary'}], actions: []};
  async function check(name, type, existing, test) {
    const parent = new Element();
    try { await BM.editorForm.panel(parent, BM.types.get(type), existing, ctx, api, () => {}, () => {}, () => {}); await test(parent); }
    catch (error) { failures.push(name + ': ' + error.message.split('\n')[0]); }
  }
  await check('DP-06', 'chart', null, parent => { const source = field(parent, 'binding'); assert.equal(source.value, ''); assert.ok(source.querySelector('optgroup')); assert.equal(source.textContent.includes('status.get'), false); });
  await check('DP-07', 'chart', null, parent => { assert.ok(parent.querySelector('h3')); assert.equal(field(parent, 'title').value, ''); assert.ok(parent.textContent.includes(S.help.show)); });
  await check('DP-09', 'chart', null, async parent => { const source = field(parent, 'binding'); source.value = source.querySelectorAll('option').find(n => n.textContent.includes('summary')).value; await source.emit('change'); assert.ok(parent.textContent.includes('readings')); assert.equal(button(parent, S.add).disabled, true); });
  await check('DP-10', 'stat', spec('first', 0, 0), parent => { assert.equal(button(parent, S.apply).disabled, true); assert.ok(parent.textContent.includes(S.scalarRequired)); });
  await check('DP-24', 'stat', {...spec('first', 0, 0), source: {app: 'secret', data: 'summary'}}, parent => { assert.equal(field(parent, 'binding').value, ''); assert.match(parent.textContent, /Project secret is not allowed.*Ask the box owner/); });
  assert.deepEqual(failures, []);
}

// Customise mode (customise.js) mounts this editor full screen on the owner dashboard: lazy loads,
// starts editing, Done saves and goes to the view, leaving keeps a draft, narrow windows are refused.
// It edits views (and an unscoped original); a scoped template is read-only and not offered.
async function customiseIntegration() {
  const body = new Element('body'), html = new Element('html'), toasts = [], routes = [], loaded = [], mutations = [];
  let resize, width = 1200, arg = null;
  html.classList = {add(name) { html.className = name; }, remove() { html.className = ''; }};
  document = {createElement: tag => new Element(tag), body, documentElement: html, getElementById: () => null, addEventListener() {}, activeElement: null};
  let records = ['overview', 'project-ops'].map(id => ({id, kind: id === 'overview' ? 'view' : 'template', revision: 'one', differs: false, document: {format: 'boxmunge.layout/1', id, title: id === 'overview' ? 'Overview' : 'Project operations', scope: id === 'overview' ? 'box' : 'project', grid: {columns: 12, density: 'regular'}, panels: [{id: 'stat', type: 'stat', title: 'Value', at: {x: 0, y: 0, w: 3, h: 1}, source: {box: 'health.get'}, show: 'value'}]}}));
  records.push({id: 'damaged', kind: 'view', revision: 'bad', document: null, error: 'Damaged'});
  const c = {document, console, URLSearchParams, Intl, Date, setTimeout, clearTimeout, getComputedStyle: context.getComputedStyle,
    get innerWidth() { return width; }, ResizeObserver: class { constructor(fn) { resize = fn; } observe() {} }, addEventListener() {},
    fetch: async (path, init = {}) => {
      if (init.method) { mutations.push({path, ...init}); const sent = JSON.parse(init.body); records[0] = {...records[0], document: sent.layout, revision: 'two', differs: true, override: true}; }
      const data = path === '/api/layouts' ? {layouts: clone(records)} : {revision: 'two'};
      return {ok: true, status: 200, text: async () => JSON.stringify({ok: true, data})};
    }};
  c.window = c; vm.createContext(c);
  const ui = {ic: () => '', toast: text => toasts.push(text), loadScripts: async paths => {
    for (const path of paths) { loaded.push(path); if (path.endsWith('.js')) vm.runInContext(fs.readFileSync('plugins/dashboard-starter' + path, 'utf8'), c, {filename: path}); }
  }};
  const created = [], dropped = [];
  c.BM = {ui, words: {say: text => text}, on: (name, fn) => { if (name === 'session-expired') dropped.push(fn); }, emit() {},
    panelFiles: ['/style.css', '/layout.js', '/panels/stat.js', '/panels/feed.js', '/panels/donut.js'],
    store: {snap: {status: {projects: [{project: 'shop'}]}, health: {value: 42}}, catalog: {actions: [{name: 'project.get', project_tiers: {shop: 'observe'}}]},
      projects: () => [{project: 'shop'}], can: () => true, loadCatalog: async () => {}},
    http: {post: async path => { assert.equal(path, '/api/status-screens'); return {walls: [{layout: 'overview'}, {layout: 'other'}]}; }},
    views: {reload: async () => clone(records), create: async () => { created.push(1); }},
    router: {route: {project: null, overlay: 'customise', arg: null, get arg() { return arg; }}, go: (...args) => routes.push(args)}};
  vm.runInContext(fs.readFileSync('plugins/dashboard-starter/customise.js', 'utf8'), c, {filename: 'customise.js'});
  const BMc = c.BM;
  await BMc.customise.enter(); await tick();
  for (const path of ['/style.css', '/editor.css', '/layout.js', '/panels/stat.js', '/panels/donut.js', '/editor.js']) assert.ok(loaded.includes(path), path);
  assert.equal(BMc.ui, ui, 'layout.js merges into the foundation BM instead of replacing it');
  assert.equal(typeof BMc.renderLayout, 'function');
  assert.equal(dropped.length, 1, 'the catalogue cache is dropped when the session ends'); dropped[0](); 
  const root = body.children[0], grid = root.querySelector('.bm-grid'), side = root.all().find(n => n.id === 'layout-editor');
  assert.equal(root.id, 'customise'); assert.equal(root.hidden, false); assert.equal(html.className, 'cz-open');
  assert.match(grid.textContent, /42/); assert.equal(grid.dataset.editing, 'true', 'customise starts editing at once');
  const [layoutSelect] = root.querySelectorAll('select');
  assert.match(layoutSelect.textContent, /Overview.*damaged \(unreadable\)/);
  assert.doesNotMatch(layoutSelect.textContent, /Project operations/, 'a scoped template is read-only: it is not offered');
  assert.equal(root.querySelectorAll('select').length, 1, 'no project picker: panels choose their own project');
  const top = text => root.querySelector('.cz-bar').all().find(n => n.tagName === 'BUTTON' && n.textContent === text);
  assert.ok(top('Done') && top('Reset') && top('New view'), 'the top bar carries Done, Reset and New view');
  assert.equal(root.querySelector('.cz-note').textContent, 'On 1 screen', 'the editor says how many screens show this view');
  await top('New view').emit('click'); await tick(); assert.equal(created.length, 1, 'New view asks for a template');
  const titleInput = root.querySelector('.cz-bar').all().find(n => n.tagName === 'INPUT');
  assert.equal(titleInput.value, 'Overview');
  titleInput.value = 'Office <b>board</b>'; await titleInput.emit('change'); assert.match(toasts.at(-1), /plain text/); assert.equal(titleInput.value, 'Overview', 'a bad title is refused and put back');
  titleInput.value = 'Office board'; await titleInput.emit('change');
  await grid.children[0].emit('keydown', {key: 'ArrowRight'}); await tick();
  assert.equal(grid.children[0].style.gridColumn, '2 / span 3');
  BMc.customise.exit(); assert.equal(root.hidden, true); assert.match(toasts.at(-1), /Unsaved changes kept/);
  await BMc.customise.enter(); await tick();
  assert.equal(root.hidden, false); assert.equal(grid.children[0].style.gridColumn, '2 / span 3', 'the draft survives leaving and coming back');
  await top('Done').emit('click'); await tick(); await tick();
  assert.equal(mutations.length, 1, 'Done saves'); assert.equal(mutations[0].method, 'PUT');
  assert.equal(JSON.parse(mutations[0].body).layout.title, 'Office board', 'the new title is saved');
  assert.deepEqual(routes.at(-1), [null, null, null, 'overview'], 'Done opens the view');
  BMc.customise.exit(); await tick();
  // Another view by address, an unknown one, and the one a scoped template names.
  arg = 'damaged'; await BMc.customise.enter(); await tick(); assert.equal(layoutSelect.value, 'damaged');
  assert.equal(titleInput.disabled, true, 'an unreadable view has no title to edit');
  BMc.customise.exit(); arg = 'nope'; await BMc.customise.enter(); await tick(); assert.match(toasts.at(-1), /does not exist/);
  BMc.customise.exit(); arg = 'project-ops'; await BMc.customise.enter(); await tick(); assert.match(toasts.at(-1), /Templates are read-only/);
  BMc.customise.exit(); arg = null;
  width = 800; const before = toasts.length; await BMc.customise.enter();
  assert.match(toasts[before], /wider window/); assert.deepEqual(routes.at(-1), [null, 'settings']); assert.equal(root.hidden, true);
  assert.ok(side.querySelector('.bm-editbar'), 'the editor bar keeps status and errors in the side panel');
  void resize;
}


async function chartEditorRoundTrip() {
  await button(host, 'Chart').emit('click'); await tick();
  const form = host.querySelector('form');
  field(form, 'title').value = 'Orders chart'; field(form, 'kind').value = 'area'; field(form, 'y').value = 'auto';
  const source = field(form, 'binding'); source.value = source.querySelectorAll('option').find(n => n.textContent.includes('summary')).value; await source.emit('change'); field(form, 'show').value = 'readings';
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
      const local = status === 'local-only', label = local ? 'Delete' : 'Reset';
      const host = new Element(), grid = new Element('section'), container = new Element();
      const item = clone(record); item.status = status; item.revision = 'r1';
      let control;
      const render = async () => { await BM.renderLayout(control.viewRecord(item), grid, {...ctx, editing: control.editing}); control.rendered(); };
      control = BM.createEditor({host, grid, container, context: () => ({...ctx, screensOn: async () => 2}), render, reload: async () => { control.viewRecord({...item, revision: 'r3', status: 'repo'}); }});
      control.viewRecord(item); await render();
      const action = button(host, label); assert.ok(action, status + ' action label');
      if (dirty) { await button(host, S.edit).emit('click'); await tick(); await grid.children[0].emit('keydown', {key: 'ArrowLeft', shiftKey: true}); assert.equal(control.dirty, true); }
      await action.emit('click');
      const dialog = host.querySelector('dialog'); assert.equal(dialog.open, true);
      if (local) {
        assert.match(dialog.querySelector('h2').textContent, /delete.*permanently/i);
        assert.match(dialog.textContent, /view will be deleted permanently/i);
        assert.match(dialog.textContent, /on 2 status screens.*“removed”/i, 'deleting says which screens will show removed');
        assert.match(dialog.textContent, /download.*first/i);
      } else { assert.match(dialog.querySelector('h2').textContent, /Shop/); assert.match(dialog.textContent, /deletes your changes.*brings back the original/); assert.match(dialog.textContent, /on 2 status screens.*original/i); }
      await button(dialog, S.cancel).emit('click'); assert.equal(dialog.open, false);
      const before = calls.length;
      await action.emit('click'); await button(dialog, label).emit('click'); await tick();
      assert.equal(calls.length, before + 1); assert.equal(calls.at(-1).method, 'DELETE');
      assert.deepEqual(JSON.parse(calls.at(-1).body), {base_revision: 'r1'});
      assert.equal(host.all().find(n => n.attributes.role === 'status').textContent, local ? 'View deleted' : 'View reset');
    }
  }
}

async function fixStates() {
  const failures = [];
  async function check(name, fn) { try { await fn(); } catch (error) { failures.push(name + ': ' + error.message.split('\n')[0]); } }
  await check('staggered catalogues and loading', async () => {
    const parent = new Element(), pending = [];
    const result = BM.editorForm.panel(parent, BM.types.get('chart'), null, {...ctx, projects: [{project: 'shop'}, {project: 'blog'}]},
      path => new Promise(resolve => pending.push({path, resolve})), () => {}, () => {}, () => {});
    assert.match(parent.textContent, /Loading app data/);
    assert.ok(parent.querySelector('select'), 'menu renders before catalogues land');
    assert.equal(pending.length, 1, 'the first catalogue starts at once; the next follows 150 ms later');
    await new Promise(resolve => setTimeout(resolve, 250)); assert.equal(pending.length, 2, 'catalogues are staggered, not dropped');
    assert.equal(document.activeElement, parent.querySelector('input'), 'focus moves into the form');
    pending.forEach(item => item.resolve({data: [], actions: []})); await result;
    assert.doesNotMatch(parent.textContent, /Loading app data/);
  });
  await check('permission remedy', async () => {
    const parent = new Element();
    await BM.editorForm.panel(parent, BM.types.get('chart'), null, ctx, async () => { throw Object.assign(new Error('Project shop does not allow plugin dashboard to observe. Add plugins: allow: {dashboard: observe} to manifest.yml and redeploy.'), {code: 'forbidden', status: 403}); }, () => {}, () => {}, () => {});
    assert.match(parent.textContent, /not allowed for this plugin/); assert.match(parent.textContent, /Add plugins: allow/);
    assert.equal(parent.querySelectorAll('option').filter(n => /not allowed/.test(n.textContent)).length, 0, 'failed projects are explained once beside the sources');
  });
  await check('editing and Done', async () => {
    const host = new Element(), grid = new Element(), item = clone(record); let control;
    const render = async () => { await BM.renderLayout(control.viewRecord(item), grid, {...ctx, editing: control.editing}); control.rendered(); };
    control = BM.createEditor({host, grid, container: new Element(), context: () => ctx, render, reload: render});
    control.viewRecord(item); await render(); await button(host, S.edit).click(); await tick();
    assert.equal(button(host, S.edit).textContent, 'Done editing'); assert.match(host.textContent, /Editing/);
    control.rendered(); assert.equal(grid.children[0].querySelectorAll('.bm-handle').length, 1, 'per-panel completion is idempotent');
    await grid.children[0].emit('keydown', {key: 'ArrowRight'});
    await button(host, S.edit).click(); const dialog = host.querySelector('dialog');
    assert.equal(dialog.open, true); assert.equal(button(dialog, S.cancel).parentElement.className, 'bm-dialog__foot');
    assert.equal(button(dialog, S.saveExit).parentElement.className, 'bm-dialog__foot');
    await button(dialog, S.cancel).click(); await button(host, S.save).click(); await tick();
    assert.ok(grid.contains(document.activeElement) || document.activeElement === button(host, S.edit), 'Save restores focus to a usable control or saved panel');
  });
  await check('four panels get tools before the slow panel finishes', async () => {
    const host = new Element(), grid = new Element(), item = clone(record); let control, finish;
    BM.register({name: 'slow-fix', sources: ['box'], optionsSchema: {}, render: () => new Promise(resolve => { finish = resolve; })});
    item.document.panels = [0, 1, 2, 3].map(i => ({...spec('panel-' + i, i * 3, 0), show: i === 3 ? undefined : 'value', type: i === 3 ? 'slow-fix' : 'stat'}));
    const render = async () => { await BM.renderLayout(control.viewRecord(item), grid, {...ctx, editing: control.editing, panelReady: () => control.rendered()}); control.rendered(); };
    control = BM.createEditor({host, grid, container: new Element(), context: () => ctx, render, reload: render});
    control.viewRecord(item); await button(host, S.edit).click(); await tick();
    const row = host.querySelector('.bm-editor-controls');
    assert.equal(row.querySelectorAll('.bm-editor-control').length, 5, 'the five controls stay grouped');
    assert.match(row.children.at(-1).textContent, /Editing/, 'Editing stays next to the controls');
    try {
      assert.equal(grid.attributes['aria-busy'], 'true');
      assert.equal(grid.children.filter(panel => panel.querySelector('.bm-handle')).length, 4);
      assert.equal(grid.children.every(panel => panel.querySelector('.bm-panel__body').inert), true);
    } finally { finish(); await tick(); }
    assert.equal(grid.attributes['aria-busy'], 'false');
    assert.equal(grid.children.every(panel => panel.querySelectorAll('.bm-handle').length === 1), true);
  });
  await check('variable row dragging', async () => {
    const old = context.getComputedStyle;
    context.getComputedStyle = () => ({columnGap: '0px', rowGap: '20px', gridAutoRows: 'minmax(160px, auto)', gridTemplateRows: '400px 200px 160px'});
    const element = new Element(), grid = new Element(); grid.append(element);
    let proposed;
    const editor = {grid, editing: true, draft: {grid: {columns: 12}, panels: [spec('x', 0, 0)]}, select() {}, position(id, at) { proposed = at; }, refresh() {}};
    BM.editorGrid.attach(element, editor.draft.panels[0], editor);
    const handle = element.querySelector('.bm-handle');
    await handle.emit('pointerdown', {pointerId: 1, button: 0, clientX: 0, clientY: 0});
    await handle.emit('pointermove', {pointerId: 1, clientX: 0, clientY: 430});
    context.getComputedStyle = old;
    assert.equal(proposed.y, 1, 'drag follows measured grid lines');
  });
  assert.deepEqual(failures, []);
}

async function roundThree() {
  const failures = [];
  async function check(name, fn) { try { await fn(); } catch (error) { failures.push(name + ': ' + error.message.split('\n')[0]); } }
  await check('refusals collapse into native disclosure', async () => {
    const parent = new Element();
    await BM.editorForm.panel(parent, BM.types.get('chart'), null, {...ctx, projects: [{project: 'shop'}, {project: 'blog'}]},
      async () => { throw Object.assign(new Error('Add plugins: allow: {dashboard: observe} to manifest.yml and redeploy.'), {status: 403}); }, () => {}, () => {}, () => {});
    const disclosure = parent.querySelector('details');
    assert.ok(disclosure, 'project remedies need a disclosure');
    assert.equal(disclosure.querySelector('summary').textContent, '2 projects are not available to this plugin');
    assert.ok(!disclosure.open, 'details start collapsed');
    assert.match(disclosure.textContent, /shop.*Add plugins: allow.*blog.*Add plugins: allow/);
    assert.equal(parent.querySelectorAll('p').filter(p => /manifest.yml/.test(p.textContent) && !disclosure.contains(p)).length, 0);
  });
  await check('stat sources fit its scalar display', async () => {
    const parent = new Element();
    await BM.editorForm.panel(parent, BM.types.get('stat'), null, {...ctx, projects: ['one','two','three','four','five'].map(project => ({project})), project: 'one'}, async () => ({data: [], actions: []}), () => {}, () => {}, () => {});
    const source = field(parent, 'binding');
    assert.doesNotMatch(source.textContent, /Backups|App catalogue|Recent jobs|Project status/);
    assert.match(source.textContent, /Host checks|Project details/);
    assert.ok(source.querySelectorAll('option').length < 16);
    assert.match(source.textContent, /CPU use/, 'ready-made box readings are offered');
  });
  await check('out of permission source names the project and remedy', async () => {
    const parent = new Element(), existing = {...spec('secret', 0, 0), source: {app: 'secretproj', data: 'stats'}};
    await BM.editorForm.panel(parent, BM.types.get('stat'), existing, ctx, async () => ({data: [], actions: []}), () => {}, () => {}, () => {});
    const message = 'Project secretproj is not allowed for this plugin. Ask the box owner to allow it, or choose another source.';
    assert.ok(parent.textContent.includes(message));
    assert.throws(() => BM.resolve(existing, ctx), error => error.message === message);
    assert.equal(field(parent, 'binding').value, ''); assert.equal(button(parent, S.apply).disabled, true);
  });
  await check('damaged layout has one applicable remedy', async () => {
    for (const local of [true, false]) {
      const host = new Element(), grid = new Element(), item = {id: 'broken', document: null, error: 'The saved layout file is damaged. Delete or Revert.', revision: 'r1', override: true, status: local ? 'local-only' : 'override'};
      const control = BM.createEditor({host, grid, container: new Element(), context: () => ctx, render() {}, reload() {}});
      control.viewRecord(item); await BM.renderLayout(item, grid, ctx); control.rendered();
      assert.match(grid.textContent, local ? /Delete/ : /Reset/);
      assert.doesNotMatch(grid.textContent, local ? /Reset/ : /Delete/);
      assert.equal((host.textContent + grid.textContent).match(/layout file is damaged/g)?.length, 1);
      assert.doesNotMatch(host.querySelector('.bm-editbar').textContent, /Download it/);
    }
  });
  await check('each panel shows what a status screen does with it', async () => {
    const host = new Element(), grid = new Element('section'), item = clone(record), why = 'This source is not shown on a status screen; sensitive reads need a passkey each time.';
    item.screen = {first: {shown: true}, second: {shown: false, reason: why}, act: {shown: true}};
    let control;
    const render = async () => { control.beforeRender(); await BM.renderLayout(control.viewRecord(item), grid, {...ctx, editing: control.editing}); control.rendered(); };
    control = BM.createEditor({host, grid, container: new Element(), context: () => ctx, render, reload: async () => {}});
    control.viewRecord(item); await button(host, S.edit).click(); await tick(); await render();
    const notes = id => grid.children.find(n => n.dataset.panelId === id).all().filter(n => (n.className || '').includes('bm-editor-screen'));
    assert.equal(notes('first')[0].textContent, S.screenShown); assert.equal(notes('first')[0].dataset.screen, 'shown');
    assert.equal(notes('second')[0].textContent, S.screenHidden(why)); assert.equal(notes('second')[0].dataset.screen, 'hidden');
    assert.equal(notes('act')[0].textContent, S.screenLabel, 'an action shows its label only');
    // A change the box has not judged yet says so, until the view is saved.
    control.draft.panels[0].title = 'Changed'; await render();
    assert.equal(notes('first')[0].textContent, S.screenUnchecked); assert.equal(notes('first')[0].dataset.screen, 'unchecked');
    assert.equal(notes('second')[0].dataset.screen, 'hidden');
  });
  await check('after Save the badges show the box verdicts on what was saved', async () => {
    const host = new Element(), grid = new Element('section'); let item = clone(record), control;
    item.screen = {first: {shown: true}, second: {shown: true}, act: {shown: true}};
    const render = async () => { control.beforeRender(); await BM.renderLayout(control.viewRecord(item), grid, {...ctx, editing: control.editing}); control.rendered(); };
    // The box judges the saved view; the list read after the save carries the new revision and verdicts.
    const reload = async () => { const stored = clone(control.draft); stored.panels = stored.panels.map(panel => Object.fromEntries(Object.entries(panel).reverse())); /* the box writes its own key order */ item = {...item, document: stored, revision: 'r2', screen: {first: {shown: false, reason: 'Not on screens.'}, second: {shown: true}, act: {shown: true}}}; await render(); };
    control = BM.createEditor({host, grid, container: new Element(), context: () => ctx, render, reload});
    control.viewRecord(item); await button(host, S.edit).click(); await tick(); await render();
    const note = id => grid.children.find(n => n.dataset.panelId === id).all().find(n => (n.className || '').includes('bm-editor-screen'));
    control.draft.panels[0].title = 'Changed'; await render();
    assert.equal(note('first').textContent, S.screenUnchecked);
    await button(host, S.save).click(); await tick();
    assert.equal(control.dirty, false);
    assert.equal(note('first').textContent, S.screenHidden('Not on screens.'), 'the saved panel shows the box verdict, not "checked when you save"');
    assert.equal(note('first').dataset.screen, 'hidden'); assert.equal(note('second').textContent, S.screenShown);
  });
  await check('Save focus survives later panel replacement', async () => {
    const host = new Element(), grid = new Element(), item = clone(record); let control;
    const draw = async () => { control.beforeRender(); await BM.renderLayout(control.viewRecord(item), grid, {...ctx, editing: control.editing, panelReady: () => control.rendered()}); control.rendered(); };
    control = BM.createEditor({host, grid, container: new Element(), context: () => ctx, render: draw,
      reload: async () => { await draw(); }});
    control.viewRecord(item); await button(host, S.edit).click(); await tick();
    control.select('first'); await grid.children[0].emit('keydown', {key: 'ArrowRight'});
    const save = button(host, S.save); save.focus(); await save.click();
    // A render completing after reload can replace the selected panel again.
    const focused = document.activeElement; await draw();
    assert.ok(document.activeElement === save || grid.contains(document.activeElement), 'focus remains in the current document');
    assert.notEqual(document.activeElement, focused, 'focus moves onto the replacement panel');
    control.beforeRender(); button(host, S.edit).focus(); control.rendered();
    assert.equal(document.activeElement, button(host, S.edit), 'a late panel completion respects a newer focus choice');
  });
  assert.deepEqual(failures, []);
}
