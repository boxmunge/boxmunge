/* SPDX-License-Identifier: Apache-2.0 */
'use strict';
const vm = require('node:vm'), fs = require('node:fs'), assert = require('node:assert/strict');
class Element {
  constructor(tag = 'div') { this.tagName = tag; this.dataset = {}; this.children = []; this.listeners = {}; this._text = ''; }
  set textContent(value) { this._text = String(value); this.children = []; }
  get textContent() { return this._text + this.children.map(child => child.textContent).join(''); }
  setAttribute(key, value) { this[key] = value; }
  append(...children) { this.children.push(...children); }
  prepend(...children) { this.children.unshift(...children); }
  replaceChildren(...children) { this._text = ''; this.children = children; }
  addEventListener(name, callback) { this.listeners[name] = callback; }
}
const all = node => [node, ...node.children.flatMap(all)];
async function scenario(backupType, backupAvailable) {
  const elements = new Map(), paths = [];
  const document = {createElement: tag => new Element(tag), getElementById: id => {
    if (!elements.has(id)) elements.set(id, new Element()); return elements.get(id);
  }};
  const data = path => {
    paths.push(path);
    if (path === '/api/ui') return {fixture: false, auth_origin: 'https://auth.example.com'};
    if (path === '/api/catalog') return {actions: ['project.backup', 'project.pause'].map(name => ({name, risk: 'high', summary: name, project_tiers: {shop: 'manage'}}))};
    if (path.startsWith('/api/project?')) return {project: 'shop', backup_type: backupType, backup_available: backupAvailable};
    if (path.startsWith('/api/app-catalog?')) return {actions: [], data: []};
    throw new Error('Unexpected read: ' + path);
  };
  const context = {document, console, URLSearchParams, URL, setTimeout, clearTimeout,
    fetch: async path => ({ok: true, json: async () => ({ok: true, data: data(path)}), text: async () => JSON.stringify(({ok: true, data: data(path)}))}),
    addEventListener() {}};
  context.window = context;
  vm.createContext(context);
  for (const name of ['layout.js', 'controls.js', 'panels/action.js', 'panels/app-panels.js']) {
    vm.runInContext(fs.readFileSync('plugins/dashboard-starter/' + name, 'utf8'), context);
  }
  const shared = new Map();
  const api = path => { if (!shared.has(path)) shared.set(path, context.BM.api(path)); return shared.get(path); };
  const ctx = {api, node: context.BM.node, protectedText: context.BM.protectedText, current: () => true};
  const app = new Element();
  await context.BM.types.get('app-panels').render(app, {}, {source: {project: 'shop'}}, ctx);
  const panel = new Element();
  await context.BM.types.get('action').render(panel, null, {action: 'project.backup', title: 'Backup', params: {project: 'shop'}, actionInfo: {risk: 'high', summary: 'Backup'}}, ctx);
  const backup = all(app).find(n => n.tagName === 'button' && n.textContent.startsWith('backup'));
  const pause = all(app).find(n => n.tagName === 'button' && n.textContent.startsWith('pause'));
  assert.ok(backup && pause);
  const disabled = backupAvailable === false;
  for (const button of [backup, all(panel).find(n => n.tagName === 'button')]) {
    assert.equal(Boolean(button.disabled), disabled);
    if (disabled) assert.equal(button.title, "This project's manifest sets backup: none");
  }
  assert.equal(Boolean(pause.disabled), false);
  if (disabled) for (const parent of [app, panel]) assert.ok(parent.textContent.includes("This project's manifest sets backup: none"));
  assert.equal(paths.filter(p => p === '/api/project?project=shop').length, 1);
}
(async () => {
  for (const [type, available] of [['none', true], ['none', false], ['custom', true], [null, true], [undefined, undefined]]) await scenario(type, available);
  console.log('Starter backup: action availability controls both Backup buttons; shared project read passed');
})().catch(error => { console.error(error); process.exitCode = 1; });
