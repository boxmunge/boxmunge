// SPDX-License-Identifier: Apache-2.0
// One slow app gives up on its own block after 8 s; the other blocks and the panel are not held back.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
(async () => {
  let registered; const timers = [];
  class Element {
    constructor(tag) { this.tag = tag; this.children = []; this.hidden = false; this.textContent = ''; }
    append(...items) { this.children.push(...items); }
    prepend(...items) { this.children.unshift(...items); }
    querySelector() { return null; }
    all() { return [this, ...this.children.flatMap(child => child.all ? child.all() : [])]; }
  }
  const release = {}; const finish = {};
  const context = {
    BM: {register: spec => { registered = spec; }}, Promise, console,
    setTimeout: (fn, ms) => { const id = {fn, ms}; timers.push(id); return id; }, clearTimeout: id => { id.cleared = true; },
    window: {appPanels: (name, section) => new Promise(resolve => { finish[name] = () => { section.append(Object.assign(new Element('p'), {textContent: `${name} data`})); resolve(); }; })},
  };
  vm.createContext(context);
  vm.runInContext(fs.readFileSync('plugins/dashboard-starter/panels/app-panels.js', 'utf8'), context);
  const ctx = {node: (tag, text) => Object.assign(new Element(tag), {textContent: text || ''}), protectedText: (tag, text) => Object.assign(new Element(tag), {textContent: text})};
  const body = new Element('div');
  const rendering = registered.render(body, {projects: [{project: 'fast'}, {project: 'slow'}]}, {source: {}}, ctx);
  await new Promise(resolve => setImmediate(resolve));
  finish.fast();
  await new Promise(resolve => setImmediate(resolve));
  const give = timers.filter(t => !t.cleared && t.ms === 8000);
  assert.equal(give.length, 1, 'only the slow block still waits');
  assert.ok(registered && give[0].ms < 10000, 'the block gives up before the panel-wide 10 s limit');
  give[0].fn(); await rendering;
  const text = body.all().map(node => node.textContent).join('|');
  assert.match(text, /fast data/); assert.match(text, /slow is taking longer than expected/);
  finish.slow(); await new Promise(resolve => setImmediate(resolve));
  assert.match(body.all().map(node => node.textContent).join('|'), /slow data/, 'the slow block fills when the app answers');
  console.log('Starter app panels: each block gives up on its own and fills in later');
})().catch(error => { console.error(error); process.exitCode = 1; });
