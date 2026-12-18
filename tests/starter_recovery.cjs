/* SPDX-License-Identifier: Apache-2.0 */
'use strict';
const assert = require('node:assert/strict'), fs = require('node:fs'), vm = require('node:vm');
const tick = () => new Promise(setImmediate);
class Element {
  constructor(tag = 'div') { this.tagName = tag.toUpperCase(); this.children = []; this.dataset = {}; this.style = {}; this.listeners = new Map(); this.attributes = {}; this._text = ''; this.value = ''; this.hidden = false; }
  get childNodes() { return this.children; }
  set textContent(value) { (this.writes ||= []).push(String(value)); this._text = String(value); this.children = []; }
  get textContent() { return this._text + this.children.map(child => child.textContent).join(''); }
  append(...children) { children.forEach(child => { child.parentNode = this; }); this.children.push(...children); }
  replaceChildren(...children) { this._text = ''; this.children = []; this.append(...children); }
  addEventListener(name, fn) { this.listeners.set(name, fn); }
  setAttribute(name, value) { this.attributes[name] = value; }
  closest() { return null; }
  contains() { return false; }
  focus() { this.focused = true; }
  all() { return this.children.flatMap(child => [child, ...child.all()]); }
  querySelector(selector) { return this.all().find(child => child.tagName === (selector.startsWith('button') ? 'BUTTON' : selector.toUpperCase())); }
}
async function scenario(kind, refused) {
  const nodes = new Map(), timers = new Map(), calls = [], streams = [];
  const get = id => { if (!nodes.has(id)) nodes.set(id, new Element()); return nodes.get(id); };
  get('appearance-form').append(new Element('button'));
  let fail = refused;
  const c = {console, Date, Intl, URLSearchParams,
    document: {getElementById: get, createElement: tag => new Element(tag), addEventListener() {}, querySelector: () => new Element()},
    localStorage: {getItem() {}, setItem() {}}, addEventListener() {},
    setTimeout(fn, ms) { const token = {}; timers.set(token, {fn, ms}); return token; }, clearTimeout(token) { timers.delete(token); },
    EventSource: class { constructor() { this.listeners = new Map(); streams.push(this); } addEventListener(name, fn) { this.listeners.set(name, fn); } close() {} },
    fetch: async path => {
      calls.push(path);
      const blocked = path === (kind === 'layouts' ? '/api/layouts' : '/api/appearance') && fail-- > 0;
      const data = path === '/api/layouts' ? {layouts: [{id: 'overview', document: {title: 'Overview', panels: [], grid: {columns: 12}}}]} : path === '/api/catalog' ? {actions: []} : path === '/api/themes' ? {themes: [{id: 'graphite', builtin: true}]} : {theme: 'graphite', mode: 'dark'};
      return {ok: !blocked, status: blocked ? 503 : 200, text: async () => JSON.stringify(blocked ? {ok: false, error: {message: 'The dashboard already has 6 reads waiting for apid; Close extra dashboard tabs'}} : {ok: true, data})};
    }};
  c.window = c; vm.createContext(c);
  const scripts = ['layout.js', ...(kind === 'layouts' ? ['app.js'] : ['appearance-strings.js', 'appearance.js'])];
  scripts.forEach(file => vm.runInContext(fs.readFileSync('plugins/dashboard-starter/' + file, 'utf8'), c, {filename: file}));
  await tick();
  return {c, get, calls, timers, streams, recover() { fail = 0; }, async advance() { const [token, timer] = [...timers][0] || []; assert.ok(timer, 'initial load schedules a retry'); timers.delete(token); timer.fn(); await tick(); return timer.ms; }};
}
(async () => {
  for (const kind of ['layouts', 'appearance']) {
    const count = s => s.calls.filter(path => path === (kind === 'layouts' ? '/api/layouts' : '/api/appearance')).length;
    const transient = await scenario(kind, 1);
    assert.equal(count(transient), 1); await transient.advance(); assert.equal(count(transient), 2);
    assert.equal(kind === 'layouts' ? transient.get('layout-picker').children.length : transient.get('theme').children.length, 1, 'transient backlog recovers without reloading the page');
    const persistent = await scenario(kind, Infinity), delays = [];
    if (kind === 'layouts') { await persistent.get('refresh').listeners.get('click')(); assert.equal(count(persistent), 1, 'Refresh does not start a second retry loop'); }
    for (let i = 0; i < 3; i++) delays.push(await persistent.advance());
    assert.equal(count(persistent), 4); assert.ok(delays[0] < delays[1] && delays[1] < delays[2], 'retry delay backs off');
    assert.equal(persistent.timers.size, 0, 'automatic attempts stop after a bounded number');
    const region = persistent.get(kind === 'layouts' ? 'layout-load-status' : 'appearance-status');
    assert.equal(region.writes.filter(text => /retrying/i.test(text)).length, 1, 'the waiting message is announced once');
    if (kind === 'appearance') assert.equal(persistent.get('box-mode').disabled, true, 'appearance choices wait for the initial read');
    assert.match(region.textContent, /could not be loaded|could not be read/i);
    assert.doesNotMatch(region.textContent, /6 reads|apid|extra dashboard tabs/i);
    const retry = region.querySelector('button'); assert.ok(retry, 'a persistent read refusal offers Retry');
    assert.equal(retry.textContent, 'Retry'); persistent.recover(); await retry.listeners.get('click')(); await tick();
    assert.equal(count(persistent), 5);
    assert.equal(kind === 'layouts' ? persistent.get('layout-picker').children.length : persistent.get('theme').children.length, 1);
    if (kind === 'layouts') assert.equal(region.hidden, true);
    else assert.doesNotMatch(region.textContent, /could not/);
    if (kind === 'appearance') assert.equal(persistent.get('box-mode').disabled, false);
  }
  const {c, timers} = await scenario('layouts', 0);
  let attempts = 0;
  await assert.rejects(c.BM.retryRead(() => { attempts++; throw Object.assign(new Error('Forbidden'), {status: 403}); }));
  assert.equal(attempts, 1); assert.equal(timers.size, 0, 'permission failures are not retried automatically');
  console.log('Starter initial reads: bounded backoff, transient recovery, persistent Retry and manual recovery passed');
})().catch(error => { console.error(error); process.exitCode = 1; });
