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
async function scenario(kind, refusal, route) {
  const nodes = new Map(), timers = new Map(), calls = [], streams = [], errors = [], events = [];
  const get = id => { if (!nodes.has(id)) nodes.set(id, new Element()); return nodes.get(id); };
  get('appearance-form').append(new Element('button'));
  let fail = true;
  const c = {console: {...console, error: (...args) => errors.push(args)}, Date, Intl, URLSearchParams, CustomEvent: class { constructor(type) { this.type = type; } }, dispatchEvent(event) { events.push(event.type); },
    document: {getElementById: get, createElement: tag => new Element(tag), addEventListener() {}, querySelector: () => new Element()},
    localStorage: {getItem() {}, setItem() {}}, addEventListener() {},
    setTimeout(fn, ms) { const token = {}; timers.set(token, {fn, ms}); return token; }, clearTimeout(token) { timers.delete(token); },
    EventSource: class { constructor() { this.listeners = new Map(); streams.push(this); } addEventListener(name, fn) { this.listeners.set(name, fn); } close() {} },
    fetch: async path => {
      calls.push(path);
      const issue = typeof refusal === 'function' ? refusal(path) : refusal;
      const blocked = issue && fail && (Array.isArray(route) ? route.includes(path) : path === (route || (kind === 'layouts' ? '/api/layouts' : '/api/appearance')));
      if (blocked && issue.thrown) throw issue.thrown;
      const data = path === '/api/layouts' ? {layouts: [{id: 'overview', document: {title: 'Overview', panels: [], grid: {columns: 12}}}]} : path === '/api/catalog' ? {actions: []} : path === '/themes.json' ? {themes: ['graphite']} : path === '/api/themes' ? {themes: [{id: 'graphite', builtin: true}]} : {theme: 'graphite', mode: 'dark'};
      return {ok: !blocked, status: blocked ? issue.status : 200, text: async () => blocked ? issue.raw ?? JSON.stringify({ok: false, error: {message: issue.message}}) : JSON.stringify({ok: true, data})};
    }};
  c.window = c; vm.createContext(c);
  const scripts = ['layout.js', ...(kind === 'layouts' ? ['app.js'] : ['appearance-strings.js', 'appearance.js'])];
  scripts.forEach(file => vm.runInContext(fs.readFileSync('plugins/dashboard-starter/' + file, 'utf8'), c, {filename: file}));
  await tick();
  return {c, get, calls, timers, streams, errors, events, recover() { fail = false; }, async advance() { const [token, timer] = [...timers][0] || []; assert.ok(timer, 'initial load schedules a retry'); timers.delete(token); timer.fn(); await tick(); return timer.ms; }};
}
(async () => {
  const failures = [];
  async function check(name, fn) { try { await fn(); } catch (error) { failures.push(name + ': ' + error.message.split('\n')[0]); } }
  for (const kind of ['layouts', 'appearance']) {
    for (const [name, refusal, expected] of [
      ['expired session', {status: 401, raw: 'Sign in'}, /Session expired\. Sign in again\./],
      ['HTTP 500 text', {status: 500, raw: '<h1>Upstream failed</h1>\n/private/box/secret.py\x00 \u202e ' + 'x'.repeat(2000)}, /HTTP 500: Upstream failed/],
      ['HTTP 500 JSON', {status: 500, message: 'Storage unavailable at /srv/private/layout.json'}, /Storage unavailable/],
      ['permission refusal', {status: 403, message: 'This dashboard is not allowed. Ask the box owner.'}, /not allowed/],
      ['TypeError', {thrown: new TypeError('Cannot read properties of undefined (reading panels)')}, /Cannot read properties of undefined/],
      ['unrelated 503', {status: 503, message: 'Database configuration is invalid'}, /Database configuration is invalid/],
    ]) await check(kind + ': ' + name, async () => {
      const s = await scenario(kind, refusal);
      const region = s.get(kind === 'layouts' ? 'layout-load-status' : 'appearance-status');
      assert.match(region.textContent, expected);
      assert.doesNotMatch(region.textContent, /busy or unavailable|\/private|\/srv|\x00|\u202e|<h1>/);
      assert.ok(region.textContent.length <= 600, 'visible diagnostics are bounded');
      assert.equal(region.querySelector('button'), undefined, 'permanent failures do not offer a futile Retry');
      assert.equal(s.timers.size, 0, 'permanent failures are not retried');
      if (name === 'expired session') assert.ok(s.events.includes('boxmunge-session-expired'));
      else assert.equal(s.errors.length, 1, 'the original diagnostic reaches console.error');
    });
    await check(kind + ': backlog Retry', async () => {
      const s = await scenario(kind, {status: 503, message: 'The dashboard already has 6 reads waiting for apid'});
      for (let i = 0; i < 3; i++) await s.advance();
      const region = s.get(kind === 'layouts' ? 'layout-load-status' : 'appearance-status');
      assert.match(region.textContent, /busy or unavailable/);
      const retry = region.querySelector('button'); assert.ok(retry); s.recover();
      await retry.listeners.get('click')(); await tick();
      assert.doesNotMatch(region.textContent, /busy or unavailable/);
      if (kind === 'appearance') assert.equal(s.get('theme-fallback').hidden, true);
    });
  }
  await check('catalog failure is visible and logged', async () => {
    const s = await scenario('appearance', {status: 500, message: 'Theme catalog storage failed at /private/themes'}, '/api/themes');
    const fallback = s.get('theme-fallback');
    assert.equal(fallback.hidden, false); assert.match(fallback.textContent, /Theme catalog storage failed/);
    assert.doesNotMatch(fallback.textContent, /\/private/); assert.equal(s.errors.length, 1);
  });
  await check('successful Retry clears an earlier catalog fallback', async () => {
    const s = await scenario('appearance', {status: 503, message: 'apid stayed busy for 5s'}, ['/api/themes', '/api/appearance']);
    for (let i = 0; i < 6; i++) await s.advance();
    assert.equal(s.get('theme-fallback').hidden, false);
    assert.match(s.get('theme-fallback').textContent, /built-in themes only/);
    s.recover(); await s.get('appearance-status').querySelector('button').listeners.get('click')(); await tick();
    assert.equal(s.get('theme-fallback').hidden, true);
    assert.equal(s.get('theme-fallback').textContent, '', 'recovered fallback has no stale diagnostic');
  });
  await check('backlog does not hide a concurrent permanent failure', async () => {
    const s = await scenario('layouts', path => path === '/api/layouts' ? {status: 503, message: 'apid stayed busy for 5s'} : {status: 500, message: 'Catalog storage failed'}, ['/api/layouts', '/api/catalog']);
    for (let i = 0; i < 3; i++) await s.advance();
    const region = s.get('layout-load-status');
    assert.match(region.textContent, /Catalog storage failed/);
    assert.equal(region.querySelector('button'), undefined);
    assert.equal(s.errors.length, 1);
  });
  await check('both concurrent permanent failures are logged', async () => {
    const s = await scenario('layouts', {status: 500, message: 'Storage failed'}, ['/api/layouts', '/api/catalog']);
    assert.match(s.get('layout-load-status').textContent, /Storage failed/);
    assert.equal(s.errors.length, 2);
  });
  assert.deepEqual(failures, []);
  console.log('Starter round 5 recovery: real diagnostics, session, HTTP, permission, programming errors, backlog Retry and fallback cleanup passed');
})().catch(error => { console.error(error); process.exitCode = 1; });
