/* SPDX-License-Identifier: Apache-2.0 */
'use strict';
const vm = require('node:vm'), fs = require('node:fs'), assert = require('node:assert/strict');
class Element {
  constructor(tag = 'div') { this.tagName = tag; this.listeners = new Map(); this.children = []; this.dataset = {}; this.hidden = true; this.text = ''; }
  set textContent(value) { this.text = value; this.children = []; }
  get textContent() { return this.text + this.children.map(child => child.textContent).join(''); }
  addEventListener(name, callback) { this.listeners.set(name, callback); }
  replaceChildren(...children) { this.text = ''; this.children = children; }
  append(child) { this.children.push(child); }
  contains(child) { return this.children.includes(child); }
}
const nodes = new Map(), get = id => { if (!nodes.has(id)) nodes.set(id, new Element()); return nodes.get(id); };
const streams = [], windowListeners = new Map(), requests = [];
class Stream {
  static CLOSED = 2;
  constructor(url) { this.url = url; this.listeners = new Map(); this.readyState = 1; streams.push(this); }
  addEventListener(name, callback) { this.listeners.set(name, callback); }
  close() { this.closed = true; this.readyState = Stream.CLOSED; }
  refuse() { this.readyState = Stream.CLOSED; this.onerror(); }
}
const reason = '4 event streams are already open through this dashboard; close another dashboard tab and reload.';
let response = () => ({ok: false, status: 503, json: async () => ({ok: false, error: {message: reason}}), text: async () => JSON.stringify(({ok: false, error: {message: reason}}))});
const context = {
  dispatched: [],
  document: {getElementById: get, hidden: false, addEventListener() {}},
  EventSource: Stream, URLSearchParams, AbortController, console, setTimeout, clearTimeout,
  BM: {
    retryRead: async read => read(),
    body: async r => { if (r.status === 401) { context.dispatched.push('expired'); throw new Error('Session expired. Sign in again.'); } return JSON.parse(await r.text()); },
    api: async path => path === '/api/layouts' ? {layouts: [{id: 'overview'}]} : {actions: []},
    node: (tag, text) => { const node = new Element(tag); node.textContent = text; return node; },
    protectedText: (tag, text) => { const node = new Element(tag); node.textContent = text; return node; }
  },
  fetch: async path => { requests.push(path); return response(); }
};
context.window = context;
context.addEventListener = (name, callback) => windowListeners.set(name, callback);
vm.createContext(context);
vm.runInContext(fs.readFileSync('plugins/dashboard-starter/app.js', 'utf8'), context);
const tick = () => new Promise(setImmediate);
const retryButton = id => get(id).children.find(child => child.tagName === 'button');
(async () => {
  await tick();
  streams[0].refuse();
  await tick();
  assert.equal(get('live-stream-error').hidden, false, 'fleet refusal must be visible beside the live panels');
  assert.ok(get('live-stream-error').textContent.includes(reason), 'show the proxy refusal verbatim as text');
  assert.equal(requests[0], '/api/live');
  retryButton('live-stream-error').listeners.get('click')();
  assert.equal(get('live-stream-error').hidden, true);
  assert.equal(streams.length, 2, 'retry opens a new fleet stream');

  windowListeners.get('boxmunge-job')({detail: '01ARZ3NDEKTSV4RRFFQ69G5FAV'});
  const job = streams.find(stream => stream.url.startsWith('/api/job-stream'));
  job.refuse();
  await tick();
  assert.equal(get('job-stream-error').hidden, false, 'job refusal must be visible in the event feed');
  assert.ok(get('job-stream-error').textContent.includes(reason));
  assert.equal(requests[1], '/api/job-stream?id=01ARZ3NDEKTSV4RRFFQ69G5FAV');
  retryButton('job-stream-error').listeners.get('click')();
  assert.equal(get('job-stream-error').hidden, true);
  assert.equal(streams.filter(stream => stream.url.startsWith('/api/job-stream')).length, 2);

  const latest = streams.at(-1);
  latest.listeners.get('api_error')({data: JSON.stringify({ok: false, error: {message: 'Stream permission expired. Sign in again.'}})});
  assert.ok(get('job-stream-error').textContent.includes('Stream permission expired. Sign in again.'));
  assert.equal(latest.closed, true, 'stop a stream reporting an API error until retry');

  let canceled = false;
  response = () => ({ok: true, body: {cancel: async () => { canceled = true; }}});
  retryButton('live-stream-error').listeners.get('click')();
  streams.at(-1).refuse();
  await tick();
  assert.equal(canceled, true, 'release a diagnostic stream accepted after capacity changed');
  assert.ok(get('live-stream-error').textContent.includes('Retry to reconnect'));
  response = () => ({ok: false, status: 401, text: async () => 'Signed out. Open the dashboard to sign in again.'});
  retryButton('live-stream-error').listeners.get('click')();
  streams.at(-1).refuse();
  await tick();
  assert.deepEqual(context.dispatched, ['expired'], 'a 401 on the follow-up fetch surfaces session expiry');
  assert.ok(get('live-stream-error').textContent.includes('Session expired'));
  console.log('Starter streams: fleet and job refusal reasons, explicit retry and diagnostic stream cleanup passed');
})().catch(error => { console.error(error); process.exitCode = 1; });
