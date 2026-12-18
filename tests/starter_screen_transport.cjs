/* SPDX-License-Identifier: Apache-2.0 */
'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const nodes = new Map(), calls = [], events = [];
const get = id => {
  if (!nodes.has(id)) nodes.set(id, {addEventListener() {}, dataset: {}});
  return nodes.get(id);
};
const created = {id: 'a'.repeat(64), url: 'https://dashboard.example/__boxmunge/wall?code=one-time'};
let error = null;
const context = {
  document: {getElementById: get},
  BM: {get: async () => ({}), body: async response => response},
  addEventListener() {}, dispatchEvent: event => events.push(event),
  fetch: async (path, options) => {
    calls.push([path, JSON.parse(options.body)]);
    return error ? {ok: false, error: {message: error}} : {ok: true, data: path.endsWith('/create') ? created : {}};
  },
};
context.window = context;
vm.createContext(context);
vm.runInContext(fs.readFileSync('plugins/dashboard-starter/controls.js', 'utf8'), context);
(async () => {
  const approval = '01ARZ3NDEKTSV4RRFFQ69G5FAV';
  assert.equal(typeof context.bmExecuteStatusScreen, 'function');
  const params = {layout: 'office', label: 'TV', days: 30};
  assert.strictEqual(await context.bmExecuteStatusScreen('walls.create', params, approval), created);
  for (const action of ['extend', 'end']) {
    assert.deepEqual(await context.bmExecuteStatusScreen('walls.' + action, {id: created.id}, approval), {});
  }
  assert.deepEqual(calls, [
    ['/api/status-screens/create', {params, approval_id: approval}],
    ['/api/status-screens/extend', {params: {id: created.id}, approval_id: approval}],
    ['/api/status-screens/end', {params: {id: created.id}, approval_id: approval}],
  ]);
  assert.deepEqual(events, [], 'Inline results never become jobs');
  for (const action of ['sessions.end', 'walls.remove', '__proto__', 'constructor', 'toString']) {
    await assert.rejects(() => context.bmExecuteStatusScreen(action, {}, approval));
  }
  await assert.rejects(() => context.bmExecuteStatusScreen('walls.end', {id: created.id}));
  assert.equal(calls.length, 3, 'Invalid operations and missing approval never fetch');
  error = 'This status screen has ended. Create a new one.';
  await assert.rejects(() => context.bmExecuteStatusScreen('walls.extend', {id: created.id}, approval), /has ended/);
  assert.ok(calls.every(([path]) => path !== '/api/session-end'));
  console.log('Status screen transport: fixed create/extend/end endpoints, inline results, approval and refusal passed');
})().catch(error => { console.error(error); process.exitCode = 1; });
