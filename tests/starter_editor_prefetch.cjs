/* SPDX-License-Identifier: Apache-2.0 */
'use strict';
const assert = require('node:assert/strict'), fs = require('node:fs'), vm = require('node:vm');
const context = {URLSearchParams, console, BM: {node: () => ({})}};
context.window = context; vm.createContext(context);
for (const file of ['editor-strings.js', 'editor-form.js']) vm.runInContext(fs.readFileSync('plugins/dashboard-starter/' + file, 'utf8'), context);
const form = context.BM.editorForm, ok = {data: [{name: 'stats'}], actions: []};
const waits = [];
const harness = (reply = async () => ok) => { const calls = []; let clock = 0; const api = path => { calls.push(path); return reply(path); }; return {calls, api, tick: ms => { clock += ms; }, sources: form.createSources(api, () => clock, 60000, 150, ms => { waits.push(ms); return Promise.resolve(); })}; };
(async () => {
  let h = harness();
  assert.deepEqual(h.sources.view(['shop']).map(v => v.state), ['loading'], 'unknown project reads as loading');
  const first = h.sources.ensure(['shop', 'blog']);
  assert.equal(h.calls.length, 1, 'the first catalogue starts at once; the next waits its turn');
  assert.deepEqual(waits, [150], 'refreshes start 150 ms apart');
  await h.sources.ensure(['shop']);
  assert.equal(h.calls.length, 2, 'in-flight read is shared');
  await first;
  assert.deepEqual(h.sources.view(['shop', 'blog']).map(v => v.state), ['ready', 'ready']);
  h.tick(59000); await h.sources.ensure(['shop', 'blog']);
  assert.equal(h.calls.length, 2, 'cache serves within a minute');
  h.tick(2000); await h.sources.ensure(['shop']);
  assert.equal(h.calls.length, 3, 'stale entry refreshes after a minute');
  assert.equal(h.sources.view(['blog'])[0].state, 'ready');
  await h.sources.ensure(['shop'], true);
  assert.equal(h.calls.length, 4, 'explicit reopen forces a refresh');
  // Stale data stays visible while a refresh is in flight.
  let release;
  const slow = harness(() => new Promise(resolve => { release = resolve; }));
  const pending = slow.sources.ensure(['shop']); assert.equal(slow.sources.view(['shop'])[0].state, 'loading');
  release(ok); await pending; slow.tick(61000);
  const again = slow.sources.ensure(['shop']); assert.equal(slow.sources.view(['shop'])[0].state, 'ready', 'cached data shown during refresh');
  release(ok); await again;
  // Failures are recorded, notify listeners and retry on the next stale access.
  let fail = true; const bad = harness(async () => { if (fail) throw Object.assign(new Error('nope'), {status: 403}); return ok; }), seen = [];
  bad.sources.subscribe(() => seen.push(bad.sources.view(['shop'])[0].state));
  await bad.sources.ensure(['shop']);
  assert.deepEqual(seen, ['failed']); assert.equal(bad.sources.view(['shop'])[0].error.status, 403);
  fail = false; bad.tick(61000); await bad.sources.ensure(['shop']);
  assert.equal(bad.sources.view(['shop'])[0].state, 'ready');
  // A synchronously throwing api cannot wedge the entry.
  const sync = harness(() => { throw new Error('boom'); });
  await sync.sources.ensure(['shop']); await sync.sources.ensure(['shop'], true);
  assert.equal(sync.calls.length, 2);
  // prefetch shares one cache per api function.
  const calls = []; const api = async path => { calls.push(path); return ok; };
  await form.prefetch(api, [{project: 'shop'}], true); await form.prefetch(api, [{project: 'shop'}]);
  assert.equal(calls.length, 1);
  // Three projects stagger 0, 150 and 300 ms; a project already in flight is not delayed or started twice.
  waits.length = 0; const many = harness(); const burst = many.sources.ensure(['a', 'b', 'c']); await many.sources.ensure(['b']); await burst;
  assert.deepEqual(waits, [150, 300]); assert.equal(many.calls.length, 3);
  // Sign-out drops every cached catalogue: the next prefetch asks again.
  form.drop(); await form.prefetch(api, [{project: 'shop'}]); assert.equal(calls.length, 2, 'catalogues read under the old session are gone');
  console.log('Editor source cache: sharing, ttl, force, failure and prefetch passed');
})().catch(error => { console.error(error); process.exitCode = 1; });
