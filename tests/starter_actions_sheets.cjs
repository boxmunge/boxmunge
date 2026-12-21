/* SPDX-License-Identifier: Apache-2.0 */
'use strict';
// The owner dashboard's action runner (actions.js): approval URL checks, the approval state
// machine (event, catch-up after the lifetime, cancel, blocked popup), app argument building,
// job polling stop conditions and plain error text. Loads core.js + strings.js + actions.js in node:vm.
const vm = require('node:vm'), fs = require('node:fs'), assert = require('node:assert/strict');
const DIR = 'plugins/dashboard-starter/';
const ID = n => '01ARZ3NDEKTSV4RRFFQ69G5F' + String.fromCharCode(65 + n) + 'A';

function harness({ui = {fixture: false, auth_origin: 'https://auth.example.com'}, blockPopup = false, hash = '#/p/shop'} = {}) {
  let now = 0, timerId = 0;
  const timers = new Map(), calls = [], opened = [], replies = {};
  const popup = {replaced: null, closed: false, location: {replace(u) { popup.replaced = u; }}, close() { popup.closed = true; }};
  let approvalCount = 0;
  const ctx = {
    console, URL, URLSearchParams, JSON, Promise,
    location: {origin: 'https://box.example.com', pathname: '/', search: '', hash},
    setTimeout: (fn, ms) => { timers.set(++timerId, {fn, at: now + ms}); return timerId; },
    clearTimeout: id => timers.delete(id),
    setInterval: (fn, ms) => { timers.set(++timerId, {fn, at: now + ms, every: ms}); return timerId; },
    clearInterval: id => timers.delete(id),
    addEventListener() {}, performance: {now: () => now},
    Intl, Date: class extends Date { static now() { return 1.8e12 + now; } },
  };
  ctx.window = ctx;
  ctx.open = (...a) => { opened.push(a); return blockPopup ? null : popup; };
  vm.createContext(ctx);
  for (const f of ['core.js', 'strings.js']) vm.runInContext(fs.readFileSync(DIR + f, 'utf8'), ctx);
  const BM = ctx.BM;
  class ApiError extends Error { constructor(m, status, code) { super(m); this.status = status; this.code = code; } }
  const answer = async (method, path, body) => {
    calls.push({method, path, body});
    const r = replies[path.split('?')[0]];
    const v = typeof r === 'function' ? r(body, path) : r;
    if (v instanceof Error) throw v;
    if (v === undefined) throw new Error('unexpected ' + method + ' ' + path);
    return v;
  };
  replies['/api/approval'] = () => { const id = ID(approvalCount++); return {approval_id: id, approve_url: 'https://auth.example.com/approve/' + id}; };
  BM.http = {get: p => answer('GET', p), post: (p, b) => answer('POST', p, b), q: (p, params) => p + '?' + new URLSearchParams(params)};
  BM.cache = {invalidated: [], invalidate(p) { this.invalidated.push(p); }, peek() {}};
  BM.store = {snap: {jobs: null}, loadUi: async () => ui, entry: () => null};
  BM.ui.toast = (...a) => { (ctx.toasts ||= []).push(a); };
  vm.runInContext(fs.readFileSync(DIR + 'actions.js', 'utf8'), ctx);
  const flush = async () => { for (let i = 0; i < 20; i++) await new Promise(setImmediate); };
  const advance = async ms => {
    const end = now + ms;
    for (;;) {
      const due = [...timers.entries()].filter(([, t]) => t.at <= end).sort((a, b) => a[1].at - b[1].at)[0];
      if (!due) break;
      const [id, t] = due; now = t.at;
      if (t.every) t.at += t.every; else timers.delete(id);
      await t.fn(); await flush();
    }
    now = end;
  };
  const sent = path => calls.filter(c => c.path.split('?')[0] === path);
  return {BM, A: BM.actions, P: BM.actions._pure, calls, sent, opened, popup, replies, advance, flush, ApiError, get toasts() { return ctx.toasts; }};
}

const job = (id, state, extra = {}) => ({id, action: 'project.pause', project: 'shop', state, params: '{}', principal: 'plugin:webui',
  created_at: '2026-12-18T10:00:00Z', started_at: state === 'queued' ? null : '2026-12-18T10:00:01Z',
  finished_at: state === 'succeeded' || state === 'failed' ? '2026-12-18T10:00:09Z' : null, error: null, result: null, ...extra});
const JOB = '01BX5ZZKBKACTAV9WEVGEMMVRZ';

(async () => {
  /* ---------- approval URL validation ---------- */
  {
    const {P} = harness(), id = ID(0), origin = 'https://box.example.com';
    const installed = {fixture: false, auth_origin: 'https://auth.example.com'};
    assert.equal(P.approveUrl(installed, {approval_id: id, approve_url: 'https://auth.example.com/approve/' + id}, origin), 'https://auth.example.com/approve/' + id);
    assert.throws(() => P.approveUrl(installed, {approval_id: id, approve_url: 'https://evil.example.com/approve/' + id}, origin), /did not point/, 'wrong origin');
    assert.throws(() => P.approveUrl(installed, {approval_id: id, approve_url: 'https://auth.example.com/approve/' + id + '?next=x'}, origin), /did not point/, 'extra query');
    assert.throws(() => P.approveUrl(installed, {approval_id: id, approve_url: 'https://auth.example.com/approve/' + id + '#x'}, origin), /did not point/, 'hash');
    assert.throws(() => P.approveUrl(installed, {approval_id: id, approve_url: 'https://auth.example.com/approve/' + ID(1)}, origin), /did not point/, 'other approval');
    assert.throws(() => P.approveUrl(installed, {approval_id: 'nope', approve_url: 'https://auth.example.com/approve/nope'}, origin), /invalid approval/);
    assert.throws(() => P.approveUrl({fixture: false, auth_origin: 'http://auth.example.com'}, {approval_id: id, approve_url: 'http://auth.example.com/approve/' + id}, origin), /sign-in address/);
    const gate = {fixture: true, test_gate: true, auth_origin: 'http://127.0.0.1:47562'};
    assert.equal(P.approveUrl(gate, {approval_id: id, approve_url: 'http://127.0.0.1:47562/approve/' + id}, origin), 'http://127.0.0.1:47562/approve/' + id);
    const fixture = {fixture: true, auth_origin: ''};
    assert.equal(P.approveUrl(fixture, {approval_id: id, approve_url: '/fixture-approve/' + id}, origin), origin + '/fixture-approve/' + id);
    assert.throws(() => P.approveUrl(fixture, {approval_id: id, approve_url: '/approve/' + id}, origin), /did not point/);
  }

  /* ---------- the state machine as plain functions ---------- */
  {
    const {P} = harness(), id = ID(0);
    assert.equal(P.approvalStep(id, {approval_id: id, status: 'pending'}).next, 'wait');
    assert.equal(P.approvalStep(id, {approval_id: ID(1), status: 'approved'}).next, 'wait', 'another approval is ignored');
    assert.equal(P.approvalStep(id, {approval_id: id, status: 'approved'}).next, 'execute');
    assert.match(P.approvalStep(id, {approval_id: id, status: 'expired'}).message, /timed out\. Nothing ran\./);
    assert.match(P.approvalStep(id, {approval_id: id, status: 'failed'}).message, /Nothing ran/);
    assert.deepEqual({...P.catchUp(id, [])}, {approval_id: id, status: 'unavailable'});
    assert.equal(P.catchUp(id, [{approval_id: id, status: 'approved'}]).status, 'approved');
  }

  /* ---------- passkey: popup in the click, approval event, execute, poll to the end ---------- */
  {
    const h = harness();
    h.replies['/api/platform-action'] = () => job(JOB, 'queued');
    let state = 'running';
    h.replies['/api/job'] = () => job(JOB, state);
    const outcome = h.A.run({action: 'project.pause', project: 'shop', label: 'Pause', passkey: true}, null);
    assert.equal(h.opened.length, 1, 'the popup opens synchronously inside run()');
    await h.flush();
    const req = h.sent('/api/approval')[0].body;
    assert.deepEqual(JSON.parse(JSON.stringify(req)), {action: 'project.pause', params: {project: 'shop'}}, 'no return_to: the gate closes its passkey window');
    assert.equal(h.popup.replaced, 'https://auth.example.com/approve/' + ID(0));
    assert.ok(h.A.pending, 'waiting for the passkey');
    h.BM.emit('approval', {approval_id: ID(0), status: 'pending', expires: 1});
    await h.flush();
    assert.equal(h.sent('/api/platform-action').length, 0, 'pending does not execute');
    h.BM.emit('approval', {approval_id: ID(0), status: 'approved', expires: 1});
    await h.flush();
    assert.equal(h.A.pending, null);
    const exec = h.sent('/api/platform-action');
    assert.equal(exec.length, 1);
    assert.deepEqual(JSON.parse(JSON.stringify(exec[0].body)), {action: 'project.pause', params: {project: 'shop'}, approval_id: ID(0)});
    assert.ok(h.A.jobs.has(JOB));
    assert.equal(h.A.handoff.jobId, JOB, 'the job sheet can follow the passkey wait to its job');
    await h.advance(1500);
    assert.equal(h.sent('/api/job').length, 1, 'polls while running');
    assert.equal(h.A.jobs.get(JOB).steps[0].label, 'Approve with passkey');
    assert.equal(h.A.jobs.get(JOB).steps[0].status, 'done');
    state = 'succeeded';
    await h.advance(1500);
    const o = await outcome;
    assert.equal(o.ok, true); assert.equal(o.job.state, 'succeeded');
    const polls = h.sent('/api/job').length;
    await h.advance(10000);
    assert.equal(h.sent('/api/job').length, polls, 'polling stops once the job ends');
    assert.ok(h.BM.cache.invalidated.some(p => p.startsWith('/api/project?project=shop')), 'project reads invalidated');
    // The approval event arriving again later runs nothing twice.
    h.BM.emit('approval', {approval_id: ID(0), status: 'approved', expires: 1});
    await h.flush();
    assert.equal(h.sent('/api/platform-action').length, 1);
  }

  /* ---------- expired / failed approvals end with a message and run nothing ---------- */
  for (const status of ['expired', 'failed']) {
    const h = harness();
    const outcome = h.A.run({action: 'project.pause', project: 'shop', passkey: true}, null);
    await h.flush();
    h.BM.emit('approval', {approval_id: ID(0), status, expires: 1});
    const o = await outcome;
    assert.equal(o.ok, false); assert.equal(o.reason, 'denied'); assert.match(o.message, /Nothing ran/);
    assert.equal(h.sent('/api/platform-action').length, 0);
  }

  /* ---------- catch-up after the lifetime: no event arrived ---------- */
  {
    const h = harness();
    h.replies['/api/platform-action'] = () => job(JOB, 'succeeded');
    let list = [{approval_id: ID(0), status: 'pending'}];
    h.replies['/api/approvals'] = () => ({approvals: list});
    const outcome = h.A.run({action: 'project.pause', project: 'shop', passkey: true}, null);
    await h.flush();
    await h.advance(119000);
    assert.equal(h.sent('/api/approvals').length, 0, 'no read before the lifetime');
    await h.advance(1000);
    assert.equal(h.sent('/api/approvals').length, 1, 'one catch-up read at the lifetime');
    await h.advance(5000);
    assert.equal(h.sent('/api/approvals').length, 2, 'rechecks while still pending');
    list = [{approval_id: ID(0), status: 'approved'}];
    await h.advance(5000);
    const o = await outcome;
    assert.equal(o.ok, true, 'approved found by the catch-up read runs the action');
    assert.equal(h.sent('/api/platform-action')[0].body.approval_id, ID(0));
  }
  {
    const h = harness();
    h.replies['/api/approvals'] = () => ({approvals: []});
    const outcome = h.A.run({action: 'project.pause', project: 'shop', passkey: true}, null);
    await h.flush(); await h.advance(120000);
    const o = await outcome;
    assert.equal(o.reason, 'denied'); assert.match(o.message, /no longer open/);
  }

  /* ---------- cancel, blocked popup, one passkey step at a time ---------- */
  {
    const h = harness();
    const outcome = h.A.run({action: 'project.pause', project: 'shop', passkey: true}, null);
    await h.flush();
    const busy = await h.A.run({action: 'project.deploy', project: 'shop', passkey: true}, null);
    assert.equal(busy.reason, 'busy'); assert.equal(h.opened.length, 1, 'no second window while one waits');
    assert.equal(h.A.cancel(), true);
    const o = await outcome;
    assert.equal(o.reason, 'cancelled'); assert.equal(o.message, 'Cancelled. Nothing ran.'); assert.equal(h.popup.closed, true);
    h.BM.emit('approval', {approval_id: ID(0), status: 'approved', expires: 1});
    await h.flush();
    assert.equal(h.sent('/api/platform-action').length, 0, 'a passkey used after cancel runs nothing');
  }
  {
    const h = harness({blockPopup: true});
    const o = await h.A.run({action: 'project.pause', project: 'shop', passkey: true}, null);
    assert.equal(o.reason, 'blocked'); assert.match(o.message, /blocked the passkey window/);
    assert.equal(h.sent('/api/approval').length, 0);
  }
  {
    // A gate URL that does not match: the window closes and nothing is sent.
    const h = harness();
    h.replies['/api/approval'] = () => ({approval_id: ID(0), approve_url: 'https://evil.example.com/approve/' + ID(0)});
    const o = await h.A.run({action: 'project.pause', project: 'shop', passkey: true}, null);
    assert.equal(o.reason, 'failed'); assert.equal(h.popup.closed, true); assert.equal(h.popup.replaced, null);
  }

  /* ---------- app actions: argument building, low risk runs at once ---------- */
  {
    const h = harness();
    assert.equal(h.P.appArguments({amount: 3, note: '', skip: undefined, a: true, z: null}), '{"a":true,"amount":3}');
    assert.equal(h.P.appArguments({}), '{}');
    const spec = {action: 'app.action', project: 'shop', name: 'reset', params: {amount: 2}, passkey: true};
    assert.deepEqual(JSON.parse(JSON.stringify(h.P.approvalParams(spec))), {project: 'shop', name: 'reset', arguments: '{"amount":2}'});
    assert.deepEqual(JSON.parse(JSON.stringify(h.P.request(spec, ID(3)))), {path: '/api/app-action', body: {project: 'shop', name: 'reset', arguments: '{"amount":2}', approval_id: ID(3)}});
    const inline = {action: 'walls.create', inline: '/api/status-screens/create', params: {layout: 'ops', label: 'Wall'}, passkey: true};
    assert.deepEqual(JSON.parse(JSON.stringify(h.P.request(inline, ID(3)))), {path: '/api/status-screens/create', body: {params: {layout: 'ops', label: 'Wall'}, approval_id: ID(3)}});
    assert.throws(() => h.P.check({action: 'walls.end', inline: '/api/status-screens/create', passkey: true}), /not the inline path/);
    assert.throws(() => h.P.check({action: 'walls.create', inline: '/api/status-screens/create', passkey: false}), /always needs a passkey/);
    assert.throws(() => h.P.check({action: 'app.action', project: 'shop', passkey: false}), /spec.name/);
    assert.throws(() => h.P.check({action: 'project.backup', project: 'shop'}), /spec.passkey/);

    h.replies['/api/app-action'] = () => ({...job(JOB, 'succeeded'), action: 'app.action', params: '{"name":"increment"}'});
    const o = await h.A.run({action: 'app.action', project: 'shop', name: 'increment', params: {amount: 1}, passkey: false}, null);
    assert.equal(h.opened.length, 0, 'low risk opens no window');
    assert.deepEqual(JSON.parse(JSON.stringify(h.sent('/api/app-action')[0].body)), {project: 'shop', name: 'increment', arguments: '{"amount":1}'});
    assert.equal(o.ok, true);
    const fields = h.A.fieldsFromSchema('{"properties":{"amount":{"maximum":10,"minimum":1,"type":"integer"}},"required":["amount"],"type":"object"}');
    assert.deepEqual(JSON.parse(JSON.stringify(fields)), [{name: 'amount', type: 'integer', label: 'Amount', help: '', required: true, min: 1, max: 10}]);
  }
  {
    // Inline passkey actions resolve with the endpoint's data.
    const h = harness();
    h.replies['/api/status-screens/create'] = () => ({url: 'https://box.example.com/wall#k', id: 'abc'});
    const outcome = h.A.run({action: 'walls.create', inline: '/api/status-screens/create', params: {layout: 'ops', label: 'Wall'}, passkey: true}, null);
    await h.flush();
    assert.deepEqual(JSON.parse(JSON.stringify(h.sent('/api/approval')[0].body.params)), {layout: 'ops', label: 'Wall'});
    h.BM.emit('approval', {approval_id: ID(0), status: 'approved', expires: 1});
    const o = await outcome;
    assert.equal(o.ok, true); assert.equal(o.data.url, 'https://box.example.com/wall#k'); assert.equal(o.job, null);
  }

  /* ---------- job polling stop conditions ---------- */
  {
    const h = harness();
    assert.equal(h.P.finished({state: 'succeeded'}), true);
    assert.equal(h.P.finished({state: 'failed'}), true);
    assert.equal(h.P.finished({state: 'running'}), false);
    assert.equal(h.P.finished({state: 'queued'}), false);
    h.replies['/api/platform-action'] = () => job(JOB, 'queued', {action: 'project.backup'});
    h.replies['/api/job'] = () => job(JOB, 'failed', {action: 'project.backup', error: {code: 'failed', message: 'Backup command exited 1: pg_dump: connection refused. Run `sudo boxmunge backup shop` over SSH. {"x":1}'}});
    const outcome = h.A.run({action: 'project.backup', project: 'shop', passkey: false}, null);
    await h.flush(); await h.advance(1500);
    const o = await outcome;
    assert.equal(o.ok, false); assert.equal(o.reason, 'failed');
    assert.doesNotMatch(o.message, /sudo|SSH|\{/); assert.match(o.message, /refused the connection|connection refused/);
    // Failure words: strings.js's classifier when present (what + next, raw kept), else say() and a generic next step.
    const f = h.A.failure('Backup command exited 1: pg_dump: connection refused', 'project.backup', 'failed');
    assert.ok(f.what && f.next); assert.match(f.raw, /pg_dump/); assert.doesNotMatch(f.what, /pg_dump/);
    assert.equal(h.A.failure('boom', 'project.deploy', 'stale_approval').next, 'The project changed after you approved. Start it again.');
    for (const action of ['settings.set_offsite', 'settings.clear_alerts'])
      assert.equal(h.A.failure('boom', action, 'stale_approval').next, 'Your box settings changed after you approved; check them and try again.');
    const words = h.BM.words.failure; h.BM.words.failure = undefined;
    assert.deepEqual({...h.A.failure('It broke. Run `sudo x`.', 'project.deploy')}, {what: 'It broke.', next: 'Check the project, then try again.', raw: 'It broke. Run `sudo x`.'});
    h.BM.words.failure = words;
    const n = h.sent('/api/job').length; await h.advance(6000);
    assert.equal(h.sent('/api/job').length, n, 'a failed job stops polling');
    assert.ok(!h.toasts?.length, 'no toast while the project is on screen: one report');
  }
  {
    // Elsewhere (the Box screen), a finished job does toast.
    const h = harness({hash: '#/'});
    h.replies['/api/platform-action'] = () => job(JOB, 'succeeded', {action: 'project.backup'});
    await h.A.run({action: 'project.backup', project: 'shop', passkey: false}, null);
    assert.equal(h.toasts?.length, 1, 'a finish toast when the project is not on screen');
    // Short jobs earn no jobline.
    assert.equal(h.A.jobline('shop'), '', 'a job that ended within 3 s gets no jobline');
  }
  {
    const h = harness();
    h.replies['/api/platform-action'] = () => job(JOB, 'running', {action: 'project.backup'});
    h.replies['/api/job'] = () => job(JOB, 'running', {action: 'project.backup'});
    let events = 0; h.BM.on('job', () => events++);
    h.A.run({action: 'project.backup', project: 'shop', passkey: false}, null);
    await h.flush();
    assert.equal(h.A.jobline('shop'), '', 'no jobline in the first 3 s');
    const before = events; await h.advance(3200);
    assert.ok(events > before, 'a job event at the 3 s mark so screens add the jobline');
    assert.match(h.A.jobline('shop'), /Backing up shop/);
  }
  {
    // Signed out while following: stop polling rather than hammer the box.
    const h = harness();
    h.replies['/api/platform-action'] = () => job(JOB, 'running', {action: 'project.backup'});
    h.replies['/api/job'] = () => new h.ApiError('Your sign-in ended. Sign in again.', 401, 'expired');
    h.A.run({action: 'project.backup', project: 'shop', passkey: false}, null);
    await h.flush(); await h.advance(1500); await h.advance(6000);
    assert.equal(h.sent('/api/job').length, 1, 'a 401 stops polling');
    assert.match(h.A.jobs.get(JOB).lost, /sign-in ended/);
  }

  /* ---------- plain error text ---------- */
  {
    const h = harness();
    h.replies['/api/platform-action'] = () => new h.ApiError('Project shop is locked by another job. Run sudo boxmunge job show 01X over SSH. Then try again later. And more.', 409, 'conflict');
    const o = await h.A.run({action: 'project.backup', project: 'shop', passkey: false}, null);
    assert.equal(o.reason, 'failed');
    assert.doesNotMatch(o.message, /sudo|SSH/);
    assert.ok(o.message.split(/(?<=[.!?])\s+/).length <= 2, 'two sentences at most');
    const t = h.P.errorText(new h.ApiError('Bad {"a":1} thing.', 400, 'invalid_params'));
    assert.equal(t.text, 'Bad thing.'); assert.match(t.detail, /invalid_params/);
  }
  console.log('starter_actions_sheets: ok');
})().catch(e => { console.error(e); process.exit(1); });
