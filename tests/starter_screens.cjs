/* SPDX-License-Identifier: Apache-2.0 */
'use strict';
const assert = require('node:assert/strict'), fs = require('node:fs'), vm = require('node:vm');
// The same socket-free DOM surface used by the starter's other Node contracts.
class Element {
  constructor(tag = 'div') {
    this.tagName = tag.toUpperCase(); this.children = []; this.dataset = {}; this.attributes = {};
    this.listeners = new Map(); this._text = ''; this.value = ''; this.hidden = false; this.disabled = false;
  }
  set textContent(value) { this._text = String(value); this.children = []; }
  get textContent() { return this._text + this.children.map(child => child.textContent).join(''); }
  append(...items) { for (const item of items) { item.parentNode = this; this.children.push(item); } }
  replaceChildren(...items) { this._text = ''; this.children = []; this.append(...items); }
  setAttribute(key, value) { this.attributes[key] = String(value); }
  getAttribute(key) { return this.attributes[key]; }
  addEventListener(key, fn) { if (!this.listeners.has(key)) this.listeners.set(key, []); this.listeners.get(key).push(fn); }
  async emit(key, extra = {}) { for (const fn of this.listeners.get(key) || []) await fn({preventDefault() {}, ...extra}); }
  showModal() { this.open = true; } close() { this.open = false; }
  focus() { this.focused = true; } scrollIntoView() {} select() { this.selected = true; }
  all() { return this.children.flatMap(child => [child, ...child.all()]); }
  querySelectorAll(selector) { return this.all().filter(child => selector === '*' ||
    (selector === '[data-screen-control]' ? 'screenControl' in child.dataset : child.tagName === selector.toUpperCase())); }
}
const tick = async () => { for (let i = 0; i < 8; i++) await new Promise(setImmediate); };
const approvalId = '01ARZ3NDEKTSV4RRFFQ69G5FAV', id = 'a'.repeat(64);
const url = 'https://dash.example.com/__boxmunge/wall?code=ABCD-EFGH-JKLM';
const wall = {id, kind: 'wall', label: 'Office TV', layout: 'office', host: 'dash.example.com',
  project: null, created: 1800000000, last_seen: 1800000060, expires: 1802592000};
const owner = {id: 'b'.repeat(64), host: 'dash.example.com', created: 1800000000, seen: 1800000030};
async function setup() {
  const nodes = new Map(), listeners = new Map(), calls = [], popups = [], copied = [], timers = new Map();
  const get = key => {
    for (const node of [...nodes.values()].flatMap(node => [node, ...node.all()])) if (node.id === key) return node;
    if (!nodes.has(key)) { const node = new Element(); node.id = key; nodes.set(key, node); }
    return nodes.get(key);
  };
  const s = {get, calls, popups, copied, timers, refusal: null, blocked: false, result: {id, url}, sessions: [owner, wall], walls: [wall], support: 'on'};
  const c = {
    document: {getElementById: get, createElement: tag => new Element(tag)}, URL, URLSearchParams, Date, Intl, console,
    location: {origin: 'https://dash.example.com', host: 'dash.example.com', pathname: '/', search: '', hash: ''},
    navigator: {clipboard: {writeText: async text => copied.push(text)}},
    setTimeout: (fn, ms) => { const timer = {}; timers.set(timer, {fn, ms}); return timer; },
    clearTimeout: timer => timers.delete(timer), setInterval: (fn, ms) => { const timer = {}; timers.set(timer, {fn, ms}); return timer; },
    clearInterval: timer => timers.delete(timer),
    open: () => {
      if (s.blocked) return null;
      const popup = {closed: false, close() { this.closed = true; }, location: {replace: target => { popup.target = target; }}};
      popups.push(popup); return popup;
    },
    addEventListener: (key, fn) => { if (!listeners.has(key)) listeners.set(key, []); listeners.get(key).push(fn); },
    dispatchEvent: async event => { for (const fn of listeners.get(event.type) || []) await fn(event); },
    CustomEvent: class { constructor(type, init) { this.type = type; Object.assign(this, init); } },
    fetch: async (path, options = {}) => {
      const body = options.body ? JSON.parse(options.body) : null; calls.push({path, body, options});
      if (s.refusal && s.refusal.path === path) return {ok: false, error: {message: s.refusal.text}};
      if (path.endsWith('/end')) s.walls = s.walls.filter(row => body.params.id !== 'all' && row.id !== body.params.id);
      const data = path === '/api/status-screens' ? {walls: s.walls, support: s.support} : path === '/api/approvals' ? {approvals: []} : path === '/api/ui' ? {fixture: false, auth_origin: 'https://auth.example.com'} :
        path === '/api/approval' ? {approval_id: approvalId, approve_url: s.approveURL || 'https://auth.example.com/approve/' + approvalId} :
        path.startsWith('/api/security/sessions?') ? {sessions: s.sessions} :
        path.endsWith('/create') ? s.result : {};
      return {ok: true, data};
    },
  };
  c.BM = {get: path => c.fetch(path), body: async response => response,
    api: async path => { const response = await c.fetch(path, {cache: 'no-store'}); if (!response.ok) throw Error(response.error.message); return response.data; }};
  c.window = c; vm.createContext(c);
  for (const name of ['controls.js', 'screens-strings.js', 'screens.js']) vm.runInContext(fs.readFileSync('plugins/dashboard-starter/' + name, 'utf8'), c, {filename: name});
  s.c = c;
  c.BM.screens.context({layouts: [
    {id: 'office', document: {title: 'Office', scope: 'box'}},
    {id: 'project-ops', document: {title: 'Project operations', scope: 'project'}},
    {id: 'broken', error: 'Unreadable', document: null}], projects: [{project: 'shop'}]});
  await tick(); return s;
}
const click = (s, key) => s.get(key).emit('click');
async function approve(s) {
  await click(s, 'confirm-continue'); await tick();
  await s.c.dispatchEvent({type: 'boxmunge-approval', detail: {approval_id: approvalId, status: 'approved'}}); await tick();
}
async function list(s) { await click(s, 'sessions-open'); await tick(); }
async function create(s, label = 'Office TV') {
  await click(s, 'screens-new'); s.get('screen-label').value = label;
  await s.get('screen-form').emit('submit'); await tick();
}
function lastApproval(s) { return s.calls.filter(call => call.path === '/api/approval').at(-1)?.body; }

(async () => {
  const s = await setup(); await list(s);
  assert.equal(lastApproval(s), undefined, 'Screen listing needs no passkey');
  assert.deepEqual(s.calls.filter(c => c.path === '/api/status-screens').map(c => c.body), [{}]);
  assert.equal(s.popups.length, 0);
  await click(s, 'sessions-read'); await approve(s);
  assert.deepEqual(lastApproval(s).params, {view: 'sessions'});
  assert.equal(lastApproval(s).action, 'security.summary');
  assert.equal(s.popups[0].target, 'https://auth.example.com/approve/' + approvalId);
  assert.ok(s.calls.some(call => call.path === '/api/security/sessions?approval_id=' + approvalId));
  const rows = s.get('screens-list').textContent;
  for (const text of ['Office TV', 'office', 'dash.example.com', 'Created', 'Expires', 'Last seen', 'Extend status screen', 'End status screen']) assert.ok(rows.includes(text), text);
  assert.ok(!rows.includes(owner.id));
  assert.match(s.get('sessions-owners').textContent, /dash.example.com/);
  assert.ok(!s.calls.some(call => call.path === '/api/approvals'), 'Catch-up stays in the existing app stream');

  await create(s);
  assert.doesNotMatch(s.get('confirm-plan').textContent, /walls\./, 'The dashboard names status screens; the gate supplies the canonical plan');
  assert.equal(s.get('screen-label').maxLength, 40);
  for (const detail of ['Office TV', 'office', '30 days', 'Box']) assert.ok(s.get('confirm-plan').textContent.includes(detail), detail);
  assert.equal(s.get('screen-days').value, '30');
  assert.equal(s.get('screen-layout').children.find(child => child.value === 'broken').disabled, true);
  await approve(s);
  assert.deepEqual(lastApproval(s), {action: 'walls.create', params: {label: 'Office TV', layout: 'office', days: 30}, return_to: '/'});
  const created = s.calls.find(call => call.path === '/api/status-screens/create');
  assert.deepEqual(created.body, {params: {label: 'Office TV', layout: 'office', days: 30}, approval_id: approvalId});
  assert.equal(s.get('screen-pair-link').value, url); assert.equal(s.get('screen-pair-code').value, 'ABCD-EFGH-JKLM');
  await click(s, 'screen-copy-link'); await click(s, 'screen-copy-code'); assert.deepEqual(s.copied, [url, 'ABCD-EFGH-JKLM']);
  assert.match(s.get('screen-pairing').textContent, /10 minutes|ten minutes/);
  await click(s, 'screen-pair-done'); assert.equal(s.get('screen-pair-link').value, '');
  assert.equal(s.get('screen-pair-code').value, ''); assert.equal(s.get('screen-pairing').hidden, true);
  await list(s); assert.ok(!s.get('screens-list').textContent.includes('ABCD-EFGH-JKLM'));

  await click(s, 'screen-extend-' + id); assert.match(s.get('screen-form').textContent, /90 days/);
  assert.equal(s.get('screen-days').value, '30'); s.get('screen-days').value = '90';
  await s.get('screen-form').emit('submit'); await approve(s);
  assert.equal(lastApproval(s).action, 'walls.extend'); assert.deepEqual(lastApproval(s).params, {id, days: 90});
  assert.ok(s.calls.some(call => call.path === '/api/status-screens/extend'));
  await click(s, 'screen-end-' + id); await approve(s);
  assert.equal(lastApproval(s).action, 'walls.end'); assert.deepEqual(lastApproval(s).params, {id});
  assert.ok(s.calls.some(call => call.path === '/api/status-screens/end'));
  assert.ok(!s.calls.some(call => /session-end|platform-action/.test(call.path)));
  assert.match(s.get('sessions-owners').textContent, /dash.example.com/, 'End leaves owner sessions visible');
  assert.match(s.get('screens-list').textContent, /No status screens/);
  s.walls = [wall]; await list(s); await click(s, 'screens-end-all'); await approve(s);
  assert.equal(lastApproval(s).action, 'walls.end'); assert.deepEqual(lastApproval(s).params, {id: 'all'});

  for (const label of ['', '   ', 'a'.repeat(41), 'a\u202e', 'a\u200b', '\ud800']) {
    const bad = await setup(); await create(bad, label);
    assert.equal(bad.calls.filter(call => call.path === '/api/approval').length, 0);
    assert.match(bad.get('screens-error').textContent, /1–40 printable/);
  }
  for (const label of ['A', 'é'.repeat(40), '😀'.repeat(40), '<img src=x onerror=alert(1)>']) {
    const valid = await setup(); await create(valid, label); await approve(valid);
    assert.equal(lastApproval(valid).params.label, label);
    assert.equal(valid.get('screen-form').querySelectorAll('img').length, 0);
  }
  const project = await setup(); await click(project, 'screens-new');
  project.get('screen-label').value = 'Shop TV'; project.get('screen-layout').value = 'project-ops';
  await project.get('screen-layout').emit('change'); assert.equal(project.get('screen-project-field').hidden, false);
  project.get('screen-project').value = 'shop'; project.get('screen-days').value = '7';
  await project.get('screen-form').emit('submit');
  for (const detail of ['Shop TV', 'project-ops', '7 days', 'shop']) assert.ok(project.get('confirm-plan').textContent.includes(detail));
  await approve(project);
  assert.deepEqual(lastApproval(project).params, {label: 'Shop TV', layout: 'project-ops', project: 'shop', days: 7});

  // Refusals are rendered verbatim, including root's command, at admission and execution.
  const refusals = [
    'This box has 16 status screens. End one before creating another.',
    'Root switched status screens off for dash. Root command: sudo boxmunge-server plugin wall dash on',
    'This status screen has ended. Create a new one.',
    'Unknown status screen id; see ui walls list.',
    'This status screen belongs to another dashboard host.',
    'This plugin cannot read the status screen project. Inspect plugin access.',
    'The approving passkey was removed. Create a status screen with an active key.',
    'The status screen host or support state changed. Request a fresh approval.',
    'Status screen changes need a fresh passkey approval.',
    'A status screen label needs 1–40 printable characters without control or bidi characters.',
    'Choose a valid layout for this status screen.',
    'Choose 7, 30 or 90 days for this status screen.',
    'The status screen lock is busy. Request a fresh approval; the previous approval was consumed.',
    'Status screens stayed busy. Nothing was changed; the approval was consumed. Retry with a fresh approval.',
    'Status screens are busy. Wait a moment and try again with a fresh approval.',
    'An unfamiliar backend refusal: <script>example()</script>',
  ];
  for (const text of refusals) for (const operation of ['create', 'extend', 'end']) for (const stage of ['approval', 'execution']) {
    const failed = await setup();
    if (operation !== 'create') await list(failed);
    failed.refusal = {path: stage === 'approval' ? '/api/approval' : '/api/status-screens/' + operation, text};
    if (operation === 'create') await create(failed);
    else { await click(failed, 'screen-' + operation + '-' + id); if (operation === 'extend') await failed.get('screen-form').emit('submit'); }
    await approve(failed);
    assert.equal(failed.get('screens-error').textContent, text, operation + '/' + stage);
    assert.equal(failed.get('screens-error').querySelectorAll('script').length, 0);
    assert.equal(failed.get('screens-new').disabled, false, 'Refusal releases UI controls');
  }
  for (const path of ['/api/approval', '/api/security/sessions?approval_id=' + approvalId]) {
    const failed = await setup(); failed.refusal = {path, text: 'Sessions are unavailable. Inspect plugin access.'}; await list(failed); await click(failed, 'sessions-read'); await approve(failed);
    assert.equal(failed.get('screens-error').textContent, failed.refusal.text);
  }
  for (const status of ['denied', 'expired']) {
    const denied = await setup(); await create(denied); await click(denied, 'confirm-continue');
    await denied.c.dispatchEvent({type: 'boxmunge-approval', detail: {approval_id: approvalId, status}});
    assert.match(denied.get('screens-error').textContent, new RegExp(status));
    assert.equal(denied.calls.filter(call => call.path === '/api/status-screens/create').length, 0);
  }
  for (const event of ['confirm-cancel', 'approval-abandon']) {
    const cancelled = await setup(); await create(cancelled);
    if (event === 'approval-abandon') await click(cancelled, 'confirm-continue');
    await click(cancelled, event); assert.equal(cancelled.get('screens-new').disabled, false);
    assert.equal(cancelled.calls.filter(call => call.path === '/api/status-screens/create').length, 0);
  }
  for (const target of ['https://evil.example/approve/' + approvalId, 'https://auth.example.com/approve/' + approvalId + '?bad=1']) {
    const invalid = await setup(); invalid.approveURL = target; await create(invalid); await click(invalid, 'confirm-continue');
    assert.match(invalid.get('screens-error').textContent, /did not match/); assert.equal(invalid.popups[0].closed, true);
  }
  const blocked = await setup(); blocked.blocked = true; await create(blocked); await click(blocked, 'confirm-continue');
  assert.match(blocked.get('screens-error').textContent, /blocked/);
  for (const event of ['pagehide', 'boxmunge-session-expired']) {
    const hidden = await setup(); await create(hidden); await approve(hidden);
    await hidden.c.dispatchEvent({type: event}); assert.equal(hidden.get('screen-pair-link').value, '');
    assert.equal(hidden.get('screen-pair-code').value, '');
  }
  const timed = await setup(); await create(timed); await approve(timed);
  await [...timed.timers.values()].find(timer => timer.ms === 600000).fn();
  assert.equal(timed.get('screen-pair-link').value, '');
  const closing = await setup(); await create(closing); await approve(closing); await click(closing, 'sessions-close');
  assert.equal(closing.get('screen-pair-link').value, ''); assert.equal(closing.get('sessions-view').hidden, true);
  const noCopy = await setup(); noCopy.c.navigator.clipboard.writeText = async () => { throw Error('Permission denied'); };
  await create(noCopy); await approve(noCopy); await click(noCopy, 'screen-copy-link');
  assert.match(noCopy.get('screens-error').textContent, /select|copy/i); assert.equal(noCopy.get('screen-pair-link').value, url);
  const empty = await setup(); empty.walls = []; await list(empty); assert.match(empty.get('screens-list').textContent, /No status screens/);

  for (const event of ['pagehide', 'boxmunge-session-expired']) {
    const late = await setup(); let release;
    const original = late.c.fetch;
    late.c.fetch = (path, options) => path.endsWith('/create') ? new Promise(resolve => { release = () => resolve({ok: true, data: {id, url}}); }) : original(path, options);
    await create(late); await click(late, 'confirm-continue');
    const completing = late.c.dispatchEvent({type: 'boxmunge-approval', detail: {approval_id: approvalId, status: 'approved'}});
    await tick(); await late.c.dispatchEvent({type: event}); release(); await completing;
    assert.equal(late.get('screen-pair-link').value, event === 'pagehide' ? '' : url, 'A completed create must remain recoverable after session expiry');
  }
  const interrupted = await setup(); await create(interrupted); await click(interrupted, 'confirm-continue');
  await interrupted.c.dispatchEvent({type: 'boxmunge-session-expired'});
  await interrupted.c.dispatchEvent({type: 'boxmunge-approval', detail: {approval_id: approvalId, status: 'approved'}});
  assert.ok(!interrupted.calls.some(call => call.path.endsWith('/create')), 'An old approval cannot execute after session expiry');
  const expiredSession = await setup(); await list(expiredSession);
  await expiredSession.c.dispatchEvent({type: 'boxmunge-session-expired'});
  assert.equal(expiredSession.get('screens-end-all').hidden, true);
  assert.equal(expiredSession.get('sessions-owners').hidden, true);
  assert.match(expiredSession.get('screens-error').textContent, /Session expired/);
  const held = await setup(); await create(held);
  assert.equal(held.get('sessions-close').disabled, true, 'A pending action keeps its result destination open');
  await click(held, 'confirm-cancel'); assert.equal(held.get('sessions-close').disabled, false);

  const collision = await setup();
  await collision.c.bmStartAction({action: 'project.pause', params: {project: 'shop'}, risk: 'high', description: 'Pause'});
  await create(collision); assert.match(collision.get('screens-error').textContent, /Finish or (close|cancel)/);
  assert.equal(collision.get('screens-new').disabled, false);
  const invalidPairing = await setup(); invalidPairing.result = {id, url: 'https://other.example/__boxmunge/wall?code=ABCD-EFGH-JKLM'};
  await create(invalidPairing); await approve(invalidPairing);
  assert.match(invalidPairing.get('screens-error').textContent, /pairing result is invalid/);
  assert.equal(invalidPairing.get('screen-pair-link').value, '');
  const duplicate = await setup(); await create(duplicate); await click(duplicate, 'confirm-continue');
  await duplicate.c.dispatchEvent({type: 'boxmunge-approval', detail: {approval_id: '01ARZ3NDEKTSV4RRFFQ69G5FAX', status: 'approved'}});
  assert.ok(!duplicate.calls.some(call => call.path.endsWith('/create')));
  for (let i = 0; i < 2; i++) await duplicate.c.dispatchEvent({type: 'boxmunge-approval', detail: {approval_id: approvalId, status: 'approved'}});
  assert.equal(duplicate.calls.filter(call => call.path.endsWith('/create')).length, 1);
  const ownersOnly = await setup(); ownersOnly.sessions = [{...owner, seen: undefined, last_used: 1800000030}]; await list(ownersOnly); await click(ownersOnly, 'sessions-read'); await approve(ownersOnly);
  assert.ok(ownersOnly.get('sessions-owners').textContent.includes(new Date(1800000030000).toLocaleString()));
  assert.equal(s.get('screens-error').getAttribute('role'), 'alert');
  assert.equal(s.get('screens-status').getAttribute('aria-live'), 'polite');
  assert.equal(s.get('screen-pair-link').getAttribute('aria-label'), 'Pairing link');

  const trimmed = await setup(); await create(trimmed, '  Office TV  '); await approve(trimmed);
  assert.equal(lastApproval(trimmed).params.label, 'Office TV');
  const deniedSupport = await setup(); deniedSupport.support = 'denied'; await list(deniedSupport);
  assert.match(deniedSupport.get('screens-list').textContent, /Root switched status screens off/);
  const manual = await setup(); await list(manual);
  const count = () => manual.calls.filter(c => c.path === '/api/status-screens').length;
  assert.equal(count(), 1); await click(manual, 'screens-refresh'); assert.equal(count(), 2);
  assert.ok(![...manual.timers.values()].some(t => t.ms === 15000), 'Audited listing is never polled');
  const expiredList = await setup(); let releaseList;
  const originalList = expiredList.c.fetch;
  expiredList.c.fetch = (path, options) => path === '/api/status-screens' ? new Promise(resolve => {releaseList = () => resolve({ok: true, data: {walls: [wall], support: 'on'}});}) : originalList(path, options);
  await list(expiredList); await expiredList.c.dispatchEvent({type: 'boxmunge-session-expired'}); releaseList(); await tick();
  assert.equal(expiredList.get('screens-end-all').hidden, true, 'Late list cannot restore expired session data');
  const racing = await setup(); let finishOldList;
  const fetchBeforeChange = racing.c.fetch;
  let listCalls = 0;
  racing.c.fetch = (path, options) => {
    if (path === '/api/status-screens' && ++listCalls === 1) return new Promise(resolve => {
      finishOldList = () => resolve({ok: true, data: {walls: [], support: 'on'}});
    });
    return fetchBeforeChange(path, options);
  };
  await list(racing); await create(racing); await click(racing, 'confirm-continue');
  const changing = racing.c.dispatchEvent({type: 'boxmunge-approval', detail: {approval_id: approvalId, status: 'approved'}});
  await tick(); finishOldList(); await changing; await tick();
  assert.equal(listCalls, 2, 'A change requires a fresh list after an older in-flight list');
  assert.match(racing.get('screens-list').textContent, /Office TV/);
  const html = fs.readFileSync('plugins/dashboard-starter/index.html', 'utf8');
  for (const asset of ['screens.js', 'screens-strings.js', 'screens.css']) assert.ok(html.includes('/' + asset));
  assert.ok(html.indexOf('/screens-strings.js') < html.indexOf('/screens.js'));
  assert.ok(html.includes('id="sessions-open"')); assert.ok(html.includes('id="sessions-view"'));
  assert.ok(!/localStorage|sessionStorage|innerHTML/.test(fs.readFileSync('plugins/dashboard-starter/screens.js', 'utf8')));
  console.log('Status screens UI: passkey list/create/extend/end, walls.end isolation, one-time pairing, validation, refusals and accessibility passed');
})().catch(error => { console.error(error); process.exitCode = 1; });
