/* SPDX-License-Identifier: Apache-2.0 */
'use strict';
// Status screens in Settings (screens.js) against a fake foundation: list on mount and after each
// change only, New / Extend / End through BM.actions with a passkey, the one-time pairing link.
const assert = require('node:assert/strict'), fs = require('node:fs'), vm = require('node:vm');
// Values built inside the vm context compare by shape, not prototype.
const same = (actual, expected, message) => assert.deepEqual(JSON.parse(JSON.stringify(actual)), expected, message);
const tick = async () => { for (let i = 0; i < 10; i++) await new Promise(setImmediate); };
const id = 'a'.repeat(64), url = 'https://dash.example.com/__boxmunge/wall?code=ABCD-EFGH-JKLM';
const wall = {id, kind: 'wall', label: 'Office <TV>', layout: 'office', host: 'dash.example.com', project: null,
  created: 1800000000, last_seen: 1800000060, expires: 1802592000};
const office = {id: 'office', kind: 'view', document: {title: 'Office board', panels: [{id: 'a', type: 'stat'}, {id: 'b', type: 'chart'}, {id: 'c', type: 'action'}]},
  screen: {a: {shown: true}, b: {shown: false, reason: 'This source is not shown on a status screen.'}, c: {shown: true}}};
const layouts = [office, {id: 'overview', kind: 'template', document: {title: 'Overview', panels: []}},
  {id: 'project-ops', kind: 'template', document: {title: 'Project operations', scope: 'project', panels: []}},
  {id: 'broken', kind: 'view', error: 'Unreadable', document: null}];

function setup({support = 'on', walls = [wall]} = {}) {
  const s = {posts: [], runs: [], asks: [], answers: [], outcomes: [], toasts: [], copied: [], timers: 0, handlers: new Map(), walls, support};
  const esc = v => String(v ?? '').replace(/[&<>"']/g, c => ({'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'}[c]));
  const host = {html: '', listeners: [], addEventListener(type, fn) { this.listeners.push(fn); }};
  s.host = host;
  const c = {URL, location: {origin: 'https://dash.example.com'}, console,
    setTimeout: () => { s.timers++; return s.timers; }, clearTimeout() {}, setInterval: () => { throw Error('no polling timers'); }};
  c.BM = {
    ui: {esc, ic: name => `<i class="ic" data-i="${name}"></i>`, tip: (text, title) => (title ? ` data-tip-title="${esc(title)}"` : '') + (text ? ` data-tip="${esc(text)}"` : ''),
      patch: (el, markup) => { el.html = markup; }, when: v => `<span class="when">${esc(String(v))}</span>`,
      toast: (text, icon, tone) => s.toasts.push(text), copy: text => s.copied.push(text)},
    fmt: {humanise: n => String(n)},
    words: {say: (text, fallback) => text || fallback},
    on: (name, fn) => s.handlers.set(name, fn),
    http: {post: async (path, body) => { s.posts.push([path, body]); if (s.listError) throw Error(s.listError); return {walls: s.walls, support: s.support}; }},
    cache: {peek: path => path === '/api/layouts' ? {layouts} : undefined, read: async path => { assert.equal(path, '/api/layouts'); return {layouts}; }},
    store: {projects: () => [{project: 'shop'}]},
    sheets: {ask: async spec => { s.asks.push(spec); return s.answers.shift() ?? null; }},
    actions: {run: (spec, button) => { s.runs.push({spec, button}); return Promise.resolve(s.outcomes.shift() || {ok: true, data: {}, job: null}); }},
  };
  c.window = c; vm.createContext(c);
  for (const name of ['screens-strings.js', 'screens.js']) vm.runInContext(fs.readFileSync('plugins/dashboard-starter/' + name, 'utf8'), c, {filename: name});
  s.c = c;
  // A click on a [data-act] button inside a screen row (or the header when no id is given).
  s.click = (act, rowId, label = 'Office <TV>') => {
    const row = rowId ? {dataset: {id: rowId, label}} : null;
    const button = {dataset: {act}, disabled: false, closest: sel => sel === '[data-act]' ? button : row};
    for (const fn of host.listeners) fn({target: {closest: sel => sel === '[data-act]' ? button : null}});
    return button;
  };
  return s;
}

(async () => {
  // Mount lists once, with words only: names escaped, layout title, Whole box, relative times.
  let s = setup();
  s.c.BM.screens.mount(s.host); s.c.BM.screens.mount(s.host); await tick();
  assert.equal(s.posts.length, 1, 'concurrent mounts share one list read');
  assert.equal(JSON.stringify(s.posts[0]), '["/api/status-screens",{}]');
  assert.equal(s.host.listeners.length, 1, 'one delegated click handler per element');
  assert.match(s.host.html, /Office &lt;TV&gt;/); assert.doesNotMatch(s.host.html, /Office <TV>/);
  assert.match(s.host.html, /Office board/); assert.match(s.host.html, /Whole box/); assert.match(s.host.html, /1 screen/);
  assert.doesNotMatch(s.host.html, /legacy/, 'a screen of a view is not legacy');
  const visible = s.host.html.replace(/<[^>]*>/g, ' ');
  assert.doesNotMatch(visible, /[{}]|walls\.|\boffice\b|aaaaaaaa/, 'no JSON, action names, layout ids or screen ids in the text');
  for (const act of ['extend', 'end']) assert.match(s.host.html, new RegExp(`class="btn ghost ibtn sm pk[^"]*" data-act="${act}" aria-label="[^"]+"[^>]*data-tip="[^"]*passkey`));
  assert.equal(s.timers, 0, 'nothing is scheduled: the list never refreshes on a timer');

  // New: the action sheet collects name, layout and days; the run is a passkey inline action.
  s.answers.push({label: '  Office TV ', layout: 'office', days: 30});
  s.outcomes.push({ok: true, data: {id, url}, job: null});
  const newButton = s.click('new'); await tick();
  const ask = s.asks[0];
  same(ask.fields.map(f => [f.name, f.type]), [['label', 'string'], ['layout', 'enum'], ['days', 'enum']], 'no project field: panels name their own project');
  same(ask.fields[1].options.map(o => o.value), ['office', 'overview'], 'views and an original; no scoped template, no unreadable view');
  assert.equal(ask.fields[1].options[0].label, 'Office board: 1 of 3 panels show on a screen; 1 action shows its label only');
  assert.equal(ask.fields[1].options[1].label, 'Overview: no panels yet');
  same(ask.fields[2].options.map(o => o.value), [7, 30, 90]); assert.equal(ask.passkey, true);
  same(s.runs[0].spec, {action: 'walls.create', params: {label: 'Office TV', layout: 'office', days: 30}, label: 'New status screen', passkey: true, inline: '/api/status-screens/create'});
  assert.equal(s.runs[0].button, newButton);
  assert.equal(s.posts.length, 2, 'the list is read again after the change');
  // One entry: the link sits inside the new screen's row, not in a second box above the list.
  assert.match(s.host.html, /Office &lt;TV&gt; is ready/); assert.ok(s.host.html.includes(url.replace(/&/g, '&amp;')));
  assert.equal(s.host.html.match(/class="scr-entry"/g).length, 1, 'one screen, one entry');
  assert.equal(s.host.html.match(/class="scr-pair"/g).length, 1);
  assert.ok(s.host.html.indexOf('class="scr-pair"') > s.host.html.indexOf('data-id="' + id + '"'), 'the link follows its row');
  assert.match(s.host.html, /data-act="copy" aria-label="Copy link"/);
  assert.match(s.host.html, /<a class="btn sm" data-act="open" href="[^"]+" target="_blank" rel="noopener noreferrer"[^>]*>Open here<\/a>/);
  s.click('copy'); same(s.copied, [url]);
  s.click('dismiss'); assert.doesNotMatch(s.host.html, /is ready/, 'the link is shown once and can be hidden');

  // Open here uses the one-time link in a new tab, so the box clears itself.
  const runsBefore = s.runs.length;
  s.answers.push({label: 'Office TV', layout: 'office', days: 30});
  s.outcomes.push({ok: true, data: {id, url}, job: null});
  s.click('new'); await tick(); assert.match(s.host.html, /is ready/);
  const timersBefore = s.timers, runTimer = [];
  s.c.setTimeout = fn => { runTimer.push(fn); return 1; };
  s.click('open'); runTimer.forEach(fn => fn());
  assert.doesNotMatch(s.host.html, /is ready/, 'Open here clears the used link');
  s.c.setTimeout = () => { s.timers++; return s.timers; }; s.timers = timersBefore;

  // A screen missing from the re-read list still shows its link, standing alone.
  s.walls = [];
  s.answers.push({label: 'Lost TV', layout: 'office', days: 30});
  s.outcomes.push({ok: true, data: {id: 'b'.repeat(64), url}, job: null});
  s.click('new'); await tick();
  assert.match(s.host.html, /Screen ready/); assert.doesNotMatch(s.host.html, /scr-entry/);
  s.click('dismiss'); s.walls = [wall]; s.runs.splice(runsBefore);

  // A scoped template is no longer offered, so a stale answer naming one never runs; no project is ever sent.
  s.answers.push({label: 'Shop TV', layout: 'project-ops', days: 7});
  s.click('new'); await tick();
  assert.equal(s.runs.length, 1); assert.match(s.toasts.at(-1), /Choose a view/);
  for (const bad of [{label: '', layout: 'office', days: 30}, {label: 'x'.repeat(41), layout: 'office', days: 30}, {label: 'a‮b', layout: 'office', days: 30}, {label: 'TV', layout: 'broken', days: 30}, {label: 'TV', layout: 'office', days: 45}]) {
    s.answers.push(bad); s.click('new'); await tick();
  }
  assert.equal(s.runs.length, 1, 'invalid answers never run');
  s.click('new'); await tick(); assert.equal(s.runs.length, 1, 'a cancelled sheet does nothing');

  // A pairing result for another origin or path is refused, not shown.
  s.answers.push({label: 'TV', layout: 'office', days: 30}); s.outcomes.push({ok: true, data: {url: 'https://evil.example/__boxmunge/wall?code=ABCD-EFGH-JKLM'}});
  s.click('new'); await tick();
  assert.doesNotMatch(s.host.html, /evil\.example/); assert.match(s.host.html, /link is unusable/);

  // Extend asks for days; End runs inside the click, before any await.
  s.answers.push(90); s.click('extend', id); await tick();
  same(s.runs.at(-1).spec, {action: 'walls.extend', params: {id, days: 90}, label: 'Extend Office <TV>', passkey: true, inline: '/api/status-screens/extend'});
  same(s.asks.at(-1).choices.map(c => c.value), [7, 30, 90]);
  const runs = s.runs.length, posts = s.posts.length;
  s.outcomes.push({ok: false, reason: 'cancelled', message: 'Cancelled.'});
  s.click('end', id);
  assert.equal(s.runs.length, runs + 1, 'End starts its passkey run synchronously in the click');
  same(s.runs.at(-1).spec, {action: 'walls.end', params: {id}, label: 'End Office <TV>', passkey: true, inline: '/api/status-screens/end'});
  await tick(); assert.equal(s.posts.length, posts, 'a run that did not happen does not re-read the list');

  // Session end forgets the list and any pairing link.
  s.handlers.get('session-expired')();
  assert.doesNotMatch(s.host.html, /Office/); assert.match(s.host.html, /Loading screens/);

  // Legacy screens (made from a project template) say so; an original is "(template)"; a deleted view is "(removed)".
  s = setup({walls: [wall, {...wall, id: 'b'.repeat(64), label: 'Shop TV', layout: 'project-ops', project: 'shop'},
    {...wall, id: 'c'.repeat(64), label: 'Hall', layout: 'overview'}, {...wall, id: 'd'.repeat(64), label: 'Gone', layout: 'deleted-view'}]});
  s.c.BM.screens.mount(s.host); await tick();
  assert.match(s.host.html, /shop \(legacy\)/); assert.match(s.host.html, /Project operations \(template\)/); assert.match(s.host.html, /Overview \(template\)/);
  assert.match(s.host.html, /deleted-view \(removed\)/);
  assert.equal(s.host.html.match(/Made from a project template/g).length, 1, 'only the legacy screen carries the hint');

  // Root switched screens off: the list says so and New is disabled.
  s = setup({support: 'denied', walls: []}); s.c.BM.screens.mount(s.host); await tick();
  assert.match(s.host.html, /switched off/); assert.match(s.host.html, /data-act="new"[^>]* disabled/);
  // Empty and failed lists explain themselves.
  s = setup({walls: []}); s.c.BM.screens.mount(s.host); await tick(); assert.match(s.host.html, /No status screens/);
  s = setup(); s.listError = 'The box refused this (HTTP 503).'; s.c.BM.screens.mount(s.host); await tick();
  assert.match(s.host.html, /HTTP 503/); assert.match(s.host.html, /data-act="new"[^>]* disabled/);
  s = setup(); s.walls = {}; s.c.BM.screens.mount(s.host); await tick(); assert.match(s.host.html, /unreadable screen list/);
  console.log('Status screens: list on mount, New/Extend/End passkey runs, one-time pairing link and refusals passed');
})().catch(error => { console.error(error); process.exitCode = 1; });
