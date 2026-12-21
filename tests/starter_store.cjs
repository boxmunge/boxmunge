/* SPDX-License-Identifier: Apache-2.0 */
// The owner dashboard's data layer and vocabulary: 403 memo, read dedupe, the two-wide read lane,
// the catalog once per session, metrics history (backfill before live samples), the live stream,
// and server text that never shows commands or JSON.
'use strict';
const assert = require('node:assert/strict'), fs = require('node:fs'), vm = require('node:vm');
const tick = () => new Promise(setImmediate);

function boot(routes) {
  const calls = [], sources = [];
  class EventSource {
    constructor(url) { this.url = url; this.listeners = {}; this.readyState = 0; sources.push(this); }
    addEventListener(name, fn) { this.listeners[name] = fn; }
    close() { this.readyState = 2; this.closed = true; }
    fire(name, data) { this.listeners[name]?.({data: typeof data === 'string' ? data : JSON.stringify(data)}); }
  }
  EventSource.CLOSED = 2;
  const pending = [];
  const fetch = (path, options = {}) => {
    calls.push(path);
    const route = routes(path, options);
    const respond = () => ({ok: route.status === undefined || route.status < 400, status: route.status || 200,
      text: async () => route.raw ?? JSON.stringify(route.body ?? {ok: true, data: route.data})});
    if (route.hold) return new Promise(resolve => pending.push(() => resolve(respond())));
    return Promise.resolve(respond());
  };
  const ctx = {console, URLSearchParams, Intl, Date, Math, JSON, Promise, Map, Set, setTimeout, clearTimeout, AbortController,
    performance: {now: () => Date.now()}, EventSource, fetch, location: {hash: ''},
    document: {addEventListener() {}, hidden: false}, addEventListener() {}};
  ctx.window = ctx; vm.createContext(ctx);
  for (const f of ['core.js', 'store.js', 'strings.js']) vm.runInContext(fs.readFileSync('plugins/dashboard-starter/' + f, 'utf8'), ctx, {filename: f});
  return {BM: ctx.BM, calls, sources, release: () => { const p = pending.splice(0); p.forEach(f => f()); }};
}
const sample = seq => ({seq, at: '2026-12-19T00:00:00Z', box: {cpu_pct: seq % 100, mem_used_bytes: 1, mem_total_bytes: 2},
  projects: [{project: 'shop', containers: 1, cpu_pct: 1, mem_bytes: 5,
    staging: seq % 2 ? {containers: 2, cpu_pct: 3, mem_bytes: 7, unavailable: null} : null}], unavailable: []});

(async () => {
  // A refused read is remembered: no retry storm until grants change.
  {
    const {BM, calls} = boot(path => path.startsWith('/api/app-catalog') ? {status: 403, body: {ok: false, error: {code: 'forbidden', message: 'No observe access to billing.'}}} : {data: {actions: []}});
    for (let i = 0; i < 3; i++) await assert.rejects(BM.http.get('/api/app-catalog?project=billing'), e => e.refused);
    assert.equal(calls.filter(c => c.startsWith('/api/app-catalog')).length, 1);
    BM.emit('grants-changed'); await tick();
    await assert.rejects(BM.http.get('/api/app-catalog?project=billing'));
    assert.equal(calls.filter(c => c.startsWith('/api/app-catalog')).length, 2);
  }
  // Concurrent reads of one path share a request; the catalog is read once per session.
  {
    const {BM, calls} = boot(path => ({data: path === '/api/catalog' ? {actions: [{name: 'app.action', project_tiers: {shop: 'operate'}}]} : {x: 1}}));
    await Promise.all([BM.http.get('/api/project?project=shop'), BM.http.get('/api/project?project=shop')]);
    assert.equal(calls.filter(c => c === '/api/project?project=shop').length, 1);
    await BM.store.loadCatalog(); await BM.store.loadCatalog(); await BM.store.loadCatalog();
    assert.equal(calls.filter(c => c === '/api/catalog').length, 1);
    assert.equal(BM.store.can('app.action', 'shop'), true);
    assert.equal(BM.store.can('app.action', 'billing'), false);
    assert.equal(BM.store.can('project.pause', 'shop'), false);
    // read() serves from the cache within maxAge; peek() is synchronous.
    await BM.cache.read('/api/backups?project=shop'); await BM.cache.read('/api/backups?project=shop');
    assert.equal(calls.filter(c => c === '/api/backups?project=shop').length, 1);
    assert.deepEqual(JSON.parse(JSON.stringify(BM.cache.peek('/api/backups?project=shop'))), {x: 1});
  }
  // At most two reads in flight; the rest wait in the lane.
  {
    const {BM, calls, release} = boot(() => ({hold: true, data: {}}));
    const reads = ['/a', '/b', '/c', '/d'].map(p => BM.http.get(p));
    await tick();
    assert.equal(calls.length, 2);
    release(); await tick(); await tick();
    assert.equal(calls.length, 4);
    release(); await Promise.all(reads);
  }
  // The history read fills the charts first; live samples that land during it follow it, nothing dropped.
  {
    const history = Array.from({length: 450}, (_, i) => sample(1000 + i));
    const {BM, sources, release} = boot(path => path.startsWith('/api/metrics') ? {hold: true, data: {interval_s: 2, cpus: 4, samples: history}} : {data: {}});
    BM.store.connect();
    const es = sources[0];
    es.listeners.open();
    es.fire('metrics', {ok: true, data: sample(1450)});
    es.fire('metrics', {ok: true, data: sample(1451)});
    await tick(); release(); await tick(); await tick(); await tick();
    const cpu = BM.store.metrics.box.cpu;
    assert.equal(cpu.filter(v => v != null).length, 450);
    assert.equal(cpu[cpu.length - 1], 1451 % 100);
    assert.equal(BM.store.metrics.seq, 1451);
    assert.equal(BM.store.metrics.projects.get('shop').mem.at(-1), 5);
    // Staging is its own part of the project: its figures while up, gaps and no containers while down.
    const stg = BM.store.metrics.projects.get('shop').staging;
    assert.equal(stg.mem.at(-1), 7); assert.equal(stg.containers, 2); assert.equal(stg.mem.at(-2), null);
    assert.equal(BM.store.metrics.cpus, 4);
  }
  // Snapshots, approvals and a dropped stream.
  {
    const {BM, sources} = boot(() => ({data: {samples: []}}));
    const seen = {};
    for (const name of ['snapshot', 'approval', 'live']) BM.on(name, d => { seen[name] = d; });
    BM.store.connect();
    const es = sources[0];
    es.fire('snapshot', {ok: true, data: {status: {projects: [{project: 'shop', status: 'ok'}, {project: 'ui', kind: 'plugin', status: 'ok'}]}, health: {checks: []}, jobs: {jobs: []}}});
    assert.equal(BM.store.project('shop').status, 'ok');
    assert.deepEqual(Array.from(BM.store.projects(), r => r.project), ['shop']);
    assert.equal(BM.store.projects(true).length, 2);
    // Health still on its first pass keeps what the view had; stale sections come with the box's reason.
    es.fire('snapshot', {ok: true, data: {status: {projects: [], stale: null}, health: null, pending: ['health'],
      jobs: {jobs: [], stale: 'Not refreshed for 40 s.'}}});
    assert.deepEqual(JSON.parse(JSON.stringify(BM.store.snap.health)), {checks: []});
    assert.deepEqual(JSON.parse(JSON.stringify(BM.store.snap.stale)), [{section: 'jobs', reason: 'Not refreshed for 40 s.'}]);
    es.fire('snapshot', {ok: true, data: {status: {projects: []}, health: {checks: [{name: 'docker'}], stale: null}, jobs: {jobs: []}}});
    assert.equal(BM.store.snap.health.checks.length, 1); assert.equal(BM.store.snap.stale.length, 0);
    // Resumed with no health reading yet: the store's jobs anchor "Checking…", not "Unknown"; a status change alone does not.
    const rows = (status, jobs = []) => ({ok: true, data: {status: {projects: [{project: 'live', status}]}, health: {checks: []}, jobs: {jobs}}});
    es.fire('snapshot', rows('paused'));
    es.fire('snapshot', rows('unknown'));
    assert.equal(BM.store.projectState(BM.store.project('live')).label, 'Unknown', 'a status change alone does not anchor it');
    es.fire('snapshot', rows('unknown', [{project: 'live', action: 'project.resume', state: 'succeeded', finished_at: new Date().toISOString()}]));
    const settling = BM.store.projectState(BM.store.project('live'));
    assert.equal(settling.label, 'Checking…'); assert.equal(settling.key, 'checking'); assert.match(settling.tip, /next health check/);
    es.fire('snapshot', rows('ok'));            // the health reading lands (and stops the 30 s re-check)
    assert.equal(BM.store.projectState(BM.store.project('live')).label, 'Running');
    es.fire('approval', {ok: true, data: {approval_id: 'A', status: 'approved'}});
    assert.equal(seen.approval.status, 'approved');
    es.fire('api_error', {ok: false, error: {message: 'API event stream disconnected.'}});
    assert.equal(es.closed, true); assert.equal(seen.live.state, 'off');
  }
  // Vocabulary: plain words, never commands, JSON or raw enums.
  {
    const {BM} = boot(() => ({data: {}}));
    const w = BM.words;
    assert.equal(w.say('Watcher failed. Run `sudo boxmunge-server x`.'), 'Watcher failed.');
    assert.equal(w.say('Backup failed. Run sudo boxmunge-server health over SSH. Check the key.'), 'Backup failed. Check the key.');
    assert.doesNotMatch(w.say('Bad {"a":1} payload at /etc/boxmunge/x.yml'), /[{}]|\/etc/);
    assert.equal(w.say(''), 'Something went wrong.');
    assert.equal(w.state('quarantined').label, 'Offline');
    assert.equal(w.state('pre_registered').label, 'Not deployed yet');
    assert.equal(w.check('age-key'), 'Backup key');
    assert.equal(w.check('config-drift'), 'Config matches');
    assert.equal(w.appAction({name: 'unmark_fault_group', description: 'unmark known fault group'}).label, 'Unmark fault group');
    assert.equal(w.appAction({name: 'x', label: 'Clear fault flag', help: 'Clears it.'}).label, 'Clear fault flag');
    assert.equal(w.jobTitle({action: 'project.backup', project: 'wiki', state: 'failed'}), 'Backup of wiki failed');
    assert.equal(w.jobTitle({action: 'project.deploy', project: 'shop', state: 'running'}), 'Deploying shop');
    const needs = w.needs({status: {projects: [{project: 'wiki', status: 'ok'}, {project: 'billing', status: 'quarantined', quarantine: {cve_id: 'CVE-1', explanation: 'Known exploited. Run `sudo boxmunge-server security resume billing`.'}}]},
      health: {checks: [{name: 'dashboard-claim', status: 'warn', detail: 'The dashboard switches off at 2026-12-20 14:00 UTC unless someone signs in.'}]},
      jobs: {jobs: [{action: 'project.backup', project: 'wiki', state: 'failed', finished_at: '2026-12-19T04:44:00Z', error: {message: 'pg_dump: connection refused'}}]}});
    assert.deepEqual(Array.from(needs, n => n.title.split(' ')[0]), ['billing', 'wiki', 'Dashboard']);
    assert.doesNotMatch(JSON.stringify(needs), /sudo|`/);
    assert.ok(needs.find(n => n.claim));
    // One running rule for Box and the project page.
    assert.equal(w.running('paused', {containers: 0}).live, false);
    assert.equal(w.running('ok', {containers: 0}).live, false);
    assert.equal(w.running('quarantined', null).live, false);
    assert.equal(w.running('ok', null).live, true);
    const offline = w.running('quarantined', {containers: 2});
    assert.equal(offline.live, true); assert.match(offline.tip, /^Offline, but 2 containers are still running\.$/);
    assert.deepEqual({...w.running('ok', {containers: 1})}, {live: true, tip: '', staging: false});
    // Staging counts as running: never "No containers are running" while it runs.
    const stagingOnly = w.running('ok', {containers: 0, staging: {containers: 1}});
    assert.deepEqual({...stagingOnly}, {live: false, staging: true, tip: 'Staging is running; production is not.'});
    assert.equal(w.running('paused', {containers: 0, staging: {containers: 1}}).tip, 'Paused: staging is running; production is not.');
    assert.deepEqual({...w.running('ok', {containers: 1, staging: {containers: 2}})}, {live: true, staging: true, tip: 'Staging is running too.'});
    assert.equal(w.running('paused', {containers: 1, staging: {containers: 1}}).tip, 'Paused, but 1 container is still running. Staging is running too.');
    assert.equal(w.running('paused', {containers: 1, staging: {containers: 1}}).still, true);   // the project page still warns
    assert.equal(w.running('paused', {containers: 1}).still, true);
    assert.equal(w.running('ok', {containers: 0, staging: {containers: 0}}).tip, 'No containers are running.');
  }
  console.log('starter store: 403 memo, dedupe, read lane, catalog once, metrics backfill order, stream events and plain words hold');
})().catch(e => { console.error(e); process.exitCode = 1; });
