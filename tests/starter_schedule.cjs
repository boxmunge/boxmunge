/* SPDX-License-Identifier: Apache-2.0 */
'use strict';
// Box screen "Running now" (schedule.js) and the firewall line's detail (home.js): running jobs first with a beating
// dot, failures explained in plain words, one quiet line per job, every unavailable answer said; nothing animates
// without a running job, and the dot beats from a timer, not an endless CSS animation.
const vm = require('node:vm'), fs = require('node:fs'), assert = require('node:assert/strict');
const noop = () => {};
const timers = [], listeners = {};
const context = {console, Intl, URLSearchParams, location: {hash: '#/'}, addEventListener: noop, matchMedia: () => ({matches: false}),
  document: {addEventListener: (k, f) => { (listeners[k] = listeners[k] || []).push(f); }, hidden: false}, setTimeout: () => 1, clearTimeout: noop,
  setInterval: (f, ms) => { timers.push({f, ms}); return timers.length; }, clearInterval: id => { timers[id - 1].cleared = true; }};
context.window = context; vm.createContext(context);
for (const f of ['core.js', 'strings.js']) vm.runInContext(fs.readFileSync('plugins/dashboard-starter/' + f, 'utf8'), context, {filename: f});
vm.runInContext('BM.store = {metrics: {N: 4, box: {cpu: [], mem: [], netIn: [], netOut: [], diskRead: [], diskWrite: []}, projects: new Map()}};', context);
for (const f of ['schedule.js', 'home.js']) vm.runInContext(fs.readFileSync('plugins/dashboard-starter/' + f, 'utf8'), context, {filename: f});
const {summary, markup, render, failure} = context.BM.schedule;

const at = mins => new Date(Date.now() + mins * 60000).toISOString().replace(/\.\d+Z$/, 'Z');
const job = (unit, label, state, extra = {}) => ({unit, label, kind: 'boxmunge', state, started_at: null, last: null, last_trigger_at: null, next_at: at(60), ...extra});
const ok = mins => ({started_at: at(mins), ended_at: at(mins + 1), ok: true, result: 'success', exit_status: 0});
const doc = {as_of: '2026-12-21T14:05:00Z', unavailable: null, jobs: [
  job('boxmunge-backup.service', 'Nightly backups', 'running', {started_at: at(-7), next_at: null}),
  job('boxmunge-kev-watch.service', 'Watch for newly exploited flaws', 'scheduled', {last: ok(-20), next_at: at(10)}),
  job('boxmunge-backup-sync.service', 'Off-site backup copy', 'scheduled',
    {last: {started_at: at(-120), ended_at: at(-115), ok: false, result: 'exit_code', exit_status: 2}}),
  job('boxmunge-userns-commit.service', 'Container isolation switch-over', 'off', {next_at: null, last_trigger_at: at(-3000)}),
  job('boxmunge-audit-rotate.service', 'Audit log rotation', 'missing', {next_at: null}),
]};

// Running first, failures explained, every other job one quiet line; the time it is "as of" is said.
const s = summary(doc, null);
assert.equal(s.state, 'ok');
assert.deepEqual(s.running.map(j => j.label), ['Nightly backups']);
assert.deepEqual(s.failed.map(l => l.what), ['Last run stopped with an error (code 2).']);
assert.match(s.failed[0].tip, /journalctl -u boxmunge-backup-sync\.service/);
assert.deepEqual(s.jobs.map(l => [l.label, l.lastText]), [['Watch for newly exploited flaws', 'OK'], ['Off-site backup copy', 'Failed'],
  ['Container isolation switch-over', 'Ran'], ['Audit log rotation', 'Not installed']]);
assert.match(s.asOfTip, /every 5 minutes/);
const html = markup(s);
assert.ok(html.indexOf('Nightly backups') < html.indexOf('Off-site backup copy'), 'running jobs come first');
assert.match(html, /class="beat"/);
assert.match(html, /Started 7 min ago/);
assert.match(html, />off</);
assert.equal((html.match(/Off-site backup copy/g) || []).length, 1, 'a failed job is listed once, with why');                                           // a stopped timer says so instead of a next run
assert.doesNotMatch(html, /Nothing running now/);
assert.ok(!/<img/i.test(markup(summary({...doc, jobs: [job('x.service', '<img onerror=1>', 'scheduled')]}, null))), 'labels are escaped');

// Failure words for every result systemd reports; an unknown one still says it failed.
assert.equal(failure({result: 'oom_kill'}), 'ran out of memory');
assert.equal(failure({result: 'timeout'}), 'took too long and was stopped');
assert.equal(failure({result: 'signal', exit_status: 9}), 'was stopped by signal 9');
assert.equal(failure({result: 'something_new'}), 'failed');

// Nothing running: a quiet line, and no dot.
const idle = markup(summary({...doc, jobs: doc.jobs.slice(1)}, null));
assert.match(idle, /Nothing running now/); assert.doesNotMatch(idle, /class="beat"/);

// Every unavailable answer is said; a stale list is kept but flagged.
assert.equal(summary(null, null).state, 'loading');
assert.match(summary(null, {status: 403}).text, /Settings, Access/);
assert.match(summary({as_of: null, jobs: [], unavailable: 'schedule not recorded yet'}, null).text, /within 5 minutes/);
assert.match(summary({as_of: null, jobs: [], unavailable: 'source unreadable'}, null).text, /systemd/);
const stale = summary({...doc, unavailable: 'schedule record stale'}, null);
assert.equal(stale.state, 'ok'); assert.match(markup(stale), /Not refreshed for over 15 minutes/);

// The beat: a 1 s timer only while a job runs and the screen is visible; stopped when nothing runs.
const attrs = new Set();
const el = {toggleAttribute: k => attrs.has(k) ? attrs.delete(k) : attrs.add(k), removeAttribute: k => attrs.delete(k), _bmHtml: null, innerHTML: ''};
const meta = {_bmHtml: null, innerHTML: ''};
render(el, meta, doc, null, true);
assert.equal(timers.length, 1); assert.equal(timers[0].ms, 1000);
assert.match(meta.innerHTML, /as of /);
timers[0].f(); assert.ok(attrs.has('data-beat')); timers[0].f(); assert.ok(!attrs.has('data-beat'));
render(el, meta, {...doc, jobs: doc.jobs.slice(1)}, null, true);
assert.ok(timers[0].cleared, 'no running job: the timer stops');
render(el, meta, doc, null, false);
assert.equal(timers.length, 1, 'a hidden screen starts no timer');
// A hidden tab clears the timer; shown again with a job still running, it starts again.
const visibility = () => listeners.visibilitychange.forEach(f => f());
render(el, meta, doc, null, true); assert.equal(timers.length, 2);
context.document.hidden = true; visibility(); assert.ok(timers[1].cleared, 'hidden: no timer');
context.document.hidden = false; visibility(); assert.equal(timers.length, 3, 'shown again: the timer restarts');
assert.ok(!timers[2].cleared);

// No endless CSS animation for the dot, and reduced motion drops the halo.
const css = fs.readFileSync('plugins/dashboard-starter/home.css', 'utf8');
const sched = css.slice(css.indexOf('/* running now'), css.indexOf('/* traffic and shield')).replace(/\/\*[\s\S]*?\*\//g, '');
assert.doesNotMatch(sched, /animation|transition|filter|blur/);
assert.match(sched, /prefers-reduced-motion:reduce\)\{\.sched \.beat::after\{display:none\}/);

// The firewall line's tooltip says what the drops are: ban kinds by origin and the most blocked ports.
const src = n => ({packets_5m: 5, bytes_5m: 300, interval_s: 300, per_min: 1, packets_24h: n, bytes_24h: n * 60, covered_s: 86400});
const detail = {as_of: '2026-12-21T14:00:00Z', unavailable: [],
  ports: {logged: 2000, unparsed: 2, top: [{proto: 'UDP', port: 443, count: 1630}, {proto: 'ICMP', port: null, count: 140}]},
  bans: {total: 15102, top: [{scenario: 'crowdsecurity/http-probing', origin: 'community', label: "Probing for pages that don't exist", count: 13272},
    {scenario: 'crowdsecurity/ssh-bf', origin: 'community', label: 'SSH password guessing', count: 1760}]}};
const fw = context.BM.home.firewall({firewall: {ufw: src(1200), crowdsec: src(34), unavailable: [], detail}});
assert.match(fw.tip, /^Blocklist: 13,272 Probing for pages that don't exist \(community blocklist\), 1,760 SSH password guessing \(community blocklist\); 15,102 bans in all\./);
assert.match(fw.tip, /Blocked ports in the last day \(a sample of UFW's log\): UDP 443 \(1\.6k\), ICMP \(140\)\. 2 log lines were not understood\./);
assert.equal(context.BM.home.firewallDetail({as_of: null, ports: null, bans: null, unavailable: []}), '');
assert.doesNotMatch(context.BM.home.firewall({firewall: {ufw: src(1), crowdsec: src(1), unavailable: []}}).tip, /Blocklist/);
console.log('starter_schedule: ok');
