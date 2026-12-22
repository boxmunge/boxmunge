/* SPDX-License-Identifier: Apache-2.0 */
'use strict';
// Owner live charts (charts.js) draw on demand: no perpetual animation loop, nothing while hidden,
// a bounded axis ease, and off-screen charts wait until they scroll back in.
const assert = require('node:assert/strict'), fs = require('node:fs'), vm = require('node:vm');

const dprChange = [];
const handlers = new Map(), docHandlers = new Map(), frames = [];
let observers = [], clock = 0;
class Observer { constructor(cb) { this.cb = cb; observers.push(this); } observe() {} unobserve() {} }
const doc = {
  hidden: false, documentElement: {},
  addEventListener: (type, fn) => docHandlers.set(type, [...(docHandlers.get(type) || []), fn]),
  querySelectorAll: () => [],
};
const N = 450, series = () => new Array(N).fill(5);
const context = {
  console, Math, Number, Map, Set, WeakMap, String, parseInt,
  document: doc, devicePixelRatio: 1, performance: {now: () => clock},
  matchMedia: query => ({matches: false, addEventListener: (type, fn) => { if (query.includes('resolution')) dprChange.push(fn); }}),
  getComputedStyle: () => ({getPropertyValue: () => '#336699'}),
  ResizeObserver: class extends Observer {}, IntersectionObserver: class extends Observer {},
  requestAnimationFrame: cb => { frames.push(cb); return frames.length; },
  BM: {
    store: {metrics: {N, interval: 2, lastAt: 0}},
    on: (name, fn) => handlers.set(name, [...(handlers.get(name) || []), fn]),
    ui: {patch() {}},
  },
};
context.window = context; vm.createContext(context);
vm.runInContext(fs.readFileSync('plugins/dashboard-starter/charts.js', 'utf8'), context, {filename: 'charts.js'});
const charts = context.BM.charts;
const emit = name => { for (const fn of handlers.get(name) || []) fn(); };
const visibility = hidden => { doc.hidden = hidden; for (const fn of docHandlers.get('visibilitychange') || []) fn(); };
/** Run the queued animation frames (and any they queue), 16 ms apart; returns how many ran. */
function run(limit = 1000) {
  let n = 0;
  while (frames.length && n < limit) { clock += 16; const cb = frames.shift(); cb(clock); n++; }
  return n;
}
function canvas() {
  const ctx = new Proxy({draws: 0}, {get: (t, k) => k === 'clearRect' ? () => { t.draws++; } : k in t ? t[k] : k === 'createLinearGradient' ? () => ({addColorStop() {}}) : () => {}, set: (t, k, v) => { t[k] = v; return true; }});
  return {ctx, isConnected: true, offsetParent: {}, dataset: {}, width: 0, height: 0,
    getBoundingClientRect: () => ({width: 120, height: 40}), getContext: () => ctx, getAttribute: () => null, setAttribute() {}};
}

charts.start(); run();
const cpu = series(), a = canvas();
charts.mount(a, {kind: 'strip', series: [cpu], color: ['series-1'], floor: 1});
assert.equal(frames.length, 1, 'mounting asks for one frame');
assert.equal(run(), 1, 'a resting chart takes one frame, then stops');
assert.equal(a.ctx.draws, 1);
assert.equal(a.width, 120, 'the backing store is sized on mount');

// Idle: nothing changes, nothing is drawn, no frame is requested.
assert.equal(frames.length, 0, 'no perpetual animation loop');

// A sample in the same range: exactly one redraw.
cpu.push(5); cpu.shift(); emit('metrics');
assert.equal(run(), 1); assert.equal(a.ctx.draws, 2);

// A sample that lifts the axis: the ease runs for a bounded time, at most every other 60 Hz frame, then stops.
cpu.push(50); cpu.shift(); emit('metrics');
const ran = run(), easeDraws = a.ctx.draws - 2;
assert.ok(ran > 2 && ran < 50, `the axis ease is bounded (${ran} frames)`);
assert.ok(easeDraws <= Math.ceil(ran / 2) + 1, `easing redraws at up to 30 fps (${easeDraws} draws in ${ran} frames)`);
assert.equal(frames.length, 0, 'the ease settles and the loop stops');

// A range-scaled spark whose lower edge lands on zero still settles (tolerance follows the span, not the value).
const mem = new Array(N).fill(1e8), r = canvas();
charts.mount(r, {kind: 'spark', win: 150, series: [mem], color: ['series-2'], range: true}); run();
mem.fill(25); mem[N - 1] = 125; emit('metrics');
const rangeRan = run();
assert.ok(rangeRan < 50, `a range ease toward zero is bounded (${rangeRan} frames)`);
r.isConnected = false;

// Hidden tab: samples neither draw nor request frames; returning catches up with one redraw.
visibility(true);
const before = a.ctx.draws;
for (let i = 0; i < 5; i++) { cpu.push(6); cpu.shift(); emit('metrics'); }
assert.equal(frames.length, 0, 'no frame is requested while hidden');
visibility(false);
assert.equal(frames.length, 1, 'returning asks for one frame');
run(); assert.equal(a.ctx.draws, before + 1, 'and catches up in one redraw');

// Off screen: a chart scrolled away stays dirty and draws once it is back in view.
const b = canvas(); charts.mount(b, {kind: 'spark', series: [series()], color: ['series-2']});
const io = observers.find(o => o instanceof context.IntersectionObserver);
io.cb([{target: b, isIntersecting: false}]); run();
const drawsA = a.ctx.draws;
emit('metrics'); run();
assert.equal(b.ctx.draws, 0, 'an off-screen chart is not drawn');
assert.equal(a.ctx.draws, drawsA + 1, 'the on-screen chart still is');
io.cb([{target: b, isIntersecting: true}]);
assert.equal(run(), 1); assert.equal(b.ctx.draws, 1, 'it draws on scrolling back in');

// A hidden screen (display: none) waits for its resize back to a real size.
b.offsetParent = null; emit('metrics'); run();
assert.equal(b.ctx.draws, 1);
b.offsetParent = {}; observers.find(o => o instanceof context.ResizeObserver).cb([{target: b}]);
run(); assert.equal(b.ctx.draws, 2, 'showing the screen redraws it');

// A change of display density resizes the backing store without any layout change.
context.devicePixelRatio = 2; dprChange.shift()(); run();
assert.equal(a.width, 240, 'a new pixel density resizes the backing store'); assert.equal(dprChange.length, 1, 'and keeps watching');

// The pointer leaving the window from a chart drops the hover line.
const grp = canvas(); grp.dataset.group = 'g'; grp._def = null;
charts.mount(grp, {kind: 'strip', group: 'g', series: [series()], color: ['series-1']}); run();
for (const fn of docHandlers.get('pointermove')) fn({target: {closest: () => grp}, clientX: 10});
const grpDraws = grp.ctx.draws;
for (const fn of docHandlers.get('mouseout')) fn({relatedTarget: null}); run();
assert.equal(grp.ctx.draws, grpDraws + 1, 'leaving the window redraws without the hover line');
grp.isConnected = false;

// Removed canvases are forgotten.
a.isConnected = false; b.isConnected = false; emit('metrics'); run();
emit('metrics'); assert.equal(frames.length, 0, 'no charts, no frames');

console.log('Starter live charts: on-demand frames, bounded ease, hidden tab and off-screen charts passed');
