# SPDX-License-Identifier: Apache-2.0
"""Gate approval windows keep their identity and a deliberate reading delay."""
import subprocess


def test_window_binding_and_reading_delay():
    script = r'''
const vm = require('node:vm'), fs = require('node:fs'), assert = require('node:assert/strict');
const source = fs.readFileSync('gate/static/gate.js', 'utf8');
const saved = new Map();
async function page(identifier) {
  const elements = new Map(), timers = [], calls = [];
  const get = id => { if (!elements.has(id)) elements.set(id, {addEventListener(){}}); return elements.get(id); };
  const context = {document: {getElementById: get}, location: {pathname:'/approve/'+identifier},
    sessionStorage:{getItem:key=>saved.get(key), setItem:(key,value)=>saved.set(key,value)},
    fetch:async path => { calls.push(path); return {ok:true,json:async()=>path==='/api/context' ? {csrf:'x',hosts:[]} : {id:identifier,plan:'Action plan',publicKey:{}}}; },
    setTimeout:(fn,ms)=>{timers.push({fn,ms});}, URLSearchParams, Uint8Array, console};
  vm.runInNewContext(source, context);
  await new Promise(setImmediate);
  return {get,timers,calls};
}
(async()=>{
  const first = await page('first');
  assert.equal(first.get('continue').disabled,true);
  assert.equal(first.get('plan').textContent,'Action plan');
  assert.equal(first.timers[0].ms,1500);
  first.timers[0].fn(); await new Promise(setImmediate);
  assert.equal(first.get('continue').disabled,false);
  const different = await page('second');
  assert.equal(different.get('continue').disabled,true);
  assert.match(different.get('message').textContent,/different action/);
  assert.equal(different.calls.includes('/api/approval.options'),false);
  const same = await page('first');
  assert.equal(same.get('continue').disabled,true);
  assert.equal(same.timers[0].ms,1500);
  assert.equal(source.includes('window.opener'),false);
})().catch(error=>{console.error(error);process.exitCode=1});
'''
    result = subprocess.run(["node", "-e", script], text=True, capture_output=True, timeout=10)
    assert result.returncode == 0, result.stdout + result.stderr


def test_approval_without_return_closes_a_popup_or_links_back():
    script = r'''
const vm = require('node:vm'), fs = require('node:fs'), assert = require('node:assert/strict');
const source = fs.readFileSync('gate/static/gate.js', 'utf8');
function page(closes) {
  const elements = new Map(), timers = [];
  const get = id => { if (!elements.has(id)) elements.set(id, {addEventListener(){}, replaceChildren(...parts) { this.parts = parts; }}); return elements.get(id); };
  const win = {closed: false, close() { if (closes) this.closed = true; }};
  const context = {document: {getElementById: get, createElement: () => ({})}, location: {pathname: '/approve/x'},
    sessionStorage: {getItem() {}, setItem() {}}, fetch: async () => ({ok: true, json: async () => ({})}),
    setTimeout: fn => timers.push(fn), URLSearchParams, Uint8Array, console, window: win};
  vm.runInNewContext(source, context);
  return {context, get, timers, win};
}
// Opened by script: the window closes and nothing else is shown.
let p = page(true); p.context.approvedWithoutReturn('https://ui.example.com/'); p.timers.at(-1)();
assert.equal(p.win.closed, true); assert.equal(p.get('message').parts, undefined);
// Same tab: close() does nothing, so the page links back to the dashboard.
p = page(false); p.context.approvedWithoutReturn('https://ui.example.com/'); p.timers.at(-1)();
assert.equal(p.get('message').parts[0], 'Approved. ');
assert.equal(p.get('message').parts[1].href, 'https://ui.example.com/');
assert.equal(p.get('message').parts[2], ' to see the result.');
// An unusable dashboard address gets words, not a link.
p = page(false); p.context.approvedWithoutReturn('javascript:alert(1)'); p.timers.at(-1)();
assert.equal(p.get('message').textContent, 'Approved. Go back to your dashboard to see the result.');
'''
    result = subprocess.run(["node", "-e", script], text=True, capture_output=True, timeout=10)
    assert result.returncode == 0, result.stdout + result.stderr
