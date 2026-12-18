/* SPDX-License-Identifier: Apache-2.0 */
'use strict';
const vm=require('node:vm'), fs=require('node:fs'), assert=require('node:assert/strict');
const nodes=new Map(), get=id=>{if(!nodes.has(id))nodes.set(id,{listeners:{},dataset:{},addEventListener(n,f){this.listeners[n]=f;}});return nodes.get(id);};
(async()=>{
 for(const refused of [false,true]) {
  const calls=[], context={BM:{body:async r=>JSON.parse(await r.text())},document:{getElementById:get},location:{pathname:'/',search:'',hash:'#layout=project-ops&project=shop',assign:v=>calls.push(v)},fetch:async(path,options)=>{
   calls.push([path,options]);
   if(path==='/api/session')return {ok:true,text:async()=>JSON.stringify({ok:true,data:{id:'session',role:'operator'}}),json:async()=>({ok:true,data:{id:'session',role:'operator'}}), text: async () => JSON.stringify(({ok:true,data:{id:'session',role:'operator'}}))};
   if(path.endsWith('csrf'))return {ok:true,json:async()=>({csrf:'token'}), text: async () => JSON.stringify(({csrf:'token'}))};
   return {ok:!refused,status:refused?403:200,json:async()=>({}), text: async () => JSON.stringify(({}))};
  }};context.window=context;context.addEventListener=()=>{};
  vm.createContext(context); vm.runInContext(fs.readFileSync('plugins/dashboard-starter/session.js','utf8'),context);
  await new Promise(setImmediate); await get('sign-out').listeners.click();
  const post=calls.find(c=>Array.isArray(c)&&c[0].endsWith('logout'));
  assert.equal(post[1].headers['X-CSRF-Token'],'token');
  assert.equal(calls.some(c=>typeof c==='string'),!refused);
  if(refused)assert.match(get('action-status').textContent,/403/);
 }
 // Expired session: plain-text 401 reports expiry with a Sign in link, never a parse error.
 {
  const listeners=new Map(), context={document:{getElementById:get,createElement:()=>({})},location:{pathname:'/',search:'',hash:'#x'},CustomEvent:class{constructor(type){this.type=type;}},
   fetch:async()=>({ok:false,status:401,text:async()=>'Signed out. Open the dashboard to sign in again.'})};
  context.window=context;context.addEventListener=(name,fn)=>listeners.set(name,fn);context.dispatchEvent=event=>listeners.get(event.type)?.(event);
  vm.createContext(context);for(const name of['layout.js','session.js'])vm.runInContext(fs.readFileSync('plugins/dashboard-starter/'+name,'utf8'),context);
  await new Promise(setImmediate);
  assert.equal(get('session-identity').textContent,'Session expired');assert.equal(get('sign-in').hidden,false);assert.equal(get('sign-in').href,'/#x');
  assert.doesNotMatch(get('action-status').textContent||'',/Unexpected|No gate session/);
 }
 // Returning from sign-in rechecks identity and clears the expired header.
 {
  const listeners = new Map(); let healthy = false;
  const context = {BM: {body: async response => JSON.parse(await response.text())}, document: {getElementById: get, addEventListener() {}}, location: {search: '', hash: ''},
   fetch: async () => ({ok: healthy, text: async () => JSON.stringify(healthy ? {ok: true, data: {role: 'operator'}} : {ok: false, error: {message: 'Sign in again.'}})})};
  context.window = context; context.addEventListener = (name, fn) => listeners.set(name, fn);
  vm.createContext(context); vm.runInContext(fs.readFileSync('plugins/dashboard-starter/session.js', 'utf8'), context); await new Promise(setImmediate);
  listeners.get('boxmunge-session-expired')(); healthy = true;
  assert.ok(listeners.has('focus'), 'returning from sign-in rechecks the session');
  await listeners.get('focus')(); await new Promise(setImmediate);
  assert.equal(get('session-identity').textContent, 'operator'); assert.equal(get('sign-in').hidden, true); assert.equal(get('sign-out').hidden, false);
 }
 console.log('Starter session: identity, same-origin CSRF logout, refusal and post-success navigation passed');
})().catch(e=>{console.error(e);process.exitCode=1;});
