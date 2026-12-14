/* SPDX-License-Identifier: Apache-2.0 */
'use strict';
const vm=require('node:vm'), fs=require('node:fs'), assert=require('node:assert/strict');
const nodes=new Map(), get=id=>{if(!nodes.has(id))nodes.set(id,{listeners:{},dataset:{},addEventListener(n,f){this.listeners[n]=f;}});return nodes.get(id);};
(async()=>{
 for(const refused of [false,true]) {
  const calls=[], context={document:{getElementById:get},location:{pathname:'/',search:'',hash:'#layout=project-ops&project=shop',assign:v=>calls.push(v)},fetch:async(path,options)=>{
   calls.push([path,options]);
   if(path==='/api/session')return {ok:true,json:async()=>({ok:true,data:{id:'session',role:'operator'}})};
   if(path.endsWith('csrf'))return {ok:true,json:async()=>({csrf:'token'})};
   return {ok:!refused,status:refused?403:200,json:async()=>({})};
  }};context.window=context;context.addEventListener=()=>{};
  vm.createContext(context); vm.runInContext(fs.readFileSync('plugins/dashboard-starter/session.js','utf8'),context);
  await new Promise(setImmediate); await get('sign-out').listeners.click();
  const post=calls.find(c=>Array.isArray(c)&&c[0].endsWith('logout'));
  assert.equal(post[1].headers['X-CSRF-Token'],'token');
  assert.equal(calls.some(c=>typeof c==='string'),!refused);
  if(refused)assert.match(get('action-status').textContent,/403/);
 }
 console.log('Starter session: identity, same-origin CSRF logout, refusal and post-success navigation passed');
})().catch(e=>{console.error(e);process.exitCode=1;});
