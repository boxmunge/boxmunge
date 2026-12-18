/* SPDX-License-Identifier: Apache-2.0 */
'use strict';
const vm=require('node:vm'),fs=require('node:fs'),assert=require('node:assert/strict');
const nodes=new Map(),saved=new Map(),calls=[];
const saveButton={dataset:{variant:'primary'},disabled:false};
const get=id=>{if(!nodes.has(id))nodes.set(id,{dataset:{},value:'',hidden:false,listeners:new Map(),children:[],label:{firstChild:{nodeType:3,textContent:''}},append(value){this.children.push(value);},addEventListener(name,fn){this.listeners.set(name,fn);},focus(){},querySelector(){return saveButton;},setAttribute(key,value){this[key]=value;},closest(){return this.label;}});return nodes.get(id);};
const context={BM:{body:async r=>r.json(),retryRead:async read=>read()},document:{getElementById:get,createElement:()=>({dataset:{},addEventListener(){}})},localStorage:{getItem:key=>saved.get(key),setItem:(key,value)=>saved.set(key,value)},fetch:async(path,options={})=>{calls.push([path,options]);return{ok:true,json:async()=>path==='/api/themes'?{themes:['graphite','fathom','sodium','phosphor'].map(id=>({id,name:id,builtin:true}))}: {ok:true,data:options.method==='POST'?JSON.parse(options.body):{theme:'fathom',mode:'auto'}}};},console};
vm.runInNewContext(fs.readFileSync('plugins/dashboard-starter/appearance-strings.js','utf8'),context);
vm.runInNewContext(fs.readFileSync('plugins/dashboard-starter/appearance.js','utf8'),context);
(async()=>{
 assert.equal(get('dashboard').dataset.mode,'dark');
 await new Promise(setImmediate);assert.equal(get('dashboard').dataset.theme,'fathom');assert.equal(get('dashboard').dataset.mode,'auto');assert.equal(get('theme').children.length,4);
 assert.equal(saveButton.disabled,true);assert.notEqual(saveButton.dataset.variant,'primary');
 get('theme').value='sodium';get('box-mode').value='dark';get('theme').listeners.get('change')();assert.equal(get('dashboard').dataset.theme,'sodium');assert.equal(calls.filter(([,options])=>options.method==='POST').length,0);
 assert.match(get('appearance-status').textContent,/Preview only, not saved/);assert.equal(saveButton.disabled,false);assert.equal(saveButton.dataset.variant,'primary');
 assert.equal(get('theme').label.firstChild.textContent,'Theme for everyone on this box');assert.equal(get('glass').label.firstChild.textContent,'Glass in this browser only');
 assert.equal(get('theme')['aria-label'],'Theme for everyone on this box');assert.equal(get('browser-mode')['aria-label'],'Colour mode in this browser only');
 get('browser-mode').value='light';get('browser-mode').listeners.get('change')();assert.equal(get('dashboard').dataset.mode,'light');assert.equal(saved.get('bm.mode'),'light');
 const button=saveButton;await get('appearance-form').listeners.get('submit')({preventDefault(){},submitter:button});assert.equal(button.dataset.state,'done');assert.equal(button.disabled,true);assert.notEqual(button.dataset.variant,'primary');assert.equal(get('dashboard').dataset.mode,'light');
 const post=calls.find(([,options])=>options.method==='POST');assert.equal(post[0],'/api/appearance');assert.deepEqual(JSON.parse(post[1].body),{theme:'sodium',mode:'dark'});assert.equal(calls.some(([path])=>path.includes('approval')),false);
 get('theme').value='graphite';get('theme').listeners.get('change')();
 const originalFetch=context.fetch;context.fetch=async()=>({ok:false,json:async()=>({ok:false,error:{message:'/private/server/path: traceback'}})});
 await get('appearance-form').listeners.get('submit')({preventDefault(){},submitter:button});
 assert.match(get('appearance-status').textContent,/Could not save.*Try Save box appearance again/);assert.doesNotMatch(get('appearance-status').textContent,/private|traceback/);assert.equal(button.disabled,false);assert.equal(button.dataset.variant,'primary');context.fetch=originalFetch;
 get('glass').value='off';get('glass').listeners.get('change')();assert.equal(get('dashboard').dataset.glass,'off');assert.equal(saved.get('bm.glass'),'off');get('glass').value='auto';get('glass').listeners.get('change')();assert.equal(get('dashboard').dataset.glass,undefined);
 get('welcome-dismiss').listeners.get('click')();assert.equal(get('welcome').hidden,true);get('appearance-open').listeners.get('click')();assert.equal(get('welcome').hidden,false);
 console.log('Starter appearance: defaults, stored preference, preview, session-only save, browser override and glass passed');
})().catch(error=>{console.error(error);process.exitCode=1;});
