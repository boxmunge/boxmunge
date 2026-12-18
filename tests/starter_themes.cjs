/* SPDX-License-Identifier: Apache-2.0 */
'use strict';
const vm=require('node:vm'),fs=require('node:fs'),assert=require('node:assert/strict');
const tick=()=>new Promise(setImmediate);
async function scenario({broken=false,failed=null,theme='custom-theme',catalogFailure=false}={}){
 const nodes=new Map(),links=[],calls=[],errors=[];
 function get(id){if(!nodes.has(id))nodes.set(id,{dataset:{},value:'',hidden:false,textContent:'',listeners:new Map(),children:[],append(value){this.children.push(value);},addEventListener(n,fn){this.listeners.set(n,fn);},focus(){},querySelector(){return get("save-button");},setAttribute(){},closest(){return null;}});return nodes.get(id);}
 const head={append(link){links.push(link);queueMicrotask(()=>{if(link.href.endsWith('/'+failed))link.onerror();else link.onload();});}};
 const context={BM:{body:async r=>r.json(),retryRead:async read=>read()},document:{getElementById:get,head,createElement:tag=>({dataset:{},addEventListener(){},remove(){this.removed=true;}})},
  localStorage:{getItem(){},setItem(){}},setTimeout,clearTimeout,
  fetch:async(path,options={})=>{calls.push([path,options]);if(catalogFailure&&path==='/api/themes')return{ok:false,json:async()=>({error:{message:'catalog unavailable'}})};if(path==='/themes.json')return{ok:true,json:async()=>({themes:['graphite','fathom','sodium','phosphor']})};return{ok:true,json:async()=>({ok:true,data:path==='/api/themes'?{themes:[{id:'graphite',name:'Graphite',builtin:true},{id:'custom-theme',name:'Custom theme',builtin:false,...broken?{error:'damaged'}:{}}]}:options.method==='POST'?JSON.parse(options.body):{theme,mode:'dark'}})};}};
 context.window=context;context.console={...console,error:error=>errors.push(error)};
 vm.runInNewContext(fs.readFileSync('plugins/dashboard-starter/layout.js','utf8'),context);
 Object.assign(context.BM,{body:async r=>r.json(),retryRead:async read=>read()});
 for(const script of ['appearance-strings.js','appearance.js']){
  const file='plugins/dashboard-starter/'+script;
  if(fs.existsSync(file))vm.runInNewContext(fs.readFileSync(file,'utf8'),context);
 }
 await tick();await tick();
 return{get,links,calls,errors};
}
(async()=>{
 for(const options of [{broken:true},{failed:'tokens.css'},{failed:'fonts.css'},{failed:'theme.css'}]){
  const {get,links}=await scenario(options);
  assert.equal(get('dashboard').dataset.theme,'graphite');
  assert.equal(get('theme-fallback').hidden,false);
  assert.equal(get('theme-fallback').textContent,"Theme 'custom-theme' couldn't be loaded; showing the default. Run `sudo boxmunge-server ui theme list` for the reason.");
  assert.ok(links.every(link=>link.removed));
  get('welcome-dismiss').listeners.get('click')();assert.equal(get('theme-fallback').hidden,false);
 }
 for(const theme of ['graphite','custom-theme']){
  const {get,errors}=await scenario({theme,catalogFailure:true});
  const message="Couldn't load the theme list; showing built-in themes only. Run `sudo boxmunge-server health` for the reason.";
  assert.equal(get('theme-fallback').hidden,false);
  assert.ok(get('theme-fallback').textContent.startsWith(message));assert.match(get('theme-fallback').textContent,/catalog unavailable/);
  assert.equal(errors.length,1);get('welcome-dismiss').listeners.get('click')();
  assert.equal(get('theme-fallback').hidden,false);
  get('theme').value='fathom';get('theme').listeners.get('change')();await tick();
  assert.equal(get('dashboard').dataset.theme,'fathom');
  assert.equal(get('theme-fallback').hidden,false);
  assert.ok(get('theme-fallback').textContent.startsWith(message));assert.match(get('theme-fallback').textContent,/catalog unavailable/);
 }
 const {get,links,calls}=await scenario();
 assert.ok(calls.some(([path])=>path==='/api/themes'));
 assert.equal(get('theme').children.find(o=>o.value==='custom-theme').textContent,'Custom theme');
 assert.equal(get('dashboard').dataset.theme,'custom-theme');assert.equal(get('theme-fallback').hidden,true);
 assert.deepEqual(links.map(l=>l.href).sort(),['/api/themes/custom-theme/fonts.css','/api/themes/custom-theme/theme.css','/api/themes/custom-theme/tokens.css']);
 assert.ok(links.every(l=>l.media==='all'));
 get('theme').value='graphite';get('theme').listeners.get('change')();await tick();
 assert.equal(get('dashboard').dataset.theme,'graphite');assert.ok(links.every(l=>l.removed));assert.equal(get('theme-fallback').hidden,true);
 const builtin=await scenario({theme:'graphite'});assert.equal(builtin.get('theme-fallback').hidden,true);assert.equal(builtin.links.length,0);
 console.log('Starter themes: picker, three same-origin stylesheets, broken/assets fallback, persistent catalog failure banner, healthy selection passed');
})().catch(error=>{console.error(error);process.exitCode=1;});
