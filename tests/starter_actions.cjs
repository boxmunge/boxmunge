/* SPDX-License-Identifier: Apache-2.0 */
'use strict';
const vm=require('node:vm'),fs=require('node:fs'),assert=require('node:assert/strict');
class Element {
 constructor(tag='div'){this.tagName=tag;this.children=[];this.dataset={};this.listeners={};this._text='';}
 set textContent(v){this._text=String(v);this.children=[];}get textContent(){return this._text+this.children.map(c=>c.textContent).join('');}
 append(...c){for(const n of c)n.parentNode=this;this.children.push(...c);}prepend(...c){this.children.unshift(...c);}replaceChildren(...c){this.children=[];this.append(...c);}
 addEventListener(k,v){this.listeners[k]=v;}setAttribute(k,v){this[k]=v;}showModal(){this.open=true;}close(){this.open=false;}
 all(){return this.children.flatMap(c=>[c,...c.all()]);}
}
const nodes=new Map(),get=id=>{if(!nodes.has(id))nodes.set(id,new Element());return nodes.get(id);};
const listeners={},calls=[];let release;
const catalog={actions:[{name:'project.restore',risk:'high',summary:'Restore',project_tiers:{shop:'manage'},params:{properties:{project:{type:'string'},snapshot:{type:'string'}}}},{name:'project.pause',risk:'high',summary:'Pause',project_tiers:{shop:'manage'},params:{properties:{reason:{type:'string'}}}}]};
const popup={location:{replace(){}},close(){this.closed=true;},closed:false};
const context={document:{getElementById:get,createElement:t=>new Element(t)},location:{origin:'https://ui.example.com',pathname:'/',search:'',hash:'#layout=project-ops&project=shop'},URL,URLSearchParams,console,
 setTimeout:()=>1,clearTimeout(){},setInterval:()=>2,clearInterval(){},open:()=>popup,addEventListener:(k,v)=>{listeners[k]=v;},dispatchEvent(){},
 fetch:async(path,options)=>{
  calls.push([path,options]);
  if(path==='/api/approval')return new Promise(resolve=>{release=()=>resolve({ok:true,json:async()=>({ok:true,data:{approval_id:'01ARZ3NDEKTSV4RRFFQ69G5FAV',approve_url:'https://auth.example.com/approve/01ARZ3NDEKTSV4RRFFQ69G5FAV'}}), text: async () => JSON.stringify(({ok:true,data:{approval_id:'01ARZ3NDEKTSV4RRFFQ69G5FAV',approve_url:'https://auth.example.com/approve/01ARZ3NDEKTSV4RRFFQ69G5FAV'}}))});});
  const data=path==='/api/ui'?{fixture:false,auth_origin:'https://auth.example.com'}:path==='/api/catalog'?catalog:path.startsWith('/api/backups')?{snapshots:[{name:'backup-one',status:'signed',taken_at:'today'}]}:path.startsWith('/api/project')?{project:'shop',lifecycle:'running',backup_available:true}:path.startsWith('/api/app-catalog')?{data:[],actions:[{name:'recount',description:'Recount',risk:'low',params_schema:'{"type":"object","properties":{}}'}]}:{id:'job',state:'queued'};
  return {ok:true,json:async()=>({ok:true,data}), text: async () => JSON.stringify(({ok:true,data}))};
 }};context.window=context;vm.createContext(context);
for(const file of ['layout.js','controls.js'])vm.runInContext(fs.readFileSync('plugins/dashboard-starter/'+file,'utf8'),context);
(async()=>{
 const appGrant={name:'app.action',project_tiers:{shop:'operate'}};catalog.actions.push(appGrant);
 for(const name of ['project.backup','project.rollback']) catalog.actions.push({name,risk:'high',summary:name,project_tiers:{shop:'manage'},params:{properties:{}}});
 for(const tier of ['manage','operate','observe']) {
  for(const action of catalog.actions) action.project_tiers.shop=tier;
  const view=new Element();await context.appPanels('shop',view,()=>true);
  const buttons=view.all().filter(n=>n.tagName==='button');
  assert.equal(buttons.some(n=>n.textContent.startsWith('pause')),tier==='manage');
  for(const name of ['restore','backup','rollback']) assert.equal(buttons.some(n=>n.textContent.startsWith(name)),tier==='manage');
  const app=buttons.find(n=>n.textContent.startsWith('Recount'));assert.ok(app);
  assert.equal(app['aria-disabled']==='true',tier==='observe');
 }
 for(const action of catalog.actions) action.project_tiers.shop='manage';
 const parent=new Element();await context.appPanels('shop',parent,()=>true);
 const snapshot=parent.all().find(n=>n.tagName==='select');assert.ok(snapshot,'restore must choose a snapshot');
 assert.match(parent.textContent,/backup-one/);assert.match(parent.textContent,/reason/i);
 const button=new Element('button'),feedback=new Element();feedback.append(button);
 await context.bmStartAction({action:'project.restore',params:{project:'shop',snapshot:'backup-one'},risk:'high',description:'Restore',button});
 const confirming=get('confirm-continue').listeners.click();await new Promise(setImmediate);
 assert.equal(button.dataset.state,'inflight');
 await context.bmStartAction({action:'project.pause',params:{project:'shop'},risk:'low',description:'Pause'});
 assert.equal(calls.filter(c=>c[0]==='/api/platform-action').length,0,'approval creation holds the action lock');
 release();await confirming;assert.match(feedback.textContent,/approval/i);
 const refreshed=new Element();await context.appPanels('shop',refreshed,()=>true);
 const restored=refreshed.all().find(n=>n.tagName==='button'&&n.textContent.startsWith('restore'));
 assert.equal(restored.dataset.state,'inflight','pending state must survive a panel refresh');
 await get('approval-abandon').listeners.click();assert.match(refreshed.textContent,/abandon|cancel/i);assert.equal(restored.disabled,false);
 console.log('Starter actions: snapshot/reason forms, inline feedback, approval-creation lock and explicit abandon passed');
})().catch(e=>{console.error(e);process.exitCode=1;});
