/* SPDX-License-Identifier: Apache-2.0 */
'use strict';
// The gate's COOP same-origin header severs the approval popup from the
// dashboard, so popup.closed reads true while the window is still open. The
// pending action must follow the approval's platform state, never the handle.
const vm=require('node:vm'),fs=require('node:fs'),assert=require('node:assert/strict');
class Element {
 constructor(tag='div'){this.tagName=tag;this.children=[];this.dataset={};this.listeners={};this._text='';}
 set textContent(v){this._text=String(v);this.children=[];}get textContent(){return this._text+this.children.map(c=>c.textContent).join('');}
 append(...c){for(const n of c)n.parentNode=this;this.children.push(...c);}prepend(...c){this.children.unshift(...c);}replaceChildren(...c){this.children=[];this.append(...c);}
 addEventListener(k,v){this.listeners[k]=v;}setAttribute(k,v){this[k]=v;}showModal(){this.open=true;}close(){this.open=false;}
}
const nodes=new Map(),get=id=>{if(!nodes.has(id))nodes.set(id,new Element());return nodes.get(id);};
const listeners={},calls=[];
// A popup severed by COOP: closed from the first poll onwards.
const popup={location:{replace(){}},close(){},closed:true};
let now=0,timerId=0;const timers=new Map();
const advance=async ms=>{
 const end=now+ms;
 for(;;){
  const due=[...timers.entries()].filter(([,t])=>t.at<=end).sort((a,b)=>a[1].at-b[1].at)[0];
  if(!due)break;
  const [id,t]=due;now=t.at;if(t.every)t.at+=t.every;else timers.delete(id);
  await t.fn();await new Promise(setImmediate);
 }
 now=end;
};
const ids=['01ARZ3NDEKTSV4RRFFQ69G5FAA','01ARZ3NDEKTSV4RRFFQ69G5FAB','01ARZ3NDEKTSV4RRFFQ69G5FAC','01ARZ3NDEKTSV4RRFFQ69G5FAD','01ARZ3NDEKTSV4RRFFQ69G5FAE','01ARZ3NDEKTSV4RRFFQ69G5FAF','01ARZ3NDEKTSV4RRFFQ69G5FAG'];
let issued=0,approvals=[];
const reply=data=>({ok:true,status:200,json:async()=>({ok:true,data}),text:async()=>JSON.stringify({ok:true,data})});
const context={document:{getElementById:get,createElement:t=>new Element(t)},location:{origin:'https://ui.example.com',pathname:'/',search:'',hash:''},URL,URLSearchParams,console,CustomEvent:class{constructor(type,init){this.type=type;this.detail=init&&init.detail;}},
 setTimeout:(fn,ms)=>{timers.set(++timerId,{fn,at:now+ms});return timerId;},clearTimeout:id=>timers.delete(id),
 setInterval:(fn,ms)=>{timers.set(++timerId,{fn,at:now+ms,every:ms});return timerId;},clearInterval:id=>timers.delete(id),
 open:()=>popup,addEventListener:(k,v)=>{listeners[k]=v;},dispatchEvent(){},
 fetch:async(path,options)=>{
  calls.push([path,options&&options.body]);
  if(path==='/api/ui')return reply({fixture:false,auth_origin:'https://auth.example.com'});
  if(path==='/api/approval'){const id=ids[issued++];return reply({approval_id:id,approve_url:'https://auth.example.com/approve/'+id});}
  if(path==='/api/approvals')return reply({approvals:approvals});
  if(path==='/api/platform-action')return reply({id:'job'+calls.length,state:'queued'});
  throw new Error('unexpected fetch '+path);
 }};context.window=context;vm.createContext(context);
for(const file of ['layout.js','controls.js'])vm.runInContext(fs.readFileSync('plugins/dashboard-starter/'+file,'utf8'),context);
const submitted=()=>calls.filter(c=>c[0]==='/api/platform-action').map(c=>JSON.parse(c[1]));
async function begin(){
 const parent=new Element(),button=new Element('button');parent.append(button);
 await context.bmStartAction({action:'project.pause',params:{project:'shop'},risk:'high',description:'Pause',button});
 await get('confirm-continue').listeners.click();
 const id=ids[issued-1];assert.equal(get('approval-abandon').hidden,false,'Cancel shows while waiting');
 return {id,parent,text:()=>parent.textContent};
}
const approval=state=>listeners['boxmunge-approval']({detail:state});
(async()=>{
 // 1. popup.closed is true at once; the owner approves 30 s later.
 let run=await begin();
 await advance(30000);
 assert.match(run.text(),/waits for the platform/,'a severed popup must not cancel the pending action');
 assert.equal(submitted().length,0);
 await approval({approval_id:run.id,status:'pending',expires:1});
 await approval({approval_id:run.id,status:'approved',expires:1});await new Promise(setImmediate);
 assert.equal(submitted().length,1,'approved -> the pending action is submitted');
 assert.equal(submitted()[0].approval_id,run.id);assert.match(run.text(),/accepted/);
 assert.equal(get('approval-abandon').hidden,true);
 assert.equal(timers.size,0,'no timer survives a settled approval');

 // 2. failed and expired states from the live stream clear with accurate text.
 run=await begin();await approval({approval_id:run.id,status:'failed',expires:1});
 assert.match(run.text(),/already used or failed.*No action was submitted/);assert.equal(submitted().length,1);
 run=await begin();await approval({approval_id:run.id,status:'expired',expires:1});
 assert.match(run.text(),/expired.*No action was submitted/);assert.equal(submitted().length,1);

 // 3. No stream event: past the lifetime the platform state decides.
 run=await begin();approvals=[{approval_id:run.id,status:'pending',expires:1}];
 await advance(119000);assert.equal(calls.filter(c=>c[0]==='/api/approvals').length,0,'no early state read');
 await advance(1000);assert.match(run.text(),/waits for the platform/,'still pending keeps waiting');
 approvals=[{approval_id:run.id,status:'approved',expires:1}];await advance(5000);
 assert.equal(submitted().length,2,'an approval seen at the deadline still submits');
 run=await begin();approvals=[{approval_id:run.id,status:'expired',expires:1}];
 await advance(120000);assert.match(run.text(),/Approval expired.*No action was submitted/);
 run=await begin();approvals=[];
 await advance(120000);assert.match(run.text(),/no longer lists this approval/);
 assert.equal(submitted().length,2);assert.equal(timers.size,0);

 // 4. Cancel stops waiting; a late approval runs nothing.
 run=await begin();await get('approval-abandon').listeners.click();
 assert.match(run.text(),/Cancelled\. No action was submitted\. Close the approval window/);
 assert.equal(get('approval-abandon').hidden,true);assert.equal(timers.size,0);
 await approval({approval_id:run.id,status:'approved',expires:1});await new Promise(setImmediate);
 assert.equal(submitted().length,2,'a cancelled approval never submits');
 console.log('Starter approval wait: severed popup, approved/failed/expired/unlisted states and Cancel passed');
})().catch(e=>{console.error(e);process.exitCode=1;});
