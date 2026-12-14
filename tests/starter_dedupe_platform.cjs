/* SPDX-License-Identifier: Apache-2.0 */
'use strict';
// A cause shared by several projects is said once, without wiping each project's platform-actions card.
const vm=require('node:vm'),fs=require('node:fs'),assert=require('node:assert/strict');
class Element {
 constructor(tag='div'){this.tagName=tag;this.children=[];this.dataset={};this._text='';this.className='';this.parent=null;}
 set textContent(v){this._text=String(v);this.children=[];}get textContent(){return this._text+this.children.map(c=>c.textContent).join('');}
 append(...c){c.forEach(x=>x.parent=this);this.children.push(...c);}prepend(...c){c.forEach(x=>x.parent=this);this.children.unshift(...c);}
 replaceChildren(...c){this.children=[];this.append(...c);}remove(){this.parent.children=this.parent.children.filter(c=>c!==this);}
 addEventListener(){}setAttribute(k,v){this[k]=v;}all(){return this.children.flatMap(c=>[c,...c.all()]);}
 querySelector(sel){return this.all().find(n=>n.className.split(' ').includes(sel.slice(1)))||null;}
}
const nodes=new Map(),get=id=>{if(!nodes.has(id))nodes.set(id,new Element());return nodes.get(id);};
const refuse=(code)=>({ok:true,json:async()=>({ok:false,error:{message:code}}),text:async()=>JSON.stringify({ok:false,error:{message:code}})});
const context={document:{getElementById:get,createElement:t=>new Element(t)},location:{origin:'https://ui.example.com',pathname:'/',search:'',hash:''},URL,URLSearchParams,console,
 setTimeout:()=>1,clearTimeout(){},setInterval:()=>2,clearInterval(){},open(){},addEventListener(){},dispatchEvent(){},
 fetch:async(path)=>refuse(path.startsWith('/api/ui')?'Controls are unavailable.':'No app bridge.')};
context.window=context;vm.createContext(context);
for(const file of ['layout.js','controls.js'])vm.runInContext(fs.readFileSync('plugins/dashboard-starter/'+file,'utf8'),context);
const ctx={node:(t,x,c)=>{const n=new Element(t);if(x!==undefined)n._text=x;if(c)n.className=c;return n;},protectedText:(t,x,c)=>ctx.node(t,x,c),current:()=>true,includeInfrastructure:false};
const src=fs.readFileSync('plugins/dashboard-starter/panels/app-panels.js','utf8');
let panel;context.BM.register=p=>{panel=p;};
vm.runInContext(src,context);
const render=async(names)=>{const body=new Element();await panel.render(body,{projects:names.map(project=>({project}))},{source:{}},ctx);return body;};
(async()=>{
 const text=n=>n.all().filter(x=>x.className.split(' ').includes('bm-error')).map(x=>x.textContent);
 const two=await render(['shop','blog']);
 const errors=text(two);
 assert.equal(errors.length,1,'shared error is said once');
 assert.match(errors[0],/applies to shop, blog/);
 for(const p of ['shop','blog'])assert.ok(two.all().some(n=>n.tagName==='pre'&&n.textContent===`sudo boxmunge-server plugin access add dashboard --project ${p} --level manage`),`needs-manage card for ${p} survives`);
 assert.equal(two.all().filter(n=>n.tagName==='h4').length,2,'project headings stay');
 const one=await render(['shop']);
 assert.ok(!/applies to/.test(one.textContent),'a single project gets no dedupe');
 console.log('Starter dedupe: shared error once, platform cards kept, single project untouched');
})().catch(e=>{console.error(e);process.exitCode=1;});
