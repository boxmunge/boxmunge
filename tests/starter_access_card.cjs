/* SPDX-License-Identifier: Apache-2.0 */
'use strict';
// A project the dashboard cannot observe still shows the platform-actions card, in its needs-access form.
const vm=require('node:vm'),fs=require('node:fs'),assert=require('node:assert/strict');
class Element {
 constructor(tag='div'){this.tagName=tag;this.children=[];this.dataset={};this._text='';}
 set textContent(v){this._text=String(v);this.children=[];}get textContent(){return this._text+this.children.map(c=>c.textContent).join('');}
 append(...c){this.children.push(...c);}prepend(...c){this.children.unshift(...c);}replaceChildren(...c){this.children=[...c];}
 addEventListener(){}setAttribute(k,v){this[k]=v;}all(){return this.children.flatMap(c=>[c,...c.all()]);}
}
const nodes=new Map(),get=id=>{if(!nodes.has(id))nodes.set(id,new Element());return nodes.get(id);};
const refuse=(code)=>({ok:true,json:async()=>({ok:false,error:{message:code}}),text:async()=>JSON.stringify({ok:false,error:{message:code}})});
const context={document:{getElementById:get,createElement:t=>new Element(t)},location:{origin:'https://ui.example.com',pathname:'/',search:'',hash:'#project=shop'},URL,URLSearchParams,console,
 setTimeout:()=>1,clearTimeout(){},setInterval:()=>2,clearInterval(){},open(){},addEventListener(){},dispatchEvent(){},
 fetch:async(path)=>refuse(path.startsWith('/api/ui')?'Controls are unavailable.':'No observe access to shop.')};
context.window=context;vm.createContext(context);
for(const file of ['layout.js','controls.js'])vm.runInContext(fs.readFileSync('plugins/dashboard-starter/'+file,'utf8'),context);
(async()=>{
 const view=new Element();await context.appPanels('shop',view,()=>true);
 const text=view.textContent;
 assert.match(text,/Platform actions .*needs manage on shop/i,'the platform-actions card must not vanish');
 assert.ok(view.all().some(n=>n.tagName==='pre'&&n.textContent==='sudo boxmunge-server plugin access add dashboard --project shop --level manage'),'exact manage command shown');
 assert.match(text,/No observe access to shop/,'the app-data refusal still shows');
 console.log('Starter access card: unobservable project keeps the platform-actions needs-access card with the manage command');
})().catch(e=>{console.error(e);process.exitCode=1;});
