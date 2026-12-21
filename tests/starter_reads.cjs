/* SPDX-License-Identifier: Apache-2.0 */
'use strict';
// A project-operations render reads each source once and never more than two
// at a time, the adapter's read lane, so approvals keep their capacity.
const vm=require('node:vm'),fs=require('node:fs'),assert=require('node:assert/strict');
class Element{constructor(tag='div'){this.tagName=tag.toUpperCase();this.dataset={};this.style={};this.children=[];this.value='';this._text='';}set textContent(v){this._text=String(v);this.children=[];}get textContent(){return this._text+this.children.map(c=>c.textContent).join('');}get childNodes(){return this.children;}append(...v){this.children.push(...v);}prepend(...v){this.children.unshift(...v);}replaceChildren(...v){this._text='';this.children=[...v];}setAttribute(k,v){this[k]=v;}addEventListener(){}querySelector(s){const all=n=>n.children.flatMap(c=>[c,...all(c)]);return all(this).find(c=>c.className?.split(' ').includes(s.slice(1)));}}
let active=0,peak=0;const paths=[],pending=[];
const answer=path=>path.startsWith('/api/security')?{findings:[]}:path.startsWith('/api/backups')?{snapshots:[]}:path.startsWith('/api/app-catalog')?{actions:[],data:[]}:{project:'shop'};
const fetch=path=>{paths.push(path);active++;peak=Math.max(peak,active);return new Promise(resolve=>pending.push(()=>{active--;resolve({ok:true,json:async()=>({ok:true,data:answer(path)}), text: async () => JSON.stringify(({ok:true,data:answer(path)}))});}));};
const context={document:{createElement:t=>new Element(t)},URLSearchParams,JSON,Promise,console,fetch};context.window=context;
context.appPanels=async(project,section)=>{for(const path of ['/api/catalog','/api/app-catalog?project=shop','/api/app-data?project=shop&name=a','/api/app-data?project=shop&name=b'])await Promise.all([context.BM.get(path)]);};
vm.createContext(context);
for(const name of ['layout.js',...fs.readdirSync('plugins/dashboard-starter/panels').map(n=>'panels/'+n)])vm.runInContext(fs.readFileSync('plugins/dashboard-starter/'+name,'utf8'),context);
const record={id:'project-ops',document:JSON.parse(fs.readFileSync('plugins/dashboard-starter/layouts/project-ops.json'))};
const catalog={actions:[{name:'project.get',project_tiers:{shop:'observe'}}]};
const tick=()=>new Promise(setImmediate);
(async()=>{
  const done=context.BM.renderLayout(record,new Element(),{snapshot:{jobs:{jobs:[]}},catalog,project:'shop',projects:[{project:'shop'}],events:[],current:()=>true});
  let finished=false;done.then(()=>{finished=true;});
  for(let i=0;i<100&&!finished;i++){await tick();assert.ok(active<=2,`too many concurrent reads: ${active}`);pending.shift()?.();}
  assert.equal(finished,true,'render did not finish');
  assert.equal(peak,2);
  assert.equal(paths.filter(p=>p==='/api/project?project=shop').length,1,'panels sharing a source read it once per render');
  console.log('Starter reads: one read per source, at most two at once passed');
})().catch(error=>{console.error(error);process.exitCode=1;});
