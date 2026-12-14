/* SPDX-License-Identifier: Apache-2.0 */
'use strict';
const assert = require('node:assert/strict'), fs = require('node:fs'), vm = require('node:vm');
class Element {
  constructor(tag) { this.tagName=tag; this.children=[]; this.dataset={}; this.listeners={}; this.style={}; this._text=''; }
  set textContent(v) { this._text=String(v); this.children=[]; }
  get textContent() { return this._text+this.children.map(c=>c.textContent).join(''); }
  get childNodes() { return this.children; }
  append(...v) { this.children.push(...v); }
  replaceChildren(...v) { this._text=''; this.children=v; }
  setAttribute(k,v) { this[k]=v; }
  addEventListener(k,v) { this.listeners[k]=v; }
  all() { return this.children.flatMap(c=>[c,...c.all()]); }
  querySelector(s) { return this.all().find(c=>s[0]==='.'?c.className?.split(' ').includes(s.slice(1)):c.tagName===s); }
}
const context={document:{createElement:t=>new Element(t)},URLSearchParams,Intl,Date,console}; context.window=context;
vm.createContext(context);
for(const file of ['layout.js','ux.js','panels/table.js','panels/timeline.js','panels/status-grid.js','panels/health-strip.js','panels/feed.js']) vm.runInContext(fs.readFileSync('plugins/dashboard-starter/'+file,'utf8'),context);
(async()=>{
 const {BM}=context, ux=BM.ux;
 const rows=[{project:'ui',kind:'plugin'},{project:'demo',fixture:true},{project:'shop',status:'failing'},{project:'api',status:'ok'}];
 assert.deepEqual(Array.from(ux.projects(rows),r=>r.project),['shop','api']);
 assert.equal(ux.select(rows,'ui'),'shop'); assert.equal(ux.select(rows,'api'),'api');
 assert.equal(ux.projects([{project:'unknown'}]).length,1);
 assert.equal(ux.issue({quarantine:{explanation:'Known exploited',cve_id:'CVE-1'}}).section,'findings');
 assert.match(ux.eventText({time:'2026-12-14',step:'deploy',state:'failed',message:'disk full'}),/deploy.*failed.*disk full/);
 let target; const ctx={node:BM.node,protectedText:BM.protectedText,openProject:(...args)=>{target=args;},openIssue:(...args)=>{target=args;},openJob:id=>{target=id;},projects:rows.slice(2)};
 let body=new Element('div'); BM.types.get('status-grid').render(body,{projects:[{project:'shop',status:'quarantined',quarantine:{cve_id:'CVE-1',explanation:'Known exploited'}}]}, {},ctx);
 assert.match(body.textContent,/Known exploited/); body.querySelector('button').listeners.click(); assert.equal(target[1],'findings');
 body=new Element('div'); BM.types.get('health-strip').render(body,{checks:[{name:'disk',status:'error',detail:'Free space'}]}, {},ctx);
 body.querySelector('button').listeners.click(); assert.equal(target[0].name,'disk'); assert.match(body.textContent,/Free space/);
 for(const [data,pattern] of [[{last_scan:null,findings:[],unscanned:[]},/Never scanned/],[{last_scan:'today',unscanned:['image'],findings:[]},/Unscanned.*image/],[{last_scan:'today',unscanned:[],findings:[]},/No findings/]]) {
  body=new Element('div'); await BM.types.get('table').render(body,data,{title:'CVE',source:{box:'security.project'}},ctx); assert.match(body.textContent,pattern);
 }
 body=new Element('div'); await BM.types.get('table').render(body,{findings:[{cve_id:'CVE-1',effective_severity:'high',package:'lib',fixed_version:'2',primary_url:'https://example.com',extra:'complete'}],last_scan:'today',unscanned:[]},{title:'CVE',source:{box:'security.project'}},ctx);
 assert.match(body.textContent,/fixed_version/); assert.match(body.textContent,/complete/); assert.ok(body.querySelector('caption'));
 body=new Element('div'); BM.types.get('timeline').render(body,{deploy:{history:[{ref:'v2',deployed_at:'today'}]}},{},ctx); assert.match(body.textContent,/v2.*today/);
 body=new Element('div'); BM.types.get('feed').render(body,{}, {},{...ctx,events:[{project:'shop',stream_event:'app.shop.dropped',payload:{dropped:3}}]}); assert.match(body.textContent,/dropped|Dropped/);
 let calls=0; context.fetch=async path=>({ok:true,json:async()=>({ok:true,data:{json:JSON.stringify([{name:++calls}]),...(calls===1?{next_cursor:'next'}:{})}}), text: async () => JSON.stringify(({ok:true,data:{json:JSON.stringify([{name:++calls}]),...(calls===1?{next_cursor:'next'}:{})}}))});
 const grid=new Element('section'), record={document:{grid:{columns:12},panels:[{id:'app',type:'table',title:'Orders',at:{x:0,y:0,w:12,h:1},source:{app:'shop',data:'orders'}}]}};
 await BM.renderLayout(record,grid,{...ctx,catalog:{actions:[]},current:()=>true});
 const more=grid.all().find(n=>n.tagName==='button'&&n.textContent==='Load more'); assert.ok(more); await more.listeners.click(); assert.equal(calls,2); assert.match(grid.textContent,/1[\s\S]*2/); assert.equal(more.hidden,true);
 console.log('Starter UX: selection, diagnosis, health drill, scan coverage, complete findings, release history, feed boundaries and pagination passed');
})().catch(e=>{console.error(e);process.exitCode=1;});
