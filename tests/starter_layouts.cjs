/* SPDX-License-Identifier: Apache-2.0 */
'use strict';
const assert=require('node:assert/strict'),fs=require('node:fs'),vm=require('node:vm');
class Element {
  constructor(tag){this.tagName=tag.toUpperCase();this.children=[];this.dataset={};this.style={};this.attributes={};this.listeners=new Map();this._text='';}
  set textContent(value){this._text=String(value);this.children=[];}get textContent(){return this._text+this.children.map(child=>child.textContent).join('');}
  get childNodes(){return this.children;}append(...values){this.children.push(...values);}replaceChildren(...values){this.children=[];this._text='';this.append(...values);}
  setAttribute(key,value){this.attributes[key]=value;}addEventListener(name,callback){this.listeners.set(name,callback);}
  querySelector(selector){return this.all().find(child=>selector[0]==='.'?child.className?.split(' ').includes(selector.slice(1)):child.tagName===selector.toUpperCase()) || null;}
  all(){return this.children.flatMap(child=>[child,...child.all()]);}
}
const observers=[],timers=new Map();let timerId=0;
const events=[],context={MutationObserver:class{constructor(callback){this.callback=callback;observers.push(this);}observe(){}},setInterval:callback=>{timers.set(++timerId,callback);return timerId;},clearInterval:id=>timers.delete(id),document:{createElement:tag=>new Element(tag)},URLSearchParams,Intl,Date,console,CustomEvent:class{constructor(type){this.type=type;}},dispatchEvent:event=>events.push(event.type)};context.window=context;
vm.createContext(context);for(const name of ['layout.js',...fs.readdirSync('plugins/dashboard-starter/panels').map(name=>'panels/'+name)])vm.runInContext(fs.readFileSync('plugins/dashboard-starter/'+name,'utf8'),context);
const BM=context.BM;
const catalog={actions:[{name:'project.get',project_tiers:{shop:'observe'}},{name:'project.pause',project_tiers:{shop:'manage'},risk:'low',summary:'Pause shop'},{name:'app.action',project_tiers:{shop:'manage'},risk:'high'}]};
const ctx={project:'shop',projects:[{project:'shop'}],catalog,snapshot:{health:{value:42,checks:[{name:'clock',status:'ok'}]},status:{projects:[{project:'shop',status:'ok'}]},jobs:{jobs:[{id:'job1',project:'shop',action:'project.backup',state:'succeeded'}]}},current:()=>true,openProject(){},openJob(){}};
const panel=(type,source={box:'health.get'})=>({id:'test',type,title:'<script>alert(1)</script>',at:{x:0,y:0,w:12,h:1},source});
const record=panels=>({document:{grid:{columns:12,density:'regular'},panels}});
(async()=>{
 assert.equal(BM.readRoutes['security.project'],undefined);
 assert.match(BM.resolve(panel('table',{box:'security.project',project:'shop'}),ctx).panel.accessRequired.command,/plugin access sensitive add dashboard --read security --project shop/);
 assert.throws(()=>BM.resolve(panel('table',{box:'no.such.read'}),ctx),/Unknown apid read/);
 for(const file of fs.readdirSync('plugins/dashboard-starter/layouts')) {
  const shipped=JSON.parse(fs.readFileSync('plugins/dashboard-starter/layouts/'+file));
  assert.equal(shipped.panels.some(panel=>panel.source?.box==='security.project'),false);
 }
 let grid=new Element('section');await BM.renderLayout(record([panel('not-installed')]),grid,ctx);assert.equal(grid.children[0].dataset.state,'broken');assert.match(grid.textContent,/Unknown panel type/);
 grid=new Element('section');let calls=0;context.fetch=async()=>{calls++;throw Error('must not fetch outside grant');};await BM.renderLayout(record([panel('table',{box:'project.get',project:'other'})]),grid,ctx);assert.equal(grid.children[0].dataset.state,'broken');assert.match(grid.textContent,/Project other is not allowed for this plugin/);assert.equal(calls,0);
 grid=new Element('section');await BM.renderLayout(record([{...panel('stat'),show:'value',format:'number'}]),grid,ctx);assert.equal(grid.children[0].dataset.state,undefined);assert.match(grid.textContent,/<script>alert\(1\)<\/script>/);assert.equal(grid.all().some(node=>node.tagName==='SCRIPT'),false);assert.match(grid.textContent,/42/);assert.ok(grid.querySelector('.bm-stat__value').dataset.protected!==undefined);
 for(const data of [{checks:[{name:'x'.repeat(20000)}]},[1,2]]) {
  const stat=new Element('div');BM.types.get('stat').render(stat,data,panel('stat'),{node:BM.node,protectedText:BM.protectedText});
  assert.equal(stat.querySelector('.bm-stat__value'),null);assert.match(stat.textContent,/Choose a value field/);assert.ok(stat.textContent.length<250);
 }
 const fresh=grid.children[0];
 assert.ok(fresh.dataset.updatedAt,'Successful panels remember when data was read');
 const status=fresh.querySelector('.bm-panel__freshness');assert.ok(status);assert.equal(status.hidden,true);assert.equal(status.attributes.role,'status');
 fresh.dataset.updatedAt=String(Date.now()-180000);fresh.dataset.state='stale';observers.forEach(observer=>observer.callback());
 assert.equal(status.hidden,false);assert.match(status.textContent,/Stale.*Updated 3 min ago/);assert.ok(status.dataset.protected!==undefined);
 fresh.dataset.updatedAt=String(Date.now()-240000);for(const callback of timers.values())callback();assert.match(status.textContent,/Updated 4 min ago/);
 delete fresh.dataset.state;observers.forEach(observer=>observer.callback());assert.equal(status.hidden,true);assert.equal(timers.size,0);
 const original={...panel('action'),source:undefined,action:'project.pause',params:{project:'@scope',literal:'@scope'},ext:{marker:'@scope'},title:'@scope'};
 const resolved=BM.resolve(original,ctx).panel;assert.equal(resolved.params.project,'shop');assert.equal(resolved.params.literal,'@scope');assert.equal(resolved.ext.marker,'@scope');assert.equal(resolved.title,'@scope');assert.equal(original.params.project,'@scope');assert.equal(resolved.ext,original.ext);
 grid=new Element('section');await BM.renderLayout(record([original]),grid,ctx);assert.equal(grid.children[0].dataset.state,undefined);const button=grid.querySelector('button');assert.equal(button.dataset.risk,'session');assert.ok(button.dataset.protected!==undefined);assert.ok(grid.querySelector('.bm-btn__risk').dataset.protected!==undefined);assert.ok(grid.querySelector('pre').dataset.protected!==undefined);
 // A previously saved platform panel keeps its shape and loads after migration.
 const saved=JSON.parse(JSON.stringify(original));
 for(const entry of [undefined,{name:'project.pause',project_tiers:{shop:'operate'}},{name:'project.pause',project_tiers:{other:'manage'},effective_tier:'manage'}]) {
  const limited={...ctx,catalog:{actions:entry?[entry]:[]}};
  assert.doesNotThrow(()=>BM.resolve(saved,limited));
  grid=new Element('section');await BM.renderLayout(record([saved]),grid,limited);
  assert.equal(grid.children[0].dataset.state,'needs-access');assert.match(grid.textContent,/Needs manage on shop/);assert.match(grid.textContent,/sudo boxmunge-server plugin access add dashboard --project shop --level manage/);
  assert.equal(grid.querySelector('button'),null);assert.equal(calls,0);
 }
 grid=new Element('section');await BM.renderLayout(record([saved]),grid,ctx);
 assert.equal(grid.children[0].dataset.state,undefined);assert.ok(grid.querySelector('button'));
 assert.equal(saved.params.project,'@scope');
 grid=new Element('section');await BM.renderLayout(record([{...panel('table'),format:'bytes'}]),grid,ctx);assert.equal(grid.children[0].dataset.state,'broken');assert.match(grid.textContent,/does not support format/);
 const overview=JSON.parse(fs.readFileSync('plugins/dashboard-starter/layouts/overview.json'));let apps=[];context.appPanels=async name=>{apps.push(name);};grid=new Element('section');await BM.renderLayout({document:overview},grid,ctx);assert.equal(grid.children.length,overview.panels.length);assert.equal(grid.all().filter(node=>node.dataset.state==='broken').length,0);assert.deepEqual(apps,['shop']);assert.ok(grid.all().some(node=>node.textContent==='shop'&&node.dataset.protected!==undefined));
 grid=new Element('section');await BM.renderLayout({override:true,error:'Invalid override: fix overview.json'},grid,ctx);assert.equal(grid.children[0].dataset.state,'broken');assert.match(grid.textContent,/layout file is damaged.*Revert/);
 let release;context.fetch=()=>new Promise(resolve=>{release=()=>resolve({ok:true,json:async()=>({ok:true,data:{health:'new result'}}), text: async () => JSON.stringify(({ok:true,data:{health:'new result'}}))});});
 grid=new Element('section');const previous=new Element('p');previous.textContent='previous complete panel';grid.append(previous);const pending=BM.renderLayout(record([panel('table',{box:'project.get',project:'shop'})]),grid,ctx);assert.equal(grid.children[0].dataset.state,'loading');assert.equal(grid.inert,false);release();await pending;assert.equal(grid.inert,false);assert.match(grid.textContent,/new result/);assert.equal(grid.textContent.includes('previous complete panel'),false);
 let current=true;grid=new Element('section');grid.append(previous);const stale=BM.renderLayout(record([panel('table',{box:'project.get',project:'shop'})]),grid,{...ctx,current:()=>current});current=false;release();await stale;assert.equal(grid.children[0].dataset.state,'loading');
 const positions=[[3,2],[4,0],[0,0],[4,0]];
 const specs=positions.map(([x,y],i)=>({...panel('action'),id:'order'+i,title:'Action '+i,source:undefined,action:'project.pause',params:{project:'shop'},at:{x,y,w:1,h:1}}));
 const unchanged=JSON.stringify(specs);grid=new Element('section');await BM.renderLayout(record(specs),grid,ctx);
 assert.deepEqual(grid.children.map(item=>item.querySelector('h3').textContent),['Action 2','Action 1','Action 3','Action 0']);
 assert.deepEqual(grid.all().filter(item=>item.tagName==='BUTTON').map(item=>item.textContent),[2,1,3,0].map(i=>'Action '+i+'session'));
 assert.equal(JSON.stringify(specs),unchanged);assert.equal(grid.children[0].style.gridColumn,'1 / span 1');
 const css=fs.readFileSync('plugins/dashboard-starter/style.css','utf8');assert.match(css,/@container bm \(max-width: 720px\)/);assert.match(css,/grid-row:auto!important/);
 // A failed read is a retryable error, not a broken layout; the retry re-renders.
 let retried=0;context.fetch=async()=>({ok:false,status:503,json:async()=>({ok:false,error:{message:'apid is restarting. Retry in a moment.'}}), text: async () => JSON.stringify(({ok:false,error:{message:'apid is restarting. Retry in a moment.'}}))});
 grid=new Element('section');await BM.renderLayout(record([panel('table',{box:'project.get',project:'shop'})]),grid,{...ctx,retry:()=>retried++});
 assert.equal(grid.children[0].dataset.state,'error');assert.match(grid.textContent,/apid is restarting/);
 grid.querySelector('button').listeners.get('click')();assert.equal(retried,1);
 assert.match(grid.children[0].querySelector('.bm-panel__src').textContent,/project.get · shop/);
 // The gate answers an expired session with plain text: expiry is announced, never a parse error.
 context.fetch=async()=>({ok:false,status:401,text:async()=>'Signed out. Open the dashboard to sign in again.'});
 grid=new Element('section');await BM.renderLayout(record([panel('table',{box:'project.get',project:'shop'})]),grid,ctx);
 assert.deepEqual(events,['boxmunge-session-expired']);assert.match(grid.textContent,/Session expired/);assert.doesNotMatch(grid.textContent,/Unexpected token/);
 // Other non-JSON error bodies show their status and text.
 context.fetch=async()=>({ok:false,status:500,text:async()=>'upstream exploded'});
 grid=new Element('section');await BM.renderLayout(record([panel('table',{box:'project.get',project:'shop'})]),grid,ctx);
 assert.match(grid.textContent,/HTTP 500: upstream exploded/);assert.deepEqual(events,['boxmunge-session-expired']);
 console.log('Starter layout renderer: 14 behavioral groups passed');
})().catch(error=>{console.error(error);process.exitCode=1;});
