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
 const sensitive=BM.resolve(panel('table',{box:'security.project',project:'shop'}),ctx).panel.accessRequired;
 assert.match(sensitive.title,/Vulnerabilities for shop need a passkey/);assert.equal(sensitive.command,undefined);assert.doesNotMatch(sensitive.line,/SSH|security shop/);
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
 grid=new Element('section');await BM.renderLayout(record([original]),grid,ctx);assert.equal(grid.children[0].dataset.state,undefined);const button=grid.querySelector('button');assert.equal(button.dataset.risk,'session');assert.ok(button.dataset.protected!==undefined);assert.equal(grid.querySelector('pre'),null,'action parameters stay in the layout, not on the page');assert.doesNotMatch(grid.textContent,/[{}"]/);
 // A previously saved platform panel keeps its shape and loads after migration.
 const saved=JSON.parse(JSON.stringify(original));
 for(const entry of [undefined,{name:'project.pause',project_tiers:{shop:'operate'}},{name:'project.pause',project_tiers:{other:'manage'},effective_tier:'manage'}]) {
  const limited={...ctx,catalog:{actions:entry?[entry]:[]}};
  assert.doesNotThrow(()=>BM.resolve(saved,limited));
  grid=new Element('section');await BM.renderLayout(record([saved]),grid,limited);
  assert.equal(grid.children[0].dataset.state,'needs-access');assert.match(grid.textContent,/No change access to shop/);assert.match(grid.textContent,/Settings, under Access/);
  assert.doesNotMatch(grid.textContent,/plugins:|manifest/,'the grant command lives only in Settings > Access > Fix');assert.equal(grid.querySelector('pre'),null);
  assert.equal(grid.querySelector('button'),null);assert.equal(calls,0);
 }
 grid=new Element('section');await BM.renderLayout(record([saved]),grid,ctx);
 assert.equal(grid.children[0].dataset.state,undefined);assert.ok(grid.querySelector('button'));
 assert.equal(saved.params.project,'@scope');
 grid=new Element('section');await BM.renderLayout(record([{...panel('table'),format:'bytes'}]),grid,ctx);assert.equal(grid.children[0].dataset.state,'broken');assert.match(grid.textContent,/does not support format/);
 const overview=JSON.parse(fs.readFileSync('plugins/dashboard-starter/layouts/overview.json'));let apps=[];context.appPanels=async name=>{apps.push(name);};grid=new Element('section');await BM.renderLayout({document:overview},grid,ctx);assert.equal(grid.children.length,overview.panels.length);assert.equal(grid.all().filter(node=>node.dataset.state==='broken').length,0);assert.deepEqual(apps,['shop']);assert.ok(grid.all().some(node=>node.textContent==='shop'&&node.dataset.protected!==undefined));
 grid=new Element('section');await BM.renderLayout({override:true,error:'Invalid override: fix overview.json'},grid,ctx);assert.equal(grid.children[0].dataset.state,'broken');assert.match(grid.textContent,/layout file is damaged.*Revert/);
 let release;context.fetch=()=>new Promise(resolve=>{release=()=>resolve({ok:true,json:async()=>({ok:true,data:{health:{status:'new_result'}}}), text: async () => JSON.stringify(({ok:true,data:{health:{status:'new_result'}}}))});});
 grid=new Element('section');const previous=new Element('p');previous.textContent='previous complete panel';grid.append(previous);const pending=BM.renderLayout(record([panel('table',{box:'project.get',project:'shop'})]),grid,ctx);assert.equal(grid.children[0].dataset.state,'loading');assert.equal(grid.inert,false);release();await pending;assert.equal(grid.inert,false);assert.match(grid.textContent,/New result/);assert.equal(grid.textContent.includes('previous complete panel'),false);
 let current=true;grid=new Element('section');grid.append(previous);const stale=BM.renderLayout(record([panel('table',{box:'project.get',project:'shop'})]),grid,{...ctx,current:()=>current});current=false;release();await stale;assert.equal(grid.children[0].dataset.state,'loading');
 const positions=[[3,2],[4,0],[0,0],[4,0]];
 const specs=positions.map(([x,y],i)=>({...panel('action'),id:'order'+i,title:'Action '+i,source:undefined,action:'project.pause',params:{project:'shop'},at:{x,y,w:1,h:1}}));
 const unchanged=JSON.stringify(specs);grid=new Element('section');await BM.renderLayout(record(specs),grid,ctx);
 assert.deepEqual(grid.children.map(item=>item.querySelector('h3').textContent),['Action 2','Action 1','Action 3','Action 0']);
 assert.deepEqual(grid.all().filter(item=>item.tagName==='BUTTON').map(item=>item.textContent),[2,1,3,0].map(i=>'Action '+i));
 assert.equal(JSON.stringify(specs),unchanged);assert.equal(grid.children[0].style.gridColumn,'1 / span 1');
 const css=fs.readFileSync('plugins/dashboard-starter/style.css','utf8');assert.match(css,/@container bm \(max-width: 720px\)/);assert.match(css,/grid-row:auto!important/);
 // A failed read is a retryable error, not a broken layout; the retry re-renders.
 let retried=0;context.fetch=async()=>({ok:false,status:503,json:async()=>({ok:false,error:{message:'apid is restarting. Retry in a moment.'}}), text: async () => JSON.stringify(({ok:false,error:{message:'apid is restarting. Retry in a moment.'}}))});
 grid=new Element('section');await BM.renderLayout(record([panel('table',{box:'project.get',project:'shop'})]),grid,{...ctx,retry:()=>retried++});
 assert.equal(grid.children[0].dataset.state,'error');assert.match(grid.textContent,/apid is restarting/);
 grid.querySelector('button').listeners.get('click')();assert.equal(retried,1);
 assert.equal(grid.children[0].querySelector('.bm-panel__src').textContent,'Project, shop','source labels are words, not API names');
 // The gate answers an expired session with plain text: expiry is announced, never a parse error.
 context.fetch=async()=>({ok:false,status:401,text:async()=>'Signed out. Open the dashboard to sign in again.'});
 grid=new Element('section');await BM.renderLayout(record([panel('table',{box:'project.get',project:'shop'})]),grid,ctx);
 assert.deepEqual(events,['boxmunge-session-expired']);assert.match(grid.textContent,/Session expired/);assert.doesNotMatch(grid.textContent,/Unexpected token/);
 // Other non-JSON error bodies show their status and text.
 context.fetch=async()=>({ok:false,status:500,text:async()=>'upstream exploded'});
 grid=new Element('section');await BM.renderLayout(record([panel('table',{box:'project.get',project:'shop'})]),grid,ctx);
 assert.match(grid.textContent,/HTTP 500: upstream exploded/);assert.deepEqual(events,['boxmunge-session-expired']);
 // No panel prints JSON, raw enums or check ids: nested values become words, enums pass the word map.
 const opts={node:BM.node,protectedText:BM.protectedText,catalog:{actions:[]},openJob(){},openProject(){},openIssue(){}};
 const out=(type,data,extra={},more={})=>{const body=new Element('div');BM.types.get(type).render(body,data,{...panel(type),...extra},{...opts,...more});return body;};
 const nested=out('table',[{name:'a',config:{port:8080,tls:true,hosts:['x','y']},tags:['p','q','r'],state:'failing',when:null}]);
 assert.doesNotMatch(nested.textContent,/[{}[\]"]/);assert.match(nested.textContent,/Port: 8080, Tls: Yes, Hosts: 2 items/);assert.match(nested.textContent,/3 items/);assert.match(nested.textContent,/Not responding/);
 assert.equal(nested.all().filter(n=>n.tagName==='PRE'||n.tagName==='DETAILS').length,0);
 // More than 15 rows sit in their own scroll box (sticky header in style.css); 15 or fewer do not.
 const rowsOf=n=>Array.from({length:n},(_,i)=>({name:'r'+i}));
 assert.equal(out('table',rowsOf(15)).querySelector('.bm-tablewrap--tall'),null);assert.ok(out('table',rowsOf(16)).querySelector('.bm-tablewrap--tall'));
 const proj=out('table',{project:'shop',lifecycle:'deployed',health:{status:'failing',failure_reason:'Port 80 refused'},deploy:{current_ref:'v1.2',deployed_at:'2026-01-01T00:00:00Z'},staging:{active:false},quarantine:null},{source:{box:'project.get',project:'shop'}});
 assert.doesNotMatch(proj.textContent,/[{}"]|lifecycle|Lifecycle/);assert.match(proj.textContent,/Not responding/);assert.match(proj.textContent,/Port 80 refused/);assert.equal(proj.all().filter(n=>n.tagName==='PRE').length,0);
 const feed=out('feed',null,{},{events:[{project:'shop',stream_event:'app.shop.changed',payload:{orders:3,nested:{a:1}}},{project:'shop',payload:{message:'Order 7 paid'}}]});
 assert.doesNotMatch(feed.textContent,/[{}"]|app\.shop/);assert.match(feed.textContent,/Changed/);assert.match(feed.textContent,/Order 7 paid/);assert.equal(feed.all().filter(n=>n.tagName==='PRE'||n.tagName==='DETAILS').length,0);
 const jobs=out('timeline',{jobs:[{id:'j1',project:'wiki',action:'project.backup',state:'failed',error:{code:'pg_refused',detail:{x:1}}},{id:'j2',project:'shop',action:'project.deploy',state:'succeeded',error:{message:'ok'}}]});
 assert.doesNotMatch(jobs.textContent,/[{}"]|project\.backup|succeeded|j1/);assert.match(jobs.textContent,/Back up wiki/);assert.match(jobs.textContent,/Pg refused/);assert.match(jobs.textContent,/Done/);
 const checks=out('health-strip',{checks:[{name:'age-key',status:'warn',detail:'Key file is readable by others'},{name:'config-drift',status:'ok'}]});
 assert.doesNotMatch(checks.textContent,/age-key|config-drift|\bwarn\b/);assert.match(checks.textContent,/Backup key/);assert.match(checks.textContent,/Warning/);assert.match(checks.textContent,/Config matches/);
 assert.equal(checks.all().filter(n=>n.className?.includes('bm-mono')).length,0,'status words are not monospace');
 const tiles=out('status-grid',{projects:[{project:'shop',status:'pre_registered',supply_chain:{untrusted:2}},{project:'billing',status:'quarantined',quarantine:{cve_id:'CVE-1',explanation:'A flaw.'}}]});
 assert.doesNotMatch(tiles.textContent,/pre_registered|quarantined|untrusted|CVE/);assert.match(tiles.textContent,/Not deployed yet/);assert.match(tiles.textContent,/2 unverified/);assert.match(tiles.textContent,/Offline/);
 const fresh0=new Date(Date.now()-20000).toISOString(),old0=new Date(Date.now()-3600e3).toISOString();
 const settling=out('status-grid',{projects:[{project:'live',status:'unknown',deployed_at:fresh0},{project:'idle',status:'unknown',deployed_at:old0}]});
 const badges=settling.all().filter(n=>n.className==='bm-badge');
 assert.deepEqual(badges.map(b=>b.textContent),['Checking…','Unknown']);assert.match(badges[0].title,/next health check/);assert.equal(badges[0].dataset.status,'info');
 // A status screen whose clock is behind the box's: up to 60 s "in the future" still counts, further does not.
 const ahead=s=>new Date(Date.now()+s*1000).toISOString();
 const skewed=out('status-grid',{projects:[{project:'a',status:'unknown',deployed_at:ahead(30)},{project:'b',status:'unknown',deployed_at:ahead(90)},{project:'c',status:'unknown'}]});
 assert.deepEqual(skewed.all().filter(n=>n.className==='bm-badge').map(b=>b.textContent),['Checking…','Unknown','Unknown']);
 // The checks grid fails closed like the verdict: a missing or new status needs attention, never passes.
 const odd=out('health-strip',{checks:[{name:'docker',status:'ok'},{name:'gate',status:'skip'},{name:'caddy'},{name:'disk',status:'mystery'}]});
 assert.match(odd.textContent,/2 of 4 need attention/);
 // A status screen's fixed reason shows in place of "No detail given." (VM gate: alerts read "Background jobs / No detail given").
 const screen=out('health-strip',{checks:[{name:'Alerts',status:'warn',reason:'Alerts cannot be sent yet.'}]});
 assert.deepEqual(screen.all().filter(n=>n.className==='bm-check__detail').map(n=>n.textContent),['Alerts cannot be sent yet.']);
 const unnamed=out('status-grid',{projects:[{status:'ok'}]});assert.doesNotMatch(unnamed.textContent,/undefined/);assert.equal(unnamed.all().filter(n=>String(n.title||'').includes('undefined')).length,0);assert.equal(unnamed.querySelector('button').title,undefined);
 const titled=tiles.all().filter(n=>n.title);assert.ok(titled.some(n=>n.title==='Open shop'));assert.ok(titled.every(n=>!/undefined/.test(n.title)));
 for(const file of fs.readdirSync('plugins/dashboard-starter/panels'))assert.doesNotMatch(fs.readFileSync('plugins/dashboard-starter/panels/'+file,'utf8'),/JSON\.stringify\([^)]*null, ?2|"pre"|text-overflow|over SSH|boxmunge (job|backup|doctor)/,file);
 const ops=JSON.parse(fs.readFileSync('plugins/dashboard-starter/layouts/project-ops.json'));assert.equal(ops.panels.some(p=>p.type==='feed'),false,'the live events feed is gone from project operations');
 // The owner dashboard's plain words (strings.js) drop a detail that is all command or sudo; a passing check then
 // shows no detail, never failure text ("Platform files: Passing" once read "Something went wrong.").
 BM.fmt={humanise:human=>String(human)};vm.runInContext(fs.readFileSync('plugins/dashboard-starter/strings.js','utf8'),context);
 const owner=out('health-strip',{checks:[{name:'platform-files',status:'ok',detail:"bin/, env-a, env-b and deploy's sudo rule are root's alone"},
  {name:'crowdsec-sshd',status:'ok',detail:''},{name:'audit-log',status:'error',detail:'Run sudo boxmunge-server fix.'}]});
 assert.doesNotMatch(owner.textContent,/Something went wrong|sudo/);
 const details=owner.all().filter(n=>n.className==='bm-check__detail').map(n=>n.textContent);
 assert.deepEqual(details,['Needs a look: the health report has the details.'],'only the failing check says its detail is elsewhere');
 const bare=out('health-strip',{checks:[{name:'disk',status:'warn',detail:''}]});
 assert.deepEqual(bare.all().filter(n=>n.className==='bm-check__detail').map(n=>n.textContent),['No detail given.']);
 // A reason that exists is shown as whole sentences, never with its command cut out (VM gate, 0.13.5).
 const gate=out('health-strip',{checks:[{name:'crowdsec',status:'warn',detail:'CrowdSec not active (last result: exit-code), so nothing detects attacks; `sudo journalctl -u crowdsec` says why'},
  {name:'alerts',status:'warn',detail:'Pushover is not configured (pushover.user_key, pushover.app_token missing), so nothing on this box can alert you'}]});
 assert.deepEqual(gate.all().filter(n=>n.className==='bm-check__detail').map(n=>n.textContent),
  ['The shield is not running, so nothing detects attacks.',"Alerts aren't set up yet: set them up in Settings."]);
 assert.equal(BM.panelWords.say('Run sudo boxmunge-server fix.'),'');assert.equal(BM.panelWords.reason('Run sudo boxmunge-server fix.'),'It failed.');
 console.log('Starter layout renderer: 16 behavioral groups passed, panels print no JSON');
})().catch(error=>{console.error(error);process.exitCode=1;});
