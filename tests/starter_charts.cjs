/* SPDX-License-Identifier: Apache-2.0 */
'use strict';
const assert=require('node:assert/strict'),fs=require('node:fs'),vm=require('node:vm');
class Element {
  constructor(tag,namespaceURI){this.tagName=tag.toUpperCase();this.namespaceURI=namespaceURI;this.children=[];this.dataset={};this.style={};this.attributes={};this._text='';}
  set innerHTML(value){throw Error('Use DOM APIs');}
  set textContent(value){this._text=String(value);this.children=[];}get textContent(){return this._text+this.children.map(child=>child.textContent).join('');}
  get childNodes(){return this.children;}append(...values){this.children.push(...values);}replaceChildren(...values){this.children=[];this._text='';this.append(...values);}
  setAttribute(key,value){this.attributes[key]=String(value);}addEventListener(){}
  querySelector(selector){return this.all().find(child=>selector[0]==='.'?child.className?.split(' ').includes(selector.slice(1)):child.tagName===selector.toUpperCase()) || null;}
  all(){return this.children.flatMap(child=>[child,...child.all()]);}
}
const sandbox={document:{createElement:tag=>new Element(tag),createElementNS:(ns,tag)=>new Element(tag,ns)},URLSearchParams,Intl,Date,console};sandbox.window=sandbox;
vm.createContext(sandbox);
for(const file of ['layout.js',...fs.readdirSync('plugins/dashboard-starter/panels').map(file=>'panels/'+file)])vm.runInContext(fs.readFileSync('plugins/dashboard-starter/'+file,'utf8'),sandbox);
async function render(type,data,options={}){
 sandbox.fetch=async()=>({ok:true,json:async()=>({ok:true,data}), text: async () => JSON.stringify(({ok:true,data}))});
 const grid=new Element('section');await sandbox.BM.renderLayout({document:{grid:{columns:12,density:'regular'},panels:[{id:'series',type,title:'Orders',at:{x:0,y:0,w:4,h:2},source:{box:'health.get'},...options}]}},grid,{projects:[],snapshot:{health:data}});return grid;
}
(async()=>{
 assert.ok(sandbox.BM.types.has('chart'));assert.ok(sandbox.BM.types.has('sparkline'));
 for(const type of ['chart','sparkline'])for(const kind of type==='chart'?['line','area','bar']:['line']){
  const grid=await render(type,{nested:{values:[2,8,4]}},{show:'nested.values',format:'number',...(type==='chart'?{kind,y:'zero'}:{})});
  assert.equal(grid.children[0].dataset.state,undefined,grid.textContent);
  const svg=grid.querySelector('svg');assert.equal(svg.namespaceURI,'http://www.w3.org/2000/svg');assert.equal(svg.attributes.role,'img');assert.match(svg.attributes['aria-label'],/Orders/);
  assert.match(grid.querySelector('desc').textContent,/Min: 2.*Max: 8.*Last: 4/);
  assert.equal(grid.all().filter(item=>item.attributes.class==='bar').length,kind==='bar'?3:0);
  assert.equal(grid.all().filter(item=>item.attributes.class==='area').length,kind==='area'?1:0);
  assert.equal(grid.all().filter(item=>item.attributes.class==='line').length,kind==='bar'?0:1);
  for(const item of grid.all()){assert.equal(item.attributes.fill,undefined);assert.equal(item.attributes.stroke,undefined);assert.equal(item.attributes.style,undefined);assert.equal(item.style.color,undefined);}
 }
 for(const type of ['chart','sparkline']){
  for(const data of [null,{},[1,'2'],[1,NaN],[Infinity],[-Infinity],[true],[{t:1,v:2},3],[{t:1,v:Infinity}],[{v:2}],[{t:null,v:2}],[{t:'invalid',v:2}]]){
   const grid=await render(type,data);assert.equal(grid.children[0].dataset.state,'broken',JSON.stringify(data));assert.equal(grid.querySelector('svg'),null);assert.match(grid.textContent,/Fix|Choose|Provide|Use/);
  }
  const empty=await render(type,[]);assert.equal(empty.children[0].dataset.state,undefined);assert.match(empty.textContent,/No data yet/);assert.equal(empty.querySelector('svg'),null);
  const large=await render(type,Array.from({length:1500},(_,i)=>i));
  assert.equal(large.children[0].dataset.state,undefined);assert.match(large.textContent,/Showing the newest 1000 points/);
  assert.match(large.querySelector('desc').textContent,/Min: 500.*Max: 1,499.*Last: 1,499/);
  if(type==='chart'){assert.match(large.querySelector('.bm-chart__x').textContent,/Point 501.*Point 1500/);}
  const single=await render(type,[{t:'2026-01-01',v:4}]);assert.equal(single.children[0].dataset.state,undefined);assert.ok(single.querySelector('circle'));
  for(const data of [Array(1000).fill(1),[0],[-3,-3],[Number.MAX_VALUE,-Number.MAX_VALUE],[{t:10,v:2},{t:20,v:8},{t:40,v:4}],[{t:'2026-01-01',v:1},{t:'2026-01-02',v:3}]]){
   const grid=await render(type,data);assert.equal(grid.children[0].dataset.state,undefined,grid.textContent);for(const item of grid.all())for(const value of Object.values(item.attributes))assert.doesNotMatch(value,/NaN|Infinity/);
  }
  for(const format of ['number','bytes','duration','percent','time','text']){const grid=await render(type,[1024,2048],{format});assert.equal(grid.children[0].dataset.state,undefined);}
  const grid=await render(type,[2,4],{format:'percent'});assert.match(grid.querySelector('desc').textContent,/Min: 2%.*Max: 4%.*Last: 4%/);
  assert.equal((await render(type,[1],{format:'invalid'})).children[0].dataset.state,'broken');
 }
 for(const options of [{kind:'pie'},{y:'invalid'},{kind:null},{y:null}])assert.equal((await render('chart',[1,2],options)).children[0].dataset.state,'broken');
 for(const options of [{kind:'bar'},{y:'zero'}])assert.equal((await render('sparkline',[1,2],options)).children[0].dataset.state,'broken');
 const auto=await render('chart',[2,8],{y:'auto'}),zero=await render('chart',[2,8],{y:'zero'});
 assert.notEqual(auto.querySelector('path').attributes.d,zero.querySelector('path').attributes.d);
 for(const value of [5,-5]){
  const grid=await render('chart',[value,value],{kind:'bar',y:'auto'});
  assert.ok(Number(grid.querySelector('rect').attributes.height)>0,'Constant nonzero bars remain visible');
 }
 // Owner pages load panels only in customise mode; status screens load them from wall.html.
 const customise=fs.readFileSync('plugins/dashboard-starter/customise.js','utf8'),wall=fs.readFileSync('plugins/dashboard-starter/wall.html','utf8');
 for(const type of ['chart','sparkline']){assert.ok(customise.includes("'"+type+"'")||customise.includes('"'+type+'"'));assert.ok(wall.includes('/wall/panels/'+type+'.js'));}
 console.log('Starter charts: structure, validation, limits, formatting, geometry, accessibility and assets passed');
})().catch(error=>{console.error(error);process.exitCode=1;});
