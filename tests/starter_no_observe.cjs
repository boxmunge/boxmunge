/* SPDX-License-Identifier: Apache-2.0 */
'use strict';
// A project with no observe consent: the layout must not pre-read its app catalog and replace the panel, so the needs-manage card and the refusal both show.
const vm=require('node:vm'),fs=require('node:fs'),assert=require('node:assert/strict');
class Element{constructor(tag='div'){this.tagName=tag;this.dataset={};this.style={};this.children=[];this.className='';this._text='';}
 set textContent(v){this._text=String(v);this.children=[];}get textContent(){return this._text+this.children.map(c=>c.textContent).join('');}
 get childNodes(){return this.children;}append(...v){this.children.push(...v);}prepend(...v){this.children.unshift(...v);}replaceChildren(...v){this._text='';this.children=[...v];}
 setAttribute(k,v){this[k]=v;}addEventListener(){}all(){return this.children.flatMap(c=>[c,...c.all()]);}
 querySelector(s){return this.all().find(c=>c.className?.split(' ').includes(s.slice(1)))||null;}}
const consent='Project webc does not allow plugin dashboard to observe. Add plugins: allow: {dashboard: observe}.';
const reply=(ok,data,message)=>{const text=JSON.stringify(ok?{ok,data}:{ok,error:{message}});return {ok:true,status:ok?200:403,json:async()=>JSON.parse(text),text:async()=>text};};
const fetch=async path=>path.startsWith('/api/ui')?reply(true,{fixture:false,auth_origin:'https://gate.example.com'})
 :path.startsWith('/api/catalog')?reply(true,{actions:[{name:'project.pause',project_tiers:{other:'manage'}}]})
 :path.startsWith('/api/app-catalog')?reply(false,null,consent):reply(true,{project:'webc'});
const context={document:{getElementById:()=>new Element(),createElement:t=>new Element(t)},location:{origin:'https://ui.example.com',pathname:'/',search:'',hash:''},URL,URLSearchParams,JSON,Promise,console,fetch,
 setTimeout:()=>1,clearTimeout(){},setInterval:()=>2,clearInterval(){},open(){},addEventListener(){},dispatchEvent(){}};
context.window=context;vm.createContext(context);
for(const name of ['layout.js','controls.js',...fs.readdirSync('plugins/dashboard-starter/panels').map(n=>'panels/'+n)])vm.runInContext(fs.readFileSync('plugins/dashboard-starter/'+name,'utf8'),context);
const record={id:'project-ops',document:JSON.parse(fs.readFileSync('plugins/dashboard-starter/layouts/project-ops.json'))};
(async()=>{
 const grid=new Element();
 await context.BM.renderLayout(record,grid,{snapshot:{},catalog:{actions:[]},project:'webc',projects:[{project:'webc'}],events:[],current:()=>true});
 const text=grid.textContent;
 assert.match(text,/Platform actions .*needs manage on webc/i,'needs-manage card must render');
 assert.ok(grid.all().some(n=>n.tagName==='pre'&&n.textContent==='sudo boxmunge-server plugin access add dashboard --project webc --level manage'),'manage command shown');
 assert.match(text,/does not allow plugin dashboard to observe/,'the observe refusal still shows');
 console.log('Starter no-observe: needs-manage card and observe refusal both render');
})().catch(e=>{console.error(e);process.exitCode=1;});
