/* SPDX-License-Identifier: Apache-2.0 */
'use strict';
const vm=require('node:vm'),fs=require('node:fs'),assert=require('node:assert/strict');
class Element{constructor(tag='div'){this.tagName=tag.toUpperCase();this.dataset={};this.style={};this.children=[];this.listeners=new Map();this.value='';this._text='';}set textContent(v){this._text=String(v);this.children=[];}get textContent(){return this._text+this.children.map(c=>c.textContent).join('');}get childNodes(){return this.children;}append(...values){for(const child of values)child.parentNode=this;this.children.push(...values);}replaceChildren(...values){this._text='';this.children=[];this.append(...values);}setAttribute(k,v){this[k]=v;}addEventListener(k,v){this.listeners.set(k,v);}replaceWith(next){const p=this.parentNode;p.children[p.children.indexOf(this)]=next;next.parentNode=p;}getAttribute(k){return this[k];}querySelectorAll(){return [];}contains(){return false;}all(){return this.children.flatMap(c=>[c,...c.all()]);}querySelector(s){return this.all().find(c=>s[0]==='.'?c.className?.split(' ').includes(s.slice(1)):c.tagName===s.toUpperCase());}}
const nodes=new Map(),get=id=>{if(!nodes.has(id))nodes.set(id,new Element());return nodes.get(id);};
const layouts=['overview','project-ops'].map(id=>({id,override:false,document:JSON.parse(fs.readFileSync(`plugins/dashboard-starter/layouts/${id}.json`))}));
const catalog={actions:[{name:'project.get',project_tiers:{shop:'observe'}}]};
const streams=[];class Stream{static CLOSED=2;constructor(path){this.path=path;this.listeners=new Map();this.readyState=1;streams.push(this);}addEventListener(name,fn){this.listeners.set(name,fn);}close(){this.closed=true;}emit(name,data){this.listeners.get(name)?.({data:JSON.stringify({ok:true,data})});}}
const documentListeners=new Map(), windowListeners=new Map(), saved=new Map();
const location={hash:'',pathname:'/',search:''}, history={pushState(_a,_b,url){location.hash=url;},replaceState(_a,_b,url){location.hash=url;}};
const context={location,history,localStorage:{getItem:k=>saved.get(k),setItem:(k,v)=>saved.set(k,v)},document:{getElementById:get,createElement:tag=>new Element(tag),addEventListener:(k,v)=>documentListeners.set(k,v),hidden:false},EventSource:Stream,URLSearchParams,Intl,Date,console,setTimeout,clearTimeout,CustomEvent:class{},fetch:async path=>({ok:true,json:async()=>({ok:true,data:path==='/api/layouts'?{layouts}:path==='/api/catalog'?catalog:path.startsWith('/api/security')?{findings:[]}:path.startsWith('/api/backups')?{snapshots:[]}:path.startsWith('/api/app-catalog')?{actions:[],data:[]}:{project:'shop'}}), text: async () => JSON.stringify(({ok:true,data:path==='/api/layouts'?{layouts}:path==='/api/catalog'?catalog:path.startsWith('/api/security')?{findings:[]}:path.startsWith('/api/backups')?{snapshots:[]}:path.startsWith('/api/app-catalog')?{actions:[],data:[]}:{project:'shop'}}))})};context.window=context;context.addEventListener=(k,v)=>windowListeners.set(k,v);context.appPanels=async()=>{};context.dispatchEvent=()=>{};
vm.createContext(context);for(const name of ['layout.js','ux.js',...fs.readdirSync('plugins/dashboard-starter/panels').map(n=>'panels/'+n),'app.js'])vm.runInContext(fs.readFileSync('plugins/dashboard-starter/'+name,'utf8'),context);
const flush=()=>new Promise(setImmediate);
(async()=>{
 await flush();const source=streams[0];
 source.emit('snapshot',{status:{projects:[{project:'shop',status:'failing'},{project:'outside',status:'ok'}]},health:{checks:[]},jobs:{jobs:[]}});await flush();
 get('project-tab').listeners.get('click')();await flush();
 assert.match(location.hash,/layout=project-ops/);assert.match(location.hash,/project=shop/);assert.equal(saved.get('bm.project'),'shop');
 const grid=get('layout-grid');grid.contains=()=>true;
 source.emit('snapshot',{status:{projects:[{project:'shop',status:'ok'}]},health:{checks:[]},jobs:{jobs:[]}});await flush();
 assert.match(get('updated').textContent,/Updates waiting/);assert.equal(get('connection-banner').hidden,false);
 grid.contains=()=>false;documentListeners.get('focusout')();await new Promise(resolve=>setTimeout(resolve,5));await flush();
 assert.equal(get('updated').textContent.includes('Updates waiting'),false);
 source.readyState=0;source.onerror();assert.equal(get('connection').dataset.conn,'reconnecting');assert.equal(get('connection-banner').hidden,false);
 location.hash='#layout=overview&project=shop';windowListeners.get('popstate')();await flush();assert.equal(get('layout-title').textContent,'Overview');
 location.hash='#layout=project-ops&project=outside';windowListeners.get('popstate')();await flush();assert.equal(get('project-picker').value,'shop');
 const html=fs.readFileSync('plugins/dashboard-starter/index.html','utf8');
 assert.ok(html.indexOf('id="connection"')<html.indexOf('id="layout-grid"'));assert.ok(!/id="layout-grid"[^>]*aria-live/.test(html));
 console.log('Starter navigation: scoped history, remembered project, deferred freshness, blur catch-up, disconnection and grant revalidation passed');
})().catch(error=>{console.error(error);process.exitCode=1;});
