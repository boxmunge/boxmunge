/* SPDX-License-Identifier: Apache-2.0 */
'use strict';
// The Views menu, route and view page logic (views.js, core.js router) under node:vm, without a DOM.
const assert = require('node:assert/strict'), fs = require('node:fs'), vm = require('node:vm');
const same = (actual, expected, message) => assert.deepEqual(JSON.parse(JSON.stringify(actual)), expected, message);
const noop = () => {};
const c = {console, Intl, Date, URLSearchParams, setTimeout, clearTimeout, performance, location: {hash: ''}, addEventListener: noop,
  document: {addEventListener: noop, documentElement: {dataset: {}}}, localStorage: {getItem: () => null, setItem: noop}};
c.window = c; vm.createContext(c);
vm.runInContext(fs.readFileSync('plugins/dashboard-starter/core.js', 'utf8'), c, {filename: 'core.js'});
const BM = c.BM;
BM.store = {projects: () => []};
vm.runInContext(fs.readFileSync('plugins/dashboard-starter/views.js', 'utf8'), c, {filename: 'views.js'});
const V = BM.views.logic;

// router: #/v/<id>, overlays on top of a view, and closing an overlay returns to the view
same(BM.router.parse('#/v/office-board'), {project: null, view: 'office-board', overlay: null, arg: null});
same(BM.router.parse('#/v/office-board/settings'), {project: null, view: 'office-board', overlay: 'settings', arg: null});
same(BM.router.parse('#/customise/office-board'), {project: null, view: null, overlay: 'customise', arg: 'office-board'});
same(BM.router.parse('#/v/Bad Id'), {project: null, view: null, overlay: null, arg: null});
same(BM.router.parse('#/p/shop'), {project: 'shop', view: null, overlay: null, arg: null});
assert.equal(BM.router.href(null, null, null, 'office-board'), '#/v/office-board');
assert.equal(BM.router.href(null, 'settings', null, 'office-board'), '#/v/office-board/settings');
assert.equal(BM.router.href('shop', 'job', 'j1'), '#/p/shop/job/j1');
assert.equal(BM.router.href(null, 'customise', 'a'), '#/customise/a');

// the renderer file list: the donut and every panel the editor offers load with it, style and renderer first
assert.deepEqual([...BM.panelFiles.slice(0, 2)], ['/style.css', '/layout.js']);
assert.ok(BM.panelFiles.includes('/panels/donut.js') && BM.panelFiles.includes('/panels/chart.js'));

// which records are views and templates; unreadable ones are in neither
const rec = (id, title, kind, extra = {}) => ({id, kind, document: {title, ...extra}, error: null});
const records = [rec('zoo', 'Zoo', 'view'), rec('alpha', 'alpha', 'view'), rec('overview', 'Overview', 'template'),
  rec('project-ops', 'Project operations', 'template', {scope: 'project'}), {id: 'broken', kind: 'view', document: null, error: 'Unreadable'}];
same(V.viewsOf(records).map(r => r.id), ['alpha', 'zoo']);
same(V.templatesOf(records).map(r => r.id), ['overview', 'project-ops']);

// ids for new views: slug of the title, numbered when taken, never starting with a digit
assert.equal(V.newId('Office board', records), 'office-board');
assert.equal(V.newId('Zoo', records), 'zoo-2');
assert.equal(V.newId('  42 ships!! ', records), 'ships');
assert.equal(V.newId('日本語', records), 'view');
assert.match(V.newId('x'.repeat(100), records), /^x{56}$/);

// screens on a view
assert.equal(V.screensOn([{layout: 'zoo'}, {layout: 'zoo'}, {layout: 'alpha'}], 'zoo'), 2);
assert.equal(V.T.screens(0), 'Not on any screen'); assert.equal(V.T.screens(1), 'On 1 screen'); assert.equal(V.T.screens(3), 'On 3 screens');

// the menu: Overview, Projects…, views, New view; titles escaped; current marked; projects hidden until opened
let html = V.menuMarkup(V.viewsOf(records), ['shop', 'blog'], {project: null, view: 'zoo', overlay: null});
assert.ok(html.indexOf('Overview') < html.indexOf('Projects…') && html.indexOf('Projects…') < html.indexOf('>alpha<') && html.indexOf('>Zoo<') < html.indexOf('New view'));
assert.match(html, /data-href="#\/v\/zoo" aria-current="page"/);
assert.doesNotMatch(html, /data-href="#\/" aria-current/);
assert.match(html, /class="vw-projects"[^>]* hidden>/);
assert.match(V.menuMarkup([], ['shop'], {project: null, view: null, overlay: null}, true), /class="vw-projects" role="group" aria-label="Projects">/);
assert.match(V.menuMarkup([], [], {project: null, view: null, overlay: null}), /Views you make show up here/);
assert.match(V.menuMarkup([], [], {project: null, view: null, overlay: null}, false, 'The box is busy.'), /c-danger">The box is busy\./);
html = V.menuMarkup([rec('x', '<img src=x onerror=1>', 'view')], [], {project: null, view: null, overlay: null});
assert.doesNotMatch(html, /<img/);
assert.match(V.menuMarkup([], [], {project: null, view: null, overlay: null}), /data-href="#\/" aria-current="page"/);
console.log('starter_views ok');
