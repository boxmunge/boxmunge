/* SPDX-License-Identifier: Apache-2.0 */
'use strict';
// Panel read errors hide server paths but leave ordinary slashes in words alone.
const assert = require('node:assert/strict'), fs = require('node:fs'), vm = require('node:vm');
const c = {console: {...console, error() {}}, Date, Intl, URLSearchParams, window: {}};
c.window = c; vm.createContext(c);
vm.runInContext(fs.readFileSync('plugins/dashboard-starter/layout.js', 'utf8'), c, {filename: 'layout.js'});
const text = message => c.BM.readError(new Error(message));
assert.match(text('needs read/write access'), /read\/write/);
assert.match(text('allowed and/or denied'), /and\/or/);
assert.doesNotMatch(text('failed at /srv/app/data.json now'), /srv/);
assert.match(text('failed at /srv/app/data.json now'), /\[path\]/);
assert.doesNotMatch(text('opened C:\\Users\\box\\file.txt'), /Users/);
assert.doesNotMatch(text('/etc/passwd unreadable'), /etc/);
console.log('read error text passed');
