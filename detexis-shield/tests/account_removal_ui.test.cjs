const {test} = require('node:test');
const assert = require('node:assert/strict');
const {readFileSync} = require('node:fs');
const {runInNewContext} = require('node:vm');
const {join} = require('node:path');

async function runDeletion(failure, pendingRefresh = false) {
  let rejectSites;
  const sitesPromise = pendingRefresh ? new Promise((resolve, reject) => {rejectSites = reject;}) : null;
  const nodes = new Map(), fields = [{disabled:false}, {disabled:true}], calls = [];
  let focused;
  const get = id => {
    if (!nodes.has(id)) nodes.set(id, {hidden:false, textContent:'private fixture', handlers:{},
      addEventListener(name, handler) {this.handlers[name] = handler;},
      querySelectorAll:()=>fields, querySelector:selector=>get(id + ' ' + selector),
      focus(){focused = this;},
      reset(){this.resetCalled = true;}, replaceChildren(){this.cleared = true;},
      classList:{remove(){}}});
    return nodes.get(id);
  };
  const context = {
    document:{getElementById:get, querySelector:get}, location:{protocol:'https:'},
    FormData: class {
      constructor() {assert.equal(fields[0].disabled, false, 'read credentials before disabling inputs');}
      *[Symbol.iterator]() {yield ['password','synthetic-current-password']; yield ['confirmation','DELETE'];}
    },
    window:{addEventListener(){}, shieldApi:async (path, body)=>{
      if (path === 'session') throw Object.assign(new Error('signed out'), {status:401});
      if (path === 'sites') return sitesPromise;
      calls.push({path, body});
      if (failure) throw new Error('Password is incorrect');
      return {};
    }},
  };
  runInNewContext(readFileSync(join(__dirname, '../backend/app/static/account.js'), 'utf8'), context);
  await Promise.resolve(); await Promise.resolve();
  const refresh = pendingRefresh ? runInNewContext('refreshSites()', context) : null;
  await get('delete-account-form').handlers.submit({preventDefault(){}, target:get('delete-account-form')});
  if (pendingRefresh) {rejectSites(new Error('Obsolete request failure')); await refresh;}
  return {get, fields, calls, focused};
}

test('a late website refresh cannot restore status after confirmed account removal', async () => {
  const {get} = await runDeletion(false, true);
  assert.equal(get('sites-status').textContent, '');
  assert.equal(get('workspace').hidden, true);
});

test('confirmed removal clears secrets and workspace only after server success', async () => {
  const {get, fields, calls, focused} = await runDeletion(false);
  assert.equal(calls.length, 1); assert.equal(calls[0].path, 'account/delete');
  assert.equal(calls[0].body.password, 'synthetic-current-password');
  assert.equal(calls[0].body.confirmation, 'DELETE');
  assert.equal(get('workspace').hidden, true); assert.equal(get('auth').hidden, false);
  for (const id of ['recovery-value','owner-email']) assert.equal(get(id).textContent, '');
  assert.equal(get('installation-list').cleared, true);
  assert.equal(get('sites').cleared, true);
  assert.equal(get('issued-keys-list').cleared, true);
  assert.equal(get('issued-keys-status').textContent, '');
  assert.equal(get('issued-keys').hidden, true);
  for (const id of ['auth-form','site-form','recovery-form','password-form','recover-form']) assert.equal(get(id).resetCalled, true);
  assert.equal(get('delete-account-form').resetCalled, true);
  assert.equal(focused, get('.account-shell > h1'));
  assert.deepEqual(fields.map(x=>x.disabled), [false,true]);
});

test('rejected removal preserves workspace and explains password error', async () => {
  const {get, fields, focused} = await runDeletion(true);
  assert.equal(get('workspace').hidden, false);
  assert.notEqual(get('installation-list').cleared, true);
  assert.notEqual(get('issued-keys-list').cleared, true);
  assert.equal(get('delete-status').textContent, 'Password is incorrect');
  assert.equal(get('delete-account-form').resetCalled, true);
  assert.equal(focused, get('delete-account-form [name=password]'));
  assert.deepEqual(fields.map(x=>x.disabled), [false,true]);
});
