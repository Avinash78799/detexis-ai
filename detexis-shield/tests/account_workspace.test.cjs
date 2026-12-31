const {test} = require('node:test');
const assert = require('node:assert/strict');
const {readFileSync} = require('node:fs');
const {runInNewContext} = require('node:vm');
const {join} = require('node:path');

function workspace({signedIn = true, sitesHandler, sessionHandler, passwordHandler} = {}) {
  const nodes = new Map(), calls = [], windowEvents = {};
  let failSites = true;
  const get = id => {
    if (!nodes.has(id)) nodes.set(id, {
      hidden: id === 'workspace', disabled:false, textContent:'', children:[], handlers:{},
      classList:{add(){},remove(){}}, addEventListener(name, fn){this.handlers[name] = fn;},
      querySelectorAll:()=>[], querySelector:()=>({focus(){}}), scrollIntoView(){},
      focus(){this.focused = true;},
      reset(){this.resetCalled = true;}, append(...items){this.children.push(...items);},
      replaceChildren(){this.children = [];},
    });
    return nodes.get(id);
  };
  runInNewContext(readFileSync(join(__dirname, '../backend/app/static/account.js'), 'utf8'), {
    document:{getElementById:get, querySelector:get, createElement:()=>({append(){}})},
    location:{protocol:'https:', search:'', origin:'https://localhost:8443'}, URLSearchParams, URL,
    FormData:class { *[Symbol.iterator](){yield ['password', 'synthetic-password'];} },
    window:{addEventListener(name, fn){windowEvents[name] = fn;}, shieldApi:async (path, body, csrf) => {
      calls.push(path);
      if (path === 'session' && !signedIn) throw Object.assign(new Error('signed out'), {status:401});
      if (path === 'session' && sessionHandler) return sessionHandler(csrf);
      if (path === 'password' && passwordHandler) return passwordHandler();
      if (path === 'sites') {
        if (sitesHandler) return sitesHandler();
        if (failSites) throw new Error('Service temporarily unavailable');
        return [];
      }
      return {csrf_token:'test-csrf', email:'fixture@example.invalid', recovery_code:'test-only-recovery'};
    }},
  });
  return {get, calls, windowEvents, succeed(){failSites = false;}};
}

// Let the session -> workspace -> sites -> catch promise chain settle.
const settled = () => new Promise(resolve => setImmediate(resolve));

test('website setup strips private URL components locally and rejects ambiguous hosts', async () => {
  const {get} = workspace();
  await settled();
  const change = get('site-form').handlers.change;
  for (const value of ['https://EXAMPLE.com/path?key=private#here', 'example.com/test', 'example.com.']) {
    const target = {name:'domain', value};
    change({target});
    assert.equal(target.value, 'example.com');
    assert.equal(get('site-feedback').textContent, 'Website selected · example.com');
  }
  for (const value of ['https://a:b@example.com', 'https://example.com:3000', '127.1', 'file:///etc', 'https:///example.com', 'example.com://other', 'https://a\\b.example.com']) {
    change({target:{name:'domain', value}});
    assert.match(get('site-feedback').textContent, /^Enter a hostname/);
  }
});
const deferred = () => {
  let resolve, reject;
  const promise = new Promise((yes, no) => {resolve = yes; reject = no;});
  return {promise, resolve, reject};
};

test('returning to an open workspace rechecks its bound session and clears a revoked recovery code', async () => {
  const checks = [];
  const pending = deferred();
  const app = workspace({sessionHandler: csrf => {
    checks.push(csrf);
    if (csrf) return pending.promise;
    return {csrf_token:'fixture-csrf', email:'fixture@example.test', recovery_code:'fixture-recovery'};
  }});
  await settled();
  assert.equal(app.get('recovery-value').textContent, 'fixture-recovery');
  app.windowEvents.pageshow({persisted:false});
  assert.deepEqual(checks, ['']);
  app.windowEvents.pageshow({persisted:true});
  await app.windowEvents.focus();
  assert.deepEqual(checks, ['', 'fixture-csrf']);
  pending.reject(Object.assign(new Error('Signed out'), {status:401, sessionInvalid:true}));
  await settled();
  assert.equal(app.get('recovery-value').textContent, '');
  assert.equal(app.get('workspace').hidden, true);
  assert.equal(app.get('auth').hidden, false);
});

test('a returning-tab probe cannot clear the new recovery code during a password change', async () => {
  const probe = deferred(), change = deferred();
  const app = workspace({
    sessionHandler: csrf => csrf ? probe.promise : {csrf_token:'old-csrf', email:'fixture@example.test'},
    passwordHandler: () => change.promise,
  });
  await settled();
  const checking = app.windowEvents.focus();
  const form = app.get('password-form');
  const changing = form.handlers.submit({preventDefault(){}, target:form});
  probe.reject(Object.assign(new Error('Old session ended'), {status:401, sessionInvalid:true}));
  await checking;
  assert.equal(app.get('workspace').hidden, false);
  change.resolve({csrf_token:'new-csrf', email:'fixture@example.test', recovery_code:'replacement-code'});
  await changing;
  assert.equal(app.get('recovery-value').textContent, 'replacement-code');
  assert.match(app.get('message').textContent, /Password changed/);
});

test('successful recovery explains code replacement even when site refresh fails', async () => {
  const app = workspace({signedIn:false});
  await settled();
  const form = app.get('recover-form');
  await form.handlers.submit({preventDefault(){},target:form});
  assert.equal(app.get('workspace').hidden, false);
  assert.equal(form.resetCalled, true);
  assert.match(app.get('message').textContent, /Account recovered/);
  assert.match(app.get('message').textContent, /previous code has expired/);
  assert.match(app.get('sites-status').textContent, /could not be refreshed/);
});

test('recovery code is immediately actionable while sites load and can be cleared', async () => {
  const sites = deferred();
  const app = workspace({signedIn:false, sitesHandler:() => sites.promise});
  await settled();
  const form = app.get('recover-form');
  const recovering = form.handlers.submit({preventDefault(){},target:form});
  await settled();
  assert.equal(app.get('recovery-code-heading').focused, true);
  assert.equal(app.get('recovery-value').textContent, 'test-only-recovery');
  assert.match(app.get('message').textContent, /Account recovered/);

  app.get('dismiss-recovery-code').handlers.click();
  assert.equal(app.get('recovery-secret').hidden, true);
  assert.equal(app.get('recovery-value').textContent, '');
  assert.equal(app.get('sites-heading').focused, true);
  sites.resolve([]);
  await recovering;
  assert.equal(app.get('recovery-secret').hidden, true);
  assert.match(app.get('message').textContent, /Recovery code hidden/);
});

test('leaving a workspace page clears the displayed recovery code', async () => {
  const app = workspace();
  await settled();
  assert.equal(app.get('recovery-value').textContent, 'test-only-recovery');
  app.windowEvents.pagehide();
  assert.equal(app.get('recovery-value').textContent, '');
  assert.equal(app.get('recovery-secret').hidden, true);
});

test('an older successful list cannot erase a newer refresh failure or stale cards', async () => {
  const older = deferred(), newer = deferred();
  const requests = [older, newer];
  const app = workspace({sitesHandler:() => requests.shift().promise});
  await settled();
  app.get('sites').children.push('existing card');
  const refresh = app.get('refresh-sites').handlers.click();
  newer.reject(new Error('Latest refresh unavailable'));
  await refresh;
  older.resolve([]);
  await settled();
  assert.deepEqual(app.get('sites').children, ['existing card']);
  assert.match(app.get('sites-status').textContent, /Latest refresh unavailable/);
  assert.equal(app.get('refresh-sites').disabled, false);
});

test('an older list failure cannot overwrite the latest successful empty workspace', async () => {
  const older = deferred(), newer = deferred();
  const requests = [older, newer];
  const app = workspace({sitesHandler:() => requests.shift().promise});
  await settled();
  const refresh = app.get('refresh-sites').handlers.click();
  newer.resolve([]);
  await refresh;
  older.reject(new Error('Obsolete failure'));
  await settled();
  assert.equal(app.get('sites').children.length, 1);
  assert.equal(app.get('sites-status').textContent, '');
  assert.equal(app.get('refresh-sites').disabled, false);
});

test('site-list outage preserves the authenticated workspace and allows an explicit retry', async () => {
  const app = workspace();
  app.get('sites').children.push('previous site card');
  await settled();
  assert.equal(app.get('workspace').hidden, false);
  assert.equal(app.get('auth').hidden, true);
  assert.equal(app.get('recovery-value').textContent, 'test-only-recovery');
  assert.deepEqual(app.get('sites').children, ['previous site card']);
  assert.match(app.get('sites-status').textContent, /may be out of date/);
  assert.match(app.get('sites-status').textContent, /Refresh websites/);
  assert.equal(app.calls.filter(path => path === 'sites').length, 1, 'no automatic retry loop');
  app.succeed();
  const retry = app.get('refresh-sites').handlers.click();
  assert.equal(app.get('refresh-sites').disabled, true);
  await retry;
  assert.equal(app.get('refresh-sites').disabled, false);
  assert.equal(app.get('sites').children.length, 1, 'empty-state replaces stale cards');
  assert.equal(app.get('sites-status').textContent, '');
  assert.equal(app.get('recovery-value').textContent, 'test-only-recovery');
});

test('successful registration clears submitted credentials even when the website list fails', async () => {
  const app = workspace({signedIn:false});
  await settled();
  const form = app.get('auth-form');
  await form.handlers.submit({preventDefault(){}, target:form, submitter:{value:'register'}});
  assert.equal(form.resetCalled, true);
  assert.equal(app.get('auth').hidden, true);
  assert.equal(app.get('workspace').hidden, false);
  assert.equal(app.get('recovery-secret').hidden, false);
  assert.equal(app.get('recovery-value').textContent, 'test-only-recovery');
  assert.match(app.get('sites-status').textContent, /could not be refreshed/);
  assert.equal(app.get('message').textContent, '', 'list failure is not reported as an auth failure');
  await app.get('refresh-sites').handlers.click();
  assert.equal(app.get('refresh-sites').disabled, false, 'failed retry remains usable');
});
