const {test} = require('node:test');
const assert = require('node:assert/strict');
const {readFileSync} = require('node:fs');
const {runInNewContext} = require('node:vm');
const {join} = require('node:path');

function client(fetch) {
  let timeout, timeoutMs, cleared = false;
  const context = {window: {}, fetch, AbortController,
    setTimeout: (fn, ms) => {timeout = fn; timeoutMs = ms; return 1;},
    clearTimeout: () => {cleared = true;}};
  runInNewContext(readFileSync(join(__dirname, '../backend/app/static/api.js'), 'utf8'), context);
  return {request: context.window.shieldApi, expire: () => timeout(), cleared: () => cleared, timeoutMs: () => timeoutMs};
}
const response = (status, data) => ({status, ok: status >= 200 && status < 300, json: async () => data});

test('requests retain CSRF and same-origin credentials and handle empty logout', async () => {
  const api = client(async (url, options) => {
    assert.equal(url, '/app/api/logout');
    assert.equal(options.method, 'POST');
    assert.equal(options.credentials, 'same-origin');
    assert.equal(options.headers['X-CSRF-Token'], 'test-csrf');
    return response(204);
  });
  assert.equal(Object.keys(await api.request('logout', {}, 'test-csrf')).length, 0);
  assert.equal(api.cleared(), true);
});

test('server HTML and malformed responses produce useful errors', async () => {
  const down = client(async () => ({status: 503, json: async () => {throw new Error('html');}}));
  await assert.rejects(down.request('sites'), /temporarily unavailable/);
  const malformed = client(async () => ({status: 200, ok: true, json: async () => {throw new Error('html');}}));
  await assert.rejects(malformed.request('sites'), /unexpected response/);
  await assert.rejects(malformed.request('sites', {domain:'fixture.example'}), /may have completed; refresh before retrying/);
});

test('proof confirmation allows time for both DNS and HTTPS checks', async () => {
  const api = client(async () => response(200, {}));
  await api.request('sites/fixture/verify', {});
  assert.equal(api.timeoutMs(), 20000);
  await api.request('sites/fixture/scans', {});
  assert.equal(api.timeoutMs(), 15000);
});

test('session expiry differs from rejected sign-in credentials', async () => {
  const api = client(async () => response(401, {detail: 'Invalid credentials'}));
  await assert.rejects(api.request('sites'), /session expired/);
  await assert.rejects(api.request('login', {}), /Invalid credentials/);
  await assert.rejects(api.request('account/delete', {}), /Invalid credentials/);
  await assert.rejects(api.request('sites/fixture/delete', {}), /Invalid credentials/);
});

test('session invalidation survives an unreadable response body', async () => {
  const api = client(async () => ({
    status: 403, headers: new Headers({'X-Shield-Session-Invalid':'1'}),
    json: async () => {throw new Error('unreadable');},
  }));
  await assert.rejects(api.request('sites'), {status:403, sessionInvalid:true});
});

test('a scan refusal can signal proof expiry without invalidating the session', async () => {
  const api = client(async () => ({
    ...response(403, {detail:'Domain ownership required'}),
    headers: new Headers({'X-Shield-Verification-Required':'expired'}),
  }));
  await assert.rejects(api.request('sites/fixture/scans', {}), {status:403, sessionInvalid:false, verificationRequired:'expired'});
});

test('preserves the scan cooldown duration from the server', async () => {
  const api = client(async () => ({
    ...response(429, {detail:'Wait before requesting another scan'}),
    headers: new Headers({'Retry-After':'95'}),
  }));
  await assert.rejects(api.request('sites/fixture/scans', {}), {status:429, retryAfterSeconds:95});
});

test('deletion server failure reports uncertain completion without retry', async () => {
  let calls = 0;
  const api = client(async () => {calls++; return response(503);});
  await assert.rejects(api.request('account/delete', {}), /could not be confirmed.*Refresh before retrying/);
  assert.equal(calls, 1);
  await assert.rejects(api.request('sites/fixture/delete', {}), /Website removal could not be confirmed.*Refresh before retrying/);
  assert.equal(calls, 2);
});

test('timed-out mutations warn about uncertain completion and are not retried', async () => {
  let calls = 0;
  const api = client((url, options) => {
    calls++;
    return new Promise((resolve, reject) => options.signal.addEventListener('abort', () => reject(new Error('aborted'))));
  });
  const pending = api.request('sites', {domain: 'synthetic.example'});
  api.expire();
  await assert.rejects(pending, /may have completed; refresh before retrying/);
  assert.equal(calls, 1);
  assert.equal(api.cleared(), true);
});

test('network failures and rate limits remain actionable', async () => {
  const offline = client(async () => {throw new Error('network');});
  await assert.rejects(offline.request('sites'), /Check your connection/);
  const limited = client(async () => response(429, {detail: 'Please wait before trying again'}));
  await assert.rejects(limited.request('sites'), /Please wait/);
});

test('connection loss and server errors after submission warn before repeating a mutation', async () => {
  for (const fetch of [async () => {throw new Error('network');}, async () => response(500)]) {
    let calls = 0;
    const api = client(async (...args) => {calls++; return fetch(...args);});
    await assert.rejects(api.request('sites/fixture/keys', {}), /may have completed; refresh before retrying/);
    assert.equal(calls, 1);
    assert.equal(api.cleared(), true);
  }
});
