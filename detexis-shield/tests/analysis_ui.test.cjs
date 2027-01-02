const {test} = require('node:test');
const assert = require('node:assert/strict');
const {readFileSync} = require('node:fs');
const {runInNewContext} = require('node:vm');
const {join} = require('node:path');

async function screen(analysis, capability = () => ({file_scan:'ready', signatures_updated_at:'2026-11-08T00:00:00Z'})) {
  const nodes = new Map(), calls = [];
  function node() {
    return {textContent:'', hidden:true, dataset:{}, children:[], handlers:{}, fieldset:{disabled:true},
      append(...items) {this.children.push(...items);},
      replaceChildren(...items) {this.children = items;},
      get firstElementChild() {return this.children[0];},
      contains() {return false;},
      querySelector() {return this.fieldset;},
      addEventListener(event, callback) {this.handlers[event] = callback;},
      set innerHTML(_) {throw new Error('Untrusted findings must render as text');}};
  }
  const get = id => {if (!nodes.has(id)) nodes.set(id, node()); return nodes.get(id);};
  const api = async (path, body, csrf) => {
    if (path === 'session') return {csrf_token:'csrf-fixture'};
    if (path === 'analyze/capabilities') return capability();
    calls.push({path, body, csrf}); return analysis(path, body);
  };
  runInNewContext(readFileSync(join(__dirname, '../backend/app/static/analyze.js'), 'utf8'), {
    document:{getElementById:get, createElement:node, body:node(), activeElement:null},
    window:{shieldApi:api}, Uint8Array, btoa,
    FormData: class {
      constructor(form) {
        assert.equal(form.fieldset.disabled, false, 'Read values before disabling controls');
        this.values = form.values;
      }
      get(key) {return this.values[key];}
    },
  });
  await new Promise(resolve => setImmediate(resolve));
  async function submit(id, values) {
    const form = get(id); form.values = values;
    await form.handlers.submit({target:form, preventDefault(){}});
  }
  return {get, calls, submit};
}
function content(node) {return node.textContent + node.children.map(content).join(' ');}

test('operator transfer consent is sent explicitly and resets on file selection', async () => {
  const ui = await screen(async () => ({verdict:'no_signature_detected', bytes:1}));
  const form = ui.get('file-form');
  form.elements = {operator_scan:{checked:true}};
  await ui.submit('file-form', {file:{size:1,arrayBuffer:async()=>new Uint8Array([65]).buffer}, operator_scan:'yes'});
  assert.equal(ui.calls[0].body.operator_scan, true);
  form.handlers.change({target:{name:'file'}});
  assert.equal(form.elements.operator_scan.checked, false);
});

test('offline scanner disables uploads while request inspection stays usable, and manual status retry recovers', async () => {
  let ready = false;
  const ui = await screen(async () => {}, () => ({file_scan:ready ? 'ready':'unavailable', signatures_updated_at:'2026-11-08T00:00:00Z'}));
  assert.equal(ui.get('file-form').fieldset.disabled, true);
  assert.equal(ui.get('request-form').fieldset.disabled, false);
  assert.match(ui.get('file-capability').textContent, /offline, starting or updating/);
  ready = true;
  await ui.get('scanner-refresh').handlers.click();
  assert.equal(ui.get('file-form').fieldset.disabled, false);
  assert.match(ui.get('file-capability').textContent, /Scanner ready/);
});

test('stale definitions and failed readiness requests cannot enable an upload', async () => {
  let fail = false;
  const ui = await screen(async () => {}, () => {if (fail) throw new Error('network unavailable'); return {file_scan:'stale_definitions'};});
  assert.equal(ui.get('file-form').fieldset.disabled, true);
  assert.match(ui.get('file-capability').textContent, /out of date/);
  fail = true;
  await ui.get('scanner-refresh').handlers.click();
  assert.equal(ui.get('file-form').fieldset.disabled, true);
  assert.equal(ui.get('request-form').fieldset.disabled, false);
  assert.equal(ui.get('scanner-refresh').disabled, false);
  assert.match(ui.get('file-capability').textContent, /Unable to check/);
});

test('a status check cannot enable file controls during an in-flight scan', async () => {
  let finish;
  const ui = await screen(() => new Promise(resolve => {finish=resolve;}));
  const pending = ui.submit('file-form', {file:{size:3,arrayBuffer:async()=>new Uint8Array([65,66,67]).buffer}});
  await new Promise(resolve=>setImmediate(resolve));
  await ui.get('scanner-refresh').handlers.click();
  assert.equal(ui.get('file-form').fieldset.disabled, true);
  finish({verdict:'no_signature_detected',bytes:3,sha256:'abc',engine:'fixture',limitations:'No signature is not safe'});
  await pending;
  assert.equal(ui.get('file-form').fieldset.disabled, false);
});

test('request analysis submits values and CSRF, renders evidence as text and removes a stale verdict on failure', async () => {
  let attempts = 0;
  const ui = await screen(async () => {
    if (attempts++) throw new Error('Scanner unavailable');
    return {engine:'shield-rules-v1', severity:'high', scope:'One request', limitations:'No proof of compromise',
      findings:[{reason:'<script>untrusted evidence</script>',rule_id:'xss',cwe:'CWE-79',owasp:'A05:2025'}]};
  });
  const values = {path:'/search',query:'q=test',user_agent:'browser',status:'200'};
  await ui.submit('request-form', values);
  assert.equal(ui.calls[0].body.path, '/search');
  assert.equal(ui.calls[0].body.status, 200);
  assert.equal(ui.calls[0].csrf, 'csrf-fixture');
  assert.match(content(ui.get('request-result')), /CWE-79/);
  assert.match(content(ui.get('request-result')), /<script>untrusted evidence<\/script>/);
  assert.equal(ui.get('request-result').hidden, false);
  await ui.submit('request-form', values);
  assert.equal(ui.get('request-result').hidden, true);
  assert.match(ui.get('request-status').textContent, /unavailable/);
  assert.equal(ui.get('request-form').fieldset.disabled, false);
});

test('file analysis validates size before upload and sends exact bytes, not its filename', async () => {
  const ui = await screen(async () => ({verdict:'no_signature_detected', bytes:3, sha256:'abc', engine:'fixture', limitations:'No signature is not safe'}));
  await ui.submit('file-form', {file:{size:1048577}});
  assert.equal(ui.calls.length, 0);
  assert.match(ui.get('file-status').textContent, /1 MiB/);
  await ui.submit('file-form', {file:{size:3, name:'private-filename.txt', arrayBuffer:async()=>new Uint8Array([65,66,67]).buffer}});
  assert.equal(ui.calls[0].body.content_base64, 'QUJD');
  assert.deepEqual(Object.keys(ui.calls[0].body), ['content_base64']);
  assert.match(content(ui.get('file-result')), /No signature detected/);
  assert.match(content(ui.get('file-result')), /not safe/);
});

test('incomplete file inspection explains the engine signal and reports only submitted bytes', async () => {
  let reason = 'scan_limit';
  const ui = await screen(async () => ({verdict:'needs_review', review_reason:reason, signature:'Heuristics.Fixture',
    bytes:3, sha256:'abc', engine:'fixture', limitations:'No safety guarantee'}));
  const file = {size:3, arrayBuffer:async()=>new Uint8Array([65,66,67]).buffer};
  await ui.submit('file-form', {file});
  let output = content(ui.get('file-result'));
  assert.match(output, /Some content could not be checked/);
  assert.match(output, /Engine signal: Heuristics.Fixture/);
  assert.match(output, /Bytes submitted: 3/);
  assert.doesNotMatch(output, /Bytes scanned/);
  reason = 'encrypted_content';
  await ui.submit('file-form', {file});
  output = content(ui.get('file-result'));
  assert.match(output, /reported encrypted content/);
  assert.doesNotMatch(output, /Some content could not be checked/);
  ui.get('file-form').handlers.change({target:{name:'file'}});
  assert.equal(ui.get('file-result').hidden, true);
});

test('a late file failure keeps the successful request verdict and its status', async () => {
  let failFile;
  const ui = await screen(path => path === 'analyze/file'
    ? new Promise((_, reject) => {failFile = reject;})
    : {engine:'fixture', severity:'none', findings:[], scope:'One request', limitations:'Fixture only'});
  const file = {size:3, arrayBuffer:async()=>new Uint8Array([65,66,67]).buffer};
  const pending = ui.submit('file-form', {file});
  await new Promise(resolve=>setImmediate(resolve));
  await ui.submit('request-form', {path:'/search', status:'200'});
  failFile(Object.assign(new Error('Unavailable'), {status:503}));
  await pending;
  assert.match(ui.get('file-status').textContent, /did not return a verdict/);
  assert.match(ui.get('request-status').textContent, /No pattern detected/);
  assert.equal(ui.get('file-result').hidden, true);
  assert.equal(ui.get('request-result').hidden, false);
  ui.get('request-form').handlers.input();
  assert.equal(ui.get('request-status').textContent, '');
  assert.equal(ui.get('request-result').hidden, true);
});

test('separate cloud transfer requires fresh consent and works when the operator is offline', async () => {
  const ui = await screen(async () => ({verdict:'needs_review', bytes:1}), () => ({file_scan:'unavailable'}));
  const form = ui.get('cloud-form');
  form.elements = {threatless_scan:{checked:true}};
  const file = {size:1,arrayBuffer:async()=>new Uint8Array([65]).buffer};
  await ui.submit('cloud-form', {file});
  assert.equal(ui.calls.length, 0);
  await ui.submit('cloud-form', {file, threatless_scan:'yes'});
  assert.equal(ui.calls[0].body.threatless_scan, true);
  assert.equal(ui.calls[0].body.operator_scan, undefined);
  assert.equal(form.elements.threatless_scan.checked, false);
  assert.equal(ui.get('file-form').fieldset.disabled, true);
  assert.match(content(ui.get('cloud-result')), /Inspection needs review/);
});
