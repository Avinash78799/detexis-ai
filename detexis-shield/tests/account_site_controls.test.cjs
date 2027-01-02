const {test} = require('node:test');
const assert = require('node:assert/strict');
const {readFileSync} = require('node:fs');
const {runInNewContext} = require('node:vm');
const {join} = require('node:path');
const settled = () => new Promise(resolve => setImmediate(resolve));

async function workspace(handler, attention = () => ({incidents:[], gaps:[]}),
  sites = [{id:'a',domain:'first.example'}, {id:'b',domain:'second.example'}], hash = '') {
  const nodes = new Map(), created = [], calls = [];
  let tick;
  function element() {
    return {children:[], attrs:{}, handlers:{}, textContent:'', disabled:false,
      classList:{add(){},remove(){}}, scrollIntoView(){}, querySelectorAll:()=>[], focus(){this.focused = true;},
      querySelector:()=>({focus(){}}), reset(){},
      setAttribute(k,v){this.attrs[k] = v;},
      getAttribute(k){return this.attrs[k];},
      removeAttribute(k){delete this.attrs[k];},
      addEventListener(k,v){this.handlers[k] = v;},
      append(...items){this.children.push(...items);},
      replaceChildren(...items){this.textContent = ''; this.children = items;},
      remove(){this.removed = true;}};
  }
  const get = id => {if (!nodes.has(id)) nodes.set(id, element()); return nodes.get(id);};
  runInNewContext(readFileSync(join(__dirname, '../backend/app/static/account.js'), 'utf8'), {
    document:{getElementById:get, querySelector:get, createElement:()=>{
      const item = element(); created.push(item); return item;
    }},
    location:{protocol:'https:', search:'', hash, origin:'https://localhost:8443'}, URLSearchParams, URL,
    FormData:class {
      constructor(form) { this.form = form; }
      *[Symbol.iterator]() {
        if (this.form === get('site-form')) yield ['domain', 'https://first.example/path?key=private'];
      }
    },
    window:{addEventListener(){}, setInterval(fn, ms) { assert.equal(ms, 60000); tick = fn; }, shieldApi:async (path,body) => {
      calls.push({path,body});
      if (path === 'session') return {csrf_token:'fixture', email:'fixture@example.test'};
      if (path === 'sites' && !body) return sites;
      if (path === 'attention') return attention();
      return handler(path,body);
    }},
  });
  await settled();
  return {get, created, calls, tick, named:name=>created.find(e=>e.attrs['aria-label'] === name)};
}

test('dashboard opens only the requested verification controls without starting a scan', async () => {
  const sites = [{id:'a',domain:'first.example'}, {id:'b',domain:'tour.netlify.app',scan_only:true}];
  const app = await workspace(undefined, undefined, sites, '#scan-b');
  const target = app.named('Verify domain & scan for tour.netlify.app');
  assert.equal(target.focused, true);
  assert.equal(target.attrs['aria-expanded'], 'true');
  assert.equal(app.named('Verify domain & scan for first.example').attrs['aria-expanded'], 'false');
  assert.equal(app.created.filter(item => item.textContent.includes('Netlify Drop')).length, 1);
  assert.ok(app.created.some(item => item.textContent.includes('public/.well-known/detexis-shield.txt')));
  assert.ok(app.calls.every(call => !call.body));
  const missing = await workspace(undefined, undefined, sites, '#scan-c');
  assert.match(missing.get('sites-status').textContent, /unavailable/);
  assert.ok(missing.calls.every(call => !call.path.includes('sites/')));
});

test('periodic checks respect paused refresh and focused alerts, then clear a resolved delay', async () => {
  let count = 0;
  const app = await workspace(() => ({}), () => ({
    incidents:[], gaps:[], processing_delays: ++count === 2 ? [{site_id:'a',domain:'first.example'}] : []
  }));
  const list = app.get('attention-items');
  const control = app.get('auto-alerts');
  control.checked = false;
  app.tick();
  assert.equal(count, 1);
  control.checked = true;
  list.contains = () => false;
  app.tick();
  await settled();
  const link = list.children[0].children[0];
  assert.equal(link.href, '/app/sensor-health#delay-a');
  assert.equal(link.textContent, 'Analysis delayed on first.example');
  list.contains = () => true;
  app.tick();
  assert.equal(count, 2);
  list.contains = () => false;
  app.tick();
  await settled();
  assert.equal(list.children.length, 0);
});

test('a scan refused after proof expiry offers verification in place', async () => {
  const app = await workspace(path => {
    if (path === 'sites/a/scans') {
      throw Object.assign(new Error('verification required'), {status:403,verificationRequired:'expired'});
    }
    assert.equal(path, 'sites/a/verify');
    return {verified:true};
  }, undefined, [{id:'a',domain:'first.example',verified:true},
    {id:'b',domain:'second.example',verified:false,verification_status:'expired'}]);
  const scan = app.named('Run security scan for first.example');
  const [first, second] = app.get('sites').children;
  assert.match(second.children[1].textContent, /Domain verification expired/);
  await scan.handlers.click();
  assert.equal(scan.attrs['aria-label'], 'Verify domain & scan for first.example');
  assert.equal(scan.attrs['aria-expanded'], 'true');
  assert.match(first.children[1].textContent, /Domain verification expired/);
  await app.named('Confirm published proof for first.example').handlers.click();
  assert.equal(scan.attrs['aria-label'], 'Run security scan for first.example');
  assert.match(first.children[1].textContent, /Domain verified for scans/);
  assert.match(second.children[1].textContent, /Domain verification expired/);
});

test('a scan cooldown shows the remaining wait and a site-scoped history link', async () => {
  const app = await workspace(() => {
    throw Object.assign(new Error('Wait before requesting another scan'), {status:429,retryAfterSeconds:95});
  }, undefined, [{id:'a',domain:'first.example',verified:true}]);
  await app.named('Run security scan for first.example').handlers.click();
  const history = app.named('View scan history for first.example');
  assert.equal(history.href, '/app/sites/a#scans');
  assert.ok(app.created.some(item => item.textContent === 'Try again in 2 minutes. '));
});

test('a failed domain confirmation keeps the public proof link and explains when to retry', async () => {
  let attempts = 0;
  const app = await workspace(path => {
    assert.equal(path, 'sites/a/verify');
    if (++attempts === 1) throw new Error('The HTTPS proof file was not found.');
    throw Object.assign(new Error('verification cooldown'), {status:429,retryAfterSeconds:23});
  }, undefined, [{id:'a',domain:'first.example',verified:false}]);
  const confirm = app.named('Confirm published proof for first.example');
  const proof = app.named('Open the public proof file for first.example (new tab)');
  assert.equal(proof.href, 'https://first.example/.well-known/detexis-shield.txt');
  await confirm.handlers.click();
  assert.ok(app.created.some(item => item.textContent === 'The HTTPS proof file was not found.'));
  await confirm.handlers.click();
  assert.ok(app.created.some(item => item.textContent === 'Try again in 23 seconds.'));
  assert.equal(confirm.disabled, false);
  assert.ok(app.named('Verify domain & scan for first.example'));
});

test('a site without active sensor keys can switch to domain scans only', async () => {
  const sites = [{id:'a',domain:'first.example',verified:true}];
  const app = await workspace(path => {
    if (path === 'sites/a/keys') return [{id:7,prefix:'test',revoked:true}];
    assert.equal(path, 'sites/a/scan-only');
    sites[0].scan_only = true;
    return {scan_only:true};
  }, undefined, sites);
  await app.named('Manage sensor keys for first.example').handlers.click();
  await app.named('Use domain scans only for first.example').handlers.click();
  const [card] = app.get('sites').children;
  assert.match(card.children[1].textContent, /Domain verified for scans · Domain scans only/);
  assert.match(app.get('sites-status').textContent, /first\.example is now set up for domain scans only/);
  assert.equal(card.children.some(item => item.textContent === 'Check sensor connection'), false);
});

test('site actions have distinct names and connection panels expose loading, failure and retry', async () => {
  let reject, succeed = false;
  const app = await workspace(() => succeed ? {
    active_key:true, heartbeat:'waiting', latest_event_processing:'waiting', checked_at:'2026-11-22T00:00:00Z',
  } : new Promise((resolve,no)=>{reject = no;}));
  for (const site of ['first.example','second.example']) {
    assert.ok(app.named('Open dashboard for '+site));
    assert.ok(app.named('Manage sensor keys for '+site));
    assert.ok(app.named('Verify domain & scan for '+site));
  }
  const button = app.named('Check sensor connection for second.example');
  const panel = app.named('Sensor connection for second.example');
  assert.equal(panel.hidden, true);
  assert.equal(button.attrs['aria-controls'], panel.id);
  const pending = button.handlers.click();
  assert.equal(button.disabled, true);
  assert.equal(panel.hidden, false);
  assert.equal(panel.attrs['aria-busy'], 'true');
  assert.equal(button.attrs['aria-expanded'], 'true');
  assert.match(panel.textContent, /Checking/);
  reject(new Error('Temporarily unavailable')); await pending;
  assert.equal(button.disabled, false);
  assert.equal(panel.attrs['aria-busy'], 'false');
  assert.match(panel.textContent, /Temporarily unavailable/);
  succeed = true; await button.handlers.click();
  assert.equal(panel.textContent, '');
  assert.equal(panel.children[1].children.length, 3);
  assert.equal(app.calls.filter(x=>x.path.endsWith('/connection')).every(x=>x.path==='sites/b/connection'), true);
});

test('key feedback identifies its site while the private key stays outside live announcements', async () => {
  const secret = 'dxs_fixture_test-only-secret';
  const app = await workspace((path,body) => body ? {api_key:secret} : []);
  const manage = app.named('Manage sensor keys for first.example');
  await manage.handlers.click();
  const panel = app.named('Sensor keys for first.example');
  assert.equal(manage.attrs['aria-controls'], panel.id);
  assert.equal(panel.attrs['aria-live'], undefined);
  const create = app.named('Create replacement key for first.example');
  await create.handlers.click();
  assert.equal(create.removed, true);
  assert.match(app.get('issued-keys-list').children.at(-1).children[1].textContent, /test-only-secret/);
  const live = app.created.filter(x=>x.attrs['aria-live']);
  assert.equal(live.some(x=>x.textContent.includes(secret)), false);
  assert.equal(live.some(x=>x.textContent.includes('Replacement key created')), true);
});

test('scan settings update only the chosen site and preserve the draft after a failure', async () => {
  let failed = true;
  const app = await workspace((path, body) => {
    assert.equal(path, 'sites/b/scan-settings');
    assert.equal(body.dkim_selectors.join(','), 'Mail.2026,second');
    assert.equal(body.daily_scans, true);
    if (failed) throw new Error('Temporarily unavailable');
    return {dkim_selectors:['mail.2026', 'second'], daily_scans:true};
  });
  const field = app.created.find(item => item.id === 'dkim-b');
  const daily = app.created.find(item => item.id === 'daily-scans-b');
  assert.equal(daily.checked, false);
  daily.checked = true;
  const form = app.created.find(item => item.children.some(child => child.children.includes(field)));
  const submit = () => form.handlers.submit({preventDefault(){}});
  field.value = 'Mail.2026, second';
  await submit();
  assert.equal(field.value, 'Mail.2026, second');
  assert.equal(form.children.at(-1).textContent, 'Temporarily unavailable');
  assert.equal(daily.checked, true);
  assert.ok(app.named('Scan settings · Manual only for second.example'));
  failed = false;
  await submit();
  assert.equal(field.value, 'mail.2026, second');
  assert.ok(app.named('Scan settings · Daily when verified for second.example'));
  assert.match(form.children.at(-1).textContent, /Saved/);
  assert.equal(app.created.find(item => item.id === 'dkim-a').value, '');
});

test('recent telemetry confirms arrival before the first heartbeat without hiding overdue heartbeats', async () => {
  let heartbeat = 'waiting', recent = true;
  const app = await workspace(() => ({
    active_key:true, heartbeat, recent_event_received:recent,
    latest_event_processing:'processed', checked_at:'2026-11-26T00:00:00Z',
  }));
  const button = app.named('Check sensor connection for first.example');
  const panel = app.named('Sensor connection for first.example');
  await button.handlers.click();
  assert.match(panel.children[1].children[1].textContent, /Request telemetry reached Shield.*first heartbeat/);
  assert.match(panel.children[1].children[2].textContent, /latest received event has been processed/);
  heartbeat = 'overdue';
  await button.handlers.click();
  assert.match(panel.children[1].children[1].textContent, /Request telemetry reached Shield.*heartbeat is overdue/);
  recent = false;
  await button.handlers.click();
  assert.match(panel.children[1].children[1].textContent, /^Heartbeat overdue\. Check/);
  assert.match(panel.children[1].children[2].textContent, /arrived more than three minutes ago.*confirm a new event/);
});

test('connection diagnoses older pending events after the latest event is processed', async () => {
  let delayed = true;
  let baseline = {observed_days:6, ready:false};
  const app = await workspace(() => ({
    active_key:true, heartbeat:'reporting', recent_event_received:true,
    latest_event_processing:'processed', checked_at:'2026-11-26T00:00:00Z',
    oldest_pending_at:'2026-11-25T23:58:00Z', processing_delayed:delayed,
    current_hour_baseline:baseline,
  }));
  const button = app.named('Check sensor connection for first.example');
  const panel = app.named('Sensor connection for first.example');
  await button.handlers.click();
  assert.match(panel.children[1].children[2].textContent, /accepted event has waited over one minute.*check workers/);
  assert.match(panel.children[1].children[3].textContent, /baseline is still learning.*6 of 7/);
  delayed = false;
  baseline = {observed_days:7, ready:true};
  await button.handlers.click();
  assert.match(panel.children[1].children[2].textContent, /earlier event is still waiting/);
  assert.match(panel.children[1].children[3].textContent, /baseline ready.*all seven/);
});

test('connection refresh updates the card and directs revoked sensors to replacement', async () => {
  const timestamp = '2026-11-26T00:00:00Z';
  const app = await workspace(() => ({
    active_key:false, heartbeat:'reporting', last_heartbeat:timestamp, checked_at:timestamp,
    recent_event_received:false, latest_event_processing:'waiting',
  }));
  const button = app.named('Check sensor connection for first.example');
  const panel = app.named('Sensor connection for first.example');
  const [card, neighbor] = app.get('sites').children;
  assert.match(card.children[1].textContent, /Awaiting first sensor heartbeat/);
  await button.handlers.click();
  assert.match(card.children[1].textContent, /Heartbeat last received/);
  assert.match(neighbor.children[1].textContent, /Awaiting first sensor heartbeat/);
  assert.match(panel.children[1].children[0].textContent, /All sensor keys are revoked/);
  assert.match(panel.children[1].children[1].textContent, /New telemetry requires an active key/);
  assert.match(panel.children[1].children[2].textContent, /Create and install a replacement key before testing/);
  const guide = panel.children[3].children[0];
  assert.equal(guide.href, '/app/install#prepare');
  assert.equal(guide.target, '_blank');
  assert.equal(guide.rel, 'noopener');
});

test('a failed key-list request announces the affected site and permits retry', async () => {
  let reject, succeed = false;
  const app = await workspace(() => succeed ? [] : new Promise((resolve,no)=>{reject = no;}));
  const manage = app.named('Manage sensor keys for second.example');
  const pending = manage.handlers.click();
  assert.equal(manage.disabled, true);
  assert.ok(app.created.some(x=>x.attrs.role==='status' && /Loading sensor keys for second.example/.test(x.textContent)));
  reject(new Error('Service unavailable')); await pending;
  assert.equal(manage.disabled, false);
  assert.ok(app.created.some(x=>x.attrs.role==='status' && /could not be loaded for second.example/.test(x.textContent)));
  succeed = true; await manage.handlers.click();
  assert.ok(app.created.some(x=>x.attrs.role==='status' && x.textContent==='0 sensor keys for second.example'));
  assert.equal(manage.disabled, false);
});

test('replacement key remains available when website cards refresh during issuance', async () => {
  let issue;
  const app = await workspace((path, body) => body
    ? new Promise(resolve => {issue = resolve;}) : []);
  await app.named('Manage sensor keys for second.example').handlers.click();
  const creating = app.named('Create replacement key for second.example').handlers.click();
  await app.get('refresh-sites').handlers.click();
  issue({api_key:'dxs_fixture_refresh-only-secret'});
  await creating;
  assert.equal(app.get('issued-keys').hidden, false);
  const text = item => [item.textContent, ...item.children.map(text)].join(' ');
  assert.match(text(app.get('issued-keys-list')), /second\.example/);
  assert.match(text(app.get('issued-keys-list')), /dxs_fixture_refresh-only-secret/);
  await app.get('refresh-sites').handlers.click();
  assert.match(text(app.get('issued-keys-list')), /dxs_fixture_refresh-only-secret/);
  assert.equal(app.created.filter(x=>x.attrs['aria-live']).some(x=>text(x).includes('refresh-only-secret')), false);
});

test('issuing a key for another site preserves both one-time credentials with their hostnames', async () => {
  const app = await workspace((path, body) => body
    ? {api_key:path.includes('/a/') ? 'dxs_first_synthetic' : 'dxs_second_synthetic'} : []);
  for (const name of ['first.example', 'second.example']) {
    await app.named('Manage sensor keys for ' + name).handlers.click();
    await app.named('Create replacement key for ' + name).handlers.click();
  }
  const rows = app.get('issued-keys-list').children;
  assert.equal(rows.length, 2);
  assert.equal(rows[0].children[0].textContent, 'first.example');
  assert.match(rows[0].children[1].textContent, /dxs_first_synthetic/);
  assert.equal(rows[1].children[0].textContent, 'second.example');
  assert.match(rows[1].children[1].textContent, /dxs_second_synthetic/);
  assert.equal(app.get('issued-keys-status').textContent.includes('dxs_'), false);
});

test('a late key response cannot restore credentials after confirmed account deletion', async () => {
  let issue;
  const app = await workspace((path, body) => {
    if (path === 'account/delete') return {};
    return body ? new Promise(resolve=>{issue = resolve;}) : [];
  });
  await app.named('Manage sensor keys for first.example').handlers.click();
  const creating = app.named('Create replacement key for first.example').handlers.click();
  const form = app.get('delete-account-form');
  await form.handlers.submit({preventDefault(){},target:form});
  issue({api_key:'dxs_fixture_late-secret'}); await creating;
  assert.equal(app.get('workspace').hidden, true);
  assert.equal(app.get('issued-keys').hidden, true);
  assert.equal(app.get('issued-keys-list').children.length, 0);
  assert.equal(app.get('issued-keys-status').textContent, '');
});

test('adding a second site preserves labeled initial credentials through refresh', async () => {
  const sites = ['first.example', 'second.example'];
  let created = 0;
  const app = await workspace(() => ({domain:sites[created], api_key:'dxs_fixture_' + created++, site_salt:'fixture-salt'}));
  const form = app.get('site-form');
  await form.handlers.submit({preventDefault(){},target:form});
  assert.equal(app.calls.find(call => call.path === 'sites' && call.body).body.domain, 'first.example');
  await form.handlers.submit({preventDefault(){},target:form});
  await app.get('refresh-sites').handlers.click();
  const rows = app.get('installation-list').children;
  assert.equal(rows.length, 2);
  for (const [index, row] of rows.entries()) {
    assert.equal(row.children[0].textContent, sites[index]);
    assert.equal(row.children[0].focused, true);
    assert.match(row.children[1].textContent, new RegExp('SHIELD_API_KEY=dxs_fixture_' + index));
  }
});

test('a late site creation cannot restore credentials after account deletion', async () => {
  let finishCreation;
  const app = await workspace(path => path === 'account/delete' ? {} : new Promise(resolve => {finishCreation = resolve;}));
  const siteForm = app.get('site-form');
  const creating = siteForm.handlers.submit({preventDefault(){},target:siteForm});
  const deleteForm = app.get('delete-account-form');
  await deleteForm.handlers.submit({preventDefault(){},target:deleteForm});
  finishCreation({domain:'first.example',api_key:'dxs_fixture_late',site_salt:'fixture-salt'});
  await creating;
  assert.equal(app.get('installation').hidden, true);
  assert.equal(app.get('installation-list').children.length, 0);
});

test('a changed session clears one-time credentials and drops late site creation', async () => {
  let issue, invalid = false;
  const app = await workspace(
    () => new Promise(resolve => {issue = resolve;}),
    () => {
      if (invalid) throw Object.assign(new Error('Session changed'), {status:403, sessionInvalid:true});
      return {incidents:[], gaps:[]};
    },
  );
  const form = app.get('site-form');
  const submit = () => form.handlers.submit({preventDefault(){}, target:form});
  const first = submit();
  issue({id:'a', domain:'first.example', api_key:'dxs_fixture_first', site_salt:'fixture-salt'});
  await first;
  assert.equal(app.get('installation-list').children.length, 1);
  const late = submit();
  invalid = true;
  await app.get('refresh-attention').handlers.click();
  issue({id:'b', domain:'second.example', api_key:'dxs_fixture_late', site_salt:'fixture-salt'});
  await late;
  assert.equal(app.get('workspace').hidden, true);
  assert.equal(app.get('auth').hidden, false);
  assert.equal(app.get('installation-list').children.length, 0);
  assert.equal(app.get('issued-keys-list').children.length, 0);
  assert.equal(app.get('recovery-value').textContent, '');
  assert.equal(app.get('sites').children.length, 0);
});

test('workspace attention offers direct links and recovers after a failed refresh', async () => {
  let available = false;
  const app = await workspace(() => {}, () => {
    if (!available) throw new Error('Service unavailable');
    return {
      incidents:[{id:'incident-fixture',domain:'first.example',severity:'critical'}],
      gaps:[{id:'gap-fixture',domain:'second.example'}],
    };
  });
  assert.match(app.get('attention-status').textContent, /could not be checked/);
  assert.equal(app.get('attention-items').children.length, 0);
  available = true;
  await app.get('refresh-attention').handlers.click();
  const links = app.get('attention-items').children.map(item => item.children[0]);
  assert.deepEqual(links.map(link => [link.textContent, link.href]), [
    ['Critical incident on first.example', '/app/inbox?incident=incident-fixture'],
    ['Heartbeat overdue on second.example', '/app/sensor-health#gap-gap-fixture'],
  ]);
  assert.equal(app.get('refresh-attention').disabled, false);
});

test('a late attention response cannot repopulate a deleted workspace', async () => {
  let finish;
  const app = await workspace(() => ({}), () => new Promise(resolve => {finish = resolve;}));
  const form = app.get('delete-account-form');
  await form.handlers.submit({preventDefault(){},target:form});
  finish({incidents:[{id:'late',domain:'first.example',severity:'high'}], gaps:[]});
  await settled();
  assert.equal(app.get('workspace').hidden, true);
  assert.equal(app.get('attention-status').textContent, '');
  assert.equal(app.get('attention-items').children.length, 0);
});

test('alerts stay available during refresh and temporary failure, then clear on success or lost access', async () => {
  const signals = {incidents:[{id:'one',domain:'first.example',severity:'critical'}], gaps:[]};
  let fetchAlerts = () => signals;
  const app = await workspace(() => {}, () => fetchAlerts());
  const list = app.get('attention-items');
  const refresh = app.get('refresh-attention').handlers.click;
  const previous = list.children[0];
  let reject;
  fetchAlerts = () => new Promise((resolve, fail) => {reject = fail;});
  const pending = refresh();
  assert.equal(list.children[0], previous);
  reject(new Error('Unavailable'));
  await pending;
  assert.equal(list.children[0], previous);
  assert.match(app.get('attention-status').textContent, /last successful check/);
  fetchAlerts = () => ({incidents:[], gaps:[]});
  await refresh();
  assert.equal(list.children.length, 0);
  assert.match(app.get('attention-status').textContent, /No open/);
  fetchAlerts = () => signals;
  await refresh();
  assert.equal(list.children.length, 1);
  fetchAlerts = () => {throw Object.assign(new Error('Session expired'), {status:401});};
  await refresh();
  assert.equal(list.children.length, 0);
  assert.match(app.get('attention-status').textContent, /Reload the workspace/);
});

test('a verification file includes only its site proof and stays valid after refresh', async () => {
  const app = await workspace(path => {
    if (path.endsWith('/verification')) return {
      record:'_detexis.first.example', value:'fixture-proof', http_url:'https://first.example/.well-known/detexis-shield.txt',
    };
    if (path.endsWith('/verify')) return {verified:true};
    if (path.endsWith('/scans')) return {scan_id:'fixture-scan'};
    throw new Error('Unexpected request');
  });
  const current = label => app.created.filter(item => item.attrs['aria-label'] === label + ' for first.example').at(-1);
  const open = app.named('Verify domain & scan for first.example');
  const download = current('Download verification file');
  assert.equal(download.hidden, true);
  await open.handlers.click();
  assert.equal(open.attrs['aria-expanded'], 'true');
  assert.equal(app.calls.filter(call => call.path.endsWith('/verification')).length, 0);
  await current('Generate new proof').handlers.click();
  assert.equal(download.hidden, false);
  assert.equal(download.download, 'detexis-shield.txt');
  assert.equal(decodeURIComponent(download.href.split(',')[1]), 'fixture-proof\n');
  assert.equal(app.named('Download verification file for second.example').hidden, true);
  await app.get('refresh-sites').handlers.click();
  const reopened = app.created.filter(item => item.attrs['aria-label'] === 'Verify domain & scan for first.example').at(-1);
  await reopened.handlers.click();
  const [firstCard, secondCard] = app.get('sites').children;
  assert.match(firstCard.children[1].textContent, /^Domain verification needed for scans/);
  await current('Confirm published proof').handlers.click();
  assert.equal(reopened.textContent, 'Run security scan');
  assert.equal(reopened.focused, true);
  assert.match(firstCard.children[1].textContent, /^Domain verified for scans.*Awaiting first sensor heartbeat$/);
  assert.match(secondCard.children[1].textContent, /^Domain verification needed for scans/);
  assert.equal(app.calls.filter(call => call.path.endsWith('/verification')).length, 1);
  assert.equal(app.calls.filter(call => call.path.endsWith('/verify')).length, 1);
  assert.equal(app.calls.filter(call => call.path.endsWith('/scans')).length, 0);
  await reopened.handlers.click();
  assert.equal(app.calls.filter(call => call.path.endsWith('/scans')).length, 1);
  const results = app.created.find(item => item.textContent === 'View scan status');
  assert.equal(results.href, '/app/sites/a#scan-fixture-scan');
});

test('workspace reports missing event coverage and clears stale usage after an error', async () => {
  let usage = {used: 32, limit: 5000, storage_paused: false};
  const app = await workspace(() => {}, () => {
    if (!usage) throw new Error('offline');
    return {incidents: [], gaps: [], event_usage: usage};
  });
  const panel = app.get('event-usage');
  assert.match(panel.textContent, /32 of/);
  const refresh = app.get('refresh-attention').handlers.click;
  usage.used = 4995;
  await refresh();
  assert.match(panel.textContent, /Only 5 left/);
  usage.used = 5000;
  await refresh();
  assert.match(panel.textContent, /go unrecorded/);
  usage.storage_paused = true;
  await refresh();
  assert.match(panel.textContent, /storage paused/);
  usage = null;
  await refresh();
  assert.equal(panel.hidden, true);
  assert.equal(panel.textContent, '');
});

test('a delivery issue links to its site report even when there are no heartbeat gaps', async () => {
  const app = await workspace(() => {}, () => ({
    incidents: [], gaps: [], delivery_issues: [{site_id: 'first', domain: 'first.example', overflow: 2, unconfirmed: 4}]
  }));
  const link = app.get('attention-items').children[0].children[0];
  assert.equal(link.href, '/app/sensor-health#delivery-first');
  assert.equal(link.textContent, 'Delivery issue on first.example');
  assert.match(app.get('attention-status').textContent, /sensor issues/);
});

test('first proof enables confirmation and replacement requires fresh consent', async () => {
  const sites = [{id:'a', domain:'tour.netlify.app', scan_only:true, proof_revision:'none'}];
  let revision = 'none';
  const app = await workspace((path, body) => {
    assert.equal(path, 'sites/a/verification');
    assert.equal(body.expected_revision, revision);
    revision = revision === 'none' ? 'a'.repeat(24) : 'b'.repeat(24);
    return {proof_revision:revision, value:'public-fixture', archive_base64:'QUJD', record:'_detexis.tour.netlify.app'};
  }, undefined, sites);
  const get = label => app.named(label+' for tour.netlify.app');
  const generate = get('Generate new proof'), confirm = get('Confirm published proof');
  const replace = get('Allow proof replacement'), archive = get('Download .well-known folder (ZIP)');
  assert.equal(confirm.disabled,true);
  assert.equal(generate.disabled,false);
  await generate.handlers.click();
  assert.equal(confirm.disabled,false);
  assert.equal(generate.disabled,true);
  assert.equal(archive.download, 'detexis-proof-tour.netlify.app.zip');
  assert.equal(archive.href, 'data:application/zip;base64,QUJD');
  replace.checked = true;
  replace.handlers.change();
  assert.equal(generate.disabled,false);
  await generate.handlers.click();
  assert.equal(generate.disabled,true);
  assert.equal(replace.checked,false);
});
