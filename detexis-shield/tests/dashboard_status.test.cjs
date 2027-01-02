const {test} = require('node:test');
const assert = require('node:assert/strict');
const {readFileSync} = require('node:fs');
const {runInNewContext} = require('node:vm');
const {join} = require('node:path');

test('request filters survive new rows, including when nothing matches', () => {
  const handlers = {};
  const result = {};
  const buttons = ['all','signals','pending','errors'].map(filter => ({
    dataset: {filter}, setAttribute(key, value) { this[key] = value; }
  }));
  const tools = {querySelectorAll: () => buttons, querySelector: () => result};
  const row = groups => ({dataset: {groups}});
  let rows = [row('signals errors'), row('pending'), row('reviewed errors')];
  const listen = (name, fn) => {handlers[name] = fn;};
  const feed = {querySelector: () => tools, querySelectorAll: () => rows, addEventListener: listen};
  const nodes = {feed, 'feed-status': {dataset: {}}, 'feed-updated': {},
    'pause-feed': {addEventListener() {}}, 'refresh-feed': {addEventListener() {}}};
  runInNewContext(readFileSync(join(__dirname, '../backend/app/static/dashboard.js'), 'utf8'), {
    document: {getElementById: id => nodes[id], body: {addEventListener: listen}}
  });
  const select = i => handlers.click({target: {closest: () => buttons[i]}});
  select(3);
  assert.deepEqual(rows.map(r => r.hidden), [false,true,false]);
  select(1);
  assert.equal(result.textContent, '1 of 3 requests');
  rows = [row('reviewed')];
  handlers['htmx:afterSwap']({detail: {elt: feed}});
  assert.equal(rows[0].hidden, true);
  assert.equal(buttons[1]['aria-pressed'], 'true');
  assert.match(result.textContent, /No matches/);
  select(0);
  assert.equal(rows[0].hidden, false);
});

test('dashboard warns on failed refresh, recovers after swap, and retries', () => {
  const listeners = {};
  const feed = {contains: () => false, querySelector: () => null};
  const status = {dataset: {}, textContent: ''};
  const updated = {};
  let click, toggle, retries = 0;
  const nodes = {'feed': feed, 'feed-status': status, 'feed-updated': updated,
    'pause-feed': {addEventListener: (_, fn) => {toggle = fn;}},
    'refresh-feed': {addEventListener: (_, fn) => {click = fn;}}};
  runInNewContext(readFileSync(join(__dirname, '../backend/app/static/dashboard.js'), 'utf8'), {
    document: {getElementById: id => nodes[id], body: {addEventListener: (name, fn) => {listeners[name] = fn;}}},
    window: {htmx: {trigger: (target, name) => {assert.equal(target, feed); assert.equal(name, 'refresh'); retries++;}}},
  });
  for (const name of ['htmx:responseError', 'htmx:sendError', 'htmx:timeout']) {
    listeners[name]({detail: {elt: feed, xhr: {status: 503}}});
    assert.equal(status.dataset.state, 'error');
    assert.match(status.textContent, /may be outdated/);
    listeners['htmx:afterSwap']({detail: {elt: feed}});
    assert.equal(status.dataset.state, 'ok');
    assert.equal(status.textContent, 'Automatic updates on.');
    assert.match(updated.textContent, /UTC/);
  }
  listeners['htmx:responseError']({detail: {elt: feed, xhr: {status: 401}}});
  assert.match(status.textContent, /session expired/);
  listeners['htmx:afterSwap']({detail: {elt: {}}});
  assert.equal(status.dataset.state, 'error');
  toggle();
  assert.equal(retries, 0);
  toggle();
  assert.equal(retries, 1);
  assert.match(status.textContent, /session expired/);
  click();
  assert.equal(retries, 2);
  assert.equal(status.dataset.state, 'error');
  listeners['htmx:afterSwap']({detail: {elt: feed}});
  assert.equal(status.dataset.state, 'ok');
});

test('dashboard preserves feed focus and open details, including during an in-flight poll', () => {
  const handlers = {};
  let focused = false;
  let detailsOpen = false;
  const feed = {contains: () => focused, querySelector: () => detailsOpen ? {} : null};
  const status = {dataset: {}, textContent: ''};
  const button = id => ({addEventListener: (_, fn) => {handlers[id] = fn;}});
  const pause = button('pause');
  const nodes = {'feed': feed, 'feed-status': status, 'feed-updated': {},
    'pause-feed': pause, 'refresh-feed': button('refresh')};
  function prevented(name, xhr) {
    let cancelled = false;
    handlers[name]({detail: {elt: feed, target: feed, xhr, shouldSwap: true},
      preventDefault() {cancelled = true;}});
    return cancelled;
  }
  const manualRequest = {};
  runInNewContext(readFileSync(join(__dirname, '../backend/app/static/dashboard.js'), 'utf8'), {
    document: {getElementById: id => nodes[id], body: {addEventListener: (name, fn) => {handlers[name] = fn;}}},
    window: {htmx: {trigger: () => assert.equal(prevented('htmx:beforeRequest', manualRequest), false)}},
  });
  const poll = {};
  assert.equal(prevented('htmx:beforeRequest', poll), false);
  focused = true;
  assert.equal(prevented('htmx:beforeSwap', poll), true);
  assert.equal(prevented('htmx:beforeRequest', {}), true);
  focused = false;
  detailsOpen = true;
  assert.equal(prevented('htmx:beforeSwap', poll), true);
  assert.equal(prevented('htmx:beforeRequest', {}), true);
  detailsOpen = false;
  handlers.pause();
  assert.equal(pause.textContent, 'Resume automatic updates');
  assert.equal(prevented('htmx:beforeRequest', {}), true);
  assert.equal(prevented('htmx:beforeSwap', poll), true);
  handlers.refresh();
  assert.equal(prevented('htmx:beforeSwap', manualRequest), false);
  handlers.pause();
  assert.equal(prevented('htmx:beforeRequest', {}), false);
});

test('hidden tabs skip polls and only applied content is acknowledged', () => {
  const handlers = {};
  const feed = {contains: () => false, querySelector: () => null};
  const status = {dataset: {}};
  const button = {addEventListener() {}};
  const nodes = {'feed': feed, 'feed-status': status, 'feed-updated': {},
    'pause-feed': button, 'refresh-feed': button};
  const listen = (name, fn) => {handlers[name] = fn;};
  const document = {hidden: true, getElementById: id => nodes[id], addEventListener: listen,
    body: {addEventListener: listen}};
  let refreshes = 0;
  runInNewContext(readFileSync(join(__dirname, '../backend/app/static/dashboard.js'), 'utf8'), {
    document, window: {htmx: {trigger: () => refreshes++}},
  });
  const detail = {elt: feed, headers: {}, xhr: {status: 200, getResponseHeader: () => 'version1'}};
  let skipped = false;
  handlers['htmx:beforeRequest']({detail, preventDefault() {skipped = true;}});
  assert.equal(skipped, true);
  document.hidden = false;
  handlers.visibilitychange();
  assert.equal(refreshes, 1);
  handlers['htmx:afterRequest']({detail});
  handlers['htmx:configRequest']({detail});
  assert.deepEqual(detail.headers, {});
  handlers['htmx:afterSwap']({detail});
  handlers['htmx:configRequest']({detail});
  assert.equal(detail.headers['X-Shield-Feed'], 'version1');
  handlers['htmx:timeout']({detail});
  detail.xhr.status = 204;
  handlers['htmx:afterRequest']({detail});
  assert.equal(status.dataset.state, 'ok');
});
