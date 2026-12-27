"use strict";
(() => {
  const feed = document.getElementById('feed');
  const status = document.getElementById('feed-status');
  const updated = document.getElementById('feed-updated');
  const retry = document.getElementById('refresh-feed');
  const pause = document.getElementById('pause-feed');
  if (!feed || !status || !updated || !retry || !pause) return;
  let paused = false;
  let manual = false;
  let version = '';
  // Keep the choice in this tab only, outside the refreshed fragment.
  let selected = 'all';
  function filterFeed() {
    const tools = feed.querySelector('.request-tools');
    if (!tools?.querySelectorAll) return;
    const rows = feed.querySelectorAll('#requests tbody tr');
    let shown = 0;
    for (const row of rows) {
      row.hidden = selected !== 'all' && !row.dataset.groups.split(' ').includes(selected);
      if (!row.hidden) shown++;
    }
    for (const button of tools.querySelectorAll('button')) {
      button.setAttribute('aria-pressed', String(button.dataset.filter === selected));
    }
    tools.querySelector('[role=status]').textContent = shown
      ? shown + ' of ' + rows.length + ' requests' : 'No matches. Choose All to reset.';
    tools.hidden = false;
  }
  feed.addEventListener?.('click', event => {
    const button = event.target.closest('.request-tools button');
    if (!button) return;
    selected = button.dataset.filter;
    filterFeed();
  });
  filterFeed();
  document.body.addEventListener('htmx:configRequest', event => {
    if (isFeed(event) && version && !manual) event.detail.headers['X-Shield-Feed'] = version;
  });
  const manualRequests = new WeakSet();
  const isFeed = event => event.detail?.elt === feed;
  const reading = () => feed.contains(document.activeElement) || feed.querySelector('details[open]');

  document.body.addEventListener('htmx:beforeRequest', event => {
    if (!isFeed(event)) return;
    if (reading() || (!manual && (paused || document.hidden))) {
      event.preventDefault();
      return;
    }
    if (manual) manualRequests.add(event.detail.xhr);
  });
  document.body.addEventListener('htmx:beforeSwap', event => {
    if (event.detail?.target === feed && event.detail.shouldSwap &&
        (reading() || (paused && !manualRequests.has(event.detail.xhr)))) {
      event.preventDefault();
    }
  });

  function showStatus(message, state = 'ok') {
    if (status.dataset.state !== state) status.dataset.state = state;
    if (status.textContent !== message) status.textContent = message;
  }
  function failed(event) {
    if (!isFeed(event)) return;
    showStatus(event.detail.xhr?.status === 401
      ? 'Your session expired. Return to your workspace and sign in to resume updates.'
      : 'Updates interrupted. The feed below may be outdated. Check your connection or retry.', 'error');
  }
  for (const name of ['htmx:responseError', 'htmx:sendError', 'htmx:timeout']) {
    document.body.addEventListener(name, failed);
  }
  document.addEventListener?.('visibilitychange', () => {
    if (!document.hidden && !paused && !reading()) window.htmx.trigger(feed, 'refresh');
  });
  function refreshed() {
    showStatus(paused ? 'Automatic updates paused.' : 'Automatic updates on.');
    updated.textContent = 'Last updated at ' + new Date().toISOString().slice(11, 19) + ' UTC.';
  }
  document.body.addEventListener('htmx:afterSwap', event => {
    if (!isFeed(event)) return;
    version = event.detail.xhr?.getResponseHeader('X-Shield-Feed') || '';
    filterFeed();
    refreshed();
  });
  document.body.addEventListener('htmx:afterRequest', event => {
    if (isFeed(event) && event.detail.xhr.status === 204 && !paused) refreshed();
  });
  retry.addEventListener('click', () => {
    if (reading()) {
      if (status.dataset.state !== 'error') showStatus('Close open scan details before refreshing the feed.');
      return;
    }
    manual = true;
    try { window.htmx.trigger(feed, 'refresh'); }
    finally { manual = false; }
  });
  pause.addEventListener('click', () => {
    paused = !paused;
    pause.textContent = paused ? 'Resume automatic updates' : 'Pause automatic updates';
    // Only a successful refresh can clear an interrupted or expired session.
    if (status.dataset.state !== 'error') {
      showStatus(paused ? 'Automatic updates paused.' : 'Automatic updates on.');
    }
    if (!paused && !document.hidden && !reading()) window.htmx.trigger(feed, 'refresh');
  });
  pause.hidden = false;
})();
