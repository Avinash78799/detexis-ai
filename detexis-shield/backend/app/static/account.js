"use strict";
let csrf = "";
let sitesRequest = 0;
let attentionRequest = 0;
let checkingSession = false;
let changingPassword = false;
const removedSites = new Set();
const node = id => document.getElementById(id);
function clearRecoveryCode() {
  node('copy-recovery-status').textContent = '';
  node('copy-recovery-code').disabled = false;
  node('recovery-value').textContent = '';
  node('recovery-secret').hidden = true;
}
function showRecoveryCode(code) {
  clearRecoveryCode();
  if (!code) return;
  node('recovery-value').textContent = code;
  node('recovery-secret').hidden = false;
  node('recovery-code-heading').focus();
}
async function api(path, body) {
  const requestCsrf = csrf;
  try {
    const result = await window.shieldApi(path, body, requestCsrf);
    if (requestCsrf && requestCsrf !== csrf) throw new Error('Your workspace session changed.');
    return result;
  } catch (error) {
    // A password change replaces the session. Let that request handle its response.
    if (error.sessionInvalid && requestCsrf && requestCsrf === csrf && (!changingPassword || path === 'password')) {
      clearWorkspace();
      document.querySelector('.account-shell > h1').textContent = 'Sign in to your workspace.';
      document.querySelector('.account-shell > .subtitle').textContent = 'Refresh to open the current session, or sign in again.';
      node('message').textContent = 'Your workspace session ended or changed.';
    }
    throw error;
  }
}
function clearWorkspace() {
  ++sitesRequest;
  ++attentionRequest;
  showEventUsage(null);
  removedSites.clear();
  csrf = '';
  node('workspace').hidden = true;
  node('auth').hidden = false;
  for (const id of ['attention-items', 'installation-list', 'issued-keys-list', 'sites']) node(id).replaceChildren();
  for (const id of ['attention-status', 'issued-keys-status', 'sites-status', 'owner-email']) node(id).textContent = '';
  for (const id of ['installation', 'issued-keys']) node(id).hidden = true;
  clearRecoveryCode();
  document.querySelector('.account-shell').classList.remove('signed-in');
  for (const id of ['auth-form', 'site-form', 'recovery-form', 'password-form', 'recover-form']) node(id).reset();
  node('mail-verify')?.reset();
  node('mail-reset')?.reset();
  node('auth-feedback').textContent = '';
  node('auth').querySelector('input').focus();
}
async function checkReturningSession() {
  if (!csrf || checkingSession || changingPassword) return;
  checkingSession = true;
  try {
    await api('session');
  } catch (_) {
    // The API wrapper clears the workspace on confirmed invalidation.
    // Network errors leave the current workspace available for retry.
  } finally {
    checkingSession = false;
  }
}
async function showWorkspace(data) {
  if (csrf !== data.csrf_token) node('attention-items').replaceChildren();
  csrf = data.csrf_token;
  document.querySelector('.account-shell').classList.add('signed-in');
  document.querySelector('.account-shell > h1').textContent = 'Your security workspace.';
  document.querySelector('.account-shell > .subtitle').textContent = 'Connect your websites, check your sensors and review the signals that need attention.';
  node('auth').hidden = true; node('workspace').hidden = false;
  node('owner-email').textContent = data.email;
  if (node('mail-verify')) {
    node('mail-verify').hidden = !!data.email_verified;
    node('verify-status').textContent = data.email_verified ? 'Email verified. You can reset your password by email.' : '';
  }
  showRecoveryCode(data.recovery_code);
  refreshAttention();
  const scanTarget = /^#scan-([0-9a-f-]+)$/.exec(location.hash);
  await refreshSites(scanTarget && !data.recovery_code ? scanTarget[1] : undefined);
  const params = new URLSearchParams(location.search);
  if (params.get('join') === '1') window.history.replaceState(null, '', '/app');
  const next = params.get('next');
  if (next && !data.recovery_code) {
    const target = new URL(next, location.origin);
    if (target.origin === location.origin && (['/app/inbox', '/app/analyze', '/app/detection', '/app/sensor-health'].includes(target.pathname) || /^\/app\/sites\/[0-9a-f-]+$/.test(target.pathname))) location.assign(target.pathname + target.search);
  }
}
function showEventUsage(usage) {
  const panel = node('event-usage');
  panel.hidden = !usage || !(usage.limit || usage.storage_paused);
  if (panel.hidden) {
    panel.textContent = '';
    return;
  }
  const left = Math.max(0, usage.limit - usage.used);
  const limited = usage.storage_paused || left < 100;
  panel.className = limited ? 'limited' : '';
  const counts = usage.limit
    ? 'Workspace usage today: ' + usage.used.toLocaleString() + ' of ' + usage.limit.toLocaleString() + ' events. '
    : '';
  const detail = usage.storage_paused
    ? 'Event storage paused. Contact the Shield operator. Heartbeats can continue while requests go unrecorded.'
    : left === 0 ? 'Daily limit reached. New requests go unrecorded until 00:00 UTC.'
    : limited ? 'Only ' + left + ' left. Larger batches may be lost until 00:00 UTC.'
    : 'Shared across websites. Resets at 00:00 UTC.';
  if (panel.textContent !== counts + detail) panel.textContent = counts + detail;
}
function canUpdateAlerts() {
  return csrf && !changingPassword && !document.hidden && node('auto-alerts').checked &&
    !node('attention-items').contains(document.activeElement);
}
async function refreshAttention(background = false) {
  const request = ++attentionRequest;
  const list = node('attention-items');
  const status = node('attention-status');
  const button = node('refresh-attention');
  if (!background) {
    status.textContent = list.children.length ? 'Refreshing the alerts shown below…' : 'Checking for open alerts…';
    button.disabled = true;
  }
  try {
    const signals = await api('attention');
    if (request !== attentionRequest || (background && !canUpdateAlerts())) return;
    showEventUsage(signals.event_usage);
    const items = [];
    function add(label, href) {
      const item = document.createElement('li');
      const link = document.createElement('a');
      link.textContent = label;
      link.href = href;
      item.append(link);
      items.push(item);
    }
    for (const incident of signals.incidents) {
      const severity = incident.severity === 'critical' ? 'Critical' : 'High';
      add(severity + ' incident on ' + incident.domain, '/app/inbox?incident=' + encodeURIComponent(incident.id));
    }
    for (const gap of signals.gaps) {
      add('Heartbeat overdue on ' + gap.domain, '/app/sensor-health#gap-' + encodeURIComponent(gap.id));
    }
    for (const delay of signals.processing_delays || []) {
      add('Analysis delayed on ' + delay.domain, '/app/sensor-health#delay-' + encodeURIComponent(delay.site_id));
    }
    for (const report of signals.delivery_issues || []) {
      add('Delivery issue on ' + report.domain, '/app/sensor-health#delivery-' + encodeURIComponent(report.site_id));
    }
    if (signals.more_incidents) add('View the full incident inbox', '/app/inbox');
    if (signals.more_gaps) add('View all sensor signals', '/app/sensor-health');
    const unchanged = background && items.length === list.children.length &&
      items.every((item, i) => item.isEqualNode(list.children[i]));
    if (!unchanged) list.replaceChildren(...items);
    const message = list.children.length
      ? 'Review high-priority incidents and sensor issues.'
      : 'No open high-priority incidents, heartbeat gaps, analysis delays or recent delivery reports.';
    if (status.textContent !== message) status.textContent = message;
  } catch (error) {
    if (request !== attentionRequest || (background && !canUpdateAlerts() && ![401, 403].includes(error.status))) return;
    showEventUsage(null);
    if (error.status === 401 || error.status === 403) {
      list.replaceChildren();
      status.textContent = 'Access to these alerts has expired or changed. Reload the workspace to check your session.';
      return;
    }
    status.textContent = list.children.length
      ? 'Refresh failed. These alerts are from the last successful check. Use Refresh alerts to try again.'
      : 'Open alerts could not be checked. Use Refresh alerts to try again.';
  } finally {
    if (request === attentionRequest) button.disabled = false;
  }
}
function siteRemoval(site, card) {
  const box = document.createElement('details');
  box.className = 'site-removal';
  const summary = document.createElement('summary');
  summary.textContent = 'Remove website';
  summary.setAttribute('aria-label', 'Remove website ' + site.domain);
  const explanation = document.createElement('p');
  explanation.textContent = 'Remove the sensor from your application first. This deletes the website’s keys and live monitoring history. Your account and other websites stay in place. Backup copies expire under the operator’s retention policy.';
  const form = document.createElement('form');
  function field(name, label, type) {
    const wrapper = document.createElement('label');
    wrapper.textContent = label;
    const input = document.createElement('input');
    input.name = name;
    input.type = type;
    input.required = true;
    input.autocomplete = type === 'password' ? 'current-password' : 'off';
    input.maxLength = type === 'password' ? 128 : 253;
    if (type === 'password') input.minLength = 12;
    wrapper.append(input);
    return wrapper;
  }
  const submit = document.createElement('button');
  submit.className = 'danger';
  submit.type = 'submit';
  submit.textContent = 'Permanently remove website';
  const status = document.createElement('p');
  status.setAttribute('role', 'status');
  status.setAttribute('aria-live', 'polite');
  form.append(field('password', 'Current password', 'password'),
              field('confirmation', 'Type ' + site.domain + ' to confirm', 'text'), submit, status);
  box.append(summary, explanation, form);
  form.addEventListener('submit', async event => {
    event.preventDefault();
    if (submit.disabled) return;
    const requestCsrf = csrf;
    const body = Object.fromEntries(new FormData(form));
    submit.disabled = true;
    status.textContent = 'Removing website and monitoring history…';
    try {
      await api('sites/' + encodeURIComponent(site.id) + '/delete', body);
      if (csrf !== requestCsrf) return;
      removedSites.add(site.id);
      for (const [panel, list] of [['issued-keys', 'issued-keys-list'], ['installation', 'installation-list']]) {
        const container = node(list);
        for (const item of [...container.children]) {
          if (item.getAttribute('data-site-id') === site.id) item.remove();
        }
        node(panel).hidden = !container.children.length;
      }
      node('issued-keys-status').textContent = '';
      card.remove();
      node('message').textContent = site.domain + ' and its monitoring history were removed.';
      const heading = node('sites-heading');
      heading.tabIndex = -1;
      heading.focus();
      node('attention-items').replaceChildren();
      refreshAttention();
      await refreshSites();
    } catch (error) {
      if (csrf === requestCsrf) status.textContent = error.message;
    } finally {
      form.reset();
      submit.disabled = false;
    }
  });
  return box;
}

function scanSettings(site, path) {
  const settings = document.createElement('details');
  const summary = document.createElement('summary');
  function showSchedule() {
    summary.textContent = 'Scan settings · ' + (site.daily_scans ? 'Daily when verified' : 'Manual only');
    summary.setAttribute('aria-label', summary.textContent + ' for ' + site.domain);
  }
  showSchedule();
  const form = document.createElement('form');
  const label = document.createElement('label');
  label.textContent = 'DKIM selectors';
  const input = document.createElement('input');
  input.name = 'dkim_selectors';
  input.id = 'dkim-' + site.id;
  input.maxLength = 1269;
  input.autocomplete = 'off';
  input.spellcheck = false;
  input.value = Array.isArray(site.dkim_selectors) ? site.dkim_selectors.join(', ') : '';
  label.append(input);
  const help = document.createElement('p');
  help.id = 'dkim-help-' + site.id;
  help.textContent = 'Enter up to five selector names from your mail provider, separated by commas. Leave blank to skip DKIM checks.';
  input.setAttribute('aria-describedby', help.id);
  const save = document.createElement('button');
  save.type = 'submit';
  save.textContent = 'Save scan settings';
  const status = document.createElement('p');
  status.setAttribute('role', 'status');
  const schedule = document.createElement('label');
  schedule.className = 'daily-scans';
  schedule.textContent = 'Run daily scans while ownership is verified';
  const daily = document.createElement('input');
  daily.type = 'checkbox';
  daily.id = 'daily-scans-' + site.id;
  daily.checked = site.daily_scans === true;
  schedule.append(daily);
  const timing = document.createElement('p');
  timing.id = 'scan-timing-' + site.id;
  timing.textContent = 'Checks can start immediately once enabled and verified. Verification expires after seven days. Turning this off stops future scheduling. Queued scans can still finish.';
  daily.setAttribute('aria-describedby', timing.id);
  form.append(schedule, timing, label, help, save, status);
  settings.append(summary, form);
  form.addEventListener('submit', async event => {
    event.preventDefault();
    const selectors = input.value.split(/[\s,]+/).filter(Boolean);
    status.textContent = 'Saving scan settings…';
    daily.disabled = input.disabled = save.disabled = true;
    try {
      const result = await api(path + '/scan-settings', {dkim_selectors:selectors, daily_scans:daily.checked});
      daily.checked = site.daily_scans = result.daily_scans === true;
      showSchedule();
      input.value = result.dkim_selectors.join(', ');
      status.textContent = result.dkim_selectors.length
        ? 'Saved. Shield will check these selectors when a scan runs.'
        : 'Saved. Shield will skip DKIM when a scan runs.';
      status.textContent += daily.checked ? ' Daily scans enabled while verified.' : ' Manual scans only.';
    } catch (error) {
      status.textContent = error.message;
    } finally {
      daily.disabled = input.disabled = save.disabled = false;
    }
  });
  return settings;
}

function analyticsPolicy(site, path) {
  const panel = document.createElement('details');
  const summary = document.createElement('summary');
  const help = document.createElement('p');
  help.textContent = 'By default, complete wmcTrack page views and pings with simple private URLs appear as feed notes. Visitors can imitate this format. Choose strict alerts if your GET / handler might fetch a submitted URL. Use broader notes only if you know the tracker never fetches it.';
  const choice = document.createElement('select');
  choice.setAttribute('aria-label', 'Private analytics URL policy for ' + site.domain);
  for (const [value, label] of [['auto', 'Default · Note complete page views and pings'],
    ['strict', 'Strict · Alert on all private tracker URLs'], ['notes', 'Broader notes · Verified tracker only']]) {
    const option = document.createElement('option');
    option.value = value;
    option.textContent = label;
    choice.append(option);
  }
  const status = document.createElement('p');
  status.setAttribute('role', 'status');
  function render(notes) {
    site.analytics_default = notes === null;
    site.analytics_only = notes === true;
    choice.value = site.analytics_default ? 'auto' : notes ? 'notes' : 'strict';
    summary.textContent = 'Private analytics URLs · ' + (site.analytics_default ? 'Default' : notes ? 'Feed notes' : 'Strict');
  }
  const current = () => site.analytics_default ? null : site.analytics_only === true;
  render(current());
  choice.addEventListener('change', async () => {
    choice.disabled = true;
    status.textContent = 'Saving…';
    try {
      const saved = await api(path + '/analytics-policy', {
        analytics_only: choice.value === 'auto' ? null : choice.value === 'notes'
      });
      render(saved.analytics_only);
      status.textContent = 'Saved for ' + site.domain + '. Existing incidents are unchanged.';
    } catch (error) {
      render(current());
      status.textContent = error.message;
    } finally {
      choice.disabled = false;
    }
  });
  panel.append(summary, help, choice, status);
  return panel;
}

function canarySettings(site, path) {
  const settings = document.createElement('details');
  const summary = document.createElement('summary');
  summary.textContent = 'Canary paths';
  summary.setAttribute('aria-label', 'Canary paths for ' + site.domain);
  const form = document.createElement('form');
  const label = document.createElement('label');
  label.textContent = 'Decoy paths';
  const input = document.createElement('textarea');
  input.name = 'canary_paths';
  input.id = 'canary-' + site.id;
  input.rows = 3;
  input.maxLength = 40979;
  input.spellcheck = false;
  input.value = Array.isArray(site.canary_paths) ? site.canary_paths.join('\n') : '';
  label.append(input);
  const help = document.createElement('p');
  help.id = 'canary-help-' + site.id;
  help.textContent = 'Enter up to 20 unused paths, one per line. Leave blank to disable canary alerts. Shield monitors these paths without creating routes on your website.';
  input.setAttribute('aria-describedby', help.id);
  const save = document.createElement('button');
  save.type = 'submit';
  save.textContent = 'Save canary paths';
  const status = document.createElement('p');
  status.setAttribute('role', 'status');
  form.append(label, help, save, status);
  settings.append(summary, form);
  form.addEventListener('submit', async event => {
    event.preventDefault();
    const paths = input.value.split('\n').map(line => line.trim()).filter(Boolean);
    status.textContent = 'Saving canary paths…';
    input.disabled = save.disabled = true;
    try {
      const result = await api(path + '/canary-paths', {canary_paths:paths});
      input.value = result.canary_paths.join('\n');
      status.textContent = result.canary_paths.length
        ? 'Saved. Connected sensors pick up the paths on their next configuration refresh.'
        : 'Saved. Canary paths are disabled for this website.';
    } catch (error) {
      status.textContent = error.message;
    } finally {
      input.disabled = save.disabled = false;
    }
  });
  return settings;
}

async function refreshSites(verifySiteId) {
  const request = ++sitesRequest;
  node('sites-status').textContent = 'Loading websites…';
  let sites;
  try {sites = await api('sites');}
  catch (error) {
    if (request !== sitesRequest) return;
    node('sites-status').textContent = 'Your websites could not be refreshed. Any websites shown below may be out of date. ' + error.message + ' Use Refresh websites to try again.';
    return;
  }
  if (request !== sitesRequest) return;
  node('sites-status').textContent = sites.length ? sites.length + (sites.length === 1 ? ' website in your workspace' : ' websites in your workspace') : '';
  node('sites').replaceChildren();
  if (verifySiteId && !sites.some(site => site.id === verifySiteId)) {
    node('sites-status').textContent = 'The requested website is unavailable in this workspace.';
  }
  if (!sites.length) {
    const empty = document.createElement('div'); empty.className = 'site-empty';
    const title = document.createElement('h3'); title.textContent = 'Start with one website.';
    const description = document.createElement('p'); description.textContent = 'Enter a hostname above to set up request monitoring or domain scans.';
    empty.append(title, description); node('sites').append(empty);
  }
  for (const site of sites) {
    const link = document.createElement('a'); link.className = 'site-link';
    link.href = '/app/sites/' + encodeURIComponent(site.id); link.textContent = 'Open dashboard →';
    link.setAttribute('aria-label', 'Open dashboard for ' + site.domain);
    const card = document.createElement('section'); card.className = 'account-card site-card';
    const title = document.createElement('h3'); title.textContent = site.domain;
    const header = document.createElement('div'); header.className = 'site-card-header'; header.append(title, link);
    link.id = 'site-dashboard-' + site.id;
    const state = document.createElement('p'); state.className = 'site-state';
    function updateSiteState() {
      const verification = site.verified ? 'Domain verified for scans'
        : site.verification_status === 'expired' ? 'Domain verification expired' : 'Domain verification needed for scans';
      const heartbeatSummary = site.last_heartbeat
        ? 'Heartbeat last received ' + new Date(site.last_heartbeat).toLocaleString()
        : 'Awaiting first sensor heartbeat';
      state.textContent = verification + ' · ' + (site.scan_only ? 'Domain scans only' : heartbeatSummary);
    }
    updateSiteState();
    card.append(header, state);
    const connection = document.createElement('button'); connection.className = 'secondary'; connection.textContent = 'Check sensor connection';
    const connectionPanel = document.createElement('section'); connectionPanel.setAttribute('aria-live', 'polite');
    connection.setAttribute('aria-label', 'Check sensor connection for ' + site.domain);
    connectionPanel.id = 'connection-' + site.id;
    connectionPanel.hidden = true;
    connectionPanel.setAttribute('role', 'region');
    connectionPanel.setAttribute('aria-label', 'Sensor connection for ' + site.domain);
    connection.setAttribute('aria-controls', connectionPanel.id);
    connection.setAttribute('aria-expanded', 'false');
    connection.addEventListener('click', async () => {
      connection.disabled = true;
      connection.setAttribute('aria-expanded', 'true');
      connectionPanel.hidden = false;
      connectionPanel.setAttribute('aria-busy', 'true');
      connectionPanel.textContent = 'Checking sensor connection…';
      try {
        const status = await api('sites/' + encodeURIComponent(site.id) + '/connection');
        site.last_heartbeat = status.last_heartbeat;
        updateSiteState();
        connectionPanel.replaceChildren();
        const title = document.createElement('h3'); title.textContent = 'Sensor connection check';
        const steps = document.createElement('ol'); steps.className = 'connection-checks';
        const heartbeat = {
          waiting: 'No heartbeat yet. Start your application with the middleware installed and wait up to one minute.',
          reporting: 'Heartbeat received within three minutes. A sensor can reach Shield.',
          overdue: 'Heartbeat overdue. Check that your application is running and can reach the Shield URL.'
        };
        if (status.recent_event_received) {
          heartbeat.waiting = 'Request telemetry reached Shield in the past three minutes. The first heartbeat may take up to one minute.';
          heartbeat.overdue = 'Request telemetry reached Shield in the past three minutes, but the heartbeat is overdue. Check the sensor sender if this continues.';
        }
        const processing = {
          waiting: 'No request events received yet. Visit a route in your instrumented application and check again after a few seconds.',
          pending: 'The latest received event is waiting for processing. Check again shortly.',
          processed: 'The latest received event has been processed. A normal request may produce no incident.',
          delayed: 'The latest received event has waited over one minute. Contact the Shield operator to check workers and the queue.'
        };
        if (status.latest_event_processing === 'processed' && !status.recent_event_received) {
          processing.processed = 'The last recorded request arrived more than three minutes ago and has since been processed.';
          if (status.active_key) processing.processed += ' Visit your instrumented application and check again to confirm a new event arrives.';
        }
        if (!status.active_key) {
          heartbeat.reporting = 'The latest heartbeat is recent. New telemetry requires an active key.';
          processing.waiting = 'No request events received yet. Create and install a replacement key before testing.';
        }
        let processingMessage = processing[status.latest_event_processing];
        if (status.processing_delayed) {
          processingMessage = 'An accepted event has waited over one minute for processing. Contact the Shield operator to check workers and the queue.';
        } else if (status.oldest_pending_at && status.latest_event_processing === 'processed') {
          processingMessage = 'The latest event was processed. An earlier event is still waiting for processing.';
        }
        const messages = [status.active_key ? 'An active sensor key is available. Use the key assigned to this website.' : 'All sensor keys are revoked. Create a replacement key and update your application.', heartbeat[status.heartbeat], processingMessage];
        if (status.delivery_issue) {
          const issue = status.delivery_issue;
          messages.push('Last delivery issue reported ' + new Date(issue.received_at).toLocaleString() +
            '. Skipped when the buffer filled: ' + issue.overflow + '. Delivery unconfirmed: ' + issue.unconfirmed +
            '. Open Sensor health for details.');
        }
        const baseline = status.current_hour_baseline;
        if (baseline) {
          messages.push(baseline.ready
            ? 'Traffic baseline ready for the current UTC hour. Shield has data from all seven matching hours.'
            : 'Traffic baseline is still learning for the current UTC hour. ' + baseline.observed_days + ' of 7 matching hours have data.');
        }
        for (const message of messages) {
          const step = document.createElement('li'); step.textContent = message; steps.append(step);
        }
        const stamp = document.createElement('p'); stamp.textContent = 'Checked ' + new Date(status.checked_at).toLocaleString() + '. Latest heartbeat: ' + (status.last_heartbeat ? new Date(status.last_heartbeat).toLocaleString() : 'none') + '. Latest event received: ' + (status.last_event_received_at ? new Date(status.last_event_received_at).toLocaleString() : 'none') + '.';
        const help = document.createElement('p'); help.textContent = 'If events are missing, check the Shield URL, sensor key and site salt, then restart your application. ';
        const guide = document.createElement('a');
        guide.href = '/app/install#prepare';
        guide.target = '_blank';
        guide.rel = 'noopener';
        guide.textContent = 'Open setup and HTTPS instructions (new tab)';
        help.append(guide);
        connectionPanel.append(title, steps, stamp, help);
      } catch (error) {connectionPanel.textContent = error.message;}
      finally {connection.disabled = false; connectionPanel.setAttribute('aria-busy', 'false');}
    });
    const manage = document.createElement('button'); manage.className = 'secondary'; manage.textContent = 'Manage sensor keys';
    const panel = document.createElement('div');
    manage.setAttribute('aria-label', 'Manage sensor keys for ' + site.domain);
    panel.id = 'keys-' + site.id;
    panel.setAttribute('role', 'region');
    panel.setAttribute('aria-label', 'Sensor keys for ' + site.domain);
    manage.setAttribute('aria-controls', panel.id);
    const keyStatus = document.createElement('p'); keyStatus.setAttribute('role', 'status'); keyStatus.setAttribute('aria-atomic', 'true');
    keyStatus.setAttribute('aria-live', 'polite');
    manage.addEventListener('click', async () => {
      manage.disabled = true;
      keyStatus.textContent = 'Loading sensor keys for ' + site.domain + '…';
      try {
        const sitePath = 'sites/' + encodeURIComponent(site.id);
        const path = sitePath + '/keys';
        const keys = await api(path); panel.replaceChildren();
        keyStatus.textContent = keys.length + (keys.length === 1 ? ' sensor key' : ' sensor keys') + ' for ' + site.domain;
        const active = keys.filter(key => !key.revoked);
        if (active.length) {
          const hint = document.createElement('p');
          hint.textContent = 'For a planned rotation, update SHIELD_API_KEY on every server and keep SHIELD_SALT unchanged. Restart, then reopen Manage sensor keys. Look for a recent heartbeat on the new prefix before revoking the old key. Check each server separately. Revoke an exposed key immediately.';
          panel.append(hint);
        }
        for (const key of keys) {
          const row = document.createElement('div');
          row.className = 'sensor-key-row';
          const label = document.createElement('strong');
          label.textContent = 'dxs_' + key.prefix + '_… · ' + (key.revoked ? 'Revoked' : 'Active');
          const evidence = document.createElement('span');
          evidence.textContent = key.last_heartbeat
            ? 'Last heartbeat ' + new Date(key.last_heartbeat).toLocaleString()
            : 'No heartbeat recorded for this key';
          if (key.created_at) evidence.textContent += ' · Created ' + new Date(key.created_at).toLocaleString();
          row.append(label, evidence);
          if (key.recent_heartbeat && !key.revoked) {
            const badge = document.createElement('span');
            badge.className = 'key-recent';
            badge.textContent = 'Heartbeat within 3 minutes of this check';
            row.append(badge);
          }
          if (!key.revoked) {
            const revoke = document.createElement('button'); revoke.className = 'secondary'; revoke.textContent = 'Revoke';
            revoke.setAttribute('aria-label', 'Revoke key dxs_' + key.prefix + '_… for ' + site.domain);
            revoke.addEventListener('click', async () => {
              const warning = active.length === 1
                ? 'This is the last active key. Revoking it stops new sensor reports until a replacement is installed.'
                : !active.some(other => other.id !== key.id && other.recent_heartbeat)
                  ? 'No other active key showed a recent heartbeat at the last check. Reporting may stop.'
                  : 'Any server still using this key will stop reporting.';
              if (!confirm('Revoke dxs_' + key.prefix + '_… for ' + site.domain + '? ' + warning)) return;
              revoke.disabled = true;
              try {
                await api(path + '/' + key.id + '/revoke', {});
                removeSavedKey(site.id, key.prefix);
                row.replaceChildren();
                row.textContent = 'dxs_' + key.prefix + '_… · Revoked';
                manage.click();
              } catch (error) {keyStatus.textContent = error.message; revoke.disabled = false;}
            }); row.append(revoke);
          }
          panel.append(row);
        }
        const create = document.createElement('button');
        create.textContent = site.scan_only ? 'Create sensor key' : 'Create replacement key';
        create.setAttribute('aria-label', create.textContent + ' for ' + site.domain);
        create.addEventListener('click', async () => {
          create.disabled = true;
          const issuanceCsrf = csrf;
          try {
            const issued = await api(path, {}); const secret = document.createElement('pre');
            if (csrf !== issuanceCsrf || removedSites.has(site.id)) return;
            if (issued.site_salt) {
              const heading = showInstallation(site.domain, site.id, issued);
              await refreshSites();
              if (csrf === issuanceCsrf && !removedSites.has(site.id)) heading.focus();
              return;
            }
            secret.textContent = 'Save this key now; it is shown once:\n' + issued.api_key;
            const saved = document.createElement('section');
            saved.setAttribute('data-site-id', site.id);
            const heading = document.createElement('h3'); heading.textContent = site.domain;
            const reminder = document.createElement('p');
            reminder.textContent = 'Update SHIELD_API_KEY on each server, keep the current site salt and restart. Check this prefix in Manage sensor keys before retiring an older key.';
            saved.append(heading, secret, reminder);
            addDismissKey(saved, 'issued-keys', site.id, site.domain, issued.api_key);
            node('issued-keys-list').append(saved);
            node('issued-keys').hidden = false;
            node('issued-keys-status').textContent = 'Replacement key created for ' + site.domain + '. Save it before leaving this page.';
            node('issued-keys').scrollIntoView({block:'start'});
            create.remove();
            keyStatus.textContent = 'Replacement key created. Save the private key shown below; it is displayed once.';
          } catch (error) {node('message').textContent = error.message; create.disabled = false;}
        }); panel.append(create);
        if (!site.scan_only && !keys.some(key => !key.revoked)) {
          const scanOnly = document.createElement('button'); scanOnly.className = 'secondary';
          scanOnly.textContent = 'Use domain scans only';
          scanOnly.setAttribute('aria-label', 'Use domain scans only for ' + site.domain);
          scanOnly.addEventListener('click', async () => {
            const session = csrf;
            scanOnly.disabled = true;
            try {
              await api(sitePath + '/scan-only', {});
              if (csrf !== session || removedSites.has(site.id)) return;
              await refreshSites();
              if (csrf !== session || removedSites.has(site.id)) return;
              node('sites-status').textContent = site.domain + ' is now set up for domain scans only.';
              node(link.id)?.focus();
            } catch (error) {keyStatus.textContent = error.message;}
            finally {scanOnly.disabled = false;}
          });
          panel.append(scanOnly);
        }
      } catch (error) {keyStatus.textContent = 'Sensor keys could not be loaded for ' + site.domain + '. ' + error.message;}
      finally {manage.disabled = false;}
    });
    const verify = document.createElement('button'); verify.className = 'secondary'; verify.textContent = site.verified ? 'Run security scan' : 'Verify domain & scan';
    verify.setAttribute('aria-label', verify.textContent + ' for ' + site.domain);
    const verificationPanel = document.createElement('div');
    verificationPanel.id = 'verification-' + site.id;
    verify.setAttribute('aria-controls', verificationPanel.id);
    const status = document.createElement('p');
    status.setAttribute('role', 'status');
    verificationPanel.append(status);
    const path = 'sites/' + encodeURIComponent(site.id);
    async function scan(initiator) {
      const focused = document.activeElement === initiator;
      initiator.disabled = true;
      status.textContent = 'Requesting a security scan…';
      try {
        const queued = await api(path + '/scans', {});
        const results = document.createElement('a');
        results.href = '/app/' + path + '#scan-' + encodeURIComponent(queued.scan_id);
        results.textContent = 'View scan status';
        results.setAttribute('aria-label', 'View scan status for ' + site.domain);
        status.textContent = 'Scan requested. ';
        status.append(results);
      } catch (error) {
        if (error.verificationRequired === 'expired' || error.verificationRequired === 'unverified') {
          site.verified = false;
          site.verification_status = error.verificationRequired;
          updateSiteState();
          showVerification(true);
          status.textContent = 'Confirm your published domain proof before requesting another scan.';
        } else if (error.status === 429 && error.retryAfterSeconds > 0) {
          const minutes = Math.ceil(error.retryAfterSeconds / 60);
          const wait = error.retryAfterSeconds < 60 ? 'less than a minute' : minutes + (minutes === 1 ? ' minute' : ' minutes');
          const history = document.createElement('a');
          history.href = '/app/' + path + '#scans';
          history.textContent = 'View scan history';
          history.setAttribute('aria-label', 'View scan history for ' + site.domain);
          status.textContent = 'Try again in ' + wait + '. ';
          status.append(history);
        } else {
          status.textContent = error.message;
        }
      } finally {
        initiator.disabled = false;
        if (focused && document.activeElement === document.body) initiator.focus();
      }
    }
    verify.addEventListener('click', async () => {
      if (site.verified) return scan(verify);
      if (verify.getAttribute('aria-expanded') === 'true') {
        verificationPanel.hidden = true;
        verify.setAttribute('aria-expanded', 'false');
        return;
      }
      verificationPanel.hidden = false;
      verify.setAttribute('aria-expanded', 'true');
    });
    function showVerification(expanded = false) {
      verify.textContent = 'Verify domain & scan';
      verify.setAttribute('aria-label', verify.textContent + ' for ' + site.domain);
      verificationPanel.hidden = !expanded;
      verify.setAttribute('aria-expanded', String(expanded));
      verificationPanel.replaceChildren(status);
      const instructions = document.createElement('p');
      const firstProof = site.proof_revision === 'none';
      instructions.textContent = firstProof
        ? 'Generate a proof, publish it on your website, then return here to confirm ownership.'
        : 'Already published a Shield proof? Confirm it here. Generate a new proof only if you need to replace it.';
      const publishedFile = document.createElement('a');
      publishedFile.textContent = 'Open the public proof file';
      publishedFile.href = `https://${site.domain}/.well-known/detexis-shield.txt`;
      publishedFile.target = '_blank';
      publishedFile.rel = 'noopener noreferrer';
      publishedFile.setAttribute('aria-label', `Open the public proof file for ${site.domain} (new tab)`);
      const publishedFileRow = document.createElement('p');
      publishedFileRow.append(publishedFile);
      const help = document.createElement('details');
      const summary = document.createElement('summary');
      summary.textContent = 'Publish a verification file or fix a 404';
      const steps = document.createElement('ol');
      const guidance = [
        'Download the proof and place detexis-shield.txt inside a folder named .well-known at the root of the published site.',
        'Using Vite? Save it as public/.well-known/detexis-shield.txt and rebuild. Check that the file appears in dist/.well-known/ before publishing.',
      ];
      if (site.domain.endsWith('.netlify.app')) {
        guidance.push('Using Netlify Drop? Upload the entire rebuilt site folder (usually dist) to the existing Netlify project for ' + site.domain + '. Include all site files so the deployment keeps your pages.');
      }
      guidance.push('Open the public proof file above. It should show only the proof value. A 404 means the file is missing at that address. If you see your homepage, check redirects and single-page app rewrites.',
        'Once the value matches, choose Confirm published proof. Keep the file in future deployments for rechecks. Never publish a sensor key or salt.');
      for (const text of guidance) {
        const item = document.createElement('li');
        item.textContent = text;
        steps.append(item);
      }
      help.append(summary, steps);
      const proof = document.createElement('pre'); proof.hidden = true;
      proof.tabIndex = 0;
      proof.setAttribute('role', 'region');
      proof.setAttribute('aria-label', 'Ownership proof for ' + site.domain);
      const download = document.createElement('a');
      download.textContent = 'Download verification file';
      download.setAttribute('aria-label', download.textContent + ' for ' + site.domain);
      download.download = 'detexis-shield.txt';
      const archive = document.createElement('a');
      archive.textContent = 'Download .well-known folder (ZIP)';
      archive.setAttribute('aria-label', archive.textContent + ' for ' + site.domain);
      archive.download = 'detexis-proof-' + site.domain + '.zip';
      const publish = document.createElement('div');
      publish.className = 'proof-downloads';
      publish.hidden = true;
      const note = document.createElement('p');
      note.textContent = 'Extract the ZIP into your website root or Vite public folder. Rebuild and publish the complete site. Never deploy the ZIP by itself.';
      publish.append(download, archive, note);
      const replace = document.createElement('label');
      replace.className = 'proof-replace';
      const consent = document.createElement('input');
      consent.type = 'checkbox';
      consent.setAttribute('aria-label', 'Allow proof replacement for ' + site.domain);
      const warning = document.createElement('span');
      warning.textContent = 'Replace my current proof. The old file and DNS value will stop working.';
      replace.append(consent, warning);
      replace.hidden = !site.proof_revision || firstProof;
      download.hidden = true;
      const generate = document.createElement('button'); generate.textContent = 'Generate new proof';
      const confirmOwnership = document.createElement('button'); confirmOwnership.textContent = 'Confirm published proof';
      generate.setAttribute('aria-label', 'Generate new proof for ' + site.domain);
      confirmOwnership.setAttribute('aria-label', 'Confirm published proof for ' + site.domain);
      function renderProofSteps() {
        verificationPanel.replaceChildren(status, instructions);
        if (replace.hidden) verificationPanel.append(generate);
        verificationPanel.append(proof, publish, publishedFileRow, confirmOwnership, help);
        if (!replace.hidden) verificationPanel.append(replace, generate);
      }
      function updateProofControls() {
        generate.disabled = !replace.hidden && !consent.checked;
        confirmOwnership.disabled = site.proof_revision === 'none';
      }
      consent.addEventListener('change', updateProofControls);
      updateProofControls();
      async function verifyAction(action) {
        consent.disabled = true;
        generate.disabled = true;
        confirmOwnership.disabled = true;
        try {
          await action();
        } catch (error) {
          status.textContent = error.status === 429 && error.retryAfterSeconds > 0
            ? `Try again in ${Math.ceil(error.retryAfterSeconds)} seconds.`
            : error.message;
        } finally {
          consent.disabled = false;
          updateProofControls();
        }
      }
      generate.addEventListener('click', () => verifyAction(async () => {
        status.textContent = 'Generating a new ownership proof…';
        const challenge = await api(path + '/verification', {expected_revision: site.proof_revision});
        site.proof_revision = challenge.proof_revision;
        consent.checked = false;
        replace.hidden = false;
        publish.hidden = false;
        archive.hidden = note.hidden = !challenge.archive_base64;
        if (challenge.archive_base64) archive.href = 'data:application/zip;base64,' + challenge.archive_base64;
        instructions.textContent = 'Publish either the TXT record or the HTTPS file, then confirm below. Download the file before leaving this page if you need it.';
        proof.textContent = 'TXT name: ' + challenge.record + '\nValue: ' + challenge.value + '\nAlternative HTTPS file: ' + challenge.http_url;
        download.href = 'data:text/plain;charset=utf-8,' + encodeURIComponent(challenge.value + '\n');
        proof.hidden = false;
        download.hidden = false;
        renderProofSteps();
        if (document.activeElement === document.body) download.focus();
        status.textContent = 'Proof generated for ' + site.domain + '.';
      }));
      confirmOwnership.addEventListener('click', () => verifyAction(async () => {
        status.textContent = 'Checking the published proof…';
        await api(path + '/verify', {});
        site.verified = true;
        site.verification_status = 'verified';
        updateSiteState();
        verify.textContent = 'Run security scan';
        verify.setAttribute('aria-label', 'Run security scan for ' + site.domain);
        verify.removeAttribute('aria-expanded');
        status.textContent = 'Ownership verified. You can now request a security scan.';
        verificationPanel.replaceChildren(status);
        verify.focus();
      }));
      renderProofSteps();
    }
    const verifyNow = site.id === verifySiteId;
    if (!site.verified) showVerification(verifyNow);
    if (!site.scan_only) card.append(connection);
    card.append(manage, verify);
    if (!site.scan_only) card.append(connectionPanel);
    card.append(keyStatus, panel, verificationPanel, scanSettings(site, path));
    if (!site.scan_only) card.append(canarySettings(site, path), analyticsPolicy(site, path));
    card.append(siteRemoval(site, card));
    node('sites').append(card);
    if (verifyNow) verify.focus();
  }
}

function removeSavedKey(siteId, prefix) {
  for (const id of ['installation', 'issued-keys']) {
    const list = node(id + '-list');
    for (const section of [...list.children]) {
      if (section.getAttribute('data-site-id') !== siteId || section.getAttribute('data-prefix') !== prefix) continue;
      section.replaceChildren();
      section.remove();
    }
    if (!list.children.length) {
      node(id).hidden = true;
      if (id === 'issued-keys') node('issued-keys-status').textContent = '';
    }
  }
}

function addDismissKey(section, id, siteId, domain, raw) {
  const prefix = raw.split('_')[1];
  section.setAttribute('data-prefix', prefix);
  const dismiss = document.createElement('button');
  dismiss.className = 'secondary';
  dismiss.textContent = 'I saved these credentials · Clear from page';
  dismiss.setAttribute('aria-label', 'Clear saved credentials for ' + domain + ' dxs_' + prefix + '_… from this page');
  dismiss.addEventListener('click', () => {
    removeSavedKey(siteId, prefix);
    const remaining = node(id + '-list').children[0];
    const next = remaining?.querySelector('button') || node('refresh-sites');
    next.focus();
  });
  section.append(dismiss);
}

function showInstallation(domain, siteId, credentials) {
  const section = document.createElement('section');
  section.setAttribute('data-site-id', siteId);
  const heading = document.createElement('h3');
  heading.textContent = domain;
  heading.tabIndex = -1;
  const values = document.createElement('pre');
  values.textContent = 'SHIELD_URL=' + location.origin + '\nSHIELD_API_KEY=' + credentials.api_key
    + '\nSHIELD_SALT=' + credentials.site_salt;
  section.append(heading, values);
  addDismissKey(section, 'installation', siteId, domain, credentials.api_key);
  node('installation-list').append(section);
  node('installation').hidden = false;
  return heading;
}
node('refresh-attention').addEventListener('click', () => refreshAttention());
window.setInterval?.(() => {
  if (canUpdateAlerts() && !node('refresh-attention').disabled) refreshAttention(true);
}, 60000);
node('copy-recovery-code').addEventListener('click', async () => {
  const value = node('recovery-value');
  const button = node('copy-recovery-code');
  const status = node('copy-recovery-status');
  const code = value.textContent;
  if (!code || button.disabled || node('recovery-secret').hidden) return;
  button.disabled = true;
  status.textContent = '';
  try {
    await navigator.clipboard.writeText(code);
    if (value.textContent === code) status.textContent = 'Copied. Paste into your password manager, then clear your clipboard.';
  } catch {
    if (value.textContent !== code) return;
    status.textContent = 'Copy unavailable. Select the code above and copy it manually.';
    const selection = window.getSelection?.();
    if (selection) selection.selectAllChildren(value);
  } finally {
    if (value.textContent === code) button.disabled = false;
  }
});
node('dismiss-recovery-code').addEventListener('click', () => {
  clearRecoveryCode();
  node('sites-heading').focus();
  node('message').textContent = 'Recovery code hidden. You can generate a replacement in account recovery settings.';
});
node('refresh-sites').addEventListener('click', async () => {
  node('refresh-sites').disabled = true;
  try {await refreshSites();}
  finally {node('refresh-sites').disabled = false;}
});
function siteHostname(value) {
  const raw = value.trim();
  const invalid = new Error('Enter a hostname or an HTTP or HTTPS address without credentials or a custom port.');
  if (!raw || /[\s\\\x00-\x1f]/.test(raw)) throw invalid;
  const address = /^https?:\/\//i.test(raw) ? raw : 'https://' + raw;
  const authority = address.slice(address.indexOf('://') + 3).split(/[/?#]/)[0];
  if (!authority || /[@%]|:$/.test(authority)) throw invalid;
  let url;
  try { url = new URL(address); } catch { throw invalid; }
  const host = url.hostname.replace(/\.$/, '');
  if (url.username || url.password || url.port || host.length > 253 || !host.includes('.') ||
      /^[\d.]+$/.test(host) || !host.split('.').every(label =>
        /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label))) throw invalid;
  return host;
}

node('site-form').addEventListener('change', event => {
  const field = event.target;
  if (field.name !== 'domain') return;
  try {
    const host = siteHostname(field.value);
    field.value = host;
    node('site-feedback').textContent = 'Website selected · ' + host;
  } catch (error) {
    node('site-feedback').textContent = error.message;
  }
});
node('site-form').addEventListener('reset', () => { node('site-feedback').textContent = ''; });

for (const id of ['auth-form','site-form','recover-form','recovery-form','password-form']) node(id).addEventListener('submit', async event => {
  event.preventDefault(); node('message').textContent = '';
  node('auth-feedback').textContent = '';
  const buttons = [...event.target.querySelectorAll('button')]; buttons.forEach(b => b.disabled = true);
  if (id === 'password-form') changingPassword = true;
  try {
    const body = Object.fromEntries(new FormData(event.target));
    if (id === 'auth-form') {
      const action = event.submitter?.value || event.target.dataset?.action || (body.invite_code ? 'register' : 'login');
      if (action !== 'register') delete body.invite_code;
      const session = await api(action, body);
      event.target.reset();
      await showWorkspace(session);
    } else if (id === 'recover-form') {
      const loading = showWorkspace(await api('recover', body));
      event.target.reset();
      node('message').textContent = 'Account recovered. Other sessions were signed out. Save your replacement recovery code; the previous code has expired.';
      await loading;
    } else if (id === 'password-form') {
      const loading = showWorkspace(await api('password', body));
      event.target.reset();
      node('message').textContent = 'Password changed. Other sessions were signed out. Save your replacement recovery code.';
      await loading;
    } else if (id === 'recovery-form') {
      const issued = await api('recovery-code', body);
      event.target.reset();
      showRecoveryCode(issued.recovery_code);
      node('message').textContent = 'Recovery code replaced. Save the new code; the previous code has expired.';
    } else {
      const creationCsrf = csrf;
      body.domain = siteHostname(body.domain);
      const data = await api('sites', body);
      if (csrf !== creationCsrf || removedSites.has(data.id)) return;
      event.target.reset();
      if (!data.api_key) {
        await refreshSites(data.id);
        return;
      }
      const heading = showInstallation(data.domain, data.id, data);
      await refreshSites();
      if (csrf === creationCsrf) heading.focus();
    }
  } catch (error) {
    const inAuth = (id === 'auth-form' || id === 'recover-form') && !node('auth').hidden;
    node(inAuth ? 'auth-feedback' : 'message').textContent = error.message;
  }
  finally {
    if (id === 'password-form') changingPassword = false;
    buttons.forEach(b => b.disabled = false);
  }
});
function mailActions(formId, sendId, feedbackId, reset) {
  const form = node(formId);
  if (!form) return;
  const status = node(feedbackId);
  async function run(send) {
    if (reset && send && !form.elements.email.reportValidity()) return;
    const buttons = form.querySelectorAll('button');
    buttons.forEach(b => b.disabled = true);
    status.textContent = 'Working�';
    try {
      if (send) {
        const result = reset ? await api('email/request-reset', {email:form.elements.email.value})
                             : await api('email/send-verification', {});
        if (!result.verified) {
          status.textContent = reset ? 'If verified, check your inbox. Codes expire in 15 minutes.'
                                     : 'Check your inbox for a code. It expires in 15 minutes.';
          form.elements.code.focus();
          return;
        }
      } else {
        const result = await api(reset ? 'email/reset' : 'email/verify', Object.fromEntries(new FormData(form)));
        form.reset();
        if (reset) {
          status.textContent = '';
          await showWorkspace(result);
          return;
        }
      }
      form.hidden = true;
      status.textContent = 'Email verified. You can reset your password by email.';
    } catch (error) {
      status.textContent = error.message;
    } finally {
      buttons.forEach(b => b.disabled = false);
    }
  }
  node(sendId).addEventListener('click', () => run(true));
  form.addEventListener('submit', event => { event.preventDefault(); run(false); });
}
mailActions('mail-verify', 'send-verification', 'verify-status', false);
mailActions('mail-reset', 'request-reset', 'reset-status', true);
node('logout').addEventListener('click', async () => {try {await api('logout', {}); location.reload();} catch (error) {node('message').textContent = error.message;}});
node('delete-account-form').addEventListener('submit', async event => {
  event.preventDefault();
  const body = Object.fromEntries(new FormData(event.target));
  const fields = [...node('workspace').querySelectorAll('button, input')];
  const states = fields.map(field => field.disabled);
  fields.forEach(field => field.disabled = true);
  node('delete-status').textContent = 'Removing your account and monitoring history…';
  try {
    await api('account/delete', body);
    clearWorkspace();
    const heading = document.querySelector('.account-shell > h1');
    heading.textContent = 'Your account was deleted.';
    document.querySelector('.account-shell > .subtitle').textContent = 'Your sensor keys and saved workspace history were removed from the live database.';
    node('message').textContent = 'All sessions were signed out. Backup copies follow the operator’s retention policy.';
    heading.focus();
  } catch (error) {
    node('delete-status').textContent = error.message;
  }
  finally {
    fields.forEach((field, index) => field.disabled = states[index]);
    event.target.reset();
    if (!node('workspace').hidden) event.target.querySelector('[name=password]').focus();
  }
});
if (location.protocol !== 'https:') {
  node('message').textContent = 'Account actions require HTTPS. Open your Shield service’s HTTPS address to sign in, create an account or recover access. The installation and data-handling guides remain available here.';
  node('auth').querySelectorAll('input, button[type="submit"]').forEach(field => field.disabled = true);
} else {
  node('auth-controls').disabled = false;
  window.addEventListener('pagehide', clearRecoveryCode);
  window.addEventListener('focus', checkReturningSession);
  window.addEventListener('pageshow', event => {
    if (event.persisted) {
      clearRecoveryCode();
      checkReturningSession();
    }
  });
  api('session').then(showWorkspace).catch(error => {node('auth').hidden = false; if (error.status !== 401) node('message').textContent = error.message;});
}
