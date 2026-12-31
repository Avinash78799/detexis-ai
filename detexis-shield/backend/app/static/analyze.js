"use strict";
const el = id => document.getElementById(id);
let csrf = '';
let fileReady = false, fileScanning = false;
let submission = 0;
function node(tag, value) {const n = document.createElement(tag); n.textContent = value; return n;}
function result(id, title, review) {
  const heading = node('h3', title); heading.tabIndex = -1;
  const box = el(id); box.replaceChildren(heading); box.hidden = false;
  box.dataset.state = review ? 'review' : 'clear'; return box;
}
function wire(id, output, statusId, progress, action) {
  const form = el(id), verdict = el(output), status = el(statusId);
  const isFile = id === 'file-form', cloud = id === 'cloud-form';
  form.addEventListener('submit', async event => {
    event.preventDefault(); const data = new FormData(event.target);
    const attempt = ++submission;
    const fields = event.target.querySelector('fieldset'); fields.disabled = true;
    if (isFile) fileScanning = true;
    verdict.hidden = true; status.textContent = progress;
    let focus = event.submitter;
    try {
      await action(data);
      status.textContent = verdict.firstElementChild.textContent + '. Review the evidence below.';
      focus = verdict.firstElementChild;
    }
    catch(error) {
      status.textContent = error.message;
      if (cloud && error.status === 503) {
        status.textContent = 'Threatless did not return a usable verdict. No file was sent to the operator scanner.';
      }
      if (isFile && error.status === 503) {
        status.textContent = 'File scan did not return a verdict. Check scanner status before retrying.';
        await checkScanner();
      }
    }
    finally {
      if (isFile) fileScanning = false;
      if (cloud && form.elements?.threatless_scan) form.elements.threatless_scan.checked = false;
      fields.disabled = isFile && !fileReady;
      if (attempt === submission && (document.activeElement === document.body || form.contains(document.activeElement))) {
        (fields.disabled ? el('scanner-refresh') : focus)?.focus();
      }
    }
  });
  form.addEventListener((isFile || cloud) ? 'change' : 'input', event => {
    if (cloud && event.target?.name === 'file' && form.elements?.threatless_scan) {
      form.elements.threatless_scan.checked = false;
    }
    if (isFile && event.target?.name === 'file' && form.elements?.operator_scan) {
      form.elements.operator_scan.checked = false;
    }
    verdict.hidden = true;
    status.textContent = '';
  });
}
wire('request-form', 'request-result', 'request-status', 'Inspecting the request…', async data => {
  const value = await window.shieldApi('analyze/request', {path:data.get('path'), query:data.get('query'), user_agent:data.get('user_agent'), status:Number(data.get('status'))}, csrf);
  const box = result('request-result', value.findings.length ? 'Suspicious pattern detected' : 'No pattern detected', value.findings.length > 0);
  box.append(node('p', 'Engine: ' + value.engine + ' · Severity: ' + value.severity));
  if (value.notes?.includes('private_analytics_url')) {
    box.append(node('p', 'Private page URL in an analytics request. Check that your application only records the URL and does not fetch it.'));
  }
  if (value.advisory_enabled) {
    const note = value.advisory
      ? (value.advisory.above_threshold ? 'Above threshold' : 'Below threshold')
      : 'Unavailable';
    box.append(node('p', 'ML advisory · ' + note + '. This experimental URL model cannot confirm safety or trigger alerts.'));
  }
  for (const finding of value.findings) {
    const item = document.createElement('article');
    item.append(node('strong', finding.reason), node('p', finding.rule_id + ' · ' + finding.cwe + ' · ' + finding.owasp));
    box.append(item);
  }
  box.append(node('p', 'Next step: ' + (value.findings.length ? 'Review application logs and input handling. Confirm context before taking action.' : 'Continue monitoring; this checks a limited set of patterns.')),
    node('p', value.scope), node('p', value.limitations));
});
async function submitSample(data, cloud) {
  if (cloud && data.get('threatless_scan') !== 'yes') throw new Error('Confirm the cloud transfer first.');
  const file = data.get('file');
  if (!file || !file.size || file.size > 1048576) throw new Error('Choose a nonempty file no larger than 1 MiB.');
  const bytes = new Uint8Array(await file.arrayBuffer());
  let binary = ''; for (let i = 0; i < bytes.length; i += 8192) binary += String.fromCharCode(...bytes.subarray(i, i + 8192));
  const payload = {content_base64:btoa(binary)};
  if (cloud) payload.threatless_scan = true;
  else if (data.get('operator_scan') === 'yes') payload.operator_scan = true;
  const value = await window.shieldApi('analyze/file', payload, csrf);
  const titles = {signature_detected:'Signature detected', no_signature_detected:'No signature detected', needs_review:'Inspection needs review'};
  const box = result(cloud ? 'cloud-result' : 'file-result', titles[value.verdict] || 'No verdict available', value.verdict !== 'no_signature_detected');
  if (value.verdict === 'needs_review') {
    const explanations = {
      scan_limit:'The engine reported an inspection limit. Some content could not be checked. Ask the deployment operator how to review the file safely.',
      encrypted_content:'The engine reported encrypted content. Verify the sender and use your organization’s approved process for reviewing encrypted files.',
      heuristic_signal:'The engine flagged this file for review. Keep it closed while you confirm its source and investigate the signal.',
    };
    box.append(node('p', explanations[value.review_reason] || explanations.heuristic_signal));
  }
  if (value.signature) box.append(node('p', (value.verdict === 'needs_review' ? 'Engine signal: ' : 'Signature: ') + value.signature));
  box.append(node('p', 'Engine: ' + value.engine), node('p', 'Bytes submitted: ' + value.bytes), node('p', 'SHA-256'), node('code', value.sha256), node('p', value.limitations));
}
wire('file-form', 'file-result', 'file-status', 'Scanning the file…', data => submitSample(data, false));
if (el('cloud-form')) wire('cloud-form', 'cloud-result', 'cloud-status', 'Scanning with Threatless…', data => submitSample(data, true));
async function checkScanner() {
  el('scanner-refresh').disabled = true;
  try {
    const config = await window.shieldApi('analyze/capabilities');
    fileReady = config.file_scan === 'ready';
    const messages = {
      ready:'Scanner ready. Definitions updated: ' + config.signatures_updated_at + '. Status may be cached for five seconds.',
      not_configured:'File scanning needs operator setup. Request inspection is available.',
      stale_definitions:'Definitions are out of date. The operator needs to update the scanner. No file can be scanned yet.',
      checking:'Another readiness check is running. Check again shortly.',
      unavailable:'The file scanner is offline, starting or updating. Check again shortly. Request inspection remains available.',
    };
    el('file-capability').textContent = messages[config.file_scan] || messages.unavailable;
  } catch(error) {
    fileReady = false;
    el('file-capability').textContent = 'Unable to check the scanner. ' + error.message;
  } finally {
    el('file-form').querySelector('fieldset').disabled = !fileReady || fileScanning;
    el('scanner-refresh').disabled = false;
  }
}
el('scanner-refresh').addEventListener('click', checkScanner);
window.shieldApi('session').then(async session => {
  csrf = session.csrf_token; el('request-form').querySelector('fieldset').disabled = false;
  if (el('cloud-form')) el('cloud-form').querySelector('fieldset').disabled = false;
  el('message').textContent = ''; await checkScanner();
}).catch(error => el('message').textContent = error.message);

// Keep local report details out of API requests, URLs and persistent storage.
function projectFindings(data, known) {
  const rows = [];
  function add(name, problem, fix, ids = []) {
    if (typeof name !== 'string' || typeof problem !== 'string' || !Array.isArray(ids)) throw Error();
    const priority = ids.find(id => typeof id === 'string' && known.has(id));
    rows.push({name, problem, fix, priority});
  }
  if (Array.isArray(data.dependencies)) {
    for (const pkg of data.dependencies) {
      if (pkg.skip_reason) add(pkg.name, 'Skipped by auditor', 'Check this package manually.');
      else for (const issue of pkg.vulns) {
        const versions = issue.fix_versions || [];
        add(pkg.name, issue.id, versions.length ? 'Fixed versions: ' + versions.join(', ') : 'Check the upstream advisory.',
            [issue.id, ...(issue.aliases || [])]);
      }
    }
  } else if (data.auditReportVersion === 2 && data.vulnerabilities && !Array.isArray(data.vulnerabilities)) {
    for (const issue of Object.values(data.vulnerabilities)) {
      const ids = issue.via.flatMap(entry => typeof entry === 'object'
        ? (String(entry.title).match(/CVE-\d{4}-\d{4,12}/g) || []) : []);
      add(issue.name, issue.severity + ' · ' + issue.range,
          issue.fixAvailable?.version ? 'Review upgrade to ' + issue.fixAvailable.version : 'Review the package advisory.', ids);
    }
  } else if (Array.isArray(data.tests) && data.summary && Number.isInteger(data.exitcode)) {
    for (const item of data.tests) {
      if (['failed', 'error', 'xpassed'].includes(item.outcome)) add(item.nodeid, item.outcome, 'Review the test output locally.');
    }
    if (data.exitcode && !rows.length) add('Test run', 'Incomplete or failed', 'Check collection and runner errors.');
  } else if (Array.isArray(data)) {
    for (const issue of data) {
      if (typeof issue.filename !== 'string' || !Number.isInteger(issue.location?.row)) throw Error();
      add(issue.filename.split(/[\\/]/).pop(), issue.code + ' · line ' + issue.location.row, issue.message);
    }
  } else throw Error();
  return rows.sort((a,b) => Number(Boolean(b.priority)) - Number(Boolean(a.priority)));
}

function setupHunter(input) {
  const output = el('report-results'), status = el('report-status'), intel = el('intel-status');
  let revision = 0;
  function clear() {
    revision++;
    output.replaceChildren();
    status.textContent = intel.textContent = '';
  }
  el('clear-report').addEventListener('click', () => { clear(); input.value = ''; input.focus(); });
  input.addEventListener('change', async () => {
    clear();
    const id = revision, file = input.files[0];
    if (!file) return;
    if (file.size > 2097152) { status.textContent = 'Choose a report under 2 MiB.'; return; }
    status.textContent = 'Reading locally…';
    try {
      const report = JSON.parse(await file.text());
      if (id !== revision) return;
      const feed = await window.shieldApi('analyze/intelligence').catch(() => ({ids:[]}));
      if (id !== revision) return;
      const rows = projectFindings(report, new Set(feed.ids));
      const stale = feed.stale || Date.now() - Date.parse(feed.released) > 7 * 86400000;
      intel.textContent = !feed.ids.length ? 'CISA catalog unavailable. Exploitation status unknown.'
        : (stale ? 'Older or cached catalog. Recheck before acting. ' : '') +
          'CISA catalog published ' + feed.released.slice(0,10) + ' · checked ' + feed.checked.slice(0,10);
      status.textContent = rows.length + ' findings · ' + rows.filter(row => row.priority).length +
        ' known exploitation matches. ' + (rows.length > 100 ? 'Showing the first 100. ' : '') +
        'Coverage depends on this report. Missing matches do not establish safety.';
      for (const row of rows.slice(0,100)) {
        const card = node('article','');
        card.className = 'analysis-result';
        card.dataset.state = 'review';
        if (row.priority) card.append(node('strong','Prioritize · known exploitation · ' + row.priority));
        card.append(node('h3',row.name.slice(0,150)),node('p',row.problem.slice(0,240)),
                    node('p',String(row.fix).slice(0,280)));
        output.append(card);
      }
    } catch {
      if (id !== revision) return;
      clear();
      status.textContent = 'Could not read this report. Check the format and use a supported JSON file.';
    }
  });
}
if (document.getElementById('bug-report')?.type === 'file') setupHunter(el('bug-report'));
