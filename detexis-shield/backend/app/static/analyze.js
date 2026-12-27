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
  const isFile = id === 'file-form';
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
      if (isFile && error.status === 503) {
        status.textContent = 'File scan did not return a verdict. Check scanner status before retrying.';
        await checkScanner();
      }
    }
    finally {
      if (isFile) fileScanning = false;
      fields.disabled = isFile && !fileReady;
      if (attempt === submission && (document.activeElement === document.body || form.contains(document.activeElement))) {
        (fields.disabled ? el('scanner-refresh') : focus)?.focus();
      }
    }
  });
  form.addEventListener(isFile ? 'change' : 'input', event => {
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
wire('file-form', 'file-result', 'file-status', 'Scanning the file…', async data => {
  const file = data.get('file');
  if (!file || !file.size || file.size > 1048576) throw new Error('Choose a nonempty file no larger than 1 MiB.');
  const bytes = new Uint8Array(await file.arrayBuffer());
  let binary = ''; for (let i = 0; i < bytes.length; i += 8192) binary += String.fromCharCode(...bytes.subarray(i, i + 8192));
  const payload = {content_base64:btoa(binary)};
  if (data.get('operator_scan') === 'yes') payload.operator_scan = true;
  const value = await window.shieldApi('analyze/file', payload, csrf);
  const titles = {signature_detected:'Signature detected', no_signature_detected:'No signature detected', needs_review:'Inspection needs review'};
  const box = result('file-result', titles[value.verdict] || 'No verdict available', value.verdict !== 'no_signature_detected');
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
});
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
  el('message').textContent = ''; await checkScanner();
}).catch(error => el('message').textContent = error.message);
