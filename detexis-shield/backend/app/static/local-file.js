"use strict";
(() => {
  const byId = id => document.getElementById(id);
  const file = byId("local-sample"), expected = byId("expected-hash");
  const run = byId("local-check"), status = byId("local-status");
  const result = byId("local-result"), hash = byId("local-hash");
  const verdict = byId("local-verdict"), comparison = byId("comparison");
  const version = byId("local-file").dataset.catalog;
  const limit = 16 * 1024 * 1024;
  const format = /^[a-f0-9]{64}$/;
  let epoch = 0, busy = false, catalog;
  async function digest(buffer) {
    const bytes = await crypto.subtle.digest("SHA-256", buffer);
    return Array.from(new Uint8Array(bytes), b => b.toString(16).padStart(2,"0")).join("");
  }
  async function indicators() {
    if (catalog) return catalog;
    const response = await fetch("/static/file-indicators.json?v=" + version,
      {credentials:"omit", redirect:"error", referrerPolicy:"no-referrer"});
    if (!response.ok) throw Error();
    const bytes = await response.arrayBuffer();
    if (version.length !== 12 || (await digest(bytes)).slice(0,12) !== version) throw Error();
    const data = JSON.parse(new TextDecoder().decode(bytes));
    if (!Array.isArray(data.sha256) || !data.sha256.length ||
        !data.sha256.every(s => typeof s === "string" && format.test(s))) throw Error();
    catalog = new Set(data.sha256);
    return catalog;
  }
  function update() {
    epoch++;
    result.hidden = true;
    verdict.textContent = comparison.textContent = hash.textContent = "";
    const sample = file.files[0], value = expected.value.trim().toLowerCase();
    let message = "";
    if (!window.crypto?.subtle) message = "Open Shield over HTTPS to use the browser check.";
    else if (sample && (!sample.size || sample.size > limit)) message = "Choose a nonempty file up to 16 MiB.";
    else if (value && !format.test(value)) message = "Enter exactly 64 hexadecimal characters or leave the field empty.";
    status.textContent = message;
    run.disabled = busy || !sample || !!message;
  }
  function clear() {
    file.value = expected.value = "";
    update();
  }
  byId("local-clear").addEventListener("click", clear);
  window.addEventListener("pagehide", clear);
  file.addEventListener("change", update);
  expected.addEventListener("input", update);
  run.addEventListener("click", async () => {
    if (busy) return;
    update();
    if (run.disabled) return;
    const current = epoch, sample = file.files[0], value = expected.value.trim().toLowerCase();
    busy = run.disabled = true;
    status.textContent = "Calculating SHA-256 in this tab…";
    try {
      const fingerprint = await digest(await sample.arrayBuffer());
      if (epoch !== current) return;
      const list = await indicators().catch(() => null);
      if (epoch !== current) return;
      const hit = list?.has(fingerprint);
      result.dataset.alert = hit || (value && value !== fingerprint) ? "yes" : "no";
      verdict.textContent = hit ? "Published sample match. Do not open this file. Investigate with your security team."
        : list ? "No exact match in this snapshot. Safety is unknown."
        : "Catalog unavailable. No threat comparison was made.";
      comparison.textContent = !value ? "File SHA-256" : value === fingerprint
        ? "Matches the supplied SHA-256. This does not establish safety."
        : "The supplied SHA-256 differs. Verify the source before using this file.";
      hash.textContent = fingerprint;
      result.hidden = false;
      status.textContent = list ? list.size.toLocaleString("en-US")+" hashes checked in your browser." : "Fingerprint calculated locally.";
    } catch {
      if (epoch === current) status.textContent = "Cannot read the file or calculate its fingerprint. Choose it again.";
    } finally {
      busy = false;
      if (epoch !== current) update();
      else run.disabled = false;
    }
  });
  clear();
})();
