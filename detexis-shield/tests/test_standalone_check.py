"""Reproducible no-network checker and optional browser acceptance test."""
from pathlib import Path
from hashlib import sha256
import pytest


def test_standalone_matches_reviewed_catalog(monkeypatch):
    monkeypatch.syspath_prepend("tools")
    from build_local_check import render, SITE
    page, script = render()
    assert page == (SITE/"file-check.html").read_text(encoding="utf8")
    assert script == (SITE/"file-check.js").read_text(encoding="utf8")
    assert all(token not in script for token in ("fetch(", "XMLHttpRequest", "sendBeacon", "localStorage"))
    assert "connect-src 'none'" in render(True)[0]
    assert 'href="/file-check"' in (SITE/"index.html").read_text(encoding="utf8")


def test_single_file_offline_no_http(tmp_path, monkeypatch):
    playwright = pytest.importorskip("playwright.sync_api")
    monkeypatch.syspath_prepend("tools")
    from build_local_check import render
    local = tmp_path/"check.html"
    local.write_bytes(render(True)[0].encode())
    with playwright.sync_playwright() as pw:
        browser = pw.chromium.launch(channel="chrome")
        try:
            page = browser.new_page(viewport={"width":360,"height":820},offline=True)
            requests, errors = [], []
            page.on("request", lambda r: requests.append(r.url) if r.url.startswith("http") else None)
            page.on("pageerror", lambda err: errors.append(str(err)))
            page.goto(local.as_uri())
            content = b"Shield browser test only"
            page.set_input_files("#local-sample", {"name":"private.txt","mimeType":"text/plain","buffer":content})
            page.click("#local-check",timeout=10000)
            page.locator("#local-result").wait_for(timeout=10000)
            assert page.inner_text("#local-hash") == sha256(content).hexdigest()
            assert "Safety is unknown" in page.inner_text("#local-verdict")
            assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
            assert not errors and not requests
        finally:
            browser.close()

def test_release_refuses_incomplete_or_modified_bundles(tmp_path, monkeypatch):
    monkeypatch.syspath_prepend("tools")
    from release_public_site import committed_files, stage, verify

    folder = tmp_path/"release"
    files = committed_files()
    stage(folder)
    verify(folder, files)
    with pytest.raises(ValueError):
        verify(folder, {})
    with pytest.raises(ValueError):
        verify(tmp_path/"empty", files)
    index = folder/"index.html"
    index.write_bytes(b"")
    with pytest.raises(ValueError):
        verify(folder, files)
    index.write_bytes(files["index.html"])
    (folder/"extra.txt").write_text("untracked")
    with pytest.raises(ValueError):
        verify(folder, files)
