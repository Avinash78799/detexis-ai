"""Local browser checks for private human review and the closed-window exporter."""
import base64
from datetime import datetime, timezone, timedelta
import hashlib
import json
from pathlib import Path

import pytest

from app import export_training, sample_review
from test_pipeline import seed
from test_smoke import make_site

PAGE = Path("tools/review.html").resolve()


def test_review_script_matches_network_restricted_policy():
    text = PAGE.read_text(encoding="utf8")
    script = text.split("<script>")[1].split("</script>")[0]
    digest = base64.b64encode(hashlib.sha256(script.encode()).digest()).decode()
    assert "script-src 'sha256-" + digest + "'" in text
    assert "default-src 'none'" in text and "connect-src 'none'" in text
    assert all(token not in script for token in ("innerHTML", "localStorage", "sessionStorage", "eval("))


def test_browser_review_and_export(tmp_path):
    playwright = pytest.importorskip("playwright.sync_api")
    site, _ = make_site("manual-review.test")
    start = datetime.now(timezone.utc) - timedelta(hours=1)
    hostile = "/<img src=x onerror=alert(1)>"
    seed(site, hostile, received_at=start+timedelta(seconds=10))
    seed(site, "/second", received_at=start+timedelta(seconds=20))
    original = sample_review.build_sample(site, start, start+timedelta(minutes=1), 1000, 42)
    source = tmp_path/"sample.json"
    source.write_text(json.dumps(original))
    with playwright.sync_playwright() as pw:
        browser = pw.chromium.launch(channel="chrome")
        try:
            page = browser.new_page(viewport={"width": 360, "height": 800})
            page.set_default_timeout(6000)
            network, errors = [], []
            page.on("request", lambda req: network.append(req.url) if req.url.startswith("http") else None)
            page.on("pageerror", lambda err: errors.append(str(err)))
            page.goto(PAGE.as_uri())
            page.set_input_files("#file", source)
            page.locator("#path").wait_for()
            assert page.text_content("#start") == original["start"]
            assert page.text_content("#end") == original["end_exclusive"]
            assert page.inner_text("#path") == hostile
            assert page.locator("img").count() == 0
            assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
            assert page.is_disabled("#save")
            page.click("#good")
            assert page.inner_text("#path") == "/second"
            page.click("#undo")
            assert page.inner_text("#decision") == "Undecided"
            page.click("#good")
            with page.expect_download() as event:
                page.click("#draft")
            draft = tmp_path/"draft.json"
            event.value.save_as(draft)
            page.reload()
            page.set_input_files("#file", draft)
            page.locator("#path").wait_for()
            assert page.inner_text("#path") == "/second"
            page.click("#bad")
            assert page.is_enabled("#save")
            with page.expect_download() as event:
                page.click("#save")
            final = tmp_path/"reviewed.json"
            event.value.save_as(final)
            report = json.loads(final.read_text(encoding="utf8"))
            for i, row in enumerate(original["requests"]):
                row["label"] = i
            assert report == original
            assert export_training.reviewed_window(report, site) == {
                r["event_id"]:r["label"] for r in original["requests"]}
            original["requests"][1]["event_id"] = original["requests"][0]["event_id"]
            source.write_text(json.dumps(original))
            page.set_input_files("#file", source)
            page.get_by_text("Previous review retained.", exact=False).wait_for()
            assert page.inner_text("#decision") == "Attack"
            assert not network and not errors
        finally:
            browser.close()
