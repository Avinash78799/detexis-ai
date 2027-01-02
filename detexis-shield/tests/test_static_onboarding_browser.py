"""Optional real-browser regression. Run from the Shield directory with Playwright and Chrome."""
from urllib.parse import urlsplit
from zipfile import ZipFile

import pytest
from fastapi.testclient import TestClient

from app.main import app
from test_accounts import register


@pytest.fixture
def workspace_page(request):
    playwright = pytest.importorskip("playwright.sync_api")
    with TestClient(app, base_url="https://testserver") as client, playwright.sync_playwright() as pw:
        register(client, request.node.name)

        def handle(route):
            req = route.request
            url = urlsplit(req.url)
            if url.hostname != "testserver":
                return route.abort()
            headers = {k: v for k, v in req.headers.items() if k in ("origin", "x-csrf-token", "content-type")}
            response = client.request(req.method, req.url, headers=headers, content=req.post_data_buffer)
            forwarded = {k: v for k, v in response.headers.items() if k in (
                "content-type", "content-security-policy", "x-content-type-options")}
            route.fulfill(status=response.status_code, headers=forwarded, body=response.content)

        browser = pw.chromium.launch(channel="chrome")
        page = browser.new_page(viewport={"width": 360, "height": 820})
        page.route("**/*", handle)
        page.set_default_timeout(8000)
        page.goto("https://testserver/app")
        try:
            yield client, page
        finally:
            browser.close()


def test_mobile_static_onboarding(monkeypatch, workspace_page):
    _, page = workspace_page
    page.locator("#site-form input[name=domain]").fill("https://tour.netlify.app/trip?ignored=yes")
    page.select_option("#site-form select", value="scan")
    # The first click also blurs the hostname. Feedback must not move the submit button.
    page.locator("#site-form button").click()
    generate = page.get_by_role("button", name="Generate new proof for tour.netlify.app")
    generate.click()
    link = page.get_by_role("link", name="Download .well-known folder (ZIP) for tour.netlify.app")
    with page.expect_download() as info:
        link.click()
    with ZipFile(info.value.path()) as bundle:
        assert bundle.namelist() == [".well-known/detexis-shield.txt"]
        token = bundle.read(bundle.namelist()[0]).decode().strip()
        assert token.startswith("dxs-verification=")
    assert page.locator("#installation-list").inner_text() == ""
    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
    assert page.locator("pre[aria-label^='Ownership proof']").evaluate("e => e.scrollWidth <= e.clientWidth")
    page.reload()
    page.get_by_role("button", name="Verify domain & scan for tour.netlify.app").click()
    assert generate.is_disabled()
    monkeypatch.setattr("app.scan_api.txt", lambda name: [token] if name == "_detexis.tour.netlify.app" else [])
    monkeypatch.setattr("app.scan_api.verify_http", lambda *args: pytest.fail("Unexpected HTTPS check"))
    page.get_by_role("button", name="Confirm published proof for tour.netlify.app").click()
    page.get_by_role("button", name="Run security scan for tour.netlify.app").wait_for()


def test_mobile_sensor_rotation(workspace_page):
    client, page = workspace_page
    page.locator("#site-form input[name=domain]").fill("sensor.example")
    page.select_option("#site-form select", value="sensor")
    page.locator("#site-form button").click()
    initial = page.locator("#installation-list pre").inner_text().splitlines()
    key = initial[1].split("=", 1)[1]
    assert client.post("/v1/heartbeat", headers={"X-API-Key": key}).status_code == 200
    manage = page.get_by_role("button", name="Manage sensor keys for sensor.example")
    manage.click()
    page.locator(".key-recent").wait_for()
    page.get_by_role("button", name="Create replacement key for sensor.example").click()
    new_key = page.locator("#issued-keys-list pre").inner_text().splitlines()[-1]
    assert key != new_key
    manage.click()
    page.get_by_text("No heartbeat recorded", exact=False).wait_for()
    assert client.post("/v1/heartbeat", headers={"X-API-Key": new_key}).status_code == 200
    manage.click()
    page.locator(".key-recent").nth(1).wait_for()
    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
    page.once("dialog", lambda dialog: dialog.accept())
    page.locator(".sensor-key-row").filter(has_text=key.split("_")[1]).get_by_role("button").click()
    page.locator("#installation-list pre").wait_for(state="detached")
    assert client.post("/v1/heartbeat", headers={"X-API-Key": key}).status_code == 401
    page.locator("#issued-keys-list button").click()
    assert not page.locator("#issued-keys-list pre").count()
    assert client.post("/v1/heartbeat", headers={"X-API-Key": new_key}).status_code == 200


def test_local_fingerprint_is_private_and_separate_from_upload(workspace_page):
    from hashlib import sha256

    _, page = workspace_page
    page.set_default_timeout(30000)
    page.goto("https://testserver/app/analyze#local-file", wait_until="networkidle")
    requests = []
    page.on("request", lambda req: requests.append((req.method, req.url)))
    content = b"Harmless local fixture for Shield"
    digest = sha256(content).hexdigest()
    sample = {"name": "private-fixture.txt", "mimeType": "text/plain", "buffer": content}
    page.set_input_files("#local-sample", sample)
    page.fill("#expected-hash", "invalid")
    assert page.is_disabled("#local-check")
    page.fill("#expected-hash", digest.upper())
    page.click("#local-check")
    page.locator("#local-result").wait_for()
    assert page.inner_text("#local-hash") == digest
    assert "No exact match" in page.inner_text("#local-verdict")
    assert "Matches the supplied" in page.inner_text("#comparison")
    assert "6,162" in page.inner_text("#local-status")
    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
    assert not page.locator("#file-form input[type=file]").input_value()
    page.fill("#expected-hash", "0"*64)
    assert page.is_hidden("#local-result")
    page.click("#local-check")
    page.locator("#local-result").wait_for()
    assert "differs" in page.inner_text("#comparison")
    page.click("#local-clear")
    assert page.is_hidden("#local-result") and page.inner_text("#local-hash") == ""
    assert page.is_disabled("#local-check")
    assert len(requests) == 1
    method, url = requests[0]
    assert method == "GET" and url.startswith("https://testserver/static/file-indicators.json?v=")
    assert len(url.split("=")[1]) == 12
    # A mismatched cached catalog must never produce a no-match result.
    page.route("**/file-indicators.json*", lambda route: route.fulfill(status=200, body="{}"))
    page.reload(wait_until="networkidle")
    page.set_input_files("#local-sample", sample)
    page.click("#local-check")
    page.locator("#local-result").wait_for()
    assert "Catalog unavailable" in page.inner_text("#local-verdict")
    assert page.inner_text("#local-hash") == digest


def test_public_create_account_from_mobile(monkeypatch, workspace_page):
    client, page = workspace_page
    client.cookies.clear()
    monkeypatch.setenv("SHIELD_REGISTRATION", "public")
    monkeypatch.setenv("SHIELD_HOSTING", "railway")
    monkeypatch.setenv("SHIELD_BETA_INVITE_SECRET", "old"*16)
    page.goto("https://testserver/app?join=1#auth")
    page.locator("#auth-form input[name=email]").fill("mobile-self-service@example.test")
    assert not page.locator("input[name=invite_code]").count()
    page.locator("#auth-form input[name=password]").fill("test-only-public-phrase")
    page.locator("#auth-form input[name=password]").press("Enter")
    page.locator("#recovery-secret").wait_for()
    assert page.inner_text("#recovery-value")
    page.click("#dismiss-recovery-code")
    page.fill("#site-form input[name=domain]", "personal-site.example.test")
    page.select_option("#site-form select", "scan")
    page.click("#site-form button")
    page.get_by_role("button", name="Generate new proof for personal-site.example.test").wait_for()
    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
