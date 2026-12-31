"""Optional real-browser regression. Run from the Shield directory with Playwright and Chrome."""
from urllib.parse import urlsplit
from zipfile import ZipFile

import pytest
from fastapi.testclient import TestClient

from app.main import app
from test_accounts import register


def test_mobile_static_onboarding(monkeypatch):
    playwright = pytest.importorskip("playwright.sync_api")
    with TestClient(app, base_url="https://testserver") as client, playwright.sync_playwright() as pw:
        register(client, "static-browser-owner")

        def handle(route):
            req = route.request
            url = urlsplit(req.url)
            if url.hostname != "testserver":
                return route.abort()
            headers = {k: v for k, v in req.headers.items() if k in ("origin", "x-csrf-token", "content-type")}
            response = client.request(req.method, url.path, headers=headers, content=req.post_data_buffer)
            forwarded = {k: v for k, v in response.headers.items() if k in (
                "content-type", "content-security-policy", "x-content-type-options")}
            route.fulfill(status=response.status_code, headers=forwarded, body=response.content)

        browser = pw.chromium.launch(channel="chrome")
        page = browser.new_page(viewport={"width": 360, "height": 820})
        page.route("**/*", handle)
        page.set_default_timeout(8000)
        page.goto("https://testserver/app")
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
        browser.close()
