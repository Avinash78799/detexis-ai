"""Exercise both origins offline with browser-managed secure cookies and real ASGI routes."""
import mimetypes
from pathlib import Path
from urllib.parse import urlsplit

import pytest
from fastapi.testclient import TestClient
from app.main import app
from app.db import Base, engine

LANDING = "https://detexis-shield.netlify.app"
SERVICE = "https://shield-web-production-5ef01a1c.up.railway.app"
SITE = Path("netlify-site").resolve()


@pytest.mark.parametrize("width", [360, 1366])
def test_public_journey(width, monkeypatch):
    pw = pytest.importorskip("playwright.sync_api")
    monkeypatch.setenv("SHIELD_REGISTRATION", "public")
    monkeypatch.setenv("SHIELD_HOSTING", "railway")
    Base.metadata.create_all(engine)
    errors = []
    if width == 360:
        import re
        import httpx
        from types import SimpleNamespace
        messages = []

        def deliver(self, url, *, headers, json):
            assert url == "https://api.brevo.com/v3/smtp/email"
            messages.append(re.search(r"[a-f0-9]{32}", json["textContent"]).group())
            return SimpleNamespace(status_code=201)

        monkeypatch.setenv("SHIELD_MAIL_FROM", "sender@example.test")
        monkeypatch.setenv("SHIELD_BREVO_KEY", "local-test-only")
        monkeypatch.setattr(httpx.Client, "post", deliver)
    with TestClient(app, base_url=SERVICE) as client, pw.sync_playwright() as driver:
        def handle(route):
            req = route.request
            url = urlsplit(req.url)
            if req.url.startswith(LANDING + "/"):
                file = (SITE / (url.path.lstrip("/") or "index.html")).resolve()
                if not file.is_relative_to(SITE) or not file.is_file():
                    return route.fulfill(status=404)
                headers = dict(line.strip().split(": ", 1) for line in
                               (SITE / "_headers").read_text().splitlines() if line.startswith("  "))
                return route.fulfill(body=file.read_bytes(), headers=headers,
                                     content_type=mimetypes.guess_type(file)[0])
            if not req.url.startswith(SERVICE + "/"):
                errors.append("unexpected origin")
                return route.abort()
            client.cookies.clear()
            headers = {k: v for k, v in req.all_headers().items()
                       if k in {"origin", "cookie", "x-csrf-token", "content-type"}}
            response = client.request(req.method, req.url, content=req.post_data_buffer,
                                      headers=headers, follow_redirects=False)
            route.fulfill(status=response.status_code, body=response.content, headers={
                k: v for k, v in response.headers.items() if k not in
                {"content-length", "transfer-encoding", "content-encoding"}})

        browser = driver.chromium.launch(channel="chrome")
        page = browser.new_page(viewport={"width": width, "height": 820}, reduced_motion="reduce")
        page.route("**/*", handle)
        page.on("pageerror", lambda e: errors.append(str(e)))
        page.set_default_timeout(6000)
        page.goto(LANDING)
        page.click(".hero-actions a")
        page.wait_for_url(SERVICE + "/app?join=1#auth")
        address = f"journey-{width}@example.test"
        password = "local-synthetic-test-phrase"

        def authenticate(action):
            page.fill("#auth-form [name=email]", address)
            page.fill("#auth-form [name=password]", password)
            page.click(f"#auth-form [value={action}]")
            pw.expect(page.locator("#owner-email")).to_contain_text(address)

        authenticate("register")
        page.locator("#recovery-secret").wait_for()
        assert page.inner_text("#recovery-value").strip()
        # Use a stub so the temporary recovery code never enters the system clipboard.
        page.evaluate("""() => Object.defineProperty(navigator, 'clipboard', {value:{
            writeText: async text => {
                if (innerWidth < 600) throw Error('denied')
                window.copyMatches = text === document.getElementById('recovery-value').textContent
            }
        }})""")
        page.click("#copy-recovery-code")
        if width < 600:
            pw.expect(page.locator("#copy-recovery-status")).to_contain_text("Copy unavailable")
            assert page.evaluate("getSelection().toString() === document.getElementById('recovery-value').textContent")
        else:
            pw.expect(page.locator("#copy-recovery-status")).to_contain_text("Copied.")
            assert page.evaluate("window.copyMatches")
        page.click("#dismiss-recovery-code")
        assert not page.text_content("#recovery-value")
        assert not page.text_content("#copy-recovery-status")
        if width == 360:
            page.click("#send-verification")
            pw.expect(page.locator("#verify-status")).to_contain_text("Check your inbox")
            page.fill("#mail-verify input", messages[0])
            page.click("#mail-verify button:last-child")
            pw.expect(page.locator("#verify-status")).to_contain_text("Email verified")
        page.fill("#site-form [name=domain]", "https://tour.example.test/home?x=123")
        page.select_option("#site-form select", "sensor")
        page.click("#site-form button")
        page.locator("#installation-list pre").wait_for()
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
        page.reload()
        page.get_by_role("button", name="Manage sensor keys for tour.example.test").wait_for()
        assert not page.locator("#installation-list pre").count()
        page.click("#logout")
        page.locator("#auth-form [value=login]").wait_for()
        assert not page.context.cookies(SERVICE)
        authenticate("login")
        page.get_by_role("button", name="Manage sensor keys for tour.example.test").wait_for()
        page.click("#delete-account summary")
        page.fill("#delete-account-form [name=password]", password)
        page.fill("#delete-account-form [name=confirmation]", "DELETE")
        page.click("#delete-account-form button")
        page.get_by_text("Your account was deleted.", exact=True).wait_for()
        assert not page.context.cookies(SERVICE)
        assert not errors
        browser.close()
