"""Isolated browser checks for the public workspace link, no external requests."""
import mimetypes
from pathlib import Path
from urllib.parse import urlsplit

from playwright.sync_api import expect, sync_playwright

LANDING = "https://detexis-shield.netlify.app"
SERVICE = "https://tuf.tailf5963e.ts.net:10000"
SITE = Path(__file__).resolve().parents[1] / "netlify-site"


def run(browser, width):
    page = browser.new_page(viewport={"width": width, "height": 800})
    checks = []
    errors = []
    page.on("pageerror", lambda error: errors.append(str(error)))
    healthy = False

    def route(r):
        url = r.request.url
        if url.startswith(LANDING + "/"):
            name = urlsplit(url).path[1:] or "index.html"
            assert name in {"index.html", "shield.css", "shield.js", "mark.svg", "dm-sans.woff2"}
            return r.fulfill(body=(SITE / name).read_bytes(),
                             content_type=mimetypes.guess_type(name)[0] or "application/octet-stream")
        if url == SERVICE + "/ready":
            checks.append(r.request.all_headers())
            return r.fulfill(status=200 if healthy else 503, json={"ok": healthy},
                             headers={"Access-Control-Allow-Origin": LANDING})
        if url.startswith(SERVICE + "/app"):
            return r.fulfill(content_type="text/html", body="<h1>Fixture</h1>")
        r.abort()

    page.route("**/*", route)
    page.context.add_cookies([{"name": "fixture", "value": "private", "url": SERVICE,
                               "secure": True, "sameSite": "None"}])
    page.goto(LANDING)
    assert not checks
    page.locator(".signin").click()
    expect(page.locator("#retry")).to_be_focused()
    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
    page.keyboard.press("Escape")
    expect(page.locator("#workspace-check")).not_to_be_visible()
    page.locator(".code").click()
    expect(page.locator("#retry")).to_be_visible()
    expect(page.locator("#direct")).to_have_attribute("href", SERVICE + "/app?join=1#auth")
    healthy = True
    page.locator("#retry").click()
    page.wait_for_url(SERVICE + "/app?join=1#auth")
    assert len(checks) == 3 and all("cookie" not in h and "referer" not in h for h in checks)
    assert not errors, errors
    page.close()


if __name__ == "__main__":
    with sync_playwright() as pw:
        browser = pw.chromium.launch(channel="chrome")
        for size in (320, 390, 1440):
            run(browser, size)
            print("Passed", size)
        browser.close()
