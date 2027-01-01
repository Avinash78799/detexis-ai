"""Isolated browser checks for the public workspace link, no external requests."""
import mimetypes
from pathlib import Path
from urllib.parse import urlsplit

from playwright.sync_api import expect, sync_playwright

LANDING = "https://detexis-shield.netlify.app"
SERVICE = "https://shield-web-production-5ef01a1c.up.railway.app"
SITE = Path(__file__).resolve().parents[1] / "netlify-site"


def check_motion(page, width):
    page.emulate_media(reduced_motion="no-preference")
    page.evaluate("document.fonts.ready")
    page.evaluate("Promise.all(document.getAnimations().map(a => a.finished)).then(() => true)")
    button = page.locator("#try-demo")
    before = button.bounding_box()
    idle = "() => [...document.querySelectorAll('.hero i')].every(b => !b.style.getPropertyValue('--wave'))"
    page.mouse.move(width * .155, 180)
    page.wait_for_function("""() => {
        const bars = document.querySelectorAll('.hero i')
        return parseFloat(getComputedStyle(bars[2]).scale.split(' ')[1]) > 1.06 &&
               getComputedStyle(bars[15], '::after').opacity === '0'
    }""", timeout=4000)
    assert button.bounding_box() == before
    page.mouse.move(1, 1)
    page.wait_for_function(idle, timeout=1500)
    if width <= 820:
        page.touchscreen.tap(width // 2, 180)
        page.wait_for_function("() => !!document.querySelector('.hero i[style*=\"--wave\"]')", timeout=1500)
        page.wait_for_function(idle, timeout=1500)
    page.mouse.move(width * .7, 175)
    page.emulate_media(reduced_motion="reduce")
    page.wait_for_function(idle, timeout=1500)
    page.mouse.move(width * .3, 190)
    assert page.evaluate(idle)
    assert page.evaluate("document.getAnimations().length") == 0
    choice = page.locator('[data-view="canary"]')
    choice.focus()
    page.keyboard.press("Enter")
    expect(page.locator("#view-canary")).to_be_visible()
    assert page.evaluate("document.getAnimations().length") == 0
    page.emulate_media(reduced_motion="no-preference")
    page.locator('[data-view="domain"]').click()
    expect(page.locator("#view-domain")).to_be_visible()
    page.evaluate("scrollTo({top:0,behavior:'instant'})")


def run(browser, width, screenshots=None):
    page = browser.new_page(viewport={"width": width, "height": 800}, has_touch=width <= 820)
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
    check_motion(page, width)
    page.locator("#try-demo").click()
    expect(page.locator("#demo")).to_be_visible()
    page.keyboard.press("Escape")
    expect(page.locator("#demo")).not_to_be_visible()
    expect(page.locator('footer a[href="/file-check"]')).to_be_visible()
    assert not checks
    page.locator(".signin").click()
    expect(page.locator("#retry")).to_be_focused()
    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
    page.keyboard.press("Escape")
    expect(page.locator("#workspace-check")).not_to_be_visible()
    page.locator(".signin").click()
    expect(page.locator("#retry")).to_be_visible()
    page.locator("#setup-help").click()
    expect(page.locator("#workspace-check")).not_to_be_visible()
    expect(page.locator("#guide")).to_be_focused()
    for framework in ("asgi", "flask", "static"):
        section = page.locator("#" + framework)
        section.locator("summary").click()
        expect(section.locator("ol")).to_be_visible()
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
        if framework != "static":
            assert section.locator("pre").count() == 2
            page.evaluate("""Object.defineProperty(navigator, 'clipboard', {
                configurable:true, value:{writeText: async value => {window.copied = value}}
            })""")
            section.locator(".copy-code").first.click()
            expect(section.get_by_role("status").first).to_have_text("Copied.")
            assert page.evaluate("window.copied") == section.locator("pre").first.text_content()
            page.evaluate("() => { navigator.clipboard.writeText = async () => { throw Error('denied') } }")
            section.locator(".copy-code").last.click()
            expect(section.get_by_role("status").last).to_contain_text("selected text")
            assert page.evaluate("getSelection().toString()") == section.locator("pre").last.text_content()
            page.evaluate("getSelection().removeAllRanges()")
        else:
            expect(section.locator("ol")).to_contain_text("public/.well-known/")
        if screenshots and framework == "asgi":
            section.evaluate("node => node.scrollIntoView({behavior:'instant'})")
            page.screenshot(path=str(screenshots / f"setup-{width}.png"))
        section.locator("summary").click()
    assert len(checks) == 2
    expect(page.locator('a[href="' + SERVICE + '/app?join=1#auth"]')).to_have_count(3)
    assert "invitation" not in page.locator("body").inner_text().lower()
    page.locator("#create-workspace").click()
    expect(page.locator("#retry")).to_be_visible()
    expect(page.locator("#direct")).to_have_attribute("href", SERVICE + "/app?join=1#auth")
    healthy = True
    page.locator("#retry").click()
    page.wait_for_url(SERVICE + "/app?join=1#auth")
    assert len(checks) == 4 and all("cookie" not in h and "referer" not in h for h in checks)
    assert not errors, errors
    page.close()


if __name__ == "__main__":
    with sync_playwright() as pw:
        browser = pw.chromium.launch(channel="chrome")
        for size in (320, 390, 1440):
            run(browser, size)
            print("Passed", size)
        browser.close()
