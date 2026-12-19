from fastapi.testclient import TestClient

from app.main import app
from app.worker import process_batch
from test_accounts import register
from test_pipeline import seed


def test_workspace_pages_use_shared_local_assets_and_correct_home(monkeypatch):
    with TestClient(app, base_url="https://testserver") as client:
        headers = register(client, "shared-ui")
        response = client.post("/app/api/sites", headers=headers,
                               json={"domain": "shared-ui.example.test", "setup": "scan"})
        site = response.json()
        path = "/app/sites/" + site["id"]
        for url in ("/app", "/app/install", "/app/data", "/app/detection", "/app/inbox",
                    "/app/sensor-health", "/app/analyze", path):
            page = client.get(url)
            assert page.status_code == 200, url
            assert page.text.count('class="mast"') == 1
            assert 'class="brand" href="/app"' in page.text
            assert 'href="/static/dashboard.css?v=' in page.text
            assert 'src="/static/navigation.js?v=' in page.text
            assert 'href="/static/dm-sans.woff2"' in page.text
            assert "unsafe-inline" not in page.headers["content-security-policy"]
        for asset in ("navigation.js", "dm-sans.woff2", "steps.svg", "mark.svg"):
            assert client.get("/static/" + asset).status_code == 200
        fragment = client.get(path + "/feed").text
        assert 'class="summary scan-summary"' in fragment
        assert "activity-title" not in fragment
        secret = "fixture-long-beta-invite-secret-for-navigation"
        monkeypatch.setenv("SHIELD_BETA_INVITE_SECRET", secret)
        beta = client.get("/app")
        assert 'class="brand" href="https://detexis-shield.netlify.app/"' in beta.text
        assert secret not in beta.text


def test_request_ribbon_distinguishes_signals_processed_and_pending(isolated_redis):
    with TestClient(app, base_url="https://testserver") as client:
        headers = register(client, "request-ribbon")
        site = client.post("/app/api/sites", headers=headers,
                           json={"domain": "activity.example.test", "setup": "sensor"}).json()
        url = "/app/sites/" + site["id"] + "/feed"
        assert "activity-title" not in client.get(url).text
        processed = [seed(site["id"], path) for path in ("/", "/.env", "/welcome")]
        assert process_batch(site["id"], processed, isolated_redis) == 3
        seed(site["id"], "/pending")
        feed = client.get(url).text
        assert 'class="mast"' not in feed
        assert 'aria-labelledby="activity-title"' in feed
        assert "1 with signals" in feed
        assert "2 without signals" in feed
        assert "1 pending" in feed
        assert site["api_key"] not in feed

        headers = {"HX-Request": "true"}
        first = client.get(url, headers=headers)
        headers["X-Shield-Feed"] = first.headers["X-Shield-Feed"]
        unchanged = client.get(url, headers=headers)
        assert unchanged.status_code == 204 and not unchanged.content
        assert unchanged.headers["cache-control"] == "no-store"
        page = client.get(url, headers={"Accept": "text/html", "X-Shield-Feed": headers["X-Shield-Feed"]})
        assert page.status_code == 200 and 'class="mast"' in page.text
        seed(site["id"], "/new-request")
        changed = client.get(url, headers=headers)
        assert changed.status_code == 200 and "/new-request" in changed.text
        assert changed.headers["X-Shield-Feed"] != headers["X-Shield-Feed"]
        client.cookies.clear()
        assert client.get(url, headers=headers).status_code == 401
