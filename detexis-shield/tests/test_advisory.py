from fastapi.testclient import TestClient

from app import advisory
from app.main import app
from app.worker import process_batch
from test_accounts import register
from test_pipeline import seed


def test_digest_and_fallback(monkeypatch):
    monkeypatch.delenv("SHIELD_ADVISORY_ML", raising=False)
    assert advisory.predict("/", "") is None
    monkeypatch.setenv("SHIELD_ADVISORY_ML", "1")
    assert advisory.predict("/welcome", "") == {"version": "url-gbt-1", "above_threshold": False}
    advisory.load.cache_clear()
    monkeypatch.setattr(advisory, "DIGEST", "bad")
    assert advisory.predict("/", "") is None


def test_advisory_is_independent_of_alerts(monkeypatch, isolated_redis):
    monkeypatch.setenv("SHIELD_ADVISORY_ML", "1")
    with TestClient(app, base_url="https://testserver") as client:
        headers = register(client, "ml-advisory")
        site = client.post("/app/api/sites", headers=headers,
                           json={"domain": "advisory.example.test", "setup": "sensor"}).json()["id"]
        assert "ML advisory is on" in client.get("/app/detection").text
        result = client.post("/app/api/analyze/request", headers=headers,
                             json={"path": "/", "query": "password=secret"}).json()
        assert result["advisory"] == advisory.predict("/", "password=%5BREDACTED%5D")
        monkeypatch.setattr(advisory, "predict", lambda *_: {"above_threshold": True, "version": "test"})
        item = seed(site, "/welcome")
        assert process_batch(site, [item], isolated_redis) == 1
        feed = client.get(f"/app/sites/{site}/feed").text
        assert "1 above threshold out of 1 scored" in feed
        assert "No rule match" in feed and "Above threshold" in feed
        assert client.get("/app/api/inbox").json()["incidents"] == []
        monkeypatch.setattr(advisory, "predict", lambda *_: None)
        item = seed(site, "/.env")
        assert process_batch(site, [item], isolated_redis) == 1
        assert "Unscored" in client.get(f"/app/sites/{site}/feed").text
        assert client.get("/app/api/inbox").json()["incidents"]
