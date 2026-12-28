from datetime import datetime, timezone
from unittest.mock import Mock

from fastapi.testclient import TestClient
from sqlalchemy import select

from detexis_shield.middleware import ShieldMiddleware, login_succeeded
from detexis_shield.wsgi import ShieldWSGIMiddleware
from app.db import SessionLocal
from app.login_risk import login_findings
from app.main import app
from app.models import Alert, Incident
from app.worker import process_batch
from test_smoke import make_site


def report(context):
    assert login_succeeded(context, device="device-private", trusted_devices={"verified"},
                           country="IN", usual_countries={"FR"}, failures_last_10m=5)


def test_login_alert_end_to_end(isolated_redis, monkeypatch):
    from detexis_shield import middleware
    client = Mock()
    monkeypatch.setattr(middleware, "ShieldClient", lambda *a: client)

    async def route(scope, receive, send):
        report(scope)
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok"})

    sensor = ShieldMiddleware(route, "https://test", "key", "salt", expose_event_id=True)
    assert TestClient(sensor).post("/account").status_code == 200
    payload = client.submit.call_args.args[0]
    assert "device-private" not in str(payload) and "FR" not in str(payload["flags"])
    site, key = make_site("account-signals.example")
    with TestClient(app) as browser:
        r = browser.post("/v1/events", headers={"X-API-Key": key}, json={"events": [payload]})
        assert r.status_code == 202
    assert process_batch(site, [payload["event_id"]], isolated_redis) == 1
    with SessionLocal() as db:
        inc = db.scalar(select(Incident).where(Incident.site_id == site))
        assert inc.severity == "high" and "possible_account_takeover" in inc.rules
        assert db.scalar(select(Alert).where(Alert.incident_id == inc.id))


def test_flask_context_and_failed_result(monkeypatch):
    from detexis_shield import middleware
    client = Mock()
    monkeypatch.setattr(middleware, "ShieldClient", lambda *a: client)

    def route(env, start):
        report(env)
        start("302 Found", [])
        return [b""]

    sensor = ShieldWSGIMiddleware(route, "https://test", "key", "salt")
    list(sensor({"REQUEST_METHOD":"POST"}, lambda *args: None))
    flags = client.submit.call_args.args[0]["flags"]
    assert "auth_success" in flags
    assert not login_findings(flags, 403)
    assert not login_findings(["auth_new_device"], 200)


def test_first_seen_and_known_devices():
    for devices in (set(), {"known"}):
        ctx = {}
        login_succeeded(ctx, device="known", trusted_devices=devices)
        assert not login_findings(ctx["detexis.auth"], 200)
    ctx = {}
    login_succeeded(ctx, device="new", trusted_devices={"known"})
    assert [f["rule_id"] for f in login_findings(ctx["detexis.auth"], 200)] == ["auth_new_device"]
    assert not login_succeeded(None)


def test_intelligence_cache(monkeypatch):
    from app import intelligence as intel
    import pytest
    data = {"vulnerabilities":[{"cveID":"CVE-2025-12345"}], "count":1,
            "dateReleased": datetime.now(timezone.utc).isoformat()}
    with pytest.raises(ValueError):
        intel.catalog(dict(data, count=2))
    monkeypatch.setattr(intel, "_cache", None)
    monkeypatch.setattr(intel, "_retry", 0)
    fetch = Mock(return_value=intel.catalog(data))
    monkeypatch.setattr(intel, "download", fetch)
    assert intel.intelligence()["ids"] == ["CVE-2025-12345"]
    assert not intel.intelligence()["stale"]
    fetch.assert_called_once()
    intel._retry = 0
    fetch.side_effect = ValueError()
    assert intel.intelligence()["stale"]
    assert TestClient(app).get("/app/api/analyze/intelligence").status_code == 401
