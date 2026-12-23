"""Run from repo root: pytest -q   (uses SQLite, no Docker needed)"""
import os
import sys
import uuid
from datetime import datetime, timezone

sys.path.insert(0, "backend")
sys.path.insert(0, "sensor-sdk")

from fastapi.testclient import TestClient  # noqa: E402
from app.auth import new_api_key  # noqa: E402
from app.db import Base, SessionLocal, engine  # noqa: E402
from app.main import app  # noqa: E402
from app.models import ApiKey, Event, Site  # noqa: E402
from detexis_shield.redact import redact_query  # noqa: E402

Base.metadata.create_all(engine)
client = TestClient(app)


def make_site(domain):
    raw, prefix, key_hash = new_api_key()
    with SessionLocal() as db:
        s = Site(domain=domain)
        db.add(s)
        db.flush()
        db.add(ApiKey(site_id=s.id, prefix=prefix, key_hash=key_hash))
        db.commit()
        return s.id, raw


def event(path="/"):
    return {"event_id": str(uuid.uuid4()), "ts": datetime.now(timezone.utc).isoformat(),
            "ip_hash": "a" * 64, "method": "GET", "path": path, "status": 200, "latency_ms": 1.2}


def test_ingest_requires_valid_key():
    assert client.post("/v1/events", json={"events": [event()]}, headers={"X-API-Key": "dxs_bad_key"}).status_code == 401


def test_ingest_idempotent_and_tenant_isolated():
    a_id, a_key = make_site("a.test")
    b_id, b_key = make_site("b.test")
    e = event("/a-only")
    for _ in range(2):  # retry same event: must not duplicate
        r = client.post("/v1/events", json={"events": [e]}, headers={"X-API-Key": a_key})
        assert r.status_code == 202
    with SessionLocal() as db:
        rows = db.query(Event).filter(Event.event_id == e["event_id"]).all()
        assert len(rows) == 1 and rows[0].site_id == a_id
        assert db.query(Event).filter(Event.site_id == b_id).count() == 0


def test_batch_cap():
    _, key = make_site("c.test")
    r = client.post("/v1/events", json={"events": [event() for _ in range(101)]}, headers={"X-API-Key": key})
    assert r.status_code == 422


def test_invalid_ingest_and_account_payloads_are_not_echoed():
    _, key = make_site("validation-privacy.test")
    invalid_event = {**event(), "query_redacted": "password=synthetic-telemetry-value", "status": "invalid"}
    responses = [
        client.post("/v1/events", headers={"X-API-Key": key},
                    json={"events": [invalid_event] * 101}),
        client.post("/app/api/login", headers={"Origin": "https://testserver"},
                    json={"email": "synthetic-private-address", "password": "short-fake"}),
    ]
    for response in responses:
        assert response.status_code == 422
        assert isinstance(response.json()["detail"], str)
        assert response.headers["Cache-Control"] == "no-store"
        assert "synthetic-" not in response.text
        assert "short-fake" not in response.text


def test_ingest_masks_named_secrets_from_older_sensors_before_storage():
    site_id, key = make_site("older-sensor.test")
    item = event()
    item["query_redacted"] = (
        "q=hello&credentials%5Bpassword%5D=synthetic-first&auth.token=synthetic-second"
        "&password=%5BREDACTED%5D&tag=a%26b&tag=c"
    )
    response = client.post("/v1/events", json={"events": [item]}, headers={"X-API-Key": key})
    assert response.status_code == 202
    assert response.json()["accepted"] == 1
    with SessionLocal() as db:
        stored = db.get(Event, (item["event_id"], site_id))
        assert stored.query_redacted == (
            "q=hello&credentials%5Bpassword%5D=%5BREDACTED%5D&auth.token=%5BREDACTED%5D"
            "&password=%5BREDACTED%5D&tag=a%26b&tag=c"
        )


def test_redaction():
    out = redact_query("q=hello&password=hunter2&token=abc")
    assert "hunter2" not in out and "abc" not in out and "q=hello" in out


def test_retry_after_lost_acknowledgement_does_not_duplicate_events(monkeypatch):
    import httpx
    from unittest.mock import Mock
    from detexis_shield.client import ShieldClient

    site_id, key = make_site("retry.test")
    with monkeypatch.context() as setup:
        setup.setattr("threading.Thread.start", lambda self: None)
        sensor = ShieldClient("http://backend.invalid", key)
    sensor._stop.wait = Mock(return_value=False)
    item = event("/committed-before-timeout")
    calls = []

    def send_then_lose_ack(request):
        # Simulate a committed batch whose HTTP acknowledgement is lost.
        response = client.post("/v1/events", content=request.content,
                               headers={"X-API-Key": key, "Content-Type": "application/json"})
        assert response.status_code == 202
        calls.append(request.content)
        if len(calls) == 1:
            raise httpx.ReadTimeout("acknowledgement lost", request=request)
        return httpx.Response(response.status_code)

    with httpx.Client(transport=httpx.MockTransport(send_then_lose_ack)) as http:
        sensor._send(http, [item])
    assert len(calls) == 2
    assert sensor.dropped == 0
    with SessionLocal() as db:
        assert db.query(Event).filter(Event.site_id == site_id, Event.event_id == item["event_id"]).count() == 1


def test_public_readiness_is_the_only_landing_page_probe():
    headers = {"Origin": "https://detexis-shield.netlify.app"}
    response = client.get("/ready", headers=headers)
    assert response.status_code == 200 and response.json() == {"ok": True}
    assert response.headers["access-control-allow-origin"] == headers["Origin"]
    assert "access-control-allow-credentials" not in response.headers
    assert response.headers["cache-control"] == "no-store"
    for path in ("/app", "/app/api/sites", "/v1/config", "/health"):
        assert "access-control-allow-origin" not in client.get(path, headers=headers).headers
    assert "access-control-allow-origin" not in client.post("/ready", headers=headers).headers
