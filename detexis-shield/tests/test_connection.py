from datetime import datetime, timedelta, timezone

from fastapi.testclient import TestClient
from sqlalchemy import select

from app.main import app
from app.db import SessionLocal
from app.models import Site, Event, ApiKey, HourBucket
from test_accounts import register
from test_smoke import event


def test_connection_diagnostics_lifecycle_and_tenant_privacy():
    with TestClient(app, base_url="https://testserver") as owner, TestClient(app, base_url="https://testserver") as other:
        headers = register(owner, "connection-owner")
        register(other, "connection-other")
        created = owner.post("/app/api/sites", headers=headers, json={"domain": "connection.example"}).json()
        site_id = created["id"]
        path = f"/app/api/sites/{site_id}/connection"
        assert other.get(path).status_code == 404
        with TestClient(app, base_url="https://testserver") as anonymous:
            assert anonymous.get(path).status_code == 401
        first = owner.get(path)
        assert first.headers["cache-control"] == "no-store"
        assert first.json()["heartbeat"] == "waiting"
        assert first.json()["latest_event_processing"] == "waiting"
        assert first.json()["last_event_received_at"] is None
        assert first.json()["recent_event_received"] is False
        assert first.json()["active_key"] is True

        sensor_headers = {"X-API-Key": created["api_key"]}
        assert owner.post("/v1/heartbeat", headers=sensor_headers).status_code == 200
        request_event = event("/private-customer-path")
        request_event["query_redacted"] = "q=private-customer-query"
        assert owner.post("/v1/events", headers=sensor_headers, json={"events": [request_event]}).status_code == 202
        receiving = owner.get(path)
        assert receiving.json()["heartbeat"] == "reporting"
        assert receiving.json()["latest_event_processing"] == "pending"
        assert receiving.json()["last_event_received_at"]
        assert receiving.json()["recent_event_received"] is True
        assert "private-customer" not in receiving.text
        assert created["api_key"] not in receiving.text
        with SessionLocal() as db:
            row = db.get(Event, (request_event["event_id"], site_id))
            row.received_at = datetime.now(timezone.utc) - timedelta(minutes=2)
            db.get(Site, site_id).last_heartbeat = datetime.now(timezone.utc) - timedelta(minutes=4)
            for key in db.scalars(select(ApiKey).where(ApiKey.site_id == site_id)):
                key.revoked = True
            db.commit()
        delayed = owner.get(path).json()
        assert delayed["heartbeat"] == "overdue"
        assert delayed["latest_event_processing"] == "delayed"
        assert delayed["active_key"] is False
        with SessionLocal() as db:
            db.get(Event, (request_event["event_id"], site_id)).processed_at = datetime.now(timezone.utc)
            db.commit()
        assert owner.get(path).json()["latest_event_processing"] == "processed"
        with SessionLocal() as db:
            db.get(Event, (request_event["event_id"], site_id)).received_at = datetime.now(timezone.utc) - timedelta(minutes=4)
            db.commit()
        assert owner.get(path).json()["recent_event_received"] is False


def test_connection_uses_receipt_time_and_excludes_other_sites():
    with TestClient(app, base_url="https://testserver") as owner:
        headers = register(owner, "connection-order")
        a = owner.post("/app/api/sites", headers=headers, json={"domain": "connection-a.example"}).json()
        b = owner.post("/app/api/sites", headers=headers, json={"domain": "connection-b.example"}).json()
        old = event()
        recent = event()
        # Sensor timestamps may be skewed. Receipt time determines the check.
        old["ts"] = (datetime.now(timezone.utc) + timedelta(days=1)).isoformat()
        for item in [old, recent]:
            assert owner.post("/v1/events", headers={"X-API-Key": a["api_key"]}, json={"events": [item]}).status_code == 202
        with SessionLocal() as db:
            row = db.get(Event, (old["event_id"], a["id"]))
            row.received_at = datetime.now(timezone.utc) - timedelta(minutes=5)
            row.processed_at = datetime.now(timezone.utc)
            db.commit()
        assert owner.get(f'/app/api/sites/{a["id"]}/connection').json()["latest_event_processing"] == "pending"
        with SessionLocal() as db:
            old_row = db.get(Event, (old["event_id"], a["id"]))
            old_row.processed_at = None
            db.get(Event, (recent["event_id"], a["id"])).processed_at = datetime.now(timezone.utc)
            db.commit()
        status = owner.get(f'/app/api/sites/{a["id"]}/connection').json()
        assert status["latest_event_processing"] == "processed"
        assert status["processing_delayed"] is True
        assert status["oldest_pending_at"] < status["last_event_received_at"]
        empty = owner.get(f'/app/api/sites/{b["id"]}/connection').json()
        assert empty["latest_event_processing"] == "waiting" and empty["heartbeat"] == "waiting"
        assert empty["oldest_pending_at"] is None and empty["processing_delayed"] is False


def test_connection_baseline_requires_seven_matching_hours_from_its_own_site():
    with TestClient(app, base_url="https://testserver") as owner:
        headers = register(owner, "connection-baseline")
        a = owner.post("/app/api/sites", headers=headers, json={"domain": "baseline-a.example"}).json()["id"]
        b = owner.post("/app/api/sites", headers=headers, json={"domain": "baseline-b.example"}).json()["id"]
        hour = datetime.now(timezone.utc).replace(minute=0, second=0, microsecond=0)
        missing = hour - timedelta(days=7)
        with SessionLocal() as db:
            db.get(Site, a).created_at = hour - timedelta(days=8)
            db.add_all(HourBucket(site_id=a, hour=hour-timedelta(days=day), count=200) for day in range(1, 7))
            db.add_all([HourBucket(site_id=b, hour=missing, count=150),
                        HourBucket(site_id=a, hour=missing-timedelta(hours=1), count=150)])
            db.commit()
        path = f"/app/api/sites/{a}/connection"
        assert owner.get(path).json()["current_hour_baseline"] == {"observed_days": 6, "ready": False}
        with SessionLocal() as db:
            db.add(HourBucket(site_id=a, hour=missing, count=200))
            db.commit()
        assert owner.get(path).json()["current_hour_baseline"] == {"observed_days": 7, "ready": True}
