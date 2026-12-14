from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from threading import Barrier
import os
import subprocess
import sys
import uuid

from fastapi import HTTPException
from fastapi.testclient import TestClient
import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from app import event_budget
from app.db import SessionLocal
from app.main import app, insert_ignore
from app.models import Event, Site, User
from test_accounts import register
from test_smoke import event, make_site


def post(client, site, *items):
    return client.post("/v1/events", headers={"X-API-Key": site["api_key"]}, json={"events": list(items)})


def test_allowance_is_shared_between_sites_and_keys_but_isolated_between_owners(monkeypatch):
    monkeypatch.setattr(event_budget, "DAILY_EVENTS", 2)
    with TestClient(app, base_url="https://testserver") as first, TestClient(app, base_url="https://testserver") as other:
        headers = register(first, "allowance-first")
        other_headers = register(other, "allowance-other")
        a, b = [first.post("/app/api/sites", headers=headers, json={"domain": host}).json()
                for host in ("first.example", "second.example")]
        c = other.post("/app/api/sites", headers=other_headers, json={"domain": "third.example"}).json()
        item = {**event(), "ts": "2005-01-01T00:00:00Z", "site_id": c["id"], "owner_id": "someone-else"}
        assert post(first, a, item).json()["accepted"] == 1
        assert post(first, b, event(), event()).status_code == 429
        assert first.get("/app/api/attention").json()["event_usage"]["used"] == 1
        assert other.get("/app/api/attention").json()["event_usage"]["used"] == 0
        # Equal IDs on different sites count separately. Duplicates within a batch do not.
        assert post(first, b, item, item).json()["accepted"] == 1
        replacement = first.post(f"/app/api/sites/{b['id']}/keys", headers=headers, json={}).json()
        blocked = post(first, replacement, event())
        assert blocked.status_code == 429 and 1 <= int(blocked.headers["Retry-After"]) <= 86400
        assert post(first, replacement, item).json()["duplicates"] == 1
        assert post(other, c, item).status_code == 202
        assert first.post("/v1/heartbeat", headers={"X-API-Key": a["api_key"]}).status_code == 200
        assert "Daily limit reached" in first.get(f"/app/sites/{a['id']}/feed").text
        assert "Daily limit reached" not in other.get(f"/app/sites/{c['id']}").text
        assert other.get(f"/app/sites/{a['id']}/feed").status_code == 404


def test_midnight_uses_server_receipt_time_and_old_retries_are_free(monkeypatch):
    class Clock(datetime):
        @classmethod
        def now(cls, tz=None):
            return cls.stamp
    Clock.stamp = datetime(2026, 12, 31, 23, 59, 59, 500000, timezone.utc)
    monkeypatch.setattr(event_budget, "datetime", Clock)
    monkeypatch.setattr(event_budget, "DAILY_EVENTS", 1)
    _, key = make_site("rollover.example")
    site = {"api_key": key}
    with TestClient(app) as client:
        original = event()
        assert post(client, site, original).status_code == 202
        assert post(client, site, event()).headers["Retry-After"] == "1"
        Clock.stamp += timedelta(microseconds=500000)
        result = post(client, site, original, event())
        assert result.json()["accepted"] == result.json()["duplicates"] == 1
        assert post(client, site, event()).headers["Retry-After"] == "86400"


def test_storage_pause_keeps_heartbeat_read_and_replay_working(monkeypatch):
    monkeypatch.setattr(event_budget, "DATABASE_MIB", 1)
    monkeypatch.setattr(event_budget, "_storage_paused", lambda db: False)
    with TestClient(app, base_url="https://testserver") as client:
        headers = register(client, "capacity-check")
        site = client.post("/app/api/sites", headers=headers, json={"domain": "pause.example"}).json()
        item = event()
        assert post(client, site, item).status_code == 202
        monkeypatch.setattr(event_budget, "_storage_paused", lambda db: True)
        paused = post(client, site, item, event())
        assert paused.status_code == 503 and paused.headers["Retry-After"] == "300"
        assert post(client, site, item).json()["duplicates"] == 1
        assert client.get("/app/api/attention").json()["event_usage"]["storage_paused"]
        assert "Event storage paused" in client.get(f"/app/sites/{site['id']}").text
        assert client.post("/v1/heartbeat", headers={"X-API-Key": site["api_key"]}).status_code == 200


def test_ingest_does_not_queue_unbounded_feature_objects_or_invalid_text():
    site, key = make_site("bounded-pending.example")
    with TestClient(app) as client:
        item = {**event(), "features": {"extra": "a" * 10000}}
        assert post(client, {"api_key": key}, item).status_code == 202
        with SessionLocal() as db:
            assert db.get(Event, (item["event_id"], site)).features == {}
        for invalid in [{"flags": ["z" * 65]}, {"ua": "text\x00here"}]:
            assert post(client, {"api_key": key}, {**event(), **invalid}).status_code == 422


@pytest.mark.skipif(not os.getenv("INTEGRATION_DATABASE_URL"), reason="requires PostgreSQL")
def test_postgres_parallel_last_slot_and_storage_check(monkeypatch):
    engine = create_engine(os.environ["INTEGRATION_DATABASE_URL"])
    assert engine.dialect.name == "postgresql"
    monkeypatch.setattr(event_budget, "DAILY_EVENTS", 1)
    subprocess.run([sys.executable, "-m", "alembic", "-c", "backend/alembic.ini", "upgrade", "head"],
                   env={**os.environ, "DATABASE_URL": os.environ["INTEGRATION_DATABASE_URL"]},
                   check=True, timeout=60, capture_output=True)
    with Session(engine) as db:
        user = User(email=f"{uuid.uuid4()}@example.test", password_hash="fixture-only")
        db.add(user)
        db.flush()
        sites = [Site(domain=f"site{i}.example", owner_id=user.id) for i in range(2)]
        db.add_all(sites)
        db.flush()
        ids = [site.id for site in sites]
        user_id = user.id
        db.commit()
    gate = Barrier(2, timeout=10)

    def send(site_id):
        with Session(engine) as db:
            site = db.get(Site, site_id)
            rows = [{**event(), "site_id": site.id, "ts": datetime.now(timezone.utc)}]
            gate.wait()
            try:
                event_budget.check_batch(db, site, rows)
                insert_ignore(db, rows)
                return 202
            except HTTPException as error:
                return error.status_code

    try:
        with ThreadPoolExecutor(max_workers=2) as pool:
            assert sorted(pool.map(send, ids)) == [202, 429]
        with Session(engine) as db:
            monkeypatch.setattr(event_budget, "DATABASE_MIB", 1)
            assert event_budget.workspace_usage(db, user_id)["storage_paused"]
            monkeypatch.setattr(event_budget, "DATABASE_MIB", 100000)
            usage = event_budget.workspace_usage(db, user_id)
            assert not usage["storage_paused"] and usage["used"] == 1
    finally:
        with Session(engine) as db:
            from app.account_removal import remove_account_data
            remove_account_data(db, user_id)
            db.commit()
        engine.dispose()
