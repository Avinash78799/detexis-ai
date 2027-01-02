from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select, func
from sqlalchemy.exc import IntegrityError

from app.db import SessionLocal
from app.main import app
from app.models import Site, ApiKey, SensorHealthAlert, Incident
from app.sensor_health import check_sensor_health
from app.maintenance import purge
from test_accounts import register
from test_smoke import make_site


def history(site):
    with SessionLocal() as db:
        return db.scalars(select(SensorHealthAlert).where(SensorHealthAlert.site_id == site).order_by(SensorHealthAlert.opened_at)).all()


def heartbeat_at(site, value):
    with SessionLocal() as db:
        db.get(Site, site).last_heartbeat = value
        if value:
            for key in db.scalars(select(ApiKey).where(ApiKey.site_id == site)):
                key.created_at = value-timedelta(seconds=1)
        db.commit()


def test_heartbeat_gap_lifecycle_deduplication_and_tenant_scoping():
    now = datetime.now(timezone.utc)
    with TestClient(app, base_url="https://testserver") as a, TestClient(app, base_url="https://testserver") as b:
        headers = register(a,"sensor-health-owner")
        register(b,"sensor-health-other")
        created = a.post("/app/api/sites", headers=headers, json={"domain":"health-owned.example"}).json()
        site = created["id"]
        heartbeat_at(site, now-timedelta(minutes=4))
        check_sensor_health(at=now)
        check_sensor_health(at=now)
        assert len(history(site)) == 1
        feed = a.get("/app/api/sensor-health")
        assert feed.headers["cache-control"] == "no-store"
        assert feed.json()["open_count"] == 1
        assert feed.json()["alerts"][0]["site_id"] == site
        assert created["api_key"] not in feed.text
        assert b.get("/app/api/sensor-health").json()["alerts"] == []
        assert b.get("/app/api/sensor-health").json()["open_count"] == 0
        page = a.get("/app/sensor-health")
        assert page.status_code == 200 and "HEARTBEAT OVERDUE" in page.text
        assert "does not prove" in page.text and "health-owned.example" in page.text
        with SessionLocal() as db:
            assert db.scalar(select(func.count()).select_from(Incident).where(Incident.site_id == site)) == 0
            # The database also enforces the one-open-gap invariant.
            db.add(SensorHealthAlert(site_id=site, heartbeat_at=now-timedelta(minutes=4)))
            with pytest.raises(IntegrityError):
                db.commit()
            db.rollback()
        assert a.post("/v1/heartbeat", headers={"X-API-Key":created["api_key"]}).status_code == 200
        check_sensor_health(at=now+timedelta(seconds=5))
        assert history(site)[0].resolution == "heartbeat_resumed"
        assert a.get("/app/api/sensor-health").json()["open_count"] == 0
        heartbeat_at(site, now-timedelta(minutes=4))
        check_sensor_health(at=now+timedelta(seconds=6))
        assert len(history(site)) == 2
        with SessionLocal() as db:
            for key in db.scalars(select(ApiKey).where(ApiKey.site_id == site)):
                key.revoked = True
            db.commit()
        check_sensor_health(at=now+timedelta(seconds=7))
        assert history(site)[-1].resolution == "monitoring_disabled"
        assert a.get("/app/api/sensor-health").json()["open_count"] == 0


def test_never_connected_recent_and_grace_boundary_do_not_alert():
    now = datetime.now(timezone.utc)
    sites = [make_site("health-boundary-"+str(i)+".example")[0] for i in range(3)]
    heartbeat_at(sites[1], now-timedelta(seconds=179))
    heartbeat_at(sites[2], now-timedelta(seconds=180))
    check_sensor_health(at=now)
    assert all(not history(site) for site in sites)


def test_newly_provisioned_key_gets_configuration_grace_without_hiding_open_gap():
    now = datetime.now(timezone.utc)
    site, _ = make_site("health-reconfigure.example")
    heartbeat_at(site, now-timedelta(minutes=10))
    with SessionLocal() as db:
        db.scalar(select(ApiKey).where(ApiKey.site_id == site)).created_at = now
        db.commit()
    check_sensor_health(at=now)
    assert history(site) == []
    check_sensor_health(at=now+timedelta(minutes=4))
    assert len(history(site)) == 1
    with SessionLocal() as db:
        db.scalar(select(ApiKey).where(ApiKey.site_id == site)).created_at = now+timedelta(minutes=4)
        db.commit()
    check_sensor_health(at=now+timedelta(minutes=4))
    assert history(site)[0].resolved_at is None


def test_open_gaps_do_not_starve_new_transitions_in_bounded_batches():
    now = datetime.now(timezone.utc)
    sites = [make_site("health-batch-"+str(i)+".example")[0] for i in range(3)]
    for site in sites:
        heartbeat_at(site, now-timedelta(minutes=4))
    for _ in range(10):
        check_sensor_health(at=now,limit=1)
    assert all(len(history(site)) == 1 for site in sites)


def test_health_history_retention_keeps_open_and_recent_signals():
    now = datetime.now(timezone.utc)
    site, _ = make_site("health-retention.example")
    old = now-timedelta(days=40)
    with SessionLocal() as db:
        expired = SensorHealthAlert(site_id=site,opened_at=old,heartbeat_at=old,resolved_at=old,resolution="heartbeat_resumed")
        active = SensorHealthAlert(site_id=site,opened_at=old,heartbeat_at=old)
        recent = SensorHealthAlert(site_id=site,opened_at=now,heartbeat_at=now,resolved_at=now,resolution="heartbeat_resumed")
        db.add_all([expired,active,recent]); db.commit()
        expired_id = expired.id
    purge(30)
    assert len(history(site)) == 2 and all(row.id != expired_id for row in history(site))


def test_health_navigation_requires_authentication_and_bounds_output():
    with TestClient(app,base_url="https://testserver") as client:
        assert client.get("/app/api/sensor-health").status_code == 401
        response = client.get("/app/sensor-health",headers={"Accept":"text/html"},follow_redirects=False)
        assert response.status_code == 303 and response.headers["location"] == "/app?next=%2Fapp%2Fsensor-health"
        register(client,"health-page-owner")
        assert client.get("/app/api/sensor-health?limit=101").status_code == 422
    with pytest.raises(ValueError):
        check_sensor_health(at=datetime.now())


def test_delivery_report_uses_authenticated_site_and_does_not_claim_an_attack():
    from app.delivery import REPORT_KEY

    with TestClient(app, base_url="https://testserver") as owner, TestClient(app, base_url="https://testserver") as other:
        headers = register(owner, "delivery-first")
        register(other, "delivery-other")
        site = owner.post("/app/api/sites", headers=headers, json={"domain": "delivery.example"}).json()
        sensor = {"X-API-Key": site["api_key"]}
        report = {**sensor, "X-Shield-Overflow": "4", "X-Shield-Unconfirmed": "7"}
        path = f"/app/api/sites/{site['id']}"
        assert owner.post(path + "/scan-settings", headers=headers, json={"dkim_selectors": ["mail"]}).status_code == 200
        for _ in range(2):
            assert owner.post("/v1/heartbeat", headers=report).json()["delivery_recorded"]
        # A healthy second worker must not erase the first process's report.
        assert owner.post("/v1/heartbeat", headers=sensor).json() == {"ok": True}
        info = owner.get(path + "/connection").json()
        assert info["heartbeat"] == "reporting" and info["delivery_issue"]["overflow"] == 4
        feed = owner.get("/app/api/sensor-health").json()
        assert feed["open_count"] == 0 and not feed["alerts"]
        assert len(feed["delivery_issues"]) == 1
        issue = feed["delivery_issues"][0]
        assert issue["site_id"] == site["id"] and issue["unconfirmed"] == 7
        assert owner.get("/app/api/attention").json()["delivery_issues"] == [issue]
        assert other.get("/app/api/attention").json()["delivery_issues"] == []
        assert other.get("/app/api/sensor-health").json()["delivery_issues"] == []
        assert other.get(path + "/connection").status_code == 404
        assert "delivery.example" not in other.get("/app/sensor-health").text
        assert "DELIVERY ISSUE" in owner.get("/app/sensor-health").text
        assert "Monitoring may have gaps" in owner.get(f"/app/sites/{site['id']}/feed").text
        with SessionLocal() as db:
            row = db.get(Site, site["id"])
            assert row.settings["dkim_selectors"] == ["mail"]
            assert db.scalar(select(func.count()).select_from(Incident).where(Incident.site_id == site["id"])) == 0
            old = datetime.now(timezone.utc) - timedelta(hours=24)
            row.settings = {**row.settings, REPORT_KEY: {**row.settings[REPORT_KEY], "received_at": old.isoformat()}}
            db.commit()
        assert not owner.get("/app/api/attention").json()["delivery_issues"]
        assert owner.get(path + "/connection").json()["delivery_issue"] is None
        purge(7)
        with SessionLocal() as db:
            assert db.get(Site, site["id"]).settings == {"dkim_selectors": ["mail"]}


def test_delivery_headers_reject_invalid_counts_without_echo_or_state_change():
    site, key = make_site("invalid-delivery.example")
    with TestClient(app) as client:
        for invalid in ["-1", "1.1", "x-private-value", "1" * 16]:
            result = client.post("/v1/heartbeat", headers={"X-API-Key": key, "X-Shield-Overflow": invalid})
            assert result.status_code == 422 and invalid not in result.text
        assert client.post("/v1/heartbeat", headers={"X-Shield-Unconfirmed": "1"}).status_code == 401
        with SessionLocal() as db:
            assert db.get(Site, site).last_heartbeat is None


def test_analysis_delay_is_scoped_to_each_site_and_clears_when_processed():
    from app.models import Event
    from test_pipeline import seed

    now = datetime.now(timezone.utc)
    with TestClient(app, base_url="https://testserver") as a, TestClient(app, base_url="https://testserver") as b:
        headers = register(a, "delay-owner")
        other_headers = register(b, "delay-foreign")

        def add(browser, auth, domain):
            return browser.post("/app/api/sites", headers=auth, json={"domain": domain}).json()

        first = add(a, headers, "pending.example")
        second = add(a, headers, "older.example")
        quiet = add(a, headers, "normal.example")
        foreign = add(b, other_headers, "private-delay.example")
        seed(foreign["id"], "/private", received_at=now - timedelta(hours=4))
        seed(first["id"], "/old-request", received_at=now - timedelta(minutes=3))
        seed(first["id"], "/new", received_at=now, processed_at=now)
        seed(second["id"], "/oldest", received_at=now - timedelta(hours=1))
        seed(second["id"], "/also-late", received_at=now - timedelta(minutes=5))
        seed(quiet["id"], "/ok", received_at=now - timedelta(hours=3), processed_at=now)
        seed(quiet["id"], "/fresh", received_at=now)
        assert a.post("/v1/heartbeat", headers={"X-API-Key": first["api_key"]}).status_code == 200
        attention = a.get("/app/api/attention").json()
        health = a.get("/app/api/sensor-health").json()
        assert not health["open_count"] and not attention["incidents"]
        assert health["processing_delays"] == attention["processing_delays"]
        delays = health["processing_delays"]
        assert [r["site_id"] for r in delays] == [second["id"], first["id"]]
        assert set(delays[0]) == {"site_id", "domain", "oldest_pending_at"}
        assert datetime.fromisoformat(delays[0]["oldest_pending_at"].replace("Z", "+00:00")) == now - timedelta(hours=1)
        page = a.get("/app/sensor-health").text
        assert f'id="delay-{first["id"]}"' in page and "Analysis delayed" in page
        assert "private-delay.example" not in page and "/old-request" not in page
        assert [r["domain"] for r in b.get("/app/api/attention").json()["processing_delays"]] == ["private-delay.example"]
        with SessionLocal() as db:
            db.query(Event).filter(Event.site_id.in_([first["id"], second["id"]])).update({"processed_at": now})
            db.commit()
        assert a.get("/app/api/attention").json()["processing_delays"] == []
        assert "Analysis delayed" not in a.get("/app/sensor-health").text


def test_delay_uses_receipt_time_and_strict_one_minute_grace():
    from app.delivery import owner_signals
    from test_pipeline import seed

    with TestClient(app, base_url="https://testserver") as browser:
        headers = register(browser, "delay-boundary")
        site = browser.post("/app/api/sites", headers=headers, json={"domain": "boundary.example"}).json()
        now = datetime.now(timezone.utc)
        seed(site["id"], "/time", received_at=now - timedelta(minutes=1), ts=(now - timedelta(days=1)).isoformat())
        with SessionLocal() as db:
            owner_id = db.get(Site, site["id"]).owner_id
            assert owner_signals(db, owner_id, now)["processing_delays"] == []
            assert len(owner_signals(db, owner_id, now + timedelta(microseconds=1))["processing_delays"]) == 1
