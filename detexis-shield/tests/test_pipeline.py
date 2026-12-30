import json
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import select

from app.db import SessionLocal
from app.models import Alert, Event, HourBucket, Incident, Site
from app.rules import Finding
from app.worker import baseline_threshold, process_batch, utc
from app.alerts import send_pending
from test_smoke import event, make_site


def seed(site_id, path, **extra):
    data = {**event(path), **extra}
    data["ts"] = datetime.fromisoformat(data["ts"])
    with SessionLocal() as db:
        row = Event(site_id=site_id, **data)
        db.add(row)
        db.commit()
    return data["event_id"]


def test_pipeline_is_tenant_scoped_idempotent_and_recomputes_features(isolated_redis):
    a, _ = make_site("pipeline-a.test")
    b, _ = make_site("pipeline-b.test")
    stamp = datetime.now(timezone.utc).replace(second=0, microsecond=0)
    probe = seed(a, "/.env", features={"schema_version": 99}, flags=["fake"], received_at=stamp)
    exploit = seed(a, "/search", query_redacted="q=union+select+password", received_at=stamp + timedelta(seconds=1))
    other = seed(b, "/private")
    assert process_batch(a, [probe, exploit, other], isolated_redis) == 2
    assert process_batch(a, [probe, exploit], isolated_redis) == 0
    with SessionLocal() as db:
        incidents = db.scalars(select(Incident).where(Incident.site_id == a)).all()
        assert len(incidents) == 1
        assert incidents[0].event_count == 2
        assert "recon_to_exploit" in incidents[0].correlations
        assert len(db.scalars(select(Alert).where(Alert.site_id == a)).all()) == 1
        assert db.get(Event, (probe, a)).features["schema_version"] == 1
        assert db.get(Event, (other, b)).processed_at is None


def test_many_client_batch_preserves_groups_correlations_and_outbox_dedupe(isolated_redis):
    site, _ = make_site("many-client-batch.test")
    stamp = datetime.now(timezone.utc).replace(second=0, microsecond=0)
    first, second = [], []
    for index in range(12):
        client = f"{index:064x}"
        first.extend([seed(site, "/.env", ip_hash=client, received_at=stamp),
                      seed(site, "/search", query_redacted="q=union+select+name", ip_hash=client, received_at=stamp + timedelta(seconds=1))])
        second.append(seed(site, "/.env", ip_hash=client, received_at=stamp + timedelta(seconds=2)))
    assert process_batch(site, first, isolated_redis) == 24
    assert process_batch(site, second, isolated_redis) == 12
    assert process_batch(site, first + second, isolated_redis) == 0
    with SessionLocal() as db:
        groups = db.scalars(select(Incident).where(Incident.site_id == site)).all()
        assert len(groups) == 12
        assert all(group.event_count == 3 for group in groups)
        assert all("recon_to_exploit" in group.correlations for group in groups)
        alerts = db.scalars(select(Alert).where(Alert.site_id == site)).all()
        assert len(alerts) == 12
        assert {alert.incident_id for alert in alerts} == {group.id for group in groups}


def test_delayed_batch_revises_incident_start_without_duplicate_alert(isolated_redis):
    site, _ = make_site("delayed-batch.test")
    stamp = datetime.now(timezone.utc).replace(minute=0, second=0, microsecond=0)
    early = seed(site, "/.env", received_at=stamp)
    later_at = stamp + timedelta(seconds=30)
    late = seed(site, "/.env", received_at=later_at)

    assert process_batch(site, [late], isolated_redis) == 1
    assert process_batch(site, [early], isolated_redis) == 1
    assert process_batch(site, [early, late], isolated_redis) == 0
    with SessionLocal() as db:
        incident = db.scalars(select(Incident).where(Incident.site_id == site)).one()
        assert utc(incident.first_seen) == stamp
        assert utc(incident.last_seen) == later_at
        assert incident.event_count == 2
        alert = db.scalars(select(Alert).where(Alert.site_id == site)).one()
        assert alert.incident_id == incident.id


@pytest.mark.parametrize("exploit_offset,processing_order,correlates", [
    (30, (0, 1), True), (30, (1, 0), True),
    (-30, (0, 1), False), (-30, (1, 0), False),
    (0, (0, 1), False), (0, (1, 0), False),
])
def test_recon_correlation_uses_request_order_across_jobs(
    isolated_redis, monkeypatch, exploit_offset, processing_order, correlates,
):
    site, _ = make_site("correlation-order.test")
    stamp = datetime.now(timezone.utc).replace(minute=2, second=0, microsecond=0)

    def synthetic_finding(path, *args, **kwargs):
        rule = {"/fixture-recon": "honeytoken", "/fixture-exploit": "xss"}[path]
        return [Finding(rule, "high", "CWE-20", "A05:2025", "Synthetic correlation fixture")]

    monkeypatch.setattr("app.worker.evaluate", synthetic_finding)
    items = [seed(site, "/fixture-recon", received_at=stamp),
             seed(site, "/fixture-exploit", received_at=stamp + timedelta(seconds=exploit_offset))]
    for index in processing_order:
        assert process_batch(site, [items[index]], isolated_redis) == 1
    assert process_batch(site, items, isolated_redis) == 0
    with SessionLocal() as db:
        incident = db.scalars(select(Incident).where(Incident.site_id == site)).one()
        assert set(incident.rules) == {"honeytoken", "xss"}
        assert incident.reported_correlations == (["recon_to_exploit"] if correlates else [])
        assert incident.event_count == 2
        assert db.scalars(select(Alert).where(Alert.site_id == site)).one().incident_id == incident.id


def test_historical_recon_label_reports_co_occurrence_without_timestamps():
    incident = Incident(correlations=["flood", "recon_to_exploit"])
    assert incident.reported_correlations == ["flood", "recon_and_exploit"]
    assert incident.correlations == ["flood", "recon_to_exploit"]


def test_login_and_flood_state_isolated_and_canary_flags_not_trusted(isolated_redis):
    site, _ = make_site("state.test")
    ids = [seed(site, "/login", status=401) for _ in range(10)]
    process_batch(site, ids, isolated_redis)
    innocent = seed(site, "/normal", flags=["honeytoken_hit"])
    process_batch(site, [innocent], isolated_redis)
    with SessionLocal() as db:
        assert "login_brute_force" in [f["rule_id"] for f in db.get(Event, (ids[-1], site)).findings]
        assert db.get(Event, (innocent, site)).findings == []


def test_baseline_cold_start_and_hourly_threshold():
    site_id, _ = make_site("baseline.test")
    hour = datetime.now(timezone.utc).replace(minute=0, second=0, microsecond=0)
    with SessionLocal() as db:
        site = db.get(Site, site_id)
        assert baseline_threshold(db, site, hour) is None
        site.created_at = hour - timedelta(days=8)
        for day in range(1, 8):
            db.add(HourBucket(site_id=site_id, hour=hour - timedelta(days=day), count=200))
        db.flush()
        assert baseline_threshold(db, site, hour) == 200


def test_alert_outbox_delivers_each_configured_channel_once(isolated_redis, monkeypatch):
    site, _ = make_site("alerts.test")
    process_batch(site, [seed(site, "/.env")], isolated_redis)
    calls = []
    monkeypatch.setenv("SHIELD_ALERT_TARGETS", json.dumps({site: {"email": "owner@example.test", "slack": "configured"}}))
    monkeypatch.setattr("app.alerts.deliver", lambda *args: calls.append(args))
    send_pending()
    send_pending()
    assert len([c for c in calls if c[1] in {"owner@example.test", "configured"}]) == 2


def test_ml_failure_keeps_rule_detection(isolated_redis, monkeypatch):
    monkeypatch.setenv("SHIELD_MODEL_DIR", "does-not-exist")
    site, _ = make_site("fallback.test")
    item = seed(site, "/.env")
    process_batch(site, [item], isolated_redis)
    with SessionLocal() as db:
        assert "honeytoken" in [f["rule_id"] for f in db.get(Event, (item, site)).findings]


def test_full_batch_groups_once_without_per_event_database_reads(isolated_redis):
    from sqlalchemy import event as sql_event
    from app.db import engine
    site, _ = make_site("batch.test")
    stamp = datetime.now(timezone.utc).replace(second=0, microsecond=0)
    ids = [seed(site, "/.env", received_at=stamp) for _ in range(100)]
    reads = []
    def record(connection, cursor, statement, parameters, context, many):
        if statement.lstrip().upper().startswith("SELECT"):
            reads.append(statement)
    sql_event.listen(engine, "before_cursor_execute", record)
    try:
        assert process_batch(site, ids, isolated_redis) == 100
    finally:
        sql_event.remove(engine, "before_cursor_execute", record)
    assert len(reads) < 10
    with SessionLocal() as db:
        incident = db.scalar(select(Incident).where(Incident.site_id == site))
        assert incident.event_count == 100
        assert len(db.scalars(select(Alert).where(Alert.site_id == site)).all()) == 1
        assert db.get(HourBucket, (site, stamp.replace(minute=0))).count == 100
    assert process_batch(site, ids, isolated_redis) == 0


def test_failed_batch_rolls_back_and_retry_preserves_counts(isolated_redis, monkeypatch):
    import app.worker as worker
    site, _ = make_site("retry-batch.test")
    ids = [seed(site, "/.env") for _ in range(3)]
    original = worker.evaluate
    calls = 0
    def fail_mid_batch(*args, **kwargs):
        nonlocal calls
        calls += 1
        if calls == 2:
            raise RuntimeError("injected job failure")
        return original(*args, **kwargs)
    monkeypatch.setattr(worker, "evaluate", fail_mid_batch)
    with pytest.raises(RuntimeError, match="injected job failure"):
        process_batch(site, ids, isolated_redis)
    with SessionLocal() as db:
        assert all(db.get(Event, (item, site)).processed_at is None for item in ids)
        assert db.scalar(select(Incident).where(Incident.site_id == site)) is None
    monkeypatch.setattr(worker, "evaluate", original)
    assert process_batch(site, ids, isolated_redis) == 3
    with SessionLocal() as db:
        assert db.scalar(select(Incident).where(Incident.site_id == site)).event_count == 3


def test_failure_after_event_writes_rolls_back_events_and_incident(isolated_redis, monkeypatch):
    import app.worker as worker
    from sqlalchemy.sql.dml import Update
    site, _ = make_site("write-rollback.test")
    ids = [seed(site, "/.env") for _ in range(3)]
    factory = worker.SessionLocal

    def failing_session():
        session = factory()
        execute = session.execute

        def fail_after_write(statement, *args, **kwargs):
            result = execute(statement, *args, **kwargs)
            if isinstance(statement, Update) and statement.table.name == "events":
                raise RuntimeError("failure after event results reached the database")
            return result

        session.execute = fail_after_write
        return session

    monkeypatch.setattr(worker, "SessionLocal", failing_session)
    with pytest.raises(RuntimeError, match="after event results"):
        worker.process_batch(site, ids, isolated_redis)
    with SessionLocal() as db:
        assert all(db.get(Event, (identity, site)).processed_at is None for identity in ids)
        assert db.scalar(select(Incident).where(Incident.site_id == site)) is None
    monkeypatch.setattr(worker, "SessionLocal", factory)
    assert worker.process_batch(site, ids, isolated_redis) == 3
    with SessionLocal() as db:
        assert all(db.get(Event, (identity, site)).findings for identity in ids)
        assert db.scalar(select(Incident).where(Incident.site_id == site)).event_count == 3


def test_standalone_ml_decisions_notify_once_per_incident(monkeypatch, isolated_redis):
    from app import ml_runtime

    site, _ = make_site("validated-classifier.test")
    stamp = datetime.now(timezone.utc).replace(second=0, microsecond=0)
    calls = []

    def controlled_decision(features, *, path_value, query):
        calls.append((path_value, query))
        return {"probability": .99, "alert": path_value == "/review",
                "model_version": "fixture", "reasons": []}

    monkeypatch.setattr(ml_runtime, "classify", controlled_decision)
    first = seed(site, "/home", query_redacted="page=1", received_at=stamp)
    assert process_batch(site, [first], isolated_redis) == 1
    assert calls == [("/home", "page=1")]
    with SessionLocal() as db:
        assert db.scalar(select(Incident).where(Incident.site_id == site)) is None
    for _ in range(2):
        item = seed(site, "/review", received_at=stamp)
        assert process_batch(site, [item], isolated_redis) == 1
    with SessionLocal() as db:
        incident = db.scalars(select(Incident).where(Incident.site_id == site)).one()
        assert incident.rules == ["ml_request"]
        assert db.scalars(select(Alert).where(Alert.site_id == site)).one().incident_id == incident.id


def test_status_200_authentication_burst_is_separate_from_failed_logins(isolated_redis):
    site, _ = make_site("auth-post-burst.test")
    stamp = datetime.now(timezone.utc).replace(second=0, microsecond=0)
    def submit(path, offset=0, method="POST"):
        return seed(site, path, method=method, status=200, received_at=stamp + timedelta(seconds=offset))
    events = [submit("/wp-login.php") for _ in range(29)]
    events += [submit("/xmlrpc.php"), submit("/wp-login.php", method="GET"), submit("/other")]
    process_batch(site, events, isolated_redis)
    assert process_batch(site, events, isolated_redis) == 0
    with SessionLocal() as db:
        assert db.scalar(select(Incident).where(Incident.site_id == site)) is None
    process_batch(site, [submit("/wp-login.php", 1)], isolated_redis)
    process_batch(site, [submit("/wp-login.php", 62)], isolated_redis)
    with SessionLocal() as db:
        incident = db.scalars(select(Incident).where(Incident.site_id == site)).one()
        assert incident.rules == ["auth_post_burst"] and incident.event_count == 1
        assert db.scalars(select(Alert).where(Alert.site_id == site)).one().incident_id == incident.id


@pytest.mark.parametrize("flag_name,expected", [
    ("form_execution_syntax", "form_execution_signal"),
    ("form_private_destination", "form_private_url"),
])
def test_form_signal_alert_requires_exact_sensor_flag_and_matching_method(isolated_redis, flag_name, expected):
    site, _ = make_site("form-review.test")
    ids = [seed(site, "/submit", method=method, flags=[flag])
           for method, flag in [("GET", flag_name), ("POST", "untrusted"), ("POST", flag_name)]]
    assert process_batch(site, ids, isolated_redis) == 3
    with SessionLocal() as db:
        item = db.scalars(select(Incident).where(Incident.site_id == site)).one()
        assert item.rules == [expected] and item.event_count == 1
        assert db.scalars(select(Alert).where(Alert.site_id == site)).one().incident_id == item.id
