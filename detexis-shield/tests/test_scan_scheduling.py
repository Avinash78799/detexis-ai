from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from unittest.mock import Mock

from fastapi.testclient import TestClient
from rq import Queue
from sqlalchemy import select

from app import worker
from app.db import SessionLocal
from app.main import app
from app.models import Scan, Site
from app.scan_jobs import enqueue_scan, run_scan, schedule_rescans
from test_smoke import make_site


def test_scheduler_keeps_one_old_pending_scan_and_one_queue_job(isolated_redis):
    site, _ = make_site("scheduled-pending.example.test")
    with SessionLocal() as db:
        db.get(Site, site).verified_at = datetime.now(timezone.utc)-timedelta(days=3)
        row = Scan(site_id=site, created_at=datetime.now(timezone.utc)-timedelta(days=2))
        db.add(row)
        db.commit()
        scan_id = row.id
    for _ in range(3):
        schedule_rescans(isolated_redis)
    with SessionLocal() as db:
        rows = db.scalars(select(Scan).where(Scan.site_id == site)).all()
        assert [row.id for row in rows] == [scan_id]
    queue = Queue("shield", connection=isolated_redis)
    jobs = [job for job in queue.get_jobs() if job.args == (scan_id,)]
    assert len(jobs) == 1 and jobs[0].args == (scan_id,)


def test_pending_scan_requeues_after_complete_redis_loss(isolated_redis):
    site, _ = make_site("scheduled-recovery.example.test")
    with SessionLocal() as db:
        db.get(Site, site).verified_at = datetime.now(timezone.utc)
        db.get(Site, site).settings = {"daily_scans": True}
        db.commit()
    schedule_rescans(isolated_redis)
    queue = Queue("shield", connection=isolated_redis)
    before = {job.args for job in queue.get_jobs()}
    with SessionLocal() as db:
        assert (db.scalar(select(Scan.id).where(Scan.site_id == site)),) in before
    isolated_redis.flushdb()  # Only the test fixture's synthetic Redis.
    schedule_rescans(isolated_redis)
    assert {job.args for job in queue.get_jobs()} == before


def test_partial_queue_loss_and_stale_status_recover_only_once(isolated_redis):
    site, _ = make_site("scan-orphan.example.test")
    with SessionLocal() as db:
        db.get(Site, site).verified_at = datetime.now(timezone.utc) - timedelta(minutes=2)
        scan = Scan(site_id=site)
        db.add(scan)
        db.commit()
        identity = scan.id
    queue = Queue("shield", connection=isolated_redis)
    job_id = "dxs-scan-" + identity
    assert enqueue_scan(identity, isolated_redis)
    isolated_redis.lrem(queue.key, 0, job_id)
    assert not enqueue_scan(identity, isolated_redis)  # still in the handoff grace period
    for state in ("queued", "started"):
        job = queue.fetch_job(job_id)
        job.enqueued_at = datetime.now(timezone.utc) - timedelta(minutes=5)
        job.save()
        job.set_status(state)
        isolated_redis.lrem(queue.key, 0, job_id)
        isolated_redis.rpush(queue.intermediate_queue.key, job_id)
        assert not enqueue_scan(identity, isolated_redis)
        isolated_redis.lrem(queue.intermediate_queue.key, 0, job_id)
        assert enqueue_scan(identity, isolated_redis)
        assert queue.get_job_ids() == [job_id]
    isolated_redis.delete(queue.fetch_job(job_id).key)
    assert enqueue_scan(identity, isolated_redis)
    assert not enqueue_scan(identity, isolated_redis)
    assert queue.get_job_ids() == [job_id]


def test_daily_scans_require_opt_in_and_respect_pause_and_cooldown(isolated_redis):
    site, _ = make_site("schedule-choice.example.test")
    now = datetime.now(timezone.utc)
    with SessionLocal() as db:
        row = db.get(Site, site)
        row.verified_at = now - timedelta(days=4)
        scans = select(Scan).where(Scan.site_id == site)
        for settings in ({}, {"daily_scans": "false"}, {"daily_scans": False}):
            row.settings = settings
            db.commit()
            schedule_rescans(isolated_redis)
            assert db.scalar(scans) is None
        row.settings = {"daily_scans": True}
        db.commit()
        schedule_rescans(isolated_redis)
        first = db.scalars(scans).one()
        first.status = "complete"
        db.commit()
        schedule_rescans(isolated_redis)
        assert db.scalars(scans).one().id == first.id
        first.created_at = now - timedelta(hours=25)
        row.settings = {"daily_scans": False}
        db.commit()
        schedule_rescans(isolated_redis)
        assert db.scalars(scans).one().id == first.id
        row.settings = {"daily_scans": True}
        db.commit()
        schedule_rescans(isolated_redis)
        assert len(db.scalars(scans).all()) == 2


def test_stale_scans_close_without_external_requests(isolated_redis, monkeypatch):
    now = datetime.now(timezone.utc)
    stale_ids = []
    for reason, verified_at in (
        ("revoked", None),
        ("expired", now-timedelta(days=8)),
        ("reverified", now-timedelta(minutes=1)),
    ):
        site_id, _ = make_site(f"stale-scan-{reason}.example.test")
        with SessionLocal() as db:
            db.get(Site, site_id).verified_at = verified_at
            scan = Scan(site_id=site_id, created_at=now-timedelta(hours=1))
            db.add(scan)
            db.commit()
            stale_ids.append(scan.id)

    scanner_client = Mock(side_effect=AssertionError("A stale scan must not contact the scanner"))
    monkeypatch.setattr("app.scan_jobs.httpx.Client", scanner_client)
    run_scan(stale_ids[-1])
    schedule_rescans(isolated_redis)
    with SessionLocal() as db:
        assert [db.get(Scan, scan_id).status for scan_id in stale_ids] == ["unverified"] * 3
    assert all(job.args[0] not in stale_ids for job in Queue("shield", connection=isolated_redis).get_jobs())
    scanner_client.assert_not_called()


def test_manual_scan_ignores_stale_requests_but_retains_cooldown():
    now = datetime.now(timezone.utc)
    site_id, key = make_site("scan-cooldown-after-verification.example.test")
    with SessionLocal() as db:
        db.get(Site, site_id).verified_at = now-timedelta(minutes=1)
        previous = Scan(site_id=site_id, created_at=now-timedelta(minutes=58), status="complete")
        stale = Scan(site_id=site_id, created_at=now-timedelta(minutes=3))
        db.add_all([previous, stale])
        db.commit()
        previous_id, stale_id = previous.id, stale.id
    with TestClient(app) as client:
        headers = {"X-API-Key": key}
        limited = client.post("/v1/scans", headers=headers)
        assert limited.status_code == 429
        assert 110 <= int(limited.headers["Retry-After"]) <= 120
        with SessionLocal() as db:
            db.get(Scan, previous_id).created_at = now-timedelta(hours=2)
            db.commit()
        fresh = client.post("/v1/scans", headers=headers)
        assert fresh.status_code == 202 and fresh.json()["scan_id"] != stale_id
        assert client.post("/v1/scans", headers=headers).json() == fresh.json()


def test_scan_stays_pending_when_the_shared_queue_is_full(isolated_redis, monkeypatch):
    monkeypatch.setattr(worker, "EVENT_QUEUE_HIGH_WATER", 1)
    existing = worker.enqueue_batch("site", ["event"], isolated_redis)
    assert existing is not None
    site_id, key = make_site("scan-queue-limit.example.test")
    with SessionLocal() as db:
        db.get(Site, site_id).verified_at = datetime.now(timezone.utc) - timedelta(minutes=1)
        db.commit()

    with TestClient(app) as client:
        response = client.post("/v1/scans", headers={"X-API-Key": key})
        assert response.status_code == 202
        scan_id = response.json()["scan_id"]
    queue = Queue("shield", connection=isolated_redis)
    assert queue.get_job_ids() == [existing.id]
    assert queue.fetch_job("dxs-scan-" + scan_id) is None
    with SessionLocal() as db:
        assert db.get(Scan, scan_id).status == "pending"

    existing.delete()
    with ThreadPoolExecutor(max_workers=2) as pool:
        scan = pool.submit(enqueue_scan, scan_id, isolated_redis)
        event = pool.submit(worker.enqueue_batch, "site", ["another-event"], isolated_redis)
        assert int(scan.result()) + int(event.result() is not None) == 1
    assert queue.count == 1
    if queue.get_job_ids() != ["dxs-scan-" + scan_id]:
        queue.get_jobs()[0].delete()
        assert enqueue_scan(scan_id, isolated_redis)
    assert queue.get_job_ids() == ["dxs-scan-" + scan_id]
    assert not enqueue_scan(scan_id, isolated_redis)
