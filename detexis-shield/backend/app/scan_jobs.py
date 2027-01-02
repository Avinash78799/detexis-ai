import os
from datetime import datetime, timedelta, timezone

import httpx
from sqlalchemy import or_, select, update

from .db import SessionLocal
from .models import Scan, Site
from .worker import enqueue_if_room, utc

VERIFICATION_MAX_AGE = timedelta(days=7)
EXPIRED_SCAN_BATCH_SIZE = 200
SCAN_ORPHAN_GRACE = timedelta(minutes=2)


def verification_status(site, now):
    if site.verified_at is None:
        return "unverified"
    return "verified" if utc(site.verified_at) > now - VERIFICATION_MAX_AGE else "expired"


def run_scan(scan_id):
    with SessionLocal() as db:
        record = db.scalar(select(Scan).where(Scan.id == scan_id).with_for_update())
        if record is None or record.status != "pending":
            return
        site = db.get(Site, record.site_id)
        if (site is None or verification_status(site, datetime.now(timezone.utc)) != "verified"
                or utc(site.verified_at) > utc(record.created_at)):
            record.status = "unverified"
        else:
            try:
                # Only this dispatcher holds DB credentials; the scanner service does not.
                with httpx.Client(timeout=30, trust_env=False) as http:
                    response = http.post(os.getenv("SCANNER_SERVICE_URL", "http://scanner:8001") + "/scan",
                                         json={"domain": site.domain, "selectors": site.settings.get("dkim_selectors", [])})
                    response.raise_for_status()
                    record.result = response.json()
                    record.status = "complete"
            except Exception:
                record.status = "failed"
                record.result = {"error": "Scanner unavailable, unsafe target, or scan failed"}
        db.commit()


def enqueue_scan(scan_id, redis):
    """Serialize publishers per site; recover a pending scan after Redis loss."""
    from rq import Queue
    with SessionLocal() as db:
        site = db.scalar(select(Site).join(Scan, Scan.site_id == Site.id)
                         .where(Scan.id == scan_id).with_for_update(of=Site, key_share=True))
        if site is None:
            return False
        # The dispatcher holds this row throughout a scan. Never republish
        # while a scan is running even if Redis has lost all of its keys.
        record = db.scalar(select(Scan).where(Scan.id == scan_id).with_for_update(skip_locked=True))
        if record is None or record.status != "pending":
            return False
        queue = Queue("shield", connection=redis)
        identity = "dxs-scan-" + scan_id
        job = queue.fetch_job(identity)
        if job is not None:
            if job.get_status() in {"deferred", "scheduled"}:
                return False
            # A queue list and the RQ job hash can disappear independently.
            # Give a worker time to move the job between Redis structures.
            stamp = job.started_at or job.enqueued_at or job.created_at
            if job.get_status() in {"queued", "started"} and (
                    datetime.now(timezone.utc) - utc(stamp) < SCAN_ORPHAN_GRACE
                    or redis.lpos(queue.key, identity) is not None
                    or redis.lpos(queue.intermediate_queue.key, identity) is not None):
                return False
            started = queue.started_job_registry
            if identity in set(started.get_job_ids(cleanup=False)) - set(started.get_expired_job_ids()):
                return False
            job.delete()
        else:
            # Repair a surviving queue reference before reusing its stable id.
            redis.lrem(queue.key, 0, identity)
        return enqueue_if_room(queue, "app.scan_jobs.run_scan", args=(scan_id,),
                               job_id=identity, timeout=45, result_ttl=0) is not None


def expire_pending_scans(now):
    """Close stale requests even when their Redis jobs disappeared."""
    with SessionLocal() as db:
        stale = (select(Scan.id).join(Site, Site.id == Scan.site_id)
                 .where(Scan.status == "pending", or_(
                     Site.verified_at.is_(None),
                     Site.verified_at <= now - VERIFICATION_MAX_AGE,
                     Site.verified_at > Scan.created_at,
                 ))
                 .order_by(Scan.created_at, Scan.id).limit(EXPIRED_SCAN_BATCH_SIZE)
                 .with_for_update(of=Scan, skip_locked=True))
        db.execute(update(Scan).where(Scan.id.in_(stale), Scan.status == "pending")
                   .values(status="unverified"))
        db.commit()


def schedule_rescans(redis):
    now = datetime.now(timezone.utc)
    expire_pending_scans(now)
    with SessionLocal() as db:
        sites = list(db.scalars(select(Site.id).where(Site.verified_at.is_not(None))))
    for site_id in sites:
        with SessionLocal() as db:
            site = db.scalar(select(Site).where(Site.id == site_id)
                             .with_for_update(key_share=True, skip_locked=True))
            if site is None or verification_status(site, now) != "verified":
                continue
            pending = db.scalar(select(Scan).where(Scan.site_id == site.id, Scan.status == "pending",
                                                  Scan.created_at >= site.verified_at)
                                .order_by(Scan.created_at, Scan.id).limit(1))
            if pending is not None:
                record = pending
            elif site.settings.get("daily_scans") is True:
                recent = db.scalar(select(Scan.id).where(
                    Scan.site_id == site.id, Scan.status.in_(("complete", "failed")),
                    Scan.created_at >= now - timedelta(days=1)).limit(1))
                if recent is not None:
                    continue
                record = Scan(site_id=site.id)
                db.add(record)
            else:
                continue
            # A fast worker must be able to see the row when the job is published.
            db.commit()
            scan_id = record.id
        enqueue_scan(scan_id, redis)
