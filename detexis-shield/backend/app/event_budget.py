"""Optional retained-event limits for small PostgreSQL installations."""
from datetime import datetime, timedelta, timezone
import math
import os

from fastapi import HTTPException
from sqlalchemy import func, select, text

from .models import Event, Site, User


def _limit(name):
    value = int(os.getenv(name, "0"))
    if value < 0:
        raise ValueError(f"{name} cannot be negative")
    return value


DAILY_EVENTS = _limit("SHIELD_DAILY_EVENTS")
DATABASE_MIB = _limit("SHIELD_DATABASE_PAUSE_MIB")


def _storage_paused(db):
    if not DATABASE_MIB:
        return False
    if db.bind.dialect.name != "postgresql":
        raise RuntimeError("SHIELD_DATABASE_PAUSE_MIB requires PostgreSQL")
    # This is an early stop for new events. It cannot measure the Windows
    # host's free space or reserve capacity for pending jobs and PostgreSQL WAL.
    size = db.scalar(text("SELECT pg_database_size(current_database())"))
    return size >= DATABASE_MIB * 1024 * 1024


def _usage(db, owner_id, now, legacy_site_id=None):
    start = now.replace(hour=0, minute=0, second=0, microsecond=0)
    reset = start + timedelta(days=1)
    scope = (Event.site_id.in_(select(Site.id).where(Site.owner_id == owner_id))
             if owner_id else Event.site_id == legacy_site_id)
    used = db.scalar(select(func.count()).select_from(Event).where(
        scope, Event.received_at >= start, Event.received_at < reset)) if DAILY_EVENTS else 0
    return {"used": used, "limit": DAILY_EVENTS, "reset_at": reset,
            "storage_paused": _storage_paused(db)}


def workspace_usage(db, owner_id):
    if DAILY_EVENTS or DATABASE_MIB:
        return _usage(db, owner_id, datetime.now(timezone.utc))


def check_batch(db, site, rows):
    """Run in the insert transaction, after authentication and the Redis burst check."""
    if not rows or not (DAILY_EVENTS or DATABASE_MIB):
        return
    # All keys and sites in one workspace share this lock. NO KEY UPDATE
    # permits foreign-key checks. Deletion also takes the owner lock first.
    if site.owner_id:
        scope = select(User.id).where(User.id == site.owner_id)
    else:
        scope = select(Site.id).where(Site.id == site.id, Site.owner_id.is_(None))
    if db.scalar(scope.with_for_update(key_share=True)) is None:
        raise HTTPException(401, "invalid api key")
    now = datetime.now(timezone.utc)
    # Use one receipt timestamp for the whole batch, even across midnight.
    # Items received together do not establish a strict incident sequence.
    for row in rows:
        row["received_at"] = now
    usage = _usage(db, site.owner_id, now, site.id)
    remaining = max(0, DAILY_EVENTS - usage["used"])
    if not usage["storage_paused"] and (not DAILY_EVENTS or len(rows) <= remaining):
        return
    # Near either boundary, count only distinct *new* IDs before writing.
    # Retrying an already accepted batch still yields the normal 202 response.
    ids = {row["event_id"] for row in rows}
    existing = set(db.scalars(select(Event.event_id).where(
        Event.site_id == site.id, Event.event_id.in_(ids))))
    new_count = len(ids - existing)
    if new_count and usage["storage_paused"]:
        raise HTTPException(503, "Event storage paused. Contact the Shield operator.",
                            headers={"Retry-After": "300"})
    if new_count > remaining:
        wait = math.ceil((usage["reset_at"] - now).total_seconds())
        raise HTTPException(429, "Batch exceeds the remaining workspace allowance. Resets at 00:00 UTC.",
                            headers={"Retry-After": str(max(1, wait))})
