"""A bounded, site-scoped observation of potential gaps in request monitoring."""
from datetime import datetime, timedelta, timezone

from sqlalchemy import select

from .models import Event, Site

REPORT_KEY = "last_delivery_issue"
REPORT_WINDOW = timedelta(hours=24)


def latest_issue(site, now=None):
    report = site.settings.get(REPORT_KEY)
    if not report:
        return None
    received = datetime.fromisoformat(report["received_at"])
    if (now or datetime.now(timezone.utc)) - received >= REPORT_WINDOW:
        return None
    return {"received_at": received, "overflow": report["overflow"], "unconfirmed": report["unconfirmed"]}


def owner_signals(db, owner_id, now=None):
    now = now or datetime.now(timezone.utc)
    # One indexed lookup per owned site, irrespective of queue length.
    oldest = Event.oldest_pending_at(Site.id).correlate(Site)
    sites = db.execute(select(Site, oldest).where(Site.owner_id == owner_id).order_by(Site.id).limit(10))
    reports = []
    delays = []
    for site, pending in sites:
        identity = {"site_id": site.id, "domain": site.domain}
        report = latest_issue(site, now)
        if report:
            reports.append({**identity, **report})
        if pending is not None:
            if pending.tzinfo is None:
                pending = pending.replace(tzinfo=timezone.utc)
            if now - pending > timedelta(minutes=1):
                delays.append({**identity, "oldest_pending_at": pending})
    return {
        "delivery_issues": sorted(reports, key=lambda row: row["received_at"], reverse=True),
        "processing_delays": sorted(delays, key=lambda row: row["oldest_pending_at"]),
    }
