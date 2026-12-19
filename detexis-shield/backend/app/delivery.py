"""A bounded, site-scoped observation of potential gaps in request monitoring."""
from datetime import datetime, timedelta, timezone

from sqlalchemy import select

from .models import Site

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


def owner_issues(db, owner_id):
    now = datetime.now(timezone.utc)
    # A workspace is limited to ten sites. Never expose the complete settings.
    sites = db.scalars(select(Site).where(Site.owner_id == owner_id).order_by(Site.id).limit(10))
    reports = []
    for site in sites:
        report = latest_issue(site, now)
        if report:
            reports.append({"site_id": site.id, "domain": site.domain, **report})
    return sorted(reports, key=lambda row: row["received_at"], reverse=True)
