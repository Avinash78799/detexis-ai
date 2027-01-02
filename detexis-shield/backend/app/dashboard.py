from pathlib import Path
import hashlib
import os
import re
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import Response
from fastapi.security import HTTPBasic, HTTPBasicCredentials
from fastapi.templating import Jinja2Templates
from sqlalchemy import select

from .auth import current_site, legacy_site
from .db import get_db
from . import advisory
from .event_budget import workspace_usage
from .delivery import latest_issue
from .models import Alert, Event, Incident, Scan
from .scan_jobs import verification_status

router = APIRouter()
basic = HTTPBasic(auto_error=False)
templates = Jinja2Templates(directory=str(Path(__file__).parent / "templates"))


def support_contact():
    address = os.getenv("SHIELD_SUPPORT_EMAIL", "").strip()
    if len(address) <= 254 and re.fullmatch(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,63}", address):
        return address
    return None


def utc_stamp(value: datetime):
    # SQLite stores UTC values without a zone. PostgreSQL returns aware timestamps.
    if value.tzinfo is not None:
        value = value.astimezone(timezone.utc)
    return value.strftime("%d %b %Y, %H:%M:%S")


templates.env.filters["utc_stamp"] = utc_stamp
templates.env.globals["support_contact"] = support_contact
templates.env.globals["public_beta"] = lambda: os.getenv("SHIELD_HOSTING") == "railway" or bool(os.getenv("SHIELD_BETA_INVITE_SECRET"))
templates.env.globals["scan_actions"] = {
    "exposed_files": "Remove the listed files from public hosting. If a file contained credentials, rotate them and review access logs.",
    "tls": "Check that your host serves a trusted certificate for this hostname and renew or replace it if needed.",
    "strict-transport-security": "Enable HSTS on HTTPS responses after confirming that the site can consistently serve HTTPS.",
    "content-security-policy": "Add a Content Security Policy for the resources your site uses. Check for broken pages before enforcing it.",
    "x-content-type-options": "Set X-Content-Type-Options to nosniff on your site's responses.",
    "referrer-policy": "Set a Referrer-Policy that matches your site's privacy and integration needs.",
    "frame_policy": "Set a frame-ancestors policy that limits which sites can embed these pages.",
    "session_cookie_flags": "Set Secure and HttpOnly on authentication cookies. Choose a SameSite setting that supports your sign-in flow.",
    "spf": "Check the domain's SPF record against the approved senders listed by your mail provider.",
    "dmarc": "Review DMARC reports and coordinate enforcement with your mail provider before changing the policy.",
    "dkim": "Ask your mail provider for the active DKIM selectors and verify the corresponding DNS records.",
}
templates.env.globals["asset_versions"] = {
    name: hashlib.sha256((Path(__file__).parent / "static" / name).read_bytes()).hexdigest()[:12]
    for name in ("dashboard.css", "dashboard.js", "account.css", "api.js", "account.js", "htmx.min.js", "inbox.js", "analyze.js", "analyze.css",
                 "mark.svg", "navigation.js", "install.js", "local-file.js", "file-indicators.json")
}


def dashboard_site(credentials: HTTPBasicCredentials | None = Depends(basic), db=Depends(get_db)):
    try:
        if credentials is None:
            raise HTTPException(401)
        site = current_site(x_api_key=credentials.password, db=db)
    except HTTPException:
        raise HTTPException(401, "Use your site API key as the password", headers={"WWW-Authenticate": 'Basic realm="Detexis Shield", charset="UTF-8"'})
    return legacy_site(site)


def context(db, site):
    now = datetime.now(timezone.utc)
    def age(value):
        if value.tzinfo is None:
            value = value.replace(tzinfo=timezone.utc)
        return now - value
    sensor_status = ("Awaiting first heartbeat" if site.last_heartbeat is None else
                     "Reporting" if age(site.last_heartbeat) <= timedelta(minutes=3) else "Heartbeat overdue")
    verification = {"unverified": "Not verified", "verified": "Verified", "expired": "Verification expired"}
    latest_alert = db.scalar(select(Alert.status).where(Alert.site_id == site.id)
                             .order_by(Alert.created_at.desc(), Alert.id).limit(1))
    external_delivery = {
        "pending": "Awaiting delivery check",
        "unconfigured": "No external destination",
        "sent": "Delivered externally",
        "failed": "External delivery failed",
    }.get(latest_alert, "No attempts recorded")
    # The feed and the site's oldest pending request share one database snapshot.
    # Keep unused telemetry and large JSON feature sets out of frequent reads.
    extra = []
    if advisory.enabled():
        extra.append(Event.features["advisory"]["above_threshold"].as_boolean().label("advisory_flag"))
    events = db.execute(
        select(Event.received_at, Event.method, Event.path, Event.status, Event.findings,
               Event.features["private_analytics_url"].as_boolean().label("private_analytics_url"),
               Event.processed_at, *extra, Event.oldest_pending_at(site.id).label("oldest_pending_at"))
        .where(Event.site_id == site.id).order_by(Event.received_at.desc()).limit(50)
    ).all()
    oldest_pending = events[0].oldest_pending_at if events else None
    if not events:
        traffic_status = "waiting"
    elif oldest_pending is None:
        traffic_status = "processed"
    else:
        traffic_status = "delayed" if age(oldest_pending) > timedelta(minutes=1) else "pending"
    usage = workspace_usage(db, site.owner_id) if site.owner_id and not site.settings.get("scan_only") else None
    return {"advisory_enabled": advisory.enabled(), "site": site, "event_usage": usage, "delivery_issue": latest_issue(site, now),
            "sensor_status": sensor_status, "verification_status": verification[verification_status(site, now)],
            "external_delivery": external_delivery,
            "traffic_status": traffic_status, "pending_count": sum(event.processed_at is None for event in events),
            "events": events,
            "incidents": db.scalars(select(Incident).where(Incident.site_id == site.id).order_by(Incident.last_seen.desc()).limit(20)).all(),
            "scans": db.scalars(select(Scan).where(Scan.site_id == site.id).order_by(Scan.created_at.desc()).limit(5)).all()}


@router.get("/dashboard")
def dashboard(request: Request, site=Depends(dashboard_site), db=Depends(get_db)):
    return templates.TemplateResponse(request=request, name="dashboard.html", context=context(db, site))


def feed_response(request, data):
    # Recheck ownership and render fresh time-dependent warnings on every poll.
    # The browser only acknowledges content it actually applied to the page.
    response = templates.TemplateResponse(request=request, name="feed.html", context=data)
    response.headers["Vary"] = "Accept, HX-Request, X-Shield-Feed"
    if request.headers.get("hx-request") == "true":
        version = hashlib.sha256(response.body).hexdigest()
        response.headers["X-Shield-Feed"] = version
        if request.headers.get("x-shield-feed") == version:
            return Response(status_code=204, headers={"Vary": response.headers["Vary"], "X-Shield-Feed": version})
    return response


@router.get("/dashboard/feed")
def feed(request: Request, site=Depends(dashboard_site), db=Depends(get_db)):
    return feed_response(request, context(db, site))


@router.get("/v1/incidents")
def incidents(site=Depends(legacy_site), db=Depends(get_db)):
    rows = db.scalars(select(Incident).where(Incident.site_id == site.id).order_by(Incident.last_seen.desc()).limit(100)).all()
    return [{"id": r.id, "severity": r.severity, "rules": r.rules, "correlations": r.reported_correlations,
             "event_count": r.event_count, "last_seen": r.last_seen} for r in rows]
