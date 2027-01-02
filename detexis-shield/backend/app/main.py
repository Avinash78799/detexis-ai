from datetime import datetime, timezone
from fastapi import Depends, FastAPI, Header, HTTPException
from sqlalchemy.orm import Session
from sqlalchemy import select, update
from .delivery import REPORT_KEY
from sqlalchemy.exc import IntegrityError, OperationalError
from sqlalchemy.dialects import postgresql, sqlite
from detexis_shield.redact import redact_query
from .auth import current_site
from .db import get_db
from .models import ApiKey, Event, Site
from .schemas import BatchIn, MAX_INGEST_QUERY_LENGTH
from .redis_store import get_redis
from .rate_limit import enforce_limit
from .event_budget import check_batch
from .body_limit import IngestBodyLimit
from .dashboard import router as dashboard_router
from .scan_api import router as scan_router
from .accounts import router as account_router, pages as account_pages
from .incident_inbox import router as inbox_router
from .threat_analysis import router as analysis_router
from .av_link import router as av_router
from .rule_manifest import RULESET_VERSION, RULESET_RELEASE, RULES_SHA256
from .detection import router as detection_router
from .sensor_health import router as sensor_health_router
from pathlib import Path
from fastapi.staticfiles import StaticFiles
from fastapi.exception_handlers import http_exception_handler, request_validation_exception_handler
from fastapi.exceptions import RequestValidationError
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.responses import JSONResponse, RedirectResponse
from urllib.parse import urlencode

app = FastAPI(title="Detexis Shield API")
app.add_middleware(IngestBodyLimit)
app.include_router(dashboard_router)
app.include_router(scan_router)
app.include_router(account_router)
app.include_router(account_pages)
app.include_router(inbox_router)
app.include_router(analysis_router)
app.include_router(av_router)
app.include_router(detection_router)
app.include_router(sensor_health_router)
app.mount("/static", StaticFiles(directory=str(Path(__file__).parent / "static")), name="static")


@app.exception_handler(StarletteHTTPException)
async def account_navigation_errors(request, exc):
    if (exc.status_code == 401 and request.method == "GET" and "text/html" in request.headers.get("accept", "")
            and (request.url.path in {"/app/inbox", "/app/analyze", "/app/detection", "/app/sensor-health"} or request.url.path.startswith("/app/sites/"))):
        target = request.url.path + ("?" + request.url.query if request.url.query else "")
        return RedirectResponse("/app?" + urlencode({"next": target}), status_code=303,
                                headers={"Cache-Control": "no-store"})
    return await http_exception_handler(request, exc)


@app.exception_handler(RequestValidationError)
async def private_request_validation_errors(request, exc):
    # Validation details can contain entire inputs, including telemetry or credentials.
    if request.method == "POST" and (request.url.path in {"/v1/events", "/v1/heartbeat"} or request.url.path.startswith("/app/api/")):
        return JSONResponse({"detail": "Invalid request. Check the submitted fields and try again."}, status_code=422)
    return await request_validation_exception_handler(request, exc)


@app.exception_handler(OperationalError)
async def database_unavailable(request, exc):
    return JSONResponse({"detail": "Database temporarily unavailable. Try again shortly."},
                        status_code=503, headers={"Retry-After": "2"})


@app.middleware("http")
async def security_headers(request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=(), payment=()"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Content-Security-Policy"] = "default-src 'self'; script-src 'self'; style-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
    if request.url.path == "/ready" and request.method == "GET":
        # Public one-bit dependency check. Never expose authenticated routes.
        response.headers["Access-Control-Allow-Origin"] = "https://detexis-shield.netlify.app"
        response.headers["Cache-Control"] = "no-store"
    if request.url.path.startswith(("/dashboard", "/v1/", "/app")):
        response.headers["Cache-Control"] = "no-store"
    return response


def insert_ignore(db: Session, rows: list[dict]):
    """Idempotent insert: duplicate event_ids are skipped, so retries are safe."""
    dialect = postgresql if db.bind.dialect.name == "postgresql" else sqlite
    stmt = dialect.insert(Event).values(rows).on_conflict_do_nothing(index_elements=["site_id", "event_id"])
    inserted = db.execute(stmt.returning(Event.event_id)).scalars().all()
    db.commit()
    return inserted


@app.get("/health")
def health():
    return {"ok": True}


@app.get("/ready")
def ready(db: Session = Depends(get_db), redis=Depends(get_redis)):
    from fastapi import HTTPException
    from sqlalchemy import text
    try:
        db.execute(text("SELECT 1"))
        redis.ping()
    except Exception:
        raise HTTPException(503, "dependencies unavailable")
    return {"ok": True}


@app.post("/v1/events", status_code=202)
def ingest(batch: BatchIn, site: Site = Depends(current_site), db: Session = Depends(get_db),
           redis=Depends(get_redis)):
    enforce_limit(redis, site.id, len(batch.events))
    # site_id always comes from the API key, never from the payload (tenant isolation).
    rows = []
    for event in batch.events:
        # The worker derives numeric features from the sanitized request.
        # Do not persist arbitrary client JSON in the queue's pending rows.
        row = event.model_dump(exclude={"features"})
        # Older sensors may have missed sensitive fields in the submitted query.
        row["query_redacted"] = redact_query(event.query_redacted, max_len=MAX_INGEST_QUERY_LENGTH)
        row["site_id"] = site.id
        rows.append(row)
    site_id = site.id
    try:
        check_batch(db, site, rows)
        inserted = insert_ignore(db, rows) if rows else []
    except IntegrityError:
        db.rollback()
        if db.get(Site, site_id) is None:
            raise HTTPException(401, "invalid api key")
        raise
    from .worker import enqueue_batch
    from redis.exceptions import RedisError
    queued = True
    if inserted:
        try:
            queued = enqueue_batch(site_id, inserted, redis) is not None
        except RedisError:
            queued = False  # Durable pending rows are recovered by maintenance.
    return {"accepted": len(inserted), "duplicates": len(rows) - len(inserted), "queued": queued}


@app.get("/v1/config")
def config(site: Site = Depends(current_site)):
    # Blocking stays disabled in v1 regardless of the stored mode.
    return {"site_id": site.id, "mode": "monitor", "rules_version": RULESET_VERSION, "rules_release":RULESET_RELEASE,
            "rules_source_sha256":RULES_SHA256, "honeytokens": site.honeytokens}


@app.post("/v1/heartbeat")
def heartbeat(site: Site = Depends(current_site), db: Session = Depends(get_db),
              overflow: str = Header("0", alias="X-Shield-Overflow", pattern=r"^[0-9]{1,15}$"),
              unconfirmed: str = Header("0", alias="X-Shield-Unconfirmed", pattern=r"^[0-9]{1,15}$")):
    # Authentication read the site before this lock. Reload its settings so a
    # concurrent scan configuration change cannot be overwritten by a report.
    site = db.scalar(select(Site).where(Site.id == site.id).with_for_update(key_share=True)
                     .execution_options(populate_existing=True))
    if site is None:
        raise HTTPException(401, "invalid api key")
    # Recheck revocation after taking the site lock, in the same order as revoke_key.
    stamp = datetime.now(timezone.utc)
    authenticated = db.scalar(update(ApiKey).where(
        ApiKey.id == db.info.get("sensor_key_id"), ApiKey.site_id == site.id, ApiKey.revoked.is_(False)
    ).values(last_heartbeat=stamp).returning(ApiKey.id))
    if authenticated is None:
        raise HTTPException(401, "invalid api key")
    site.last_heartbeat = stamp
    result = {"ok": True}
    if int(overflow) or int(unconfirmed):
        # Repeated reports can follow a lost HTTP response. Never sum them.
        site.settings = {**site.settings, REPORT_KEY: {
            "received_at": site.last_heartbeat.isoformat(),
            "overflow": int(overflow), "unconfirmed": int(unconfirmed),
        }}
        result["delivery_recorded"] = True
    db.commit()
    return result
