import hashlib
import hmac
from math import ceil
import secrets
import os
import httpx
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select, update
from redis.exceptions import RedisError

from .auth import legacy_site
from .db import get_db
from .models import Scan, Site
from .redis_store import get_redis
from .safe_fetch import domain_name, UnsafeTarget
from .scanner import txt
from .scan_jobs import verification_status
from .worker import utc

router = APIRouter()

HTTP_PROOF_ERRORS = {
    "missing": "No matching DNS proof was found. The HTTPS proof file was not found. Publish the current file at the exact URL, then try again.",
    "mismatch": "No matching DNS proof was found. The HTTPS file does not match this website's current proof. Upload the current file, then try again.",
    "unreachable": "No matching DNS proof was found. Shield could not reach the HTTPS proof URL. Check that it opens over HTTPS, then try again.",
    "http_status": "No matching DNS proof was found. The HTTPS proof URL must return HTTP 200. Check that the file is publicly accessible, then try again.",
    "unavailable": "The HTTPS proof check is temporarily unavailable. Try again shortly.",
}
UNCONFIRMED_PROOF = "No matching proof was found in DNS or in the HTTPS file. Check the published value and try again."


@router.post("/v1/domain/verification")
def start_verification(site=Depends(legacy_site), db=Depends(get_db)):
    try:
        domain = domain_name(site.domain)
    except UnsafeTarget:
        raise HTTPException(422, "site must use a valid DNS domain")
    token = "dxs-verification=" + secrets.token_urlsafe(32)
    site.verification_hash = hashlib.sha256(token.encode()).hexdigest()
    site.verified_at = None
    db.commit()
    return {"record": "_detexis." + domain, "type": "TXT", "value": token,
            "http_url": f"https://{domain}/.well-known/detexis-shield.txt",
            "instructions": "Publish the value in either the TXT record or the exact HTTPS file"}


def verify_http(domain, expected_hash):
    try:
        with httpx.Client(timeout=15, trust_env=False) as http:
            response = http.post(os.getenv("SCANNER_SERVICE_URL", "http://scanner:8001") + "/verify",
                                 json={"domain": domain, "expected_hash": expected_hash})
            response.raise_for_status()
            result = response.json()
            if result.get("verified") is True:
                return None
            return HTTP_PROOF_ERRORS.get(result.get("reason"), UNCONFIRMED_PROOF)
    except Exception:
        return HTTP_PROOF_ERRORS["unavailable"]


@router.post("/v1/domain/verify")
def confirm_verification(site=Depends(legacy_site), db=Depends(get_db), redis=Depends(get_redis)):
    site_id, domain, expected_hash = site.id, site.domain, site.verification_hash
    if not expected_hash:
        raise HTTPException(409, "request a verification token first")
    try:
        cooldown = f"dxs:verify-cooldown:{site_id}"
        if not redis.set(cooldown, "1", nx=True, ex=60):
            remaining = max(1, min(60, ceil(redis.pttl(cooldown) / 1000)))
            raise HTTPException(429, "verification cooldown", headers={"Retry-After": str(remaining)})
    except RedisError:
        raise HTTPException(503, "verification temporarily unavailable")
    try:
        values = txt("_detexis." + domain_name(domain))
    except Exception:
        values = []
    dns_verified = any(hmac.compare_digest(hashlib.sha256(value.encode()).hexdigest(), expected_hash) for value in values)
    if not dns_verified:
        proof_error = verify_http(domain, expected_hash)
        if proof_error is not None:
            raise HTTPException(422, proof_error)
    # The lookup can outlive a challenge rotation. Verify only the challenge checked above.
    confirmed = db.scalar(update(Site).where(
        Site.id == site_id, Site.domain == domain, Site.verification_hash == expected_hash,
    ).values(verified_at=datetime.now(timezone.utc)).returning(Site.id))
    if confirmed is None:
        raise HTTPException(409, "Verification challenge changed. Refresh the website settings before trying again")
    db.commit()
    return {"verified": True}


@router.post("/v1/scans", status_code=202)
def request_scan(site=Depends(legacy_site), db=Depends(get_db), redis=Depends(get_redis)):
    site = db.scalar(select(Site).where(Site.id == site.id).with_for_update().execution_options(populate_existing=True))
    if site is None:
        raise HTTPException(404, "Website not found")
    now = datetime.now(timezone.utc)
    state = verification_status(site, now)
    if state != "verified":
        raise HTTPException(403, "recent domain ownership verification required",
                            headers={"X-Shield-Verification-Required": state})
    scans = select(Scan).where(Scan.site_id == site.id)
    pending = db.scalar(scans.where(Scan.status == "pending", Scan.created_at >= site.verified_at))
    recent = db.scalar(scans.where(Scan.status.in_(("complete", "failed"))).order_by(Scan.created_at.desc()).limit(1))
    if pending:
        record = pending
    else:
        if recent:
            remaining = (utc(recent.created_at) + timedelta(hours=1) - now).total_seconds()
            if remaining > 0:
                raise HTTPException(429, "Wait before requesting another scan",
                                    headers={"Retry-After": str(ceil(remaining))})
        record = Scan(site_id=site.id)
        db.add(record)
    db.commit()
    try:
        from .scan_jobs import enqueue_scan
        enqueue_scan(record.id, redis)
    except RedisError:
        pass  # Maintenance requeues pending scans.
    return {"scan_id": record.id}


@router.get("/v1/scans/{scan_id}")
def get_scan(scan_id: str, site=Depends(legacy_site), db=Depends(get_db)):
    record = db.scalar(select(Scan).where(Scan.id == scan_id, Scan.site_id == site.id))
    if record is None:
        raise HTTPException(404, "scan not found")
    return {"id": record.id, "status": record.status, "result": record.result}
