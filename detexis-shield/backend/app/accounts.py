"""Owner authentication is independent of sensor API keys."""
import base64
import hashlib
from io import BytesIO
from zipfile import ZipFile
import hmac
import os
import re
import secrets
import time
from datetime import datetime, timedelta, timezone
from urllib.parse import urlsplit
from typing import Annotated, Literal

from argon2 import PasswordHasher
from argon2.exceptions import VerificationError, InvalidHashError
from fastapi import BackgroundTasks, APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, Field, field_validator
from redis.exceptions import RedisError
from sqlalchemy import select, func, delete, text
from sqlalchemy.exc import IntegrityError, OperationalError

from .auth import new_api_key
from .db import get_db
from . import account_mail, event_budget
from .delivery import latest_issue
from .models import User, BrowserSession, RedeemedInvite, Site, ApiKey, Event
from .redis_store import get_redis
from .safe_fetch import domain_name, UnsafeTarget

router = APIRouter(prefix="/app/api")
pages = APIRouter()
hasher = PasswordHasher(time_cost=2, memory_cost=19456, parallelism=1)
dummy = hasher.hash(secrets.token_urlsafe(32))
COOKIE = "__Host-dxs_session"


def digest(value):
    return hashlib.sha256(value.encode()).hexdigest()


class Credentials(BaseModel):
    email: str = Field(max_length=254)
    password: str = Field(min_length=12, max_length=128)

    @field_validator("email")
    @classmethod
    def email_address(cls, value):
        value = value.strip().lower()
        if not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", value):
            raise ValueError("Enter a valid email address")
        return value


class Registration(Credentials):
    invite_code: str = Field(default="", max_length=64)


INVITE_HOURS = 72


def _signed_invite(email, secret, issued):
    # Bind the issuance time and normalized address to the same authenticator.
    stamp = f"{issued:08x}"
    payload = f"shield-beta-v2:{stamp}:{email.strip().lower()}".encode()
    return stamp + hmac.new(secret.encode(), payload, hashlib.sha256).hexdigest()[:56]


def beta_invite(email, secret):
    if len(secret) < 32:
        raise ValueError("Beta registration needs a private invitation secret")
    return _signed_invite(email, secret, int(time.time()))


def valid_invite(email, secret, code):
    if len(secret) < 32 or not re.fullmatch(r"[0-9a-f]{64}", code):
        return False
    issued = int(code[:8], 16)
    return (0 <= time.time() - issued < INVITE_HOURS * 3600
            and hmac.compare_digest(_signed_invite(email, secret, issued), code))


def same_origin(request):
    try:
        origin = urlsplit(request.headers.get("origin", ""))
    except ValueError:
        raise HTTPException(403, "Invalid request origin")
    if origin.scheme != "https" or origin.netloc != request.url.netloc:
        raise HTTPException(403, "Use this website over HTTPS to submit changes")


def public_signup():
    return os.getenv("SHIELD_REGISTRATION") == "public"


def throttle(request, redis, *, identity=None, limit=10, namespace="account"):
    ip = identity or (request.client.host if request.client else "unknown")
    try:
        count = redis.eval("local n=redis.call('INCR',KEYS[1]); if n==1 then redis.call('EXPIRE',KEYS[1],60) end; return n", 1, "dxs:" + namespace + ":" + digest(ip))
    except RedisError:
        raise HTTPException(503, "Account access temporarily unavailable")
    if count > limit:
        raise HTTPException(429, "Please wait before trying again", headers={"Retry-After": "60"})


def issue_session(db, user, response):
    token = secrets.token_urlsafe(32)
    csrf = digest("csrf:" + token)
    db.add(BrowserSession(token_hash=digest(token), user_id=user.id, csrf_hash=digest(csrf),
                          expires_at=datetime.now(timezone.utc) + timedelta(hours=24)))
    db.commit()
    response.set_cookie(COOKIE, token, max_age=86400, secure=True, httponly=True, samesite="strict", path="/")
    response.headers["Cache-Control"] = "no-store"
    return {"email": user.email, "csrf_token": csrf, **({"email_verified": bool(user.email_verified_at)} if account_mail.configured() else {})}


def invalid_session(status_code, detail):
    return HTTPException(status_code, detail, headers={"X-Shield-Session-Invalid": "1"})


def owner(request: Request, db=Depends(get_db)):
    token = request.cookies.get(COOKIE, "")
    session = db.get(BrowserSession, digest(token)) if 20 <= len(token) <= 128 else None
    now = datetime.now(timezone.utc)
    if session is None:
        raise invalid_session(401, "Sign in to continue")
    expires = session.expires_at
    if expires.tzinfo is None:
        expires = expires.replace(tzinfo=timezone.utc)
    if expires <= now:
        raise invalid_session(401, "Session expired; sign in again")
    is_write = request.method not in {"GET", "HEAD", "OPTIONS"}
    if is_write:
        same_origin(request)
    csrf = request.headers.get("x-csrf-token", "")
    # An open workspace supplies its session token even on reads. A different
    # session cookie may have been set by sign-in or recovery in another tab.
    if (is_write or csrf) and not hmac.compare_digest(session.csrf_hash, digest(csrf)):
        raise invalid_session(403, "Your session changed. Refresh the workspace before continuing.")
    user = db.get(User, session.user_id)
    if user is None:
        raise invalid_session(401, "Sign in to continue")
    return user


@router.post("/register", status_code=201)
def register(body: Registration, request: Request, response: Response, db=Depends(get_db), redis=Depends(get_redis)):
    same_origin(request)
    if public_signup():
        # Keep bursts of new registrations out of the existing sign-in budget.
        throttle(request, redis, namespace="signup", limit=5)
        throttle(request, redis, namespace="signup-total", identity="all", limit=20)
        if event_budget._storage_paused(db):
            raise HTTPException(503, "Registration temporarily paused for storage capacity. Try again later.")
        secret = ""
    else:
        throttle(request, redis)
        secret = os.getenv("SHIELD_BETA_INVITE_SECRET", "")
    if secret:
        code = body.invite_code.strip().lower()
        if not valid_invite(body.email, secret, code):
            raise HTTPException(403, "Beta registration requires a valid invitation code for this email address. Check the address or request a new code.")
        # Reserve the code in the same transaction as the new user and session.
        # The primary key also serializes simultaneous redemptions.
        expires = datetime.fromtimestamp(int(code[:8], 16), timezone.utc) + timedelta(hours=INVITE_HOURS)
        db.add(RedeemedInvite(code_hash=digest(code), expires_at=expires))
        try:
            db.flush()
        except IntegrityError:
            db.rollback()
            raise HTTPException(409, "Invitation already used. Sign in or request a new code.") from None
    recovery = secrets.token_urlsafe(32)
    user = User(email=body.email, password_hash=hasher.hash(body.password), recovery_hash=digest("recovery:" + recovery))
    db.add(user)
    try:
        db.flush()
    except IntegrityError:
        db.rollback()
        raise HTTPException(409, "Unable to create account; try signing in")
    return {**issue_session(db, user, response), "recovery_code": recovery}


@router.post("/login")
def login(body: Credentials, request: Request, response: Response, db=Depends(get_db), redis=Depends(get_redis)):
    same_origin(request)
    throttle(request, redis)
    # Serialize against recovery so an old password cannot issue a session after reset.
    user = db.scalar(select(User).where(User.email == body.email).with_for_update())
    try:
        hasher.verify(user.password_hash if user else dummy, body.password)
    except (VerificationError, InvalidHashError):
        raise HTTPException(401, "Email or password is incorrect")
    if user is None:
        raise HTTPException(401, "Email or password is incorrect")
    previous = request.cookies.get(COOKIE, "")
    old = db.get(BrowserSession, digest(previous)) if len(previous) <= 128 else None
    if old is not None:
        db.delete(old)
    return issue_session(db, user, response)


class Recovery(Credentials):
    recovery_code: str = Field(min_length=20, max_length=128)


@router.post("/recover")
def recover(body: Recovery, request: Request, response: Response, db=Depends(get_db), redis=Depends(get_redis)):
    same_origin(request)
    throttle(request, redis)
    user = db.scalar(select(User).where(User.email == body.email).with_for_update())
    expected = user.recovery_hash if user and user.recovery_hash else "0" * 64
    valid = hmac.compare_digest(expected, digest("recovery:" + body.recovery_code))
    if user is None or user.recovery_hash is None or not valid:
        raise HTTPException(401, "Unable to recover the account with these details")
    return finish_recovery(user, body.password, db, response)


def finish_recovery(user, password, db, response):
    replacement = secrets.token_urlsafe(32)
    user.password_hash = hasher.hash(password)
    user.recovery_hash = digest("recovery:" + replacement)
    db.execute(delete(BrowserSession).where(BrowserSession.user_id == user.id))
    return {**issue_session(db, user, response), "recovery_code": replacement}


class MailCode(BaseModel):
    code: str = Field(pattern=r"^[a-f0-9]{32}$")


class ResetAddress(BaseModel):
    email: str = Field(max_length=254)


class MailReset(MailCode, Credentials):
    pass


def mail_limit(request, redis, email):
    if not account_mail.configured():
        raise HTTPException(503, "Email unavailable")
    throttle(request, redis, namespace="mail-request", limit=5)
    throttle(request, redis, namespace="mail-destination", identity=email, limit=1)


@router.post("/email/send-verification")
def send_verification(request: Request, user=Depends(owner), db=Depends(get_db), redis=Depends(get_redis)):
    mail_limit(request, redis, user.email)
    if user.email_verified_at:
        return {"verified": True}
    email, bound = user.email, account_mail.binding(user, "verify")
    db.rollback()  # Release the connection during delivery.
    if not account_mail.deliver(redis, email, bound, "verify"):
        raise HTTPException(503, "Email unavailable")
    return {"verified": False}


@router.post("/email/verify")
def confirm_mail(body: MailCode, request: Request, user=Depends(owner), db=Depends(get_db), redis=Depends(get_redis)):
    throttle(request, redis, namespace="mail-confirm")
    user = locked_owner(db, user)
    if not account_mail.configured() or not account_mail.consume(redis, user, "verify", body.code):
        raise HTTPException(400, "Invalid or expired verification code")
    user.email_verified_at = datetime.now(timezone.utc)
    db.commit()
    return {"verified": True}


@router.post("/email/request-reset", status_code=202)
def request_mail_reset(body: ResetAddress, request: Request, tasks: BackgroundTasks,
                       db=Depends(get_db), redis=Depends(get_redis)):
    same_origin(request)
    email = body.email.strip().lower()
    mail_limit(request, redis, email)
    user = db.scalar(select(User).where(User.email == email))
    if user and user.email_verified_at:
        tasks.add_task(account_mail.deliver, redis, email, account_mail.binding(user, "reset"), "reset")
    db.rollback()
    return {"accepted": True}


@router.post("/email/reset")
def reset_by_mail(body: MailReset, request: Request, response: Response,
                  db=Depends(get_db), redis=Depends(get_redis)):
    same_origin(request)
    throttle(request, redis, namespace="mail-reset")
    user = db.scalar(select(User).where(User.email == body.email).with_for_update())
    if (not account_mail.configured() or not user or not user.email_verified_at
            or not account_mail.consume(redis, user, "reset", body.code)):
        raise HTTPException(400, "Invalid or expired reset code")
    return finish_recovery(user, body.password, db, response)


class CurrentPassword(BaseModel):
    password: str = Field(min_length=12, max_length=128)


def locked_owner(db, user, *, no_key_update=False):
    current = db.scalar(select(User).where(User.id == user.id)
                        .with_for_update(key_share=no_key_update).execution_options(populate_existing=True))
    if current is None:
        raise HTTPException(401, "Account no longer available; sign in again")
    return current


class AccountRemoval(CurrentPassword):
    confirmation: Literal["DELETE"]


def limit_removal_wait(db):
    if db.bind.dialect.name == "postgresql":
        db.execute(text("SET LOCAL lock_timeout = '3s'"))
        db.execute(text("SET LOCAL statement_timeout = '10s'"))


@router.post("/account/delete", status_code=204)
def delete_account(body: AccountRemoval, request: Request, response: Response, user=Depends(owner),
                   db=Depends(get_db), redis=Depends(get_redis)):
    from .account_removal import remove_account_data
    throttle(request, redis, identity=user.id, limit=3, namespace="account-delete")
    try:
        limit_removal_wait(db)
        user = locked_owner(db, user, no_key_update=True)
        try:
            hasher.verify(user.password_hash, body.password)
        except (VerificationError, InvalidHashError):
            raise HTTPException(401, "Password is incorrect")
        remove_account_data(db, user.id)
        db.commit()
    except OperationalError:
        db.rollback()
        raise HTTPException(503, "Account removal could not be confirmed. Refresh before retrying")
    response.delete_cookie(COOKIE, path="/", secure=True, httponly=True, samesite="strict")


class PasswordChange(CurrentPassword):
    new_password: str = Field(min_length=12, max_length=128)


@router.post("/password")
def change_password(body: PasswordChange, request: Request, response: Response, user=Depends(owner), db=Depends(get_db), redis=Depends(get_redis)):
    throttle(request, redis, identity=user.id, limit=5, namespace="password-change")
    user = locked_owner(db, user)
    try:
        hasher.verify(user.password_hash, body.password)
    except (VerificationError, InvalidHashError):
        raise HTTPException(401, "Password is incorrect")
    recovery = secrets.token_urlsafe(32)
    user.password_hash = hasher.hash(body.new_password)
    user.recovery_hash = digest("recovery:" + recovery)
    db.execute(delete(BrowserSession).where(BrowserSession.user_id == user.id))
    return {**issue_session(db, user, response), "recovery_code": recovery}


@router.post("/recovery-code")
def replace_recovery_code(body: CurrentPassword, request: Request, user=Depends(owner), db=Depends(get_db), redis=Depends(get_redis)):
    throttle(request, redis, identity=user.id, limit=5, namespace="recovery-code")
    user = locked_owner(db, user)
    try:
        hasher.verify(user.password_hash, body.password)
    except (VerificationError, InvalidHashError):
        raise HTTPException(401, "Password is incorrect")
    recovery = secrets.token_urlsafe(32)
    user.recovery_hash = digest("recovery:" + recovery)
    db.commit()
    return {"recovery_code": recovery}


@router.get("/session")
def session_info(request: Request, response: Response, user=Depends(owner), db=Depends(get_db)):
    # Stable within this session so opening a second tab cannot break the first.
    csrf = digest("csrf:" + request.cookies[COOKIE])
    response.headers["Cache-Control"] = "no-store"
    return {"email": user.email, "csrf_token": csrf, **({"email_verified": bool(user.email_verified_at)} if account_mail.configured() else {})}


@router.post("/logout", status_code=204)
def logout(request: Request, response: Response, user=Depends(owner), db=Depends(get_db)):
    # Recovery or another logout can remove the session after owner() validated
    # it. A missing row is already signed out; still clear this browser's cookie.
    db.execute(delete(BrowserSession).where(BrowserSession.token_hash == digest(request.cookies[COOKIE])))
    db.commit()
    response.delete_cookie(COOKIE, path="/", secure=True, httponly=True, samesite="strict")


class NewSite(BaseModel):
    domain: str = Field(max_length=253)
    setup: Literal["sensor", "scan"] = "sensor"


@router.get("/sites")
def sites(user=Depends(owner), db=Depends(get_db)):
    from .scan_jobs import verification_status

    now = datetime.now(timezone.utc)
    rows = db.scalars(select(Site).where(Site.owner_id == user.id).order_by(Site.created_at.desc()).limit(10))
    result = []
    for site in rows:
        state = verification_status(site, now)
        result.append({"id": site.id, "domain": site.domain, "last_heartbeat": site.last_heartbeat,
                       "verified": state == "verified", "verification_status": state,
                       "proof_revision": proof_revision(site.verification_hash),
                       "daily_scans": site.settings.get("daily_scans") is True,
                       "scan_only": site.settings.get("scan_only", False),
                       "analytics_only": site.settings.get("analytics_only") is True,
                       "analytics_default": site.settings.get("analytics_only") is None,
                       "dkim_selectors": site.settings.get("dkim_selectors", []), "canary_paths": site.honeytokens})
    return result


@router.post("/sites", status_code=201)
def add_site(body: NewSite, user=Depends(owner), db=Depends(get_db)):
    try:
        domain = domain_name(body.domain)
    except UnsafeTarget:
        raise HTTPException(422, "Enter a hostname such as example.com without a URL path")
    locked_owner(db, user)
    if db.scalar(select(func.count()).select_from(Site).where(Site.owner_id == user.id)) >= 10:
        raise HTTPException(409, "This workspace supports up to ten websites")
    if db.scalar(select(Site).where(Site.owner_id == user.id, Site.domain == domain)):
        raise HTTPException(409, "This website is already in your workspace")
    scan_only = body.setup == "scan"
    site = Site(domain=domain, owner_id=user.id, settings={"scan_only": True} if scan_only else {})
    db.add(site)
    db.flush()
    result = {"id": site.id, "domain": site.domain}
    if not scan_only:
        raw, prefix, hashed = new_api_key()
        db.add(ApiKey(site_id=site.id, prefix=prefix, key_hash=hashed))
        result.update(api_key=raw, site_salt=secrets.token_urlsafe(32))
    db.commit()
    return result


def owned_site(db, user, site_id, *, lock=True):
    query = select(Site).where(Site.id == site_id, Site.owner_id == user.id)
    site = db.scalar(query.with_for_update() if lock else query)
    if site is None:
        raise HTTPException(404, "Website not found")
    return site


class ScanSettings(BaseModel):
    daily_scans: bool = Field(default=False, strict=True)
    dkim_selectors: list[Annotated[str, Field(max_length=253)]] = Field(max_length=5)


@router.post("/sites/{site_id}/scan-settings")
def save_scan_settings(site_id: str, body: ScanSettings, user=Depends(owner), db=Depends(get_db)):
    from .scanner import valid_dkim_selector

    site = owned_site(db, user, site_id)
    selectors = list(dict.fromkeys(selector.strip().lower() for selector in body.dkim_selectors))
    if any(not valid_dkim_selector(selector, site.domain) for selector in selectors):
        raise HTTPException(422, "Enter selector names such as selector1 or mail.2026, without the ._domainkey suffix")
    changes = {"dkim_selectors": selectors}
    if "daily_scans" in body.model_fields_set:
        changes["daily_scans"] = body.daily_scans
    site.settings = {**site.settings, **changes}
    db.commit()
    return changes


class AnalyticsPolicy(BaseModel):
    analytics_only: bool | None = Field(strict=True)


@router.post("/sites/{site_id}/analytics-policy")
def save_analytics_policy(site_id: str, body: AnalyticsPolicy, user=Depends(owner), db=Depends(get_db)):
    site = owned_site(db, user, site_id)
    if site.settings.get("scan_only"):
        raise HTTPException(409, "This setting requires request monitoring.")
    site.settings = {**site.settings, "analytics_only": body.analytics_only}
    db.commit()
    return {"analytics_only": body.analytics_only}


class CanarySettings(BaseModel):
    canary_paths: list[Annotated[str, Field(max_length=2048)]] = Field(max_length=20)


@router.post("/sites/{site_id}/canary-paths")
def save_canary_paths(site_id: str, body: CanarySettings, user=Depends(owner), db=Depends(get_db)):
    site = owned_site(db, user, site_id)
    paths = list(dict.fromkeys(body.canary_paths))
    for path in paths:
        if (not path.startswith("/") or path == "/" or path.startswith("//")
                or any(segment in {".", ".."} for segment in path.split("/"))
                or any(character in path for character in "%\\?#")
                or any(character.isspace() or not character.isprintable() for character in path)):
            raise HTTPException(422, "Enter exact website paths such as /preview-notes, without URLs, encoding, or query strings")
    site.honeytokens = paths
    db.commit()
    return {"canary_paths": paths}


class SiteRemoval(CurrentPassword):
    confirmation: str = Field(min_length=1, max_length=253)


@router.post("/sites/{site_id}/delete", status_code=204)
def delete_site(site_id: str, body: SiteRemoval, request: Request, user=Depends(owner),
                db=Depends(get_db), redis=Depends(get_redis)):
    from .account_removal import remove_site_data

    owned_site(db, user, site_id, lock=False)
    throttle(request, redis, identity=user.id, limit=3, namespace="site-delete")
    try:
        limit_removal_wait(db)
        user = locked_owner(db, user, no_key_update=True)
        try:
            hasher.verify(user.password_hash, body.password)
        except (VerificationError, InvalidHashError):
            raise HTTPException(401, "Password is incorrect")
        site = owned_site(db, user, site_id)
        if body.confirmation.strip() != site.domain:
            raise HTTPException(422, "Type the website hostname to confirm removal")
        remove_site_data(db, [site.id])
        db.commit()
    except OperationalError:
        db.rollback()
        raise HTTPException(503, "Website removal could not be confirmed. Refresh before retrying")


@router.get("/sites/{site_id}/connection")
def connection_status(site_id: str, user=Depends(owner), db=Depends(get_db)):
    from .worker import baseline_history

    # Read-only diagnostics must not lock the site against ingest/worker writes.
    site = db.scalar(select(Site).where(Site.id == site_id, Site.owner_id == user.id))
    if site is None:
        raise HTTPException(404, "Website not found")
    now = datetime.now(timezone.utc)

    def age(stamp):
        if stamp.tzinfo is None:
            stamp = stamp.replace(tzinfo=timezone.utc)
        return max(0, (now - stamp).total_seconds())

    # Read both observations in one snapshot with bounded, tenant-scoped lookups.
    oldest_pending = Event.oldest_pending_at(site.id)
    latest = db.execute(select(Event.received_at, Event.processed_at, oldest_pending.label("oldest_pending_at")).where(
        Event.site_id == site.id).order_by(Event.received_at.desc()).limit(1)).first()
    pending_at = latest.oldest_pending_at if latest else None
    active_key = db.scalar(select(ApiKey.id).where(
        ApiKey.site_id == site.id, ApiKey.revoked.is_(False)).limit(1)) is not None
    heartbeat = ("waiting" if site.last_heartbeat is None else
                 "reporting" if age(site.last_heartbeat) <= 180 else "overdue")
    processing = ("waiting" if latest is None else "processed" if latest.processed_at is not None
                  else "pending" if age(latest.received_at) <= 60 else "delayed")
    samples, baseline_ready = baseline_history(db, site, now.replace(minute=0, second=0, microsecond=0))
    return {"checked_at": now, "active_key": active_key, "heartbeat": heartbeat,
            "delivery_issue": latest_issue(site, now),
            "last_heartbeat": site.last_heartbeat,
            "last_event_received_at": latest.received_at if latest else None,
            "recent_event_received": latest is not None and age(latest.received_at) <= 180,
            "oldest_pending_at": pending_at,
            "processing_delayed": pending_at is not None and age(pending_at) > 60,
            "current_hour_baseline": {"observed_days": len(samples), "ready": baseline_ready},
            "latest_event_processing": processing}


@router.get("/sites/{site_id}/keys")
def list_keys(site_id: str, user=Depends(owner), db=Depends(get_db)):
    owned_site(db, user, site_id, lock=False)
    from .worker import utc
    now = datetime.now(timezone.utc)
    keys = db.scalars(select(ApiKey).where(ApiKey.site_id == site_id)
                      .order_by(ApiKey.revoked, ApiKey.id.desc()).limit(50))
    result = []
    for key in keys:
        last = utc(key.last_heartbeat) if key.last_heartbeat else None
        recent = last is not None and 0 <= (now - last).total_seconds() <= 180
        result.append({"id": key.id, "prefix": key.prefix, "revoked": key.revoked,
                       "created_at": utc(key.created_at), "last_heartbeat": last,
                       "recent_heartbeat": recent and not key.revoked})
    return result


@router.post("/sites/{site_id}/keys", status_code=201)
def create_key(site_id: str, user=Depends(owner), db=Depends(get_db)):
    site = owned_site(db, user, site_id)
    if db.scalar(select(func.count()).select_from(ApiKey).where(ApiKey.site_id == site_id, ApiKey.revoked.is_(False))) >= 5:
        raise HTTPException(409, "Revoke an unused key first; five active keys are allowed")
    raw, prefix, hashed = new_api_key()
    key = ApiKey(site_id=site_id, prefix=prefix, key_hash=hashed)
    db.add(key)
    db.flush()
    result = {"id": key.id, "prefix": prefix, "api_key": raw}
    if site.settings.get("scan_only"):
        settings = dict(site.settings)
        del settings["scan_only"]
        site.settings = settings
        result["site_salt"] = secrets.token_urlsafe(32)
    db.commit()
    return result


@router.post("/sites/{site_id}/keys/{key_id}/revoke", status_code=204)
def revoke_key(site_id: str, key_id: int, user=Depends(owner), db=Depends(get_db)):
    owned_site(db, user, site_id)
    key = db.scalar(select(ApiKey).where(ApiKey.id == key_id, ApiKey.site_id == site_id))
    if key is None:
        raise HTTPException(404, "Key not found")
    key.revoked = True
    db.commit()


@router.post("/sites/{site_id}/scan-only")
def set_scan_only(site_id: str, user=Depends(owner), db=Depends(get_db)):
    site = owned_site(db, user, site_id)
    active_key = db.scalar(select(ApiKey.id).where(ApiKey.site_id == site.id, ApiKey.revoked.is_(False)).limit(1))
    if active_key is not None:
        raise HTTPException(409, "Revoke the active sensor keys before switching to domain scans only")
    if not site.settings.get("scan_only"):
        site.settings = {**site.settings, "scan_only": True, "analytics_only": False}
        db.commit()
    return {"scan_only": True}


def proof_revision(digest):
    # Detect a stale browser tab without exposing a stored challenge hash or token.
    if not digest:
        return "none"
    return hashlib.sha256(("proof:" + digest).encode()).hexdigest()[:24]


class ProofRequest(BaseModel):
    expected_revision: str | None = Field(default=None, pattern=r"^(none|[a-f0-9]{24})$")


@router.post("/sites/{site_id}/verification")
def verification_challenge(site_id: str, body: ProofRequest | None = None,
                           user=Depends(owner), db=Depends(get_db)):
    from .scan_api import start_verification
    from .scan_jobs import verification_status
    site = owned_site(db, user, site_id)
    if body and body.expected_revision is not None and (
            body.expected_revision != proof_revision(site.verification_hash) or
            verification_status(site, datetime.now(timezone.utc)) == "verified"):
        raise HTTPException(409, "Verification changed. Refresh websites before replacing the proof.")
    challenge = start_verification(site=site, db=db)
    archive = BytesIO()
    with ZipFile(archive, "w") as bundle:
        bundle.writestr(".well-known/detexis-shield.txt", challenge["value"] + "\n")
    challenge["archive_base64"] = base64.b64encode(archive.getvalue()).decode("ascii")
    challenge["proof_revision"] = proof_revision(hashlib.sha256(challenge["value"].encode()).hexdigest())
    return challenge


@router.post("/sites/{site_id}/verify")
def verify_domain(site_id: str, user=Depends(owner), db=Depends(get_db), redis=Depends(get_redis)):
    from .scan_api import confirm_verification
    return confirm_verification(site=owned_site(db, user, site_id, lock=False), db=db, redis=redis)


@router.post("/sites/{site_id}/scans", status_code=202)
def scan_domain(site_id: str, user=Depends(owner), db=Depends(get_db), redis=Depends(get_redis)):
    from .scan_api import request_scan
    return request_scan(site=owned_site(db, user, site_id), db=db, redis=redis)


@pages.get("/app")
def account_page(request: Request):
    from .dashboard import templates
    invite_only = not public_signup() and bool(os.getenv("SHIELD_BETA_INVITE_SECRET"))
    return templates.TemplateResponse(request=request, name="account.html", context={
        "mail_enabled": account_mail.configured(), "invite_only": invite_only, "public_signup": public_signup(),
        "joining": (invite_only or public_signup()) and request.query_params.get("join") == "1",
        "invite_hours": INVITE_HOURS, "daily_events": event_budget.DAILY_EVENTS,
        "file_agent": bool(os.getenv("SHIELD_AV_AGENT_SHA256")),
        "cloud_scan": bool(os.getenv("SHIELD_THREATLESS_KEY", "").strip()),
        "railway_beta": os.getenv("SHIELD_HOSTING") == "railway",
    })


@pages.get("/app/install")
def installation_page(request: Request):
    from .dashboard import templates
    return templates.TemplateResponse(request=request, name="install.html",
                                      context={"daily_events": event_budget.DAILY_EVENTS})


@pages.get("/app/data")
def data_handling_page(request: Request, redis=Depends(get_redis)):
    from .dashboard import templates
    from .maintenance_health import reported_retention_days
    from .malware import configured
    return templates.TemplateResponse(request=request, name="data.html",
                                        context={"mail_enabled": account_mail.configured(), "invite_only": not public_signup() and bool(os.getenv("SHIELD_BETA_INVITE_SECRET")),
                                                 "retention_days": reported_retention_days(redis),
                                                 "cloud_backups": os.getenv("SHIELD_CLOUD_BACKUPS") == "1",
                                                 "railway_beta": os.getenv("SHIELD_HOSTING") == "railway",
                                               "file_scanning": configured()})


@pages.get("/app/analyze")
def analysis_page(request: Request, user=Depends(owner)):
    from .dashboard import templates
    from .malware import linked
    return templates.TemplateResponse(request=request, name="analyze.html", context={"file_agent": linked(), "cloud_scan": bool(os.getenv("SHIELD_THREATLESS_KEY", "").strip())})


@pages.get("/")
def home():
    from fastapi.responses import RedirectResponse
    return RedirectResponse("/app", status_code=303)


@pages.get("/app/sites/{site_id}")
def site_dashboard(site_id: str, request: Request, user=Depends(owner), db=Depends(get_db)):
    from .dashboard import templates, context
    site = db.scalar(select(Site).where(Site.id == site_id, Site.owner_id == user.id))
    if site is None:
        raise HTTPException(404, "Website not found")
    return templates.TemplateResponse(request=request, name="dashboard.html", context={**context(db, site), "workspace_url": "/app", "feed_url": f"/app/sites/{site.id}/feed"})


@pages.get("/app/sites/{site_id}/feed")
def site_feed(site_id: str, request: Request, user=Depends(owner), db=Depends(get_db)):
    from .dashboard import templates, context, feed_response
    site = db.scalar(select(Site).where(Site.id == site_id, Site.owner_id == user.id))
    if site is None:
        raise HTTPException(404, "Website not found")
    page = "text/html" in request.headers.get("accept", "") and request.headers.get("hx-request") != "true"
    data = {**context(db, site), "workspace_url": "/app", "feed_url": f"/app/sites/{site.id}/feed"}
    if not page:
        return feed_response(request, data)
    return templates.TemplateResponse(
        request=request, name="dashboard.html", context=data,
        headers={"Vary": "Accept, HX-Request"},
    )
