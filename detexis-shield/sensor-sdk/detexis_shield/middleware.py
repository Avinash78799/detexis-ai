import time
import uuid
from datetime import datetime, timezone

from .form_check import FLAG, URL_FLAG, FormCheck
from .forwarded import inspect_forwarded, MAX_FIELDS
from .cookie_check import inspect_cookie
from .client import ShieldClient
from .features import MAX_PATH_STORED, extract_features
from .redact import MAX_QUERY_INPUT, hash_ip, redact_query

HONEYTOKEN_PATHS = {"/.env", "/admin-backup"}  # Fallback until a valid config is received.
MAX_USER_AGENT = 512


def login_succeeded(context, *, device=None, trusted_devices=(), country=None,
                    usual_countries=(), failures_last_10m=0, mfa_recently_disabled=False):
    """Call after final authentication using server-owned account history only."""
    try:
        flags = ["auth_success"]
        if device and trusted_devices and device not in trusted_devices:
            flags.append("auth_new_device")
        if country and usual_countries and country not in usual_countries:
            flags.append("auth_new_country")
        if failures_last_10m >= 5:
            flags.append("auth_after_failures")
        if mfa_recently_disabled is True:
            flags.append("auth_mfa_removed")
        context["detexis.auth"] = tuple(flags)
    except Exception:
        return False
    return True


class ShieldMiddleware:
    """Pure ASGI middleware for FastAPI/Starlette."""

    def __init__(self, app, api_url: str, api_key: str, site_salt: str, *, inspect_forms=False,
                 inspect_cookies=False, expose_event_id=False, **client_kwargs):
        self.app = app
        self.expose_event_id = expose_event_id is True
        self.inspect_cookies = inspect_cookies is True
        self.inspect_forms = inspect_forms is True
        self.site_salt = site_salt
        self.client = ShieldClient(api_url, api_key, **client_kwargs)

    def _review_context(self, context):
        if self.expose_event_id:
            try:
                event_id = str(uuid.uuid4())
                return {**context, "detexis.event_id": event_id}, event_id
            except Exception:
                pass  # Failure to prepare review metadata must not prevent dispatch.
        return context, None

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)

        start = time.perf_counter()
        app_scope, event_id = self._review_context(scope)
        status = {"code": 500}

        async def send_wrapper(message):
            if message["type"] == "http.response.start":
                status["code"] = message["status"]
            await send(message)

        check = None
        if self.inspect_forms and scope.get("method") in ("POST", "PUT", "PATCH"):
            try:
                headers = dict(scope.get("headers", ()))
                check = FormCheck.create(scope["method"], headers.get(b"content-type", b"").decode("latin-1"),
                                         headers.get(b"content-length"), headers.get(b"content-encoding"), streamed=True)
            except Exception:
                pass

        async def observe():
            message = await receive()
            if message.get("type") == "http.request":
                check.observe(message.get("body", b""), final=not message.get("more_body", False))
            return message

        try:
            await self.app(app_scope, observe if check else receive, send_wrapper)
        finally:
            try:  # telemetry must never break the host app
                self._record(scope, status["code"], (time.perf_counter() - start) * 1000, check, event_id,
                             app_scope.get("detexis.auth"))
            except Exception:
                pass

    def _record(self, scope, code: int, latency_ms: float, check=None, event_id=None, auth=None) -> None:
        user_agent = b""
        forwarded = []
        remaining = MAX_FIELDS
        cookies = 2 if self.inspect_cookies else 0
        for name, value in scope.get("headers", []):
            name = name.lower()
            if name == b"user-agent":
                user_agent = value
            elif name == b"cookie" and cookies:
                cookies -= 1
                for flag in inspect_cookie(value):
                    if flag not in forwarded:
                        forwarded.append(flag)
            elif name == b"x-forwarded-for" and remaining:
                remaining -= 1
                for flag in inspect_forwarded(value):
                    if flag not in forwarded:
                        forwarded.append(flag)
        client = scope.get("client") or ("0.0.0.0", 0)
        path = scope.get("path", "")[:MAX_PATH_STORED]
        query = redact_query(scope.get("query_string", b"")[:MAX_QUERY_INPUT].decode("latin-1"))
        configured = getattr(self.client, "honeytoken_paths", None)
        paths = configured if isinstance(configured, frozenset) else HONEYTOKEN_PATHS
        flags = ["honeytoken_hit"] if path in paths else []
        flags.extend(forwarded)
        if auth is None:
            auth = scope.get("detexis.auth")
        if isinstance(auth, tuple) and 200 <= code < 400:
            flags.extend(flag for flag in auth if flag in (
                "auth_success", "auth_new_device", "auth_new_country",
                "auth_after_failures", "auth_mfa_removed"))
        if check and check.flagged:
            flags.append(FLAG)
        if check and check.private:
            flags.append(URL_FLAG)
        self.client.submit({
            "event_id": event_id or str(uuid.uuid4()),
            "ts": datetime.now(timezone.utc).isoformat(),
            "ip_hash": hash_ip(client[0], self.site_salt),
            "method": scope.get("method", "GET")[:10],
            "path": path,
            "query_redacted": query,
            "ua": user_agent[:MAX_USER_AGENT].decode("latin-1"),
            "status": code,
            "latency_ms": round(latency_ms, 3),
            "flags": flags,
            "features": extract_features(path, query),
        })
