"""Lightweight Detexis entry point; original experiment is preserved in archive/."""
from ipaddress import ip_address
import os
import re
from urllib.parse import urlsplit
from flask import Flask, redirect, render_template
from shield_verification import blueprint


HOST_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
NONPUBLIC_SUFFIXES = (".localhost", ".local", ".internal", ".home.arpa")


def public_hostname(hostname):
    try:
        address = ip_address(hostname)
    except ValueError:
        if not hostname.isascii():
            return False
        domain = hostname.removesuffix(".")
        labels = domain.split(".")
        return (len(hostname) <= 253 and len(labels) >= 2 and labels[-1][0:1].isalpha()
                and all(HOST_LABEL.fullmatch(label) for label in labels)
                and not domain.endswith(NONPUBLIC_SUFFIXES))
    return address.is_global and not address.is_multicast and not getattr(address, "is_site_local", False)


def shield_origin(value, *, loopback_only=False):
    """Only accept an operator-configured HTTPS origin, never a request URL."""
    if not value or any(c.isspace() or ord(c) < 32 for c in value) or any(c in value for c in "\\?#"):
        return None
    try:
        url = urlsplit(value)
        if (url.scheme != "https" or not url.hostname or url.username is not None
                or url.password is not None
                or url.path not in {"", "/"} or url.query or url.fragment):
            return None
        port = url.port
        host = "[" + url.hostname + "]" if ":" in url.hostname else url.hostname
        authority = host if port is None else f"{host}:{port}"
        if url.netloc.lower() != authority or "%" in authority:
            return None
        if loopback_only:
            if url.hostname not in {"localhost", "127.0.0.1", "::1"} or port == 0:
                return None
        elif port not in {None, 443} or not public_hostname(url.hostname):
            return None
        return "https://" + authority
    except ValueError:
        return None


def create_app(*, local_shield_url=None):
    app = Flask(__name__)
    app.register_blueprint(blueprint)
    app.config["MAX_CONTENT_LENGTH"] = 16384
    local_origin = shield_origin(local_shield_url, loopback_only=True)
    if local_shield_url is not None and local_origin is None:
        raise ValueError("The local Shield URL must be a loopback HTTPS origin")

    def configured_origin():
        return local_origin or shield_origin(os.environ.get("SHIELD_PUBLIC_ORIGIN", ""))

    @app.after_request
    def headers(response):
        response.headers.update({"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "no-referrer", "Content-Security-Policy": "default-src 'self'; style-src 'self'; script-src 'none'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'"})
        return response

    def page(archived=False, status=200):
        origin = configured_origin()
        return render_template("shield_entry.html", configured=bool(origin), archived=archived,
                               destination=urlsplit(origin).netloc if origin else None,
                               local_mode=bool(local_origin)), status

    @app.get("/")
    def index():
        return page()

    @app.get("/shield")
    def shield():
        origin = configured_origin()
        return redirect(origin + "/app", code=303) if origin else page(status=503)

    @app.get("/analyze")
    def analyze():
        origin = configured_origin()
        return redirect(origin + "/app/analyze", code=303) if origin else page(status=503)

    @app.get("/health")
    def health():
        # Liveness of this entry point only, not remote backend readiness.
        return {"ok": True, "service": "detexis-entry"}

    def archived():
        # Never forward old credentials/uploads across origins.
        return page(archived=True, status=410)

    for route in ("/predict", "/signup", "/signin", "/login", "/logon", "/home", "/about",
                  "/analyze_upload", "/download_sample", "/sandbox_parse", "/whitelist_add",
                  "/correlation", "/clear_alerts", "/logout"):
        app.add_url_rule(route, endpoint="archived_" + route[1:], view_func=archived, methods=["GET", "POST"])

    @app.errorhandler(404)
    def missing(error):
        return page(status=404)

    return app


app = create_app()
