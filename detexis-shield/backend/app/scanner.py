"""Minimal checklist scanner. Runs in a separate credential-free container."""
import re
import time

import dns.exception
import dns.resolver

from .safe_fetch import domain_name, fetch


def txt(name, deadline=None):
    resolver = dns.resolver.Resolver()
    remaining = 2 if deadline is None else deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError("scan deadline exceeded")
    resolver.timeout, resolver.lifetime = min(1, remaining), min(2, remaining)
    try:
        return [b"".join(row.strings).decode("utf-8", errors="replace") for row in resolver.resolve(name, "TXT")]
    except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
        return []


def cookie_has_session_flags(header):
    attributes = {}
    for part in header.split(";")[1:]:
        name, _, value = part.strip().partition("=")
        attributes[name.strip().lower()] = value.strip().lower()
    return ("secure" in attributes and "httponly" in attributes
            and attributes.get("samesite") in {"lax", "strict", "none"})


def valid_dkim_selector(selector, domain):
    return (isinstance(selector, str)
            and len(f"{selector}._domainkey.{domain}") <= 253
            and "_domainkey" not in selector.lower().split(".")
            and all(re.fullmatch(r"[A-Za-z0-9_-]{1,63}", label) for label in selector.split(".")))


def dkim_status(domain, selectors, lookup):
    names = [value for value in selectors[:5] if valid_dkim_selector(value, domain)]
    if not names:
        return None, "No DKIM selectors configured for this domain"
    found = missing = unavailable = 0
    for name in names:
        try:
            values = lookup(f"{name}._domainkey.{domain}")
            if any(re.search(r"(?:^|;)\s*p\s*=\s*[^;\s]", value, re.I) for value in values):
                found += 1
            else:
                missing += 1
        except (dns.exception.DNSException, OSError):
            unavailable += 1
    detail = f"{found} of {len(names)} configured selectors publish a nonempty key field"
    if unavailable:
        detail += f"; DNS unavailable for {unavailable}"
    return (False if missing else None if unavailable else True), detail


def scan(domain, selectors=(), fetcher=fetch, lookup=None):
    domain = domain_name(domain)
    deadline = time.monotonic() + 20
    if lookup is None:
        lookup = lambda name: txt(name, deadline=deadline)
    findings = []

    def check(name, passed, weight, detail):
        findings.append({"check": name, "passed": passed, "weight": weight, "detail": detail})

    root = fetcher(f"https://{domain}/", domain, deadline=deadline)
    headers = {k.lower(): v for k, v in root["headers"]}
    check("tls", bool(root["tls"]), 20, "Validated hostname/certificate and negotiated TLS" if root["tls"] else "No TLS metadata")
    for name, weight in [("strict-transport-security", 10), ("content-security-policy", 10),
                          ("x-content-type-options", 5), ("referrer-policy", 5)]:
        value = headers.get(name, "")
        passed = bool(value)
        if name == "x-content-type-options":
            passed = value.lower() == "nosniff"
        if name == "strict-transport-security":
            passed = bool(re.search(r"(?:^|;)\s*max-age\s*=\s*[1-9]\d*", value, re.I))
        check(name, passed, weight, "Header present with basic syntax check; policy effectiveness requires review")
    check("frame_policy", "frame-ancestors" in headers.get("content-security-policy", "").lower() or headers.get("x-frame-options", "").upper() in {"DENY", "SAMEORIGIN"}, 5, "Frame embedding policy")
    cookies = [value for name, value in root["headers"] if name.lower() == "set-cookie" and re.match(
        r"(?:__(?:Host|Secure)-)?(?:session[\w-]*|sid|auth[\w-]*|token)\s*=", value.lstrip(), re.I)]
    safe_cookies = all(cookie_has_session_flags(value) for value in cookies)
    detail = ("Observed session-like cookies include Secure, HttpOnly and an explicit SameSite setting"
              if safe_cookies else "Check Secure, HttpOnly and the SameSite setting on observed session cookies")
    check("session_cookie_flags", safe_cookies if cookies else None, 5,
          detail if cookies else "No session-like cookies observed on the scanned page")
    exposed = []
    for path, signature in [("/.env", rb"(?m)^(?:DB_PASSWORD|SECRET_KEY|DATABASE_URL)\s*="),
                             ("/.git/HEAD", rb"^ref: refs/"), ("/backup.sql", rb"(?i)(?:CREATE TABLE|INSERT INTO)")]:
        response = fetcher(f"https://{domain}{path}", domain, deadline=deadline)
        if response["status"] == 200 and re.search(signature, response["body"]):
            exposed.append(path)
    # Never retain or return response bodies or discovered secret values.
    check("exposed_files", not exposed, 25, "Signature found at: " + ", ".join(exposed) if exposed else "No signature in three configured probes")
    for name, record in [("spf", domain), ("dmarc", "_dmarc." + domain)]:
        try:
            values = lookup(record)
            good = any(v.lower().startswith("v=spf1 ") for v in values) if name == "spf" else any(v.lower().startswith("v=dmarc1") and re.search(r"(?:^|;)\s*p=(?:reject|quarantine)(?:;|$)", v, re.I) for v in values)
            check(name, good, 5, "Basic DNS policy presence check; mail delivery was not tested")
        except Exception:
            check(name, None, 5, "DNS lookup unavailable")
    dkim, dkim_detail = dkim_status(domain, selectors, lookup)
    check("dkim", dkim, 5, dkim_detail)
    assessed = sum(f["weight"] for f in findings if f["passed"] is not None)
    earned = sum(f["weight"] for f in findings if f["passed"] is True)
    return {"score": round(100 * earned / assessed) if assessed else None, "assessed_weight": assessed,
            "findings": findings, "tls": root["tls"], "scope": "Limited configuration checklist; not a vulnerability-free guarantee"}
