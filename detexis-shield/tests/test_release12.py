"""Inert sensor fixtures. No network resolution or user-supplied code execution."""
import asyncio
from datetime import datetime, timedelta, timezone
from unittest.mock import Mock

import pytest
from sqlalchemy import select

from app.db import SessionLocal
from app.models import Incident
from app.worker import process_batch
from detexis_shield import ShieldMiddleware, ShieldWSGIMiddleware
from detexis_shield.forwarded import EXECUTION, DESTINATION, inspect_forwarded
from detexis_shield.redact import hash_ip
from test_pipeline import seed
from test_smoke import make_site


@pytest.mark.parametrize("value", [
    b"", b"unknown", b"10.0.0.1, 127.0.0.1, ::1", b"[::1]:8443", b"curl/8.0",
    b"localhost", b"https://example.org", b"http://[bad", b"10.0.0.2;id=12",
    b"8.8.8.8, 192.168.1.1", b" " * 1024 + b"http://localhost/",
    b"10.0.0.1," * 16 + b"http://localhost/",
])
def test_addresses_and_limits(value):
    assert inspect_forwarded(value) == ()


@pytest.mark.parametrize("value,expected", [
    (b"http://localhost/path", DESTINATION), (b"http://[::1]/", DESTINATION),
    (b"10.1.2.3, https%3A%2F%2F192.168.1.2%2F", DESTINATION),
    (b";whoami", EXECUTION), (b"| uname", EXECUTION), (b";/**/whoami", EXECUTION),
])
def test_no_dns(value, expected, monkeypatch):
    monkeypatch.setattr("socket.getaddrinfo", lambda *a: pytest.fail("unexpected DNS query"))
    assert inspect_forwarded(value) == (expected,)


@pytest.mark.parametrize("wsgi", [False, True])
def test_no_forwarded_identity_or_raw_header(wsgi, monkeypatch):
    sink = Mock()
    monkeypatch.setattr("detexis_shield.middleware.ShieldClient", lambda *a, **k: sink)
    peer = "192.0.2.3"
    value = "http://localhost/private-fixture, 10.0.0.1, ;whoami"
    if wsgi:
        app = ShieldWSGIMiddleware(lambda env, start: [b"ok"], "unused", "key", "salt")
        assert list(app({"REMOTE_ADDR": peer, "HTTP_X_FORWARDED_FOR": value}, Mock())) == [b"ok"]
    else:
        async def application(scope, receive, send):
            assert scope["headers"][0][1] == value.encode()

        app = ShieldMiddleware(application, "unused", "key", "salt")
        headers = [(b"X-Forwarded-For", value.encode())] * 5
        asyncio.run(app({"type": "http", "headers": headers, "client": (peer, 42)}, None, None))
    event = sink.submit.call_args.args[0]
    assert event["ip_hash"] == hash_ip(peer, "salt")
    assert event["flags"] == [DESTINATION, EXECUTION]
    assert not any(s in str(event) for s in ("localhost", "private-fixture", "whoami", peer, "10.0.0.1"))


@pytest.mark.parametrize("flag,rule", [(EXECUTION, "forwarded_execution"), (DESTINATION, "forwarded_private_url")])
def test_forwarded_after_recon_is_correlated(isolated_redis, flag, rule):
    site, _ = make_site("forwarded-check.test")
    stamp = datetime.now(timezone.utc).replace(second=0, microsecond=0)
    ids = [seed(site, "/.env", received_at=stamp),
           seed(site, "/shop", flags=[flag], received_at=stamp + timedelta(seconds=1))]
    assert process_batch(site, ids, isolated_redis) == 2
    with SessionLocal() as db:
        item = db.scalars(select(Incident).where(Incident.site_id == site)).one()
        assert rule in item.rules
        assert "recon_to_exploit" in item.correlations
