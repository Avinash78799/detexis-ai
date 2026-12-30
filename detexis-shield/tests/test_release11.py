import asyncio
from urllib.parse import urlencode
from unittest.mock import Mock

import pytest

from detexis_shield import ShieldMiddleware
from detexis_shield.form_check import FormCheck, FLAG, URL_FLAG


@pytest.mark.parametrize("field,value,expected", [
    ("imageUrl", "https://192.168.1.2/x", True),
    ("src", "https://[::1]/", True),
    ("url", "http://127.0.0.1/", True),
    ("input", "http://localhost/admin", True),
    ("input", "file:///etc/passwd", True),
    ("url", "https://example.com/", False),
    ("input", "http://localhost:8080/", False),
    ("message", "file:///etc/passwd", False),
    ("password", "http://localhost/admin", False),
    ("src", "http://[bad", False),
    ("url", "https://localhost.example.com", False),
])
def test_reference_scope(field, value, expected, monkeypatch):
    import socket
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a: pytest.fail("unexpected resolution"))
    raw = urlencode({field: value}).encode()
    check = FormCheck(len(raw))
    check.observe(raw)
    assert not check.flagged and not check.data
    assert check.private is expected


@pytest.mark.parametrize("enabled,complete,expected", [
    (True, True, [FLAG, URL_FLAG]), (True, False, []), (False, True, []),
])
def test_only_fixed_signals_for_complete_opt_in_forms(monkeypatch, enabled, complete, expected):
    client = Mock()
    monkeypatch.setattr("detexis_shield.middleware.ShieldClient", lambda *a, **k: client)
    payload = urlencode({"url": "http://localhost/only-local", "password": "do-not-send",
                         "curl https://example.invalid": ""}).encode()

    async def receive():
        return dict(type="http.request", body=payload, more_body=not complete)

    async def app(scope, receive, send):
        assert (await receive())["body"] == payload

    middleware = ShieldMiddleware(app, "http://unused", "key", "salt", inspect_forms=enabled)
    headers = [(b"content-type", b"application/x-www-form-urlencoded")]
    asyncio.run(middleware(dict(type="http", method="POST", headers=headers), receive, None))
    event = client.submit.call_args.args[0]
    assert event["flags"] == expected
    assert not any(term in str(event) for term in ("only-local", "do-not-send", "example.invalid"))
