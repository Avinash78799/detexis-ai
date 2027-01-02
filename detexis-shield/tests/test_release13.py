"""Only inert inputs. No network or command execution."""
import asyncio
from unittest.mock import Mock
from urllib.parse import urlencode

import pytest

from app.rules import evaluate
from detexis_shield import ShieldMiddleware, ShieldWSGIMiddleware
from detexis_shield.cookie_check import inspect_cookie, EXECUTION, DESTINATION


@pytest.mark.parametrize("raw", [
    b"normal=abc; id=123; mode=compact", b"theme=light; url=https://example.org",
    b"session=ab;whoami", b"message=how+to+curl", b"session=http://[invalid",
    b"a=1;" * 32 + b"s=http://localhost", b"x" * 4096 + b";s=http://localhost",
    b"a=http://localhost/" + b"x" * 1024, b"name=; id=42",
])
def test_no_cookie_alert(raw):
    assert inspect_cookie(raw) == ()


@pytest.mark.parametrize("wsgi", [True, False])
@pytest.mark.parametrize("opt", [False, "true", True])
def test_cookie_boundary(monkeypatch, wsgi, opt):
    sink = Mock()
    monkeypatch.setattr("detexis_shield.middleware.ShieldClient", lambda *a, **k: sink)
    monkeypatch.setattr("socket.getaddrinfo", lambda *a: pytest.fail("DNS"))
    raw = "private_name=http%3A%2F%2Flocalhost/hidden; opaque=%253Bwhoami"
    if wsgi:
        app = ShieldWSGIMiddleware(lambda env, start: [b"ok"], "unused", "key", "salt", inspect_cookies=opt)
        assert list(app({"HTTP_COOKIE": raw}, Mock())) == [b"ok"]
    else:
        async def application(scope, receive, send):
            assert scope["headers"][0][1] == raw.encode()
        app = ShieldMiddleware(application, "unused", "key", "salt", inspect_cookies=opt)
        asyncio.run(app({"type": "http", "headers": [(b"cookie", raw.encode())] * 3}, None, None))
    event = sink.submit.call_args.args[0]
    assert event["flags"] == ([DESTINATION, EXECUTION] if opt is True else [])
    assert not any(k in str(event) for k in ("private_name", "opaque", "localhost", "hidden", "whoami"))
    hits = {x.rule_id for x in evaluate("/", forwarded_flags=event["flags"])}
    assert hits == ({"cookie_execution", "cookie_private_url"} if opt is True else set())


@pytest.mark.parametrize("target,hit", [
    ("//localhost/status", True), ("http://2130706433", True), ("http://0x7f000001", True),
    ("//cdn.example.org", False), ("https://134744072", False), ("http://4294967296", False),
    ("//localhost.example.org", False), ("//localhost@example.org", False),
])
def test_numeric_and_relative(target, hit):
    assert ("ssrf_params" in {h.rule_id for h in evaluate("/", urlencode({"url": target}))}) == hit


@pytest.mark.parametrize("key,hit", [("cmd", True), ("shell", True), ("code", True),
                                     ("title", False), ("query", False), ("example", False)])
def test_runtime_context(key, hit):
    assert ("code_execution_probe" in {h.rule_id for h in evaluate("/", urlencode({key: "os.popen("}))}) == hit
