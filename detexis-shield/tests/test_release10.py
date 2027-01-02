"""Offline recognition tests. No submitted reference is fetched."""
from urllib.parse import quote, urlencode

import pytest
from app.rules import evaluate
from test_release9 import beacon


def hits(path="/", query="", **opts):
    return {h.rule_id for h in evaluate(path, query, **opts)}


@pytest.mark.parametrize("key,value", [
    ("imageUrl", "http://192.168.0.1/image"), ("source_url", "http://[::1]/"),
    ("url", quote("http://127.0.0.1/", safe="")), ("src", "https://localhost/"),
    ("q", "http://169.254.169.254/latest/meta-data/"), ("input", "file:///etc/passwd"),
    ("query", "http://localhost/admin/"), ("search", "http://[::1]:6379/"),
])
def test_whole_sensitive_reference(key, value, monkeypatch):
    import socket
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a: pytest.fail("Unexpected DNS request"))
    assert "ssrf_params" in hits(query=urlencode({key: value}))


@pytest.mark.parametrize("path", ["/api/http://[::1]/admin", "/proxy/http://192.168.1.1/",
                                  "/fetch/" + quote("https://localhost/image", safe=""),
                                  "/api/file:///etc/shadow"])
def test_nested_route(path):
    assert "ssrf_params" in hits(path)


@pytest.mark.parametrize("key,value", [
    ("q", "http://localhost:8080/"), ("q", "https://127.0.0.1/docs"),
    ("q", "http://localhost:bad/"), ("q", "file:///photos/new.jpg"),
    ("q", "help with http://localhost/admin"), ("image_url", "https://example.com/"),
    ("src", "https://localhost.example.com/admin"), ("q", "http://[invalid"),
    ("q", "http://[::1]:99999/"), ("title", "http://localhost/admin"),
])
def test_non_fetch_context(key, value):
    assert "ssrf_params" not in hits("/docs", urlencode({key: value}))


def test_notes_cannot_suppress_another_target():
    for extra in [dict(src="https://localhost/"), dict(q="file:///etc/passwd")]:
        assert "ssrf_params" in hits(query=beacon(**extra), analytics_only=True)
    assert "ssrf_params" not in hits("/docs/http://localhost/admin")
    assert "ssrf_params" not in hits("/api/http://localhost:8080/")


def test_execution_context_and_field_isolation():
    flag = "code_execution_probe"
    assert flag in hits(query=urlencode({"curl https://example.invalid": ""}))
    assert flag in hits(query=urlencode({"template": "{{ items|map('system') }}"}))
    assert flag in hits(query=urlencode({"q": "|\x00whoami"}))
    for query in [{"q": "curl https://example.invalid"}, {"curl": "https://example.invalid"},
                  {"curl https://example.invalid": "docs"}, {"a": "{{", "b": "map('system')"},
                  {"template": "{{ items|map('title') }}"}]:
        assert flag not in hits(query=urlencode(query))
