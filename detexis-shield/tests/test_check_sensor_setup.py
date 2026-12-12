import importlib.util
from pathlib import Path

import httpx
import pytest


spec = importlib.util.spec_from_file_location("check_sensor_setup", Path("tools/check_sensor_setup.py"))
tool = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tool)
ENV = {"SHIELD_URL": "https://shield.example/", "SHIELD_API_KEY": "fixture-key", "SHIELD_SALT": "fixture-salt"}


def test_preflight_checks_readiness_then_key_without_sending_telemetry():
    def respond(request):
        assert request.method == "GET"
        if request.url.path == "/ready":
            assert "x-api-key" not in request.headers
            return httpx.Response(200, json={"ok": True})
        assert request.url.path == "/v1/config" and request.headers["x-api-key"] == ENV["SHIELD_API_KEY"]
        assert ENV["SHIELD_SALT"] not in str(request.url)
        return httpx.Response(200, json={"mode": "monitor"})

    result = tool.check_setup(ENV, transport=httpx.MockTransport(respond))
    assert "accepted" in result and "fixture" not in result


@pytest.mark.parametrize("status", [302, 503])
def test_preflight_stops_before_sending_key_if_collector_is_unready(status):
    def respond(request):
        assert request.url.path == "/ready" and "x-api-key" not in request.headers
        return httpx.Response(status, headers={"Location": "https://other.example/"})

    with pytest.raises(ValueError, match="readiness did not pass"):
        tool.check_setup(ENV, transport=httpx.MockTransport(respond))


@pytest.mark.parametrize(("returned", "message"), [
    ("another-site", "key belongs to a different website"),
    (None, "did not identify the website"),
    ("expected-site", None),
])
def test_preflight_can_require_that_the_accepted_key_matches_the_intended_site(returned, message):
    def respond(request):
        data = {"ok": True} if request.url.path == "/ready" else {"mode": "monitor", "site_id": returned}
        return httpx.Response(200, json=data)

    transport = httpx.MockTransport(respond)
    if message:
        with pytest.raises(ValueError, match=message):
            tool.check_setup(ENV, transport=transport, expected_site="expected-site")
    else:
        assert "expected website" in tool.check_setup(ENV, transport=transport, expected_site="expected-site")

@pytest.mark.parametrize("origin", ["http://shield.example", "https://shield.example/app", "https://user@shield.example"])
def test_preflight_refuses_urls_other_than_https_origins(origin):
    with pytest.raises(ValueError, match="HTTPS origin"):
        tool.collector_origin(origin)
