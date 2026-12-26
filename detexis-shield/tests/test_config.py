import ssl
from unittest.mock import Mock

import certifi
import httpx
import pytest

from detexis_shield.client import ShieldClient


@pytest.mark.parametrize("paths,expected", [(["/canary"], frozenset({"/canary"})),
                                            ([], frozenset()), (["https://bad"], None),
                                            (["/bad\r\n"], None), (["/x?y"], None),
                                            (["/x"] * 21, None), ("/not-a-list", None)])
def test_config_validation_and_monitor_only(monkeypatch, paths, expected):
    monkeypatch.setattr("threading.Thread.start", lambda self: None)
    sensor = ShieldClient("http://unused.invalid", "key")
    before = sensor.honeytoken_paths
    with httpx.Client(transport=httpx.MockTransport(lambda req: httpx.Response(200, json={"mode": "block", "honeytokens": paths}))) as http:
        sensor._sync_config(http)
    assert sensor.honeytoken_paths == (before if expected is None else expected)
    assert not hasattr(sensor, "mode")


def test_config_failure_retains_last_valid_paths(monkeypatch):
    monkeypatch.setattr("threading.Thread.start", lambda self: None)
    sensor = ShieldClient("http://unused.invalid", "key")
    sensor.honeytoken_paths = frozenset({"/custom"})
    http = Mock()
    http.get.side_effect = httpx.ConnectError("offline")
    sensor._sync_config(http)
    assert sensor.honeytoken_paths == frozenset({"/custom"})


def test_custom_ca_uses_a_private_verified_context_with_default_roots(monkeypatch):
    monkeypatch.setattr("threading.Thread.start", lambda self: None)
    expected = set(httpx.create_ssl_context().get_ca_certs(binary_form=True))
    make_client = Mock()
    monkeypatch.setattr("detexis_shield.client.httpx.Client", make_client)
    normal = ShieldClient("https://collector.example", "key")
    normal._http_client()
    assert make_client.call_args.kwargs == {"timeout": 3.0}

    custom = ShieldClient("https://collector.example", "key", ca_file=certifi.where())
    custom._http_client()
    verify = make_client.call_args.kwargs["verify"]
    assert verify.check_hostname and verify.verify_mode == ssl.CERT_REQUIRED
    assert expected <= set(verify.get_ca_certs(binary_form=True))
