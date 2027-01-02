from urllib.parse import urlencode

import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.rules import evaluate
from app.db import SessionLocal
from app.models import Event
from app.worker import process_batch
from test_accounts import register
from test_pipeline import seed


def beacon(**changes):
    fields = dict(wmcAction="wmcTrack", siteId=1, rec=1, rand=123456, h=12, m=34, s=56,
                  url="http://192.168.1.3/shop/", uid=0, pid=0, visitorId="f" * 16,
                  fvts=1700000000, vc=1, idn=1, refts=0, lvts=1700000000,
                  fullRef="", send_image=0, pdf=1, qt=0, rp=0, wma=0, dir=0, fla=0,
                  java=0, gears=0, ag=0, cookie=1, res="1024x768", gtms=100,
                  pvId="abcdef", browser="Test", os="Test", device="Tablet", ping=1)
    fields.update(changes)
    return urlencode(fields)


def test_default_strict_and_reset(isolated_redis):
    with TestClient(app, base_url="https://testserver") as client:
        headers = register(client, "page-review")
        site = client.post("/app/api/sites", headers=headers, json={"domain": "page.example"}).json()["id"]
        endpoint = f"/app/api/sites/{site}/analytics-policy"
        assert client.post(endpoint, headers=headers, json={}).status_code == 422
        for mode in ("initial", False, True, None):
            if mode != "initial":
                result = client.post(endpoint, headers=headers, json={"analytics_only": mode})
                assert result.json()["analytics_only"] is mode
            settings = client.get("/app/api/sites").json()[0]
            assert settings["analytics_default"] == (mode in ("initial", None))
            identity = seed(site, "/", query_redacted=beacon())
            process_batch(site, [identity], isolated_redis)
            with SessionLocal() as db:
                row = db.get(Event, (identity, site))
                assert row.features["private_analytics_url"] is True
                assert bool(row.findings) == (mode is False)


@pytest.mark.parametrize("query", [
    beacon(url="http://10.0.0.1/admin"), beacon(url="http://10.0.0.1/api/data"),
    beacon(url="http://10.0.0.1/a?next=x"), beacon(url="http://10.0.0.1:80/"),
    beacon(url="http://127.0.0.1/"), beacon(url="http://169.254.169.254/"),
    beacon(url="http://10.0.0.1//host"), beacon(visitorId="short"), beacon(h=24),
    beacon(link="https://example.org"), beacon(callback="https://example.org"),
    beacon() + "&rec=1", beacon(fullRef="a" * 1024), beacon(extra="x"),
])
def test_strict_fallback(query):
    assert "ssrf_params" in {hit.rule_id for hit in evaluate("/", query)}


def test_beacon_keeps_other_evidence():
    for path, method in [("/", "POST"), ("/fetch", "GET")]:
        assert "ssrf_params" in {h.rule_id for h in evaluate(path, beacon(), method=method)}
    assert {h.rule_id for h in evaluate("/", beacon(), honeytokens=["/"])} == {"honeytoken"}


@pytest.mark.parametrize("sample,flag", [
    ("\x60uname -a\x60", True), (";/**/whoami", True), ("{{ os.popen(", True),
    ("uname documentation", False), ("a/**/b", False), ("{{ name }}", False),
    ("notes on os.popen(", False), ("\x60uname\x60", False),
])
def test_execution_syntax(sample, flag):
    hits = evaluate("/search", urlencode({"q": sample}))
    assert any(hit.rule_id == "code_execution_probe" for hit in hits) == flag
