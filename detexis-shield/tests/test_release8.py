from urllib.parse import urlencode

import pytest
from fastapi.testclient import TestClient
from app.db import SessionLocal
from app.main import app
from app.models import Event
from app.rules import evaluate
from app.worker import process_batch
from test_accounts import ORIGIN, register
from test_pipeline import seed


def tracking(url="http://192.168.1.3/shop", **extra):
    return urlencode(dict(siteId="1", pvId="1", visitorId="anonymous", res="mobile",
                          browser="test", device="tablet", rec=1, wmcAction="wmcTrack",
                          url=url, **extra))


def test_owner_scoped_policy_and_feed_note(isolated_redis):
    with TestClient(app, base_url="https://testserver") as a, TestClient(app, base_url="https://testserver") as b:
        ah, bh = register(a, "analytics-first"), register(b, "analytics-other")
        site = a.post("/app/api/sites", headers=ah, json={"domain": "first.example"}).json()["id"]
        api = f"/app/api/sites/{site}/analytics-policy"
        policy = {"analytics_only": True}
        assert not a.get("/app/api/sites").json()[0]["analytics_only"]
        assert b.post(api, headers=bh, json=policy).status_code == 404
        assert a.post(api, headers=ORIGIN, json=policy).status_code == 403
        assert a.post(api, headers=ah, json={"analytics_only": "true"}).status_code == 422
        for enabled in (False, True, False):
            assert a.post(api, headers=ah, json={"analytics_only": enabled}).status_code == 200
            identity = seed(site, "/", query_redacted=tracking())
            process_batch(site, [identity], isolated_redis)
            with SessionLocal() as db:
                row = db.get(Event, (identity, site))
                assert row.features["private_analytics_url"] is True
                assert bool(row.findings) is not enabled
            assert "Private page URL in analytics" in a.get(f"/app/sites/{site}/feed").text


@pytest.mark.parametrize("query", [
    tracking("http://127.0.0.1/"), tracking("http://169.254.169.254/"),
    tracking("http://10.0.0.2:8080/"), tracking("http://localhost/"),
    tracking("http://[::1]/"), tracking("http://user@10.0.0.1/"),
    tracking() + "&url=other", tracking(callback="https://example.org/"),
    tracking() + "&URL=duplicate", "url=http://10.0.0.1/",
])
def test_analytics_policy_does_not_hide_other_destinations(query):
    assert "ssrf_params" in {h.rule_id for h in evaluate("/", query, analytics_only=True)}


def test_untrusted_metadata_and_unrelated_signals():
    for path, method, opt in [("/", "GET", False), ("/fetch", "GET", True), ("/", "POST", True)]:
        assert "ssrf_params" in {h.rule_id for h in evaluate(path, tracking(), method=method, analytics_only=opt)}
    assert "honeytoken" in {h.rule_id for h in evaluate("/", tracking(), honeytokens=["/"], analytics_only=True)}


@pytest.mark.parametrize("field,value,expected", [
    ("template", "sample:exec:placeholder", True),
    ("cmd", "sh -c placeholder", True),
    ("command", "powershell -Command placeholder", True),
    ("description", "sample:exec:placeholder", False),
    ("template", "sample:exec:", False),
    ("command", "shell documentation", False),
    ("cmd", "sh -c", False),
])
def test_execution_scope(field, value, expected):
    assert ("code_execution_probe" in {h.rule_id for h in evaluate("/", urlencode({field:value}))}) == expected
