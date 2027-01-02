from fastapi.testclient import TestClient
from sqlalchemy import select
from app.main import app
from app.models import User, BrowserSession
from app.db import SessionLocal
from test_smoke import event, make_site

ORIGIN = {"Origin": "https://testserver"}


def register(client, name):
    response = client.post("/app/api/register", headers=ORIGIN,
                           json={"email": name + "@example.test", "password": "long-enough-test-passphrase"})
    assert response.status_code == 201, response.text
    cookie = response.headers["set-cookie"]
    assert "HttpOnly" in cookie and "Secure" in cookie and "SameSite=strict" in cookie
    return {**ORIGIN, "X-CSRF-Token": response.json()["csrf_token"]}


def test_beta_registration_requires_an_invitation_for_the_email(monkeypatch):
    from app.accounts import beta_invite

    secret = "fixture-beta-secret-that-is-more-than-32-characters"
    monkeypatch.setenv("SHIELD_BETA_INVITE_SECRET", secret)
    email = "beta-invite@example.test"
    password = "synthetic-long-beta-password"
    invite = beta_invite(email, secret)
    with TestClient(app, base_url="https://testserver") as client:
        assert "Invitation code for new accounts" in client.get("/app?join=1").text
        for fields in ({}, {"invite_code": "π"}, {"email": "other@example.test", "invite_code": invite}):
            result = client.post("/app/api/register", headers=ORIGIN,
                                 json={"email": email, "password": password, **fields})
            assert result.status_code == 403
        registered = client.post("/app/api/register", headers=ORIGIN,
                                 json={"email": email.upper(), "password": password, "invite_code": invite})
        assert registered.status_code == 201 and registered.json()["recovery_code"]
        logged_in = client.post("/app/api/login", headers=ORIGIN, json={"email": email, "password": password})
        assert logged_in.status_code == 200


def test_redeemed_invite_survives_deletion_and_failed_registration_rolls_back(monkeypatch):
    from datetime import datetime, timedelta, timezone
    from app import accounts, maintenance
    from app.models import RedeemedInvite

    secret = "fixture-only-invite-test-secret-32-bytes"
    monkeypatch.setenv("SHIELD_BETA_INVITE_SECRET", secret)
    email = "redeem-once@example.test"
    now = int(datetime.now(timezone.utc).timestamp())
    code = accounts._signed_invite(email, secret, now - 10)
    second = accounts._signed_invite(email, secret, now - 5)
    credentials = {"email": email, "password": "synthetic-test-password"}
    with TestClient(app, base_url="https://testserver") as client:
        def signup(invite):
            return client.post("/app/api/register", headers=ORIGIN, json={**credentials, "invite_code": invite})

        original = signup(code.upper())
        assert original.status_code == 201
        assert signup(second).status_code == 409
        with SessionLocal() as db:
            assert db.get(RedeemedInvite, accounts.digest(second)) is None
            marker = db.get(RedeemedInvite, accounts.digest(code))
            assert marker.expires_at.replace(tzinfo=timezone.utc).timestamp() == now - 10 + 72 * 3600
            db.add(RedeemedInvite(code_hash=accounts.digest("expired-test-code"),
                                  expires_at=datetime.now(timezone.utc) - timedelta(seconds=10)))
            db.commit()
        headers = {**ORIGIN, "X-CSRF-Token": original.json()["csrf_token"]}
        assert client.post("/app/api/account/delete", headers=headers, json={
            "password": credentials["password"], "confirmation": "DELETE"
        }).status_code == 204
        with SessionLocal() as db:
            maintenance.purge_access_records(db, datetime.now(timezone.utc))
            db.commit()
            assert db.get(RedeemedInvite, accounts.digest("expired-test-code")) is None
        replay = signup(code)
        assert replay.status_code == 409 and "already used" in replay.text and code not in replay.text
        assert signup(second).status_code == 201


def test_scan_only_site_issues_no_sensor_key_until_monitoring_is_enabled():
    with TestClient(app, base_url="https://testserver") as client:
        headers = register(client, "scan-only-owner")
        created = client.post("/app/api/sites", headers=headers,
                              json={"domain": "scan-only.example", "setup": "scan"})
        assert created.status_code == 201
        site = created.json()
        assert set(site) == {"id", "domain"}
        path = f"/app/api/sites/{site['id']}"
        assert client.get(path + "/keys").json() == []
        assert client.get("/app/api/sites").json()[0]["scan_only"] is True
        page = client.get(f"/app/sites/{site['id']}")
        assert 'id="scans"' in page.text and "DOMAIN SCANS ONLY" in page.text
        assert f'href="/app#scan-{site["id"]}"' in page.text
        assert 'id="requests"' not in page.text and 'id="incidents"' not in page.text
        assert client.post(path + "/scans", headers=headers, json={}).status_code == 403
        assert client.post(path + "/verification", headers=headers, json={}).status_code == 200

        issued = client.post(path + "/keys", headers=headers, json={})
        assert issued.status_code == 201
        key = issued.json()
        assert key["site_salt"]
        assert client.get("/v1/config", headers={"X-API-Key": key["api_key"]}).status_code == 200
        assert client.get("/app/api/sites").json()[0]["scan_only"] is False
        replacement = client.post(path + "/keys", headers=headers, json={})
        assert replacement.status_code == 201
        assert "site_salt" not in replacement.json()
        assert client.post(path + "/scans", headers=headers, json={}).status_code == 403


def test_existing_site_can_switch_to_scan_only_after_revoking_all_keys():
    from datetime import datetime, timezone
    from app.models import Scan, Site

    with TestClient(app, base_url="https://testserver") as client, TestClient(app, base_url="https://testserver") as other:
        headers = register(client, "convert-scan-only-owner")
        other_headers = register(other, "convert-scan-only-other")
        site = client.post("/app/api/sites", headers=headers, json={"domain": "convert-scan-only.example"}).json()
        path = f"/app/api/sites/{site['id']}"
        telemetry = event()
        assert client.post("/v1/events", headers={"X-API-Key": site["api_key"]},
                           json={"events": [telemetry]}).status_code == 202
        assert client.post(path + "/scan-only", headers=headers).status_code == 409
        assert other.post(path + "/scan-only", headers=other_headers).status_code == 404
        with SessionLocal() as db:
            enrolled = db.get(Site, site["id"])
            enrolled.verified_at = datetime.now(timezone.utc)
            enrolled.verification_hash = "0" * 64
            enrolled.settings = {"dkim_selectors": ["mail"]}
            db.add(Scan(site_id=site["id"], status="complete", result={"score": 80, "findings": []}))
            db.commit()
        key = client.get(path + "/keys").json()[0]
        assert client.post(f"{path}/keys/{key['id']}/revoke", headers=headers).status_code == 204
        for _ in range(2):
            assert client.post(path + "/scan-only", headers=headers).json() == {"scan_only": True}
        account_site = client.get("/app/api/sites").json()[0]
        assert account_site["verified"] and account_site["scan_only"] and account_site["dkim_selectors"] == ["mail"]
        page = client.get(f"/app/sites/{site['id']}").text
        assert "Configuration score 80/100" in page and "Recorded requests" in page
        assert page.index('id="scans"') < page.index('id="requests"')
        assert client.get(path + "/keys").json()[0]["revoked"] is True


def test_expired_scan_proof_is_distinct_from_session_and_never_verified_state():
    from datetime import datetime, timedelta, timezone
    from app.models import Site

    with TestClient(app, base_url="https://testserver") as client:
        headers = register(client, "verification-expiry-owner")
        site_id = client.post("/app/api/sites", headers=headers,
                              json={"domain": "verification-expiry.example"}).json()["id"]
        scan_url = f"/app/api/sites/{site_id}/scans"
        initial = client.post(scan_url, headers=headers, json={})
        assert initial.status_code == 403
        assert initial.headers["X-Shield-Verification-Required"] == "unverified"
        with SessionLocal() as db:
            db.get(Site, site_id).verified_at = datetime.now(timezone.utc) - timedelta(days=8)
            db.commit()
        site = client.get("/app/api/sites").json()[0]
        assert not site["verified"] and site["verification_status"] == "expired"
        expired = client.post(scan_url, headers=headers, json={})
        assert expired.status_code == 403
        assert expired.headers["X-Shield-Verification-Required"] == "expired"
        assert "X-Shield-Session-Invalid" not in expired.headers


def test_scan_settings_are_scoped_to_the_owner_and_preserve_existing_site_settings(monkeypatch):
    from datetime import datetime, timezone
    from unittest.mock import MagicMock
    from app.models import Scan, Site
    from app.scan_jobs import run_scan

    with (TestClient(app, base_url="https://testserver") as a,
          TestClient(app, base_url="https://testserver") as b,
          TestClient(app) as sensor):
        a_headers, b_headers = register(a, "scan-settings-a"), register(b, "scan-settings-b")
        site = a.post("/app/api/sites", headers=a_headers, json={"domain":"scan-settings.example"}).json()
        site_id = site["id"]
        path = f"/app/api/sites/{site_id}/scan-settings"
        with SessionLocal() as db:
            db.get(Site, site_id).settings = {"fixture_setting": "retained"}
            db.commit()
        params = {"dkim_selectors":[" Mail.2026 ", "selector2", "mail.2026"]}
        assert b.post(path, headers=b_headers, json=params).status_code == 404
        assert a.post(path, headers=ORIGIN, json=params).status_code == 403
        assert sensor.post(path, headers={"X-API-Key":site["api_key"]}, json=params).status_code == 401
        for invalid in (["mail._domainkey.example"], ["mail..2026"], ["https://example.test"], ["a"] * 6):
            assert a.post(path, headers=a_headers, json={"dkim_selectors":invalid}).status_code == 422
        expected = ["mail.2026", "selector2"]
        assert a.post(path, headers=a_headers, json=params).json() == {"dkim_selectors":expected}
        assert a.get("/app/api/sites").json()[0]["dkim_selectors"] == expected
        assert b.get("/app/api/sites").json() == []
        assert a.post(f"/app/api/sites/{site_id}/scans", headers=a_headers, json={}).status_code == 403
        with SessionLocal() as db:
            stored = db.get(Site, site_id)
            assert stored.settings == {"fixture_setting":"retained", "dkim_selectors":expected}
            stored.verified_at = datetime.now(timezone.utc)
            db.commit()
            scan = Scan(site_id=site_id)
            db.add(scan)
            db.flush()
            scan_id = scan.id
            db.commit()
        client = MagicMock()
        worker_http = client.return_value.__enter__.return_value
        worker_http.post.return_value.json.return_value = {"fixture":True}
        monkeypatch.setattr("app.scan_jobs.httpx.Client", client)
        run_scan(scan_id)
        assert worker_http.post.call_args.kwargs["json"]["selectors"] == expected
        assert a.post(path, headers=a_headers, json={"dkim_selectors":[]}).json() == {"dkim_selectors":[]}
        assert a.get("/app/api/sites").json()[0]["daily_scans"] is False
        daily = {**params, "daily_scans": True}
        assert b.post(path, headers=b_headers, json=daily).status_code == 404
        assert a.post(path, headers=a_headers, json={**daily, "daily_scans":"true"}).status_code == 422
        assert a.post(path, headers=a_headers, json=daily).json()["daily_scans"] is True
        assert a.post(path, headers=a_headers, json=params).status_code == 200
        assert a.get("/app/api/sites").json()[0]["daily_scans"] is True
        assert a.post(path, headers=a_headers, json={**daily, "daily_scans":False}).json()["daily_scans"] is False


def test_owner_canary_paths_feed_sensor_config_and_site_scoped_detection(isolated_redis):
    from app.models import Event, Site
    from app.worker import process_batch
    from test_pipeline import seed

    with (TestClient(app, base_url="https://testserver") as a,
          TestClient(app, base_url="https://testserver") as b,
          TestClient(app) as sensor):
        a_headers, b_headers = register(a, "canary-owner-a"), register(b, "canary-owner-b")
        first = a.post("/app/api/sites", headers=a_headers, json={"domain": "canary-a.example"}).json()
        second = b.post("/app/api/sites", headers=b_headers, json={"domain": "canary-b.example"}).json()
        site_id = first["id"]
        path = f"/app/api/sites/{site_id}/canary-paths"
        sensor_headers = {"X-API-Key": first["api_key"]}
        wanted = {"canary_paths": ["/Preview-Notes", "/Preview-Notes"]}
        assert b.post(path, headers=b_headers, json=wanted).status_code == 404
        assert a.post(path, headers=ORIGIN, json=wanted).status_code == 403
        assert sensor.post(path, headers=sensor_headers, json=wanted).status_code == 401
        for invalid in ("/", "//example.test", "/ab/../cd", "/encoded%20path", "/p?query", "/p#fragment", "/bad\npath", "https://example.test"):
            assert a.post(path, headers=a_headers, json={"canary_paths":[invalid]}).status_code == 422
        assert a.post(path, headers=a_headers, json={"canary_paths":["/over-limit"] * 21}).status_code == 422
        assert a.post(path, headers=a_headers, json=wanted).json() == {"canary_paths":["/Preview-Notes"]}
        assert a.get("/app/api/sites").json()[0]["canary_paths"] == ["/Preview-Notes"]
        config_response = sensor.get("/v1/config", params={"site_id": second["id"]}, headers=sensor_headers)
        assert config_response.headers["cache-control"] == "no-store"
        config = config_response.json()
        assert config["honeytokens"] == ["/Preview-Notes"]
        assert config["site_id"] == site_id
        assert sensor.get("/v1/config", headers={"X-API-Key": second["api_key"]}).json()["site_id"] == second["id"]
        with SessionLocal() as db:
            assert "/.env" in db.get(Site, second["id"]).honeytokens

        matched = seed(site_id, "/Preview-Notes")
        different = seed(site_id, "/preview-notes", flags=["honeytoken_hit"])
        foreign = seed(second["id"], "/Preview-Notes")
        assert process_batch(site_id, [matched, different], isolated_redis) == 2
        assert process_batch(second["id"], [foreign], isolated_redis) == 1
        with SessionLocal() as db:
            def matched_canary(event_id, owner_site_id):
                return "honeytoken" in {finding["rule_id"] for finding in db.get(Event, (event_id, owner_site_id)).findings}

            assert matched_canary(matched, site_id)
            assert not matched_canary(different, site_id)
            assert not matched_canary(foreign, second["id"])

        assert a.post(path, headers=a_headers, json={"canary_paths":[]}).json() == {"canary_paths":[]}
        assert sensor.get("/v1/config", headers=sensor_headers).json()["honeytokens"] == []


def test_accounts_csrf_site_isolation_and_logout():
    make_site("existing-unclaimed.test")
    with TestClient(app, base_url="https://testserver") as a, TestClient(app, base_url="https://testserver") as b:
        headers = register(a, "owner-a")
        register(b, "owner-b")
        assert a.post("/app/api/sites", headers=ORIGIN, json={"domain": "owned.example"}).status_code == 403
        created = a.post("/app/api/sites", headers=headers, json={"domain": "owned.example"})
        assert created.status_code == 201, created.text
        assert created.json()["api_key"].startswith("dxs_")
        site_id = created.json()["id"]
        assert a.get(f"/app/sites/{site_id}").status_code == 200
        assert a.get(f"/app/sites/{site_id}/feed").status_code == 200
        assert b.get(f"/app/sites/{site_id}").status_code == 404
        assert b.get(f"/app/sites/{site_id}/feed").status_code == 404
        assert b.get(f"/app/api/sites/{site_id}/keys").status_code == 404
        b_csrf = b.get("/app/api/session").json()["csrf_token"]
        assert b.post(f"/app/api/sites/{site_id}/verification", headers={**ORIGIN, "X-CSRF-Token": b_csrf}, json={}).status_code == 404
        # Model an old tab whose browser now sends the other account's cookie.
        stale = b.get("/app/api/sites", headers=headers)
        assert stale.status_code == 403
        assert stale.headers["X-Shield-Session-Invalid"] == "1"
        assert b.get("/app/api/sites", headers={"X-CSRF-Token": b_csrf}).json() == []
        assert a.post(f"/app/api/sites/{site_id}/scans", headers=headers, json={}).status_code == 403
        challenge = a.post(f"/app/api/sites/{site_id}/verification", headers=headers, json={})
        assert challenge.status_code == 200 and challenge.json()["record"] == "_detexis.owned.example"
        replacement = a.post(f"/app/api/sites/{site_id}/keys", headers=headers, json={})
        assert replacement.status_code == 201
        sensor_key = replacement.json()["api_key"]
        assert a.get("/v1/config", headers={"X-API-Key": sensor_key}).status_code == 200
        key_id = replacement.json()["id"]
        assert a.post(f"/app/api/sites/{site_id}/keys/{key_id}/revoke", headers=headers, json={}).status_code == 204
        assert a.get("/v1/config", headers={"X-API-Key": sensor_key}).status_code == 401
        assert a.get("/app/api/sites").status_code == 200
        # Another tab can restore the same session without invalidating CSRF.
        assert a.get("/app/api/session").json()["csrf_token"] == headers["X-CSRF-Token"]
        assert [site["domain"] for site in a.get("/app/api/sites").json()] == ["owned.example"]
        assert b.get("/app/api/sites").json() == []
        assert a.post("/app/api/logout", headers=headers).status_code == 204
        expired = a.get("/app/api/sites", headers=headers)
        assert expired.status_code == 401
        assert expired.headers["X-Shield-Session-Invalid"] == "1"
    with SessionLocal() as db:
        user = db.scalar(select(User).where(User.email == "owner-a@example.test"))
        assert user.password_hash.startswith("$argon2id$")
        assert db.scalar(select(BrowserSession).where(BrowserSession.user_id == user.id)) is None


def test_cross_origin_registration_rejected_and_login_rate_limited():
    with TestClient(app, base_url="https://testserver") as client:
        body = {"email": "rate@example.test", "password": "long-enough-test-passphrase"}
        assert client.post("/app/api/register", headers={"Origin": "https://evil.test"}, json=body).status_code == 403
        for _ in range(10):
            denied = client.post("/app/api/login", headers=ORIGIN, json=body)
            assert denied.status_code == 401
            assert "X-Shield-Session-Invalid" not in denied.headers
        assert client.post("/app/api/login", headers=ORIGIN, json=body).status_code == 429


def test_owner_site_sensor_key_can_report_but_cannot_manage_the_site(monkeypatch):
    with TestClient(app, base_url="https://testserver") as owner, TestClient(app) as sensor:
        owner_headers = register(owner, "sensor-scope-owner")
        created = owner.post("/app/api/sites", headers=owner_headers, json={"domain":"sensor-scope.example"})
        assert created.status_code == 201
        site = created.json()
        key = site["api_key"]
        headers = {"X-API-Key":key}
        assert sensor.post("/v1/heartbeat", headers=headers).status_code == 200
        assert sensor.get("/v1/config", headers=headers).status_code == 200
        assert sensor.post("/v1/events", headers=headers, json={"events":[event("/health")]}).status_code == 202

        for path in ("/dashboard", "/dashboard/feed"):
            response = sensor.get(path, auth=("site", key))
            assert response.status_code == 403 and "www-authenticate" not in response.headers
        assert sensor.get("/v1/incidents", headers=headers).status_code == 403
        assert sensor.get("/v1/scans/fixture", headers=headers).status_code == 403
        for path in ("/v1/domain/verification", "/v1/domain/verify", "/v1/scans"):
            assert sensor.post(path, headers=headers).status_code == 403

        path = f"/app/api/sites/{site['id']}"
        challenge = owner.post(path + "/verification", headers=owner_headers).json()
        monkeypatch.setattr("app.scan_api.txt", lambda _domain: [challenge["value"]])
        assert owner.post(path + "/verify", headers=owner_headers).status_code == 200
        assert owner.post(path + "/scans", headers=owner_headers).status_code == 202
        assert owner.get(f"/app/sites/{site['id']}").status_code == 200


def test_public_registration_ignores_legacy_secret_and_limits_creation(monkeypatch):
    monkeypatch.setenv("SHIELD_HOSTING", "railway")
    monkeypatch.setenv("SHIELD_REGISTRATION", "public")
    monkeypatch.setenv("SHIELD_BETA_INVITE_SECRET", "previous-secret"*4)
    with TestClient(app, base_url="https://testserver") as client:
        join = client.get("/app?join=1").text
        assert 'name="invite_code"' not in join and 'value="register"' in join
        assert "invitation" not in join.lower() and "free beta" not in join.lower()
        assert 'value="login"' not in join and 'autocomplete="new-password"' in join
        assert 'value="login"' in client.get("/app").text
        assert "invitation-only" not in client.get("/app/data").text.lower()
        body = dict(email="public-new@example.test", password="test-only-long-password")
        assert client.post("/app/api/register", json=body).status_code == 403
        created = client.post("/app/api/register", json=body, headers=ORIGIN)
        assert created.status_code == 201 and created.json()["recovery_code"]
        for _ in range(4):
            assert client.post("/app/api/register", json=body, headers=ORIGIN).status_code == 409
        assert client.post("/app/api/register", json=body, headers=ORIGIN).status_code == 429
        assert client.post("/app/api/login", json=body, headers=ORIGIN).status_code == 200


def test_public_signup_capacity_does_not_disable_login(monkeypatch):
    monkeypatch.setenv("SHIELD_REGISTRATION", "public")
    with TestClient(app, base_url="https://testserver") as client:
        register(client, "existing-public")
        monkeypatch.setattr("app.event_budget._storage_paused", lambda db: True)
        payload = dict(email="existing-public@example.test",password="long-enough-test-passphrase")
        assert client.post("/app/api/register", json=payload, headers=ORIGIN).status_code == 503
        assert client.post("/app/api/login", json=payload, headers=ORIGIN).status_code == 200

def test_verified_mail_recovery(monkeypatch, isolated_redis):
    import re
    from app import account_mail
    from types import SimpleNamespace
    codes = []

    def send(self, url, *, json, headers):
        assert url == "https://api.brevo.com/v3/smtp/email"
        codes.append(re.search(r"[0-9a-f]{32}", json["textContent"]).group())
        return SimpleNamespace(status_code=201)

    monkeypatch.setenv("SHIELD_MAIL_FROM", "sender@example.test")
    monkeypatch.setenv("SHIELD_BREVO_KEY", "test-only")
    monkeypatch.setattr(account_mail.httpx.Client, "post", send)
    with TestClient(app, base_url="https://testserver") as client:
        def post(path, fields, headers=ORIGIN):
            return client.request("POST", "/app/api/" + path, json=fields, headers=headers)
        email = {"email": "verified-mail@example.test"}
        result = post("register", {**email, "password":"secret-for-mail-test"})
        headers = {**ORIGIN, "X-CSRF-Token":result.json()["csrf_token"]}
        assert post("email/request-reset", email).status_code == 202
        assert not codes
        isolated_redis.flushdb()
        assert post("email/send-verification", {}, headers).status_code == 200
        assert post("email/verify", {"code":codes[0]}, headers).status_code == 200
        assert post("email/verify", {"code":codes[0]}, headers).status_code == 400
        assert client.get("/app/api/session").json()["email_verified"]
        isolated_redis.flushdb()
        assert post("email/request-reset", email).status_code == 202
        assert len(codes) == 2
        payload = {**email, "password":"replacement-only", "code":codes[1]}
        assert post("email/reset", payload).status_code == 200
        assert post("email/reset", payload).status_code == 400
        assert post("login", {**email, "password":"secret-for-mail-test"}).status_code == 401
