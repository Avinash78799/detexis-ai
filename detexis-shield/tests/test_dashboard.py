from fastapi.testclient import TestClient
from app.main import app
from test_smoke import make_site
from test_pipeline import seed
from test_accounts import register


def test_dashboard_requires_auth_and_escapes_attacker_fields():
    site, key = make_site("dashboard.test")
    seed(site, '<img src=x onerror="alert(1)">')
    other, other_key = make_site("other-dashboard.test")
    seed(other, "/tenant-secret-marker")
    with TestClient(app) as client:
        assert client.get("/dashboard").status_code == 401
        response = client.get("/dashboard", auth=("site", key))
        assert response.status_code == 200
        assert '<img src=x' not in response.text
        assert "&lt;img" in response.text
        assert "tenant-secret-marker" not in response.text
        assert "tenant-secret-marker" in client.get("/dashboard/feed", auth=("site", other_key)).text
        assert response.headers["Cache-Control"] == "no-store"
        assert "unsafe-inline" not in response.headers["Content-Security-Policy"]
        assert response.headers["X-Frame-Options"] == "DENY"
        assert "camera=()" in response.headers["Permissions-Policy"]
        assert 'hx-history="false"' in response.text
        assert 'id="feed-status" role="status"' in response.text
        assert 'id="refresh-feed"' in response.text
        assert '/static/dashboard.js?v=' in response.text
        assert '"timeout":10000' in response.text


def test_dashboard_reports_stale_heartbeat_and_expired_verification():
    from datetime import datetime, timedelta, timezone
    from app.db import SessionLocal
    from app.models import Scan, Site
    site_id, key = make_site("stale-sensor.test")
    with SessionLocal() as db:
        site = db.get(Site, site_id)
        site.last_heartbeat = datetime.now(timezone.utc) - timedelta(minutes=4)
        site.verified_at = datetime.now(timezone.utc) - timedelta(days=8)
        db.add(Scan(site_id=site_id, status="unverified"))
        db.commit()
    with TestClient(app) as client:
        page = client.get("/dashboard", auth=("site", key))
        assert "Heartbeat overdue" in page.text
        assert "Verification expired" in page.text
        assert "<strong>Canceled</strong>" in page.text
        assert "Domain verification changed or expired before this scan could run." in page.text


def test_site_summary_download_is_bounded_private_and_owner_scoped():
    from datetime import datetime, timedelta, timezone
    from app.db import SessionLocal
    from app.models import Incident, Scan

    with (TestClient(app, base_url="https://testserver") as owner,
          TestClient(app, base_url="https://testserver") as other,
          TestClient(app, base_url="https://testserver") as anonymous):
        headers = register(owner, "summary-download-owner")
        other_headers = register(other, "summary-download-other")
        site = owner.post("/app/api/sites", headers=headers, json={"domain":"summary.example"}).json()
        foreign = other.post("/app/api/sites", headers=other_headers, json={"domain":"foreign-summary.example"}).json()
        now = datetime.now(timezone.utc)
        with SessionLocal() as db:
            for index in range(101):
                db.add(Incident(site_id=site["id"], ip_hash="a"*64, bucket=index, severity="high",
                                last_seen=now - timedelta(seconds=index), event_count=index + 1))
            for index in range(21):
                db.add(Scan(site_id=site["id"], created_at=now - timedelta(seconds=index),
                            result={"score":87, "internal":"private-fixture-marker"}, status="complete"))
            db.add(Scan(site_id=foreign["id"], result={"score":13}, status="complete"))
            db.commit()

        route = f"/app/api/sites/{site['id']}/summary-download"
        assert anonymous.get(route).status_code == 401
        assert anonymous.get(route, headers={"X-API-Key":site["api_key"]}).status_code == 401
        assert other.get(route).status_code == 404
        response = owner.get(route, headers=headers)
        assert response.status_code == 200
        assert response.headers["cache-control"] == "no-store"
        assert response.headers["content-disposition"] == 'attachment; filename="shield-site-summary.json"'
        result = response.json()
        assert result["site"]["domain"] == "summary.example"
        assert result["site"]["id"] == site["id"]
        assert len(result["incidents"]) == 100 and result["more_incidents"]
        assert [item["event_count"] for item in result["incidents"]] == list(range(1, 101))
        assert len(result["domain_scans"]) == 20 and result["more_domain_scans"]
        assert all(scan["configuration_score"] == 87 for scan in result["domain_scans"])
        assert "private-fixture-marker" not in response.text and "ip_hash" not in response.text
        assert f'href="{route}"' in owner.get(f"/app/sites/{site['id']}").text


def test_dashboard_scan_results_explain_status_and_coverage_to_the_owner():
    from app.db import SessionLocal
    from app.models import Scan

    with TestClient(app, base_url="https://testserver") as owner, TestClient(app, base_url="https://testserver") as other:
        headers = register(owner, "scan-results-owner")
        register(other, "scan-results-other")
        site = owner.post("/app/api/sites", headers=headers, json={"domain": "scan-results.example"}).json()
        site_id = site["id"]
        with SessionLocal() as db:
            completed = Scan(site_id=site_id, status="complete", result={"score":50, "findings":[
                {"check":"tls", "passed":True, "detail":"Certificate validated"},
                {"check":"session_cookie_flags", "passed":False, "detail":"Review <cookie> attributes"},
                {"check":"dkim", "passed":None, "detail":"No selector configured"},
                {"check":"exposed_files", "passed":False, "detail":"Fixture exposure"},
            ]})
            db.add_all([completed, Scan(site_id=site_id, status="complete", result={"score":None}),
                        Scan(site_id=site_id, status="pending"), Scan(site_id=site_id, status="failed")])
            db.flush()
            result_id = completed.id
            db.commit()
        route = f"/app/sites/{site_id}/feed"
        html = owner.get(route).text
        assert other.get(route).status_code == 404
        assert f'id="scan-{result_id}"' in html
        assert "Configuration score 50/100" in html and "3 of 4 checks assessed" in html
        assert "2 need review, 1 not assessed" in html
        assert '<p class="scan-priority">Review first: Exposed files.</p>' in html
        assert html.index("Remove the listed files") < html.index("Session cookie attributes")
        assert "Set Secure and HttpOnly on authentication cookies" in html
        assert "Confirm your mail provider's active selectors" in html
        assert "Check that your host serves a trusted certificate" not in html
        assert html.index("Session cookie attributes") < html.index("TLS certificate and connection")
        assert "Review &lt;cookie&gt; attributes" in html and "Review <cookie> attributes" not in html
        assert "Configuration score unavailable." in html and "None/100" not in html
        assert "Shield has saved the scan request" in html
        assert "Shield could not complete this scan" in html


def test_dashboard_describes_historical_correlation_without_asserting_order():
    from app.db import SessionLocal
    from app.models import Incident

    site, key = make_site("historical-correlation.test")
    with SessionLocal() as db:
        db.add(Incident(site_id=site, ip_hash="a" * 64, bucket=1, severity="high",
                        rules=["honeytoken", "xss"], correlations=["recon_to_exploit"]))
        db.commit()
    with TestClient(app) as client:
        page = client.get("/dashboard", auth=("site", key))
        assert page.status_code == 200
        assert "Reconnaissance and exploit indicators observed (order unverified)" in page.text
        assert "Reconnaissance observed before an exploit indicator" not in page.text


def test_dashboard_keeps_in_app_alerts_available_independently_of_external_delivery(isolated_redis):
    from sqlalchemy import select
    from app.db import SessionLocal
    from app.models import Alert
    from app.worker import process_batch

    with TestClient(app, base_url="https://testserver") as client:
        headers = register(client, "dashboard-alert-delivery")
        created = client.post("/app/api/sites", headers=headers, json={"domain": "alerts.example"}).json()
        page = f"/app/sites/{created['id']}/feed"
        assert "Latest external alert: No attempts recorded" in client.get(page).text
        event = seed(created["id"], "/.env")
        assert process_batch(created["id"], [event], isolated_redis) == 1
        assert "Latest external alert: Awaiting delivery check" in client.get(page).text
        for state, label in (("unconfigured", "No external destination"),
                             ("failed", "External delivery failed"), ("sent", "Delivered externally")):
            with SessionLocal() as db:
                db.scalar(select(Alert).where(Alert.site_id == created["id"])).status = state
                db.commit()
            response = client.get(page)
            assert "Latest external alert: " + label in response.text
            assert '<a href="/app/inbox">Review incident inbox</a>' in response.text
            assert client.get("/app/api/inbox").json()["incidents"]


def test_owner_dashboard_distinguishes_installation_and_processing_states():
    from datetime import datetime, timedelta, timezone
    from app.db import SessionLocal
    from app.models import Event

    with TestClient(app, base_url="https://testserver") as client:
        headers = register(client, "dashboard-connection")
        created = client.post("/app/api/sites", headers=headers, json={"domain": "dashboard-connection.test"})
        assert created.status_code == 201
        site = created.json()
        path = f"/app/sites/{site['id']}"
        initial = client.get(path)
        assert initial.status_code == 200
        assert "Open the sensor installation guide" in initial.text

        feed_path = path + "/feed"
        direct = client.get(feed_path, headers={"Accept": "text/html"})
        assert '<html lang="en">' in direct.text
        assert "<title>Detexis Shield" in direct.text
        assert f'hx-get="{feed_path}"' in direct.text
        refresh = client.get(feed_path, headers={"Accept": "text/html", "HX-Request": "true"})
        assert refresh.text.startswith('<section class="summary">')
        assert "Live request feed" in refresh.text

        sensor_headers = {"X-API-Key": site["api_key"]}
        assert client.post("/v1/heartbeat", headers=sensor_headers).status_code == 200
        assert "The sensor has checked in" in client.get(path + "/feed").text

        event_id = seed(site["id"], "/first-request")
        assert "1 request is awaiting analysis in this feed" in client.get(path + "/feed").text
        with SessionLocal() as db:
            row = db.get(Event, (event_id, site["id"]))
            row.received_at = datetime.now(timezone.utc) - timedelta(minutes=2)
            db.commit()
        newer_event_id = seed(site["id"], "/newer-completed-request")
        with SessionLocal() as db:
            db.get(Event, (newer_event_id, site["id"])).processed_at = datetime.now(timezone.utc)
            db.commit()
        feed = client.get(path + "/feed").text
        assert "/newer-completed-request" in feed
        assert "ask your Shield operator to check the workers" in feed
        for _ in range(49):
            seed(site["id"], "/processed", processed_at=datetime.now(timezone.utc))
        older = client.get(path + "/feed").text
        assert "/first-request" not in older
        assert "Earlier requests for this website are still awaiting analysis" in older
        assert "oldest pending request for this website has waited more than a minute" in older
        foreign, _ = make_site("dashboard-connection-foreign.test")
        seed(foreign, "/private-other-site", received_at=datetime.now(timezone.utc) - timedelta(minutes=3))
        with SessionLocal() as db:
            db.get(Event, (event_id, site["id"])).processed_at = datetime.now(timezone.utc)
            db.commit()
        assert "Shield analyzed all requests shown" in client.get(path + "/feed").text
