"""Deployment boundary: no inference, accounts or datastore writes on Vercel."""
import importlib.util
import shutil
import socket
import ssl
import subprocess
import sys
import time
from contextlib import contextmanager
from pathlib import Path
from threading import Thread

import pytest

ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture
def entry(monkeypatch):
    spec = importlib.util.spec_from_file_location("detexis_entry_test", ROOT / "app.py")
    module = importlib.util.module_from_spec(spec)
    monkeypatch.setitem(sys.modules, spec.name, module)
    monkeypatch.syspath_prepend(str(ROOT))
    spec.loader.exec_module(module)
    return module


def test_entry_boots_without_models_database_or_session_secret(entry, monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("SHIELD_PUBLIC_ORIGIN", raising=False)
    client = entry.create_app().test_client()
    assert client.get("/health").json == {"ok": True, "service": "detexis-entry"}
    response = client.get("/")
    assert response.status_code == 200 and b"connection needs setup" in response.data
    assert b"Ask the operator for your Shield workspace address" in response.data
    assert b'href="/shield"' not in response.data
    assert client.get("/shield").status_code == 503
    assert not list(tmp_path.iterdir())
    assert "set-cookie" not in response.headers
    assert "script-src 'none'" in response.headers["Content-Security-Policy"]


@pytest.mark.parametrize("origin", ["http://shield.example", "https://user:pass@shield.example",
    "https://shield.example/path", "https://shield.example?next=x", "https://shield.example#x",
    "https://shield.example:444", "https://shield.example\r\nX: x", "https://shield.example\\@evil.example",
    "//shield.example", "https://[invalid", "https://shield.example:bad"])
def test_operator_origin_validation_rejects_unsafe_configuration(entry, origin):
    assert entry.shield_origin(origin) is None


@pytest.mark.parametrize("origin", [
    "https://localhost", "https://localhost:443", "https://app.localhost.",
    "https://127.0.0.1", "https://[::1]", "https://10.0.0.1", "https://[fd00::1]",
    "https://shield.internal", "https://shield.local", "https://shield.home.arpa",
    "https://shield_example.com", "https://shield.example:", "https://shield.example?",
])
def test_public_entry_does_not_offer_a_private_or_malformed_destination(entry, monkeypatch, origin):
    monkeypatch.setenv("SHIELD_PUBLIC_ORIGIN", origin)
    client = entry.create_app().test_client()
    assert client.get("/shield").status_code == 503
    assert client.get("/analyze").status_code == 503
    assert b'href="/shield"' not in client.get("/").data


def test_routes_bridge_without_forwarding_passwords_uploads_or_next_query(entry, monkeypatch):
    monkeypatch.setenv("SHIELD_PUBLIC_ORIGIN", "https://shield.example/")
    client = entry.create_app().test_client()
    assert b"Shield opens at <strong>shield.example</strong>" in client.get("/").data
    assert client.get("/shield?next=https://evil.example").headers["Location"] == "https://shield.example/app"
    assert client.get("/analyze").headers["Location"] == "https://shield.example/app/analyze"
    for path in ("/predict", "/signin", "/signup", "/analyze_upload", "/clear_alerts"):
        response = client.post(path, data={"password": "never-forward-this", "file": "sample"})
        assert response.status_code == 410
        assert "Location" not in response.headers and b"never-forward-this" not in response.data
        assert b"not been deleted or automatically migrated" in response.data
    monkeypatch.setenv("SHIELD_VERIFICATION_TOKEN", "dxs-verification=public-proof")
    assert client.get("/.well-known/detexis-shield.txt").data == b"dxs-verification=public-proof"


def test_entry_static_stylesheet_is_available(entry):
    client = entry.create_app().test_client()
    assert client.get("/static/shield-entry.css").status_code == 200
    assert client.get("/missing").status_code == 404


def test_local_entry_can_link_to_loopback_shield_without_changing_public_origin_rules(entry, monkeypatch):
    monkeypatch.setenv("SHIELD_PUBLIC_ORIGIN", "https://localhost:8443")
    assert entry.create_app().test_client().get("/shield").status_code == 503
    client = entry.create_app(local_shield_url="https://localhost:8443").test_client()
    assert b"Shield opens on this computer <strong>localhost:8443</strong>" in client.get("/").data
    assert client.get("/shield").headers["Location"] == "https://localhost:8443/app"
    assert client.get("/analyze").headers["Location"] == "https://localhost:8443/app/analyze"
    for url in ("http://localhost:8443", "https://example.com:8443", "https://localhost:8443/path"):
        with pytest.raises(ValueError, match="loopback HTTPS origin"):
            entry.create_app(local_shield_url=url)


def test_local_launcher_passes_reviewed_ca_to_the_sensor_only(entry, monkeypatch, tmp_path):
    from types import SimpleNamespace

    monkeypatch.setitem(sys.modules, "app", entry)
    import run_local_sensor

    received = {}

    def sensor(app, origin, key, salt, **options):
        received.update(options)
        return app

    monkeypatch.setitem(sys.modules, "detexis_shield", SimpleNamespace(ShieldWSGIMiddleware=sensor))
    certificate = tmp_path / "reviewed-root.pem"
    local = run_local_sensor.instrument("https://localhost:8443", "test-key", "test-salt", ca_file=certificate)
    assert received == {"outage_retry_window": 30, "ca_file": certificate}
    assert local.test_client().get("/shield").headers["Location"] == "https://localhost:8443/app"


@contextmanager
def https_collector(app, tmp_path):
    import uvicorn

    openssl = shutil.which("openssl")
    if openssl is None:
        pytest.skip("OpenSSL is needed to generate a disposable TLS certificate")
    cert, key = tmp_path / "cert.pem", tmp_path / "key.pem"
    subprocess.run([openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                    "-subj", "/CN=Shield loopback fixture", "-addext", "subjectAltName=IP:127.0.0.1",
                    "-keyout", str(key), "-out", str(cert)], check=True, capture_output=True, timeout=15)
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        server = uvicorn.Server(uvicorn.Config(app, ssl_certfile=str(cert), ssl_keyfile=str(key),
                                               lifespan="off", ws="none", log_level="error"))
        thread = Thread(target=server.run, kwargs={"sockets": [listener]}, daemon=True)
        thread.start()
        try:
            deadline = time.monotonic() + 5
            while not server.started and thread.is_alive() and time.monotonic() < deadline:
                time.sleep(.02)
            assert server.started
            yield f"https://127.0.0.1:{listener.getsockname()[1]}", cert
        finally:
            server.should_exit = True
            thread.join(5)
            assert not thread.is_alive()


def test_local_landing_sensor_delivers_redacted_events_over_verified_tls(entry, monkeypatch, tmp_path, isolated_redis):
    import httpx
    from rq import Queue
    from sqlalchemy import select
    from waitress import create_server
    from app.db import Base, SessionLocal, engine
    from app.main import app
    from app.models import Event
    from app.worker import process_batch

    with monkeypatch.context() as imports:
        imports.setitem(sys.modules, "app", entry)
        import run_local_sensor
    monkeypatch.syspath_prepend(str(ROOT / "detexis-shield" / "tools"))
    from check_sensor_setup import check_setup

    Base.metadata.create_all(engine)
    with https_collector(app, tmp_path) as (origin, cert):
        trust = ssl.create_default_context(cafile=cert)
        with httpx.Client(base_url=origin, verify=trust, trust_env=False) as owner:
            registration = owner.post("/app/api/register", headers={"Origin": origin}, json={
                "email": "loopback-sensor@example.test", "password": "long-enough-test-passphrase",
            })
            assert registration.status_code == 201, registration.text
            headers = {"Origin": origin, "X-CSRF-Token": registration.json()["csrf_token"]}
            response = owner.post("/app/api/sites", headers=headers, json={"domain": "loopback-sensor.example"})
            assert response.status_code == 201
            site = response.json()
            other = owner.post("/app/api/sites", headers=headers, json={"domain": "another-loopback.example"})
            assert other.status_code == 201
            environment = {"SHIELD_URL": origin, "SHIELD_API_KEY": site["api_key"],
                           "SHIELD_SALT": site["site_salt"], "SHIELD_CA_FILE": str(cert)}
            assert "expected website" in check_setup(environment, expected_site=site["id"])
            with pytest.raises(ValueError, match="key belongs to a different website"):
                check_setup(environment, expected_site=other.json()["id"])
            base = f"/app/api/sites/{site['id']}"
            assert owner.post(base + "/canary-paths", headers=headers,
                              json={"canary_paths": ["/fixture-canary"]}).status_code == 200
            landing = run_local_sensor.instrument(origin, site["api_key"], site["site_salt"], ca_file=cert)
            server = create_server(landing, host="127.0.0.1", port=0, threads=2)
            thread = Thread(target=server.run, daemon=True)
            thread.start()
            try:
                with httpx.Client(base_url=f"http://127.0.0.1:{server.effective_port}", trust_env=False) as browser:
                    assert browser.get("/fixture-canary?password=private-fixture-value").status_code == 404
                deadline = time.monotonic() + 10
                jobs = []
                while not jobs and time.monotonic() < deadline:
                    jobs = Queue("shield", connection=isolated_redis).get_jobs()
                    if not jobs:
                        time.sleep(.05)
                assert len(jobs) == 1
                site_id, event_ids = jobs[0].args
                assert site_id == site["id"] and len(event_ids) == 1
                with SessionLocal() as db:
                    row = db.scalar(select(Event).where(Event.site_id == site_id, Event.event_id == event_ids[0]))
                    assert row.path == "/fixture-canary"
                    assert row.query_redacted == "password=%5BREDACTED%5D"
                assert process_batch(site_id, event_ids, isolated_redis) == 1
                assert owner.get(base + "/connection").json()["latest_event_processing"] == "processed"
                incident = owner.get("/app/api/inbox").json()["incidents"][0]
                assert incident["site_id"] == site_id and "honeytoken" in incident["rules"]
            finally:
                landing.wsgi_app.client.close()
                server.close()
                server.task_dispatcher.shutdown()
                for channel in list(server._map.values()):
                    channel.close()
                thread.join(5)
                assert not thread.is_alive()
