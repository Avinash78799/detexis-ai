"""Deployment boundary: no inference, accounts or datastore writes on Vercel."""
import importlib.util
import sys
from pathlib import Path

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
