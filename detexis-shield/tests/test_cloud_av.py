import base64

from fastapi.testclient import TestClient
import httpx
import pytest

from app import cloud_av, malware
from app.main import app
from test_accounts import register
from test_smoke import make_site


@pytest.fixture
def provider(monkeypatch):
    monkeypatch.setenv("SHIELD_THREATLESS_KEY", "private-test-only")
    client = httpx.Client
    seen = []
    result = {"filename": "sample.bin", "sizeInBytes": 1, "infected": False, "virusName": None}
    config = dict(status_code=200, json=result)

    def handle(request):
        assert str(request.url) == cloud_av.ENDPOINT
        assert request.headers["x-api-key"] == "private-test-only"
        assert b'filename="sample.bin"' in request.read()
        seen.append(request)
        return httpx.Response(**config)

    monkeypatch.setattr(cloud_av.httpx, "Client",
                        lambda **kwargs: client(transport=httpx.MockTransport(handle), **kwargs))
    return config, seen


@pytest.mark.parametrize("signature,verdict", [
    (None, "no_signature_detected"), ("Example.Signature", "signature_detected"),
    ("Heuristics.Limits.Test", "needs_review"),
])
def test_cloud_scan(provider, signature, verdict):
    config, calls = provider
    config["json"].update(infected=bool(signature), virusName=signature)
    assert cloud_av.scan(b"A")["verdict"] == verdict
    assert len(calls) == 1


@pytest.mark.parametrize("update", [
    {"filename": "wrong"}, {"infected": 0}, {"infected": True}, {"sizeInBytes": 2},
    {"virusName": "inconsistent"}, {"sizeInBytes": True}, {"extra": "x" * 8200},
])
def test_bad_verdict(provider, update):
    provider[0]["json"].update(update)
    with pytest.raises(malware.ScanUnavailable):
        cloud_av.scan(b"A")


@pytest.mark.parametrize("status", [301, 401, 429, 503])
def test_no_redirect_or_error_as_clean(provider, status):
    config, calls = provider
    config.update(status_code=status, headers={"Location":"https://example.org"})
    with pytest.raises(malware.ScanUnavailable) as exc:
        cloud_av.scan(b"A")
    assert (exc.value.reason == "quota") == (status == 429)
    assert len(calls) == 1


def test_separate_destination_and_consent(monkeypatch):
    make_site("cloud-check.test")
    monkeypatch.delenv("CLAMAV_HOST", raising=False)
    monkeypatch.setenv("SHIELD_AV_AGENT_SHA256", "a"*64)
    monkeypatch.delenv("SHIELD_THREATLESS_KEY", raising=False)
    def offline(_):
        raise malware.ScanUnavailable()
    monkeypatch.setattr(malware, "scan", offline)
    calls = []
    def send(content):
        calls.append(content)
        return {"verdict":"needs_review"}
    monkeypatch.setattr(cloud_av, "scan", send)
    path = "/app/api/analyze/file"
    with TestClient(app, base_url="https://testserver") as client:
        headers = register(client, "cloud-check")
        def post(**kwargs):
            return client.post(path, json=dict(content_base64=base64.b64encode(b"A").decode(), **kwargs),
                               headers=headers)
        assert post(threatless_scan=True).status_code == 422
        assert 'id="cloud-form"' not in client.get("/app/analyze").text
        monkeypatch.setenv("SHIELD_THREATLESS_KEY", "never-render-this-value")
        page = client.get("/app/analyze").text
        assert 'id="cloud-form"' in page and "never-render-this-value" not in page
        assert post(threatless_scan="true").status_code == 422
        assert post(threatless_scan=True, operator_scan=True).status_code == 422
        assert post(operator_scan=True).status_code == 503
        assert post().status_code == 422
        assert not calls
        assert post(threatless_scan=True).status_code == 200
        assert calls == [b"A"]
