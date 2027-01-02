import hashlib
from concurrent.futures import ThreadPoolExecutor
import pytest
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from app import malware
from app.main import app
from test_accounts import register
from test_smoke import make_site
from test_malware_status import version

PATH = "/internal/file-engine"
TOKEN = "a" * 64
AUTH = {"Authorization": "Bearer " + TOKEN}


@pytest.fixture
def linked(monkeypatch):
    monkeypatch.delenv("CLAMAV_HOST", raising=False)
    monkeypatch.delenv("SHIELD_HOSTING", raising=False)
    monkeypatch.setenv("SHIELD_AV_AGENT_SHA256", hashlib.sha256(TOKEN.encode()).hexdigest())
    monkeypatch.setattr(malware, "_status_cache", None)
    make_site("av-agent.test")
    with TestClient(app, base_url="https://testserver") as client:
        yield client


@pytest.mark.parametrize("headers", [{}, {"Authorization": "Bearer " + "x"*64},
                                     {**AUTH, "origin": "https://testserver"}])
def test_only_operator_agent_can_connect(linked, headers):
    with pytest.raises(WebSocketDisconnect):
        with linked.websocket_connect(PATH, headers=headers):
            pytest.fail("Unexpected connection")


def test_file_transfer_requires_consent_and_correlates_only_file_bytes(linked):
    headers = register(linked, "file-bridge")
    path = "/app/api/analyze/file"
    payload = {"content_base64": "YWJj"}
    assert 'name="operator_scan"' in linked.get("/app/analyze").text
    assert linked.post(path, headers=headers, json=payload).status_code == 422
    payload["operator_scan"] = True
    assert linked.post(path, headers=headers, json=payload).status_code == 503
    with ThreadPoolExecutor(1) as pool, linked.websocket_connect(PATH, headers=AUTH) as ws:
        with pytest.raises(WebSocketDisconnect):
            with linked.websocket_connect(PATH, headers=AUTH):
                pytest.fail("Duplicate agent")
        pending = pool.submit(linked.post, path, headers=headers, json=payload)
        probe = ws.receive_bytes()
        assert len(probe) == 16
        ws.send_bytes(probe + version().encode())
        packet = ws.receive_bytes()
        assert packet[:16] != probe and packet[16:] == b"abc"
        ws.send_bytes(packet[:16] + b"stream: Test.Signature FOUND")
        assert pending.result(timeout=5).json()["verdict"] == "signature_detected"
    assert malware.status()["file_scan"] == "unavailable"


@pytest.mark.parametrize("fault", ["wrong_id", "stale", "oversize", "disconnect"])
def test_engine_failure_never_means_clean(linked, fault):
    with ThreadPoolExecutor(1) as pool, linked.websocket_connect(PATH, headers=AUTH) as ws:
        pending = pool.submit(malware.scan, b"abc")
        nonce = ws.receive_bytes()
        if fault == "disconnect":
            ws.close()
        elif fault == "oversize":
            ws.send_bytes(nonce + b"x"*4097)
        elif fault == "wrong_id":
            ws.send_bytes(bytes(16) + version().encode())
        else:
            ws.send_bytes(nonce + version(5).encode())
        with pytest.raises(malware.ScanUnavailable):
            pending.result(timeout=4)
