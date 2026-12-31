import ssl
import time
from unittest.mock import Mock

import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.safe_fetch import UnsafeTarget, domain_name, fetch, public_ip
from app.scanner import dkim_status, scan
from test_accounts import register
from test_smoke import make_site


@pytest.mark.parametrize("ip", ["127.0.0.1", "10.1.2.3", "169.254.169.254", "0.0.0.0", "192.168.0.1",
                              "172.16.0.1", "::1", "fe80::1", "fc00::1", "::ffff:127.0.0.1",
                              "64:ff9b::7f00:1", "2002:7f00:1::", "224.0.0.1",
                              "168.63.129.16", "::ffff:168.63.129.16"])
def test_nonpublic_and_tunneled_ips_rejected(ip):
    assert not public_ip(ip)


@pytest.mark.parametrize("url", ["file:///etc/passwd", "http://example.com:8080/", "http://user@example.com/",
                                "http://127.0.0.1/", "http://example.com.evil.test/", "http://example.com/#fragment",
                                "http://example.com/\r\nx", "http://example.com\\@evil.test/",
                                "http://example.com:0/", "https://example.com:0/"])
def test_unsafe_urls_never_reach_transport(url):
    transport = Mock()
    with pytest.raises((UnsafeTarget, ValueError)):
        fetch(url, "example.com", resolver=lambda host: ["8.8.8.8"], transport=transport)
    transport.assert_not_called()


def test_dns_rebinding_checked_again_on_same_host_redirect():
    resolver = Mock(side_effect=[["8.8.8.8"], ["127.0.0.1"]])
    transport = Mock(return_value={"status": 302, "headers": [("Location", "/next")], "body": b"", "tls": None})
    with pytest.raises(UnsafeTarget):
        fetch("https://example.com/", "example.com", resolver=resolver, transport=transport)
    assert resolver.call_count == 2
    assert transport.call_count == 1
    assert transport.call_args.args[2] == "8.8.8.8"


def test_mixed_dns_answers_refused_before_connection():
    transport = Mock()
    with pytest.raises(UnsafeTarget):
        fetch("https://example.com/", "example.com", resolver=lambda host: ["8.8.8.8", "10.0.0.1"], transport=transport)
    transport.assert_not_called()


def test_scanner_retries_vetted_ipv6_after_an_ipv4_connect_timeout():
    ipv6 = "2606:4700::1111"
    success = {"status": 200, "headers": [], "body": b"fixture", "tls": None}
    transport = Mock(side_effect=[TimeoutError("IPv4 unreachable"), success])
    addresses = ["8.8.8.8", "1.1.1.1", ipv6]
    assert fetch("https://example.com/", "example.com", resolver=lambda _: addresses, transport=transport) == success
    assert [call.args[2] for call in transport.call_args_list] == ["8.8.8.8", ipv6]
    assert transport.call_args_list[0].args[3] == transport.call_args_list[1].args[3]


def test_scanner_does_not_retry_an_invalid_tls_certificate():
    transport = Mock(side_effect=ssl.SSLCertVerificationError("untrusted certificate"))
    addresses = ["8.8.8.8", "2606:4700::1111"]
    with pytest.raises(ssl.SSLCertVerificationError):
        fetch("https://example.com/", "example.com", resolver=lambda _: addresses, transport=transport)
    assert transport.call_count == 1


@pytest.mark.parametrize("answers", [["168.63.129.16"], ["8.8.8.8", "168.63.129.16"]])
def test_cloud_platform_dns_answer_never_reaches_transport(answers):
    transport = Mock()
    with pytest.raises(UnsafeTarget):
        fetch("http://example.com/", "example.com", resolver=lambda host: answers, transport=transport)
    transport.assert_not_called()


def test_cloud_platform_address_rejected_after_redirect_dns_change():
    resolver = Mock(side_effect=[["8.8.8.8"], ["168.63.129.16"]])
    transport = Mock(return_value={"status":302, "headers":[("Location", "/next")]})
    with pytest.raises(UnsafeTarget):
        fetch("http://example.com/", "example.com", resolver=resolver, transport=transport)
    assert transport.call_count == 1


@pytest.mark.parametrize("url,port", [("http://example.com/", 80), ("https://example.com/", 443),
                                      ("http://example.com:80/", 80), ("https://example.com:443/", 443)])
def test_allowed_ports_and_public_destination_remain_usable(url, port):
    transport = Mock(return_value={"status":200, "headers":[], "body":b"", "tls":None})
    assert fetch(url, "example.com", resolver=lambda host:["8.8.8.8"], transport=transport)["status"] == 200
    assert transport.call_args.args[1:3] == (port, "8.8.8.8")
    assert public_ip("168.63.129.17")


def test_cross_domain_and_https_downgrade_redirects_refused():
    for target in ("https://other.test/", "http://example.com/"):
        transport = Mock(return_value={"status": 302, "headers": [("Location", target)]})
        with pytest.raises(UnsafeTarget):
            fetch("https://example.com/", "example.com", resolver=lambda host: ["8.8.8.8"], transport=transport)
        assert transport.call_count == 1


def test_deadline_prevents_network_calls():
    resolver = Mock()
    with pytest.raises(TimeoutError):
        fetch("https://example.com/", "example.com", deadline=time.monotonic() - 1, resolver=resolver)
    resolver.assert_not_called()


def test_scanner_does_not_return_discovered_secret_bodies():
    def fake_fetch(url, domain, **kwargs):
        body = b"SECRET_KEY=do-not-store-me" if url.endswith("/.env") else b"not found"
        return {"status": 200, "headers": [], "body": body, "tls": {"version": "TLSv1.3"}}
    result = scan("example.com", fetcher=fake_fetch, lookup=lambda name: [])
    assert 0 <= result["score"] <= 100
    assert "do-not-store-me" not in str(result)
    assert next(f for f in result["findings"] if f["check"] == "exposed_files")["passed"] is False
    assert next(f for f in result["findings"] if f["check"] == "dkim")["passed"] is None


@pytest.mark.parametrize("cookie, expected", [
    ("session=fixture; Secure; HttpOnly; SameSite=Lax", True),
    ("__Host-session=fixture; secure; HTTPONLY; SameSite = Strict; Path=/", True),
    ("__Secure-auth-token=fixture; Secure; HttpOnly; SameSite=None", True),
    ("session=secure-httponly; Path=/; SameSite=Lax", False),
    ("session=fixture; Insecure; HttpOnly; SameSite=Lax", False),
    ("session=fixture; Secure; HttpOnly; SameSite=invalid", False),
    ("theme=fixture; Secure; HttpOnly; SameSite=Lax", None),
])
def test_scanner_checks_cookie_attribute_names_without_retaining_cookie_values(cookie, expected):
    def fake_fetch(*args, **kwargs):
        return {"status": 200, "headers": [("Set-Cookie", cookie)], "body": b"", "tls": {"version": "TLSv1.3"}}

    result = scan("example.com", fetcher=fake_fetch, lookup=lambda name: [])
    finding = next(item for item in result["findings"] if item["check"] == "session_cookie_flags")
    assert finding["passed"] is expected
    assert "fixture" not in str(result)


def test_dkim_checks_each_requested_selector_and_distinguishes_incomplete_dns_results():
    lookup = Mock(side_effect=[["v=DKIM1; p=fixture-key"], ["v=DKIM1; p="], TimeoutError()])
    passed, detail = dkim_status("example.test", ["mail.2026", "old", "backup"], lookup)
    assert passed is False
    assert detail == "1 of 3 configured selectors publish a nonempty key field; DNS unavailable for 1"
    assert [call.args[0] for call in lookup.call_args_list] == [
        "mail.2026._domainkey.example.test", "old._domainkey.example.test", "backup._domainkey.example.test",
    ]
    assert "fixture-key" not in detail
    incomplete = Mock(side_effect=[["p=fixture-key"], TimeoutError()])
    assert dkim_status("example.test", ["mail", "other"], incomplete)[0] is None
    assert dkim_status("example.test", ["mail"], lambda name: ["sp=fixture-key"])[0] is False
    assert dkim_status("example.test", ["mail"], lambda name: ["p=fixture-key"])[0] is True


def test_ownership_gate_verification_and_cross_tenant_scan_lookup(monkeypatch):
    site, key = make_site("owned.example")
    _, other_key = make_site("other.example")
    headers = {"X-API-Key": key}
    with TestClient(app) as client:
        assert client.post("/v1/scans", headers=headers).status_code == 403
        challenge = client.post("/v1/domain/verification", headers=headers).json()
        monkeypatch.setattr("app.scan_api.txt", lambda name: [challenge["value"]])
        assert client.post("/v1/domain/verify", headers=headers).status_code == 200
        response = client.post("/v1/scans", headers=headers)
        assert response.status_code == 202
        scan_id = response.json()["scan_id"]
        assert client.get(f"/v1/scans/{scan_id}", headers={"X-API-Key": other_key}).status_code == 404
        assert client.get(f"/v1/scans/{scan_id}", headers=headers).status_code == 200


def test_cannot_verify_with_another_domains_token(monkeypatch):
    _, key = make_site("verify.example")
    headers = {"X-API-Key": key}
    with TestClient(app) as client:
        client.post("/v1/domain/verification", headers=headers)
        monkeypatch.setattr("app.scan_api.txt", lambda name: ["dxs-verification=wrong"])
        monkeypatch.setattr("app.scan_api.verify_http", lambda *args: "No matching HTTPS proof")
        assert client.post("/v1/domain/verify", headers=headers).status_code == 422


@pytest.mark.parametrize("owner_route", [False, True], ids=["sensor", "owner"])
def test_rotated_challenge_cannot_be_verified_by_an_in_flight_lookup(monkeypatch, owner_route):
    with TestClient(app, base_url="https://testserver") as client:
        if owner_route:
            headers = register(client, "rotate-proof-owner")
            created = client.post("/app/api/sites", headers=headers, json={"domain": "rotate-proof.example"})
            assert created.status_code == 201
            site = created.json()
            verification = f"/app/api/sites/{site['id']}"
            scans = f"{verification}/scans"
        else:
            _, key = make_site("rotate-proof.example")
            headers = {"X-API-Key": key}
            verification = "/v1/domain"
            scans = "/v1/scans"
        challenge = client.post(f"{verification}/verification", headers=headers).json()

        rotations = []
        def complete_old_lookup(_name):
            with TestClient(app, base_url="https://testserver", cookies=client.cookies) as rotating_client:
                rotations.append(rotating_client.post(f"{verification}/verification", headers=headers))
            return [challenge["value"]]

        monkeypatch.setattr("app.scan_api.txt", complete_old_lookup)
        response = client.post(f"{verification}/verify", headers=headers)
        assert len(rotations) == 1 and rotations[0].status_code == 200
        assert rotations[0].json()["value"] != challenge["value"]
        assert response.status_code == 409
        assert client.post(scans, headers=headers).status_code == 403


def test_vercel_style_domain_can_verify_using_https_file(monkeypatch):
    _, key = make_site("detexis.vercel.app")
    headers = {"X-API-Key": key}
    monkeypatch.setattr("app.scan_api.txt", lambda name: [])
    monkeypatch.setattr("app.scan_api.verify_http", lambda *args: None)
    with TestClient(app) as client:
        challenge = client.post("/v1/domain/verification", headers=headers).json()
        assert challenge["http_url"] == "https://detexis.vercel.app/.well-known/detexis-shield.txt"
        assert client.post("/v1/domain/verify", headers=headers).status_code == 200


def test_isolated_http_verification_checks_exact_body_and_fixed_path(monkeypatch):
    import hashlib
    from app.scanner_service import VerificationInput, verify_page
    body = b"dxs-verification=correct"
    fetcher = Mock(return_value={"status": 200, "body": body})
    monkeypatch.setattr("app.scanner_service.fetch", fetcher)
    challenge = VerificationInput(domain="example.com", expected_hash=hashlib.sha256(body).hexdigest())
    assert verify_page(challenge) == {"verified": True}
    assert fetcher.call_args.args[0] == "https://example.com/.well-known/detexis-shield.txt"
    fetcher.return_value = {"status": 200, "body": b"reflected correct substring"}
    assert verify_page(challenge) == {"verified": False, "reason": "mismatch"}


@pytest.mark.parametrize(("status", "reason"), [(404, "missing"), (403, "http_status"), (None, "unreachable")])
def test_https_proof_failure_reaches_owner_with_an_actionable_message(monkeypatch, status, reason):
    from app.scanner_service import verify_page, VerificationInput

    transport = Mock(return_value={"status": status, "body": b""})
    if status is None:
        transport.side_effect = TimeoutError("private socket details")
    monkeypatch.setattr("app.scanner_service.fetch", transport)

    def post(_url, *, json):
        result = verify_page(VerificationInput.model_validate(json))
        assert result == {"verified": False, "reason": reason}
        return Mock(json=lambda: result)

    http = Mock(post=post)
    client_factory = Mock()
    client_factory.return_value.__enter__ = Mock(return_value=http)
    client_factory.return_value.__exit__ = Mock(return_value=False)
    monkeypatch.setattr("app.scan_api.httpx.Client", client_factory)
    monkeypatch.setattr("app.scan_api.txt", lambda _name: [])

    with TestClient(app, base_url="https://testserver") as client:
        headers = register(client, f"proof-{reason}-owner")
        site = client.post("/app/api/sites", headers=headers, json={"domain": "proof.example"}).json()
        path = f"/app/api/sites/{site['id']}"
        assert client.post(path + "/verification", headers=headers).status_code == 200
        response = client.post(path + "/verify", headers=headers)
        assert response.status_code == 422
        message = response.json()["detail"]
        expected = {"missing": "was not found", "http_status": "must return HTTP 200", "unreachable": "could not reach"}
        assert expected[reason] in message and "private socket details" not in message
        assert client.post(path + "/scans", headers=headers).status_code == 403


def test_pinned_http_connects_to_vetted_ip_and_preserves_host_and_close_semantics(monkeypatch):
    from urllib.parse import urlsplit
    from app.safe_fetch import pinned_request

    class Socket:
        def __init__(self):
            self.data = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
            self.closed = False
            self.sent = b""
        def settimeout(self, timeout):
            assert 0 < timeout <= 2
        def sendall(self, data):
            self.sent += data
        def recv_into(self, buffer):
            assert not self.closed
            n = min(len(buffer), len(self.data))
            buffer[:n] = self.data[:n]
            self.data = self.data[n:]
            return n
        def close(self):
            self.closed = True

    sock = Socket()
    connect = Mock(return_value=sock)
    monkeypatch.setattr("app.safe_fetch.socket.create_connection", connect)
    result = pinned_request(urlsplit("http://example.com/a?q=x"), 80, "8.8.8.8", time.monotonic() + 5)
    assert result["body"] == b"ok"
    assert connect.call_args.args[0] == ("8.8.8.8", 80)
    assert b"Host: example.com\r\n" in sock.sent
    assert sock.closed


def test_transfer_cap_applies_to_headers_as_well_as_body(monkeypatch):
    from app.safe_fetch import _Socket
    raw = Mock()
    def receive(buffer):
        buffer[:8] = b"12345678"
        return 8
    raw.recv_into.side_effect = receive
    monkeypatch.setattr("app.safe_fetch.MAX_RESPONSE", 4)
    wrapper = _Socket(raw, time.monotonic() + 5)
    with wrapper.makefile() as stream:
        with pytest.raises(UnsafeTarget, match="transfer cap"):
            stream.read(1)
    wrapper.close()
    raw.close.assert_called_once()


def test_pinned_transport_does_not_connect_after_deadline(monkeypatch):
    from urllib.parse import urlsplit
    from app.safe_fetch import pinned_request
    connect = Mock()
    monkeypatch.setattr("app.safe_fetch.socket.create_connection", connect)
    with pytest.raises(TimeoutError):
        pinned_request(urlsplit("https://example.com/"), 443, "8.8.8.8", time.monotonic() - 1)
    connect.assert_not_called()


def test_workspace_static_proof_bundle_and_stale_tabs(monkeypatch, isolated_redis):
    import base64
    from io import BytesIO
    from zipfile import ZipFile

    with TestClient(app, base_url="https://testserver") as client:
        headers = register(client, "static-proof-owner")
        site = client.post("/app/api/sites", headers=headers,
                           json={"domain":"static-proof.example", "setup":"scan"}).json()
        assert "api_key" not in site and "site_salt" not in site
        path = f"/app/api/sites/{site['id']}"
        assert client.get("/app/api/sites").json()[0]["proof_revision"] == "none"

        def generate(rev):
            return client.post(path + "/verification", headers=headers, json={"expected_revision":rev})

        proof = generate("none").json()
        with ZipFile(BytesIO(base64.b64decode(proof["archive_base64"], validate=True))) as archive:
            assert archive.namelist() == [".well-known/detexis-shield.txt"]
            assert archive.read(archive.namelist()[0]) == (proof["value"] + "\n").encode()
        assert generate("none").status_code == 409
        listing = client.get("/app/api/sites")
        assert proof["value"] not in listing.text and "archive_base64" not in listing.text
        assert listing.json()[0]["proof_revision"] == proof["proof_revision"]
        replacement = generate(proof["proof_revision"]).json()
        assert replacement["value"] != proof["value"]
        assert generate(proof["proof_revision"]).status_code == 409
        monkeypatch.setattr("app.scan_api.txt", lambda _: [replacement["value"]])
        cooldown = "dxs:verify-cooldown:" + site["id"]
        isolated_redis.set(cooldown, "1", ex=13)
        retry = client.post(path + "/verify", headers=headers)
        assert retry.status_code == 429 and 1 <= int(retry.headers["Retry-After"]) <= 13
        isolated_redis.delete(cooldown)
        assert client.post(path + "/verify", headers=headers).status_code == 200
        assert generate(replacement["proof_revision"]).status_code == 409
        assert client.get("/app/api/sites").json()[0]["verified"]

    with TestClient(app, base_url="https://testserver") as other:
        headers = register(other, "foreign-proof-owner")
        assert other.post(path + "/verification", headers=headers,
                          json={"expected_revision":"none"}).status_code == 404
