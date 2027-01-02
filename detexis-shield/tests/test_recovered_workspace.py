"""Application recovery using two disposable PostgreSQL instances and synthetic accounts."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from datetime import datetime, timezone
import json
import os
import secrets
import subprocess
import sys
import time
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.accounts import COOKIE, beta_invite
from app.db import get_db
from app.main import app
from tools import computer, verify_backup


def docker(*args, stdin=None):
    # Keep pg_restore errors and synthetic account contents out of job logs.
    result = subprocess.run(["docker", *args], stdin=stdin, capture_output=True, timeout=120)
    if result.returncode:
        raise RuntimeError(f"Recovery fixture failed during Docker {args[0]}")
    return result.stdout.decode().strip()


@contextmanager
def database(image, monkeypatch):
    password = secrets.token_hex(32)
    with monkeypatch.context() as env:
        env.setenv("POSTGRES_PASSWORD", password)
        container = docker("run", "--rm", "-d", "--pull=never", "-p", "127.0.0.1::5432",
                           "-e", "POSTGRES_USER=detexis", "-e", "POSTGRES_PASSWORD", image)
    try:
        port = int(docker("port", container, "5432/tcp").rsplit(":", 1)[1])
        url = f"postgresql+psycopg2://detexis:{password}@127.0.0.1:{port}/detexis"
        for _ in range(60):
            status = subprocess.run(["docker", "exec", container, "pg_isready", "-h", "127.0.0.1",
                                     "-U", "detexis"], capture_output=True, timeout=10)
            if status.returncode == 0:
                break
            time.sleep(1)
        else:
            pytest.fail("Disposable PostgreSQL failed to start")
        engine = create_engine(url)
        sessions = sessionmaker(engine)

        def connect():
            with sessions() as session:
                yield session

        try:
            with monkeypatch.context() as dependencies:
                dependencies.setitem(app.dependency_overrides, get_db, connect)
                yield container, url
        finally:
            engine.dispose()
    finally:
        docker("stop", "-t", "10", container)


def fixture_commands(container):
    # Route the real backup command exclusively to the new disposable database.
    def fixture_compose(command, *args, capture=False):
        if command == "ps" and args == ("-q", "db"):
            return container
        if command == "exec" and args[:2] == ("-T", "db"):
            return docker("exec", container, *args[2:])
        if command == "cp" and args[0].startswith("db:/tmp/"):
            return docker("cp", container + args[0][2:], args[1])
        raise AssertionError("Unexpected backup operation")

    return fixture_compose


@pytest.mark.skipif(os.getenv("SHIELD_RECOVERY_DRILL") != "1", reason="Requires local Docker PostgreSQL image")
def test_scheduled_backup_after_real_upgrade(tmp_path, monkeypatch):
    monkeypatch.syspath_prepend("tools")
    import beta_ops

    image = os.environ.get("SHIELD_RECOVERY_POSTGRES", "postgres:16-alpine")
    with database(image, monkeypatch) as (container, url):
        monkeypatch.setattr(beta_ops, "compose", fixture_commands(container))
        for revision in ("0012", "0013", "0014", "0015"):
            subprocess.run([sys.executable, "-m", "alembic", "-c", "backend/alembic.ini", "upgrade", revision],
                           env={**os.environ, "DATABASE_URL": url}, check=True, capture_output=True, timeout=60)
            result = beta_ops.scheduled_backup(tmp_path)
            assert result["created"] and result["restored"] and result["expired"] == 0
        receipts = [json.loads(p.read_text()) for p in tmp_path.glob("*.verified.json")]
        assert sorted(r["migration"] for r in receipts) == ["0012", "0013", "0014", "0015"]
        assert all((tmp_path / r["scheduled_archive"]).is_file() for r in receipts)
        assert not beta_ops.scheduled_backup(tmp_path)["created"]


ORIGIN = {"Origin": "https://testserver"}


def enroll(client, name, secret):
    email = f"{name}@example.test"
    credentials = {"email": email, "password": secrets.token_urlsafe(32)}
    invitation = beta_invite(email, secret)
    registration = client.post("/app/api/register", headers=ORIGIN,
                               json={**credentials, "invite_code": invitation})
    assert registration.status_code == 201
    headers = {**ORIGIN, "X-CSRF-Token": registration.json()["csrf_token"]}
    site = client.post("/app/api/sites", headers=headers, json={"domain": f"{name}.example.test"})
    assert site.status_code == 201
    site_id = site.json()["id"]
    path = f"/app/api/sites/{site_id}"
    key = client.post(path + "/keys", headers=headers, json={}).json()
    assert client.post(f"{path}/keys/{key['id']}/revoke", headers=headers).status_code == 204
    settings = {"daily_scans": name == "first", "dkim_selectors": [name]}
    assert client.post(path + "/scan-settings", headers=headers, json=settings).status_code == 200
    active = {"X-API-Key": site.json()["api_key"]}
    assert client.post("/v1/heartbeat", headers=active).status_code == 200
    stamp = client.get(path + "/keys").json()[0]["last_heartbeat"]
    assert stamp is not None
    event = {"event_id": str(uuid4()), "ts": datetime.now(timezone.utc).isoformat(),
             "ip_hash": "a" * 64, "method": "GET", "path": "/hello", "status": 200, "latency_ms": 1}
    assert client.post("/v1/events", headers=active, json={"events": [event]}).json()["accepted"] == 1
    return dict(credentials=credentials, invitation=invitation, recovery=registration.json()["recovery_code"],
                cookie=client.cookies[COOKIE], site=site_id, active=active, event=event, stamp=stamp,
                revoked={"X-API-Key": key["api_key"]}, settings=settings)


def check_restored_owner(client, owner, other):
    client.cookies.set(COOKIE, owner["cookie"])
    expired = client.get("/app/api/session")
    assert COOKIE + "=" in expired.request.headers["cookie"]
    assert expired.status_code == 401
    client.cookies.clear()
    assert client.post("/app/api/login", headers=ORIGIN, json=owner["credentials"]).status_code == 200
    site, = client.get("/app/api/sites").json()
    assert site["id"] == owner["site"]
    assert all(site[k] == v for k, v in owner["settings"].items())
    assert client.get(f"/app/api/sites/{other['site']}/keys").status_code == 404
    assert client.get(f"/app/sites/{other['site']}").status_code == 404
    keys = client.get(f"/app/api/sites/{owner['site']}/keys").json()
    assert keys[0]["last_heartbeat"] == owner["stamp"] and keys[1]["last_heartbeat"] is None
    assert client.get("/v1/config", headers=owner["revoked"]).status_code == 401
    assert client.get("/v1/config", headers=owner["active"]).json()["site_id"] == owner["site"]
    retry = client.post("/v1/events", headers=owner["active"], json={"events": [owner["event"]]})
    assert retry.json()["duplicates"] == 1 and retry.json()["accepted"] == 0
    fresh = {**owner["event"], "event_id": str(uuid4())}
    assert client.post("/v1/events", headers=owner["active"], json={"events": [fresh]}).json()["accepted"] == 1
    reset = {**owner["credentials"], "password": secrets.token_urlsafe(32), "recovery_code": owner["recovery"]}
    assert client.post("/app/api/recover", headers=ORIGIN, json=reset).status_code == 200
    assert client.post("/app/api/recover", headers=ORIGIN, json=reset).status_code == 401
    assert client.post("/app/api/login", headers=ORIGIN, json=owner["credentials"]).status_code == 401
    replacement = {"email": reset["email"], "password": reset["password"]}
    assert client.post("/app/api/login", headers=ORIGIN, json=replacement).status_code == 200


@pytest.mark.skipif(os.getenv("SHIELD_RECOVERY_DRILL") != "1", reason="Requires local Docker PostgreSQL image")
def test_recovered_workspace(tmp_path, monkeypatch, isolated_redis):
    image = os.environ.get("SHIELD_RECOVERY_POSTGRES", "postgres:16-alpine")
    secret = secrets.token_hex(32)
    monkeypatch.setenv("SHIELD_BETA_INVITE_SECRET", secret)
    with database(image, monkeypatch) as (source, url):
        subprocess.run([sys.executable, "-m", "alembic", "-c", "backend/alembic.ini", "upgrade", "head"],
                       env={**os.environ, "DATABASE_URL": url}, check=True, capture_output=True, timeout=60)
        owners = []
        for name in ("first", "second"):
            with TestClient(app, base_url=ORIGIN["Origin"]) as client:
                owners.append(enroll(client, name, secret))
                assert client.get("/app/api/session").status_code == 200
        result = computer.create_backup(tmp_path, run_compose=fixture_commands(source))

    isolated_redis.flushdb()  # In-memory test fixture only. No shared cache survives.
    with database(image, monkeypatch) as (target, _):
        with open(result["backup"], "rb") as archive:
            assert verify_backup.checksum(archive) == result["sha256"]
            docker("exec", "-i", target, "pg_restore", "--exit-on-error", "--single-transaction",
                   "--no-owner", "--no-privileges", "-U", "detexis", "-d", "detexis", stdin=archive)
        first, second = owners
        for owner, other in ((first, second), (second, first)):
            with TestClient(app, base_url=ORIGIN["Origin"]) as client:
                check_restored_owner(client, owner, other)
        # Exercise the redeemed-code constraint on restored PostgreSQL.
        isolated_redis.flushdb()
        with TestClient(app, base_url=ORIGIN["Origin"]) as client:
            retry = client.post("/app/api/register", headers=ORIGIN,
                                json={**first["credentials"], "invite_code": first["invitation"]})
            assert retry.status_code == 409 and "already used" in retry.text

        email = "concurrent@example.test"
        invitation = beta_invite(email, secret)

        def redeem(_):
            with TestClient(app, base_url=ORIGIN["Origin"]) as client:
                result = client.post("/app/api/register", headers=ORIGIN, json={
                    "email": email, "password": secrets.token_urlsafe(32), "invite_code": invitation,
                })
                return result.status_code, "already used" in result.text

        with ThreadPoolExecutor(max_workers=2) as pool:
            assert sorted(pool.map(redeem, range(2))) == [(201, False), (409, True)]
