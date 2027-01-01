"""Bounded production smoke test. Use a fresh synthetic workspace only."""
import json
import secrets
import statistics
import sys
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "backend"))
from app.accounts import beta_invite

URL = "https://shield-web-production-5ef01a1c.up.railway.app"


def check(ok, step):
    if not ok:
        raise RuntimeError(step)


def request(client, method, path, status=200, **kwargs):
    response = client.request(method, path, **kwargs)
    check(response.status_code == status, f"{method} {path} returned {response.status_code}")
    return response


def event(path):
    return dict(event_id=str(uuid.uuid4()), ts=datetime.now(timezone.utc).isoformat(),
                ip_hash=secrets.token_hex(32), method="GET", path=path,
                status=404 if path == "/.env" else 200, latency_ms=1.2)


def exercise(owner, sensor, domain):
    site = request(owner, "POST", "/app/api/sites", 201, json={"domain": domain}).json()
    sid = site["id"]
    endpoint = "/app/api/sites/" + sid
    request(owner, "POST", endpoint + "/scans", 403)
    sensor.headers["X-API-Key"] = site["api_key"]
    check(request(sensor, "GET", "/v1/config").json()["site_id"] == sid, "tenant")
    request(sensor, "POST", "/v1/heartbeat")
    sample = {"events": [event("/.env")]}
    start = time.perf_counter()
    for count in (1, 0):
        result = request(sensor, "POST", "/v1/events", 202, json=sample).json()
        check(result["accepted"] == count and result["duplicates"] == 1-count, "retry")
    for _ in range(30):
        items = request(owner, "GET", "/app/api/inbox").json()["incidents"]
        if items:
            break
        time.sleep(1)
    visible = time.perf_counter() - start
    check(bool(items), "incident missing")
    incident = items[0]["id"]
    alerts = request(owner, "GET", "/app/api/attention").json()["incidents"]
    check(incident in [a["id"] for a in alerts], "in-app alert")
    request(owner, "POST", f"/app/api/incidents/{incident}/status", json={"status":"resolved"})
    report = request(owner, "GET", endpoint + "/summary-download").json()
    check(report["incidents"][0]["status"] == "resolved", "export")
    request(owner, "GET", "/app/sites/" + sid)
    request(owner, "GET", "/app/sites/" + sid + "/feed")
    times = []
    for _ in range(20):
        batch = {"events": [event("/welcome") for _ in range(10)]}
        response = request(sensor, "POST", "/v1/events", 202, json=batch)
        check(response.json()["accepted"] == 10, "batch acceptance")
        times.append(response.elapsed.total_seconds()*1000)
        time.sleep(0.15)
    for _ in range(45):
        state = request(owner, "GET", endpoint + "/connection").json()
        if state["oldest_pending_at"] is None:
            break
        time.sleep(1)
    check(state["heartbeat"] == "reporting" and state["oldest_pending_at"] is None
          and state["latest_event_processing"] == "processed", "queue drain")
    return dict(utc=datetime.now(timezone.utc).isoformat(), batches=len(times), batch_size=10,
                median_ms=round(statistics.median(times), 1), p95_ms=round(sorted(times)[18], 1),
                incident_visible_including_retry_s=round(visible, 3), pending=0)


def main():
    name = "smoke-" + uuid.uuid4().hex
    email = name + "@example.test"
    password = secrets.token_urlsafe(32)
    fields = dict(email=email, password=password)
    if "--public" not in sys.argv:
        fields["invite_code"] = beta_invite(email, sys.stdin.readline().strip())
    with httpx.Client(base_url=URL, timeout=20, trust_env=False, headers={"Origin": URL}) as owner, \
            httpx.Client(base_url=URL, timeout=20, trust_env=False) as sensor:
        request(owner, "GET", "/ready")
        request(owner, "GET", "/app/api/sites", 401)
        response = request(owner, "POST", "/app/api/register", 201,
                           json=fields)
        owner.headers["X-CSRF-Token"] = response.json()["csrf_token"]
        try:
            result = exercise(owner, sensor, name + ".example.test")
        finally:
            for attempt in range(3):
                try:
                    deleted = owner.post("/app/api/account/delete",
                                         json=dict(password=password, confirmation="DELETE"))
                    if deleted.status_code == 204 or (attempt and deleted.status_code == 401):
                        break
                except httpx.TransportError:
                    pass
                time.sleep(2)
            else:
                raise RuntimeError("Check cleanup for " + email)
            request(owner, "GET", "/app/api/sites", 401)
            if "X-API-Key" in sensor.headers:
                request(sensor, "GET", "/v1/config", 401)
            print("Synthetic session and key rejected after cleanup", file=sys.stderr)
        print(json.dumps(result))


if __name__ == "__main__":
    main()
