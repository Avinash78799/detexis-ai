from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
from types import SimpleNamespace

import pytest


@pytest.fixture
def ops(monkeypatch):
    monkeypatch.syspath_prepend("tools")
    import beta_ops

    monkeypatch.setattr(beta_ops.computer, "compose", lambda *a, **kw: pytest.fail("Private instance accessed"))
    monkeypatch.setattr(beta_ops.subprocess, "run", lambda *a, **kw: pytest.fail("Real Docker command"))
    monkeypatch.setattr(beta_ops, "HTTPSConnection", lambda *a, **kw: pytest.fail("Real network request"))
    return beta_ops


@pytest.mark.parametrize("scenario", ["running", "stopped", "wrong_port", "wrong_project", "low_disk", "paused"])
def test_resume_existing_beta(ops, monkeypatch, tmp_path, scenario):
    services = ("db", "redis", "clamav", "scanner", "api", "worker", "maintenance")
    started = []

    def docker(command, *args):
        if command == "start":
            started.extend(args)
            return ""
        assert command == "inspect"
        if "PortBindings" not in args[1]:
            return "\n".join("running none" if s == "scanner" else "running healthy" for s in services)
        rows = []
        for service in services:
            status = "running" if scenario == "running" or service == "db" else "exited"
            if scenario == "paused" and service == "worker":
                status = "paused"
            project = "private" if scenario == "wrong_project" else ops.PROJECT
            host = "0.0.0.0" if scenario == "wrong_port" else "127.0.0.1"
            ports = {"8000/tcp": [{"HostIp": host, "HostPort": "18088"}]} if service == "api" else {}
            rows.append(f"{status} {ops.PROJECT}_control {project} {service} {json.dumps(ports)}")
        return "\n".join(rows)

    monkeypatch.setattr(ops, "docker", docker)
    monkeypatch.setattr(ops.shutil, "disk_usage", lambda _: SimpleNamespace(
        free=0 if scenario == "low_disk" else 4096 * ops.MIB))
    monkeypatch.setattr(ops, "check", lambda folder, host: {"issues": ["stale backup"]})
    if scenario in ("running", "stopped"):
        result = ops.resume(tmp_path, "beta.example.ts.net")
        assert result["issues"] == ["stale backup"]
        assert started == ([] if scenario == "running" else [f"{ops.PROJECT}-{s}-1" for s in services[1:]])
    else:
        with pytest.raises(RuntimeError):
            ops.resume(tmp_path, "beta.example.ts.net")
        assert not started


def test_only_beta_project_and_no_inherited_overrides(ops, monkeypatch):
    def run(args, **kwargs):
        assert args == ["docker", "compose", "-p", "detexis-shield-beta", "--env-file", ".beta.env",
                        "-f", "docker-compose.yml", "-f", "docker-compose.beta.yml", "ps"]
        assert not any(name.startswith(("COMPOSE_", "POSTGRES_", "SHIELD_")) for name in kwargs["env"])
        return SimpleNamespace(returncode=1, stderr="private row", stdout="private setting")

    for name in ("COMPOSE_PROJECT_NAME", "POSTGRES_PASSWORD", "SHIELD_BETA_INVITE_SECRET"):
        monkeypatch.setenv(name, "private")
    monkeypatch.setattr(ops.subprocess, "run", run)
    with pytest.raises(RuntimeError, match="Beta Docker") as error:
        ops.compose("ps")
    assert "private" not in str(error.value)


def test_refuses_to_publish_into_checkout(ops):
    with pytest.raises(RuntimeError, match="outside"):
        ops.backup(Path.cwd() / "public")


@pytest.fixture
def snapshot(ops, monkeypatch, tmp_path):
    monkeypatch.setattr(ops, "check_backup_space", lambda folder: None)
    path = tmp_path / ("shield-20261214T120000Z-" + "a" * 32 + ".dump")
    data = b"PGDMPsynthetic"
    digest = hashlib.sha256(data).hexdigest()

    def create(folder, *, run_compose):
        assert folder == tmp_path.resolve() and run_compose is ops.compose
        path.write_bytes(data)
        path.with_suffix(".dump.sha256").write_text(digest + "\n", encoding="ascii")
        return {"backup": str(path), "sha256": digest}

    def verify(archive, checksum, *, expected_revision, postgres_image):
        assert archive == path and checksum == digest
        assert expected_revision == "0012" and postgres_image == "pinned image"
        return proof

    proof = dict(restored=True, compared_with_recorded_sha256=True, browser_sessions_restored=0, sha256=digest)
    monkeypatch.setattr(ops, "database", lambda: ("beta", "0012", "pinned image"))
    monkeypatch.setattr(ops.computer, "create_backup", create)
    monkeypatch.setattr(ops.verify_backup, "verify_backup", verify)
    return path, proof


@pytest.mark.parametrize("fault", ["sessions", "source", "sidecar", "restore"])
def test_never_certifies_bad_restore(ops, snapshot, monkeypatch, fault):
    path, proof = snapshot
    if fault == "source":
        databases = iter([ops.database(), ("other", "0012", "pinned image")])
        monkeypatch.setattr(ops, "database", lambda: next(databases))
    elif fault == "sessions":
        proof["browser_sessions_restored"] = 1
    elif fault == "sidecar":
        proof["compared_with_recorded_sha256"] = False
    else:
        proof["restored"] = False
    with pytest.raises(RuntimeError, match="No receipt"):
        ops.backup(path.parent)
    assert path.exists() and not path.with_suffix(".verified.json").exists()


@pytest.mark.parametrize("fault", ["damaged", "foreign", "checksum", "stale", "future", "missing", "newer"])
def test_only_recent_verified_backup_for_this_cluster_counts(ops, snapshot, fault):
    path, _ = snapshot
    now = datetime(2026, 12, 14, 12, 1, tzinfo=timezone.utc)
    source = "beta"
    assert ops.backup(path.parent)["restored"]
    assert ops.backup_age(path.parent, source, now) == 60
    if fault == "damaged":
        path.write_bytes(b"PGDMPdamaged")
    elif fault == "foreign":
        source = "different cluster or migration"
    elif fault == "checksum":
        path.with_suffix(".dump.sha256").write_text("0" * 64)
    elif fault == "stale":
        now += timedelta(days=1)
    elif fault == "future":
        now -= timedelta(hours=1)
    elif fault == "missing":
        path.with_suffix(".verified.json").unlink()
    else:
        path.with_name(path.name.replace("120000Z", "120030Z")).write_bytes(b"incomplete")
    with pytest.raises(RuntimeError, match="Latest"):
        ops.backup_age(path.parent, source, now)


@pytest.fixture
def services(ops):
    rows = [dict(Service=name, Health="healthy" if name != "scanner" else "", State="running",
                 Publishers=[]) for name in sorted(ops.SERVICES)]
    rows[0]["Publishers"].append(dict(URL="127.0.0.1", PublishedPort=18088, TargetPort=8000, Protocol="tcp"))
    return rows


def test_health_and_port_exposure(ops, services):
    assert not ops.service_problems(services)
    services[0]["Publishers"][0]["URL"] = "0.0.0.0"
    services[-1]["Health"] = "unhealthy"
    services[1]["Publishers"].append(dict(URL="127.0.0.1", PublishedPort=5432, TargetPort=5432, Protocol="tcp"))
    assert len(ops.service_problems(services)) == 2
    assert len(ops.service_problems([])) == 7


@pytest.mark.parametrize("healthy", [True, False])
@pytest.mark.parametrize("scanner", ["ready", "not_configured", "stale_definitions", "unavailable"])
def test_report_surfaces_operational_failures(ops, monkeypatch, services, tmp_path, healthy, scanner):
    def compose(*args):
        if args[0] == "ps":
            return "\n".join(json.dumps(row) for row in services)
        if args[-1] == ops.ML_CHECK:
            return json.dumps(["ready", "off"])
        assert args == ("exec", "-T", "api", "python", "-c", ops.API_CHECK)
        return json.dumps([5000, 512, scanner])

    def queue(*, run_compose):
        assert run_compose is compose
        return dict(failed_registry_entries=0, oldest_pending_seconds=None if healthy else 120,
                    postgres_database_bytes=(511 if healthy else 512) * ops.MIB,
                    postgres_container_filesystem_available_bytes=4096 * ops.MIB if healthy else None)

    monkeypatch.setattr(ops, "compose", compose)
    monkeypatch.setattr(ops, "entry_check", lambda host: None)
    monkeypatch.setattr(ops, "database", lambda: ("beta", "0012", "image"))
    monkeypatch.setattr(ops, "backup_age", lambda *args: 7)
    monkeypatch.setattr(ops.shutil, "disk_usage", lambda path: SimpleNamespace(free=(4096 if healthy else 1024) * ops.MIB))
    monkeypatch.setattr(ops.computer, "queue_status", queue)
    status = ops.check(tmp_path, "test.example.ts.net")
    assert status["https_checked"]
    assert status["file_scan"] == scanner
    assert status["ml"] == {"advisory": "ready", "automatic": "off"}
    assert len(status["issues"]) == (0 if healthy else 4) + int(scanner in ("stale_definitions", "unavailable"))


@pytest.mark.parametrize("api,worker", [
    (["ready", "off"], ["off", "off"]),
    (["ready", "off"], ["ready", "ready"]),
    (["unavailable", "off"], ["unavailable", "off"]),
    (["ready", "unavailable"], ["ready", "unavailable"]),
])
def test_model_check_detects_mismatches_and_failed_predictions(ops, monkeypatch, api, worker):
    def compose(*args):
        assert args == ("exec", "-T", args[2], "python", "-c", ops.ML_CHECK)
        return json.dumps({"api": api, "worker": worker}[args[2]])
    monkeypatch.setattr(ops, "compose", compose)
    with pytest.raises(RuntimeError):
        ops.check_models()


@pytest.mark.parametrize("host", ["http://a.b.ts.net", "localhost", "example.com", "a.b.ts.net/path", "a.b.ts.net:80"])
def test_rejects_wrong_endpoint_without_network(ops, host):
    with pytest.raises(RuntimeError, match="hostname"):
        ops.entry_check(host)


@pytest.mark.parametrize("bad", ["redirect", "ready", "join", "request", None])
def test_https_check_uses_direct_requests_and_fails_closed(ops, monkeypatch, bad):
    class Connection:
        def __init__(self, host, port, timeout):
            assert (host, port, timeout) == ("a.b.ts.net", 10000, 10)

        def request(self, method, path):
            assert method == "GET"
            self.path = path

        def getresponse(self):
            return self

        status = 302 if bad == "redirect" else 200

        def read(self, size):
            if self.path == "/ready":
                return b'{"ok":false}' if bad == "ready" else b'{"ok":true}'
            if self.path == "/app":
                return b"" if bad == "request" else b"Request an invitation mailto:"
            return b"" if bad == "join" else b'name="invite_code"'

        def close(self):
            pass

    monkeypatch.setattr(ops, "HTTPSConnection", Connection)
    if bad:
        with pytest.raises(RuntimeError):
            ops.entry_check("a.b.ts.net")
    else:
        ops.entry_check("a.b.ts.net")


def test_scheduled_retention_protects_manual_foreign_and_incomplete_sets(ops, tmp_path):
    now = datetime(2026, 12, 24, 12, tzinfo=timezone.utc)

    def archive(day, index, source="beta", scheduled=True):
        path = tmp_path / (f"shield-202612{day:02}T120000Z-" + f"{index:032x}" + ".dump")
        path.write_bytes(b"PGDMP-test")
        checksum = hashlib.sha256(path.read_bytes()).hexdigest()
        path.with_suffix(".dump.sha256").write_text(checksum)
        receipt = dict(project=ops.PROJECT, source=source, sha256=checksum)
        if scheduled:
            receipt["scheduled_archive"] = path.name
        path.with_suffix(".verified.json").write_text(json.dumps(receipt))
        return path

    current = archive(24, 0)
    expired = archive(17, 1)
    manual = archive(10, 2, scheduled=False)
    foreign = archive(10, 3, source="another cluster")
    damaged = archive(10, 4)
    damaged.write_bytes(b"damaged")
    incomplete = archive(10, 5)
    incomplete.with_suffix(".dump.sha256").unlink()
    fresh = archive(18, 6)
    untouched = {p: p.read_bytes() for p in tmp_path.iterdir() if not p.name.startswith(expired.stem)}
    assert ops.expire_scheduled(tmp_path.resolve(), "beta", now, current) == 1
    assert not list(tmp_path.glob(expired.stem + "*"))
    assert all(p.exists() for p in [manual, foreign, damaged, incomplete, fresh, current])
    assert untouched == {p: p.read_bytes() for p in tmp_path.iterdir()}


def disk_probe(*args, fault=None):
    if args[3] == "psql":
        return "1000000"
    assert args[3:5] == ("df", "-Pk")
    if fault == "unreadable":
        return "header\noverlay 5000000 0 unknown 0% /"
    low = {"low_tmp": "/tmp", "low_volume": "/var/lib/postgresql/data"}
    available = 2097152 if args[-1] == low.get(fault) else 4194304
    return f"header\noverlay 5000000 0 {available} 0% /"


def test_manual_backup_stops_before_dump_when_docker_is_full(ops, monkeypatch, tmp_path):
    monkeypatch.setattr(ops.shutil, "disk_usage", lambda p: SimpleNamespace(free=4096 * ops.MIB))
    monkeypatch.setattr(ops, "compose", lambda *args: disk_probe(*args, fault="low_tmp"))
    with pytest.raises(RuntimeError, match="Insufficient Docker space for /tmp"):
        ops.backup(tmp_path)
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize("case", ["fresh", "due", "clock", "low_disk", "low_tmp", "low_volume",
                                  "unreadable", "restore_failed", "new_cluster"])
def test_automatic_backup_only_rotates_after_new_receipt(ops, monkeypatch, tmp_path, case):
    now = datetime.now(timezone.utc).replace(microsecond=0)
    monkeypatch.setattr(ops, "database_identity", lambda: ("beta", "0012", "image"))
    monkeypatch.setattr(ops, "compose", lambda *args: disk_probe(*args, fault=case))
    free = (2048 if case == "low_disk" else 4096) * ops.MIB
    monkeypatch.setattr(ops.shutil, "disk_usage", lambda p: SimpleNamespace(free=free))
    calls = []
    def write(when, source):
        path = tmp_path / ("shield-" + when.strftime("%Y%m%dT%H%M%SZ") + "-" + "b"*32 + ".dump")
        path.write_bytes(b"PGDMPsynthetic")
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        path.with_suffix(".dump.sha256").write_text(digest)
        path.with_suffix(".verified.json").write_text(json.dumps(dict(
            source=ops.source_hash(source, "0012"), migration="0012",
            project=ops.PROJECT, scheduled_archive=path.name, sha256=digest)))
        return path
    previous = write(now - timedelta(hours={"fresh": 1, "clock": -1}.get(case, 180)), "beta")
    def create(folder, *, scheduled):
        assert scheduled and folder == tmp_path.resolve()
        calls.append("created")
        if case == "restore_failed":
            raise RuntimeError("failed restore")
        path = write(now, "different" if case == "new_cluster" else "beta")
        return {"backup": str(path), "bytes": 14}
    monkeypatch.setattr(ops, "_create_verified_backup", create)
    if case == "fresh":
        old = write(now - timedelta(days=8), "beta")
        result = ops.scheduled_backup(tmp_path)
        assert not result["created"] and result["expired"] == 1 and not old.exists()
    elif case == "due":
        result = ops.scheduled_backup(tmp_path)
        assert result["restored"] and result["expired"] == 1
    else:
        with pytest.raises(RuntimeError):
            ops.scheduled_backup(tmp_path)
    assert previous.exists() == (case != "due")
    assert bool(calls) == (case in ("due", "restore_failed", "new_cluster"))


@pytest.mark.parametrize("case", [
    "upgrade", "foreign", "future_schema", "bad_revision", "tampered", "broken_dump",
    "restore_failed", "disk_full", "already_upgraded",
])
def test_schedule_across_migrations(ops, monkeypatch, tmp_path, case):
    now = datetime.now(timezone.utc).replace(microsecond=0)
    monkeypatch.setattr(ops, "database_identity", lambda: ("12345", "0013", "image"))
    monkeypatch.setattr(ops, "compose", disk_probe)
    free = 0 if case == "disk_full" else 4096 * ops.MIB
    monkeypatch.setattr(ops.shutil, "disk_usage", lambda p: SimpleNamespace(free=free))

    def archive(hours, revision="0012", cluster="12345", scheduled=True, claimed=None):
        stamp = (now - timedelta(hours=hours)).strftime("%Y%m%dT%H%M%SZ")
        path = tmp_path / ("shield-" + stamp + "-" + "a"*32 + ".dump")
        path.write_bytes(b"PGDMPfixture")
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        path.with_suffix(".dump.sha256").write_text(digest)
        receipt = dict(project=ops.PROJECT, migration=claimed or revision, sha256=digest,
                       source=hashlib.sha256(f"{cluster}|{revision}".encode()).hexdigest())
        if scheduled:
            receipt["scheduled_archive"] = path.name
        path.with_suffix(".verified.json").write_text(json.dumps(receipt))
        return path

    expired = archive(169)
    archive(170, scheduled=False)
    archive(171, cluster="99999")
    archive(172, revision="0014")
    archive(173, claimed="0011")
    archive(174).write_bytes(b"corrupt")
    previous = archive(1, revision={"future_schema": "0014", "already_upgraded": "0013"}.get(case, "0012"),
                       cluster="99999" if case == "foreign" else "12345",
                       claimed={"bad_revision": ["0012"], "tampered": "0013"}.get(case))
    if case == "broken_dump":
        previous.write_bytes(b"corrupt")
    original = {p: p.read_bytes() for p in tmp_path.iterdir()}
    calls = []

    def create(folder, *, scheduled):
        assert scheduled and expired.exists()
        calls.append("backup")
        if case == "restore_failed":
            raise RuntimeError("restore failed")
        return {"backup": str(archive(0, revision="0013")), "bytes": 12}

    monkeypatch.setattr(ops, "_create_verified_backup", create)
    if case == "upgrade":
        with pytest.raises(RuntimeError, match="Latest"):
            ops.backup_age(tmp_path, ops.database()[0], now)
    if case in ("upgrade", "already_upgraded"):
        result = ops.scheduled_backup(tmp_path)
        assert result["created"] == (case == "upgrade")
        assert result["expired"] == 1
        assert not list(tmp_path.glob(expired.stem + "*"))
        assert not ops.scheduled_backup(tmp_path)["created"]
        original = {p: data for p, data in original.items() if not p.name.startswith(expired.stem)}
    else:
        with pytest.raises(RuntimeError):
            ops.scheduled_backup(tmp_path)
    assert calls == (["backup"] if case in ("upgrade", "restore_failed") else [])
    assert all(p.read_bytes() == data for p, data in original.items())
