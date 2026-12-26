"""Check the invite-only beta or take and rehearse a private PostgreSQL backup."""
import argparse
from datetime import datetime, timedelta, timezone
import hashlib
from http.client import HTTPException, HTTPSConnection
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import time

import computer
import verify_backup

PROJECT = "detexis-shield-beta"
ROOT = computer.ROOT
DEFAULT_DIR = Path.home() / ".detexis-shield" / "beta-backups"
MIB = 1024 ** 2
SERVICES = {"api", "worker", "maintenance", "scanner", "db", "redis"}
ARCHIVE = re.compile(r"shield-(\d{8}T\d{6}Z)-[0-9a-f]{32}\.dump")
SOURCE_SQL = """SELECT system_identifier, version_num FROM pg_control_system()
                CROSS JOIN public.alembic_version"""
# Only fixed commands and aggregate results cross the operator boundary.
API_CHECK = computer.SCANNER_READINESS + """
import os
if len(os.getenv('SHIELD_BETA_INVITE_SECRET', '')) < 32:
    raise RuntimeError('Invitation secret missing')
from app import malware
print(json.dumps([int(os.environ["SHIELD_DAILY_EVENTS"]), int(os.environ["SHIELD_DATABASE_PAUSE_MIB"]),
                  malware.status()["file_scan"]]))
"""


ML_CHECK = """
import json, os
from app import advisory
from app.ml_runtime import classify
from detexis_shield.features import extract_features

path = '/welcome'
result = advisory.predict(path, '') if advisory.enabled() else None
advice = ('ready' if result else 'unavailable') if advisory.enabled() else 'off'
alerts = 'off'
if os.getenv('SHIELD_MODEL_DIR'):
    scored = classify(extract_features(path, ''), path_value=path, query='')
    alerts = 'ready' if scored is not None else 'unavailable'
print(json.dumps([advice, alerts]))
"""


def docker(*args):
    environment = {k: v for k, v in os.environ.items()
                   if not k.upper().startswith(("COMPOSE_", "SHIELD_", "POSTGRES_"))}
    result = subprocess.run(["docker", *args], cwd=ROOT, env=environment,
                            capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=600)
    if result.returncode:
        # stderr can include service settings, request contents or SQL row values.
        raise RuntimeError("Beta Docker operation failed. Check Docker, the beta project and .beta.env.")
    return result.stdout.strip()


def compose(*args, capture=True):
    return docker("compose", "-p", PROJECT, "--env-file", ".beta.env",
                  "-f", "docker-compose.yml", "-f", "docker-compose.beta.yml", *args)


def database_identity():
    container = compose("ps", "-q", "db")
    if not re.fullmatch("[0-9a-f]{64}", container):
        raise RuntimeError("Expected one running beta database.")
    image = docker("inspect", "--format", "{{.Image}}", container)
    source = compose("exec", "-T", "db", "psql", "-XqAt", "-v", "ON_ERROR_STOP=1",
                     "-U", "detexis", "-d", "detexis", "-c", SOURCE_SQL)
    if not re.fullmatch(r"\d+\|\d{4}", source) or not re.fullmatch("sha256:[0-9a-f]{64}", image):
        raise RuntimeError("Could not identify the running beta database.")
    cluster, revision = source.split("|")
    return cluster, revision, image


def source_hash(cluster, revision):
    # Preserve the fingerprint format used by existing restore receipts.
    return hashlib.sha256(f"{cluster}|{revision}".encode("ascii")).hexdigest()


def database():
    cluster, revision, image = database_identity()
    return source_hash(cluster, revision), revision, image


def check_backup_space(folder):
    size = int(compose("exec", "-T", "db", "psql", "-XqAt", "-U", "detexis", "-d", "detexis",
                       "-c", "SELECT pg_database_size(current_database())"))
    # Allow for the dump, isolated restore and working space on shared drives.
    required = 2048 * MIB + 3 * size
    if size <= 0 or min(shutil.disk_usage(p).free for p in (ROOT, folder)) < required:
        raise RuntimeError("Insufficient host space for a backup and restore.")
    # Docker Desktop has a separate capacity limit even when Windows has space.
    for path in ("/tmp", "/var/lib/postgresql/data"):
        rows = compose("exec", "-T", "db", "df", "-Pk", path).splitlines()
        fields = rows[1].split() if len(rows) == 2 else []
        if len(fields) < 6 or not fields[3].isdecimal():
            raise RuntimeError(f"Could not verify Docker space for {path}.")
        if int(fields[3]) * 1024 < required:
            raise RuntimeError(f"Insufficient Docker space for {path} during backup and restore.")


def backup(folder, *, scheduled=False):
    folder = folder.resolve()
    if folder.is_relative_to(ROOT.parent):
        raise RuntimeError("Choose a private backup directory outside the repository.")
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    check_backup_space(folder)
    return _create_verified_backup(folder, scheduled=scheduled)


def _create_verified_backup(folder, *, scheduled):
    source, revision, image = database()
    result = computer.create_backup(folder, run_compose=compose)
    path = Path(result["backup"])
    proof = verify_backup.verify_backup(path, result["sha256"], expected_revision=revision,
                                        postgres_image=image)
    if (not proof["restored"] or not proof["compared_with_recorded_sha256"]
            or proof["browser_sessions_restored"] or database()[0] != source):
        raise RuntimeError("Restore check failed or the beta database changed. No receipt written.")
    receipt = {"project": PROJECT, "source": source, "migration": revision, "sha256": proof["sha256"]}
    if scheduled:
        receipt["scheduled_archive"] = path.name
    with path.with_suffix(".verified.json").open("x", encoding="ascii") as out:
        json.dump(receipt, out)
    return {**result, "restored": True, "migration": revision, "browser_sessions_restored": 0}


def verified_age(path, source, now, *, history=None):
    # Derive the snapshot age from the dump name, never from the last copy time.
    match = ARCHIVE.fullmatch(path.name)
    if not match:
        raise RuntimeError("Unrecognized beta archive name. Check the backup directory.")
    try:
        created = datetime.strptime(match[1], "%Y%m%dT%H%M%SZ").replace(tzinfo=timezone.utc)
        receipt = json.loads(path.with_suffix(".verified.json").read_text(encoding="ascii"))
        checksum = path.with_suffix(".dump.sha256").read_text(encoding="ascii").strip()
        if (not isinstance(receipt, dict) or receipt.get("project") != PROJECT
                or receipt.get("sha256") != checksum):
            raise ValueError
        if history is not None:
            # Only the scheduler may recognize an earlier revision, and only
            # when the recorded fingerprint matches this cluster at that revision.
            cluster, current = history
            revision = receipt.get("migration")
            if (not isinstance(revision, str) or not re.fullmatch("[0-9]{4}", revision)
                    or not "0004" <= revision <= current):
                raise ValueError
            source = source_hash(cluster, revision)
        if receipt.get("source") != source:
            raise ValueError
        with path.open("rb") as stream:
            if verify_backup.checksum(stream) != checksum:
                raise ValueError
    except (ValueError, OSError):
        raise RuntimeError("Latest backup has no matching restore receipt or checksum. Inspect it and back up again.") from None
    return (now - created).total_seconds(), receipt


def backup_age(folder, source, now):
    candidates = sorted(folder.glob("shield-*.dump"), reverse=True)
    if not candidates:
        raise RuntimeError("No beta backup found. Run the backup command.")
    age, _ = verified_age(candidates[0], source, now)
    if age < 0 or age > 86400:
        raise RuntimeError("Latest verified backup is older than 24 hours or dated in the future.")
    return int(age)


def expire_scheduled(folder, source, now, current, *, history=None):
    """Rotate only intact scheduled sets from this cluster after a verified restore."""
    expired = 0
    cutoff = (now - timedelta(days=7)).strftime("%Y%m%dT%H%M%SZ")
    for path in folder.glob("shield-*.dump"):
        match = ARCHIVE.fullmatch(path.name)
        if path == current or not match or match[1] > cutoff:
            continue
        receipt = path.with_suffix(".verified.json")
        files = (path, path.with_suffix(".dump.sha256"), receipt)
        if any(p.is_symlink() or not p.is_file() or p.resolve().parent != folder for p in files):
            continue
        try:
            # Avoid rehashing unrelated manual archives during rotation.
            marker = json.loads(receipt.read_text(encoding="ascii"))
            if not isinstance(marker, dict) or marker.get("scheduled_archive") != path.name:
                continue
            age, checked = verified_age(path, source, now, history=history)
        except (ValueError, OSError, RuntimeError):
            continue
        if age >= 7 * 86400 and checked.get("scheduled_archive") == path.name:
            for item in files:
                item.unlink()
            expired += 1
    return expired


def scheduled_backup(folder):
    folder = folder.resolve()
    if folder.is_relative_to(ROOT.parent):
        raise RuntimeError("Choose a private backup directory outside the repository.")
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    cluster, revision, _ = database_identity()
    history = (cluster, revision)
    source = source_hash(cluster, revision)
    latest = max(folder.glob("shield-*.dump"), default=None)
    now = datetime.now(timezone.utc)
    if latest:
        age, previous = verified_age(latest, source, now, history=history)
        if age < 0:
            raise RuntimeError("Check the computer clock and latest archive date.")
        if previous["migration"] == revision and age < 18 * 3600:
            return {"created": False, "verified_backup_age_seconds": int(age),
                    "expired": expire_scheduled(folder, source, now, latest, history=history)}
    result = backup(folder, scheduled=True)
    current = Path(result["backup"])
    now = datetime.now(timezone.utc)
    age, receipt = verified_age(current, source, now)
    if (not 0 <= age < 3600 or receipt.get("migration") != revision
            or receipt.get("scheduled_archive") != current.name):
        raise RuntimeError("New verified snapshot could not be confirmed. Rotation skipped.")
    return {"created": True, "restored": True, "bytes": result["bytes"],
            "expired": expire_scheduled(folder, source, now, current, history=history)}


def service_problems(rows):
    problems = []
    for service in sorted(SERVICES):
        instances = [row for row in rows if row["Service"] == service]
        if len(instances) != 1 or instances[0]["State"] != "running" or (
                service != "scanner" and instances[0]["Health"] != "healthy"):
            problems.append(f"Inspect the beta {service} service.")
    ports = [(row["Service"], p["URL"], p["PublishedPort"], p["TargetPort"], p["Protocol"])
             for row in rows for p in row.get("Publishers") or [] if p.get("PublishedPort")]
    if ports != [("api", "127.0.0.1", 18088, 8000, "tcp")]:
        problems.append("Check port mappings. Only the API should publish on 127.0.0.1:18088.")
    return problems


def entry_check(host):
    if not re.fullmatch(r"[a-z0-9-]+\.[a-z0-9-]+\.ts\.net", host):
        raise RuntimeError("Supply the beta Funnel hostname without a port or path.")
    for path in ("/ready", "/app", "/app?join=1"):
        connection = HTTPSConnection(host, 10000, timeout=10)
        try:
            connection.request("GET", path)
            response = connection.getresponse()
            body = response.read(256 * 1024)
            if response.status != 200:
                raise RuntimeError("Check the beta HTTPS endpoint and Funnel mapping.")
            if path == "/ready" and json.loads(body) != {"ok": True}:
                raise RuntimeError("Beta dependency readiness failed.")
            if path == "/app" and (b"Request an invitation" not in body or b"mailto:" not in body):
                raise RuntimeError("The public invitation request link is missing.")
            if path.endswith("join=1") and b'name="invite_code"' not in body:
                raise RuntimeError("The public join form is missing its invitation field.")
        finally:
            connection.close()


def check_models():
    # An in-memory prediction exercises the installed artifact without creating events.
    reports = {}
    for role in ("api", "worker"):
        advisory, automatic = json.loads(compose("exec", "-T", role, "python", "-c", ML_CHECK))
        reports[role] = {"advisory": advisory, "automatic": automatic}
    if reports["worker"] != reports["api"]:
        raise RuntimeError("ML configuration differs between the API and worker.")
    if any(value not in ("off", "ready") for value in reports["worker"].values()):
        raise RuntimeError("A configured classifier could not score a request.")
    return reports["worker"]


def check(folder, host):
    raw = compose("ps", "--all", "--format", "json")
    rows = json.loads(raw) if raw.startswith("[") else [json.loads(line) for line in raw.splitlines()]
    problems = service_problems(rows)
    status = {"project": PROJECT, "host_free_bytes": shutil.disk_usage(ROOT).free,
              "issues": problems, "https_checked": False}
    if problems:
        return status
    if status["host_free_bytes"] < 2048 * MIB:
        problems.append("Less than 2 GiB free on the project drive. Free space before adding sites.")
    try:
        source, status["migration"], _ = database()
        status["verified_backup_age_seconds"] = backup_age(folder, source, datetime.now(timezone.utc))
    except RuntimeError as error:
        problems.append(str(error))
    queue = computer.queue_status(run_compose=compose)
    status["queue"] = queue
    if queue["failed_registry_entries"] or (queue["oldest_pending_seconds"] or 0) >= 120:
        problems.append("Inspect failed jobs and delayed events before inviting more users.")
    if (queue["postgres_container_filesystem_available_bytes"] or 0) < 2048 * MIB:
        problems.append("Check database disk space. Less than 2 GiB free or unavailable.")
    try:
        daily, pause, scanner = json.loads(compose("exec", "-T", "api", "python", "-c", API_CHECK))
        status.update(daily_events=daily, database_pause_mib=pause, file_scan=scanner)
        if scanner not in ("ready", "not_configured") or (
            scanner == "not_configured" and any(row["Service"] == "clamav" for row in rows)
        ):
            problems.append("Check ClamAV connectivity and signature freshness before accepting uploads.")
        if daily <= 0 or pause <= 0 or queue["postgres_database_bytes"] >= pause * MIB:
            problems.append("Check the event budget and database pause threshold.")
    except RuntimeError:
        problems.append("Check scanner connectivity, invitation settings and event limits.")
    try:
        status["ml"] = check_models()
    except (ValueError, TypeError, RuntimeError):
        problems.append("Check the API and worker ML configuration and artifacts. Rules remain independent.")
    try:
        entry_check(host)
        status["https_checked"] = True
    except (HTTPException, OSError, ValueError, RuntimeError):
        problems.append("Check the Funnel hostname, trusted HTTPS, /ready and invitation pages.")
    return status


def resume(folder, host):
    """Start only the existing beta, preserving its pinned images and volumes."""
    if not re.fullmatch(r"[a-z0-9-]+\.[a-z0-9-]+\.ts\.net", host):
        raise RuntimeError("Supply the beta Funnel hostname without a port or path.")
    if shutil.disk_usage(ROOT).free < 2048 * MIB:
        raise RuntimeError("Free at least 2 GiB on the project drive before restarting.")
    order = ("db", "redis", "clamav", "scanner", "api", "worker", "maintenance")
    names = [f"{PROJECT}-{service}-1" for service in order]
    # Compose ps can hide bindings on stopped containers. Inspect persistent settings.
    template = ('{{.State.Status}} {{.HostConfig.NetworkMode}} '
                '{{index .Config.Labels "com.docker.compose.project"}} '
                '{{index .Config.Labels "com.docker.compose.service"}} '
                '{{json .HostConfig.PortBindings}}')
    rows = docker("inspect", "--format", template, *names).splitlines()
    stopped = []
    for service, name, line in zip(order, names, rows, strict=True):
        state, network, project, label, ports = line.split(" ", 4)
        expected = {"8000/tcp": [{"HostIp": "127.0.0.1", "HostPort": "18088"}]} if service == "api" else {}
        if (project != PROJECT or label != service or not network.startswith(PROJECT + "_")
                or state not in ("running", "exited", "created")
                or (json.loads(ports) or {}) != expected):
            raise RuntimeError(f"Inspect the existing beta {service} configuration before restarting.")
        if state != "running":
            stopped.append(name)
    if stopped:
        docker("start", *stopped)
    deadline = time.monotonic() + 600
    while True:
        states = docker("inspect", "--format",
                        "{{.State.Status}} {{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}",
                        *names).splitlines()
        if len(states) != len(names) or any(not s.startswith("running ") for s in states):
            raise RuntimeError("A beta container stopped during startup. Inspect Docker before retrying.")
        if all(s == ("running none" if key == "scanner" else "running healthy")
               for key, s in zip(order, states)) or time.monotonic() >= deadline:
            break
        time.sleep(5)
    report = check(folder, host)
    if any(s != "running healthy" for key, s in zip(order, states) if key != "scanner"):
        report["issues"].append("Timed out waiting for beta container health checks.")
    report["started"] = stopped
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("backup", "scheduled-backup", "check", "resume"))
    parser.add_argument("--backup-dir", type=Path, default=DEFAULT_DIR)
    parser.add_argument("--host", help="Funnel hostname without port or path, required for check and resume")
    args = parser.parse_args()
    if bool(args.host) != (args.action in ("check", "resume")):
        parser.error("Use --host with check and resume only.")
    try:
        if args.action == "backup":
            report = backup(args.backup_dir)
        elif args.action == "scheduled-backup":
            report = scheduled_backup(args.backup_dir)
        else:
            action = resume if args.action == "resume" else check
            report = action(args.backup_dir, args.host)
    except (OSError, subprocess.TimeoutExpired, ValueError, TypeError, KeyError, IndexError, RuntimeError) as error:
        print(str(error) if isinstance(error, RuntimeError) else
              "Beta operation failed. Check Docker, disk access and the beta configuration.", file=sys.stderr)
        return 2
    print(json.dumps(report, indent=2))
    return int(bool(report.get("issues")))


if __name__ == "__main__":
    sys.exit(main())
