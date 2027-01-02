"""Manage the separate computer-hosted instance. Requires Python and Docker Compose.

No cloud account, public port, tunnel, OS startup setting or paid resource is created.
"""
import argparse
import hashlib
from http.client import HTTPSConnection, HTTPException
import json
import os
from pathlib import Path
import secrets
import re
import ssl
import subprocess
from tempfile import TemporaryDirectory
from datetime import datetime, timezone
from uuid import uuid4
from urllib.request import urlopen

ROOT = Path(__file__).resolve().parents[1]
PROJECT = "detexis-shield-computer"
ENV = ROOT / ".computer.env"
HEALTHCHECK_SERVICES = {"db", "redis", "api", "worker", "maintenance", "clamav"}
SCANNER_READINESS = """
import json
from urllib.request import ProxyHandler, build_opener
with build_opener(ProxyHandler({})).open("http://scanner:8001/openapi.json", timeout=5) as response:
    paths = json.load(response)["paths"]
    if not {"/scan", "/verify"} <= paths.keys():
        raise RuntimeError("Scanner routes unavailable")
"""


def command(*args, capture=False, input_text=None):
    environment = dict(os.environ)
    # Compose must use this instance's saved credentials, not another shell's.
    environment.pop("POSTGRES_PASSWORD", None)
    environment.pop("POSTGRES_SHARED_BUFFERS", None)
    streams = {"capture_output": capture}
    if input_text is not None:
        streams = {"input": input_text, "stdout": subprocess.PIPE, "encoding": "utf-8"}
    result = subprocess.run(["docker", *args], cwd=ROOT, text=True, env=environment, **streams)
    if result.returncode:
        raise RuntimeError("Docker command failed; check Docker Desktop and the displayed service logs")
    return result.stdout


def prepare_env(path, existing_volume):
    if path.exists():
        passwords = [line.partition("=")[2] for line in path.read_text().splitlines()
                     if line.startswith("POSTGRES_PASSWORD=")]
        if len(passwords) != 1 or not re.fullmatch(r"[0-9a-fA-F]{64}", passwords[0]):
            raise RuntimeError("Invalid .computer.env: restore its original 64-character hexadecimal database password. Do not change a live database password by editing this file.")
        return
    if existing_volume:
        raise RuntimeError("Database volume already exists but .computer.env is missing. Restore that private file; do not generate a replacement password.")
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
        handle.write("POSTGRES_PASSWORD=" + secrets.token_hex(32) + "\nPOSTGRES_SHARED_BUFFERS=512MB\n")


def compose(*args, capture=False, **streams):
    return command("compose", "-p", PROJECT, "--env-file", str(ENV),
                   "-f", "docker-compose.yml", "-f", "docker-compose.computer.yml",
                   "-f", "docker-compose.malware.yml",
                   "-f", "docker-compose.local-tls.yml",
                   *args, capture=capture, **streams)


def check_api_ready():
    if not compose("port", "api", "8000", capture=True).strip():
        raise RuntimeError("API has no host port mapping. Check port 8000 conflicts before recreating only the API container.")
    with urlopen("http://127.0.0.1:8000/ready", timeout=5) as response:
        if json.load(response) != {"ok": True}:
            raise RuntimeError("Unexpected API readiness response")


def check_local_https_ready(ca_file=None):
    context = ssl.create_default_context(cafile=ca_file)
    connection = HTTPSConnection("localhost", 8443, timeout=5, context=context)
    try:
        connection.request("GET", "/ready")
        response = connection.getresponse()
        if response.status != 200 or json.loads(response.read(1024)) != {"ok": True}:
            raise RuntimeError("Unexpected HTTPS readiness response at https://localhost:8443/ready")
    except ssl.SSLCertVerificationError as error:
        raise RuntimeError("Local HTTPS certificate verification failed. Check the reviewed Shield root certificate in LOCAL-HTTPS.md.") from error
    except (OSError, HTTPException, ValueError) as error:
        raise RuntimeError("Could not confirm HTTPS readiness at https://localhost:8443/ready") from error
    finally:
        connection.close()


def instance_services(local_https, malware):
    profiles = []
    required = ["db", "redis", "api", "worker", "maintenance", "scanner"]
    if local_https:
        profiles.extend(("--profile", "localtls"))
        required.append("localproxy")
    if malware:
        profiles.extend(("--profile", "malware"))
        required.append("clamav")
    return profiles, required


def verify_running(profiles, required, local_https=False, ca_file=None):
    try:
        model = json.loads(compose("config", "--no-interpolate", "--no-env-resolution", "--format", "json", capture=True))
        worker_replicas = max(1, int(model["services"]["worker"].get("deploy", {}).get("replicas", 1)))
        raw = compose(*profiles, "ps", "--all", "--format", "json", capture=True).strip()
        rows = json.loads(raw) if raw.startswith("[") else [json.loads(line) for line in raw.splitlines()]
    except (ValueError, KeyError, TypeError) as error:
        raise RuntimeError("Could not read Shield service health from Docker Compose") from error

    problems = []
    for name in required:
        healthy = sum(row.get("Service") == name and row.get("State") == "running"
                      and (name not in HEALTHCHECK_SERVICES or row.get("Health") == "healthy")
                      for row in rows)
        expected = worker_replicas if name == "worker" else 1
        if healthy < expected:
            problems.append(f"{name} ({healthy}/{expected} ready)")
    if problems:
        raise RuntimeError("Shield services needing attention include " + ", ".join(problems))

    check_api_ready()
    try:
        compose("exec", "-T", "api", "python", "-c", SCANNER_READINESS, capture=True)
    except RuntimeError as error:
        raise RuntimeError("The domain scanner did not respond on the internal network. Check the scanner logs.") from error
    if local_https:
        check_local_https_ready(ca_file)
    return worker_replicas


def resume_existing(local_https=False, malware=False, ca_file=None):
    """Start the last deployed containers without rebuilding or recreating them."""
    prepare_env(ENV, existing_volume=True)
    profiles, required = instance_services(local_https, malware)
    existing = set(compose(*profiles, "ps", "--all", "--services", capture=True).splitlines())
    missing = [service for service in required if service not in existing]
    if missing:
        raise RuntimeError("Cannot resume because containers are missing for " + ", ".join(missing)
                           + ". Use the original release configuration to recreate them.")
    compose(*profiles, "start", "--wait", "--wait-timeout", "240", *required)
    worker_replicas = verify_running(profiles, required, local_https, ca_file)
    print(f"Existing Shield containers resumed. API and scanner reachable, {worker_replicas} required workers healthy.")
    if local_https:
        print("Local workspace: https://localhost:8443/app")


def rebuild_application(profiles, local_https):
    """Update checkout-built services while keeping installed infrastructure."""
    application = ("api", "scanner", "worker", "maintenance")
    existing = set(compose(*profiles, "ps", "--all", "--services", capture=True).splitlines())
    compose(*profiles, "build", *application)

    # Start installed datastores directly so Compose never reconciles them
    # against the default image tags. Create a missing service as on first setup.
    datastores = ("db", "redis")
    retained = [name for name in datastores if name in existing]
    missing = [name for name in datastores if name not in existing]
    create = ("up", "-d", "--no-build", "--no-deps", "--no-recreate", "--wait")
    if retained:
        compose(*profiles, "start", "--wait", *retained)
    if missing:
        compose(*profiles, *create, *missing)

    # Wait for the API's migrations before starting queue consumers. Explicit
    # targets and --no-deps keep the already-running datastore images in place.
    replace = ("up", "-d", "--no-build", "--pull", "never", "--no-deps", "--wait")
    compose(*profiles, *replace, "api", "scanner")
    compose(*profiles, *replace, "worker", "maintenance")

    if local_https:
        if "localproxy" in existing:
            compose(*profiles, "start", "localproxy")
        else:
            compose(*profiles, *create, "localproxy")


def create_backup(folder, *, run_compose=None):
    run = run_compose or compose
    folder = folder.resolve()
    folder.mkdir(parents=True, exist_ok=True)
    name = 'shield-' + datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ') + '-' + uuid4().hex + '.dump'
    destination = folder / name
    checksum_file = destination.with_name(name + '.sha256')
    temporary = '/tmp/' + name
    run('exec', '-T', 'db', 'pg_dump', '-U', 'detexis', '-d', 'detexis', '-Fc',
        '--exclude-table-data=public.browser_sessions', '-f', temporary)
    checksum = run('exec', '-T', 'db', 'sha256sum', temporary, capture=True).partition(' ')[0]
    if not re.fullmatch(r'[0-9a-f]{64}', checksum):
        raise RuntimeError('Could not read the source dump checksum. Container dump retained at ' + temporary)
    with TemporaryDirectory(dir=folder, prefix='.shield-backup-') as staging:
        partial = Path(staging) / 'archive.partial'
        run('cp', 'db:' + temporary, str(partial))
        if not partial.is_file() or partial.stat().st_size == 0:
            raise RuntimeError('Backup copy is missing or empty. Container dump retained at ' + temporary)
        digest = hashlib.sha256()
        with partial.open('rb') as stream:
            for chunk in iter(lambda: stream.read(1024 * 1024), b''):
                digest.update(chunk)
        if digest.hexdigest() != checksum:
            raise RuntimeError('Backup copy checksum mismatch. Container dump retained at ' + temporary)
        staged_checksum = Path(staging) / 'archive.sha256'
        staged_checksum.write_text(checksum + '\n', encoding='ascii')
        partial.replace(destination)
        staged_checksum.replace(checksum_file)
    run('exec', '-T', 'db', 'rm', temporary)
    return {'backup': str(destination), 'bytes': destination.stat().st_size, 'sha256': checksum,
            'checksum_file': str(checksum_file),
            'note': 'Local copy only. Keep private; copy off this computer and rehearse restoration.'}


def queue_status(*, run_compose=None):
    run = run_compose or compose
    # Read the database and Redis directly, even when the API or workers are down.
    pending = run(
        "exec", "-T", "-e", "PGOPTIONS=-c statement_timeout=5000", "db",
        "psql", "-X", "-qAt", "-v", "ON_ERROR_STOP=1", "-U", "detexis", "-d", "detexis",
        "-c", """SELECT json_build_object(
            'pending_events', count(*),
            'oldest_pending_seconds', floor(extract(epoch FROM now() - min(received_at))),
            'postgres_database_bytes', pg_database_size(current_database()),
            'postgres_events_table_and_indexes_bytes', pg_total_relation_size('public.events')
        ) FROM events WHERE processed_at IS NULL""",
        capture=True,
    )
    try:
        disk = run("exec", "-T", "db", "sh", "-c", 'df -kP "$PGDATA"', capture=True).splitlines()
    except RuntimeError:
        disk = []
    # POSIX df reports 1024-byte blocks with -k. The mount point may contain spaces.
    available = re.fullmatch(r".+?\s+\d+\s+\d+\s+(\d+)\s+\d+%\s+.+", disk[-1]) if len(disk) >= 2 else None
    waiting, started, failed = json.loads(run(
        "exec", "-T", "redis", "redis-cli", "-e", "--json", "EVAL_RO",
        "return {redis.call('LLEN', KEYS[1]), redis.call('ZCARD', KEYS[2]), redis.call('ZCARD', KEYS[3])}",
        "3", "rq:queue:shield", "rq:wip:shield", "rq:failed:shield", capture=True,
    ))
    return {
        **json.loads(pending),
        "postgres_container_filesystem_available_bytes": int(available[1]) * 1024 if available else None,
        "waiting_jobs": waiting,
        "started_registry_entries": started,
        "failed_registry_entries": failed,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["start", "resume", "verify", "status", "queue-status",
                                           "logs", "stop", "backup", "malware-start", "malware-stop"])
    parser.add_argument("--backup-dir", type=Path)
    parser.add_argument("--local-https", action="store_true", help="Include the optional loopback HTTPS proxy")
    parser.add_argument("--with-malware", action="store_true", help="Include the existing optional ClamAV container")
    parser.add_argument("--ca-file", type=Path, help="Reviewed PEM root certificate for the local HTTPS check (default: system trust)")
    parser.add_argument("--rebuild", action="store_true", help="Rebuild checkout services and keep installed infrastructure")
    args = parser.parse_args()
    if args.local_https and args.action not in {"start", "resume", "verify"}:
        parser.error("--local-https applies only to start, resume, or verify")
    if args.with_malware and args.action not in {"resume", "verify"}:
        parser.error("--with-malware applies only to resume or verify")
    if args.ca_file and (args.action not in {"resume", "verify"} or not args.local_https):
        parser.error("--ca-file requires resume or verify with --local-https")
    if args.rebuild and args.action != "start":
        parser.error("--rebuild only applies to start")
    command("info", "--format", "{{.ServerVersion}}", capture=True)
    if args.action == "start":
        volumes = command("volume", "ls", "--format", "{{.Name}}", capture=True).splitlines()
        existing_volume = PROJECT + "_pgdata" in volumes
        containers = command("ps", "--all", "--quiet", "--filter",
                             "label=com.docker.compose.project=" + PROJECT, capture=True).splitlines()
        if not args.rebuild and (existing_volume or containers):
            raise RuntimeError("An existing Shield deployment was found. Use resume to keep its deployed images and "
                               "settings, or start --rebuild to intentionally build from the checkout.")
        prepare_env(ENV, existing_volume)
        profiles = ["--profile", "localtls"] if args.local_https else []
        if containers:
            rebuild_application(profiles, args.local_https)
        else:
            compose(*profiles, "up", "--build", "-d", "--wait")
        check_api_ready()
        print("Computer instance started. API: http://127.0.0.1:8000/ready")
        print("Account UI requires HTTPS; see COMPUTER-HOSTING.md. Keep .computer.env private and back it up.")
        if args.local_https:
            print("Local proxy requested: https://localhost:8443/app. Verify certificate trust using LOCAL-HTTPS.md before entering credentials.")
    elif not ENV.exists():
        raise RuntimeError("Start the computer instance first, or restore its .computer.env")
    elif args.action == "resume":
        resume_existing(local_https=args.local_https, malware=args.with_malware, ca_file=args.ca_file)
    elif args.action == "verify":
        profiles, required = instance_services(args.local_https, args.with_malware)
        worker_replicas = verify_running(profiles, required, args.local_https, args.ca_file)
        print(f"Shield is ready. API and scanner reachable, {worker_replicas} required workers healthy.")
    elif args.action == "status":
        compose("--profile", "malware", "--profile", "localtls", "ps", "--all")
    elif args.action == "queue-status":
        print(json.dumps(queue_status(), indent=2))
    elif args.action == "logs":
        compose("--profile", "localtls", "logs", "--tail", "100", "api", "worker", "maintenance", "scanner", "localproxy")
    elif args.action == "stop":
        compose("--profile", "malware", "--profile", "localtls", "stop")  # Preserve containers, credentials and volumes.
    elif args.action == "malware-start":
        compose("--profile", "malware", "up", "-d", "--no-recreate", "--wait", "--wait-timeout", "240", "clamav")
    elif args.action == "malware-stop":
        compose("--profile", "malware", "stop", "clamav")
    elif args.action == "backup":
        if args.backup_dir is None:
            parser.error("backup requires --backup-dir pointing to a private directory")
        print(json.dumps(create_backup(args.backup_dir)))


if __name__ == "__main__":
    try:
        main()
    except (RuntimeError, OSError) as error:
        raise SystemExit(str(error))
