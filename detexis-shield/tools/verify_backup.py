"""Verify a trusted Shield PostgreSQL archive in a disposable offline database."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import time
from uuid import uuid4


POSTGRES_IMAGE = "postgres:16-alpine"
REQUIRED_TABLES = {"alembic_version", "users", "browser_sessions", "sites", "api_keys", "events",
                   "incidents", "scans", "alerts", "hour_buckets"}
ADDED_TABLES = {5: {"incident_actions"}, 9: {"sensor_health_alerts"}, 13: {"redeemed_invites"}}
ADDED_INDEXES = {
    7: {"ix_events_site_connection"},
    8: {"ix_events_unprocessed"},
    9: {"uq_sensor_health_open_site"},
    11: {"ix_incidents_workspace_attention"},
    12: {"ix_events_site_unprocessed"},
    13: {"ix_redeemed_invites_expires_at"},
}
SCHEMA_CHECK = """
SELECT json_build_object(
    'revision', (SELECT version_num FROM alembic_version),
    'mailbox', EXISTS (SELECT 1 FROM information_schema.columns
        WHERE table_schema='public' AND table_name='users' AND column_name='email_verified_at'
        AND data_type='timestamp with time zone' AND is_nullable='YES'),
    'key_heartbeat', EXISTS (SELECT 1 FROM information_schema.columns
        WHERE table_schema='public' AND table_name='api_keys' AND column_name='last_heartbeat'
        AND data_type='timestamp with time zone' AND is_nullable='YES'),
    'browser_sessions', (SELECT count(*) FROM public.browser_sessions),
    'tables', (SELECT json_agg(tablename ORDER BY tablename) FROM pg_tables WHERE schemaname = 'public'),
    'indexes', (SELECT json_agg(indexname ORDER BY indexname) FROM pg_indexes WHERE schemaname = 'public'),
    'invalid_constraints', (SELECT count(*) FROM pg_constraint
        WHERE connamespace = 'public'::regnamespace AND NOT convalidated),
    'invalid_indexes', (SELECT count(*) FROM pg_index
        JOIN pg_class ON pg_class.oid = indrelid
        WHERE relnamespace = 'public'::regnamespace AND NOT indisvalid)
);
"""


def docker(*args, archive=None, timeout=60, check=True):
    result = subprocess.run(["docker", *args], stdin=archive, capture_output=True, timeout=timeout)
    if check and result.returncode:
        # PostgreSQL errors can contain row data from the archive.
        raise RuntimeError(f"Docker {args[0]} failed during backup verification (exit {result.returncode})")
    return result.returncode, result.stdout.decode("utf-8", errors="replace").strip()


def checksum(stream):
    stream.seek(0)
    digest = hashlib.sha256()
    for chunk in iter(lambda: stream.read(1024 * 1024), b""):
        digest.update(chunk)
    stream.seek(0)
    return digest.hexdigest()


def check_schema(schema, expected_revision):
    revision = schema["revision"]
    if not isinstance(revision, str) or not re.fullmatch(r"[0-9]{4}", revision) or int(revision) < 4:
        raise RuntimeError("The archive has no supported Shield migration revision")
    if expected_revision is not None and revision != expected_revision:
        raise RuntimeError(f"Archive migration is {revision}; expected {expected_revision}")

    version_number = int(revision)
    required_tables = REQUIRED_TABLES.union(*(names for version, names in ADDED_TABLES.items() if version_number >= version))
    required_indexes = set().union(*(names for version, names in ADDED_INDEXES.items() if version_number >= version))
    missing_tables = required_tables - set(schema["tables"] or ())
    missing_indexes = required_indexes - set(schema["indexes"] or ())
    if version_number >= 15 and schema.get("mailbox") is not True:
        raise RuntimeError("Archive is missing users.email_verified_at or has an incompatible column")
    if version_number >= 14 and schema.get("key_heartbeat") is not True:
        raise RuntimeError("Archive is missing api_keys.last_heartbeat or has an incompatible column")
    if missing_tables or missing_indexes:
        names = ", ".join(sorted(missing_tables | missing_indexes))
        raise RuntimeError(f"Archive migration {revision} is missing required schema objects: {names}")
    if schema["invalid_constraints"] or schema["invalid_indexes"]:
        raise RuntimeError("The restore contains unvalidated constraints or invalid indexes")


def verify_backup(path, expected_sha256=None, *, expected_revision=None, expected_fingerprint=None,
                  postgres_image=None):
    if expected_revision is not None and not re.fullmatch(r"[0-9]{4}", expected_revision):
        raise ValueError("Expected revision must be a four-digit Shield migration")
    sidecar = path.with_name(path.name + ".sha256")
    recorded = expected_sha256
    if sidecar.is_file():
        with sidecar.open("rb") as stream:
            value = stream.read(67)
        if not re.fullmatch(rb"[0-9a-fA-F]{64}(?:\r?\n)?", value):
            raise ValueError("The backup checksum file must contain a 64-character hexadecimal digest")
        recorded = value[:64].decode("ascii")
        if expected_sha256 is not None and recorded.lower() != expected_sha256.lower():
            raise ValueError("The backup checksum file differs from the supplied SHA-256")
    with path.open("rb") as archive:
        if archive.read(5) != b"PGDMP":
            raise ValueError("Use a PostgreSQL custom-format archive created by the Shield backup command")
        digest = checksum(archive)
        if recorded is not None and digest != recorded.lower():
            raise ValueError("Archive SHA-256 differs from the recorded backup checksum")

        _, container = docker(
            "run", "-d", "--rm", "--pull", "never", "--network", "none",
            "--name", "shield-backup-verify-" + uuid4().hex,
            "--label", "detexis.purpose=backup-verification",
            "-e", "POSTGRES_USER=detexis", "-e", "POSTGRES_DB=detexis",
            "-e", "POSTGRES_HOST_AUTH_METHOD=trust", postgres_image or POSTGRES_IMAGE,
        )
        if not re.fullmatch(r"[0-9a-f]{64}", container):
            raise RuntimeError("Docker did not return a disposable container ID")
        try:
            deadline = time.monotonic() + 60
            while time.monotonic() < deadline:
                code, _ = docker("exec", container, "pg_isready", "-h", "127.0.0.1",
                                 "-U", "detexis", "-d", "detexis", timeout=5, check=False)
                if code == 0:
                    break
                time.sleep(1)
            else:
                raise RuntimeError("Disposable PostgreSQL did not become ready")
            docker("exec", "-i", container, "pg_restore", "-U", "detexis", "-d", "detexis",
                   "--exit-on-error", "--single-transaction", "--no-owner", "--no-privileges",
                   archive=archive, timeout=600)
            if checksum(archive) != digest:
                raise RuntimeError("The input archive changed during the restore")
            _, output = docker("exec", container, "psql", "-XqAt", "-v", "ON_ERROR_STOP=1",
                               "-U", "detexis", "-d", "detexis", "-c", SCHEMA_CHECK)
            schema = json.loads(output)
            check_schema(schema, expected_revision)
            if expected_fingerprint is not None:
                from rehearse_fixture_restore import fingerprint

                if fingerprint(container, "detexis") != expected_fingerprint:
                    raise RuntimeError("Restored table fingerprints differ from the trusted source snapshot")
        finally:
            docker("stop", "-t", "10", container, timeout=30)

    return {"restored": True, "sha256": digest, "compared_with_recorded_sha256": recorded is not None,
            "migration": schema["revision"], "tables": len(schema["tables"]),
            "browser_sessions_restored": schema["browser_sessions"],
            "invalid_constraints": schema["invalid_constraints"], "invalid_indexes": schema["invalid_indexes"],
            "compared_with_source_fingerprint": expected_fingerprint is not None}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("--sha256", help="SHA-256 recorded when the original archive was created")
    parser.add_argument("--expect-revision", help="Require the archive to match this Shield migration")
    parser.add_argument("--expect-fingerprint", type=Path,
                        help="Trusted JSON table fingerprints recorded from the source snapshot")
    args = parser.parse_args()
    if args.sha256 is not None and not re.fullmatch(r"[0-9a-fA-F]{64}", args.sha256):
        parser.error("SHA-256 must be a 64-character hexadecimal digest")
    try:
        expected = None
        if args.expect_fingerprint is not None:
            expected = json.loads(args.expect_fingerprint.read_text(encoding="utf-8"))
            if not isinstance(expected, dict) or not expected:
                raise ValueError("Expected a non-empty table fingerprint object")
        result = verify_backup(args.archive, args.sha256, expected_revision=args.expect_revision,
                               expected_fingerprint=expected)
    except (OSError, ValueError, RuntimeError, subprocess.TimeoutExpired) as error:
        parser.exit(2, f"Backup verification failed. {error}\n")
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
