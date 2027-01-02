import hashlib
import importlib.util
from pathlib import Path
import sys
from types import SimpleNamespace

import pytest


spec = importlib.util.spec_from_file_location("verify_backup_tool", Path("tools/verify_backup.py"))
tool = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tool)


def test_checksum_mismatch_refuses_the_archive_before_docker(monkeypatch, tmp_path):
    source = tmp_path / "backup.dump"
    source.write_bytes(b"PGDMPtest archive")
    monkeypatch.setattr(tool, "docker", lambda *args, **kwargs: pytest.fail("Docker should not run"))
    with pytest.raises(ValueError, match="differs from the recorded backup checksum"):
        tool.verify_backup(source, "0" * 64)


@pytest.mark.parametrize(("checksum", "supplied", "message"), [
    (b"wrong format", None, "must contain a 64-character"),
    (b"1" * 64 + b"\r\nextra data", None, "must contain a 64-character"),
    (b"1" * 64 + b"\n", "0" * 64, "differs from the supplied SHA-256"),
    (b"1" * 64 + b"\r\n", None, "differs from the recorded backup checksum"),
])
def test_adjacent_checksum_refuses_invalid_transfer_before_docker(monkeypatch, tmp_path, checksum, supplied, message):
    source = tmp_path / "backup.dump"
    source.write_bytes(b"PGDMPtest archive")
    (tmp_path / "backup.dump.sha256").write_bytes(checksum)
    monkeypatch.setattr(tool, "docker", lambda *args, **kwargs: pytest.fail("Docker should not run"))
    with pytest.raises(ValueError, match=message):
        tool.verify_backup(source, supplied)


@pytest.mark.parametrize("browser_sessions", [0, 2])
def test_valid_sidecar_is_used_for_restore(monkeypatch, tmp_path, browser_sessions):
    source = tmp_path / "backup.dump"
    source.write_bytes(b"PGDMPtest archive")
    digest = hashlib.sha256(source.read_bytes()).hexdigest()
    (tmp_path / "backup.dump.sha256").write_text(digest + "\n", encoding="ascii")

    def docker(*args, **kwargs):
        if args[0] == "run":
            return 0, "b" * 64
        if "psql" in args:
            return 0, tool.json.dumps({"revision": "0011",
                                       "tables": sorted(tool.REQUIRED_TABLES | {"incident_actions", "sensor_health_alerts"}),
                                       "indexes": ["ix_events_site_connection", "ix_events_unprocessed",
                                                   "uq_sensor_health_open_site", "ix_incidents_workspace_attention"],
                                       "invalid_constraints": 0, "invalid_indexes": 0,
                                       "browser_sessions": browser_sessions})
        return 0, ""

    monkeypatch.setattr(tool, "docker", docker)
    result = tool.verify_backup(source)
    assert result["restored"] and result["compared_with_recorded_sha256"]
    assert result["sha256"] == digest
    assert result["browser_sessions_restored"] == browser_sessions


def test_schema_requires_objects_from_the_archive_revision():
    schema = {"revision":"0004", "tables":list(tool.REQUIRED_TABLES), "indexes":[],
              "invalid_constraints":0, "invalid_indexes":0}
    tool.check_schema(schema, "0004")
    with pytest.raises(RuntimeError, match="expected 0012"):
        tool.check_schema(schema, "0012")

    schema["revision"] = "0012"
    with pytest.raises(RuntimeError, match="incident_actions.*ix_events_site_unprocessed.*sensor_health_alerts"):
        tool.check_schema(schema, "0012")
    schema["tables"].extend(["incident_actions", "sensor_health_alerts"])
    schema["indexes"] = ["ix_events_site_connection", "ix_events_unprocessed", "uq_sensor_health_open_site",
                         "ix_incidents_workspace_attention", "ix_events_site_unprocessed"]
    tool.check_schema(schema, "0012")
    schema["revision"] = "0013"
    with pytest.raises(RuntimeError, match="ix_redeemed_invites_expires_at.*redeemed_invites"):
        tool.check_schema(schema, "0013")
    schema["tables"].append("redeemed_invites")
    schema["indexes"].append("ix_redeemed_invites_expires_at")
    tool.check_schema(schema, "0013")
    with pytest.raises(RuntimeError, match="api_keys.last_heartbeat"):
        tool.check_schema({**schema, "revision": "0014"}, "0014")
    tool.check_schema({**schema, "revision": "0014", "key_heartbeat": True}, "0014")
    schema["invalid_indexes"] = 1
    with pytest.raises(RuntimeError, match="invalid indexes"):
        tool.check_schema(schema, "0013")


def test_restore_rejects_a_different_source_fingerprint(monkeypatch, tmp_path):
    archive = tmp_path / "backup.dump"
    archive.write_bytes(b"PGDMPtest archive")
    expected = {"events": {"rows": 1, "sha256": "a" * 64}}
    actual = {"events": {"rows": 1, "sha256": "b" * 64}}
    schema = {"revision": "0004", "tables": sorted(tool.REQUIRED_TABLES), "indexes": [],
              "browser_sessions": 0, "invalid_constraints": 0, "invalid_indexes": 0}
    stopped = []

    def docker(*args, **kwargs):
        if args[0] == "run":
            return 0, "b" * 64
        if "psql" in args:
            return 0, tool.json.dumps(schema)
        if args[0] == "stop":
            stopped.append(args[-1])
        return 0, ""

    monkeypatch.setattr(tool, "docker", docker)
    monkeypatch.setitem(sys.modules, "rehearse_fixture_restore",
                        SimpleNamespace(fingerprint=lambda *_: actual))
    with pytest.raises(RuntimeError, match="differ from the trusted source"):
        tool.verify_backup(archive, expected_fingerprint=expected)
    assert stopped == ["b" * 64]


def test_restore_failure_stops_only_the_temporary_database(monkeypatch, tmp_path):
    payload = b"PGDMPtest archive"
    source = tmp_path / "backup.dump"
    source.write_bytes(payload)
    container = "b" * 64
    calls = []

    def docker(*args, **kwargs):
        calls.append(args)
        if args[0] == "run":
            assert "--rm" in args and "-p" not in args and "-v" not in args
            assert args[args.index("--network") + 1] == "none"
            return 0, container
        if "pg_restore" in args:
            assert "--single-transaction" in args and "--exit-on-error" in args
            assert kwargs["archive"].read() == payload
            raise RuntimeError("Synthetic restore failure")
        return 0, ""

    monkeypatch.setattr(tool, "docker", docker)
    with pytest.raises(RuntimeError, match="Synthetic restore failure"):
        tool.verify_backup(source, hashlib.sha256(payload).hexdigest())
    assert calls[-1] == ("stop", "-t", "10", container)
    assert source.read_bytes() == payload
