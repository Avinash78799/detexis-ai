import hashlib
import importlib.util
from pathlib import Path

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
