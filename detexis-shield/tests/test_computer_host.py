import importlib.util
import hashlib
import json
from pathlib import Path

import pytest

spec = importlib.util.spec_from_file_location("computer_host", Path("tools/computer.py"))
computer = importlib.util.module_from_spec(spec)
spec.loader.exec_module(computer)


@pytest.mark.parametrize('copy_result', ['complete', 'interrupted', 'corrupt', 'empty'])
def test_backup_only_publishes_a_complete_matching_archive(monkeypatch, tmp_path, copy_result):
    archive = b'synthetic archive bytes'
    checksum = hashlib.sha256(archive).hexdigest()
    previous = tmp_path / 'previous.dump'
    previous.write_bytes(b'previous backup')
    removed = []

    def compose(*args, capture=False):
        if 'pg_dump' in args:
            assert '--exclude-table-data=public.browser_sessions' in args
        elif args[0] == 'cp':
            staged = Path(args[-1])
            assert staged.suffix == '.partial'
            content = {'complete': archive, 'empty': b'', 'corrupt': bytes(len(archive)), 'interrupted': archive[:4]}
            staged.write_bytes(content[copy_result])
            assert list(tmp_path.glob('*.dump')) == [previous]
            if copy_result == 'interrupted':
                raise RuntimeError('interrupted copy')
        elif 'sha256sum' in args:
            assert capture
            return f'{checksum}  {args[-1]}\n'
        elif 'rm' in args:
            removed.append(args[-1])

    monkeypatch.setattr(computer, 'compose', compose)
    if copy_result == 'complete':
        result = computer.create_backup(tmp_path)
        assert Path(result['backup']).read_bytes() == archive
        assert result['bytes'] == len(archive) and result['sha256'] == checksum
        checksum_file = Path(result['checksum_file'])
        assert checksum_file.name == Path(result['backup']).name + '.sha256'
        assert checksum_file.read_text(encoding='ascii') == checksum + '\n'
        assert removed == ['/tmp/' + Path(result['backup']).name]
    else:
        with pytest.raises(RuntimeError, match='interrupted|mismatch|empty'):
            computer.create_backup(tmp_path)
        assert list(tmp_path.iterdir()) == [previous]
        assert not removed
    assert previous.read_bytes() == b'previous backup'


def test_new_computer_credentials_are_random_and_never_overwritten(tmp_path):
    first, second = tmp_path / "first.env", tmp_path / "second.env"
    computer.prepare_env(first, False)
    computer.prepare_env(second, False)
    original = first.read_text()
    assert original != second.read_text()
    assert len(original.splitlines()[0].split("=", 1)[1]) == 64
    computer.prepare_env(first, True)
    assert first.read_text() == original


def test_missing_credentials_for_existing_volume_require_recovery(tmp_path):
    target = tmp_path / "missing.env"
    with pytest.raises(RuntimeError, match="Restore that private file"):
        computer.prepare_env(target, True)
    assert not target.exists()


def test_empty_saved_configuration_cannot_fall_back_to_development_password(tmp_path):
    target = tmp_path / "empty.env"
    target.write_text("")
    with pytest.raises(RuntimeError, match="Invalid .computer.env"):
        computer.prepare_env(target, False)


def test_other_shell_database_password_does_not_override_saved_instance(monkeypatch):
    from types import SimpleNamespace
    observed = {}
    monkeypatch.setenv("POSTGRES_PASSWORD", "other-project")
    def run(*args, **kwargs):
        observed.update(kwargs["env"])
        return SimpleNamespace(returncode=0, stdout="ok")
    monkeypatch.setattr(computer.subprocess, "run", run)
    computer.command("info", capture=True)
    assert "POSTGRES_PASSWORD" not in observed


@pytest.mark.parametrize(("action", "expected"), [
    ("stop", ("--profile", "malware", "--profile", "localtls", "stop")),
    ("malware-start", ("--profile", "malware", "up", "-d", "--no-recreate", "--wait", "--wait-timeout", "240", "clamav")),
])
def test_operator_commands_preserve_existing_containers(monkeypatch, tmp_path, action, expected):
    calls = []
    saved = tmp_path / "saved.env"
    saved.write_text("POSTGRES_PASSWORD=" + "a"*64)
    monkeypatch.setattr(computer, "ENV", saved)
    monkeypatch.setattr(computer, "command", lambda *args, **kwargs: "")
    monkeypatch.setattr(computer, "compose", lambda *args, **kwargs: calls.append(args))
    monkeypatch.setattr("sys.argv", ["computer.py", action])
    computer.main()
    assert calls == [expected]


def test_local_https_start_is_explicit_and_never_installs_host_trust(monkeypatch, tmp_path, capsys):
    import io
    calls = []
    saved = tmp_path / "saved.env"
    computer.prepare_env(saved, False)
    original = saved.read_text()
    monkeypatch.setattr(computer, "ENV", saved)
    monkeypatch.setattr(computer, "command", lambda *args, **kwargs: "")
    def compose(*args, **kwargs):
        calls.append(args)
        return "127.0.0.1:8000" if args[0] == "port" else None
    monkeypatch.setattr(computer, "compose", compose)
    monkeypatch.setattr(computer, "urlopen", lambda *args, **kwargs: io.BytesIO(b'{"ok":true}'))
    monkeypatch.setattr("sys.argv", ["computer.py", "start", "--local-https"])
    computer.main()
    assert calls[0] == ("--profile","localtls","up","--build","-d","--wait")
    assert saved.read_text() == original
    output = capsys.readouterr().out
    assert "https://localhost:8443/app" in output and original.splitlines()[0].split("=",1)[1] not in output


@pytest.mark.parametrize("saved_resource", ["volume", "container"])
def test_start_does_not_rebuild_an_existing_release_without_the_flag(monkeypatch, tmp_path, saved_resource):
    saved = tmp_path / "saved.env"
    monkeypatch.setattr(computer, "ENV", saved)

    def command(*args, **kwargs):
        if args[0] == "volume" and saved_resource == "volume":
            return computer.PROJECT + "_pgdata\n"
        if args[0] == "ps" and saved_resource == "container":
            assert args[-1] == "label=com.docker.compose.project=" + computer.PROJECT
            return "existing-fixture-container\n"
        return ""

    monkeypatch.setattr(computer, "command", command)
    monkeypatch.setattr(computer, "compose", lambda *args, **kwargs: pytest.fail("Existing release must be preserved"))
    monkeypatch.setattr("sys.argv", ["computer.py", "start", "--local-https"])
    with pytest.raises(RuntimeError, match=r"Use resume.*start --rebuild"):
        computer.main()
    assert not saved.exists()

    computer.prepare_env(saved, False)
    original = saved.read_text()
    calls = []
    monkeypatch.setattr(computer, "compose", lambda *args, **kwargs: calls.append(("compose", *args)))
    monkeypatch.setattr(computer, "rebuild_application", lambda *args: calls.append(("rebuild", *args)))
    monkeypatch.setattr(computer, "check_api_ready", lambda: None)
    monkeypatch.setattr("sys.argv", ["computer.py", "start", "--local-https", "--rebuild"])
    computer.main()
    if saved_resource == "container":
        assert calls == [("rebuild", ["--profile", "localtls"], True)]
    else:
        assert calls == [("compose", "--profile", "localtls", "up", "--build", "-d", "--wait")]
    assert saved.read_text() == original


@pytest.mark.parametrize("proxy_installed", [True, False])
def test_application_rebuild_does_not_reconcile_installed_datastores_or_proxy(monkeypatch, proxy_installed):
    calls = []

    def compose(*args, capture=False):
        assert args[:2] == ("--profile", "localtls")
        subcommand = args[2:]
        if capture:
            assert subcommand == ("ps", "--all", "--services")
            return "db\nredis\nlocalproxy\n" if proxy_installed else "db\n"
        calls.append(subcommand)

    monkeypatch.setattr(computer, "compose", compose)
    computer.rebuild_application(["--profile", "localtls"], local_https=True)
    update = ("up", "-d", "--no-build", "--pull", "never", "--no-deps", "--wait")
    create = ("up", "-d", "--no-build", "--no-deps", "--no-recreate", "--wait")
    assert calls[0] == ("build", "api", "scanner", "worker", "maintenance")
    if proxy_installed:
        assert calls[1:] == [("start", "--wait", "db", "redis"), (*update, "api", "scanner"),
                             (*update, "worker", "maintenance"), ("start", "localproxy")]
    else:
        assert calls[1:] == [("start", "--wait", "db"), (*create, "redis"), (*update, "api", "scanner"),
                             (*update, "worker", "maintenance"), (*create, "localproxy")]


def test_compose_lifecycle_loads_the_local_proxy_definition(monkeypatch):
    calls = []
    monkeypatch.setattr(computer, "command", lambda *args, **kwargs: calls.append(args))
    computer.compose("ps")
    assert "docker-compose.local-tls.yml" in calls[0]


@pytest.mark.parametrize("disk_available", [True, False])
def test_queue_status_reports_pending_age_and_registry_counts(monkeypatch, disk_available):
    def compose(*args, capture):
        assert capture and args[:2] == ("exec", "-T")
        if "psql" in args:
            assert "WHERE processed_at IS NULL" in args[-1]
            return ('{"pending_events":240,"oldest_pending_seconds":61,'
                    '"postgres_database_bytes":8192,"postgres_events_table_and_indexes_bytes":4096}')
        if "sh" in args:
            assert args[-1] == 'df -kP "$PGDATA"'
            if not disk_available:
                raise RuntimeError("Synthetic disk probe failure")
            return ("Filesystem 1024-blocks Used Available Capacity Mounted on\n"
                    "/dev/test 800 100 700 13% /volumes/db data\n")
        assert "EVAL_RO" in args
        return "[3, 1, 2]"

    monkeypatch.setattr(computer, "compose", compose)
    assert computer.queue_status() == {
        "pending_events": 240,
        "oldest_pending_seconds": 61,
        "postgres_database_bytes": 8192,
        "postgres_events_table_and_indexes_bytes": 4096,
        "postgres_container_filesystem_available_bytes": 716800 if disk_available else None,
        "waiting_jobs": 3,
        "started_registry_entries": 1,
        "failed_registry_entries": 2,
    }


def test_local_https_flag_rejected_before_operations_for_other_actions(monkeypatch):
    monkeypatch.setattr(computer, "command", lambda *args, **kwargs: pytest.fail("No operation should run"))
    monkeypatch.setattr("sys.argv", ["computer.py", "backup", "--local-https"])
    with pytest.raises(SystemExit):
        computer.main()


def test_resume_starts_existing_release_with_requested_profiles(monkeypatch, tmp_path):
    from io import BytesIO

    calls = []
    saved = tmp_path / "saved.env"
    computer.prepare_env(saved, False)
    monkeypatch.setattr(computer, "ENV", saved)
    monkeypatch.setattr(computer, "command", lambda *args, **kwargs: "")
    services = ("db", "redis", "api", "worker", "maintenance", "scanner", "localproxy", "clamav")

    def compose(*args, **kwargs):
        calls.append(args)
        if args[0] == "config":
            return '{"services":{"worker":{"deploy":{"replicas":3}}}}'
        if "ps" in args:
            if "--services" in args:
                return "\n".join(services)
            rows = [{"Service": name, "State": "running", "Health": "healthy"} for name in (*services, "worker", "worker")]
            return "\n".join(map(json.dumps, rows))
        if args[0] == "port":
            return "127.0.0.1:8000"

    monkeypatch.setattr(computer, "compose", compose)
    monkeypatch.setattr(computer, "urlopen", lambda *args, **kwargs: BytesIO(b'{"ok":true}'))
    verified = []
    monkeypatch.setattr(computer, "check_local_https_ready", verified.append)
    monkeypatch.setattr("sys.argv", ["computer.py", "resume", "--local-https", "--with-malware"])
    computer.main()
    profiles = ("--profile", "localtls", "--profile", "malware")
    assert verified == [None]
    assert calls == [
        (*profiles, "ps", "--all", "--services"),
        (*profiles, "start", "--wait", "--wait-timeout", "240", *services),
        ("config", "--no-interpolate", "--no-env-resolution", "--format", "json"),
        (*profiles, "ps", "--all", "--format", "json"),
        ("port", "api", "8000"),
        ("exec", "-T", "api", "python", "-c", computer.SCANNER_READINESS),
    ]


def test_verify_fails_if_the_declared_worker_pool_is_incomplete(monkeypatch):
    def compose(*args, **kwargs):
        if args[0] == "config":
            return '{"services":{"worker":{"deploy":{"replicas":3}}}}'
        assert args == ("ps", "--all", "--format", "json")
        return json.dumps([{"Service":"worker", "State":"running", "Health":state}
                           for state in ("healthy", "healthy", "starting")])

    monkeypatch.setattr(computer, "compose", compose)
    monkeypatch.setattr(computer, "check_api_ready", lambda: pytest.fail("Stack incomplete"))
    with pytest.raises(RuntimeError, match=r"worker \(2/3 ready\)"):
        computer.verify_running([], ["worker"])


def test_verify_probes_the_scanner_even_if_its_container_is_running(monkeypatch):
    def compose(*args, **kwargs):
        if args[0] == "config":
            return '{"services":{"worker":{}}}'
        if args[0] == "ps":
            return '{"Service":"scanner","State":"running","Health":""}'
        assert args[:5] == ("exec", "-T", "api", "python", "-c")
        raise RuntimeError("HTTP probe failed")

    monkeypatch.setattr(computer, "compose", compose)
    monkeypatch.setattr(computer, "check_api_ready", lambda: None)
    with pytest.raises(RuntimeError, match="scanner did not respond"):
        computer.verify_running([], ["scanner"])


def test_resume_reports_missing_containers_before_starting_any(monkeypatch, tmp_path):
    saved = tmp_path / "saved.env"
    computer.prepare_env(saved, False)
    monkeypatch.setattr(computer, "ENV", saved)

    def compose(*args, **kwargs):
        assert args == ("ps", "--all", "--services")
        return "db\nredis\napi\nmaintenance\nscanner"

    monkeypatch.setattr(computer, "compose", compose)
    with pytest.raises(RuntimeError, match="containers are missing for worker"):
        computer.resume_existing()


def test_https_readiness_refuses_an_untrusted_proxy(monkeypatch):
    from unittest.mock import Mock

    connection = Mock()
    connection.request.side_effect = computer.ssl.SSLCertVerificationError("fixture untrusted")
    connect = Mock(return_value=connection)
    monkeypatch.setattr(computer, "HTTPSConnection", connect)
    with pytest.raises(RuntimeError, match="certificate verification failed"):
        computer.check_local_https_ready()
    context = connect.call_args.kwargs["context"]
    assert context.verify_mode == computer.ssl.CERT_REQUIRED and context.check_hostname
    connection.close.assert_called_once()
