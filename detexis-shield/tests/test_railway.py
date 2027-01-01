import importlib.util
from pathlib import Path
from unittest.mock import Mock
from threading import Event, get_ident

import pytest


spec = importlib.util.spec_from_file_location("railway_web", Path("ops/railway/web.py"))
web = importlib.util.module_from_spec(spec)
spec.loader.exec_module(web)


def test_cloud_stage_refuses_unreviewed_or_rejected_models(tmp_path, monkeypatch):
    monkeypatch.syspath_prepend("ops/railway")
    from stage import stage
    report = tmp_path / "metadata.json"
    for contents in ('{"model_kind":"logistic"}',
                     '{"model_kind":"frozen_url","dataset_sha256":"abc","schema_version":1,'
                     '"feature_names":[],"evaluation_status":"rejected"}'):
        report.write_text(contents)
        with pytest.raises(ValueError):
            stage(tmp_path / "out", tmp_path)
        assert not (tmp_path / "out").exists()


@pytest.fixture
def env():
    return {
        "DATABASE_URL": "postgresql+psycopg2://detexis:test@shield-db.railway.internal:5432/detexis",
        "SHIELD_BETA_INVITE_SECRET": "test" * 9,
        "SCANNER_SERVICE_URL": "http://shield-scanner.railway.internal:8001",
    }


@pytest.mark.parametrize("key,value", [
    ("PORT", "6379"), ("PORT", "0"), ("PORT", "65536"),
    ("DATABASE_URL", "sqlite:///data.db"),
    ("DATABASE_URL", "postgresql+psycopg2://a:b@external.example/detexis"),
    ("SHIELD_BETA_INVITE_SECRET", "short"),
    ("SCANNER_SERVICE_URL", "https://external.example"),
])
def test_launcher_rejects_invalid_cloud_configuration(env, key, value):
    assert web.validate(env) == "8080"
    with pytest.raises(RuntimeError):
        web.validate({**env, key: value})


def test_local_redis_stays_up_until_other_processes_exit():
    stopped = []
    children = []
    for name in ("redis", "worker", "maintenance", "api"):
        child = Mock()
        child.poll.return_value = None
        child.terminate.side_effect = lambda n=name: stopped.append("stop " + n)
        child.wait.side_effect = lambda timeout, n=name: stopped.append("exit " + n)
        children.append(child)
    web.shutdown(children)
    assert stopped[-2:] == ["stop redis", "exit redis"]
    assert len(stopped) == 8


def test_shared_process_waits_for_maintenance_and_signals_shutdown():
    ready = Event()
    closed = Event()
    api_thread = get_ident()
    server = Mock(should_exit=False)

    def maintenance(stop):
        assert get_ident() != api_thread
        ready.set()
        if stop.wait(5):
            closed.set()

    def serve():
        assert ready.is_set()
        assert get_ident() == api_thread

    server.run.side_effect = serve
    web.run_with_maintenance(server, maintenance, ready.is_set, timeout=2)
    server.run.assert_called_once()
    assert closed.is_set()


def test_stalled_maintenance_prevents_public_startup():
    server = Mock(should_exit=False)
    with pytest.raises(RuntimeError, match="Maintenance startup failed"):
        web.run_with_maintenance(server, lambda stop: stop.wait(3), lambda: False, timeout=0)
    server.run.assert_not_called()


def test_background_exit_stops_api():
    running = Event()
    ready = Event()
    server = Mock(should_exit=False)

    def maintenance(stop):
        ready.set()
        running.wait(5)

    def serve():
        running.set()
        for _ in range(200):
            if server.should_exit:
                return
            web.time.sleep(.01)
        pytest.fail("API did not stop after maintenance exited")

    server.run.side_effect = serve
    with pytest.raises(RuntimeError, match="Maintenance stopped"):
        web.run_with_maintenance(server, maintenance, ready.is_set, timeout=2)


def test_explicit_public_railway_build(env, tmp_path, monkeypatch):
    monkeypatch.syspath_prepend("ops/railway")
    from stage import stage
    env.pop("SHIELD_BETA_INVITE_SECRET")
    assert web.validate(dict(env, SHIELD_REGISTRATION="public")) == "8080"
    with pytest.raises(RuntimeError):
        web.validate(dict(env, SHIELD_REGISTRATION="typo"))
    stage(tmp_path/"public", public=True)
    assert "ENV SHIELD_REGISTRATION=public" in (tmp_path/"public"/"Dockerfile").read_text()
