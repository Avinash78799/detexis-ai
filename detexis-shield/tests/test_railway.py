import importlib.util
from pathlib import Path
from unittest.mock import Mock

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
