import json
import os
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from uuid import uuid4

import pytest

from app import export_training, measure_review, sample_review
from test_pipeline import seed
from test_smoke import make_site


def test_export_reads_reviewed_site_events_in_time_order_and_redacts_legacy_query(tmp_path, monkeypatch):
    site, _ = make_site("training-export.example.test")
    foreign, _ = make_site("training-foreign.example.test")
    stamp = datetime.now(timezone.utc)
    newest = seed(site, "/recent", received_at=stamp, query_redacted="q=fixture&auth.token=old-private-value")
    older = seed(site, "/earlier", received_at=stamp - timedelta(minutes=1))
    seed(site, "/unreviewed", received_at=stamp)
    seed(foreign, "/other-tenant", event_id=newest, received_at=stamp)
    monkeypatch.setattr(export_training, "EXPORT_BATCH_SIZE", 1)
    output = tmp_path / "training.jsonl"

    assert export_training.export(site, {newest: 1, older: 0}, "reviewed-fixture", output) == 2
    records = [json.loads(line) for line in output.read_text(encoding="utf-8").splitlines()]
    assert [record["path"] for record in records] == ["/earlier", "/recent"]
    assert [record["label"] for record in records] == [0, 1]
    assert all(record["dataset"] == "reviewed-fixture" for record in records)
    assert records[1]["query_redacted"] == "q=fixture&auth.token=%5BREDACTED%5D"
    assert "old-private-value" not in output.read_text(encoding="utf-8")
    with pytest.raises(FileExistsError):
        export_training.export(site, {older: 0}, "reviewed-fixture", output)
    assert len(output.read_text(encoding="utf-8").splitlines()) == 2


def test_mixed_site_review_batch_is_rejected_without_partial_output(tmp_path):
    site, _ = make_site("training-scope.example.test")
    foreign, _ = make_site("training-scope-foreign.example.test")
    reviewed = seed(site, "/mine")
    unavailable = seed(foreign, "/unavailable")
    output = tmp_path / "training.jsonl"

    with pytest.raises(ValueError, match="missing from the selected site"):
        export_training.export(site, {reviewed: 0, unavailable: 1}, "scope", output)
    assert not output.exists()


@pytest.mark.parametrize("labels", [{}, {str(uuid4()): True}, {str(uuid4()): "0"}, {"missing": 0}])
def test_invalid_labels_are_rejected_without_creating_an_output(tmp_path, labels):
    output = tmp_path / "training.jsonl"
    with pytest.raises(ValueError):
        export_training.export("fixture-site", labels, "reviewed", output)
    assert not output.exists()


def test_duplicate_input_labels_cannot_silently_override_a_review(tmp_path):
    event = str(uuid4())
    labels = tmp_path / "labels.json"
    labels.write_text(f'{{"{event}": 0, "{event}": 1}}', encoding="utf-8")
    with pytest.raises(ValueError, match="duplicate event IDs"):
        export_training.read_labels(labels)


def test_blinded_sample_is_site_scoped_and_only_reviewed_rows_are_exported(tmp_path):
    site, _ = make_site("review-sample.example.test")
    foreign, _ = make_site("review-foreign.example.test")
    start = datetime(2026, 11, 26, tzinfo=timezone.utc)
    end = start + timedelta(hours=1)
    ids = [
        seed(site, "/review", received_at=start + timedelta(minutes=index),
             query_redacted="auth.token=fixture-private-value",
             findings=[{"rule_id": "fixture-signal"}] if index % 2 else [])
        for index in range(4)
    ]
    seed(site, "/at-end", received_at=end)
    seed(site, "/before", received_at=start - timedelta(seconds=1))
    seed(foreign, "/foreign", received_at=start, event_id=ids[0])
    sample = tmp_path / "sample.json"
    repeated = tmp_path / "repeated.json"

    assert sample_review.sample(site, start, end, 3, 7, sample) == (3, 4)
    assert sample_review.sample(site, start, end, 3, 7, repeated) == (3, 4)
    assert repeated.read_bytes() == sample.read_bytes()
    report = export_training.read_labels(sample)
    rows = report["requests"]
    assert report["site_id"] == site
    assert rows == sorted(rows, key=lambda row: row["received_at"])
    assert len({row["event_id"] for row in rows}) == 3
    assert all(row["event_id"] in ids and row["path"] == "/review" for row in rows)
    assert all(row["label"] is None and "findings" not in row for row in rows)
    assert all(row["query_redacted"] == "auth.token=%5BREDACTED%5D" for row in rows)
    with pytest.raises(ValueError, match="does not belong"):
        export_training.sample_labels(report, foreign)
    with pytest.raises(FileExistsError):
        sample_review.sample(site, start, end, 3, 7, sample)

    rows[0]["label"] = 0
    rows[2]["label"] = 1
    reviewed = tmp_path / "reviewed.jsonl"
    assert export_training.export(site, export_training.sample_labels(report, site), "reviewed-fixture", reviewed) == 2
    assert [json.loads(line)["label"] for line in reviewed.read_text(encoding="utf-8").splitlines()] == [0, 1]
    rows.append(rows[0].copy())
    with pytest.raises(ValueError, match="duplicate"):
        export_training.sample_labels(report, site)


def test_empty_or_over_limit_samples_do_not_create_a_review_file(tmp_path, monkeypatch):
    site, _ = make_site("review-limits.example.test")
    start = datetime(2026, 11, 26, tzinfo=timezone.utc)
    end = start + timedelta(hours=1)
    output = tmp_path / "sample.json"
    with pytest.raises(ValueError, match="no requests"):
        sample_review.sample(site, start, end, 3, 7, output)
    with pytest.raises(ValueError, match="timezone offsets"):
        sample_review.sample(site, start.replace(tzinfo=None), end, 3, 7, output)
    assert not output.exists()

    seed(site, "/first", received_at=start)
    seed(site, "/second", received_at=start + timedelta(minutes=1))
    monkeypatch.setattr(sample_review, "MAX_CANDIDATES", 1)
    with pytest.raises(ValueError, match="shorter window"):
        sample_review.sample(site, start, end, 3, 7, output)
    assert not output.exists()


def test_measurement_counts_recorded_findings_without_assuming_every_event_was_processed():
    site, _ = make_site("review-metrics.example.test")
    foreign, _ = make_site("review-metrics-foreign.example.test")
    stamp = datetime(2026, 11, 26, tzinfo=timezone.utc)
    noisy = {"rule_id": "noisy", "reason": "private-finding-reason"}
    overlapping = {"rule_id": "secondary"}
    decisions = [(0, [noisy, noisy, overlapping, {"rule_id": "/private-invalid-id"}], stamp, "a" * 64),
                 (0, [], stamp, "a" * 64), (0, [], stamp, "b" * 64),
                 (0, [], stamp, "legacy"), (1, [noisy], stamp, "c" * 64), (1, [], stamp, "d" * 64),
                 (0, [noisy], None, "e" * 64), (None, [noisy], stamp, "f" * 64)]
    requests = []
    fingerprints = ["1" * 64, "2" * 64, "2" * 64, int("3" * 64),
                    "1" * 64, "private-malformed-fingerprint", "4" * 64, "4" * 64]
    for (label, findings, processed, ip_hash), fingerprint in zip(decisions, fingerprints):
        event_id = seed(site, "/private-path", processed_at=processed, findings=findings,
                        ip_hash=ip_hash, features={"rules_source_sha256": fingerprint})
        requests.append({"event_id": event_id, "label": label})
    review = {"site_id": site, "requests": requests}

    result = measure_review.measure(site, review)
    assert result["counts"] == {"true_positive": 1, "false_positive": 1, "true_negative": 3, "false_negative": 1}
    assert result["observed_request_false_positive_rate"] == pytest.approx(1 / 4)
    assert result["benign_client_groups"] == {
        "reviewed": 2, "with_false_positive": 1, "observed_false_positive_rate": 0.5,
        "benign_requests_without_client_hash": 1,
    }
    assert result["observed_request_recall"] == pytest.approx(1 / 2)
    first, second, unknown = result["by_rules_fingerprint"]
    assert first["rules_source_sha256"] == "1" * 64 and first["observed_request_false_positive_rate"] == 1
    assert second["rules_source_sha256"] == "2" * 64 and second["observed_request_false_positive_rate"] == 0
    assert unknown["rules_source_sha256"] is None and unknown["observed_request_recall"] == 0
    for name, count in result["counts"].items():
        assert sum(group["counts"][name] for group in (first, second, unknown)) == count
    assert result["detectors"] == [
        {"id": "noisy", "reviewed_benign_matches": 1, "reviewed_malicious_matches": 1},
        {"id": "secondary", "reviewed_benign_matches": 1, "reviewed_malicious_matches": 0},
    ]
    assert result["reviewed_requests_with_unattributed_findings"] == 1
    assert result["reviewed_unprocessed_requests"] == 1
    assert result["unreviewed_requests"] == 1
    assert result["sample_requests"] == 8
    rendered = json.dumps(result)
    assert "/private-path" not in rendered
    assert "private-finding-reason" not in rendered
    assert "/private-invalid-id" not in rendered
    assert "private-malformed-fingerprint" not in rendered
    assert requests[0]["event_id"] not in rendered
    assert "a" * 64 not in rendered
    only_pending = measure_review.measure(site, {"site_id": site, "requests": [requests[-2]]})
    assert only_pending["observed_request_false_positive_rate"] is None
    assert only_pending["observed_request_recall"] is None
    assert only_pending["benign_client_groups"]["observed_false_positive_rate"] is None
    assert only_pending["detectors"] == []
    assert only_pending["by_rules_fingerprint"] == []
    with pytest.raises(ValueError, match="does not belong"):
        measure_review.measure(foreign, review)
    requests.append({"event_id": seed(foreign, "/other-site"), "label": 0})
    with pytest.raises(ValueError, match="missing"):
        measure_review.measure(site, review)


def test_computer_review_runs_all_three_commands_and_preserves_existing_output(tmp_path, monkeypatch, capsys):
    monkeypatch.syspath_prepend(str(Path.cwd() / "tools"))
    import computer_review

    computer_env = tmp_path / "computer.env"
    computer_env.write_text("POSTGRES_PASSWORD=" + "a" * 64, encoding="utf-8")
    monkeypatch.setattr(computer_review, "ENV", computer_env)
    site, _ = make_site("computer-review.example.test")
    stamp = datetime(2026, 11, 26, tzinfo=timezone.utc)
    event_id = seed(site, "/synthetic-review", received_at=stamp, processed_at=stamp,
                    findings=[{"rule_id": "fixture-signal"}])
    sample = tmp_path / "sample.json"
    measurement = tmp_path / "measurement.json"
    training = tmp_path / "training.jsonl"
    calls = []

    def compose(*arguments, input_text):
        assert arguments[:4] == ("exec", "-T", "api", "python")
        calls.append(arguments[6])
        assert all(str(tmp_path) not in argument for argument in arguments[7:])
        result = subprocess.run([sys.executable, *arguments[4:]],
                                env={**os.environ, "PYTHONPATH": os.pathsep.join(sys.path)},
                                input=input_text, encoding="utf-8", capture_output=True, timeout=15)
        if result.returncode:
            raise RuntimeError(result.stderr)
        return result.stdout

    def invoke(*args):
        monkeypatch.setattr(sys, "argv", ["computer_review.py", *args])
        computer_review.main()

    monkeypatch.setattr(computer_review, "compose", compose)
    invoke("sample", site, stamp.isoformat(), (stamp + timedelta(hours=1)).isoformat(),
           str(sample), "--seed", "29")
    review = json.loads(sample.read_text(encoding="utf-8"))
    assert review["requests"][0]["label"] is None
    assert review["requests"][0]["event_id"] == event_id
    review["requests"][0]["label"] = 0
    sample.write_text(json.dumps(review), encoding="utf-8")
    invoke("measure", site, str(sample), str(measurement))
    invoke("export", "--", site, str(sample), "-private-fixture", str(training))
    assert json.loads(measurement.read_text(encoding="utf-8"))["detectors"][0]["reviewed_benign_matches"] == 1
    assert json.loads(training.read_text(encoding="utf-8"))["label"] == 0
    assert "synthetic-review" not in capsys.readouterr().out
    original = measurement.read_bytes()
    with pytest.raises(SystemExit) as exit_info:
        invoke("measure", site, str(sample), str(measurement))
    assert exit_info.value.code == 2
    assert measurement.read_bytes() == original
    assert calls == ["app.sample_review", "app.measure_review", "app.export_training"]


@pytest.mark.skipif(not os.getenv("INTEGRATION_DATABASE_URL"), reason="PostgreSQL unavailable locally")
def test_review_sample_with_postgres(tmp_path):
    env = {**os.environ, "DATABASE_URL": os.environ["INTEGRATION_DATABASE_URL"]}
    migration = subprocess.run(
        [sys.executable, "-m", "alembic", "-c", "backend/alembic.ini", "upgrade", "head"],
        env=env, capture_output=True, text=True, timeout=60,
    )
    assert migration.returncode == 0, migration.stderr
    script = """
from pathlib import Path
import sys
sys.path[:0] = ['backend', 'sensor-sdk', 'tests']
from test_export_training import test_blinded_sample_is_site_scoped_and_only_reviewed_rows_are_exported
from test_export_training import test_measurement_counts_recorded_findings_without_assuming_every_event_was_processed
test_blinded_sample_is_site_scoped_and_only_reviewed_rows_are_exported(Path(sys.argv[1]))
test_measurement_counts_recorded_findings_without_assuming_every_event_was_processed()
"""
    result = subprocess.run(
        [sys.executable, "-c", script, str(tmp_path)],
        env=env, capture_output=True, text=True, timeout=60,
    )
    assert result.returncode == 0, result.stderr


def test_application_session_export_preserves_groups_without_raw_values(tmp_path):
    from uuid import uuid4
    site, _ = make_site("training-sessions.example.test")
    reviewed = {seed(site, "/one"): 0, seed(site, "/two"): 1}
    session = str(uuid4())
    out = tmp_path / "sessions.jsonl"
    with pytest.raises(ValueError):
        export_training.export(site, reviewed, "review", out, sessions={})
    with pytest.raises(ValueError):
        export_training.export(site, reviewed, "review", out, sessions={k: k for k in reviewed})
    export_training.export(site, reviewed, "review", out, sessions=dict.fromkeys(reviewed, session))
    rows = [json.loads(line) for line in out.read_text().splitlines()]
    assert rows[0]["session_id"] == rows[1]["session_id"]
    assert rows[0]["session_source"] == "application_session"
    assert rows[0]["site_fingerprint"] == rows[1]["site_fingerprint"]
    assert rows[0]["event_fingerprint"] != rows[1]["event_fingerprint"]
    assert all(raw not in out.read_text() for raw in [session, site, *reviewed])
    again = tmp_path / "renamed.jsonl"
    export_training.export(site, reviewed, "renamed", again, sessions=dict.fromkeys(reviewed, str(uuid4())))
    renamed = [json.loads(line) for line in again.read_text().splitlines()]
    for key in ("site_fingerprint", "event_fingerprint"):
        assert [r[key] for r in rows] == [r[key] for r in renamed]


@pytest.mark.parametrize("change", ["missing", "path", "new", "unlabeled", "unclosed"])
def test_session_review_rechecks_the_closed_database_window(tmp_path, change):
    site, _ = make_site("review-window-" + change + ".example.test")
    start = datetime.now(timezone.utc) - timedelta(hours=1)
    for i in range(2):
        seed(site, "/catalog", received_at=start + timedelta(seconds=i))
    report = sample_review.build_sample(site, start, start + timedelta(minutes=1), 1000, seed=17)
    for row in report["requests"]:
        row["label"] = 0
    if change == "missing":
        report["requests"].pop()
        report["sample_size"] = report["population_requests"] = 1
    elif change == "path":
        report["requests"][0]["path"] = "/changed"
    elif change == "new":
        seed(site, "/late", received_at=start + timedelta(seconds=3))
    elif change == "unlabeled":
        report["requests"][0]["label"] = None
    else:
        report["end_exclusive"] = (start + timedelta(hours=2)).isoformat()
    with pytest.raises(ValueError, match="session review"):
        export_training.reviewed_window(report, site)


def test_beta_review_groups_only_reviewed_events_locally(tmp_path, monkeypatch):
    monkeypatch.syspath_prepend(str(Path.cwd() / "tools"))
    import computer_review

    site, _ = make_site("review-session.example.test")
    start = datetime.now(timezone.utc) - timedelta(hours=1)
    events = [seed(site, "/catalog", received_at=start + timedelta(seconds=i)) for i in range(3)]
    group, unknown = str(uuid4()), str(uuid4())
    sample = tmp_path / "review.json"
    report = sample_review.build_sample(site, start, start + timedelta(seconds=2), 1000, seed=17)
    for label, row in enumerate(report["requests"]):
        row["label"] = label
    sample.write_text(json.dumps(report))
    log = tmp_path / "pairs.jsonl"
    log.write_text("".join(json.dumps(pair) + "\n" for pair in
                           [(events[0], group), (events[1], group), (events[2], unknown)]))
    training = tmp_path / "training.jsonl"

    def command(*args, input_text):
        assert args[:4] == ("exec", "-i", "detexis-shield-beta-api-1", "python")
        assert group not in str(args) and unknown not in input_text
        return subprocess.run([sys.executable, *args[4:]], check=True,
                              env={**os.environ, "PYTHONPATH": os.pathsep.join(sys.path)},
                              input=input_text, encoding="utf-8", capture_output=True, timeout=30).stdout

    monkeypatch.setattr(computer_review, "command", command)
    monkeypatch.setattr(sys, "argv", ["computer_review.py", "--beta", "export", site, str(sample),
                                      "first-site", str(training), "--session-log", str(log)])
    computer_review.main()
    data = training.read_text()
    rows = [json.loads(line) for line in data.splitlines()]
    assert len(rows) == 2 and {row["label"] for row in rows} == {0, 1}
    assert {row["session_source"] for row in rows} == {"application_session"}
    assert len({row["session_id"] for row in rows}) == 1
    assert all(raw not in data for raw in [*events, group, unknown])


@pytest.mark.parametrize("case", ["missing", "conflict", "token", "event", "extra", "invalid"])
def test_review_rejects_incomplete_or_unsafe_pairs(tmp_path, monkeypatch, case):
    monkeypatch.syspath_prepend(str(Path.cwd() / "tools"))
    from computer_review import selected_sessions

    event = str(uuid4())
    review = json.dumps({"sample_size": 1, "population_requests": 1,
                         "requests": [{"event_id": event, "label": 0}]})
    pairs = {"missing": [], "conflict": [[event, str(uuid4())], [event, str(uuid4())]],
             "token": [[event, "private-token"]], "event": [[event, event]],
             "extra": [[event, str(uuid4()), "private-token"]], "invalid": [15]}[case]
    log = tmp_path / "pairs.jsonl"
    log.write_text("".join(json.dumps(pair) + "\n" for pair in pairs))
    with pytest.raises(RuntimeError) as exc:
        selected_sessions(review, log)
    assert "private-token" not in str(exc.value)


@pytest.mark.parametrize("population,label", [(20, 0), (1, None)])
def test_session_export_refuses_partial_windows(tmp_path, monkeypatch, population, label):
    monkeypatch.syspath_prepend(str(Path.cwd() / "tools"))
    from computer_review import selected_sessions

    review = json.dumps({"sample_size": 1, "population_requests": population,
                         "requests": [{"event_id": str(uuid4()), "label": label}]})
    with pytest.raises(RuntimeError, match="every request"):
        selected_sessions(review, tmp_path / "unopened")


def test_sdk_review_roundtrip_keeps_groups_out_of_ingest(tmp_path, monkeypatch):
    from fastapi import FastAPI, Request
    from fastapi.testclient import TestClient
    from detexis_shield import ShieldMiddleware
    from test_smoke import client
    from unittest.mock import Mock
    monkeypatch.syspath_prepend(str(Path.cwd() / "tools"))
    from computer_review import selected_sessions

    site, key = make_site("session-roundtrip.example.test")
    sink = Mock()
    monkeypatch.setattr("detexis_shield.middleware.ShieldClient", lambda *a, **kw: sink)
    host = FastAPI()
    pairs = []
    groups = [str(uuid4()), str(uuid4())]

    @host.get("/catalog")
    async def catalog(request: Request):
        pairs.append([request.scope["detexis.event_id"], groups[len(pairs) // 2]])
        return {"ok": True}

    host.add_middleware(ShieldMiddleware, api_url="http://unused.invalid",
                        api_key=key, site_salt="fixture", expose_event_id=True)
    start = datetime.now(timezone.utc) - timedelta(seconds=1)
    with TestClient(host) as browser:
        for _ in range(4):
            assert browser.get("/catalog").json() == {"ok": True}
    batch = [c.args[0] for c in sink.submit.call_args_list]
    assert all(group not in json.dumps(batch) for group in groups)
    assert client.post("/v1/events", json={"events": batch}, headers={"X-API-Key": key}).status_code == 202
    sample = tmp_path / "review.json"
    assert sample_review.sample(site, start, start + timedelta(minutes=2), 10, 5, sample) == (4, 4)
    report = json.loads(sample.read_text())
    for row in report["requests"]:
        row["label"] = 0
    log = tmp_path / "pairs.jsonl"
    log.write_text("".join(json.dumps(pair) + "\n" for pair in pairs))
    selected = selected_sessions(json.dumps(report), log)
    out = tmp_path / "reviewed.jsonl"
    export_training.export(site, export_training.sample_labels(report, site), "site-a", out, sessions=selected)
    rows = [json.loads(line) for line in out.read_text().splitlines()]
    assert len(rows) == 4 and len({row["session_id"] for row in rows}) == 2
    assert all(group not in out.read_text() for group in groups)
