import json
import os
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from uuid import uuid4

import pytest

from app import export_training, sample_review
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
test_blinded_sample_is_site_scoped_and_only_reviewed_rows_are_exported(Path(sys.argv[1]))
"""
    result = subprocess.run(
        [sys.executable, "-c", script, str(tmp_path)],
        env=env, capture_output=True, text=True, timeout=60,
    )
    assert result.returncode == 0, result.stderr
