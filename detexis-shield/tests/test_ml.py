import importlib.util
import hashlib
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

spec = importlib.util.spec_from_file_location("shield_training", Path("ml/train.py"))
training = importlib.util.module_from_spec(spec)
spec.loader.exec_module(training)


def records(count=100):
    start = datetime(2025, 1, 1, tzinfo=timezone.utc)
    return [{"path": "/", "query_redacted": "", "ts": (start + timedelta(minutes=i)).isoformat(),
             "session_id": str(i), "dataset": "primary", "label": i % 2} for i in range(count)]


def test_session_preflight_requires_both_labels_and_independent_groups():
    primary = records(4000)
    cross = [{**r, "dataset": "other"} for r in records(762)]
    result = training.session_preflight(primary + cross, "other")
    assert result["minimum_benign_sessions_at_zero_fp"] == 381
    assert result["counts_sufficient"]
    assert result["splits"]["cross_dataset"]["attack_sessions"] == 381
    assert "session_id" not in json.dumps(result)
    for r in cross:
        r["session_id"] = "repeated"
    result = training.session_preflight(primary + cross, "other")
    assert not result["counts_sufficient"]
    assert result["splits"]["cross_dataset"]["attack_sessions"] == 1
    assert result["splits"]["cross_dataset"]["additional_benign_sessions_at_zero_fp"] == 380
    benign = [{**r, "dataset": "other", "label": 0} for r in records(500)]
    assert not training.session_preflight(primary + benign, "other")["counts_sufficient"]


def shield_row(row, site="first", event="event-a", session="one"):
    def digest(value):
        return hashlib.sha256(value.encode()).hexdigest()

    return dict(row, session_source="application_session", provenance="operator-reviewed site telemetry",
                session_id=digest(session), site_fingerprint=digest(site), event_fingerprint=digest(event))


def test_frozen_model_rejects_unreviewed_and_missed_attacks(monkeypatch):
    monkeypatch.syspath_prepend("ml")
    from validate_frozen import evaluate
    with pytest.raises(ValueError, match="reviewed"):
        evaluate(records(), "other")
    # The same ordinary path has both labels. The real model misses every
    # positive here, even though each split has enough normal sessions.
    rows = [shield_row(dict(r, dataset=source), source, source+str(i), source+str(i))
            for source, count in (("primary", 4000), ("other", 800))
            for i, r in enumerate(records(count))]
    report = evaluate(rows, "other")
    assert report["evaluation_status"] == "rejected"
    assert report["metrics"]["cross_dataset"]["recall"] == 0
    assert report["metrics"]["temporal_test"]["session_fpr_upper_95"] <= .01


def test_frozen_release_to_incident_and_alert(tmp_path, monkeypatch, isolated_redis):
    monkeypatch.syspath_prepend("ml")
    from sqlalchemy import select
    from app import advisory, ml_runtime
    from app.db import SessionLocal
    from app.models import Alert, Incident
    from app.worker import process_batch
    from test_pipeline import seed
    from test_smoke import make_site
    from validate_frozen import evaluate
    # Deterministic scoring stub for plumbing only. Nothing leaves pytest's temporary directory.
    monkeypatch.setattr(advisory, "score", lambda model, values: float(values[-1] > 0))
    monkeypatch.setattr(advisory, "describe", lambda path, query: [0]*64 + [int(path == "/review")])
    monkeypatch.setattr("app.ml_features.describe", advisory.describe)
    rows = [shield_row(dict(r, dataset=source, path="/review" if r["label"] else "/"),
                       source, source+str(i), source+str(i))
            for source, count in (("primary", 4000), ("other", 800))
            for i, r in enumerate(records(count))]
    report = evaluate(rows, "other")
    assert report["evaluation_status"] == "validated"
    target = tmp_path / "metadata.json"
    monkeypatch.setenv("SHIELD_MODEL_DIR", str(tmp_path))
    for change in ({"threshold": .1}, {"model_sha256": "bad"}, {"evaluation_status": "rejected"}):
        target.write_text(json.dumps({**report, **change}))
        with pytest.raises(ValueError):
            ml_runtime.load_model(str(tmp_path))
    target.write_text(json.dumps(report))
    site, _ = make_site("validated-model.test")
    try:
        events = [seed(site, path) for path in ("/", "/review", "/review")]
        assert process_batch(site, events, isolated_redis) == 3
        with SessionLocal() as db:
            incident = db.scalars(select(Incident).where(Incident.site_id == site)).one()
            assert incident.rules == ["ml_request"] and incident.event_count == 2
            assert db.scalars(select(Alert).where(Alert.site_id == site)).one().incident_id == incident.id
    finally:
        ml_runtime.load_model.cache_clear()


def test_relabelled_shield_session_cannot_enter_holdout_or_supplement():
    rows = records()
    rows[0] = shield_row(rows[0])
    copied = dict(rows[0], dataset="other", path="/different")
    with pytest.raises(ValueError, match="multiple dataset names"):
        training.session_preflight(rows + [copied], "other")
    with pytest.raises(ValueError, match="multiple dataset names"):
        training.supplemental_vectors(rows, [copied])


def test_disjoint_sessions_from_same_site_are_not_independent_sources():
    rows = records()
    rows[0] = shield_row(rows[0])
    other = shield_row(dict(rows[1], dataset="other"), event="event-b", session="two")
    with pytest.raises(ValueError, match="same Shield site"):
        training.session_preflight(rows + [other], "other")
    with pytest.raises(ValueError, match="same Shield site"):
        training.supplemental_vectors(rows, [other])


def test_distinct_events_at_same_url_allowed_but_duplicate_captures_are_not():
    rows = records()
    rows[0] = shield_row(rows[0])
    rows[1] = shield_row(rows[1], event="event-b")
    cross = shield_row(dict(rows[0], dataset="other"), site="second", event="event-c", session="two")
    report = training.session_preflight(rows + [cross], "other")
    assert report["reviewed_sites"] == 2 and report["reviewed_events"] == 3
    for key in ("session_id", "site_fingerprint", "event_fingerprint"):
        assert cross[key] not in json.dumps(report)
    with pytest.raises(ValueError, match="duplicate reviewed event"):
        training.session_preflight(rows + [cross, dict(cross, label=1)], "other")


@pytest.mark.parametrize("field", ["site_fingerprint", "event_fingerprint", "session_id"])
def test_missing_or_noncanonical_review_fingerprint_fails_closed(field):
    row = shield_row(records(1)[0])
    row[field] = "private-fixture"
    with pytest.raises(ValueError, match="re-export") as error:
        training.ReviewAudit().add(row)
    assert "private-fixture" not in str(error.value)


def test_attack_recall_counts_distinct_sessions_and_only_attack_hits():
    rows = records(4)
    rows[0]["session_id"] = rows[1]["session_id"]
    rows.append(dict(rows[3]))
    # A benign alert and a score exactly at cutoff cannot rescue a missed attack.
    result = training.attack_session_metrics(rows, [.99, .5, .1, .8, .9], .5)
    assert result == {"attack_sessions": 2, "detected_attack_sessions": 1,
                      "attack_session_recall": .5}
    assert training.attack_session_metrics(rows[:1], [.99], .5)["attack_session_recall"] is None


def test_temporal_split_has_no_session_overlap_and_purges_spanning_sessions():
    rows = records()
    rows[0]["session_id"] = rows[-1]["session_id"] = "spanning"
    rows += [{**rows[0], "dataset": "cross"}]
    fit, cal, test, cross, audit = training.prepare(rows, "cross")
    assert not {r["session_id"] for r in fit} & {r["session_id"] for r in test}
    assert max(r["_time"] for r in fit) < min(r["_time"] for r in cal)
    assert max(r["_time"] for r in cal) < min(r["_time"] for r in test)
    assert audit["purged_session_rows"] == 2
    assert audit["duplicate_request_overlap"]


def test_small_benign_sample_cannot_claim_one_percent_fpr():
    with pytest.raises(ValueError, match="insufficient"):
        training.choose_threshold([0] * 20, [.1] * 20, .01)


def test_threshold_selected_from_benign_fpr_confidence_bound():
    labels = [0] * 1000 + [1] * 100
    probabilities = [.1] * 1000 + [.9] * 100
    threshold = training.choose_threshold(labels, probabilities, .01)
    result = training.metrics(labels, probabilities, threshold)
    assert result["fp"] == 0
    assert result["fpr_upper_95"] < .01
    assert result["recall"] == 1


def test_session_fpr_counts_one_trial_per_dataset_and_session():
    rows = records(1000)
    for row in rows:
        row["label"] = 0
        row["session_id"] = "same-session"
    rows[0]["label"] = 1
    rows[-1]["dataset"] = "separate-source"
    scores = training.benign_session_scores(rows, [.99, .8] + [.1] * 998)
    result = training.session_metrics(scores, .5)
    assert result["benign_sessions"] == 2
    assert result["false_positive_sessions"] == 1
    assert result["session_fpr"] == .5
    assert training.session_metrics(scores, .8)["false_positive_sessions"] == 0
    assert training.session_metrics(scores, .8)["session_fpr_upper_95"] > .01


def test_fast_threshold_matches_exhaustive_search_with_ties_and_endpoints():
    import random
    rng = random.Random(42)
    labels = [0] * 200 + [1] * 60
    probabilities = [rng.choice([0, .1, .25, .5, .9, 1]) for _ in labels]
    for target in (.05, .2, .8):
        candidates = sorted({0.0, 1.0, *probabilities})
        expected = next(value for value in candidates
                        if training.metrics(labels, probabilities, value)["fpr_upper_95"] <= target)
        assert training.choose_threshold(labels, probabilities, target) == expected


@pytest.mark.parametrize("labels,probabilities", [
    ([0, 1], [.1]), ([0], [float("nan")]), ([0], [float("inf")]),
    ([0], [-.1]), ([1], [1.1]), ([2], [.5]), ([True], [.5]), ([], []),
])
def test_invalid_evaluation_scores_cannot_silently_improve_metrics(labels, probabilities):
    with pytest.raises(ValueError):
        training.metrics(labels, probabilities, .5)
    with pytest.raises(ValueError):
        training.choose_threshold(labels, probabilities, .1)


def test_large_distinct_score_calibration_selects_first_feasible_threshold():
    probabilities = [index / 20000 for index in range(20000)]
    threshold = training.choose_threshold([0] * len(probabilities), probabilities, .01)
    index = probabilities.index(threshold)
    assert training.upper_fpr(len(probabilities) - index - 1, len(probabilities)) <= .01
    assert training.upper_fpr(len(probabilities) - index, len(probabilities)) > .01


def test_rejected_artifact_is_not_loaded(tmp_path, monkeypatch):
    import json
    from app.ml_runtime import classify
    (tmp_path / "metadata.json").write_text(json.dumps({"schema_version": 99}))
    monkeypatch.setenv("SHIELD_MODEL_DIR", str(tmp_path))
    assert classify({}) is None


@pytest.mark.parametrize('model_kind', ['logistic', 'xgboost'])
def test_pipeline_artifact_and_runtime_on_controlled_fixture(tmp_path, monkeypatch, model_kind):
    if model_kind == 'xgboost':
        pytest.importorskip('xgboost')
    # This is a software test, not evidence of real-world classifier performance.
    rows = records(3000)
    for index, row in enumerate(rows):
        row["label"] = int(index % 5 == 0)
        row["path"] = "/../../private/secret" if row["label"] else "/home"
        row["query_redacted"] = "q=%3Cscript%3E" if row["label"] else "q=hello"
    rows += [{**row, "dataset": "independent-fixture"} for row in rows[:500]]
    metadata = training.train(rows, tmp_path / "artifact", "independent-fixture", model_kind=model_kind)
    assert metadata["evaluation_status"] == "validated"
    assert metadata["metrics"]["cross_dataset"]["benign_sessions"] == 400
    assert metadata["metrics"]["cross_dataset"]["session_fpr_upper_95"] <= .01
    assert (tmp_path / "artifact/model.joblib").is_file()
    assert metadata["model_sha256"] == hashlib.sha256((tmp_path / "artifact/model.joblib").read_bytes()).hexdigest()
    from app.ml_runtime import classify
    from detexis_shield.features import extract_features
    monkeypatch.setenv("SHIELD_MODEL_DIR", str(tmp_path / "artifact"))
    benign = classify(extract_features("/home", "q=hello"))
    assert benign["alert"] is False
    if model_kind == "logistic":
        assert metadata["evaluation_mode"] == "single_request"
        assert benign["probability"] == metadata["threshold"]
    assert classify(extract_features("/../../private/secret", "q=%3Cscript%3E"))["alert"] is True


def test_repeated_benign_holdout_requests_cannot_validate_an_artifact(tmp_path):
    rows = records(3000)
    for index, row in enumerate(rows):
        row["label"] = int(index % 5 == 0)
        row["path"] = "/fixture-review" if row["label"] else "/"
    rows += [{**row, "dataset":"cross", "session_id":"repeated"} for row in rows[:500]]
    metadata = training.train(rows, tmp_path / "rejected", "cross")
    cross = metadata["metrics"]["cross_dataset"]
    assert cross["fpr_upper_95"] <= .01
    assert cross["session_fpr_upper_95"] > .01 and cross["benign_sessions"] == 1
    assert metadata["evaluation_status"] == "rejected"
    assert not (tmp_path / "rejected/model.joblib").exists()


def test_legacy_model_metadata_falls_back_before_loading_pickle(tmp_path, monkeypatch):
    import json
    import joblib
    from app.ml_runtime import classify
    (tmp_path / "metadata.json").write_text(json.dumps({
        "schema_version": training.FEATURE_SCHEMA_VERSION, "feature_names": training.NAMES,
        "threshold": .5, "evaluation_status": "validated", "target_fpr": .01,
    }))
    monkeypatch.setenv("SHIELD_MODEL_DIR", str(tmp_path))

    from unittest.mock import Mock
    load = Mock()
    monkeypatch.setattr(joblib, "load", load)
    assert classify({name: 0 for name in training.NAMES}) is None
    load.assert_not_called()


def test_nonfinite_model_probability_falls_back_to_rules(monkeypatch):
    from unittest.mock import Mock
    from app.ml_runtime import classify
    model = Mock()
    model.predict_proba.return_value = [[0, float("nan")]]
    monkeypatch.setenv("SHIELD_MODEL_DIR", "unit-test-invalid-model")
    monkeypatch.setattr("app.ml_runtime.load_model", lambda path: (model, {"threshold": .5}))
    assert classify({name: 0 for name in training.NAMES}) is None


@pytest.mark.parametrize('defect', ['file_changed', 'missing_hash', 'recall_below_minimum',
                                  'weak_target', 'weak_recall', 'few_sessions', 'missing_counts',
                                  'inconsistent_sessions', 'stale_recall', 'stale_bound', 'old_logistic',
                                  'missing_session_recall', 'impossible_hits', 'impossible_misses',
                                  'stale_session_recall', 'weak_session_recall', 'boolean_count'])
def test_evaluation_must_match_model_before_deserialization(tmp_path, monkeypatch, defect):
    from unittest.mock import Mock
    import joblib
    from app.ml_runtime import classify

    original = b'synthetic fixture model'
    metadata = {
        'schema_version': training.FEATURE_SCHEMA_VERSION, 'feature_names': training.NAMES,
        'model_kind': 'logistic', 'evaluation_mode': 'single_request',
        'threshold': .5, 'evaluation_status': 'validated', 'target_fpr': .01, 'min_recall': .1,
        'metrics': {split: {'fpr_upper_95': training.upper_fpr(0, 1000),
                            'session_fpr_upper_95': training.upper_fpr(0, 500), 'recall': .4,
                            'tp': 4, 'fn': 6, 'fp': 0, 'tn': 1000,
                            'attack_sessions': 5, 'detected_attack_sessions': 2, 'attack_session_recall': .4,
                            'benign_sessions': 500, 'false_positive_sessions': 0}
                    for split in ('calibration', 'temporal_test', 'cross_dataset')},
        'model_sha256': hashlib.sha256(original).hexdigest(),
    }
    if defect == 'missing_hash':
        del metadata['model_sha256']
    if defect == 'recall_below_minimum':
        metadata['metrics']['cross_dataset']['recall'] = .05
    cross = metadata['metrics']['cross_dataset']
    if defect == 'missing_session_recall':
        del cross['attack_session_recall']
    if defect == 'impossible_hits':
        cross.update(detected_attack_sessions=5, attack_session_recall=1.)
    if defect == 'impossible_misses':
        cross.update(attack_sessions=9, attack_session_recall=2/9)
    if defect == 'stale_session_recall':
        cross['attack_session_recall'] = .9
    if defect == 'weak_session_recall':
        cross.update(tp=40, fn=60, attack_sessions=20, detected_attack_sessions=1, attack_session_recall=.05)
    if defect == 'boolean_count':
        cross.update(detected_attack_sessions=True, attack_session_recall=.2)
    if defect == 'old_logistic':
        del metadata['evaluation_mode']
    if defect == 'weak_target':
        metadata['target_fpr'] = .05
    if defect == 'weak_recall':
        metadata['min_recall'] = 0
    if defect == 'few_sessions':
        cross['benign_sessions'] = 10
    if defect == 'missing_counts':
        del cross['tn']
    if defect == 'inconsistent_sessions':
        cross.update(fp=1, fpr_upper_95=training.upper_fpr(1, 1001))
    if defect == 'stale_recall':
        cross['recall'] = .9
    if defect == 'stale_bound':
        cross['session_fpr_upper_95'] = .001
    (tmp_path / 'metadata.json').write_text(json.dumps(metadata), encoding='utf-8')
    (tmp_path / 'model.joblib').write_bytes(b'different model' if defect == 'file_changed' else original)
    load = Mock()
    monkeypatch.setattr(joblib, 'load', load)
    monkeypatch.setenv('SHIELD_MODEL_DIR', str(tmp_path))
    assert classify(dict.fromkeys(training.NAMES, 0)) is None
    load.assert_not_called()


def test_url_model_uses_same_features_in_training_and_worker(tmp_path, monkeypatch):
    from app.ml_runtime import classify
    from app.ml_features import URL
    from detexis_shield.features import extract_features

    rows = records(2500)
    for i, row in enumerate(rows):
        row["label"] = int(i % 5 == 0)
        row["path"] = "/exec" if row["label"] else "/home"
    rows += [dict(row, dataset="fixture") for row in rows[:500]]
    assert extract_features("/exec", "") == extract_features("/home", "")
    report = training.train(rows, tmp_path, "fixture", url_features=True)
    assert report["feature_names"] == URL and len(set(URL)) == 74
    assert report["evaluation_status"] == "validated"
    monkeypatch.setenv("SHIELD_MODEL_DIR", str(tmp_path))
    features = extract_features("/home", "")
    assert classify(features) is None
    assert classify(features, path_value="/home", query="")["alert"] is False
    assert classify(features, path_value="/exec", query="")["alert"] is True

    # A stale summary cannot mask insufficient independent session evidence.
    from app.ml_runtime import load_model
    report["metrics"]["cross_dataset"]["benign_sessions"] = 58
    (tmp_path / "metadata.json").write_text(json.dumps(report))
    load_model.cache_clear()
    assert classify(features, path_value="/exec", query="") is None


@pytest.mark.parametrize("url_features", [False, True])
def test_model_release_criteria_cannot_be_relaxed(tmp_path, url_features):
    with pytest.raises(ValueError, match="cannot be relaxed"):
        training.train([], tmp_path, "held", target_fpr=.05, url_features=url_features)
    with pytest.raises(ValueError, match="cannot be relaxed"):
        training.train([], tmp_path, "held", min_recall=0, url_features=url_features)


@pytest.mark.parametrize("source", [None, "daily_ip_proxy"])
def test_training_rejects_legacy_and_explicit_ip_proxies(source):
    rows = records()
    rows[0].update(provenance="operator-reviewed site telemetry", session_source=source)
    with pytest.raises(ValueError, match="daily IP groups"):
        training.prepare(rows, "other")


def test_pair_calibrates_each_member_and_rechecks_the_union():
    from app.ml_pair import combine
    scores = combine([.61, .5, .6, .2], [.4, .95, .9, .2], [.6, .9])
    assert (scores > .5).tolist() == [True, True, False, False]
    # Each member's three false positives pass this fixture budget alone.
    first = [.9] * 3 + [.1] * 1997
    second = [.1] * 3 + [.9] * 3 + [.1] * 1994
    for member in (first, second):
        assert training.upper_fpr(sum(x > .5 for x in member), 2000) < .005
    joint = combine(first, second, [.5, .5])
    assert training.upper_fpr(int(sum(joint > .5)), 2000) > .005
    assert training.choose_threshold([0] * 2000, joint, .005) > .5


def test_pair_rejects_invalid_inputs():
    from app.ml_pair import combine
    for first, second, cutoffs in [([.3], [], [.5, .6]), ([.3], [.1], [0, .5]),
                                   ([.2], [float("nan")], [.3, .7])]:
        with pytest.raises(ValueError):
            combine(first, second, cutoffs)


def test_supplement_cannot_enter_evaluation_or_duplicate_existing_inputs():
    from copy import deepcopy
    rows = records(40)
    supplement = [dict(rows[0], path=p, label=y, dataset="extra") for p, y in
                  [("/", 1), ("/ambiguous", 1), ("/ambiguous", 0), ("/one", 1), ("/one", 1)]]
    before = deepcopy(rows)
    values = training.supplemental_vectors(rows, supplement)
    assert len(values) == 1 and values[0][1] == 1
    assert rows == before
    with pytest.raises(ValueError):
        training.supplemental_vectors(rows, rows)


def test_pair_decision_matches_batch_scoring():
    import numpy as np
    from app.ml_pair import Pair

    class Column:
        def __init__(self, i):
            self.i = i

        def predict_proba(self, values):
            p = values[:, self.i]
            return np.column_stack([1 - p, p])

    pair = Pair([Column(0), Column(1)], [.6, .9])
    x = [[.61, .4], [.5, .95], [.6, .9]]
    batch = pair.scores(x)
    decisions = [pair.decision(v) for v in x]
    assert [index for _, index in decisions] == [0, 1, 0]
    np.testing.assert_array_equal(batch, [score for score, _ in decisions])


def test_paired_report_preserves_waf_detections_and_excludes_release():
    root = Path("ml")
    old = json.loads((root / "supplement-results.json").read_text())
    report = json.loads((root / "paired-results.json").read_text())
    waf = report["waf"]
    assert report["alert_eligible"] is False
    assert waf["tp"] >= old["existing"]["waf"]["tp"]
    assert waf["lost_on_pair"] == 0
    assert waf["fp"] <= old["existing"]["waf"]["fp"]
    assert report["calibration"]["fpr_upper_95"] <= .0005


def test_one_loud_session_cannot_qualify_a_model(monkeypatch):
    monkeypatch.syspath_prepend("ml")
    from app import advisory
    from validate_frozen import evaluate
    monkeypatch.setattr(advisory, "describe", lambda path, query: path)
    monkeypatch.setattr(advisory, "score", lambda model, path: float(path == "/known"))
    rows = []
    for source, count in (("primary", 4000), ("other", 800)):
        for i, r in enumerate(records(count)):
            burst = source == "other" and i < 600 and r["label"]
            detected = r["label"] and (source == "primary" or burst)
            key = source + str(i)
            rows.append(shield_row(dict(r, dataset=source, path="/known" if detected else "/"),
                                   source, key, "burst" if burst else key))
    report = evaluate(rows, "other")
    held = report["metrics"]["cross_dataset"]
    assert held["recall"] == .75 and held["attack_session_recall"] == 1/101
    assert held["session_fpr_upper_95"] < .01
    assert report["failed_checks"] == {"cross_dataset": ["attack_session_recall"]}
    assert report["evaluation_status"] == "rejected"


@pytest.mark.parametrize("split", ["calibration", "temporal_test", "cross_dataset"])
def test_session_recall_floor_applies_to_each_split(split):
    metrics = {name: dict(fpr_upper_95=.01, session_fpr_upper_95=.01,
                          recall=.1, attack_session_recall=.1)
               for name in ("calibration", "temporal_test", "cross_dataset")}
    assert training.release_failures(metrics) == {}
    for value in (.099, None, True, float("nan")):
        metrics[split]["attack_session_recall"] = value
        assert training.release_failures(metrics) == {split: ["attack_session_recall"]}
