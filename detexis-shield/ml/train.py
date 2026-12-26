"""Train/evaluate trusted canonical JSONL records; never invent dataset metrics."""
import argparse
import hashlib
import json
import math
import re
import sys
import uuid
from bisect import bisect_right
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path

from detexis_shield.features import FEATURE_SCHEMA_VERSION, extract_features

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))
from app.ml_features import BASE as NAMES, URL, upper_fpr, vector


def timestamp(value):
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        raise ValueError("timestamps must include a timezone")
    return parsed.astimezone(timezone.utc)


class ReviewAudit:
    """Check Shield exports without sharing identifiers in the metrics report."""
    def __init__(self):
        self.sessions = {}
        self.sites = {}
        self.events = set()

    def add(self, row):
        source = row.get("session_source")
        if source == "daily_ip_proxy" or (row.get("provenance") == "operator-reviewed site telemetry"
                                          and source != "application_session"):
            raise ValueError("daily IP groups cannot validate application sessions")
        if source != "application_session":
            if "site_fingerprint" in row or "event_fingerprint" in row:
                raise ValueError("review fingerprints require application session provenance")
            return  # Public sources may reuse local session identifiers across datasets.
        site, event, session = (row.get(field) for field in
                                ("site_fingerprint", "event_fingerprint", "session_id"))
        if not all(isinstance(v, str) and re.fullmatch("[a-f0-9]{64}", v) for v in (site, event, session)):
            raise ValueError("missing or malformed review fingerprints; re-export the reviewed records")
        dataset = row["dataset"]
        if self.sessions.setdefault(session, (site, dataset)) != (site, dataset):
            raise ValueError("same application session appears under multiple dataset names or sites")
        if self.sites.setdefault(site, dataset) != dataset:
            raise ValueError("same Shield site appears under multiple dataset names")
        if event in self.events:
            raise ValueError("duplicate reviewed event; check overlapping review windows")
        self.events.add(event)


def prepare(rows, held_out_dataset, names=NAMES):
    if not rows or not held_out_dataset:
        raise ValueError("request records and a separate cross-dataset holdout are required")
    review = ReviewAudit()
    for row in rows:
        if type(row["label"]) is not int or row["label"] not in (0, 1) or not row["session_id"] or not row["dataset"]:
            raise ValueError("label, session_id and dataset provenance are required")
        review.add(row)
        row["_time"] = timestamp(row["ts"])
        features = extract_features(row["path"], row["query_redacted"])
        row["_x"] = vector(features, names, row["path"], row["query_redacted"])
    main = sorted([r for r in rows if r["dataset"] != held_out_dataset], key=lambda r: r["_time"])
    cross = [r for r in rows if r["dataset"] == held_out_dataset]
    if len(main) < 20 or not cross:
        raise ValueError("not enough primary and cross-dataset records")
    cut1, cut2 = main[int(len(main) * .6)]["_time"], main[int(len(main) * .8)]["_time"]
    groups = {}
    for row in main:
        key = (row["dataset"], row["session_id"])
        groups.setdefault(key, []).append(row)
    partitions = [[], [], []]
    purged = 0
    for group in groups.values():
        positions = {0 if r["_time"] < cut1 else 1 if r["_time"] < cut2 else 2 for r in group}
        if len(positions) != 1:
            purged += len(group)  # Sessions crossing time boundaries are excluded.
        else:
            partitions[positions.pop()].extend(group)
    if any(not partition for partition in partitions):
        raise ValueError("temporal partitions empty after session purge")
    # Report exact request representations that occur across split boundaries.
    fingerprints = []
    for partition in [*partitions, cross]:
        fingerprints.append({hashlib.sha256(json.dumps([r["path"], r["query_redacted"]], ensure_ascii=True).encode()).hexdigest() for r in partition})
    # Real sites legitimately repeat URLs. Report overlap; do not silently delete benign traffic.
    overlap = {f"{a}-{b}": len(fingerprints[a] & fingerprints[b]) for a in range(4) for b in range(a + 1, 4)}
    return *partitions, cross, {"reviewed_sites": len(review.sites), "reviewed_events": len(review.events),
                              "purged_session_rows": purged, "duplicate_request_overlap": overlap,
                              "temporal_cutoffs": [cut1.isoformat(), cut2.isoformat()]}


def checked_scores(labels, probabilities):
    labels, probabilities = list(labels), list(probabilities)
    if not labels or len(labels) != len(probabilities):
        raise ValueError("labels and probabilities must be nonempty and have equal lengths")
    if any(type(label) is not int or label not in (0, 1) for label in labels):
        raise ValueError("evaluation labels must be integer 0 or 1")
    probabilities = [float(value) for value in probabilities]
    if any(not math.isfinite(value) or not 0 <= value <= 1 for value in probabilities):
        raise ValueError("probabilities must be finite and between zero and one")
    return labels, probabilities


def metrics(labels, probabilities, threshold):
    labels, probabilities = checked_scores(labels, probabilities)
    if not math.isfinite(threshold) or not 0 <= threshold <= 1:
        raise ValueError("invalid operating threshold")
    tp = fp = tn = fn = 0
    for label, probability in zip(labels, probabilities):
        alert = probability > threshold
        tp += int(label == 1 and alert)
        fp += int(label == 0 and alert)
        tn += int(label == 0 and not alert)
        fn += int(label == 1 and not alert)
    return {"tp": tp, "fp": fp, "tn": tn, "fn": fn, "fpr": fp/(fp+tn) if fp+tn else None,
            "fpr_upper_95": upper_fpr(fp, fp+tn), "recall": tp/(tp+fn) if tp+fn else None,
            "alerts_per_1000_requests": 1000*(tp+fp)/len(labels) if labels else None}


def choose_threshold(labels, probabilities, target):
    if not 0 < target < 1:
        raise ValueError("invalid target FPR")
    labels, probabilities = checked_scores(labels, probabilities)
    benign = sorted(probability for label, probability in zip(labels, probabilities) if label == 0)
    candidates = sorted({0.0, 1.0, *(float(p) for p in probabilities)})
    for value in candidates:
        # Strict `score > threshold` means ties at the threshold do not alert.
        # Binary search counts the benign scores above it without rescanning all
        # records for every candidate: O(n log n), instead of quadratic work.
        false_positives = len(benign) - bisect_right(benign, value)
        if upper_fpr(false_positives, len(benign)) <= target:
            return value
    raise ValueError("insufficient benign calibration evidence for target FPR")


def session_maxima(rows, probabilities, wanted_label):
    labels, probabilities = checked_scores((row["label"] for row in rows), probabilities)
    maxima = {}
    for row, label, score in zip(rows, labels, probabilities):
        if label == wanted_label:
            key = (row["dataset"], row["session_id"])
            maxima[key] = max(maxima.get(key, 0), score)
    return list(maxima.values())


def benign_session_scores(rows, probabilities):
    return session_maxima(rows, probabilities, 0)


def attack_session_metrics(rows, probabilities, threshold):
    scores = session_maxima(rows, probabilities, 1)
    detected = sum(score > threshold for score in scores)
    return {"attack_sessions": len(scores), "detected_attack_sessions": detected,
            "attack_session_recall": detected / len(scores) if scores else None}


def session_metrics(scores, threshold):
    false_positive = sum(score > threshold for score in scores)
    count = len(scores)
    return {"false_positive_sessions": false_positive, "benign_sessions": count,
            "session_fpr": false_positive / count if count else None,
            "session_fpr_upper_95": upper_fpr(false_positive, count)}


def session_preflight(rows, cross_dataset, target=.01):
    """Check data sufficiency after the actual time split, without fitting a model."""
    if not 0 < target <= .01:
        raise ValueError("expected a false-positive target in (0, 0.01]")
    fit, calibration, test, cross, audit = prepare(rows, cross_dataset)
    # At zero false positives the Wilson upper bound is z² / (n + z²).
    minimum = math.ceil(1.959963984540054 ** 2 * (1 - target) / target)
    report = {"reviewed_sites": audit["reviewed_sites"], "reviewed_events": audit["reviewed_events"],
              "purged_session_rows": audit["purged_session_rows"],
              "minimum_benign_sessions_at_zero_fp": minimum,
              "training_has_both_labels": {r["label"] for r in fit} == {0, 1},
              "splits": {}}
    for name, part in (("calibration", calibration), ("temporal_test", test), ("cross_dataset", cross)):
        benign = len(benign_session_scores(part, [0.] * len(part)))
        attacks = sum(r["label"] for r in part)
        report["splits"][name] = {
            "attack_requests": attacks, "benign_sessions": benign,
            "attack_sessions": len({(r["dataset"], r["session_id"]) for r in part if r["label"]}),
            "additional_benign_sessions_at_zero_fp": max(0, minimum - benign),
            "best_possible_session_upper_95": upper_fpr(0, benign),
        }
    report["counts_sufficient"] = report["training_has_both_labels"] and all(
        s["attack_requests"] > 0 and s["best_possible_session_upper_95"] <= target
        for s in report["splits"].values())
    return report


def fit_url_model(x, y):
    """Increase representation of rare syntax using training features only."""
    import numpy as np
    from xgboost import XGBClassifier

    x = np.asarray(x)
    # Apply identical weights to both labels to keep benign counterexamples.
    tag, handler, call, context, chain = x[:, -5:].T
    rare = (tag + handler + call + chain) > 0
    model = XGBClassifier(n_estimators=180, max_depth=4, learning_rate=.08,
                          colsample_bytree=.65, random_state=42, n_jobs=1)
    return model.fit(x, y, sample_weight=np.where(rare, 12., 1.))


def fit_pair(fit, additions, calibration, target):
    from app.ml_pair import Pair
    if not additions:
        raise ValueError("Paired training requires supplemental examples")
    models = [fit_url_model(*zip(*data)) for data in (fit, fit + additions)]
    x, y = zip(*calibration)
    cutoffs = [choose_threshold(y, model.predict_proba(list(x))[:, 1], target)
               for model in models]
    return Pair(models, cutoffs)


def supplemental_vectors(rows, supplemental):
    """Keep supplemental records out of all release metrics and remove repeated inputs."""
    reserved = {(r["path"], r["query_redacted"]) for r in rows}
    existing = {r["dataset"] for r in rows}
    review = ReviewAudit()
    for row in rows:
        review.add(row)
    labels = {}
    for record in supplemental:
        review.add(record)
        pair = record["path"], record["query_redacted"]
        label = record["label"]
        if not record["dataset"] or record["dataset"] in existing:
            raise ValueError("Supplement must be from a distinct training source")
        if type(label) is not int or label not in (0, 1):
            raise ValueError("Invalid supplement label")
        if pair not in reserved:
            labels.setdefault(pair, set()).add(label)
    return [(vector(extract_features(*pair), URL, *pair), next(iter(values)))
            for pair, values in labels.items() if len(values) == 1]


def train(rows, output, cross_dataset, target_fpr=.01, model_kind="logistic", min_recall=.1, url_features=False, supplement=None):
    paired = model_kind == "paired"
    if supplement is not None and not paired:
        raise ValueError("Supplement only supported by paired training")
    url_features = url_features or paired
    if not 0 < target_fpr < 1 or not 0 <= min_recall <= 1:
        raise ValueError("invalid evaluation thresholds")
    if target_fpr > .01 or min_recall < .10:
        raise ValueError("Model release criteria cannot be relaxed")
    output = Path(output)
    if output.exists() and any(output.iterdir()):
        raise ValueError("use a new, empty artifact directory for each model version")
    import joblib
    from sklearn.linear_model import LogisticRegression
    from sklearn.pipeline import make_pipeline
    from sklearn.preprocessing import StandardScaler

    names = URL if url_features else NAMES
    fit, calibration, test, cross, audit = prepare(rows, cross_dataset, names)
    if {r["label"] for r in fit} != {0, 1}:
        raise ValueError("training must contain both classes")
    x = [r["_x"] for r in fit]
    y = [r["label"] for r in fit]
    if paired:
        extra = supplemental_vectors(rows, supplement or [])
        model = fit_pair(list(zip(x, y)), extra,
                         [(r["_x"], r["label"]) for r in calibration], target_fpr)
        audit["supplement_rows_used"] = len(extra)
        audit["supplement_sha256"] = hashlib.sha256(json.dumps([
            [r["dataset"], r["path"], r["query_redacted"], r["label"]]
            for r in supplement]).encode()).hexdigest()
        audit["component_cutoffs"] = model.cutoffs
    elif model_kind == "xgboost" and url_features:
        model = fit_url_model(x, y)
    elif model_kind == "xgboost":
        from xgboost import XGBClassifier
        model = XGBClassifier(n_estimators=100, max_depth=3, learning_rate=.05, random_state=42, n_jobs=1).fit(x, y)
    elif model_kind == "logistic":
        model = make_pipeline(StandardScaler(), LogisticRegression(class_weight="balanced", random_state=42, max_iter=1000)).fit(x, y)
    else:
        raise ValueError("unsupported model")
    @lru_cache(maxsize=8192)
    def single_probability(values):
        # Matrix and single-row dot products can round differently at a strict cutoff.
        return float(model.predict_proba([list(values)])[0][1])

    def scores(partition):
        if model_kind == "logistic":
            return [single_probability(tuple(r["_x"])) for r in partition]
        inputs = [r["_x"] for r in partition]
        return model.scores(inputs) if paired else model.predict_proba(inputs)[:, 1]

    calibration_prob = scores(calibration)
    request_threshold = choose_threshold([r["label"] for r in calibration], calibration_prob, target_fpr)
    session_scores = benign_session_scores(calibration, calibration_prob)
    if upper_fpr(0, len(session_scores)) > target_fpr:
        raise ValueError("insufficient distinct benign calibration sessions for target FPR")
    session_threshold = choose_threshold([0] * len(session_scores), session_scores, target_fpr)
    threshold = max(request_threshold, session_threshold, .5 if paired else 0)
    evaluations = {}
    for name, partition in [("calibration", calibration), ("temporal_test", test), ("cross_dataset", cross)]:
        probabilities = calibration_prob if partition is calibration else scores(partition)
        evaluations[name] = {
            **metrics([r["label"] for r in partition], probabilities, threshold),
            **session_metrics(benign_session_scores(partition, probabilities), threshold),
            **attack_session_metrics(partition, probabilities, threshold),
        }
    validated = all(m["fpr_upper_95"] <= target_fpr and m["session_fpr_upper_95"] <= target_fpr
                    and m["recall"] is not None and m["recall"] >= min_recall for m in evaluations.values())
    metadata = {"schema_version": FEATURE_SCHEMA_VERSION, "feature_names": names,
                "evaluation_mode": "single_request" if model_kind == "logistic" else "tree_batch",
                "threshold": threshold, "target_fpr": target_fpr, "min_recall": min_recall,
                "model_version": str(uuid.uuid4()), "model_kind": model_kind,
                "evaluation_status": "validated" if validated else "rejected",
                "metrics": evaluations, "audit": audit,
                "fpr_bound_method": "Wilson 95%; assumes independent trials within each reported unit",
                "session_fpr_definition": "At least one benign request flagged in a session containing benign traffic",
                "training_records": len(fit), "cross_dataset_name": cross_dataset,
                "dataset_sha256": hashlib.sha256(json.dumps([
                    [r["path"], r["query_redacted"], r["ts"], r["session_id"], r["dataset"], r["label"],
                     r.get("site_fingerprint"), r.get("event_fingerprint")]
                    for r in rows], sort_keys=True).encode()).hexdigest()}
    output.mkdir(parents=True, exist_ok=True)
    if validated:
        model_path = output / "model.joblib"
        joblib.dump(model, model_path)
        metadata["model_sha256"] = hashlib.sha256(model_path.read_bytes()).hexdigest()
    (output / "metadata.json").write_text(json.dumps(metadata, indent=2), encoding="utf-8")
    return metadata


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("records", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--cross-dataset", required=True)
    parser.add_argument("--target-fpr", type=float, default=.01)
    parser.add_argument("--model", choices=["logistic", "xgboost", "paired"], default="logistic")
    parser.add_argument("--url-features", action="store_true")
    parser.add_argument("--supplement", type=Path)
    args = parser.parse_args()
    supplement = ([json.loads(line) for line in args.supplement.read_text(encoding="utf-8").splitlines()
                   if line.strip()] if args.supplement else None)
    records = [json.loads(line) for line in args.records.read_text(encoding="utf-8").splitlines() if line.strip()]
    print(json.dumps(train(records, args.output, args.cross_dataset, args.target_fpr, args.model, url_features=args.url_features, supplement=supplement), indent=2))
