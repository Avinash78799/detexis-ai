"""Evaluate the frozen v14 candidate on owner-reviewed sessions, without promoting it."""
import argparse
import json
from pathlib import Path

import numpy as np
from xgboost import XGBClassifier

from standalone_v14 import features, file_hash
from train import (prepare, metrics, session_metrics, attack_session_metrics,
                   benign_session_scores)


def evaluate(rows, independent, predict, threshold):
    if not rows or any(row.get("session_source") != "application_session" or
                       row.get("provenance") != "operator-reviewed site telemetry" for row in rows):
        raise ValueError("Reviewed application session exports are required")
    reserved, calibration, temporal, external, audit = prepare(rows, independent)
    if audit["reviewed_sites"] < 2 or {r["label"] for r in reserved} != {0, 1}:
        raise ValueError("Separate sites and both primary labels are required")
    results = {}
    for name, part in (("calibration", calibration), ("temporal_test", temporal), ("cross_dataset", external)):
        labels = [r["label"] for r in part]
        if set(labels) != {0, 1}:
            raise ValueError("Missing class in " + name)
        scores = []
        for start in range(0, len(part), 2048):
            batch = part[start:start + 2048]
            matrix = np.asarray([features(r["path"], r["query_redacted"]) for r in batch], dtype=np.float32)
            scores.extend(predict(matrix))
        results[name] = {
            **metrics(labels, scores, threshold),
            **session_metrics(benign_session_scores(part, scores), threshold),
            **attack_session_metrics(part, scores, threshold),
        }
    passed = all(m["fpr_upper_95"] <= .01 and m["session_fpr_upper_95"] <= .01
                 and m["recall"] >= .10 for m in results.values())
    return dict(quality_passed=passed, audit=audit, metrics=results, threshold=threshold)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("model", type=Path)
    parser.add_argument("records", type=Path)
    parser.add_argument("--cross-dataset", required=True)
    args = parser.parse_args()
    reference = json.loads(Path(__file__).with_name("v14-results.json").read_text())
    if file_hash(args.model) != reference["model_sha256"]:
        raise ValueError("Model differs from the frozen candidate")
    model = XGBClassifier(n_jobs=1)
    model.load_model(args.model)
    with args.records.open(encoding="utf8") as f:
        rows = [json.loads(line) for line in f if line.strip()]
    result = evaluate(rows, args.cross_dataset, lambda x: model.predict_proba(x)[:, 1], reference["threshold"])
    result.update(model_sha256=reference["model_sha256"], dataset_sha256=file_hash(args.records))
    print(json.dumps(result, indent=2, allow_nan=False))
    raise SystemExit(0 if result["quality_passed"] else 1)
