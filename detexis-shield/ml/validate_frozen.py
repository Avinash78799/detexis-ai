"""Review the exact installed URL model with fixed weights and threshold."""
import argparse
import hashlib
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "ml"), str(ROOT / "backend"), str(ROOT / "sensor-sdk")]

import train
from app import advisory
from app.ml_features import URL_V1


def evaluate(rows, independent):
    if not rows or any(row.get("session_source") != "application_session" or
                       row.get("provenance") != "operator-reviewed site telemetry" for row in rows):
        raise ValueError("Use reviewed application-session exports from independent sites")
    reserved, calibration, temporal, external, audit = train.prepare(rows, independent)
    if audit["reviewed_sites"] < 2 or {r["label"] for r in reserved} != {0, 1}:
        raise ValueError("Need separate sites and both labels in the primary development window")
    model = advisory.load()
    threshold = model["threshold"]
    metrics = {}
    for name, part in (("calibration", calibration), ("temporal_test", temporal), ("cross_dataset", external)):
        scores = [advisory.score(model, advisory.describe(r["path"], r["query_redacted"])) for r in part]
        metrics[name] = {
            **train.metrics([r["label"] for r in part], scores, threshold),
            **train.session_metrics(train.benign_session_scores(part, scores), threshold),
            **train.attack_session_metrics(part, scores, threshold),
        }
    passed = all(m["fpr_upper_95"] <= .01 and m["session_fpr_upper_95"] <= .01
                 and m["recall"] is not None and m["recall"] >= .10 for m in metrics.values())
    return {
        "model_kind": "frozen_url", "model_version": model["version"], "model_sha256": advisory.DIGEST,
        "evaluation_mode": "reviewed_application_sessions", "schema_version": train.FEATURE_SCHEMA_VERSION,
        "feature_names": URL_V1, "reserved_rows": len(reserved), "threshold": threshold,
        "target_fpr": .01, "min_recall": .10, "evaluation_status": "validated" if passed else "rejected",
        "metrics": metrics, "audit": audit,
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("records", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--cross-dataset", required=True)
    args = parser.parse_args()
    data = args.records.read_bytes()
    report = evaluate([json.loads(line) for line in data.splitlines() if line.strip()], args.cross_dataset)
    report["dataset_sha256"] = hashlib.sha256(data).hexdigest()
    accepted = report["evaluation_status"] == "validated"
    args.output.mkdir(parents=True, exist_ok=False)
    destination = args.output / ("metadata.json" if accepted else "rejected.json")
    destination.write_text(json.dumps(report, indent=2, allow_nan=False), encoding="utf-8")
    print(json.dumps({"status": report["evaluation_status"], "metrics": report["metrics"]}, indent=2))
    raise SystemExit(0 if accepted else 1)
