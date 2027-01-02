"""Offline source-label diagnostic only. Never emits a deployable model."""
from collections import defaultdict
import hashlib
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "sensor-sdk"))
from audit_csic import requests, project, file_hash
from train import NAMES, choose_threshold, metrics


def vector(features):
    return tuple(features[k] for k in NAMES)


def partition(x):
    # Keep identical model inputs together, including conflicting labels.
    digest = hashlib.sha256(json.dumps(x, separators=(",", ":")).encode()).digest()
    return ("fit", "fit", "fit", "calibration", "test")[int.from_bytes(digest, "big") % 5]


def run(root, observations):
    from sklearn.linear_model import LogisticRegression
    from sklearn.pipeline import make_pipeline
    from sklearn.preprocessing import StandardScaler
    from xgboost import XGBClassifier

    splits = defaultdict(list)
    files = {"normalTrafficTraining.txt": 0, "normalTrafficTest.txt": 0, "anomalousTrafficTest.txt": 1}
    hashes = {}
    for name, label in files.items():
        path = root / name
        hashes[name] = file_hash(path)
        with path.open("rb") as stream:
            for record in requests(stream):
                x = vector(project(record)["features"])
                splits[partition(x)].append((x, label))

    groups = defaultdict(list)
    for label, features in json.loads(observations.read_text()):
        groups[label].append(vector(features))

    report = {"deployable": False, "labels": "CSIC normal vs anomalous, CIC flow association only",
              "sha256": hashes, "cic_observations_sha256": file_hash(observations),
              "target": 0.01, "features": NAMES, "splits": {}, "models": {}}
    for name, rows in splits.items():
        report["splits"][name] = {"rows": len(rows), "distinct_inputs": len({x for x, _ in rows})}

    fit_x, fit_y = zip(*splits["fit"])
    cal_x, cal_y = zip(*splits["calibration"])
    test_x, test_y = zip(*splits["test"])
    for name, model in [
        ("logistic", make_pipeline(StandardScaler(), LogisticRegression(
            class_weight="balanced", random_state=42, max_iter=1000))),
        ("xgboost", XGBClassifier(n_estimators=100, max_depth=3, learning_rate=.05,
                                  random_state=42, n_jobs=1)),
    ]:
        model.fit(list(fit_x), list(fit_y))

        def scores(xs):
            return model.predict_proba(list(xs))[:, 1].tolist()

        threshold = choose_threshold(cal_y, scores(cal_x), report["target"])
        results = {"threshold": threshold, "csic": metrics(test_y, scores(test_x), threshold),
                   "cic": {}}
        for label, xs in groups.items():
            results["cic"][label] = {"rows": len(xs), "flagged": sum(p > threshold for p in scores(xs))}
        report["models"][name] = results
    return report


if __name__ == "__main__":
    print(json.dumps(run(Path(sys.argv[1]), Path(sys.argv[2])), indent=2))
