"""Offline aggregate evaluation. Only inert URL fields enter the classifier."""
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import sys
from urllib.parse import urlencode

import numpy as np
import pyarrow.parquet as pq
from sklearn.ensemble import GradientBoostingClassifier

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "backend"), str(ROOT / "sensor-sdk")]
from app.advisory import SCHEMA, describe, score
from audit_csic import project, file_hash
from train import choose_threshold, metrics


def read(path):
    if path.suffix == ".jsonl":
        for line in path.read_bytes().splitlines():
            row = json.loads(line)
            url = row["path"] + ("?" + urlencode(row["query"], doseq=True) if row["query"] else "")
            yield url, {"benign": 0, "malicious": 1}[row["label"]]
        return
    key = {"muneeb": "text", "secure": "request", "waf": "url"}[path.stem.split("-")[0]]
    for batch in pq.ParquetFile(path).iter_batches(8192, columns=[key, "label"]):
        for row in batch.to_pylist():
            url = row[key]
            if key == "text":
                url = url.partition("\n")[0].partition(" ")[2].rpartition(" HTTP/")[0]
            label = row["label"]
            if key == "request":
                label = int(label != 0)
            else:
                label = {"normal": 0, "anomalous": 1, "benign": 0, "malicious": 1}[label]
            yield url, label


def export(model, threshold):
    trees = []
    for estimator, in model.estimators_:
        t = estimator.tree_
        trees.append([[int(t.feature[i]), float(t.threshold[i]), int(t.children_left[i]),
                       int(t.children_right[i]), float(t.value[i, 0, 0] * model.learning_rate)]
                      for i in range(t.node_count)])
    return {"schema": SCHEMA, "version": "url-gbt-2", "trees": trees,
            "bias": 0.0, "threshold": threshold}


def partitions(root, encode=describe):
    report = {"alert_eligible": False, "inputs": {}, "results": {}}
    seen = set()

    def collect(name, sample=1):
        path = root / name
        counts = Counter()
        rows = []
        for url, label in read(path):
            counts["total"] += 1
            if not url or len(url) > 8192:
                counts["excluded"] += 1
                continue
            if sample > 1 and sha256(url.encode()).digest()[0] % sample:
                counts["unsampled"] += 1
                continue
            try:
                data = project({"target": url, "ua": ""})
            except ValueError:
                counts["excluded"] += 1
                continue
            path_query = (data["path"], data["query_redacted"])
            key = sha256(json.dumps(path_query).encode()).digest()
            if key in seen:
                counts["duplicate"] += 1
                continue
            seen.add(key)
            rows.append((encode(*path_query), label))
        report["inputs"][name] = {**counts, "used": len(rows), "sha256": file_hash(path)}
        return rows

    fit = collect("secure-train.parquet") + collect("muneeb-train.parquet")
    calibration = collect("secure-validation.parquet") + collect("waf-eval.parquet", 8)
    tests = [("secure", collect("secure-test.parquet")), ("bench", collect("bench-test.jsonl")),
             ("waf", collect("waf-test.parquet", 4))]
    # Reserve all previously evaluated inputs before adding a broader training sample.
    fit += collect("waf-train.parquet", 32)
    return report, fit, calibration, tests


def main(root, dest):
    report, fit, calibration, tests = partitions(root)
    x, y = zip(*fit)
    # Zero initial margin makes the JSON predictor independent of sklearn at runtime.
    model = GradientBoostingClassifier(init="zero", n_estimators=96, learning_rate=.12,
                                       max_depth=3, min_samples_leaf=12, random_state=42)
    model.fit(x, y)
    x, y = zip(*calibration)
    threshold = choose_threshold(y, model.predict_proba(x)[:, 1], .0005)
    artifact = export(model, threshold)
    report["threshold"] = threshold
    for name, rows in [("calibration", calibration), *tests]:
        x, y = zip(*rows)
        predictions = [score(artifact, v) for v in x]
        original = model.predict_proba(x)[:, 1]
        np.testing.assert_allclose(predictions, original, atol=1e-12, rtol=0)
        assert all((v > threshold) == (p > threshold) for v, p in zip(predictions, original))
        report["results"][name] = metrics(y, predictions, threshold)
        print(name, report["results"][name], flush=True)
    dest.mkdir(parents=True, exist_ok=True)
    path = dest / "advisory.json"
    path.write_bytes((json.dumps(artifact, separators=(",", ":")) + "\n").encode())
    report["model_sha256"] = file_hash(path)
    (dest / "advisory-results.json").write_bytes((json.dumps(report, indent=2) + "\n").encode())


if __name__ == "__main__":
    main(Path(sys.argv[1]), Path(sys.argv[2]))
