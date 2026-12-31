"""Score frozen candidates on unseen redacted URLs from WAF Data v2 heldout."""
from collections import Counter
import json
from pathlib import Path
import sys

import numpy as np
import pyarrow.parquet as pq
from xgboost import XGBClassifier

from standalone_v14 import features as old_features, file_hash, load_requests, metrics, partitions, project
from standalone_v15 import features

DIGEST = "8a9fb198761f9646cf346e465387a5da1ec26fe1057c69879e265f2b1980095b"


def project_pair(target):
    if not target or len(target) > 8192:
        return None
    try:
        data = project({"target": target, "ua": ""})
    except ValueError:
        return None
    return data["path"], data["query_redacted"]


def group(rows, seen):
    counts, unique = Counter(), {}
    for target, label in rows:
        counts["total"] += 1
        pair = project_pair(target)
        if pair is None or label not in ("normal", "anomalous"):
            counts["excluded"] += 1
        elif pair in seen:
            counts["overlap"] += 1
        else:
            unique.setdefault(pair, set()).add(int(label == "anomalous"))
    counts["conflicting_pairs"] = sum(len(y) > 1 for y in unique.values())
    return counts, [(pair, next(iter(y))) for pair, y in unique.items() if len(y) == 1]


def heldout_sample(root, source, fit, calibration, tests):
    seen = {pair for rows in (fit, calibration, *(r for _, r in tests)) for pair, _ in rows}
    for path in [root/"fit-train-00005.parquet", *root.glob("audit-test-*.parquet")]:
        seen.update(project_pair(target) for _, target, _ in load_requests(path))
    rows = ((r["url"], r["label"]) for b in pq.ParquetFile(source).iter_batches(
        batch_size=2048, columns=["url", "label"]) for r in b.to_pylist())
    return group(rows, seen)


def audit(root, source, old, new):
    if file_hash(source) != DIGEST:
        raise ValueError("Unexpected split")
    _, fit, calibration, tests = partitions(root, lambda p, q: (p, q))
    counts, sample = heldout_sample(root, source, fit, calibration, tests)
    report = dict(source_sha256=DIGEST, counts=counts, unique=len(sample), alert_eligible=False)
    print(counts, len(sample), flush=True)
    for version, folder, encode in [("v14", old, old_features), ("v15", new, features)]:
        ref = json.loads(Path(__file__).with_name(version + "-results.json").read_text())
        if file_hash(folder/"candidate.json") != ref["model_sha256"]:
            raise ValueError("Unexpected model")
        model = XGBClassifier(n_jobs=1)
        model.load_model(folder/"candidate.json")
        scores = []
        for start in range(0, len(sample), 2048):
            x = np.asarray([encode(*p) for p, _ in sample[start:start+2048]], dtype=np.float32)
            scores.extend(model.predict_proba(x)[:, 1])
        report[version] = metrics([y for _, y in sample], scores, ref["threshold"])
        print(version, report[version], flush=True)
    (new/"heldout.json").write_text(json.dumps(report, indent=2) + "\n")


if __name__ == "__main__":
    audit(*(Path(x) for x in sys.argv[1:]))
