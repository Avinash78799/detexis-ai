"""Conservative operating point derived exclusively from calibration negatives."""
from pathlib import Path
import json
import sys

import numpy as np
from xgboost import XGBClassifier

from heldout_v15 import DIGEST, heldout_sample
from standalone_v14 import file_hash, metrics, partitions
from standalone_v15 import features


def strict_cutoff(labels, scores):
    if len(labels) != len(scores) or set(labels) != {0, 1}:
        raise ValueError("Incomplete calibration")
    return float(max(s for y, s in zip(labels, scores) if y == 0))


def run(root, folder):
    reference = json.loads(Path(__file__).with_name("v15-results.json").read_text())
    source = folder / "heldout.parquet"
    if file_hash(source) != DIGEST or file_hash(folder/"candidate.json") != reference["model_sha256"]:
        raise ValueError("Unexpected input")
    model = XGBClassifier(n_jobs=1)
    model.load_model(folder/"candidate.json")

    def score(rows):
        for start in range(0, len(rows), 2048):
            x = np.asarray([features(*p) for p, _ in rows[start:start+2048]], dtype=np.float32)
            yield from model.predict_proba(x)[:, 1]

    _, fit, calibration, tests = partitions(root, lambda p, q: (p, q))
    labels = [y for _, y in calibration]
    predictions = list(score(calibration))
    cutoff = strict_cutoff(labels, predictions)
    result = dict(alert_eligible=False, model_sha256=reference["model_sha256"],
                  threshold=cutoff, calibration=metrics(labels, predictions, cutoff))
    print(result, flush=True)
    for name, rows in tests:
        result[name] = metrics([y for _, y in rows], list(score(rows)), cutoff)
        print(name, result[name], flush=True)
    counts, sample = heldout_sample(root, source, fit, calibration, tests)
    result["counts"] = counts
    result["heldout"] = metrics([y for _, y in sample], list(score(sample)), cutoff)
    print(result["heldout"], flush=True)
    (folder/"strict.json").write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    run(Path(sys.argv[1]), Path(sys.argv[2]))
