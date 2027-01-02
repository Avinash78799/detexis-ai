"""Offline redacted URL specialist. Writes aggregate counts only."""
import base64
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
import sys

import numpy as np
import pyarrow.parquet as pq
from sklearn.feature_extraction.text import HashingVectorizer
from sklearn.linear_model import SGDClassifier

from app import advisory
from heldout_v15 import project_pair, DIGEST
from replay_classifier import LINE, file_hash

TRAIN = "569911cecf816c176eba513a4161a17c939bdc9e8ebf2c0f3cf91ef659b2b2d1"
LABELS = {"benign", "rce", "ssrf"}


def rows(files, waf=False):
    if not files:
        raise ValueError("No input files")
    cols = ["url", "label"] if waf else ["raw_bytes_b64", "family"]
    for file in files:
        for batch in pq.ParquetFile(file).iter_batches(2048, columns=cols):
            for target, label in zip(*[col.to_pylist() for col in batch.columns]):
                if waf:
                    label = {"normal": "benign", "anomalous": "attack"}[label]
                elif label in LABELS:
                    line = base64.b64decode(target).partition(b"\n")[0].strip()
                    match = LINE.fullmatch(line)
                    target = match[1].decode(errors="replace") if match else ""
                else:
                    continue
                pair = project_pair(target)
                yield label, pair, "?".join(pair).lower() if pair else None


def fit(source, vectorizer):
    if file_hash(source) != TRAIN:
        raise ValueError("Unexpected training shard")
    labels = defaultdict(set)
    for label, _, key in rows([source]):
        if key:
            labels[key].add(int(label != "benign"))
    train, calibration = [], []
    for key, values in labels.items():
        if len(values) == 1:
            part = calibration if sha256(key.encode()).digest()[0] < 51 else train
            part.append((key, next(iter(values))))
    model = SGDClassifier(loss="log_loss", alpha=1e-5, class_weight="balanced",
                          max_iter=40, random_state=42)
    model.fit(vectorizer.transform([k for k, _ in train]), [y for _, y in train])
    normal = [k for k, y in calibration if not y]
    scores = model.decision_function(vectorizer.transform(normal))
    cutoff = max(0., float(np.quantile(scores, .999, method="higher")))
    return model, cutoff, set(labels), dict(train=len(train), calibration=len(calibration),
        normal_calibration=len(normal), conflicts=len(labels)-len(train)-len(calibration))


def run(root):
    data = root / "ml-datasets/shield-v2"
    waf = root / "ml15/heldout.parquet"
    if file_hash(waf) != DIGEST:
        raise ValueError("Unexpected WAF shard")
    vec = HashingVectorizer(analyzer="char", ngram_range=(3, 5), n_features=2**18,
                            alternate_sign=False, lowercase=False, binary=True)
    clf, threshold, seen, sizes = fit(data / "fit-train-00005.parquet", vec)
    baseline = advisory.load()
    result = dict(split=sizes, cutoff=threshold, strict_cutoff=threshold + 2.0, baseline=baseline["version"],
                  automatic_alerts=False)
    for name, files in [
        ("validation", sorted((root / "microdata-validation-v9").glob("audit-test-*.parquet"))),
        ("test", sorted(data.glob("audit-test-*.parquet"))),
        ("waf", [waf]),
    ]:
        counts = defaultdict(Counter)
        groups = defaultdict(Counter)
        for label, pair, key in rows(files, name == "waf"):
            counts[label]["total"] += 1
            if not key:
                counts[label]["invalid"] += 1
            elif key in seen:
                counts[label]["seen"] += 1
            else:
                groups[pair][label] += 1
        pairs = list(groups)
        for i in range(0, len(pairs), 1024):
            batch = pairs[i:i+1024]
            scores = clf.decision_function(vec.transform(["?".join(p).lower() for p in batch]))
            for pair, score in zip(batch, scores):
                old = advisory.score(baseline, advisory.describe(*pair)) > baseline["threshold"]
                for label, n in groups[pair].items():
                    row = counts[label]
                    row["evaluated"] += n
                    row["distinct"] += 1
                    row["baseline"] += n * int(old)
                    row["specialist"] += n * int(score > threshold)
                    row["strict"] += n * int(score > threshold + 2.0)
                    row["union"] += n * int(old or score > threshold)
        result[name] = counts
        print(name, counts, file=sys.stderr, flush=True)
    return result


if __name__ == "__main__":
    print(json.dumps(run(Path(sys.argv[1])), indent=2))
