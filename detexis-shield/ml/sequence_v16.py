"""Sequence classifier experiment. Train only on earlier LogAtlas traffic."""
from collections import Counter
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory

import numpy as np
from xgboost import XGBClassifier

from sequence_data import ROW, build
from app.ml_features import upper_fpr

DTYPE = np.dtype([("source","<u8"), ("path","<u8"), ("time","<u4"), ("post","u1"),
                  ("query","u1"), ("asset","u1"), ("status","u1"), ("label","u1"),
                  ("session","<i4")])
assert DTYPE.itemsize == ROW.size


def prefixes(rows):
    """File order breaks timestamp ties. Counters reset each UTC minute."""
    rows = rows[np.lexsort((rows["time"], rows["source"]))]
    if not len(rows):
        return
    times = rows["time"]
    minutes = times // 60
    sources = rows["source"]
    reset = np.r_[True, (minutes[1:] != minutes[:-1]) | (sources[1:] != sources[:-1])]
    index = np.arange(len(rows), dtype=np.int32)
    start = np.maximum.accumulate(np.where(reset, index, 0))

    # Stable order makes only the first occurrence of each path a new visit.
    order = np.lexsort((rows["path"], start))
    paths = rows["path"][order]
    new = np.empty(len(rows), dtype=bool)
    new[order] = np.r_[True, (start[order[1:]] != start[order[:-1]]) | (paths[1:] != paths[:-1])]

    def count(field):
        total = np.r_[0, np.cumsum(field, dtype=np.int32)]
        return np.minimum(128, total[1:] - total[start])

    gap = np.r_[0, np.diff(times)]
    gap[reset] = 0
    matrix = np.column_stack((np.minimum(index-start+1, 128), count(new),
        np.minimum(gap, 15), np.minimum(times-times[start], 30),
        count(rows["status"] >= 4), count(rows["post"]), count(rows["asset"]),
        count(rows["query"]), rows["status"], rows["post"], rows["asset"], rows["query"])).astype(np.uint8)
    for i in range(0, len(rows), 8192):
        block = slice(i, i+8192)
        yield from zip(map(tuple, matrix[block].tolist()), rows["label"][block].tolist(),
                       rows["session"][block].tolist(), reset[block].tolist())


def shards(folder, part, count):
    total = 0
    for path in sorted(folder.glob(part + "-*.bin")):
        if path.stat().st_size % ROW.size:
            raise ValueError("Truncated data")
        rows = np.fromfile(path, dtype=DTYPE)
        total += len(rows)
        yield rows
    if total != count or not count:
        raise ValueError("Unexpected row count")


def fit(batches):
    weights = Counter()
    for rows in batches:
        for x, y, _, _ in prefixes(rows):
            weights[x, y] += 1
    keys = sorted(weights)
    x, y = zip(*keys)
    if set(y) != {0, 1}:
        raise ValueError("Both labels required")
    model = XGBClassifier(max_depth=4, n_estimators=90, learning_rate=.08, n_jobs=1,
                          random_state=42, tree_method="hist")
    model.fit(np.asarray(x, dtype=np.float32), y, sample_weight=[weights[k] for k in keys])
    return model


def scores(model, batches):
    for rows in batches:
        batch = []
        for record in prefixes(rows):
            batch.append(record)
            if len(batch) == 8192:
                yield from predict(model, batch)
                batch.clear()
        if batch:
            yield from predict(model, batch)


def predict(model, batch):
    matrix = np.asarray([v[0] for v in batch], dtype=np.float32)
    for score, (_, y, session, reset) in zip(model.predict_proba(matrix)[:, 1], batch):
        yield float(score), y, session, reset


def calibrate(stream):
    cutoff = .5
    negatives = 0
    for score, y, _, _ in stream:
        if not y:
            negatives += 1
            cutoff = max(cutoff, score)
    if upper_fpr(0, negatives) > .01:
        raise ValueError("Insufficient negative requests")
    return cutoff


def evaluate(stream, threshold):
    counts = Counter()
    sessions, flagged = set(), set()
    for score, y, session, reset in stream:
        if reset:
            seen, alerted = set(), set()
        counts["requests", y] += 1
        if y not in seen:
            counts["minutes", y] += 1
            seen.add(y)
        if session >= 0 and not y:
            sessions.add(session)
        if score > threshold:
            counts["hits", y] += 1
            if y not in alerted:
                counts["minutes_hit", y] += 1
                alerted.add(y)
            if session >= 0 and not y:
                flagged.add(session)
    if not all(counts["requests", y] for y in (0, 1)):
        raise ValueError("Missing evaluation class")
    return dict(requests={name: {k:counts[k,y] for k in ("requests","hits","minutes","minutes_hit")}
                          for y,name in enumerate(("normal","attack"))},
                recall=counts["hits",1]/counts["requests",1],
                fpr=counts["hits",0]/counts["requests",0],
                fpr_upper_95=upper_fpr(counts["hits",0], counts["requests",0]),
                normal_sessions=len(sessions) or None, flagged_sessions=len(flagged) if sessions else None,
                session_upper_95=upper_fpr(len(flagged),len(sessions)) if sessions else None)


def verify_counts(folder):
    counts = json.loads((folder/"ready.json").read_text())
    if set(counts) != {"fit", "calibration", "later", "external"}:
        raise ValueError("Missing split")
    for part, count in counts.items():
        sizes = [path.stat().st_size for path in folder.glob(part + "-*.bin")]
        if count <= 0 or any(n % ROW.size for n in sizes) or sum(sizes) != count * ROW.size:
            raise ValueError("Incomplete partition " + part)
    return counts


def run(folder):
    counts = verify_counts(folder)

    def batches(part):
        return shards(folder, part, counts[part])
    model = fit(batches("fit"))
    threshold = calibrate(scores(model, batches("calibration")))
    report = dict(alert_eligible=False, threshold=threshold, counts=counts)
    print("Calibrated", threshold, flush=True)
    for part in ("later", "external"):
        report[part] = evaluate(scores(model, batches(part)), threshold)
        print(part, report[part], flush=True)
    return report


if __name__ == "__main__":
    with TemporaryDirectory(prefix="shield-replay-") as tmp:
        folder = Path(tmp) / "shards"
        build(Path(sys.argv[1]), folder)
        report = run(folder)
    Path(sys.argv[2]).write_text(json.dumps(report, indent=2)+"\n")
