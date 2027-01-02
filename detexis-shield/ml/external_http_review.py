"""Read the pinned dataset-web-attack test partition. Emit only aggregate counts."""
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
import re
import sys

import pyarrow.parquet as pq

from evaluate_sessions import classify, project
from app.rules import RULESET_RELEASE, evaluate
from app import advisory

DIGEST = "e83fb730223d0a1461887aca86c3ae6c3fc6ee1b5c0c22fd6274f2a9ae169f2a"


def review(path, training_root=None):
    if sha256(path.read_bytes()).hexdigest() != DIGEST:
        raise ValueError("Unexpected test partition")
    counts = defaultdict(Counter)
    groups = defaultdict(set)
    if training_root:
        from compare_supplement import prepare_experiment
        from replay_classifier import encode
        from train import fit_pair, choose_threshold
        fit, additions, calibration, _, _ = prepare_experiment(training_root)
        pair = fit_pair(fit, additions, calibration, .0005)
        x, y = zip(*calibration)
        pair.threshold = max(.5, choose_threshold(y, pair.scores(x), .0005))
        used = {tuple(v) for v, _ in fit + additions + calibration}
    for row in pq.read_table(path, columns=["raw_request", "label"]).to_pylist():
        label = row["label"] or "unlabeled"
        stats = counts[label]
        stats["total"] += 1
        request = row["raw_request"]
        match = re.match(r"([A-Z]+) (/\S{0,8191}) HTTP/[0-9.]+\r?\n", request)
        if not match or label == "unlabeled":
            continue
        method, target = match.groups()
        flag = classify(target)
        if flag is None:
            continue
        data = project({"target": target, "ua": ""})
        p, q = data["path"], data["query_redacted"]
        groups[label].add((p, q))
        stats["scored"] += 1
        stats["advisory_flags"] += int(flag)
        hits = {f.rule_id for f in evaluate(p, q, method=method)}
        stats["rule_flags"] += int(bool(hits))
        stats["execution_flags"] += int(bool(hits & {"command_injection", "code_execution_probe"}))
    if training_root:
        for label, targets in groups.items():
            fresh = {tuple(encode(p, q)) for p, q in targets} - used
            counts[label]["novel_vectors"] = len(fresh)
            counts[label]["paired_flags_on_novel_vectors"] = (
                int((pair.scores(list(fresh)) > pair.threshold).sum()) if fresh else 0)
    return dict(alert_eligible=False, source_sha256=DIGEST, rules_release=RULESET_RELEASE,
                model=advisory.load()["version"], counts=counts,
                normal_targets=len(groups["normal"]), anomalous_targets=len(groups["anomalous"]),
                ambiguous_targets=len(groups["normal"] & groups["anomalous"]))


if __name__ == "__main__":
    print(json.dumps(review(Path(sys.argv[1]), Path(sys.argv[2]) if len(sys.argv) > 2 else None), indent=2))
