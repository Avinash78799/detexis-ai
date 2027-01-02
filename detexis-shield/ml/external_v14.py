"""Compare frozen models on new, non-overlapping redacted URLs only."""
from collections import Counter
from pathlib import Path
import json
import sys

import numpy as np
import pyarrow.parquet as pq
from xgboost import XGBClassifier

from app import advisory
from compare_standalone import LINE
from standalone_v14 import features, file_hash, partitions, load_requests, project, metrics


def audit(root, folder, source, *, encode_pair=features):
    if file_hash(source) != "e83fb730223d0a1461887aca86c3ae6c3fc6ee1b5c0c22fd6274f2a9ae169f2a":
        raise ValueError("Unexpected external dataset revision")
    manifest = json.loads((folder/"results.json").read_text())
    if file_hash(folder/"candidate.json") != manifest["model_sha256"]:
        raise ValueError("Model changed")
    model = XGBClassifier(n_jobs=1)
    model.load_model(folder/"candidate.json")
    baseline = advisory.load()
    _, fit, calibration, tests = partitions(root, lambda p, q: (p, q))
    seen = {pair for rows in (fit, calibration, *(r for _, r in tests)) for pair, _ in rows}

    def pair(target):
        data = project({"target": target, "ua": ""})
        return data["path"], data["query_redacted"]

    for f in [root/"fit-train-00005.parquet", *root.glob("audit-test-*.parquet")]:
        for _, target, _ in load_requests(f):
            try:
                seen.add(pair(target))
            except ValueError:
                continue

    groups = {}
    counts = Counter()
    for row in pq.read_table(source).to_pylist():
        counts["rows"] += 1
        text = row["raw_request"] or ""
        match = LINE.fullmatch(text.partition("\n")[0].strip().encode())
        if not match or row["label"] not in {"normal","anomalous"}:
            counts["unusable"] += 1
            continue
        try:
            key = pair(match[1].decode())
        except ValueError:
            counts["unusable"] += 1
            continue
        if key in seen:
            counts["overlap"] += 1
            continue
        groups.setdefault(key, set()).add((int(row["label"] == "anomalous"), row["attack_type"] or "normal"))
    counts["conflicting_targets"] = sum(len(values)>1 for values in groups.values())
    unique = [(p,next(iter(values))) for p,values in groups.items() if len(values)==1]
    labels = [label for _,(label,_) in unique]
    if set(labels) != {0,1}:
        raise ValueError("No usable two-class external evaluation")
    report = dict(source_sha256=file_hash(source), exclusions=counts, unique=len(unique),
                  alert_eligible=False, model_sha256=manifest["model_sha256"])
    for name,scores,t in [
        ("advisory", [advisory.score(baseline,advisory.describe(*p)) for p,_ in unique],baseline["threshold"]),
        ("candidate",model.predict_proba(np.asarray([encode_pair(*p) for p,_ in unique],dtype=np.float32))[:,1],manifest["threshold"])]:
        families = {}
        for (_,(_,family)), score in zip(unique,scores):
            bucket = families.setdefault(family,dict(scored=0,flagged=0))
            bucket["scored"] += 1
            bucket["flagged"] += int(score>t)
        report[name] = dict(metrics=metrics(labels,scores,t), families=families)
        print(name,report[name]["metrics"],flush=True)
    print(counts,flush=True)
    (folder/"external.json").write_text(json.dumps(report,indent=2)+"\n")


if __name__ == "__main__":
    audit(*(Path(arg) for arg in sys.argv[1:]))
