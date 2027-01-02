"""Frozen candidate diagnostics. No site sessions are inferred from client addresses."""
from functools import lru_cache
import json
from pathlib import Path
import sys

import numpy as np
from xgboost import XGBClassifier

from evaluate_sessions import records
from atlas_visibility import audit
from standalone_v14 import features, project, file_hash
from rule_quality import wp


def run(root, folder, *, encode_pair=features):
    report = json.loads((folder/"results.json").read_text())
    path = folder/"candidate.json"
    if file_hash(path) != report["model_sha256"]:
        raise ValueError("Candidate digest mismatch")
    model = XGBClassifier(n_jobs=1)
    model.load_model(path)
    model.set_params(n_jobs=1)
    threshold = report["threshold"]

    @lru_cache(maxsize=24000)
    def classify(target):
        try:
            d = project({"target": target, "ua": ""})
        except ValueError:
            return None
        vector = encode_pair(d["path"], d["query_redacted"])
        return bool(model.predict_proba(np.asarray([vector], dtype=np.float32))[0, 1] > threshold)

    wordpress = {}
    for label, target, _, _ in wp(root/"zen-21872151"):
        result = classify(target)
        row = wordpress.setdefault(label,dict(scored=0, flagged=0))
        if result is not None:
            row["scored"] += 1
            row["flagged"] += int(result)
    print("WordPress", wordpress, flush=True)
    @lru_cache(maxsize=24000)
    def signature(target):
        try:
            data = project({"target": target, "ua": ""})
        except ValueError:
            return None
        return np.asarray(encode_pair(data["path"], data["query_redacted"]), dtype=np.float32).tobytes()

    def classify_vectors(keys):
        matrix = np.frombuffer(b"".join(keys), dtype=np.float32).reshape(len(keys), -1)
        return model.predict_proba(matrix)[:,1] > threshold

    # Score each distinct vector once while retaining every request and session weight.
    result = audit(records(root), encode=signature, classify=classify_vectors)
    result["feature_count"] = model.n_features_in_
    result["candidate"] = result.pop("paired")
    report.update(wordpress=wordpress, logatlas=result)
    print(report["logatlas"], flush=True)
    (folder/"batched.json").write_text(json.dumps(report,indent=2)+"\n")


if __name__ == "__main__":
    run(Path(sys.argv[1]),Path(sys.argv[2]))
