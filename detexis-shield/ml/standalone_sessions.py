"""Replay the normal LogAtlas sessions with the standalone XGBoost candidate."""
import json
from pathlib import Path
import sys

from replay_classifier import fit_candidate, encode, project, np
from evaluate_sessions import REQUEST, records
from train import upper_fpr


def normal_sessions(root, score=None, threshold=None):
    if score is None:
        model, threshold, _ = fit_candidate(root)

        def score(x):
            return model.predict_proba(x)[:, 1]
    groups = []
    by_url = {}
    vectors = []
    for row in records(root):
        if row["data_type"] != "session":
            continue
        if row["is_attack"] or row["label"] != 0:
            raise ValueError("Review changed session labels")
        indices = []
        for line in row["logs"]:
            match = REQUEST.search(line)
            if not match:
                continue
            url = match[1]
            if url not in by_url:
                try:
                    data = project({"target": url, "ua": ""})
                except ValueError:
                    continue
                by_url[url] = len(vectors)
                vectors.append(encode(data["path"], data["query_redacted"]))
            indices.append(by_url[url])
        if indices:
            groups.append(indices)
    flags = score(np.asarray(vectors)) > threshold
    bad = sum(int(flags[group].any()) for group in groups)
    count = sum(len(group) for group in groups)
    fp = sum(int(flags[group].sum()) for group in groups)
    return dict(alert_eligible=False, threshold=float(threshold), sessions=len(groups),
                flagged_sessions=bad, session_upper=upper_fpr(bad, len(groups)),
                requests=count, flagged_requests=fp, request_upper=upper_fpr(fp, count))


if __name__ == "__main__":
    print(json.dumps(normal_sessions(Path(sys.argv[1])), indent=2))
