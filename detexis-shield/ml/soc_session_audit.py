"""Review SOC-MLD eligibility and score unlabelled HTTP requests offline.

Scenario timestamps are not session identifiers. Never transfer time-window
labels onto HTTP targets. Emit aggregate counts only.
"""
import csv
from collections import Counter
from hashlib import sha256
from io import TextIOWrapper
import json
from pathlib import Path
import sys
from zipfile import ZipFile

from evaluate_sessions import REQUEST, classify
from app.advisory import load

DIGEST = "246b74814c3215bf887364e185f4e0bfe3dba1f932ce6ff0331788f9329d39d1"
ROOT = "SOC-MLD-v1.0/"


def audit(path):
    if sha256(path.read_bytes()).hexdigest() != DIGEST:
        raise ValueError("Unexpected SOC-MLD archive")
    counts = Counter()
    with ZipFile(path) as archive:
        with archive.open(ROOT + "results/class_session_distribution.csv") as source:
            normal = next(r for r in csv.DictReader(TextIOWrapper(source, encoding="utf8"))
                          if r["label"] == "NORMAL")
        with archive.open(ROOT + "dataset/raw/dataset_labels.csv") as source:
            labels = csv.DictReader(TextIOWrapper(source, encoding="utf8"))
            keys = set(labels.fieldnames)
            counts["label_rows"] = sum(1 for _ in labels)
        with archive.open(ROOT + "dataset/raw/access.log") as source:
            for line in source:
                counts["access_rows"] += 1
                match = REQUEST.search(line.decode("utf8", "replace"))
                if match:
                    result = classify(match[1])
                    if result is not None:
                        counts["scored"] += 1
                        counts["above_threshold"] += int(result)
    return dict(model=load()["version"], archive_sha256=DIGEST, counts=counts,
                published_normal_time_groups=int(normal["sessions"]),
                labels_have_session_id="session_id" in keys,
                labels_have_request_id="request_id" in keys,
                alert_eligible=False, recall=None, false_positive_rate=None,
                reason="Scenario labels and derived time groups cannot establish reviewed application sessions")


if __name__ == "__main__":
    print(json.dumps(audit(Path(sys.argv[1])), indent=2))
