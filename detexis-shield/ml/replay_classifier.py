"""Development replays for request-only ML and independent behavioral rules."""
from collections import Counter, defaultdict, deque
from datetime import datetime
from hashlib import sha256
import base64
import json
from pathlib import Path
import re
import sys
import xml.etree.ElementTree as ET
import zipfile

import numpy as np
import pyarrow.parquet as pq


from compare_standalone import partitions, project, choose_threshold, LINE, file_hash
from app.rules import evaluate, submission_route
from train import fit_url_model, metrics
from app.ml_features import URL, vector
from detexis_shield.features import extract_features


def encode(path, query):
    return vector(extract_features(path, query), URL, path, query)


def parse_time(value):
    fmt = "%d/%b/%Y:%H:%M:%S.%f %z" if "." in value else "%d/%b/%Y:%H:%M:%S %z"
    return datetime.strptime(value, fmt).timestamp()


def wp(path):
    if file_hash(path) != "f959c79e185502b03206f6fdeb29306a65571394c2f009dda503d43ba306d16d":
        raise ValueError("Unexpected workbook")
    seen, conflicts = {}, set()
    with zipfile.ZipFile(path) as z, z.open("xl/worksheets/sheet1.xml") as stream:
        for _, row in ET.iterparse(stream):
            if not row.tag.endswith("}row"):
                continue
            f = {c.get("r")[0]: "".join(c.itertext()) for c in row if c.get("r")[0] in "ABCGHZ"}
            row.clear()
            if f["A"] == "transaction_id":
                continue
            key = sha256(f.pop("A").encode()).digest()
            if key in seen:
                if seen[key]["Z"] != f["Z"]:
                    conflicts.add(key)
            else:
                seen[key] = f
    windows = defaultdict(deque)
    rows = [(parse_time(f["B"]), f)
            for key, f in seen.items() if key not in conflicts]
    for stamp, f in sorted(rows, key=lambda x: x[0]):
        route = submission_route(f["G"], f["H"].partition("?")[0])
        count = 0
        if route:
            window = windows[f["C"], route, int(stamp // 86400)]
            while window and window[0] <= stamp - 60:
                window.popleft()
            window.append(stamp)
            count = len(window)
        yield f["Z"].lower(), f["H"], f["G"], count


def requests(path):
    for batch in pq.ParquetFile(path).iter_batches(2048):
        for r in batch.to_pylist():
            if "_raw" in r:
                label = r["Type"] or "unlabeled"
                raw = r["_raw"].encode().partition(b'"')[2].partition(b'"')[0]
            else:
                label = r["family"]
                raw = base64.b64decode(r["raw_bytes_b64"]).partition(b"\n")[0].strip()
            match = LINE.fullmatch(raw)
            yield label, match[1].decode(errors="replace") if match else "", "", 0


def audit(rows, model, threshold):
    stats = defaultdict(Counter)
    batch = []

    def flush():
        if batch:
            values = model.predict_proba(np.asarray([v for _, v in batch]))[:, 1]
            for (label, _), score in zip(batch, values):
                stats[label]["ml"] += int(float(score) > threshold)
            batch.clear()

    for label, raw, method, count in rows:
        result = stats[label]
        result["rows"] += 1
        try:
            data = project({"target": raw, "ua": ""})
        except ValueError:
            continue
        path, query = data["path"], data["query_redacted"]
        result["scored"] += 1
        hits = {h.rule_id for h in evaluate(path, query, method=method, submissions=count)}
        result["xss"] += int("xss" in hits)
        result["execution"] += int(bool(hits & {"code_execution_probe", "command_injection"}))
        result["burst"] += int("auth_post_burst" in hits)
        batch.append((label, encode(path, query)))
        if len(batch) >= 4096:
            flush()
    flush()
    return dict(stats)


def fit_candidate(root):
    _, fit, calibration, tests = partitions(root, encode)
    x, y = zip(*fit)
    model = fit_url_model(x, y)
    x, y = zip(*calibration)
    threshold = choose_threshold(y, model.predict_proba(np.asarray(x))[:, 1], .0005)
    return model, threshold, tests


def compare(root):
    model, threshold, tests = fit_candidate(root)
    report = {"alert_eligible": False, "threshold": float(threshold)}
    for name, rows in tests:
        x, y = zip(*rows)
        report[name] = metrics(y, model.predict_proba(np.asarray(x))[:, 1], threshold)
    report["wordpress"] = audit(wp(root / "zen-21872151"), model, threshold)
    for file in sorted(root.glob("audit-*.parquet")):
        report[file.name] = dict(sha256=file_hash(file), counts=audit(requests(file), model, threshold))
    return report


if __name__ == "__main__":
    print(json.dumps(compare(Path(sys.argv[1])), indent=2))
