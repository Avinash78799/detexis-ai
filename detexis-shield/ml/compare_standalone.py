"""Offline standalone XGBoost comparison. No deployable artifact is produced."""
import json
from pathlib import Path
import re
import sys
import zipfile

import numpy as np
from xgboost import XGBClassifier

from train_advisory import partitions, project, file_hash, choose_threshold, metrics
from app.ml_features import BASE, URL_V1 as URL, vector
from detexis_shield.features import extract_features

SOURCES = {
    "17178461": "3c4c976f58cd2da61a543a237ede770529ceee59cdb09295a5998d420a8b30b8",
    "18895701": "d60f8cf9a907a7d70df201e8d931b5df6d3d384e21ed058551cc154089b84f59",
}
LINE = re.compile(rb"[A-Z]{1,16} ([^ \r\n]{1,8192}) HTTP/[0-9.]+")


def encode(path, query):
    return vector(extract_features(path, query), URL, path, query)


def targets(path, blocked):
    if blocked:
        with zipfile.ZipFile(path) as archive:
            for entry in archive.infolist():
                if entry.filename.endswith("/modsec_audit.anon.log"):
                    with archive.open(entry) as lines:
                        for line in lines:
                            if re.fullmatch(rb"--[\da-fA-F]+-B--", line.strip()):
                                yield LINE.fullmatch(next(lines, b"").strip())
    else:
        with path.open("rb") as lines:
            for line in lines:
                yield LINE.fullmatch(line.split(b'"', 2)[1]) if b'"' in line else None


def independent(path, blocked, models):
    counts = dict(records=0, scored=0, base=0, url=0)
    batch = []

    def flush():
        if batch:
            for name, (model, width, threshold) in models.items():
                scores = model.predict_proba(np.asarray(batch)[:, :width])[:, 1]
                counts[name] += int((scores > threshold).sum())
            batch.clear()

    for match in targets(path, blocked):
        counts["records"] += 1
        if not match:
            continue
        try:
            data = project({"target": match[1].decode(), "ua": ""})
        except ValueError:
            continue
        batch.append(encode(data["path"], data["query_redacted"]))
        counts["scored"] += 1
        if len(batch) == 4096:
            flush()
    flush()
    if not counts["scored"]:
        raise ValueError("No usable HTTP targets")
    return counts


def wordpress(path, models):
    """Count unique transactions. Never use audit messages, body or WAF decisions as inputs."""
    from collections import Counter, defaultdict
    from hashlib import sha256
    import xml.etree.ElementTree as ET

    totals = Counter()
    clients = defaultdict(set)
    labels = defaultdict(Counter)
    seen = {}
    conflicts = set()
    batch = []

    def flush():
        if not batch:
            return
        values = np.asarray([v for _, v in batch])
        for name, (model, width, threshold) in models.items():
            flags = model.predict_proba(values[:, :width])[:, 1] > threshold
            for (label, _), flag in zip(batch, flags):
                labels[label][name] += int(flag)
        batch.clear()

    with zipfile.ZipFile(path) as archive, archive.open("xl/worksheets/sheet1.xml") as sheet:
        for _, row in ET.iterparse(sheet):
            if not row.tag.endswith("}row"):
                continue
            fields = {c.get("r")[0]: "".join(c.itertext()) for c in row if c.get("r")[0] in "ACHZ"}
            row.clear()
            if not totals:
                if fields != dict(A="transaction_id", C="remote_address", H="request_line_url", Z="label"):
                    raise ValueError("Unexpected column layout")
                totals["header"] = 1
                continue
            totals["records"] += 1
            if not all(fields.get(k) for k in "AHZ"):
                totals["missing"] += 1
                continue
            key = sha256(fields["A"].encode()).digest()
            label = fields["Z"].strip().lower()
            if key in seen:
                totals["duplicate"] += 1
                if seen[key][0] != label:
                    conflicts.add(key)
                continue
            seen[key] = (label, fields.get("C"), fields["H"])
    totals["conflicting_transactions"] = len(conflicts)
    for key, (label, client, url) in seen.items():
        if key in conflicts:
            continue
        try:
            data = project({"target": url, "ua": ""})
        except ValueError:
            totals["excluded"] += 1
            continue
        if client:
            clients[label].add(sha256(client.encode()).digest())
        labels[label]["scored"] += 1
        batch.append((label, encode(data["path"], data["query_redacted"])))
        if len(batch) >= 4096:
            flush()
    flush()
    for label, ids in clients.items():
        labels[label]["unique_addresses"] = len(ids)
    return dict(totals, results=dict(labels))


def compare(root):
    report, fit, calibration, tests = partitions(root, encode)
    models = {}
    for name, width in (("base", len(BASE)), ("url", len(URL))):
        model = XGBClassifier(n_estimators=100, max_depth=3, learning_rate=.05,
                              random_state=42, n_jobs=1)
        x, y = zip(*fit)
        model.fit(np.asarray(x)[:, :width], y)
        x, y = zip(*calibration)
        threshold = choose_threshold(y, model.predict_proba(np.asarray(x)[:, :width])[:, 1], .0005)
        models[name] = model, width, threshold
        results = {"threshold": float(threshold)}
        for source, rows in tests:
            x, y = zip(*rows)
            scores = model.predict_proba(np.asarray(x)[:, :width])[:, 1]
            results[source] = metrics(y, scores, threshold)
        report["results"][name] = results
    for source, digest in SOURCES.items():
        path = root / ("zen-" + source)
        if file_hash(path) != digest:
            raise ValueError("Unexpected evaluation source")
        report[source] = independent(path, source == "17178461", models)
    path = root / "zen-21872151"
    if file_hash(path) != "f959c79e185502b03206f6fdeb29306a65571394c2f009dda503d43ba306d16d":
        raise ValueError("Unexpected WordPress workbook")
    report["21872151"] = wordpress(path, models)
    return report


if __name__ == "__main__":
    print(json.dumps(compare(Path(sys.argv[1])), indent=2))
