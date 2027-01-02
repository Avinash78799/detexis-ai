"""Exploratory evaluation only. Proxy groups and heuristic labels cannot authorize alerts."""
from collections import Counter, defaultdict
import csv
from datetime import datetime
from hashlib import sha256
import io
import json
import sys
from zipfile import ZipFile

from evaluate_sessions import classify


def groups(observations):
    current = []
    for row in sorted(observations):
        if current and row[0] - current[-1][0] > 1800:
            yield current
            current = []
        current.append(row)
    if current:
        yield current


def audit(rows):
    if next(rows)[:4] != ["ip", "time", "method", "url"]:
        raise ValueError("Unexpected log format")
    totals = Counter()
    clients = defaultdict(list)
    for row in rows:
        totals["rows"] += 1
        if len(row) != 13 or row[11] not in ("0", "1") or not row[0] or not row[8]:
            totals["malformed"] += 1
            continue
        key = sha256((row[0] + "\x00" + row[8]).encode()).digest()
        if key[0] % 32 != 1:
            continue
        try:
            timestamp = datetime.fromisoformat(row[1]).timestamp()
        except ValueError:
            totals["invalid_time"] += 1
            continue
        flag = classify(row[3])
        if flag is None:
            totals["skipped"] += 1
            continue
        label = int(row[11])
        clients[key].append((timestamp, label, flag))
        totals[f"requests_{label}"] += 1
        totals[f"request_flags_{label}"] += int(flag)
    for observations in clients.values():
        for group in groups(observations):
            label = max(r[1] for r in group)
            totals[f"groups_{label}"] += 1
            totals[f"group_flags_{label}"] += int(any(r[2] for r in group))
    return dict(totals)


if __name__ == "__main__":
    with ZipFile(sys.argv[1]) as archive:
        member = max(archive.infolist(), key=lambda f: f.file_size)
        with io.TextIOWrapper(archive.open(member), encoding="utf-8-sig", errors="replace") as file:
            print(json.dumps({"alert_eligible": False, "counts": audit(csv.reader(file))}, indent=2))
