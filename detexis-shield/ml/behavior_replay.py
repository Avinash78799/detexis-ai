"""Offline learned 404-burst diagnostic. No network, model export or alert activation."""
from collections import Counter, defaultdict
import csv
from datetime import datetime
from functools import lru_cache
from hashlib import sha256
from io import TextIOWrapper
import json
import math
from pathlib import Path
from struct import Struct
import sys
from urllib.parse import unquote
from zipfile import ZipFile

from replay_enumeration import PREFIX, REQUEST, digest, missing_path, MISSING_PATH_LIMIT, records
from audit_csic import file_hash


class Window:
    # Keep ties in file order without retaining a Python object per request.
    entry = Struct("<16sBi")

    def __init__(self):
        self.seconds = defaultdict(bytearray)
        self.count = 0

    def append(self, second, route, label, session=None):
        data = self.entry.pack(digest(route), label, -1 if session is None else session)
        self.seconds[second].extend(data)
        self.count += 1

    def __len__(self):
        return self.count

    def __iter__(self):
        for second in sorted(self.seconds):
            for path, label, session in self.entry.iter_unpack(self.seconds[second]):
                yield second, path, label, None if session == -1 else session


class Sample:
    def __init__(self):
        self.counts = Counter()
        self.sessions = 0
        self.windows = defaultdict(Window)

    def add(self, source, second, route, label, session=None):
        self.counts[label] += 1
        if route:
            self.windows[source, second // 60].append(second, route, label, session)


@lru_cache(maxsize=8192)
def minute_start(minute, offset):
    return int(datetime.strptime(minute + " " + offset, "%d/%b/%Y:%H:%M %z").timestamp())


def atlas(rows):
    parts = {name: Sample() for name in ("fit", "calibration", "later")}
    cut1 = minute_start("27/Jan/2022:00:00", "+0000")
    cut2 = minute_start("03/Feb/2022:00:00", "+0000")
    excluded = Counter()
    for index, row in enumerate(rows):
        attack = row["data_type"] == "individual_attack"
        if (row["data_type"] not in ("session", "individual_attack")
                or row["is_attack"] is not attack or row["label"] != int(attack)):
            raise ValueError("Unexpected LogAtlas labels")
        entries = []
        periods = set()
        for line in row["logs"]:
            request = REQUEST.search(line)
            if not request:
                continue
            # The reference rule is scoped to GET, but all parsed requests
            # belong in the denominator, including non-GET traffic.
            time = line[request.start()+1:line.index("]", request.start())]
            minute, offset = time.split()
            stamp = minute_start(minute[:-3], offset) + int(minute[-2:])
            periods.add("fit" if stamp < cut1 else "calibration" if stamp < cut2 else "later")
            route = source = None
            if line.startswith(" 404 ", request.end()):
                prefix = PREFIX.match(line)
                if prefix:
                    route = missing_path("GET", 404, unquote(request[1].partition("?")[0]))
                    if route:
                        source = digest(json.dumps([json.loads(row["metadata"])["host"], prefix[1]]))
            entries.append((source, stamp, route))
        if not entries:
            continue
        if len(periods) != 1:
            excluded["cross_boundary_rows"] += 1
            excluded["cross_boundary_requests"] += len(entries)
            continue
        part = parts[periods.pop()]
        part.sessions += int(not attack)
        for source, stamp, route in entries:
            part.add(source, stamp, route, int(attack), None if attack else index)
    return parts, dict(excluded)


def split_external(rows):
    """Reserve all traffic from any IP seen in development, even with another UA."""
    pilot, test = Sample(), Sample()
    exposed = set()
    counts = defaultdict(lambda: [0, 0])
    excluded = Counter()
    if next(rows)[:6] != ["ip", "time", "method", "url", "protocol", "status"]:
        raise ValueError("Unexpected external schema")
    for row in rows:
        if (len(row) != 13 or row[11] not in ("0", "1") or not row[0] or not row[8]
                or not row[5].isdecimal()):
            excluded["malformed"] += 1
            continue
        source = digest(row[0])
        bucket = sha256((row[0] + "\x00" + row[8]).encode()).digest()[0] % 32
        if bucket <= 2:
            exposed.add(source)
        if bucket < 2:
            excluded["prior_development"] += 1
            continue
        label = int(row[11])
        route = missing_path(row[2], int(row[5]), unquote(row[3].partition("?")[0]))
        if route:
            stamp = datetime.fromisoformat(row[1])
            if stamp.tzinfo is None:
                raise ValueError("Missing external timestamp offset")
            second = int(stamp.timestamp())
        else:
            second = None
        if bucket == 2:
            pilot.add(source, second, route, label)
        else:
            counts[source][label] += 1
            if route:
                test.windows[source, second // 60].append(second, route, label)
    for source, pair in counts.items():
        if source in exposed:
            excluded["shared_source"] += sum(pair)
        else:
            test.counts[0] += pair[0]
            test.counts[1] += pair[1]
    for key in list(test.windows):
        if key[0] in exposed:
            del test.windows[key]
    return pilot, test, dict(excluded)


def external(path):
    with ZipFile(path) as archive:
        member = max(archive.infolist(), key=lambda f: f.file_size)
        with TextIOWrapper(archive.open(member), encoding="utf-8-sig", errors="replace") as file:
            return split_external(csv.reader(file))


def observations(entries):
    # Preserve input order within a second. Only the prefix ending at the
    # current request contributes. Bound the number of retained path digests.
    seen = set()
    for i, (second, path, label, session) in enumerate(entries, 1):
        if i == 1:
            first = second
        if len(seen) < 64:
            seen.add(path)
        n, distinct = min(i, 64), len(seen)
        x = (math.log1p(n), math.log1p(distinct), distinct / n,
             math.log1p(distinct / (1 + second - first)))
        yield x, distinct >= MISSING_PATH_LIMIT, label, session


def fit_model(sample):
    from sklearn.linear_model import LogisticRegression
    weights = Counter()
    for entries in sample.windows.values():
        for x, _, label, _ in observations(entries):
            weights[x, label] += 1 / len(entries)
    x, labels = zip(*weights)
    if set(labels) != {0, 1}:
        raise ValueError("Insufficient labeled 404 minutes for training")
    model = LogisticRegression(random_state=42, max_iter=500)
    model.fit(x, labels, sample_weight=list(weights.values()))

    @lru_cache(maxsize=32768)
    def score(x):
        return float(model.predict_proba([x])[0, 1])
    return score


def calibration_threshold(sample, score):
    # Require no false flags on eligible development negatives. Do not
    # lower the default logistic cutoff when these examples are scarce.
    negatives = [score(x) for entries in sample.windows.values()
                 for x, _, y, _ in observations(entries) if not y]
    if not negatives:
        raise ValueError("No qualifying normal calibration traffic")
    return max(.5, max(negatives))


def evaluate(sample, score, threshold):
    stats = Counter()
    affected = defaultdict(set)
    for entries in sample.windows.values():
        minute = set()
        for x, rule, y, session in observations(entries):
            ml = score(x) > threshold
            label = "attack" if y else "normal"
            minute.add(label)
            stats[label] += 1
            for method, hit in (("model", ml), ("rule", rule), ("model_only", ml and not rule),
                                ("rule_only", rule and not ml)):
                if hit:
                    stats[method, label] += 1
                    minute.add((method, label))
                    if session is not None:
                        affected[method].add(session)
        for key in minute:
            stats["minute", key] += 1
        for label in ("normal", "attack"):
            if ("model", label) in minute and ("rule", label) not in minute:
                stats["extra", label] += 1
            if ("rule", label) in minute and ("model", label) not in minute:
                stats["lost", label] += 1
    result = {"normal_sessions": sample.sessions or None}
    for y, label in enumerate(("normal", "attack")):
        result[label] = {"requests": sample.counts[y], "eligible": stats[label],
                         "eligible_minutes": stats["minute", label],
                         "additional_minutes": stats["extra", label],
                         "missed_rule_minutes": stats["lost", label]}
        for method in ("model", "rule", "model_only", "rule_only"):
            result[label][method] = dict(flagged=stats[method, label],
                                         minutes=stats["minute", (method, label)])
            if not y and sample.sessions:
                result[label][method]["sessions"] = len(affected[method])
    return result


def run(folder):
    sources = json.loads(Path(__file__).with_name("atlas-visibility.json").read_text())["inputs"]
    sources["zaker-labels.zip"] = "d77b73b4966f432302b2a9dc2d58853ecf72d4e2aefd75d79c84a669015e5192"
    for name, expected in sources.items():
        if file_hash(folder / name) != expected:
            raise ValueError("Unexpected source digest")
    print("Reading the external archive", file=sys.stderr, flush=True)
    pilot, test, omitted = external(folder / "zaker-labels.zip")
    print("Replaying the timestamped shards", file=sys.stderr, flush=True)
    parts, excluded = atlas(records(folder))
    score = fit_model(parts["fit"])
    threshold = calibration_threshold(parts["calibration"], score)
    strict = max(threshold, calibration_threshold(pilot, score))
    report = dict(alert_eligible=False, excluded=excluded, threshold=threshold,
                  external_excluded=omitted, stricter_threshold=strict, inputs=sources)
    for name, sample in parts.items():
        report[name] = evaluate(sample, score, threshold)
    report["external_bucket_2"] = evaluate(pilot, score, threshold)
    report["external_unseen_sources"] = evaluate(test, score, threshold)
    report["stricter"] = {name: evaluate(part, score, strict) for name, part in
                          (("later", parts["later"]), ("external_unseen_sources", test))}
    return report


if __name__ == "__main__":
    print(json.dumps(run(Path(sys.argv[1])), indent=2))
