"""Read-only SR-BH replay. Store only counts, no identifiers or raw request samples."""
from collections import Counter
import csv
from functools import lru_cache
from hashlib import sha256
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "sensor-sdk"))
from audit_csic import project
from app.ml_features import URL, vector
from train import upper_fpr

DIGEST = "211d386cebc715613b070c82b3aad2b47eabcf7a7babffddc2240765cc59b99c"


def group(cookie):
    # Only a coverage diagnostic. Cookie reuse does not prove session boundaries.
    values = {sha256(v.encode()).digest() for field in cookie.split(";")
              for k, _, v in [field.strip().partition("=")]
              if k.lower().startswith("wordpress_logged_in_") and v}
    return next(iter(values)) if len(values) == 1 else None


def evaluate(rows, pair):
    if next(rows)[24] != "000 - Normal":
        raise ValueError("Unexpected SR-BH header")
    totals, flags, groups = Counter(), Counter(), {}
    vectors, pending = [], []

    @lru_cache(maxsize=16000)
    def extract(target):
        try:
            data = project({"target": target, "ua": ""})
        except ValueError:
            return None
        return vector(data["features"], URL, data["path"], data["query_redacted"])

    def flush():
        if not vectors:
            return
        scores = pair.scores(vectors)
        for (label, identifier), value in zip(pending, scores, strict=True):
            above = bool(value > pair.threshold)
            flags[label] += int(above)
            if identifier is not None:
                totals["grouped_" + label] += 1
                entry = groups.setdefault(identifier, [False, False, False])
                entry[0] |= label == "normal"
                entry[1] |= label == "attack"
                entry[2] |= label == "normal" and above
        vectors.clear()
        pending.clear()

    for row in rows:
        totals["rows"] += 1
        if len(row) != 38 or any(x not in ("0", "1") for x in row[24:]):
            totals["invalid"] += 1
            continue
        normal = row[24] == "1"
        if normal == ("1" in row[25:]):
            totals["ambiguous"] += 1
            continue
        target = row[6]
        values = extract(target) if 0 < len(target) <= 8192 else None
        if values is None:
            totals["unscored"] += 1
            continue
        label = "normal" if normal else "attack"
        totals[label] += 1
        vectors.append(values)
        pending.append((label, group(row[12])))
        if len(pending) >= 4096:
            flush()
    flush()
    benign_groups = sum(e[0] for e in groups.values())
    flagged_groups = sum(e[2] for e in groups.values())
    return dict(alert_eligible=False, rows=totals, flagged=flags,
                recall=flags["attack"]/totals["attack"] if totals["attack"] else None,
                request_upper=upper_fpr(flags["normal"], totals["normal"]),
                distinct_login_groups=len(groups), groups_with_normal=benign_groups,
                groups_with_attack=sum(e[1] for e in groups.values()),
                flagged_normal_groups=flagged_groups,
                group_upper=upper_fpr(flagged_groups, benign_groups))


def replay(file, pair):
    with file.open("rb") as stream:
        digest = sha256()
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    if digest.hexdigest() != DIGEST:
        raise ValueError("SR-BH digest mismatch")
    csv.field_size_limit(8 * 1024 * 1024)
    with file.open(encoding="utf-8-sig", errors="replace", newline="") as f:
        return evaluate(csv.reader(f), pair)


if __name__ == "__main__":
    from paired_replay import benchmark
    root = Path(sys.argv[1])
    _, candidate = benchmark(root)
    print(json.dumps(replay(root / "data_capec_multilabel_fix.csv", candidate), indent=2))
