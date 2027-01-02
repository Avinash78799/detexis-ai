"""How much of LogAtlas can a deterministic Shield URL model distinguish?"""
from collections import Counter
from fractions import Fraction
from functools import lru_cache
import argparse
import json
from pathlib import Path
import struct
import sys

from evaluate_sessions import REQUEST, project, records
from audit_csic import file_hash
from app.ml_features import URL, upper_fpr, vector


@lru_cache(maxsize=8192)
def signature(target):
    try:
        data = project({"target": target, "ua": ""})
    except ValueError:
        return None
    x = vector(data["features"], URL, data["path"], data["query_redacted"])
    return struct.pack(f"<{len(x)}d", *x)


def allowance(n, target):
    if not 0 < target < 1:
        raise ValueError("Invalid false-positive target")
    if upper_fpr(0, n) > target:
        raise ValueError("Insufficient benign examples even with zero flags")
    lo, hi = 0, n
    while hi - lo > 1:
        mid = (lo + hi) // 2
        if upper_fpr(mid, n) <= target:
            lo = mid
        else:
            hi = mid
    return lo


def bound(normal, sessions, attacks, n_sessions, target=.01):
    # If one input alone exhausts either limit it cannot be flagged at all.
    # For the rest, relax the request budget to fractional choices. Ignore
    # combined session cost since the same session can contain multiple inputs.
    budget = allowance(sum(normal.values()), target)
    group_budget = allowance(n_sessions, target)
    remaining = budget
    total = sum(attacks.values())
    if not total:
        raise ValueError("No attack observations")
    unique = sum(n for key, n in attacks.items() if not normal[key])
    excluded = 0
    choices = []
    for key, n in attacks.items():
        if sessions[key] > group_budget or normal[key] > budget:
            excluded += n
        elif normal[key]:
            choices.append((Fraction(n, normal[key]), normal[key]))
    possible = Fraction(unique)
    for rate, cost in sorted(choices, reverse=True):
        take = min(remaining, cost)
        possible += rate * take
        remaining -= take
        if not remaining:
            break
    return dict(target=target, normal_request_budget=budget, normal_session_budget=group_budget,
                attack_requests_without_normal_match=unique, attack_requests_with_normal_match=total-unique,
                attacks_individually_over_budget=excluded, optimistic_max_detections=int(possible),
                optimistic_recall_ceiling=int(possible) / total)


def audit(rows, encode=signature, classify=None):
    normal, sessions, attacks, counts = Counter(), Counter(), Counter(), Counter()
    groups = []
    canonical = {}
    for row in rows:
        attack = row["data_type"] == "individual_attack"
        if (row["data_type"] not in ("session", "individual_attack")
                or row["is_attack"] is not attack or row["label"] != int(attack)):
            raise ValueError("Unexpected LogAtlas labels")
        counts[row["data_type"] + "_rows"] += 1
        seen = set()
        for line in row["logs"]:
            if "HTTP/" not in line:
                continue
            match = REQUEST.search(line)
            key = encode(match[1]) if match else None
            if key is None:
                counts["skipped_attack" if attack else "skipped_normal"] += 1
                continue
            key = canonical.setdefault(key, key)
            if attack:
                attacks[key] += 1
            else:
                normal[key] += 1
                seen.add(key)
        if seen:
            counts["normal_http_sessions"] += 1
            sessions.update(seen)
            if classify is not None:
                groups.append(seen)
    report = dict(alert_eligible=False, feature_count=len(URL), counts=dict(counts),
                normal_requests=sum(normal.values()), attack_requests=sum(attacks.values()),
                normal_vectors=len(normal), attack_vectors=len(attacks),
                bounds=bound(normal, sessions, attacks, counts["normal_http_sessions"]))
    if classify is not None:
        flags = {key for key, hit in zip(canonical, classify(canonical), strict=True) if hit}
        hits = sum(attacks[key] for key in flags)
        report["paired"] = dict(detected_attack_requests=hits, request_recall=hits / sum(attacks.values()),
                                flagged_normal_requests=sum(normal[key] for key in flags),
                                flagged_normal_sessions=sum(not flags.isdisjoint(group) for group in groups))
    return report


def paired_classifier(root):
    from compare_supplement import prepare_experiment
    from paired_replay import CALIBRATION_BOUND
    from train import choose_threshold, fit_pair

    fit, additions, calibration, _, _ = prepare_experiment(root)
    pair = fit_pair(fit, additions, calibration, CALIBRATION_BOUND)
    x, y = zip(*calibration)
    threshold = max(.5, choose_threshold(y, pair.scores(x), CALIBRATION_BOUND))
    reference = json.loads(Path(__file__).with_name("paired-results.json").read_text())
    if list(pair.cutoffs) != reference["cutoffs"] or threshold != reference["threshold"]:
        raise ValueError("Paired calibration changed. Review inputs and dependencies.")

    def classify(keys):
        return pair.scores([struct.unpack(f"<{len(URL)}d", key) for key in keys]) > threshold
    return classify


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    parser.add_argument("--paired", action="store_true")
    args = parser.parse_args()
    classify = paired_classifier(args.folder) if args.paired else None
    print("Reading LogAtlas shards", file=sys.stderr, flush=True)
    report = audit(records(args.folder), classify=classify)
    report["inputs"] = {p.name: file_hash(p) for p in sorted(args.folder.glob("ranged-atlas-train-*-of-00004.parquet"))}
    print(json.dumps(report, indent=2))
