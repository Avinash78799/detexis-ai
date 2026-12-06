"""Measure observed request detections against a permissioned review sample."""
import argparse
from collections import defaultdict
import json
import os
from pathlib import Path
import re

from sqlalchemy import select

from .db import SessionLocal
from .export_training import EXPORT_BATCH_SIZE, check_labels, read_labels, sample_labels
from .models import Event


DETECTOR_ID = re.compile(r"[a-z][a-z0-9_-]{0,63}")
CLIENT_HASH = re.compile(r"[0-9a-f]{64}")


def measure(site_id, review):
    labels = sample_labels(review, site_id)
    check_labels(labels)

    counts = {"true_positive": 0, "false_positive": 0, "true_negative": 0, "false_negative": 0}
    detector_hits = defaultdict(lambda: {"reviewed_benign_matches": 0, "reviewed_malicious_matches": 0})
    benign_client_groups = set()
    flagged_client_groups = set()
    benign_requests_without_client_hash = 0
    requests_with_unattributed_findings = 0
    pending = 0
    seen = 0
    event_ids = list(labels)
    with SessionLocal() as db:
        for offset in range(0, len(event_ids), EXPORT_BATCH_SIZE):
            batch = event_ids[offset:offset + EXPORT_BATCH_SIZE]
            query = select(Event.event_id, Event.processed_at, Event.findings, Event.ip_hash).where(
                Event.site_id == site_id, Event.event_id.in_(batch)
            )
            for row in db.execute(query):
                seen += 1
                if row.processed_at is None:
                    pending += 1
                    continue
                if not isinstance(row.findings, list):
                    raise ValueError("a processed request has no valid findings record")
                positive = bool(row.findings)
                malicious_label = bool(labels[row.event_id])
                correct = positive == malicious_label
                key = ("true_" if correct else "false_") + ("positive" if positive else "negative")
                counts[key] += 1
                if not malicious_label:
                    if CLIENT_HASH.fullmatch(row.ip_hash or ""):
                        benign_client_groups.add(row.ip_hash)
                        if positive:
                            flagged_client_groups.add(row.ip_hash)
                    else:
                        benign_requests_without_client_hash += 1
                detector_ids = set()
                unattributed = False
                for finding in row.findings:
                    detector_id = finding.get("rule_id") if isinstance(finding, dict) else None
                    if isinstance(detector_id, str) and DETECTOR_ID.fullmatch(detector_id):
                        detector_ids.add(detector_id)
                    else:
                        unattributed = True
                requests_with_unattributed_findings += unattributed
                match_key = "reviewed_malicious_matches" if malicious_label else "reviewed_benign_matches"
                for detector_id in detector_ids:
                    detector_hits[detector_id][match_key] += 1
    if seen != len(labels):
        raise ValueError("some reviewed requests are missing from the selected site")

    benign = counts["false_positive"] + counts["true_negative"]
    malicious = counts["true_positive"] + counts["false_negative"]
    ordered_detectors = sorted(detector_hits.items(), key=lambda item: (-item[1]["reviewed_benign_matches"], item[0]))
    return {
        "site_id": site_id,
        "scope": "Findings recorded for one reviewed request sample",
        "sample_requests": len(review["requests"]),
        "unreviewed_requests": len(review["requests"]) - len(labels),
        "reviewed_unprocessed_requests": pending,
        "processed_reviewed_benign": benign,
        "processed_reviewed_malicious": malicious,
        "counts": counts,
        "detectors": [{"id": detector_id, **matches} for detector_id, matches in ordered_detectors],
        "reviewed_requests_with_unattributed_findings": requests_with_unattributed_findings,
        "observed_request_false_positive_rate": counts["false_positive"] / benign if benign else None,
        "observed_request_recall": counts["true_positive"] / malicious if malicious else None,
        "benign_client_groups": {
            "reviewed": len(benign_client_groups),
            "with_false_positive": len(flagged_client_groups),
            "observed_false_positive_rate": len(flagged_client_groups) / len(benign_client_groups) if benign_client_groups else None,
            "benign_requests_without_client_hash": benign_requests_without_client_hash,
        },
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("site_id")
    parser.add_argument("review", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    try:
        report = measure(args.site_id, read_labels(args.review))
        with open(args.output, "x", encoding="utf-8", opener=lambda path, flags: os.open(path, flags, 0o600)) as stream:
            stream.write(json.dumps(report, indent=2) + "\n")
    except (ValueError, OSError) as exc:
        parser.exit(2, f"Review measurement failed: {exc}\n")
    print("Wrote aggregate review measurements.")


if __name__ == "__main__":
    main()
