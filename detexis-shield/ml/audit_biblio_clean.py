"""Report aggregate rule matches on one authorized Biblio-US17 CLEAN day."""
import argparse
from collections import Counter
from datetime import date
import hashlib
import json
from pathlib import Path
import re

from audit_csic import CorpusError, bounded_line, project
from app.rule_manifest import RULESET_RELEASE, RULES_SHA256
from app.rules import evaluate


DAY_FILE = re.compile(r"biblio-(2017-\d{2}-\d{2})\.cl")
RECORD_ID = re.compile(rb"\[(\d{2}-\d{2})-[AS]\d{6}\]")
METHOD = re.compile(rb"[A-Z]{1,10}")
PROTOCOL = re.compile(rb'HTTP/\d(?:\.\d)?"?')
MAX_SOURCE_BYTES = 128 * 1024 * 1024


def audit(path):
    match = DAY_FILE.fullmatch(path.name)
    if not match:
        raise ValueError("Provide an authorized Biblio-US17 daily CLEAN .cl file")
    capture_date = date.fromisoformat(match[1])
    expected_day = capture_date.isoformat()[5:].encode("ascii")
    digest = hashlib.sha256()
    total = projected = matching = 0
    matches, exclusions = Counter(), Counter()
    with path.open("rb") as stream:
        while line := bounded_line(stream):
            if stream.tell() > MAX_SOURCE_BYTES:
                raise ValueError("CLEAN day exceeds 128 MiB")
            digest.update(line)
            total += 1
            fields = line.removesuffix(b"\n").removesuffix(b"\r").split(b"\t")
            if len(fields) != 6:
                raise CorpusError(stream.tell() - len(line), "expected six tab-separated fields")
            identity, method, target, protocol, status, size = fields
            record = RECORD_ID.fullmatch(identity)
            if (record is None or record[1] != expected_day or not METHOD.fullmatch(method)
                    or not PROTOCOL.fullmatch(protocol) or not re.fullmatch(rb"[1-5]\d\d", status)
                    or not (size.isdigit() or size == b"-")):
                raise CorpusError(stream.tell() - len(line), "invalid CLEAN record metadata")
            if not target.isascii():
                exclusions["non_ascii_requires_byte_review"] += 1
                continue
            try:
                observed = project({"target": target.decode("ascii"), "ua": ""})
            except ValueError:
                exclusions["unsupported_request_target"] += 1
                continue
            projected += 1
            hits = evaluate(observed["path"], observed["query_redacted"], status=int(status))
            matching += bool(hits)
            matches.update(hit.rule_id for hit in hits)
    if not projected:
        raise ValueError("No compatible CLEAN requests found")

    return {
        "dataset": "Biblio-US17 CLEAN",
        "capture_date": capture_date.isoformat(),
        "source_sha256": digest.hexdigest(),
        "source_records": total,
        "projected_requests": projected,
        "excluded_requests": dict(exclusions),
        "matching_requests": matching,
        "observed_clean_match_rate": matching / projected,
        "rule_matches": dict(matches),
        "rules_release": RULESET_RELEASE,
        "rules_source_sha256": RULES_SHA256,
        "scope": "Recorded URI and status; source-designated CLEAN traffic. User agent, precise time and session identity unavailable.",
        "release_evidence": False,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("clean_day", type=Path)
    args = parser.parse_args()
    try:
        report = audit(args.clean_day)
    except (OSError, ValueError) as error:
        parser.exit(2, f"CLEAN audit failed: {error}\n")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
