"""Measure frozen model coverage by family without storing request data."""
from collections import Counter, defaultdict
from functools import lru_cache
from pathlib import Path
import json
import sys

from compare_supplement import load_requests, project
from app import advisory
from app.rules import evaluate, RULESET_RELEASE


def measure(folder):
    files = sorted(folder.glob("audit-test-*.parquet"))
    if not files:
        raise ValueError("Expected MicroData parquet files")
    model = advisory.load()
    counts = defaultdict(Counter)

    @lru_cache(maxsize=4096)
    def decisions(path, query):
        score = advisory.score(model, advisory.describe(path, query))
        return score > model["threshold"], bool(evaluate(path, query))

    for file in files:
        for name, target, _ in load_requests(file):
            row = counts[name]
            row["total"] += 1
            if not target:
                continue
            try:
                sample = project({"target": target, "ua": ""})
            except ValueError:
                continue
            flagged, matched = decisions(sample["path"], sample["query_redacted"])
            row["scored"] += 1
            row["advisory"] += int(flagged)
            row["advisory_only"] += int(flagged and not matched)
            row["any_url_rule"] += int(matched)
    return dict(model=model["version"], rules=RULESET_RELEASE, counts=counts,
                alert_eligible=False, reason="No independently reviewed application sessions")


if __name__ == "__main__":
    print(json.dumps(measure(Path(sys.argv[1])), indent=2, sort_keys=True))
