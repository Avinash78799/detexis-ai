"""Count execution-specific URL signals separately from opt-in body signals."""
from compare_supplement import load_requests, project
from app.rules import evaluate, RULESET_RELEASE
from collections import Counter
from pathlib import Path
import sys
import json


def replay(root):
    counts = {name: Counter() for name in ("benign", "rce", "ssrf")}
    paths = sorted(root.glob("audit-test-*.parquet"))
    if not paths:
        raise ValueError("No MicroData files found")
    for file in paths:
        for label, target, form in load_requests(file):
            if label not in counts:
                continue
            row = counts[label]
            row["total"] += 1
            if not target:
                continue
            try:
                data = project({"target": target, "ua": ""})
            except ValueError:
                continue
            row["scored"] += 1
            hits = {h.rule_id for h in evaluate(data["path"], data["query_redacted"])}
            execution = bool(hits & {"command_injection", "code_execution_probe"})
            row["execution"] += int(execution)
            row["execution_or_form"] += int(execution or bool(form))
            row["all_rules"] += int(bool(hits))
            row["private_url"] += int("ssrf_params" in hits)
    return dict(release=RULESET_RELEASE, development_only=True, counts=counts)


if __name__ == "__main__":
    print(json.dumps(replay(Path(sys.argv[1])), indent=2))
