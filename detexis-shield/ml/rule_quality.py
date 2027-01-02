"""Offline development replay using the hash-pinned WordPress transactions."""
from collections import Counter, defaultdict
import json
from pathlib import Path
import sys

from replay_classifier import wp, project
from app.rules import evaluate, RULESET_RELEASE


def audit(rows):
    totals = defaultdict(Counter)
    for label, raw, method, submissions in rows:
        counts = totals[label]
        counts["total"] += 1
        try:
            data = project({"target": raw, "ua": ""})
        except ValueError:
            counts["skipped"] += 1
            continue
        notes = []
        hits = {h.rule_id for h in evaluate(data["path"], data["query_redacted"],
                                            method=method, submissions=submissions, notes=notes)}
        tuned = {h.rule_id for h in evaluate(data["path"], data["query_redacted"],
                                             method=method, submissions=submissions, analytics_only=True)} if notes else hits
        counts["with_owner_confirmed_analytics"] += int(bool(tuned))
        counts["analytics_notes"] += int(bool(notes))
        counts["any"] += int(bool(hits))
        counts["execution"] += int(bool(hits & {"code_execution_probe", "command_injection"}))
        counts["sql"] += int(any(name.startswith("sqli_") for name in hits))
        counts.update(hits)
    return {"release": RULESET_RELEASE, "development_only": True, "counts": totals}


if __name__ == "__main__":
    print(json.dumps(audit(wp(Path(sys.argv[1]) / "zen-21872151")), indent=2, sort_keys=True))
