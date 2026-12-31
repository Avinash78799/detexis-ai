"""Report URL and forwarded-header signals separately from opt-in forms."""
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
        for label, target, form, flags in load_requests(file, both=True, with_forwarded=True, with_cookies=True):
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
            hits = {h.rule_id for h in evaluate(data["path"], data["query_redacted"], forwarded_flags=flags)}
            cookie_exec = "cookie_execution" in hits
            cookie_url = "cookie_private_url" in hits
            hits -= {"cookie_execution", "cookie_private_url"}
            execution = bool(hits & {"command_injection", "code_execution_probe", "forwarded_execution"})
            destination = bool(hits & {"ssrf_params", "forwarded_private_url"})
            row["forwarded_execution"] += int("forwarded_execution" in hits)
            row["forwarded_private_url"] += int("forwarded_private_url" in hits)
            row["execution"] += int(execution)
            signal, private = form or (False, False)
            row["execution_with_cookies"] += int(execution or cookie_exec)
            row["private_with_cookies"] += int(destination or cookie_url)
            row["execution_all"] += int(execution or cookie_exec or signal)
            row["private_all"] += int(destination or cookie_url or private)
            row["all_with_both"] += int(bool(hits) or cookie_exec or cookie_url or signal or private)
            row["eligible_forms"] += int(form is not None)
            row["execution_or_form"] += int(execution or signal)
            row["private_url_or_form"] += int(destination or private)
            row["all_with_forms"] += int(bool(hits) or signal or private)
            row["all_rules"] += int(bool(hits))
            row["private_url"] += int(destination)
    return dict(release=RULESET_RELEASE, development_only=True, counts=counts)


if __name__ == "__main__":
    print(json.dumps(replay(Path(sys.argv[1])), indent=2))
