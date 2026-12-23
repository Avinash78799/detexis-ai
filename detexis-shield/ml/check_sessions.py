"""Count reviewed sessions after purging split overlaps. Never writes a model."""
import argparse
import json
from pathlib import Path

from train import session_preflight


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("records", type=Path)
    parser.add_argument("--cross-dataset", required=True)
    parser.add_argument("--target-fpr", type=float, default=.01)
    args = parser.parse_args()
    with args.records.open(encoding="utf-8") as source:
        rows = [json.loads(line) for line in source if line.strip()]
    result = session_preflight(rows, args.cross_dataset, args.target_fpr)
    print(json.dumps(result, indent=2))
    raise SystemExit(0 if result["counts_sufficient"] else 1)
