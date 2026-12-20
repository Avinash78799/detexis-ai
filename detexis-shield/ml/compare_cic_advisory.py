"""Replay only local, previously pinned HTTP windows. Print counts only."""
from collections import Counter
import json
import os
from pathlib import Path
import sys

from cic_observations import join
from app.advisory import predict


def classify(request):
    result = predict(request["path"], request["query_redacted"])
    if result is None:
        raise RuntimeError("Missing model")
    return result


if __name__ == "__main__":
    os.environ["SHIELD_ADVISORY_ML"] = "1"
    rows = join(Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3], classify)
    totals = Counter(label for label, _ in rows)
    flags = Counter(label for label, r in rows if r["above_threshold"])
    print(json.dumps({k: {"rows": n, "flagged": flags[k]} for k, n in totals.items()}))
