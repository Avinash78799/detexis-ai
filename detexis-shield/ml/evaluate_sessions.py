"""Read private LogAtlas shards offline and emit aggregate diagnostics only."""
from collections import Counter
from functools import lru_cache
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "backend"), str(ROOT / "sensor-sdk")]
from app.advisory import describe, load, score
from audit_csic import project

REQUEST = re.compile(
    r'\[[0-9]{2}/[A-Za-z]{3}/\d{4}:[\d:]+ [+-]\d{4}\]\s+"'
    r'(?:GET|POST|PUT|PATCH|HEAD|DELETE|OPTIONS) (/\S{0,8191}) HTTP/[0-9.]+"'
)


@lru_cache(maxsize=24000)
def classify(url):
    try:
        data = project({"target": url, "ua": ""})
    except ValueError:
        return None
    model = load()
    return score(model, describe(data["path"], data["query_redacted"])) > model["threshold"]


def summarize(rows, predict=classify):
    totals = Counter()
    for row in rows:
        if row["data_type"] not in {"session", "individual_attack"}:
            raise ValueError("Unknown record type")
        session = row["data_type"] == "session"
        if session == bool(row["is_attack"]) or (session and row["label"] != 0):
            raise ValueError("Unexpected LogAtlas label mix. Review the dataset revision.")
        kind = "normal_session" if session else "attack_record"
        totals[kind] += 1
        count = flags = 0
        for line in row["logs"]:
            if "HTTP/" not in line:
                continue
            match = REQUEST.search(line)
            result = predict(match[1]) if match else None
            if result is None:
                totals[kind + "_skipped"] += 1
                continue
            count += 1
            flags += int(result)
        if count:
            totals[kind + "_scored"] += 1
            totals[kind + "_flagged"] += int(flags > 0)
            totals[kind + "_requests"] += count
            totals[kind + "_request_flags"] += flags
    return dict(totals)


def records(folder):
    files = sorted(folder.glob("ranged-atlas-train-*-of-00004.parquet"))
    if [p.name for p in files] != [f"ranged-atlas-train-{i:05}-of-00004.parquet" for i in range(4)]:
        raise ValueError("Expected all four LogAtlas training shards")
    import pyarrow.parquet as pq

    for path in files:
        for batch in pq.ParquetFile(path).iter_batches(
                1000, columns=["data_type", "logs", "is_attack", "label", "metadata"]):
            yield from batch.to_pylist()


if __name__ == "__main__":
    print(json.dumps({"version": load()["version"], "alert_eligible": False,
                      "counts": summarize(records(Path(sys.argv[1])))}, indent=2))
