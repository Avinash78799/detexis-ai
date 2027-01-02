"""Prepare a private, unlabeled sample of permissioned telemetry for review."""
import argparse
from datetime import datetime, timedelta
import json
import os
from pathlib import Path
from random import Random

from detexis_shield.redact import redact_query
from sqlalchemy import select

from .db import SessionLocal
from .models import Event
from .schemas import MAX_INGEST_QUERY_LENGTH
from .worker import utc


MAX_WINDOW = timedelta(days=7)
MAX_CANDIDATES = 250_000
MAX_SAMPLE = 1000


def build_sample(site_id, start, end, size, seed):
    if start.utcoffset() is None or end.utcoffset() is None:
        raise ValueError("provide timezone offsets for the start and end of the window")
    start, end = utc(start), utc(end)
    if not timedelta() < end - start <= MAX_WINDOW:
        raise ValueError("provide a positive, timezone-aware window of at most seven days")
    if not 1 <= size <= MAX_SAMPLE:
        raise ValueError(f"sample size must be between 1 and {MAX_SAMPLE}")

    # Reservoir sampling gives each request the same inclusion probability.
    # Stable ordering makes an unchanged population reproducible from its seed.
    rng = Random(seed)
    selected = []
    count = 0
    query = (
        select(Event.event_id, Event.received_at, Event.method, Event.path, Event.query_redacted, Event.status)
        .where(Event.site_id == site_id, Event.received_at >= start, Event.received_at < end)
        .order_by(Event.received_at, Event.event_id)
        .limit(MAX_CANDIDATES + 1)
        .execution_options(yield_per=500)
    )
    with SessionLocal() as db:
        for count, row in enumerate(db.execute(query), start=1):
            if count > MAX_CANDIDATES:
                raise ValueError("too many requests in this window; choose a shorter window")
            if count <= size:
                selected.append(row)
            else:
                slot = rng.randrange(count)
                if slot < size:
                    selected[slot] = row
    if not selected:
        raise ValueError("no requests found in the selected site and time window")

    return {
        "site_id": site_id,
        "start": utc(start).isoformat(),
        "end_exclusive": utc(end).isoformat(),
        "population_requests": count,
        "sample_size": len(selected),
        "seed": seed,
        "requests": [
            {
                "event_id": row.event_id,
                "received_at": utc(row.received_at).isoformat(),
                "method": row.method,
                "path": row.path,
                "query_redacted": redact_query(row.query_redacted, max_len=MAX_INGEST_QUERY_LENGTH),
                "status": row.status,
                "label": None,
            }
            for row in sorted(selected, key=lambda item: (item.received_at, item.event_id))
        ],
    }


def sample(site_id, start, end, size, seed, output):
    report = build_sample(site_id, start, end, size, seed)
    payload = json.dumps(report, indent=2) + "\n"
    with open(output, "x", encoding="utf-8", opener=lambda path, flags: os.open(path, flags, 0o600)) as stream:
        stream.write(payload)
    return report["sample_size"], report["population_requests"]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("site_id")
    parser.add_argument("start", type=datetime.fromisoformat)
    parser.add_argument("end", type=datetime.fromisoformat)
    parser.add_argument("output", type=Path)
    parser.add_argument("--size", default=250, type=int)
    parser.add_argument("--seed", required=True, type=int)
    args = parser.parse_args()
    try:
        selected, count = sample(args.site_id, args.start, args.end, args.size, args.seed, args.output)
    except (ValueError, OSError) as exc:
        parser.exit(2, f"Review sampling failed: {exc}\n")
    print(f"Prepared {selected} unlabeled requests from a population of {count}.")


if __name__ == "__main__":
    main()
