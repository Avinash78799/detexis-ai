"""Export explicitly labeled, tenant-scoped requests. No automatic attack labels."""
import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
from uuid import UUID

from detexis_shield.redact import redact_query
from sqlalchemy import select
from .db import SessionLocal
from .models import Event
from .schemas import MAX_INGEST_QUERY_LENGTH
from .worker import utc

EXPORT_BATCH_SIZE = 500


def read_labels(path):
    def unique_object(pairs):
        result = dict(pairs)
        if len(result) != len(pairs):
            raise ValueError("review labels contain duplicate event IDs")
        return result

    return json.loads(Path(path).read_text(encoding="utf-8"), object_pairs_hook=unique_object)


def check_labels(labels):
    if not isinstance(labels, dict) or not labels:
        raise ValueError("provide a nonempty object mapping reviewed event IDs to labels")
    for event_id, label in labels.items():
        try:
            canonical = str(UUID(event_id))
        except (ValueError, TypeError, AttributeError):
            raise ValueError("event IDs must be canonical UUID strings") from None
        if event_id != canonical:
            raise ValueError("event IDs must be canonical UUID strings")
        if type(label) is not int or label not in (0, 1):
            raise ValueError("labels must be reviewed integers 0 or 1")


def sample_labels(report, site_id):
    if not isinstance(report, dict) or report.get("site_id") != site_id:
        raise ValueError("review sample does not belong to the selected site")
    requests = report.get("requests")
    if not isinstance(requests, list):
        raise ValueError("review sample must contain a request list")
    labels = {}
    for request in requests:
        if not isinstance(request, dict) or not isinstance(request.get("event_id"), str) or "label" not in request:
            raise ValueError("review sample rows require an event ID and label")
        event_id = request["event_id"]
        if event_id in labels:
            raise ValueError("review sample contains duplicate event IDs")
        labels[event_id] = request["label"]
    return {event_id: label for event_id, label in labels.items() if label is not None}


def reviewed_window(report, site_id):
    """Recheck the complete closed window, including the evidence shown to the reviewer."""
    from .sample_review import build_sample, MAX_SAMPLE

    labels = sample_labels(report, site_id)
    check_labels(labels)
    try:
        start = datetime.fromisoformat(report["start"])
        end = datetime.fromisoformat(report["end_exclusive"])
        if end.utcoffset() is None or end > datetime.now(timezone.utc):
            raise ValueError
    except (KeyError, ValueError, TypeError):
        raise ValueError("session review requires a closed sample window") from None
    current = build_sample(site_id, start, end, MAX_SAMPLE, seed=0)
    count = current["population_requests"]
    if (len(labels) != count or report.get("population_requests") != count
            or report.get("sample_size") != count):
        raise ValueError("session review must cover every request in the original window")
    submitted = {row["event_id"]: row for row in report["requests"]}
    for row in current["requests"]:
        event_id = row["event_id"]
        if submitted.get(event_id) != {**row, "label": labels.get(event_id)}:
            raise ValueError("session review evidence changed; sample and review the window again")
    return labels


def export(site_id, labels, dataset, output, *, sessions=None):
    check_labels(labels)
    if sessions is not None:
        if not isinstance(sessions, dict) or set(sessions) != set(labels):
            raise ValueError("session map must cover exactly the reviewed event IDs")
        for value in sessions.values():
            if not isinstance(value, str) or str(UUID(value)) != value or UUID(value).version != 4 or value in labels:
                raise ValueError("use independent UUID4 session pseudonyms, never tokens or event IDs")
    if not isinstance(dataset, str) or not dataset.strip():
        raise ValueError("dataset name must identify the reviewed source")
    ordered_ids = list(labels)
    rows = []
    with SessionLocal() as db:
        for start in range(0, len(ordered_ids), EXPORT_BATCH_SIZE):
            batch = ordered_ids[start:start + EXPORT_BATCH_SIZE]
            rows.extend(db.execute(select(Event.event_id, Event.received_at, Event.path,
                                          Event.query_redacted, Event.ip_hash)
                        .where(Event.site_id == site_id, Event.event_id.in_(batch))).all())
    if len(rows) != len(labels):
        raise ValueError("some reviewed events are missing from the selected site; no dataset was exported")

    rows.sort(key=lambda row: (utc(row.received_at), row.event_id))
    with open(output, "x", encoding="utf-8", opener=lambda path, flags: os.open(path, flags, 0o600)) as stream:
        for row in rows:
            record = {"path": row.path,
                      "query_redacted": redact_query(row.query_redacted, max_len=MAX_INGEST_QUERY_LENGTH),
                      "ts": utc(row.received_at).isoformat(), "session_id": (row.ip_hash if sessions is None else
                          hashlib.sha256(f"{site_id}:{sessions[row.event_id]}".encode()).hexdigest()),
                      "session_source": "daily_ip_proxy" if sessions is None else "application_session",
                      "dataset": dataset, "label": labels[row.event_id],
                      "provenance": "operator-reviewed site telemetry"}
            if sessions is not None:
                # Stable across review windows and dataset renames. Neither identifier
                # is a model feature. Event IDs are unique only within a site.
                record["site_fingerprint"] = hashlib.sha256(f"site:{site_id}".encode()).hexdigest()
                record["event_fingerprint"] = hashlib.sha256(
                    f"event:{site_id}:{row.event_id}".encode()).hexdigest()
            stream.write(json.dumps(record) + "\n")
    return len(rows)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("site_id")
    parser.add_argument("labels", type=Path)
    parser.add_argument("dataset")
    parser.add_argument("output", type=Path)
    parser.add_argument("--from-sample", action="store_true", help="Read completed labels from a review sample")
    parser.add_argument("--sessions", type=Path, help="Reviewed event IDs mapped to opaque session UUID4 pseudonyms")
    args = parser.parse_args()
    try:
        labels = read_labels(args.labels)
        if args.from_sample:
            labels = (reviewed_window if args.sessions else sample_labels)(labels, args.site_id)
        sessions = read_labels(args.sessions) if args.sessions else None
        print(export(args.site_id, labels, args.dataset, args.output, sessions=sessions))
    except (ValueError, OSError) as exc:
        parser.exit(2, f"Export failed: {exc}\n")
