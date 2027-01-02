"""Inert form replay. No body, field, URL or raw transaction is exported."""
from collections import Counter, defaultdict
import base64
import json
from pathlib import Path
import sys

import pyarrow.parquet as pq

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "sensor-sdk"))
from detexis_shield.form_check import FormCheck


def observe(raw, *, both=False):
    head, sep, body = raw.partition(b"\r\n\r\n")
    if not sep:
        head, sep, body = raw.partition(b"\n\n")
    if not sep:
        return None
    lines = head.splitlines()
    if not lines:
        return None
    headers = {}
    for line in lines[1:]:
        key, _, value = line.partition(b":")
        headers[key.strip().lower()] = value.strip()
    check = FormCheck.create(lines[0].partition(b" ")[0].decode("ascii", "ignore"),
                             headers.get(b"content-type", b"").decode("latin-1"),
                             headers.get(b"content-length"), headers.get(b"content-encoding"), streamed=True)
    if check and len(body) <= 8192 and (check.length is None or len(body) == check.length):
        check.observe(body, final=True)
        return (check.flagged, check.private) if both else check.flagged
    return None


def audit(root):
    totals = defaultdict(Counter)
    for file in sorted(root.glob("audit-test-*.parquet")):
        for batch in pq.ParquetFile(file).iter_batches(2048):
            for row in batch.to_pylist():
                result = observe(base64.b64decode(row["raw_bytes_b64"]))
                counts = totals[row["family"]]
                counts["total"] += 1
                counts["eligible"] += int(result is not None)
                counts["flagged"] += int(bool(result))
    return dict(totals)


if __name__ == "__main__":
    print(json.dumps(audit(Path(sys.argv[1])), indent=2))
