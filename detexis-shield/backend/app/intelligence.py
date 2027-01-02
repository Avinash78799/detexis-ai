"""Public KEV identifiers only. Never send project inventory to the feed."""
import json
import re
import threading
import time
from pathlib import Path
from datetime import datetime, timezone

import httpx

URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
LOCK = threading.Lock()
_cache = json.loads(Path(__file__).with_name("kev_snapshot.json").read_text(encoding="utf-8"))
_retry = 0


def catalog(data):
    rows = data["vulnerabilities"]
    if not isinstance(rows, list) or not rows or len(rows) != data["count"]:
        raise ValueError("Incomplete catalog")
    issued = datetime.fromisoformat(data["dateReleased"].replace("Z", "+00:00"))
    if issued.tzinfo is None or issued.timestamp() > time.time() + 86400:
        raise ValueError("Invalid release timestamp")
    ids = {row["cveID"] for row in rows}
    if len(ids) != len(rows) or any(not re.fullmatch(r"CVE-\d{4}-\d{4,12}", code) for code in ids):
        raise ValueError("Invalid identifiers")
    return {"released": issued.isoformat(), "ids": sorted(ids)}


def download():
    with httpx.stream("GET", URL, timeout=5, follow_redirects=False, trust_env=False,
                      headers={"Accept-Encoding": "identity"}) as response:
        response.raise_for_status()
        start = time.monotonic()
        buf = bytearray()
        for chunk in response.iter_raw(65536):
            buf.extend(chunk)
            if len(buf) > 8388608 or time.monotonic() - start > 8:
                raise ValueError("Feed budget exceeded")
    return catalog(json.loads(buf))


def intelligence():
    global _cache, _retry
    if time.monotonic() >= _retry and LOCK.acquire(blocking=False):
        try:
            if time.monotonic() >= _retry:
                _retry = time.monotonic() + 900
                try:
                    latest = download()
                    if _cache and datetime.fromisoformat(latest["released"]) < datetime.fromisoformat(_cache["released"]):
                        raise ValueError("Older catalog")
                    _cache = dict(latest, checked=datetime.now(timezone.utc).isoformat(), stale=False)
                    _retry = time.monotonic() + 21600
                except (httpx.HTTPError, ValueError, TypeError, KeyError, AttributeError, OverflowError):
                    if _cache:
                        _cache = dict(_cache, stale=True)
        finally:
            LOCK.release()
    return _cache or {"ids": [], "stale": True}
