"""Offline replay of HTTP 404 bursts. No targets are fetched or exported."""
from collections import Counter, defaultdict
from hashlib import blake2b
import json
import re
import sys
from urllib.parse import unquote

from evaluate_sessions import records, REQUEST
from app.rules import MISSING_PATH_LIMIT, missing_path
from pathlib import Path

PREFIX = re.compile(r'^(\S+) .*?\[([^]]+):(\d\d) ([+-]\d{4})\] "GET ')


def digest(value):
    return blake2b(value.encode(), digest_size=16).digest()


def replay(rows):
    windows = defaultdict(list)
    totals = Counter()
    for index, row in enumerate(rows):
        attack = int(row["is_attack"])
        host = json.loads(row["metadata"])["host"]
        for line in row["logs"]:
            request = REQUEST.search(line)
            if not request:
                continue
            totals[f"parsed_{attack}"] += 1
            if not line.startswith(" 404 ", request.end()):
                continue
            start = PREFIX.match(line)
            if not start:
                continue
            path = missing_path("GET", 404, unquote(request[1].partition("?")[0]))
            if path:
                ip, minute, second, offset = start.groups()
                key = digest(json.dumps([host, ip, minute, offset]))
                windows[key].append((second, index, digest(path), attack))
                totals[f"eligible_{attack}"] += 1
    sessions = set()
    for entries in windows.values():
        seen = set()
        for second, index, path, attack in sorted(entries, key=lambda x: (x[0], x[1])):
            if len(seen) < MISSING_PATH_LIMIT:
                seen.add(path)
            if len(seen) >= MISSING_PATH_LIMIT:
                totals[f"flagged_{attack}"] += 1
                if not attack:
                    sessions.add(index)
        totals["flagged_minutes"] += int(len(seen) >= MISSING_PATH_LIMIT)
    return dict(totals, normal_session_rows_flagged=len(sessions))


if __name__ == "__main__":
    print(json.dumps(replay(records(Path(sys.argv[1]))), indent=2))
