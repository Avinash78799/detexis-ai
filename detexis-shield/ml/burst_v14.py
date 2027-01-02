"""Offline burst anomaly diagnostic. No URL model flags or incident decisions."""
from collections import Counter, defaultdict
import json
from pathlib import Path
import re
import sys
from urllib.parse import unquote

from compare_standalone import SOURCES, file_hash
from replay_enumeration import digest, missing_path, records, REQUEST, PREFIX


def fit(path):
    if file_hash(path) != SOURCES["18895701"]:
        raise ValueError("Unexpected access log digest")
    pattern = re.compile(r'^(\S+) .*?\[([^\]]+):\d\d ([+-]\d{4})\] "GET (/\S{0,8191}) HTTP/[0-9.]+" (\d{3}) ')
    groups = defaultdict(set)
    with path.open(encoding="utf8", errors="replace") as f:
        for line in f:
            match = pattern.match(line)
            if not match:
                continue
            address, minute, offset, target, status = match.groups()
            seen = groups[digest(json.dumps([address, minute, offset]))]
            route = missing_path("GET", int(status), unquote(target.partition("?")[0]))
            if route:
                seen.add(digest(route))
    return Counter(map(len, groups.values()))


def tail(histogram, count):
    return (1 + sum(n for k, n in histogram.items() if k >= count)) / (1 + sum(histogram.values()))


def replay(root):
    hist = fit(root/"zen-18895701")
    alpha = .0001
    cutoff = next((i for i in range(1, max(hist)+2) if tail(hist, i) <= alpha), None)
    if cutoff is None:
        raise ValueError("Insufficient reference windows for the chosen tail")
    print("Reference windows",sum(hist.values()),"cutoff",cutoff,flush=True)
    totals = Counter()
    windows = defaultdict(list)
    for index, row in enumerate(records(root)):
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
    sessions = set()
    for entries in windows.values():
        seen = set()
        for _, index, path, attack in sorted(entries):
            if len(seen) < cutoff:
                seen.add(path)
            if len(seen) >= cutoff:
                totals[f"flagged_{attack}"] += 1
                if not attack:
                    sessions.add(index)
        totals["flagged_minutes"] += int(len(seen) >= cutoff)
    totals["normal_sessions_flagged"] = len(sessions)
    return dict(eligible=False, reference_minutes=sum(hist.values()), histogram=hist, alpha=alpha,
                cutoff=cutoff, results={key: totals[key] for key in ("parsed_0","parsed_1",
                "flagged_0","flagged_1","flagged_minutes","normal_sessions_flagged")})


if __name__ == "__main__":
    result = replay(Path(sys.argv[1]))
    Path(sys.argv[2]).write_text(json.dumps(result,indent=2)+"\n")
    print(result["results"])
