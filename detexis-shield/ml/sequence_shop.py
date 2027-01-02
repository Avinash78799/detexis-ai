"""Exploratory robustness check with a separate, unlabeled shop log."""
from itertools import chain
import json
from pathlib import Path
import re
import sys
from tempfile import TemporaryDirectory

from compare_standalone import SOURCES
from sequence_data import Writer, file_hash, minute_start, build
from sequence_v16 import verify_counts, shards, fit, calibrate, scores, evaluate


def shop(path, dest):
    if file_hash(path) != SOURCES["18895701"]:
        raise ValueError("Unexpected access log digest")
    pattern = re.compile(r'^(\S+) .*?\[([^\]]+):(\d\d) ([+-]\d{4})\] "GET (/\S{0,8191}) HTTP/[0-9.]+" (\d{3}) ')
    writer = Writer(dest)
    try:
        with path.open(encoding="utf8", errors="replace") as f:
            for line in f:
                m = pattern.match(line)
                if m:
                    client, minute, second, offset, target, status = m.groups()
                    stamp = minute_start(minute, offset) + int(second)
                    # Weak training assumption only. Never count these as verified negatives.
                    writer.add("shop", client, stamp, target, "GET", int(status), 0)
    finally:
        writer.close()
    return writer.counts["shop"]


def run_augmented(folder, path):
    counts = verify_counts(folder)
    with TemporaryDirectory(prefix="shield-shop-") as tmp:
        dest = Path(tmp)/"shop"
        count = shop(path, dest)
        model = fit(chain(shards(folder, "fit", counts["fit"]), shards(dest, "shop", count)))
    def stream(name):
        return scores(model, shards(folder, name, counts[name]))
    threshold = calibrate(stream("calibration"))
    report = dict(alert_eligible=False, exploratory=True, shop_unreviewed=count,
                  threshold=threshold, counts=counts)
    print("Calibrated", threshold, count, flush=True)
    for part in ("later", "external"):
        report[part] = evaluate(stream(part), threshold)
        print(part, report[part], flush=True)
    return report


if __name__ == "__main__":
    with TemporaryDirectory(prefix="shield-replay-") as tmp:
        folder = Path(tmp)/"shards"
        root = Path(sys.argv[1])
        build(root, folder)
        report = run_augmented(folder, root/"zen-18895701")
    Path(sys.argv[2]).write_text(json.dumps(report, indent=2)+"\n")
