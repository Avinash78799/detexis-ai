"""Offline paired classifier evaluation. Scores are decision indices, never probabilities."""
from pathlib import Path
import json
import sys

import numpy as np

from compare_supplement import prepare_experiment
from standalone_sessions import normal_sessions
from train import choose_threshold, fit_pair, metrics
from app.ml_pair import combine

CALIBRATION_BOUND = .0005


def benchmark(root):
    fit, additions, calibration, tests, scored = prepare_experiment(root)
    pair = fit_pair(fit, additions, calibration, CALIBRATION_BOUND)
    x, y = zip(*calibration)
    combined = pair.scores(x)
    pair.threshold = max(.5, choose_threshold(y, combined, CALIBRATION_BOUND))
    pair.calibration = metrics(y, combined, pair.threshold)
    report = dict(alert_eligible=False, added=len(additions), cutoffs=pair.cutoffs,
                  threshold=pair.threshold, calibration=pair.calibration)
    for name, rows in tests:
        x, y = zip(*rows)
        first, second = pair.components(x)
        combined = combine(first, second, pair.cutoffs)
        report[name] = metrics(y, combined, pair.threshold)
        positive = np.asarray(y) == 1
        original = first > pair.cutoffs[0]
        supplemental = second > pair.cutoffs[1]
        report[name]["lost_on_supplement"] = int((positive & original & ~supplemental).sum())
        report[name]["gained_on_supplement"] = int((positive & ~original & supplemental).sum())
        report[name]["lost_on_pair"] = int((positive & original & (combined <= pair.threshold)).sum())
    for family in ("benign", "rce", "xss"):
        x, flags = zip(*[(v, flag) for label, v, flag in scored if label == family])
        hits = pair.scores(x) > pair.threshold
        report[family] = dict(scored=len(flags), flagged=int(hits.sum()),
                              with_form=int(np.logical_or(hits, flags).sum()))
    report["logatlas"] = normal_sessions(root, pair.scores, pair.threshold)
    return report, pair


if __name__ == "__main__":
    print(json.dumps(benchmark(Path(sys.argv[1]))[0], indent=2))
