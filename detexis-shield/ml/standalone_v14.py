"""Standalone URL model experiment. Never writes raw targets or promotes a model."""
from collections import Counter
import json
from pathlib import Path
import re
import sys
from urllib.parse import unquote, unquote_plus

import numpy as np
from xgboost import XGBClassifier

from compare_supplement import load_requests
from app.ml_features import URL
from replay_classifier import encode, project, partitions, file_hash, choose_threshold, metrics

GROUPS = [frozenset(line.split()) for line in (
    "localhost local internal metadata loopback admin",
    "http https ftp file gopher dict ldap",
    "url uri callback src webhook proxy target host remote endpoint",
    "cmd command exec shell system eval runtime process popen phpinfo",
    "whoami id uname nslookup bash sh curl wget cat ping pwd chmod",
    "java python php os subprocess import lang bin",
)]


def features(path, query):
    base = encode(path, query)
    text = unquote(path[:2048] + " " + unquote_plus(query[:1024])).lower()
    tokens = set(re.findall("[a-z]+", text))
    counts = [len(group & tokens) for group in GROUPS]
    counts.extend(min(4, text.count(k)) for k in (
        "127.", "169.254.", "::1", "192.168.", "0.0.0.0", "://", ":///", "/etc/",
        "&&", ";", "|", "$(", chr(96), "/**/", chr(0), "{{", "}}", ".get", "/bin/"))
    return base + counts


def experiment(root, dest, *, encode_pair=features, calibration_fpr=.0005):
    report, fit, calibration, tests = partitions(root, lambda p, q: (p, q))
    seen = {pair for rows in (fit, calibration, *(r for _, r in tests)) for pair, _ in rows}
    holdout = Counter()
    def targets(file):
        for family, target, _ in load_requests(file):
            if not target:
                continue
            try:
                data = project({"target": target, "ua": ""})
            except ValueError:
                continue
            yield family, (data["path"], data["query_redacted"])

    for file in sorted(root.glob("audit-test-*.parquet")):
        for family, pair in targets(file):
            holdout[family, pair] += 1
    if not holdout:
        raise ValueError("Missing evaluation data")
    reserved = {pair for _, pair in holdout}
    fit = [(pair, y) for pair, y in fit if pair not in reserved]
    source = root / "fit-train-00005.parquet"
    if file_hash(source) != "569911cecf816c176eba513a4161a17c939bdc9e8ebf2c0f3cf91ef659b2b2d1":
        raise ValueError("Unexpected supplement")
    extra = {}
    for family, pair in targets(source):
        if pair in seen or pair in reserved or family not in {"benign","rce","ssrf","xss"}:
            continue
        label = int(family != "benign")
        extra[pair] = label if extra.get(pair, label) == label else None
    fit.extend((pair, y) for pair, y in extra.items() if y is not None)
    print("Training",len(fit),flush=True)
    def matrix(rows):
        return np.asarray([encode_pair(*pair) for pair, _ in rows], dtype=np.float32)
    x = matrix(fit)
    # Weight both classes equally within rare syntax groups. Preserve benign counterexamples.
    syntax = [URL.index(k) for k in ("tag_handler", "inline_handler", "server_call", "shell_chain")]
    address_start = len(URL) + len(GROUPS)
    address = x[:, address_start:address_start + 5]
    weights = np.where(np.any(x[:, syntax] > 0, axis=1) | np.any(address > 0, axis=1), 12., 1.)
    model = XGBClassifier(n_estimators=240,max_depth=5,learning_rate=.075,
                          colsample_bytree=.72,random_state=42,n_jobs=2)
    model.fit(x, [y for _, y in fit], sample_weight=weights)
    for name, rows in [("calibration",calibration),*tests]:
        scores = model.predict_proba(matrix(rows))[:,1]
        labels = [y for _, y in rows]
        if name == "calibration":
            threshold = choose_threshold(labels, scores, calibration_fpr)
        report["results"][name] = metrics(labels, scores, threshold)
    counts = {}
    pairs = sorted(reserved)
    predictions = dict(zip(pairs,model.predict_proba(matrix([(p,0) for p in pairs]))[:,1] > threshold))
    for (family,pair), n in holdout.items():
        row = counts.setdefault(family,dict(scored=0,flagged=0))
        row["scored"] += n
        row["flagged"] += int(predictions[pair])*n
    dest.mkdir(parents=True,exist_ok=True)
    model.save_model(dest/"candidate.json")
    report.update(threshold=float(threshold), microdata=counts, fit=len(fit), development_only=True,
                  model_sha256=file_hash(dest/"candidate.json"))
    (dest/"results.json").write_text(json.dumps(report,indent=2))
    print(report["results"]["waf"],counts["benign"],counts["rce"],counts["ssrf"],flush=True)


if __name__ == "__main__":
    experiment(Path(sys.argv[1]),Path(sys.argv[2]))
