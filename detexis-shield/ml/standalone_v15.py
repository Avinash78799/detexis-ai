"""Offline v15. Add within-value context without relying on traffic or rule verdicts."""
import re
from pathlib import Path
from urllib.parse import unquote, unquote_plus

from standalone_v14 import GROUPS, experiment, features as baseline

WORDS = re.compile("[a-z]+")
PUNCT = re.compile(r"[;&|$`<>\x00-\x1f]")
PRIVATE = re.compile(r"(?<![\w.])(?:10\.|172\.(?:1[6-9]|2\d|3[01])\.|192\.168\.|127\.|169\.254\.|localhost\b|\[::1\])")


def context(value):
    words = set(WORDS.findall(value))
    local, scheme, _, execution, command, runtime = [bool(words & g) for g in GROUPS]
    operator = bool(PUNCT.search(value))
    call = "(" in value and ")" in value
    return [
        int(bool(PRIVATE.search(value))), int(scheme and (local or "//" in value)),
        int(execution and call), int(command and operator), int(runtime and execution),
        int(command and "/" in value), int(call and operator),
        min(6, len(PUNCT.findall(value))), min(6, value.count("/")),
        min(6, value.count(".")), min(6, value.count(" ")),
    ]


def features(path, query):
    values = [unquote(path[:2048]).lower()]
    for field in query[:1024].split("&"):
        values.append(unquote(unquote_plus(field.partition("=")[2])).lower())
    return baseline(path, query) + list(map(max, zip(*(context(v) for v in values))))


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("data", type=Path)
    parser.add_argument("output", type=Path)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--external", type=Path)
    mode.add_argument("--replay", action="store_true")
    args = parser.parse_args()
    if args.external or args.replay:
        import json
        from standalone_v14 import file_hash

        digest = json.loads(Path(__file__).with_name("v15-results.json").read_text())["model_sha256"]
        if file_hash(args.output / "candidate.json") != digest:
            raise ValueError("Unexpected model digest")
        if args.external:
            from external_v14 import audit
            audit(args.data, args.output, args.external, encode_pair=features)
        else:
            from replay_v14 import run
            run(args.data, args.output, encode_pair=features)
    else:
        experiment(args.data, args.output, encode_pair=features, calibration_fpr=.001)
