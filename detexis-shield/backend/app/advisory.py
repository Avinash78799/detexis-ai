"""Local advisory scoring. These scores never contribute to incident decisions."""
from collections import Counter
from functools import lru_cache
import json
import hashlib
import os
import math
from pathlib import Path
import re
from urllib.parse import unquote_plus

SYMBOLS = "<>\"'`|;&{}()[]:$!\\/@%#=+*~^"
TOKENS = ("../", "//", "://", "--", "/*", "*/", "&&", "||", "{{", "}}", "()", "0x", "%2")
WORDS = frozenset("select union where from insert update drop and or sleep null script javascript alert eval onload onerror document window etc passwd file localhost".split())
SCHEMA = 1
DIGEST = "a2fa3796fcf406abb88f1d6537e1d948f547e8e49c296f2975c9a883d5e89f9f"


def describe(path, redacted_query):
    # Bound work even on malformed telemetry. Never include the host, UA or cookies.
    text = (path[:2048] + " " + unquote_plus(redacted_query[:1024])).lower()
    counts = Counter(text)
    vector = [min(8, counts[c]) for c in SYMBOLS]
    vector.extend(min(4, text.count(t)) for t in TOKENS)
    vector.extend((len(WORDS.intersection(re.findall("[a-z]+", text))),
                   min(8, text.count(" ") - 1),
                   len(set(text).intersection(SYMBOLS)),
                   int(bool(re.search(r"[a-z]\s*\(", text)))))
    return vector


def score(model, vector):
    margin = model["bias"]
    for tree in model["trees"]:
        index = 0
        for _ in range(4):
            column, cutoff, left, right, weight = tree[index]
            if left == -1:
                margin += weight
                break
            index = left if vector[column] <= cutoff else right
        else:
            raise ValueError("Invalid tree depth")
    return 1 / (1 + math.exp(-margin))


@lru_cache(maxsize=1)
def load():
    raw = Path(__file__).with_name("advisory.json").read_bytes().replace(b"\r\n", b"\n")
    if hashlib.sha256(raw).hexdigest() != DIGEST:
        raise ValueError("Unexpected advisory artifact")
    data = json.loads(raw)
    if (data["schema"] != SCHEMA or not 0 < len(data["trees"]) <= 100
            or not 0 < data["threshold"] <= 1):
        raise ValueError("Incompatible advisory model")
    return data


def enabled():
    return os.getenv("SHIELD_ADVISORY_ML") == "1"


def predict(path, redacted_query):
    if not enabled():
        return None
    try:
        model = load()
        value = score(model, describe(path, redacted_query))
        if math.isfinite(value):
            return {"version": model["version"], "above_threshold": value > model["threshold"]}
    except Exception:
        # Preserve rule and scanner behavior on any model failure.
        return None
