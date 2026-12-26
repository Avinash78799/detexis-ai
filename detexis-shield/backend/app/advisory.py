"""Local advisory scoring. These scores never contribute to incident decisions."""
from collections import Counter
from functools import lru_cache
import hashlib
import os
import json
import math
from pathlib import Path
import re
from urllib.parse import unquote_plus

SYMBOLS = "<>\"'`|;&{}()[]:$!\\/@%#=+*~^"
TOKENS = ("../", "//", "://", "--", "/*", "*/", "&&", "||", "{{", "}}", "()", "0x", "%2")
WORDS = frozenset("select union where from insert update drop and or sleep null script javascript alert eval onload onerror document window etc passwd file localhost".split())
GROUPS = tuple(frozenset(s.split()) for s in (
    "select union where from insert update drop and or sleep null table delete join having order group by database limit",
    "script javascript alert eval onload onerror document window svg iframe img body div style html src",
    "etc passwd windows system root proc win ini boot config env git admin",
    "file localhost http https ftp data php host url redirect",
    "exec system cmd shell bin bash curl wget cat echo ping python sh powershell",
    "class import constructor function return string prototype get set request object process",
))
SCHEMA = 2
DIGEST = "affc0658073e7eb07b2a3c69984ff62241f37993a1e47fe4f5dce7c9649beb9c"


def describe(path, redacted_query):
    # Bound work even on malformed telemetry. Never include the host, UA or cookies.
    text = (path[:2048] + " " + unquote_plus(redacted_query[:1024])).lower()
    tokens = set(re.findall("[a-z]+", text))
    counts = Counter(text)
    vector = [min(8, counts[c]) for c in SYMBOLS]
    vector.extend(min(4, text.count(t)) for t in TOKENS)
    vector.extend((len(WORDS.intersection(tokens)),
                   min(8, text.count(" ") - 1),
                   len(set(text).intersection(SYMBOLS)),
                   int(bool(re.search(r"[a-z]\s*\(", text)))))
    # Distinguish punctuation in ordinary URLs from combinations in code-like values.
    vector.extend(len(group & tokens) for group in GROUPS)
    vector.extend((min(16, path.count("/")), min(12, redacted_query.count("&")),
                   min(8, redacted_query.count("%")), min(8, counts["."]),
                   int(bool(re.search(r"\d\s*[=<>]\s*\d", text))),
                   int(bool(re.search(r"[\x00-\x1f\x7f]", text))),
                   int(bool(re.search(r"[<][!/?a-z]", text))),
                   int(bool(re.search(r"on[a-z]{3,20}\s*=", text))),
                   int(bool(re.search(r"[a-z]{2,12}://", text))),
                   int(bool(re.search(r"\.{2,}[/\\]", text))),
                   min(12, sum(c.isdigit() for c in text)),
                   min(16, len(text).bit_length()),
                   min(16, len(redacted_query).bit_length()),
                   min(8, len(re.findall(r"[^a-z0-9_.=&/% -]{2,}", text))),
                   min(16, len(tokens))))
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
