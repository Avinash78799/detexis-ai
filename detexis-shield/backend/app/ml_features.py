"""Shared standalone classifier inputs. Only the SDK-visible URL is used."""
import math

from .rules import syntax_features
from .advisory import SYMBOLS, TOKENS, describe

BASE = ["payload_len", "special_char_ratio", "num_params", "path_depth"]
URL = BASE + [f"symbol_{ord(c)}" for c in SYMBOLS] + [
    "token_" + t.encode().hex() for t in TOKENS
] + [
    "keywords", "spaces", "symbol_types", "call", "sql_words", "markup_words",
    "system_words", "resource_words", "shell_words", "language_words",
    "slashes", "query_separators", "query_escapes", "dots", "numeric_comparison",
    "control_character", "markup", "event_assignment", "scheme", "parent_directory",
    "digits", "length_bits", "query_bits", "symbol_clusters", "word_types",
]
URL_V1 = URL.copy()
URL += [
    "tag_handler", "inline_handler", "server_call", "execution_context", "shell_chain",
]


def vector(features, names, path=None, query=None):
    values = [features[name] for name in BASE]
    if names == BASE:
        return values
    if names not in (URL, URL_V1) or not isinstance(path, str) or not isinstance(query, str):
        raise ValueError("Missing URL or incompatible classifier schema")
    values.extend(describe(path, query))
    if names == URL:
        values.extend(syntax_features(path, query))
    if len(values) != len(names):
        raise ValueError("URL feature count changed")
    return values


def upper_fpr(fp, negatives):
    if negatives == 0:
        return 1.0
    # Wilson 95% upper confidence bound, reported beside the empirical FPR.
    z = 1.959963984540054
    p = fp / negatives
    return (p + z*z/(2*negatives) + z*math.sqrt(p*(1-p)/negatives + z*z/(4*negatives*negatives))) / (1 + z*z/negatives)
