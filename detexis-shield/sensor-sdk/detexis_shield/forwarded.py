"""Classify anomalous forwarding metadata locally. Never derive identity from it."""
from urllib.parse import unquote

from .form_check import CHAIN, private_reference

MAX_BYTES = 1024
MAX_FIELDS = 4
EXECUTION = "forwarded_execution_syntax"
DESTINATION = "forwarded_private_destination"


def inspect_forwarded(raw):
    """No DNS, network lookup, retained addresses or raw header in the result."""
    if not raw or len(raw) > MAX_BYTES:
        return ()
    text = raw.decode("latin-1")
    if not any(char in text for char in "%/;&|$\x60"):
        return ()
    flags = []
    for item in text.split(",", 16)[:16]:
        value = item.strip()
        for _ in range(2):
            if "%" not in value:
                break
            value = unquote(value)
        if EXECUTION not in flags and CHAIN.search(value.replace("/**/", " ").replace("\x00", " ")):
            flags.append(EXECUTION)
        if DESTINATION not in flags and private_reference("url", value):
            flags.append(DESTINATION)
        if len(flags) == 2:
            break
    return tuple(flags)
