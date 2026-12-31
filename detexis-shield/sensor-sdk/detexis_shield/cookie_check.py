"""Optional, bounded cookie value checks. Never export names, values or hashes."""
from urllib.parse import unquote

from .form_check import CHAIN, private_reference

LIMIT = 4096
EXECUTION = "cookie_execution_syntax"
DESTINATION = "cookie_private_destination"


def inspect_cookie(raw):
    if not raw or len(raw) > LIMIT:
        return ()
    flags = []
    for pair in raw.split(b";", 32)[:32]:
        _, sep, data = pair.partition(b"=")
        if not sep or not data or len(data) > 1024:
            continue
        value = data.strip().decode("latin-1")
        if len(value) >= 2 and value[0] == value[-1] == '"':
            value = value[1:-1]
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
