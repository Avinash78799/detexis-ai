"""Explicit, third-party ClamAV submission. No fallback from private scans."""
import json
import os
import time

import httpx

from .malware import MAX_FILE_BYTES, ScanUnavailable

ENDPOINT = "https://api.trythreatless.com/api/v1/scans"
FILENAME = "sample.bin"


def configured():
    return bool(os.getenv("SHIELD_THREATLESS_KEY", "").strip())


def scan(content):
    key = os.getenv("SHIELD_THREATLESS_KEY", "").strip()
    if not key or not 0 < len(content) <= MAX_FILE_BYTES:
        raise ScanUnavailable()
    try:
        deadline = time.monotonic() + 15
        with httpx.Client(trust_env=False, follow_redirects=False, timeout=8) as client:
            with client.stream("POST", ENDPOINT,
                               headers={"X-API-KEY": key, "Accept-Encoding": "identity"},
                               files={"file": (FILENAME, content, "application/octet-stream")}) as response:
                if response.status_code == 429:
                    raise ScanUnavailable("quota")
                if (response.status_code != 200 or response.headers.get("content-encoding", "identity") != "identity"
                        or response.headers.get("content-type", "").split(";")[0].strip() != "application/json"):
                    raise ScanUnavailable()
                raw = bytearray()
                for chunk in response.iter_bytes():
                    if len(raw) + len(chunk) > 8192 or time.monotonic() > deadline:
                        raise ScanUnavailable()
                    raw.extend(chunk)
        result = json.loads(raw)
    except (httpx.HTTPError, ValueError, UnicodeError, RecursionError) as error:
        raise ScanUnavailable() from error
    if (not isinstance(result, dict) or result.get("filename") != FILENAME
            or type(result.get("sizeInBytes")) is not int or result["sizeInBytes"] != len(content)
            or type(result.get("infected")) is not bool or "virusName" not in result):
        raise ScanUnavailable()
    signature = result["virusName"]
    if result["infected"]:
        if not isinstance(signature, str) or not signature.strip() or len(signature) > 256 or not signature.isprintable():
            raise ScanUnavailable()
        verdict = "needs_review" if signature.startswith("Heuristics.") else "signature_detected"
    elif signature is None:
        verdict = "no_signature_detected"
    else:
        raise ScanUnavailable()
    return {"engine": "Threatless ClamAV (signature date unverified)", "signature": signature,
            "verdict": verdict, "review_reason": "heuristic_signal" if verdict == "needs_review" else None}
