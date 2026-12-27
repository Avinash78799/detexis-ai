"""Outbound-only agent. Never accept a remote path or ClamD command."""
import os
from pathlib import Path
import re
import time

from websockets.exceptions import WebSocketException
from websockets.sync.client import connect

from app import malware


def serve(connection):
    while True:
        message = connection.recv()
        if not isinstance(message, bytes) or not 16 <= len(message) <= 16 + malware.MAX_FILE_BYTES:
            return
        nonce, sample = message[:16], message[16:]
        try:
            if sample:
                malware.engine_info("clamav")
                reply = malware.exchange("clamav", b"zINSTREAM\0", sample)
            else:
                reply = malware.exchange("clamav", b"zVERSION\0")
        except (OSError, UnicodeError, malware.ScanUnavailable):
            reply = "unavailable"
        finally:
            del sample, message
        connection.send(nonce + reply.encode("utf-8"))


def main():
    host = os.environ["SHIELD_CLOUD_HOST"]
    token = Path("/run/secrets/agent").read_text(encoding="ascii").strip()
    if not re.fullmatch(r"[a-z0-9-]+\.up\.railway\.app", host) or not re.fullmatch(r"[a-f0-9]{64}", token):
        raise SystemExit("Check the configured host and agent secret")
    delay = 2
    while True:
        try:
            with connect("wss://" + host + "/internal/file-engine",
                         additional_headers={"Authorization": "Bearer " + token},
                         compression=None, proxy=None, open_timeout=10, close_timeout=3,
                         max_size=16 + malware.MAX_FILE_BYTES, max_queue=1) as connection:
                print("Connected to Shield", flush=True)
                delay = 2
                serve(connection)
        except (OSError, WebSocketException, TimeoutError) as error:
            print("Reconnecting:", type(error).__name__, flush=True)
        time.sleep(delay)
        delay = min(60, delay * 2)


if __name__ == "__main__":
    main()
