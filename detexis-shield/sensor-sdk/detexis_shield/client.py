import json
import logging
import math
import queue
import random
import threading
import time
from email.utils import parsedate_to_datetime
from os import PathLike

import httpx


RETRYABLE_STATUS = {408, 429, 500, 502, 503, 504}
MAX_RETRY_DELAY = 2.0
MAX_OUTAGE_RETRY_WINDOW = 120.0
log = logging.getLogger(__name__)


def retry_after_seconds(value: str) -> float:
    """Support Retry-After's integer seconds or HTTP date; ignore invalid values."""
    try:
        value = value.strip()
        if value.isascii() and value.isdigit():
            return float(value)
        date = parsedate_to_datetime(value)
        if date.tzinfo is not None:
            return max(0.0, date.timestamp() - time.time())
    except (ValueError, TypeError, OverflowError):
        pass
    return 0.0


class ShieldClient:
    """Buffers events and ships them in the background.
    Fail-open: submissions do not wait for network I/O or available queue capacity.
    Events may be discarded when the backend is unavailable or the buffer is full.
    """

    def __init__(self, api_url: str, api_key: str, batch_size: int = 50,
                 flush_interval: float = 3.0, max_buffer: int = 5000,
                 max_retries: int = 2, config_interval: float = 60,
                 outage_retry_window: float = 0,
                 ca_file: str | PathLike[str] | None = None):
        if not isinstance(batch_size, int) or not 1 <= batch_size <= 100:
            raise ValueError("batch_size must be between 1 and 100")
        if not isinstance(max_buffer, int) or max_buffer < 1:
            raise ValueError("max_buffer must be positive")
        if not math.isfinite(flush_interval) or flush_interval <= 0:
            raise ValueError("flush_interval must be finite and positive")
        if type(max_retries) is not int or not 0 <= max_retries <= 5:
            raise ValueError("max_retries must be an integer between 0 and 5")
        if not math.isfinite(config_interval) or config_interval < 10:
            raise ValueError("config_interval must be finite and at least 10 seconds")
        if not math.isfinite(outage_retry_window) or not 0 <= outage_retry_window <= MAX_OUTAGE_RETRY_WINDOW:
            raise ValueError("outage_retry_window must be between 0 and 120 seconds")
        self.api_url = api_url.rstrip("/")
        self.headers = {"X-API-Key": api_key, "Content-Type": "application/json"}
        self.batch_size = batch_size
        self.flush_interval = flush_interval
        self.max_retries = max_retries
        self.config_interval = config_interval
        self.outage_retry_window = outage_retry_window
        self.ca_file = ca_file
        self.honeytoken_paths = frozenset({"/.env", "/admin-backup"})
        self.q: queue.Queue = queue.Queue(maxsize=max_buffer)
        self._dropped = 0
        self._overflow = 0
        self._reported_overflow = 0
        self._reported_unconfirmed = 0
        self._state_lock = threading.Lock()
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def submit(self, event: dict) -> None:
        with self._state_lock:
            if self._stop.is_set():
                self._dropped += 1
                return
            try:
                self.q.put_nowait(event)
            except queue.Full:
                self._overflow += 1
                self._dropped += 1  # drop, never wait for buffer space

    @property
    def dropped(self) -> int:
        with self._state_lock:
            return self._dropped

    def _drop(self, count: int) -> None:
        with self._state_lock:
            self._dropped += count

    def _http_client(self) -> httpx.Client:
        if self.ca_file is None:
            return httpx.Client(timeout=3.0)
        try:
            if not self.api_url.lower().startswith("https://"):
                raise ValueError("a custom CA requires an HTTPS collector")
            context = httpx.create_ssl_context()
            context.load_verify_locations(cafile=self.ca_file)
        except (OSError, TypeError, ValueError):
            log.warning("Shield could not configure the specified CA for HTTPS. This sensor will stop sending telemetry.")
            raise
        return httpx.Client(timeout=3.0, verify=context)

    def _run(self) -> None:
        batch: list[dict] = []
        try:
            with self._http_client() as http:
                last = time.monotonic()
                configured = last - self.config_interval
                heartbeat = last
                while not self._stop.is_set():
                    now = time.monotonic()
                    if now - configured >= self.config_interval:
                        self._sync_config(http)
                        configured = time.monotonic()
                    if self._stop.is_set():
                        break
                    if now - heartbeat >= 60:
                        self._heartbeat(http)
                        heartbeat = time.monotonic()
                    try:
                        batch.append(self.q.get(timeout=0.5))
                    except queue.Empty:
                        pass
                    if self._stop.is_set():
                        break

                    due = time.monotonic() - last >= self.flush_interval
                    if batch and (len(batch) >= self.batch_size or due):
                        self._send(http, batch)
                        batch, last = [], time.monotonic()
        except Exception:
            pass  # A sender failure must not escape into the host application.
        finally:
            with self._state_lock:
                self._stop.set()
                self._dropped += len(batch)
                while True:
                    try:
                        self.q.get_nowait()
                        self._dropped += 1
                    except queue.Empty:
                        break

    def _heartbeat(self, http):
        # Only this sender thread advances acknowledgements. Never hold
        # the submit lock during network I/O, including retries.
        with self._state_lock:
            overflow = self._overflow
            unconfirmed = self._dropped - overflow
        headers = self.headers.copy()
        pending = (overflow - self._reported_overflow, unconfirmed - self._reported_unconfirmed)
        if any(pending):
            headers["X-Shield-Overflow"] = str(pending[0])
            headers["X-Shield-Unconfirmed"] = str(pending[1])
        try:
            response = http.post(f"{self.api_url}/v1/heartbeat", headers=headers)
            if any(pending) and response.status_code == 200 and response.json().get("delivery_recorded") is True:
                # New drops during the HTTP call belong to the next heartbeat.
                self._reported_overflow = overflow
                self._reported_unconfirmed = unconfirmed
        except Exception:
            pass  # Keep these counts for the next heartbeat.

    def _sync_config(self, http):
        if self._stop.is_set():
            return
        try:
            response = http.get(f"{self.api_url}/v1/config", headers=self.headers)
            response.raise_for_status()
            paths = response.json()["honeytokens"]
            if not isinstance(paths, list) or len(paths) > 20:
                return
            if not all(isinstance(p, str) and p.startswith("/") and len(p) <= 2048
                       and not any(c in p for c in "\r\n?#") for p in paths):
                return
            self.honeytoken_paths = frozenset(paths)
            # Server mode is deliberately ignored: v1 never blocks requests.
        except Exception:
            pass  # Retain the last valid configuration during outages.

    def _send(self, http: httpx.Client, batch: list[dict]) -> None:
        try:
            payload = json.dumps({"events": batch}, default=str)
        except Exception:
            self._drop(len(batch))
            return
        attempt = 0
        outage_deadline = time.monotonic() + self.outage_retry_window
        while not self._stop.is_set():
            if attempt > self.max_retries and time.monotonic() >= outage_deadline:
                break
            retry_after = 0.0
            try:
                response = http.post(f"{self.api_url}/v1/events", headers=self.headers,
                                     content=payload)
                if 200 <= response.status_code < 300:
                    return
                if response.status_code not in RETRYABLE_STATUS:
                    break
                retry_after = retry_after_seconds(response.headers.get("Retry-After", ""))
            except (httpx.TimeoutException, httpx.NetworkError, httpx.RemoteProtocolError):
                pass
            except Exception:
                break  # Invalid URLs, serialization errors, etc. will not heal on retry.
            if attempt < self.max_retries and retry_after <= MAX_RETRY_DELAY:
                ceiling = min(MAX_RETRY_DELAY, 0.25 * (2 ** attempt))
                delay = max(retry_after, random.uniform(0, ceiling))
            elif self.max_retries and self.outage_retry_window:
                # Keep just the in-flight batch. Space attempts apart while
                # accepting additional events into the same bounded queue.
                delay = max(retry_after, random.uniform(3, 6))
                if time.monotonic() + delay >= outage_deadline:
                    break
                attempt = self.max_retries
            else:
                break
            if self._stop.wait(delay):  # Shutdown interrupts backoff immediately.
                break
            attempt += 1
        self._drop(len(batch))  # Count loss once, not once per failed attempt.

    def close(self) -> None:
        with self._state_lock:
            self._stop.set()
        self._thread.join(timeout=5)
