"""One authenticated, outbound-connected ClamAV agent per web process.

Only an empty version probe or a single bounded sample crosses this link.
No filesystem paths, client metadata, Redis jobs or persistent queues.
"""
import asyncio
import hashlib
import hmac
import logging
import os
import secrets
import threading
from concurrent.futures import CancelledError

from fastapi import APIRouter, WebSocket, WebSocketDisconnect

from . import malware

router = APIRouter()
_active = None
_slot = threading.Lock()


class Agent:
    def __init__(self, ws):
        self.ws = ws
        self.loop = asyncio.get_running_loop()
        self.pending = None

    async def ask(self, payload):
        if self.pending is not None or self is not _active:
            raise malware.ScanUnavailable()
        nonce = secrets.token_bytes(16)
        response = self.loop.create_future()
        self.pending = (nonce, response)
        try:
            async with asyncio.timeout(7):
                await self.ws.send_bytes(nonce + payload)
                return await response
        finally:
            self.pending = None

    async def receive(self):
        while True:
            packet = await self.ws.receive_bytes()
            if not self.pending or not 16 < len(packet) <= 16 + malware.MAX_REPLY_BYTES:
                return
            nonce, response = self.pending
            if response.done() or packet[:16] != nonce:
                return
            response.set_result(packet[16:].decode("utf-8", errors="strict"))


def exchange(payload):
    """Called by the synchronous analysis endpoints in FastAPI's thread pool."""
    agent = _active
    if agent is None or not _slot.acquire(blocking=False):
        raise malware.ScanUnavailable()
    try:
        future = asyncio.run_coroutine_threadsafe(agent.ask(payload), agent.loop)
        try:
            return future.result(timeout=8)
        except TimeoutError:
            future.cancel()
            raise malware.ScanUnavailable() from None
    except (CancelledError, RuntimeError, OSError, WebSocketDisconnect) as exc:
        raise malware.ScanUnavailable() from exc
    finally:
        _slot.release()


@router.websocket("/internal/file-engine")
async def connect(ws: WebSocket):
    global _active
    expected = os.getenv("SHIELD_AV_AGENT_SHA256", "")
    scheme, _, token = ws.headers.get("authorization", "").partition(" ")
    if (not malware.linked() or "origin" in ws.headers or scheme != "Bearer"
            or len(token) != 64 or len(expected) != 64 or not expected.isascii()
            or not hmac.compare_digest(hashlib.sha256(token.encode()).hexdigest(), expected)
            or _active is not None):
        await ws.close(code=1008)
        return
    agent = Agent(ws)
    _active = agent
    probe = None
    try:
        await ws.accept()
        malware.invalidate_status()
        if os.getenv("SHIELD_HOSTING") == "railway":
            probe = asyncio.create_task(check_connection())
        await agent.receive()
    except (WebSocketDisconnect, OSError, KeyError, UnicodeError):
        pass
    finally:
        _active = None
        if probe is not None:
            probe.cancel()
        malware.invalidate_status()
        if agent.pending and not agent.pending[1].done():
            agent.pending[1].set_exception(malware.ScanUnavailable())
        try:
            await ws.close()
        except (RuntimeError, OSError, WebSocketDisconnect):
            pass


async def check_connection():
    # No account or user file needed to check both directions on reconnect.
    try:
        result = await asyncio.to_thread(malware.scan, b"Shield connection test. Plain text only.")
        if result["verdict"] == "no_signature_detected":
            logging.getLogger("uvicorn.error").info("Private ClamAV link passed the harmless file check")
            return
    except malware.ScanUnavailable:
        pass
    logging.warning("Private ClamAV link could not verify a harmless file")
