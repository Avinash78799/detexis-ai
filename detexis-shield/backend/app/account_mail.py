"""Optional transactional email. Only the configured sender can deliver codes."""
import hashlib
import os
import re
import secrets
from datetime import datetime, timezone

import httpx
from redis.exceptions import RedisError


def configured():
    return bool(os.getenv("SHIELD_BREVO_KEY", "").strip() and address(os.getenv("SHIELD_MAIL_FROM", "")))


def address(value):
    return re.fullmatch(r"[A-Za-z0-9._+%-]{1,64}@[A-Za-z0-9.-]+\.[A-Za-z]{2,63}", value)


def binding(user, purpose):
    # Password changes, recovery and deletion invalidate every outstanding code.
    data = f"{purpose}:{user.id}:{user.email}:{user.password_hash}:{user.recovery_hash}"
    return hashlib.sha256(data.encode()).hexdigest()


def key(bound, code):
    return "dxs:mail:" + hashlib.sha256((bound + ":" + code).encode()).hexdigest()


def deliver(redis, email, bound, purpose):
    if not configured() or not address(email):
        return
    try:
        # Reserve before sending. Redis restarts may reset this local limit.
        today = datetime.now(timezone.utc).date().isoformat()
        count = redis.eval("local n=redis.call('INCR',KEYS[1]); if n==1 then redis.call('EXPIRE',KEYS[1],90000) end; return n",
                           1, "dxs:mail-budget:" + today)
        if count > 250:
            return
        code = secrets.token_hex(16)
        redis.set(key(bound, code), "1", ex=900)
        action = "verify your email" if purpose == "verify" else "reset your password"
        payload = {"sender": {"name": "Detexis Shield", "email": os.environ["SHIELD_MAIL_FROM"]},
                   "to": [{"email": email}], "subject": "Detexis Shield account code",
                   "textContent": f"Use this code to {action} in Detexis Shield within 15 minutes.\n\n{code}\n\n"
                                  "Never share it. Ignore this message if you did not request it."}
        with httpx.Client(timeout=6, trust_env=False, follow_redirects=False) as client:
            response = client.post("https://api.brevo.com/v3/smtp/email", json=payload,
                                   headers={"api-key": os.environ["SHIELD_BREVO_KEY"].strip()})
        if response.status_code != 201:
            redis.delete(key(bound, code))
            return False
        return True
    except (RedisError, httpx.HTTPError, ValueError):
        return False


def consume(redis, user, purpose, code):
    try:
        return bool(redis.getdel(key(binding(user, purpose), code)))
    except RedisError:
        return False
