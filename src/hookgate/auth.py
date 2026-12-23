from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time
from datetime import datetime, timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from .ids import new_api_key
from .models import ApiKey, ApiScope

TOUCH_INTERVAL = timedelta(minutes=1)


def hash_key(key: str) -> str:
    return hashlib.sha256(key.encode()).hexdigest()


def create_key(session: Session, name: str, scope: ApiScope, now: datetime) -> tuple[ApiKey, str]:
    """A new key; the plain value is shown once and never stored."""
    plain = new_api_key()
    row = ApiKey(
        name=name, prefix=plain[:10], key_hash=hash_key(plain), scope=scope, created_at=now
    )
    session.add(row)
    session.flush()
    return row, plain


def authenticate(session: Session, plain: str) -> ApiKey | None:
    if not plain.startswith("hg_") or len(plain) > 200:
        return None
    row = session.scalar(select(ApiKey).where(ApiKey.key_hash == hash_key(plain)))
    if row is None or row.revoked_at is not None:
        return None
    return row


def needs_touch(key: ApiKey, now: datetime) -> bool:
    """``last_used_at`` is refreshed at most once a minute: no write on every request."""
    return key.last_used_at is None or now - key.last_used_at > TOUCH_INTERVAL


def allows(key: ApiKey, needed: ApiScope) -> bool:
    return key.scope == ApiScope.ADMIN or needed == ApiScope.READ


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def _unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def sign_session(secret: bytes, key_id: int, ttl_s: int) -> str:
    payload = _b64(json.dumps({"k": key_id, "e": int(time.time()) + ttl_s}).encode())
    mac = _b64(hmac.new(secret, payload.encode(), hashlib.sha256).digest())
    return f"{payload}.{mac}"


def read_session(secret: bytes, cookie: str) -> int | None:
    """The key id of a valid, unexpired session; None otherwise."""
    payload, _, mac = cookie.partition(".")
    expected = _b64(hmac.new(secret, payload.encode(), hashlib.sha256).digest())
    if not mac or not hmac.compare_digest(mac.encode(), expected.encode()):
        return None
    try:
        data = json.loads(_unb64(payload))
        key_id, expires = int(data["k"]), int(data["e"])
    except (ValueError, KeyError, TypeError):
        return None
    return key_id if expires > time.time() else None
