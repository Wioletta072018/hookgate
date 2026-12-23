from __future__ import annotations

import json
import logging
import threading
import time
from collections import OrderedDict
from collections.abc import Callable, Mapping
from dataclasses import dataclass, replace
from datetime import datetime
from typing import Any

import httpx
from sqlalchemy import Table, insert, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.orm import Session, sessionmaker

from .config import Settings
from .db import session_scope, write_connection
from .ids import new_id
from .inbound import (
    InboundRequest,
    SourceConfig,
    VerificationError,
    Verified,
    body_sha256,
    load_monobank_key,
    verify,
)
from .metrics import INBOUND, INBOUND_SECONDS
from .models import Base, DeliveryStatus, DestinationState, Rejection, Scheme, Source, utcnow
from .routing import matches
from .secretbox import SecretBox

log = logging.getLogger(__name__)

EVENTS: Table = Base.metadata.tables["events"]
DELIVERIES: Table = Base.metadata.tables["deliveries"]
DST = Base.metadata.tables["destinations"].c

KEY_REFRESH_INTERVAL_S = 600.0
REJECTION_LOG_INTERVAL_S = 1.0
SOURCE_CACHE_SIZE = 1024


class SourceNotFound(LookupError):
    pass


@dataclass(frozen=True)
class CachedSource:
    id: int
    config: SourceConfig
    token: str | None  # monobank merchant token, decrypted


@dataclass(frozen=True)
class IngestResult:
    event_id: str
    duplicate: bool
    deliveries: int


def fetch_monobank_key(api_url: str, token: str, timeout_s: float = 5.0) -> str:
    """The current public key from ``GET /api/merchant/pubkey`` (base64 of a PEM block)."""
    response = httpx.get(
        f"{api_url.rstrip('/')}/api/merchant/pubkey",
        headers={"X-Token": token},
        timeout=timeout_s,
    )
    response.raise_for_status()
    try:
        key = str(response.json()["key"])
    except (ValueError, KeyError, TypeError) as exc:
        raise ValueError("monobank відповів без ключа (поле key)") from exc
    load_monobank_key(key)
    return key


def envelope(event_id: str, slug: str, verified: Verified, received_at: datetime) -> bytes:
    """What destinations receive, in the Standard Webhooks payload shape."""
    when = verified.occurred_at or received_at
    document: dict[str, Any] = {
        "id": event_id,
        "type": verified.event_type,
        "timestamp": when.isoformat().replace("+00:00", "Z"),
        "source": slug,
        "data": verified.data,
    }
    return json.dumps(document, ensure_ascii=False, separators=(",", ":")).encode()


class Ingestor:
    def __init__(
        self,
        factory: sessionmaker[Session],
        settings: Settings,
        box: SecretBox,
        *,
        cache_ttl_s: float = 5.0,
        fetch_key: Callable[[str, str], str] = fetch_monobank_key,
        clock: Callable[[], datetime] = utcnow,
    ) -> None:
        self._factory = factory
        self._settings = settings
        self._box = box
        self._ttl = cache_ttl_s
        self._fetch_key = fetch_key
        self._clock = clock
        self._lock = threading.Lock()
        # Unknown slugs are cached too (a flood of one wrong URL stays off the database), so the
        # cache is bounded: random slugs cannot grow it without limit.
        self._sources: OrderedDict[str, tuple[float, CachedSource | None]] = OrderedDict()
        self._last_refresh: dict[str, float] = {}
        self._last_rejection: dict[str, float] = {}
        self._engine = factory.kw["bind"]
        self._insert = pg_insert if self._engine.dialect.name == "postgresql" else sqlite_insert

    # --- sources -----------------------------------------------------------------------

    def source(self, slug: str) -> CachedSource:
        """The enabled source with this slug, cached for a few seconds: changes reach every
        process within ``cache_ttl_s``."""
        now = time.monotonic()
        with self._lock:
            hit = self._sources.get(slug)
        if hit is None or now - hit[0] > self._ttl:
            with self._factory() as session:
                row = session.scalar(select(Source).where(Source.slug == slug))
            cached = None
            if row is not None and row.enabled:
                cached = CachedSource(
                    row.id,
                    SourceConfig(
                        row.slug,
                        Scheme(row.scheme),
                        self._box.decrypt(row.secret_enc),
                        dict(row.options or {}),
                    ),
                    self._box.decrypt(row.token_enc) if row.token_enc else None,
                )
            hit = (now, cached)
            with self._lock:
                self._sources[slug] = hit
                self._sources.move_to_end(slug)
                while len(self._sources) > SOURCE_CACHE_SIZE:
                    self._sources.popitem(last=False)
        if hit[1] is None:
            raise SourceNotFound(slug)
        return hit[1]

    def forget(self, slug: str) -> None:
        with self._lock:
            self._sources.pop(slug, None)

    # --- receiving ----------------------------------------------------------------------

    def handle(
        self,
        slug: str,
        headers: Mapping[str, str],
        body: bytes,
        *,
        path_token: str | None = None,
        remote_addr: str | None = None,
    ) -> IngestResult:
        started = time.perf_counter()
        try:
            source = self.source(slug)
        except SourceNotFound:
            INBOUND.labels("unknown", "unknown_source").inc()
            raise
        lowered = {name.lower(): value for name, value in headers.items()}
        request = InboundRequest(
            headers=lowered,
            body=body,
            now=self._clock(),
            path_token=path_token,
            tolerance_s=self._settings.timestamp_tolerance_s,
        )
        try:
            verified = self._verify(source, request)
        except VerificationError as exc:
            INBOUND.labels(slug, "rejected").inc()
            self._reject(slug, exc.reason, remote_addr)
            raise
        result = self._store(source, verified, request, lowered.get("content-type", ""))
        INBOUND.labels(slug, "duplicate" if result.duplicate else "accepted").inc()
        INBOUND_SECONDS.observe(time.perf_counter() - started)
        return result

    def _verify(self, source: CachedSource, request: InboundRequest) -> Verified:
        try:
            return verify(request, source.config)
        except VerificationError as exc:
            refreshed = self._refreshed_key(source, exc)
            if refreshed is None:
                raise
            return verify(request, replace(source.config, secret=refreshed))

    def _refreshed_key(self, source: CachedSource, exc: VerificationError) -> str | None:
        """monobank rotates its key: after a signature mismatch the key is fetched again
        (at most every ten minutes per source) and saved when it changed."""
        slug = source.config.slug
        if (
            source.config.scheme is not Scheme.MONOBANK
            or source.token is None
            or exc.reason != "signature mismatch"
        ):
            return None
        now = time.monotonic()
        with self._lock:
            if now - self._last_refresh.get(slug, -KEY_REFRESH_INTERVAL_S) < KEY_REFRESH_INTERVAL_S:
                return None
            self._last_refresh[slug] = now
        try:
            key = self._fetch_key(self._settings.monobank_api_url, source.token)
        except (httpx.HTTPError, KeyError, ValueError) as error:
            log.warning("monobank key refresh for %s failed: %s", slug, error)
            return None
        if key == source.config.secret:
            return None
        with session_scope(self._factory, write=True) as session:
            row = session.get(Source, source.id)
            if row is not None:
                row.secret_enc = self._box.encrypt(key)
        self.forget(slug)
        log.info("monobank public key of %s updated", slug)
        return key

    def _reject(self, slug: str, reason: str, remote_addr: str | None) -> None:
        """Logged and kept for the dashboard, at most once a second per source: a flood of
        forged requests must not become a flood of writes."""
        now = time.monotonic()
        with self._lock:
            if now - self._last_rejection.get(slug, -REJECTION_LOG_INTERVAL_S) < (
                REJECTION_LOG_INTERVAL_S
            ):
                return
            self._last_rejection[slug] = now
        log.warning("rejected webhook for %s from %s: %s", slug, remote_addr, reason)
        with session_scope(self._factory, write=True) as session:
            session.add(
                Rejection(
                    source_slug=slug,
                    reason=reason[:200],
                    remote_addr=(remote_addr or "")[:64] or None,
                    received_at=self._clock(),
                )
            )

    def _store(
        self, source: CachedSource, verified: Verified, request: InboundRequest, content_type: str
    ) -> IngestResult:
        now = request.now
        event_id = new_id("evt", int(now.timestamp() * 1000))
        slug = source.config.slug
        with write_connection(self._engine) as conn:
            stored = conn.execute(
                self._insert(EVENTS)
                .values(
                    id=event_id,
                    source_id=source.id,
                    external_id=verified.external_id,
                    event_type=verified.event_type,
                    received_at=now,
                    occurred_at=verified.occurred_at,
                    content_type=content_type[:200],
                    body=request.body,
                    body_sha256=body_sha256(request.body),
                    envelope=envelope(event_id, slug, verified, now),
                )
                .on_conflict_do_nothing(index_elements=["source_id", "external_id"])
                .returning(EVENTS.c.id)
            ).scalar()
            if stored is None:
                existing = conn.scalar(
                    select(EVENTS.c.id).where(
                        EVENTS.c.source_id == source.id,
                        EVENTS.c.external_id == verified.external_id,
                    )
                )
                return IngestResult(existing or "", True, 0)
            # Active and paused destinations take new events (paused ones queue them up).
            destinations = conn.execute(
                select(DST.id, DST.source_filter, DST.event_types).where(
                    DST.state != DestinationState.DISABLED
                )
            )
            targets = [
                row.id
                for row in destinations
                if matches(row.source_filter, row.event_types, slug, verified.event_type)
            ]
            if targets:
                conn.execute(
                    insert(DELIVERIES),
                    [
                        {
                            "event_id": event_id,
                            "destination_id": target,
                            "status": DeliveryStatus.PENDING,
                            "attempts": 0,
                            "next_attempt_at": now,
                            "created_at": now,
                            "cycle_started_at": now,
                        }
                        for target in targets
                    ],
                )
        return IngestResult(event_id, False, len(targets))
