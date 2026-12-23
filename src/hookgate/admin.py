from __future__ import annotations

import re
from collections.abc import Sequence
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from .config import Settings
from .ids import new_path_token, new_webhook_secret
from .inbound import check_secret
from .models import TOKEN_SCHEMES, Destination, DestinationState, Scheme, Source
from .netguard import check_url
from .secretbox import SecretBox

SLUG = re.compile(r"[a-z0-9][a-z0-9-]{0,62}")
OPTION_KEYS = frozenset({"header", "id_pointer", "type_pointer", "id_header", "type_header"})
TYPE_PATTERN = re.compile(r"[A-Za-z0-9_.:*?\[\]-]{1,200}")


class Conflict(ValueError):
    """The name or slug is taken."""


def inbound_path(source: Source, token: str | None = None) -> str:
    if Scheme(source.scheme) in TOKEN_SCHEMES:
        return f"/in/{source.slug}/{token or '<token>'}"
    return f"/in/{source.slug}"


def create_source(
    session: Session,
    box: SecretBox,
    *,
    slug: str,
    scheme: str,
    name: str | None = None,
    secret: str | None = None,
    options: dict[str, Any] | None = None,
    monobank_token: str | None = None,
    now: datetime,
) -> tuple[Source, str]:
    """A new source; returns it with its secret (generated for URL-token schemes)."""
    if not SLUG.fullmatch(slug):
        raise ValueError("slug — малі латинські літери, цифри й дефіс, до 63 символів")
    try:
        kind = Scheme(scheme)
    except ValueError:
        known = ", ".join(s.value for s in Scheme)
        raise ValueError(f"невідома схема {scheme!r}; відомі: {known}") from None
    if session.scalar(select(Source.id).where(Source.slug == slug)) is not None:
        raise Conflict(f"джерело {slug} вже є")
    if secret is None:
        if kind not in TOKEN_SCHEMES:
            raise ValueError("для цієї схеми потрібен секрет або ключ провайдера")
        secret = new_path_token()
    check_secret(kind, secret)
    unknown = set(options or {}) - OPTION_KEYS
    if unknown:
        raise ValueError(f"невідомі параметри {sorted(unknown)}; можна: {sorted(OPTION_KEYS)}")
    source = Source(
        slug=slug,
        name=name or slug,
        scheme=kind,
        secret_enc=box.encrypt(secret),
        token_enc=box.encrypt(monobank_token) if monobank_token else None,
        options=dict(options or {}),
        created_at=now,
    )
    session.add(source)
    session.flush()
    return source, secret


def update_source(
    source: Source,
    box: SecretBox,
    *,
    name: str | None = None,
    enabled: bool | None = None,
    secret: str | None = None,
    monobank_token: str | None = None,
) -> None:
    """A new name, on/off, a new secret or key (checked like a new one), a monobank token.
    Every process sees the change within its source cache time (5 s)."""
    if name is not None:
        source.name = name
    if enabled is not None:
        source.enabled = enabled
    if secret is not None:
        check_secret(Scheme(source.scheme), secret)
        source.secret_enc = box.encrypt(secret)
    if monobank_token is not None:
        source.token_enc = box.encrypt(monobank_token) if monobank_token else None


def _filters(sources: Sequence[str] | None, event_types: Sequence[str] | None) -> None:
    for slug in sources or []:
        if not SLUG.fullmatch(slug):
            raise ValueError(f"неправильний slug джерела {slug!r}")
    for pattern in event_types or []:
        if not TYPE_PATTERN.fullmatch(pattern):
            raise ValueError(f"неправильний тип події {pattern!r} (можна * і ?)")


def create_destination(
    session: Session,
    box: SecretBox,
    settings: Settings,
    *,
    name: str,
    url: str,
    sources: Sequence[str] | None = None,
    event_types: Sequence[str] | None = None,
    timeout_s: float | None = None,
    now: datetime,
) -> tuple[Destination, str]:
    """A new destination; returns it with its signing secret, shown only now."""
    name = name.strip()
    if not name or len(name) > 200:
        raise ValueError("назва отримувача — від 1 до 200 символів")
    if session.scalar(select(Destination.id).where(Destination.name == name)) is not None:
        raise Conflict(f"отримувач {name} вже є")
    url = check_url(
        url,
        allow_http=settings.allow_http_destinations,
        allow_private=settings.allow_private_destinations,
    )
    _filters(sources, event_types)
    if timeout_s is not None and not 1 <= timeout_s <= 120:
        raise ValueError("тайм-аут — від 1 до 120 секунд")
    secret = new_webhook_secret()
    destination = Destination(
        name=name,
        url=url,
        secret_enc=box.encrypt(secret),
        source_filter=list(sources or []),
        event_types=list(event_types or []),
        timeout_s=timeout_s,
        state=DestinationState.ACTIVE,
        created_at=now,
    )
    session.add(destination)
    session.flush()
    return destination, secret


def update_destination(
    destination: Destination,
    settings: Settings,
    *,
    url: str | None = None,
    sources: Sequence[str] | None = None,
    event_types: Sequence[str] | None = None,
    state: str | None = None,
    timeout_s: float | None = None,
) -> None:
    if url is not None:
        destination.url = check_url(
            url,
            allow_http=settings.allow_http_destinations,
            allow_private=settings.allow_private_destinations,
        )
    _filters(sources, event_types)
    if sources is not None:
        destination.source_filter = list(sources)
    if event_types is not None:
        destination.event_types = list(event_types)
    if timeout_s is not None:
        if not 1 <= timeout_s <= 120:
            raise ValueError("тайм-аут — від 1 до 120 секунд")
        destination.timeout_s = timeout_s
    if state is not None:
        try:
            new_state = DestinationState(state)
        except ValueError:
            raise ValueError("стан — active, paused або disabled") from None
        destination.state = new_state
        if new_state is DestinationState.ACTIVE:
            # A fresh start: the receiver was fixed, the breaker should not hold it back.
            destination.disabled_reason = None
            destination.consecutive_failures = 0
            destination.circuit_open_until = None
        elif new_state is DestinationState.DISABLED and not destination.disabled_reason:
            destination.disabled_reason = "вимкнено вручну"


def rotate_secret(destination: Destination, box: SecretBox, now: datetime, grace: timedelta) -> str:
    """A new signing secret; the old one keeps signing alongside it until ``grace`` ends,
    so the receiver can switch without losing a delivery."""
    secret = new_webhook_secret()
    destination.previous_secret_enc = destination.secret_enc
    destination.previous_secret_until = now + grace
    destination.secret_enc = box.encrypt(secret)
    return secret
