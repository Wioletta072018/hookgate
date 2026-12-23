from __future__ import annotations

from collections.abc import Sequence
from datetime import datetime
from fnmatch import fnmatchcase

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from .models import Delivery, DeliveryStatus, Destination, DestinationState, Event


def matches(
    source_filter: Sequence[str] | None,
    event_types: Sequence[str] | None,
    source_slug: str,
    event_type: str,
) -> bool:
    """Empty filters take everything; event types accept patterns such as ``liqpay.*``."""
    if source_filter and source_slug not in source_filter:
        return False
    return not event_types or any(fnmatchcase(event_type, pattern) for pattern in event_types)


def receiving(session: Session) -> list[Destination]:
    """Destinations that take new events: active ones and paused ones (they queue up)."""
    return list(
        session.scalars(select(Destination).where(Destination.state != DestinationState.DISABLED))
    )


def requeue(delivery: Delivery, now: datetime) -> None:
    """Send again from the start: a new round of attempts, the history stays."""
    delivery.status = DeliveryStatus.PENDING
    delivery.attempts = 0
    delivery.next_attempt_at = now
    delivery.cycle_started_at = now
    delivery.locked_until = None
    delivery.locked_by = None
    delivery.dead_at = None


def replay_event(
    session: Session, event: Event, now: datetime, destination: Destination | None = None
) -> int:
    """Deliver an event again: to one destination, or to every destination that matches it
    now (including ones added after the event arrived). Returns how many were queued."""
    if destination is not None:
        targets = [destination]
    else:
        slug = event.source.slug
        targets = [
            d
            for d in receiving(session)
            if matches(d.source_filter, d.event_types, slug, event.event_type)
        ]
    existing = {d.destination_id: d for d in event.deliveries}
    for target in targets:
        delivery = existing.get(target.id)
        if delivery is None:
            session.add(
                Delivery(
                    event_id=event.id,
                    destination_id=target.id,
                    next_attempt_at=now,
                    created_at=now,
                    cycle_started_at=now,
                )
            )
        else:
            requeue(delivery, now)
    return len(targets)


def retry_dead(session: Session, now: datetime, destination_id: int | None = None) -> int:
    """Everything in the dead-letter queue (of one destination) goes out again."""
    stmt = (
        update(Delivery)
        .where(Delivery.status == DeliveryStatus.DEAD)
        .values(
            status=DeliveryStatus.PENDING,
            attempts=0,
            next_attempt_at=now,
            cycle_started_at=now,
            locked_until=None,
            locked_by=None,
            dead_at=None,
        )
    )
    if destination_id is not None:
        stmt = stmt.where(Delivery.destination_id == destination_id)
    return session.execute(stmt).rowcount or 0  # type: ignore[attr-defined]
