from __future__ import annotations

from datetime import datetime, timedelta

from sqlalchemy import delete, exists, select
from sqlalchemy.orm import Session, sessionmaker

from .db import session_scope
from .models import Delivery, DeliveryStatus, Destination, DestinationState, Event, Rejection


def purge(
    factory: sessionmaker[Session], now: datetime, days: int, batch: int = 500
) -> tuple[int, int]:
    """Deletes old events (their deliveries and attempts go with them) and old rejections;
    returns how many of each."""
    cutoff = now - timedelta(days=days)
    pending = exists().where(
        Delivery.event_id == Event.id,
        Delivery.status == DeliveryStatus.PENDING,
        Delivery.destination_id == Destination.id,
        Destination.state != DestinationState.DISABLED,
    )
    events = 0
    while True:
        with session_scope(factory, write=True) as session:
            ids = list(
                session.scalars(
                    select(Event.id).where(Event.received_at < cutoff, ~pending).limit(batch)
                )
            )
            if not ids:
                break
            session.execute(delete(Event).where(Event.id.in_(ids)))
        events += len(ids)
    with session_scope(factory, write=True) as session:
        result = session.execute(delete(Rejection).where(Rejection.received_at < cutoff))
        rejections = result.rowcount or 0  # type: ignore[attr-defined]
    return events, rejections
