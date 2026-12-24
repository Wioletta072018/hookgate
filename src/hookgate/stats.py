from __future__ import annotations

from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from .models import Delivery, DeliveryStatus, Event, Rejection


def summary(session: Session, now: datetime) -> dict[str, Any]:
    """Counters for the API and the dashboard. Each is an index range, not a table scan: the
    deliveries of the last day go through the events of that day."""
    day_ago = now - timedelta(days=1)
    recent = select(Event.id).where(Event.received_at >= day_ago)

    def deliveries(*where: Any) -> int:
        return session.scalar(select(func.count()).select_from(Delivery).where(*where)) or 0

    oldest = session.scalar(
        select(func.min(Delivery.cycle_started_at)).where(Delivery.status == DeliveryStatus.PENDING)
    )
    return {
        "events_24h": session.scalar(
            select(func.count()).select_from(Event).where(Event.received_at >= day_ago)
        )
        or 0,
        "rejected_24h": session.scalar(
            select(func.count()).select_from(Rejection).where(Rejection.received_at >= day_ago)
        )
        or 0,
        "delivered_24h": deliveries(
            Delivery.status == DeliveryStatus.DELIVERED, Delivery.event_id.in_(recent)
        ),
        "pending": deliveries(Delivery.status == DeliveryStatus.PENDING),
        "dead": deliveries(Delivery.status == DeliveryStatus.DEAD),
        "oldest_pending_s": round(max(0.0, (now - oldest).total_seconds()), 1) if oldest else None,
    }
