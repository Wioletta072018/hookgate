from __future__ import annotations

import logging
from collections.abc import Iterator
from datetime import UTC, datetime
from typing import Any

from prometheus_client import CollectorRegistry, Counter, Histogram, generate_latest
from prometheus_client.core import GaugeMetricFamily, Metric
from prometheus_client.registry import Collector
from sqlalchemy import func, select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session, sessionmaker

from .models import Delivery, DeliveryStatus, Destination

log = logging.getLogger(__name__)

REGISTRY = CollectorRegistry(auto_describe=True)

INBOUND = Counter(
    "hookgate_inbound_requests",
    "Incoming webhook requests by source and outcome",
    ["source", "outcome"],
    registry=REGISTRY,
)
INBOUND_SECONDS = Histogram(
    "hookgate_inbound_seconds",
    "Time to verify and store an incoming webhook",
    buckets=(0.002, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5),
    registry=REGISTRY,
)
ATTEMPTS = Counter(
    "hookgate_delivery_attempts",
    "Delivery attempts by destination and outcome (delivered, failed, dead, gone, released)",
    ["destination", "outcome"],
    registry=REGISTRY,
)
ATTEMPT_SECONDS = Histogram(
    "hookgate_delivery_attempt_seconds",
    "Duration of one delivery request",
    buckets=(0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0),
    registry=REGISTRY,
)
END_TO_END = Histogram(
    "hookgate_end_to_end_seconds",
    "From receiving an event to delivering it",
    buckets=(0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0, 60.0, 300.0, 1800.0, 7200.0, 86400.0),
    registry=REGISTRY,
)


def _aware(value: datetime | None) -> datetime | None:
    if value is not None and value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value


class QueueCollector(Collector):
    """Pending and dead deliveries, the oldest waiting one, open circuits, per destination;
    ``hookgate_database_up`` is 0 when the database did not answer the scrape."""

    def __init__(self, factory: sessionmaker[Session]) -> None:
        self._factory = factory

    def _read(self) -> tuple[list[Any], list[Any]]:
        with self._factory() as session:
            destinations = session.execute(
                select(
                    Destination.id,
                    Destination.name,
                    Destination.state,
                    Destination.circuit_open_until,
                )
            ).all()
            counts = session.execute(
                select(
                    Delivery.destination_id,
                    Delivery.status,
                    func.count(),
                    func.min(Delivery.cycle_started_at),
                )
                .where(Delivery.status.in_([DeliveryStatus.PENDING, DeliveryStatus.DEAD]))
                .group_by(Delivery.destination_id, Delivery.status)
            ).all()
        return list(destinations), list(counts)

    def collect(self) -> Iterator[Metric]:
        now = datetime.now(UTC)
        database = GaugeMetricFamily(
            "hookgate_database_up", "1 when the database answered the metrics scrape"
        )
        try:
            destinations, counts = self._read()
        except SQLAlchemyError as exc:
            log.warning("metrics: the database did not answer: %s", type(exc).__name__)
            database.add_metric([], 0.0)
            yield database
            return
        database.add_metric([], 1.0)
        queued = GaugeMetricFamily(
            "hookgate_queue_deliveries",
            "Deliveries waiting (pending) or given up (dead), by destination",
            labels=["destination", "status"],
        )
        oldest = GaugeMetricFamily(
            "hookgate_queue_oldest_pending_seconds",
            "Age of the oldest pending delivery, by destination",
            labels=["destination"],
        )
        circuit = GaugeMetricFamily(
            "hookgate_destination_circuit_open",
            "1 while deliveries to the destination are paused after failures",
            labels=["destination"],
        )
        state = GaugeMetricFamily(
            "hookgate_destination_state",
            "1 for the current state of each destination (active, paused, disabled)",
            labels=["destination", "state"],
        )
        names = {row.id: row.name for row in destinations}
        for destination_id, status, count, first in counts:
            name = names.get(destination_id, str(destination_id))
            queued.add_metric([name, status], count)
            first = _aware(first)
            if status == DeliveryStatus.PENDING and first is not None:
                oldest.add_metric([name], max(0.0, (now - first).total_seconds()))
        for row in destinations:
            open_until = _aware(row.circuit_open_until)
            circuit.add_metric([row.name], 1.0 if open_until and open_until > now else 0.0)
            state.add_metric([row.name, row.state], 1.0)
        yield from (database, queued, oldest, circuit, state)


def render(extra: CollectorRegistry | None = None) -> bytes:
    """Process metrics, plus the queue gauges of ``extra`` when given."""
    text = generate_latest(REGISTRY)
    return text + generate_latest(extra) if extra is not None else text
