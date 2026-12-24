from __future__ import annotations

import asyncio
import contextlib
import logging
import math
import os
import random
import secrets
import socket
import time
from collections import Counter
from collections.abc import Callable, Sequence
from contextlib import AbstractContextManager
from dataclasses import dataclass
from datetime import datetime, timedelta

from sqlalchemy import Connection, Table, func, insert, or_, select, true, update
from sqlalchemy.orm import Session, sessionmaker

from .config import Settings
from .db import write_connection
from .metrics import ATTEMPT_SECONDS, ATTEMPTS, END_TO_END
from .models import Base, DeliveryStatus, DestinationState, utcnow
from .outbound import Sender, SendResult, sign_headers
from .secretbox import SecretBox

log = logging.getLogger(__name__)

MAX_TIMEOUT_S = 120.0
LEASE_MARGIN_S = 30.0
THROTTLE_CODES = frozenset({429, 502, 503, 504})
THROTTLE_PAUSE_S = 5.0
SUCCESS_MARK = timedelta(seconds=10)
# A batch of results the database keeps refusing is then recorded one by one.
BATCH_RETRIES = 3

DELIVERIES: Table = Base.metadata.tables["deliveries"]
DESTINATIONS: Table = Base.metadata.tables["destinations"]
EVENTS: Table = Base.metadata.tables["events"]
ATTEMPT_LOG: Table = Base.metadata.tables["attempts"]
D, DST = DELIVERIES.c, DESTINATIONS.c


@dataclass(frozen=True)
class Job:
    delivery_id: int
    event_id: str
    destination_id: int
    destination: str
    url: str
    secrets: tuple[str, ...]
    timeout_s: float
    envelope: bytes
    received_at: datetime
    attempt: int  # this attempt's number in the current round
    cycle_started_at: datetime  # start of the round: the maximum age counts from here


@dataclass(frozen=True)
class Outcome:
    kind: str  # delivered, failed, dead, gone, lost
    circuit_open_until: datetime | None = None


@dataclass(frozen=True)
class Finished:
    """A job whose request is over, with its result, waiting to be recorded."""

    job: Job
    result: SendResult
    started_at: datetime


def worker_name() -> str:
    return f"{socket.gethostname()[:30]}:{os.getpid()}:{secrets.token_hex(3)}"


class Worker:
    def __init__(
        self,
        factory: sessionmaker[Session],
        settings: Settings,
        box: SecretBox,
        *,
        sender: Sender | None = None,
        worker_id: str | None = None,
        destination_concurrency: int | None = None,
        clock: Callable[[], datetime] = utcnow,
        rng: random.Random | None = None,
    ) -> None:
        self._engine = factory.kw["bind"]
        self._settings = settings
        self._box = box
        self._sender = sender
        self.worker_id = worker_id or worker_name()
        self._per_destination = destination_concurrency or settings.destination_concurrency
        self._clock = clock
        self._rng = rng or random.Random()  # noqa: S311 - jitter, not a secret
        self._sqlite = self._engine.dialect.name == "sqlite"
        self._inflight: Counter[int] = Counter()
        self._turn = 0
        self._error_logged = -math.inf

    # --- database (blocking; called through asyncio.to_thread) ------------------------------

    def _transaction(self) -> AbstractContextManager[Connection]:
        return write_connection(self._engine)

    def claim(self, limit: int, inflight: dict[int, int] | None = None) -> list[Job]:
        with self._transaction() as conn:
            return self._claim(conn, limit, inflight or {}, self._clock())

    def record(self, job: Job, result: SendResult, started_at: datetime) -> Outcome:
        with self._transaction() as conn:
            log_rows: list[dict[str, object]] = []
            outcome = self._record(conn, job, result, started_at, self._clock(), log_rows)
            self._write_log(conn, log_rows)
            return outcome

    def cycle(
        self, finished: Sequence[Finished], free: int, inflight: dict[int, int]
    ) -> tuple[list[Outcome], list[Job]]:
        """Record what finished and claim up to ``free`` new jobs, in one transaction."""
        now = self._clock()
        if not finished and not self._anything_due(now):
            return [], []  # idle: no write lock taken just to find nothing
        log_rows: list[dict[str, object]] = []
        with self._transaction() as conn:
            outcomes = [self._settle(conn, item, now, log_rows) for item in finished]
            self._write_log(conn, log_rows)
            jobs = self._claim(conn, free, inflight, now) if free > 0 else []
        return outcomes, jobs

    def settle_one_by_one(self, finished: Sequence[Finished]) -> list[Outcome | None]:
        """The fallback when a batch keeps failing: what still fails is left to its lease."""
        outcomes: list[Outcome | None] = []
        for item in finished:
            try:
                with self._transaction() as conn:
                    log_rows: list[dict[str, object]] = []
                    outcomes.append(self._settle(conn, item, self._clock(), log_rows))
                    self._write_log(conn, log_rows)
            except Exception:
                log.exception(
                    "recording delivery %s failed; its lease will run out and it will be "
                    "sent again",
                    item.job.delivery_id,
                )
                outcomes.append(None)
        return outcomes

    def pending(self) -> int:
        """Deliveries still to go to active destinations (for draining in tests and demo)."""
        with self._engine.connect() as conn:
            return (
                conn.scalar(
                    select(func.count())
                    .select_from(DELIVERIES.join(DESTINATIONS, DST.id == D.destination_id))
                    .where(
                        D.status == DeliveryStatus.PENDING,
                        DST.state == DestinationState.ACTIVE,
                    )
                )
                or 0
            )

    def _anything_due(self, now: datetime) -> bool:
        """A read-only look: is any delivery of an active destination due? One index probe per
        destination, however long the queue of a paused one."""
        here = (
            select(D.id)
            .where(
                D.destination_id == DST.id,
                D.status == DeliveryStatus.PENDING,
                D.next_attempt_at <= now,
                or_(D.locked_until.is_(None), D.locked_until < now),
            )
            .exists()
        )
        with self._engine.connect() as conn:
            found = conn.scalar(
                select(DST.id)
                .where(
                    DST.state == DestinationState.ACTIVE,
                    or_(DST.circuit_open_until.is_(None), DST.circuit_open_until <= now),
                    here,
                )
                .limit(1)
            )
        return found is not None

    def _settle(
        self, conn: Connection, item: Finished, now: datetime, log_rows: list[dict[str, object]]
    ) -> Outcome:
        return self._record(conn, item.job, item.result, item.started_at, now, log_rows)

    @staticmethod
    def _write_log(conn: Connection, log_rows: list[dict[str, object]]) -> None:
        if log_rows:
            conn.execute(insert(ATTEMPT_LOG), log_rows)

    def _claim(
        self, conn: Connection, limit: int, inflight: dict[int, int], now: datetime
    ) -> list[Job]:
        """Lease up to ``limit`` due deliveries: at most ``destination_concurrency`` per
        destination counting those already in flight, taken round-robin across destinations,
        so the backlog of one destination never holds up the others."""
        if limit <= 0:
            return []
        ready = conn.scalars(
            select(DST.id).where(
                DST.state == DestinationState.ACTIVE,
                or_(DST.circuit_open_until.is_(None), DST.circuit_open_until <= now),
            )
        ).all()
        busy = Counter(inflight)
        room = {
            destination_id: self._per_destination - busy[destination_id]
            for destination_id in ready
            if busy[destination_id] < self._per_destination
        }
        if not room:
            return []
        chosen = self._interleave(self._due(conn, room, limit, now), room, limit)
        if not chosen:
            return []
        lease_until = now + timedelta(seconds=MAX_TIMEOUT_S + LEASE_MARGIN_S)
        conn.execute(
            update(DELIVERIES)
            .where(D.id.in_(chosen))
            .values(locked_until=lease_until, locked_by=self.worker_id)
        )
        rows = conn.execute(
            select(
                D.id,
                D.event_id,
                D.destination_id,
                D.attempts,
                D.cycle_started_at,
                EVENTS.c.envelope,
                EVENTS.c.received_at,
                DST.name,
                DST.url,
                DST.secret_enc,
                DST.previous_secret_enc,
                DST.previous_secret_until,
                DST.timeout_s,
            )
            .select_from(
                DELIVERIES.join(EVENTS, EVENTS.c.id == D.event_id).join(
                    DESTINATIONS, DST.id == D.destination_id
                )
            )
            .where(D.id.in_(chosen))
            .order_by(D.next_attempt_at, D.id)
        ).all()
        jobs = []
        for row in rows:
            keys = [self._box.decrypt(row.secret_enc)]
            if (
                row.previous_secret_enc
                and row.previous_secret_until
                and row.previous_secret_until > now
            ):
                keys.append(self._box.decrypt(row.previous_secret_enc))
            timeout = min(row.timeout_s or self._settings.delivery_timeout_s, MAX_TIMEOUT_S)
            jobs.append(
                Job(
                    delivery_id=row.id,
                    event_id=row.event_id,
                    destination_id=row.destination_id,
                    destination=row.name,
                    url=row.url,
                    secrets=tuple(keys),
                    timeout_s=timeout,
                    envelope=row.envelope,
                    received_at=row.received_at,
                    attempt=row.attempts + 1,
                    cycle_started_at=row.cycle_started_at,
                )
            )
        return jobs

    def _due(
        self, conn: Connection, room: dict[int, int], limit: int, now: datetime
    ) -> dict[int, list[int]]:
        """Due, unleased deliveries of each destination, oldest first (index
        ix_deliveries_destination_due). On PostgreSQL one query takes them for all
        destinations, skipping rows another worker is claiming at this moment; it locks no more
        per destination than one claim can take, so concurrent claims find the next rows."""
        due = (
            D.status == DeliveryStatus.PENDING,
            D.next_attempt_at <= now,
            or_(D.locked_until.is_(None), D.locked_until < now),
        )
        found: dict[int, list[int]] = {destination_id: [] for destination_id in room}
        if self._sqlite:  # one writer at a time: a query per destination is cheap and safe
            for destination_id, slots in room.items():
                found[destination_id] = list(
                    conn.scalars(
                        select(D.id)
                        .where(D.destination_id == destination_id, *due)
                        .order_by(D.next_attempt_at, D.id)
                        .limit(min(slots, limit))
                    )
                )
            return found
        picked = (
            select(D.id, D.destination_id, D.next_attempt_at)
            .where(D.destination_id == DST.id, *due)
            .order_by(D.next_attempt_at, D.id)
            .limit(min(self._per_destination, limit))
            .with_for_update(skip_locked=True)
            .lateral("picked")
        )
        rows = conn.execute(
            select(picked.c.destination_id, picked.c.id)
            .select_from(DESTINATIONS.join(picked, true()))
            .where(DST.id.in_(list(room)))
            .order_by(picked.c.next_attempt_at, picked.c.id)
        ).all()
        for destination_id, delivery_id in rows:
            found[destination_id].append(delivery_id)
        return found

    def _interleave(
        self, found: dict[int, list[int]], room: dict[int, int], limit: int
    ) -> list[int]:
        """Round-robin over destinations, starting from a different one each time."""
        order = sorted(destination_id for destination_id, ids in found.items() if ids)
        if not order:
            return []
        shift = self._turn % len(order)
        self._turn += 1
        queues = [found[d][: room[d]] for d in order[shift:] + order[:shift]]
        chosen: list[int] = []
        for rank in range(max(len(queue) for queue in queues)):
            for queue in queues:
                if rank < len(queue):
                    chosen.append(queue[rank])
                    if len(chosen) == limit:
                        return chosen
        return chosen

    def _record(
        self,
        conn: Connection,
        job: Job,
        result: SendResult,
        started_at: datetime,
        now: datetime,
        log_rows: list[dict[str, object]],
    ) -> Outcome:
        """The result of one attempt. The delivery changes only while the lease is ours; the
        attempt goes into ``log_rows`` either way, for the attempt log."""
        settings = self._settings
        attempts = job.attempt
        age = (now - job.cycle_started_at).total_seconds()
        values: dict[str, object]
        if result.ok:
            kind, values = "delivered", {"status": DeliveryStatus.DELIVERED, "delivered_at": now}
        elif result.status_code == 410:
            kind = "gone"
            values = {
                "status": DeliveryStatus.DEAD,
                "dead_at": now,
                "last_error": "410 Gone: отримувач більше не приймає вебхуки",
            }
        elif attempts >= settings.max_attempts or age > settings.max_delivery_age_s:
            kind, values = "dead", {"status": DeliveryStatus.DEAD, "dead_at": now}
        else:
            retry_at = now + timedelta(seconds=self._delay(attempts, result))
            kind, values = "failed", {"next_attempt_at": retry_at}
        owned = conn.execute(
            update(DELIVERIES)
            .where(
                D.id == job.delivery_id,
                D.status == DeliveryStatus.PENDING,
                D.locked_by == self.worker_id,
            )
            .values(
                {
                    "attempts": attempts,
                    "last_status_code": result.status_code,
                    "last_error": result.error,
                    "locked_until": None,
                    "locked_by": None,
                    **values,
                }
            )
        ).rowcount
        log_row = {
            "delivery_id": job.delivery_id,
            "number": attempts,
            "started_at": started_at,
            "duration_ms": result.duration_ms,
            "status_code": result.status_code,
            "error": result.error,
            "response_excerpt": result.excerpt,
            "worker": self.worker_id,
        }
        if not owned:
            # Sent again by hand meanwhile, or the lease ran out and another worker took it:
            # the attempt is still logged, if the delivery has not been deleted.
            if conn.scalar(select(D.id).where(D.id == job.delivery_id)) is not None:
                log_rows.append(log_row)
            return Outcome("lost")
        log_rows.append(log_row)
        if kind == "delivered":
            # Only when there is something to reset, or the mark is 10 s old: a busy
            # destination's row is not rewritten (and locked) on every delivery.
            conn.execute(
                update(DESTINATIONS)
                .where(
                    DST.id == job.destination_id,
                    or_(
                        DST.consecutive_failures != 0,
                        DST.circuit_open_until.is_not(None),
                        DST.last_success_at.is_(None),
                        DST.last_success_at < now - SUCCESS_MARK,
                    ),
                )
                .values(consecutive_failures=0, circuit_open_until=None, last_success_at=now)
            )
            return Outcome("delivered")
        if kind == "gone":
            conn.execute(
                update(DESTINATIONS)
                .where(DST.id == job.destination_id)
                .values(
                    state=DestinationState.DISABLED,
                    disabled_reason="отримувач відповів 410 Gone",
                    last_failure_at=now,
                    last_error="HTTP 410",
                )
            )
            return Outcome("gone")
        failures = conn.execute(
            update(DESTINATIONS)
            .where(DST.id == job.destination_id)
            .values(
                consecutive_failures=DST.consecutive_failures + 1,
                last_failure_at=now,
                last_error=(result.error or f"HTTP {result.status_code}")[:300],
            )
            .returning(DST.consecutive_failures)
        ).scalar_one()
        open_until = None
        pause = self._pause(failures, result)
        if pause:
            open_until = now + timedelta(seconds=pause)
            conn.execute(
                update(DESTINATIONS)
                .where(
                    DST.id == job.destination_id,
                    or_(DST.circuit_open_until.is_(None), DST.circuit_open_until < open_until),
                )
                .values(circuit_open_until=open_until)
            )
        return Outcome(kind, open_until)

    def _delay(self, attempts: int, result: SendResult) -> float:
        schedule = self._settings.retry_schedule
        base = schedule[min(attempts, len(schedule)) - 1]
        jitter = self._settings.retry_jitter
        delay = base * self._rng.uniform(1 - jitter, 1 + jitter)
        if result.retry_after_s is not None:
            delay = max(delay, min(result.retry_after_s, self._settings.retry_after_max_s))
        return delay

    def _pause(self, failures: int, result: SendResult) -> float:
        settings = self._settings
        pause = 0.0
        if result.status_code in THROTTLE_CODES:
            # "Slow down": as long as the receiver asks, else a short pause; repeated
            # failures are the circuit breaker's business below.
            pause = min(result.retry_after_s or THROTTLE_PAUSE_S, settings.retry_after_max_s)
        if failures >= settings.circuit_threshold:
            grown = settings.circuit_base_s * 2 ** min(failures - settings.circuit_threshold, 16)
            pause = max(pause, min(grown, settings.circuit_max_s))
        return pause

    # --- the loop --------------------------------------------------------------------------

    async def run(self, stop: asyncio.Event) -> None:
        """Deliver until ``stop`` is set, then finish and record the requests in flight."""
        sender = self._sender or Sender(self._settings)
        running: set[asyncio.Task[Finished]] = set()
        finished: list[Finished] = []
        failed_cycles = 0
        limit = self._settings.worker_concurrency
        poll = self._settings.worker_poll_s
        # While requests are in flight, claim once a quarter of the slots is free (or a poll
        # interval has passed): one transaction per batch rather than per finished request.
        refill = max(1, limit // 4)
        last_claim = -math.inf
        stop_by = math.inf
        try:
            while True:
                stopping = stop.is_set()
                if stopping and stop_by == math.inf:
                    stop_by = time.monotonic() + MAX_TIMEOUT_S + LEASE_MARGIN_S
                if stopping and ((not running and not finished) or time.monotonic() > stop_by):
                    break
                free = 0 if stopping else limit - len(running)
                claim = free > 0 and (
                    free >= refill or not running or time.monotonic() - last_claim >= poll
                )
                if finished or claim:
                    if claim:
                        last_claim = time.monotonic()
                    jobs: list[Job] = []
                    try:
                        outcomes, jobs = await asyncio.to_thread(
                            self.cycle, finished, free if claim else 0, dict(self._inflight)
                        )
                    except Exception:
                        failed_cycles += 1
                        self._log_error("recording and claiming deliveries failed; retrying")
                        if failed_cycles >= BATCH_RETRIES and finished:
                            settled = await asyncio.to_thread(self.settle_one_by_one, finished)
                            self._observe(finished, settled)
                            finished = []
                    else:
                        failed_cycles = 0
                        self._observe(finished, outcomes)
                        finished = []
                    for job in jobs:
                        self._inflight[job.destination_id] += 1
                        running.add(asyncio.create_task(self._process(sender, job)))
                if running:
                    done, _ = await asyncio.wait(
                        running, timeout=poll, return_when=asyncio.FIRST_COMPLETED
                    )
                    for task in done:
                        running.discard(task)
                        item = task.result()
                        finished.append(item)
                        self._inflight[item.job.destination_id] -= 1
                        if self._inflight[item.job.destination_id] <= 0:
                            del self._inflight[item.job.destination_id]
                elif not stopping:
                    with contextlib.suppress(TimeoutError):
                        await asyncio.wait_for(stop.wait(), poll)
                elif finished:
                    await asyncio.sleep(min(poll, 1.0))  # the database is away: retry
        finally:
            for task in running:  # only when stopped hard: their leases run out
                task.cancel()
            if self._sender is None:
                await sender.aclose()

    async def drain(self, timeout_s: float = 60.0) -> None:
        """Run until no delivery to an active destination is left (or the time is up)."""
        stop = asyncio.Event()

        async def watch() -> None:
            deadline = time.monotonic() + timeout_s
            while time.monotonic() < deadline:
                await asyncio.sleep(0.1)
                if not await asyncio.to_thread(self.pending):
                    break
            stop.set()

        await asyncio.gather(self.run(stop), watch())

    async def _process(self, sender: Sender, job: Job) -> Finished:
        # No look at the circuit here: the claim, in the same transaction as the results
        # that open it, already left out destinations that are paused.
        started = self._clock()
        try:
            headers = sign_headers(job.event_id, job.envelope, job.secrets, started)
            headers["content-type"] = "application/json"
            headers["hookgate-attempt"] = str(job.attempt)
            result = await sender.send(job.url, job.envelope, headers, job.timeout_s)
        except Exception as exc:  # a bug, not the receiver: recorded as a failed attempt
            log.exception("delivery %s failed unexpectedly", job.delivery_id)
            result = SendResult(None, f"internal error: {type(exc).__name__}", 0, None, None)
        ATTEMPT_SECONDS.observe(result.duration_ms / 1000)
        return Finished(job, result, started)

    def _observe(self, finished: Sequence[Finished], outcomes: Sequence[Outcome | None]) -> None:
        """Metrics and logs, after recording."""
        for item, outcome in zip(finished, outcomes, strict=True):
            if outcome is None:
                continue
            job, result = item.job, item.result
            ATTEMPTS.labels(job.destination, outcome.kind).inc()
            if outcome.kind == "delivered":
                END_TO_END.observe(max(0.0, (self._clock() - job.received_at).total_seconds()))
            elif outcome.kind in ("dead", "gone"):
                log.warning(
                    "delivery %s of %s to %s gave up: %s",
                    job.delivery_id,
                    job.event_id,
                    job.destination,
                    result.error or f"HTTP {result.status_code}",
                )

    def _log_error(self, message: str) -> None:
        """The database is away (restart, failover): keep trying, log once a minute."""
        if time.monotonic() - self._error_logged > 60:
            self._error_logged = time.monotonic()
            log.exception(message)
