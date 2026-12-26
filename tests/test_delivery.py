from __future__ import annotations

import asyncio
import json
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from hookgate.config import Settings
from hookgate.db import session_scope
from hookgate.delivery import Worker
from hookgate.inbound import decode_whsec, standard_signature
from hookgate.ingest import Ingestor
from hookgate.models import Attempt, Delivery, DeliveryStatus, Destination, DestinationState
from hookgate.outbound import Sender, SendResult, sign_headers
from hookgate.routing import requeue
from hookgate.secretbox import SecretBox

from .conftest import Receiver, add_destination, add_source

WHSEC = "whsec_" + "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo0NTY3ODk="


class Clock:
    def __init__(self) -> None:
        self.now = datetime(2026, 12, 3, 10, 0, tzinfo=UTC)

    def __call__(self) -> datetime:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += timedelta(seconds=seconds)


@pytest.fixture
def clock() -> Clock:
    return Clock()


def ingest_one(
    factory: sessionmaker[Session],
    settings: Settings,
    box: SecretBox,
    clock: Clock,
    event_type: str = "order.paid",
    msg_id: str = "msg_1",
) -> str:
    """One Standard Webhooks event through the real ingest path."""
    body = json.dumps({"type": event_type, "data": {"n": msg_id}}).encode()
    ts = int(clock.now.timestamp())
    headers = {
        "webhook-id": msg_id,
        "webhook-timestamp": str(ts),
        "webhook-signature": "v1," + standard_signature(decode_whsec(WHSEC), msg_id, ts, body),
    }
    ingestor = Ingestor(factory, settings, box, cache_ttl_s=0, clock=clock)
    return ingestor.handle("crm", headers, body).event_id


@pytest.fixture
def setup(factory: sessionmaker[Session], box: SecretBox) -> None:
    add_source(factory, box, "crm", "standard", secret=WHSEC)


def worker_for(
    factory: sessionmaker[Session],
    settings: Settings,
    box: SecretBox,
    clock: Clock,
    name: str = "w1",
) -> Worker:
    return Worker(factory, settings, box, worker_id=name, clock=clock)


def step(worker: Worker, settings: Settings) -> list[str]:
    """Claim what is due and send it; returns the outcome of each job."""

    async def run() -> list[str]:
        sender = Sender(settings)
        jobs = worker.claim(50)
        kinds = []
        for job in jobs:
            started = worker._clock()
            headers = sign_headers(job.event_id, job.envelope, job.secrets, started)
            headers["content-type"] = "application/json"
            result = await sender.send(job.url, job.envelope, headers, job.timeout_s)
            kinds.append(worker.record(job, result, started).kind)
        await sender.aclose()
        return kinds

    return asyncio.run(run())


def delivery(factory: sessionmaker[Session]) -> Delivery:
    with factory() as session:
        return session.scalars(select(Delivery)).one()


def destination(factory: sessionmaker[Session]) -> Destination:
    with factory() as session:
        return session.scalars(select(Destination)).one()


@pytest.mark.usefixtures("setup")
def test_delivered_with_a_signature_the_receiver_can_check(
    factory: sessionmaker[Session],
    settings: Settings,
    box: SecretBox,
    clock: Clock,
    receiver: Receiver,
) -> None:
    _, secret = add_destination(factory, box, settings, "crm-in", receiver.url + "/hook")
    event_id = ingest_one(factory, settings, box, clock)
    asyncio.run(worker_for(factory, settings, box, clock).drain(timeout_s=10))
    [got] = receiver.on("/hook")
    assert got.headers["webhook-id"] == event_id
    assert got.headers["hookgate-attempt"] == "1"
    expected = standard_signature(
        decode_whsec(secret), event_id, int(got.headers["webhook-timestamp"]), got.body
    )
    assert got.headers["webhook-signature"] == f"v1,{expected}"
    envelope = got.json()
    assert envelope["id"] == event_id and envelope["type"] == "order.paid"
    # data is what the provider sent, parsed: nothing of it is lost on the way.
    assert envelope["source"] == "crm"
    assert envelope["data"] == {"type": "order.paid", "data": {"n": "msg_1"}}
    row = delivery(factory)
    assert (row.status, row.attempts, row.locked_by) == (DeliveryStatus.DELIVERED, 1, None)


@pytest.mark.usefixtures("setup")
def test_failures_are_retried_on_the_schedule_and_logged(
    factory: sessionmaker[Session],
    settings: Settings,
    box: SecretBox,
    clock: Clock,
    receiver: Receiver,
) -> None:
    receiver.answer("/hook", 500, 502, 200)
    add_destination(factory, box, settings, "crm-in", receiver.url + "/hook")
    ingest_one(factory, settings, box, clock)
    worker = worker_for(factory, settings, box, clock)
    assert step(worker, settings) == ["failed"]
    row = delivery(factory)
    assert row.next_attempt_at == clock.now + timedelta(seconds=1)
    assert step(worker, settings) == []  # not due yet
    clock.advance(1)
    assert step(worker, settings) == ["failed"]  # 502 also pauses the destination
    clock.advance(settings.circuit_base_s)
    assert step(worker, settings) == ["delivered"]
    with factory() as session:
        attempts = session.scalars(select(Attempt).order_by(Attempt.number)).all()
    assert [(a.number, a.status_code) for a in attempts] == [(1, 500), (2, 502), (3, 200)]
    assert destination(factory).consecutive_failures == 0


@pytest.mark.usefixtures("setup")
def test_attempts_run_out_into_the_dead_letter_queue(
    factory: sessionmaker[Session],
    settings: Settings,
    box: SecretBox,
    clock: Clock,
    receiver: Receiver,
) -> None:
    receiver.answer("/hook", 400)
    add_destination(factory, box, settings, "crm-in", receiver.url + "/hook")
    ingest_one(factory, settings, box, clock)
    worker = worker_for(factory, settings, box, clock)
    kinds = []
    for _ in range(settings.max_attempts):
        kinds += step(worker, settings)
        clock.advance(1)
    assert kinds == ["failed"] * (settings.max_attempts - 1) + ["dead"]
    row = delivery(factory)
    assert row.status == DeliveryStatus.DEAD and row.last_status_code == 400


@pytest.mark.usefixtures("setup")
def test_maximum_age_ends_retries(
    factory: sessionmaker[Session],
    settings: Settings,
    box: SecretBox,
    clock: Clock,
    receiver: Receiver,
) -> None:
    receiver.answer("/hook", 503)
    add_destination(factory, box, settings, "crm-in", receiver.url + "/hook")
    ingest_one(factory, settings, box, clock)
    clock.advance(settings.max_delivery_age_s + 1)
    assert step(worker_for(factory, settings, box, clock), settings) == ["dead"]


@pytest.mark.usefixtures("setup")
def test_410_disables_the_destination(
    factory: sessionmaker[Session],
    settings: Settings,
    box: SecretBox,
    clock: Clock,
    receiver: Receiver,
) -> None:
    receiver.answer("/hook", 410)
    add_destination(factory, box, settings, "crm-in", receiver.url + "/hook")
    ingest_one(factory, settings, box, clock)
    assert step(worker_for(factory, settings, box, clock), settings) == ["gone"]
    target = destination(factory)
    assert target.state == DestinationState.DISABLED and "410" in (target.disabled_reason or "")
    ingest_one(
        factory, settings, box, clock, msg_id="msg_2"
    )  # a disabled destination gets nothing new
    with factory() as session:
        assert session.scalars(select(Delivery)).all()[0].status == DeliveryStatus.DEAD
        assert len(session.scalars(select(Delivery)).all()) == 1


@pytest.mark.usefixtures("setup")
def test_retry_after_and_throttling(
    factory: sessionmaker[Session],
    settings: Settings,
    box: SecretBox,
    clock: Clock,
    receiver: Receiver,
) -> None:
    receiver.answer("/hook", (429, {"Retry-After": "120"}), 200)
    add_destination(factory, box, settings, "crm-in", receiver.url + "/hook")
    ingest_one(factory, settings, box, clock)
    worker = worker_for(factory, settings, box, clock)
    assert step(worker, settings) == ["failed"]
    assert delivery(factory).next_attempt_at >= clock.now + timedelta(seconds=120)
    assert destination(factory).circuit_open_until == clock.now + timedelta(seconds=120)
    clock.advance(121)
    assert step(worker, settings) == ["delivered"]


@pytest.mark.usefixtures("setup")
def test_circuit_breaker_pauses_a_failing_destination(
    factory: sessionmaker[Session],
    settings: Settings,
    box: SecretBox,
    clock: Clock,
    receiver: Receiver,
) -> None:
    settings = settings.model_copy(update={"circuit_threshold": 2, "retry_schedule": [1] * 9})
    receiver.answer("/hook", 500)
    add_destination(factory, box, settings, "crm-in", receiver.url + "/hook")
    for n in range(3):
        ingest_one(factory, settings, box, clock, msg_id=f"msg_{n}")
    worker = Worker(factory, settings, box, worker_id="w", clock=clock, destination_concurrency=1)
    assert step(worker, settings) == ["failed"]
    assert step(worker, settings) == ["failed"]  # the second failure in a row opens it
    open_until = destination(factory).circuit_open_until
    assert open_until == clock.now + timedelta(seconds=settings.circuit_base_s)
    clock.advance(5)
    assert step(worker, settings) == []  # nothing is claimed while it is open
    clock.advance(settings.circuit_base_s)
    receiver.answer("/hook", 200)
    assert step(worker, settings) == ["delivered"]
    target = destination(factory)
    assert (target.consecutive_failures, target.circuit_open_until) == (0, None)


@pytest.mark.usefixtures("setup")
def test_redirects_and_timeouts_are_failures(
    factory: sessionmaker[Session],
    settings: Settings,
    box: SecretBox,
    clock: Clock,
    receiver: Receiver,
) -> None:
    receiver.answer("/moved", (301, {"Location": "/elsewhere"}))
    receiver.delay_s["/slow"] = 1.5
    add_destination(factory, box, settings, "moved", receiver.url + "/moved")
    add_destination(factory, box, settings, "slow", receiver.url + "/slow", timeout_s=1)
    ingest_one(factory, settings, box, clock)
    worker = worker_for(factory, settings, box, clock)
    assert sorted(step(worker, settings)) == ["failed", "failed"]
    with factory() as session:
        errors = {d.destination.name: d.last_error for d in session.scalars(select(Delivery))}
    assert errors["moved"] == "HTTP 301" and not receiver.on("/elsewhere")
    assert errors["slow"] == "тайм-аут: немає відповіді за 1 с"


@pytest.mark.usefixtures("setup")
def test_leases_keep_workers_apart_and_expire(
    factory: sessionmaker[Session],
    settings: Settings,
    box: SecretBox,
    clock: Clock,
    receiver: Receiver,
) -> None:
    add_destination(factory, box, settings, "crm-in", receiver.url + "/hook")
    ingest_one(factory, settings, box, clock)
    first, second = (
        worker_for(factory, settings, box, clock, "a"),
        worker_for(factory, settings, box, clock, "b"),
    )
    [job] = first.claim(10)
    assert second.claim(10) == []  # leased to "a"
    clock.advance(200)  # "a" died: the lease ran out
    [again] = second.claim(10)
    assert again.delivery_id == job.delivery_id
    late = first.record(job, SendResult(200, None, 5), clock.now)
    assert late.kind == "lost"  # "a" no longer owns it; "b" decides
    assert second.record(again, SendResult(200, None, 5), clock.now).kind == "delivered"
    with factory() as session:
        assert len(session.scalars(select(Attempt)).all()) == 2  # both attempts are logged


@pytest.mark.usefixtures("setup")
def test_requeued_by_hand_while_in_flight(
    factory: sessionmaker[Session],
    settings: Settings,
    box: SecretBox,
    clock: Clock,
    receiver: Receiver,
) -> None:
    add_destination(factory, box, settings, "crm-in", receiver.url + "/hook")
    ingest_one(factory, settings, box, clock)
    worker = worker_for(factory, settings, box, clock)
    [job] = worker.claim(10)
    with session_scope(factory, write=True) as session:
        requeue(session.scalars(select(Delivery)).one(), clock.now)
    assert worker.record(job, SendResult(500, "HTTP 500", 5), clock.now).kind == "lost"
    assert delivery(factory).status == DeliveryStatus.PENDING


@pytest.mark.usefixtures("setup")
def test_claim_spreads_work_across_destinations(
    factory: sessionmaker[Session],
    settings: Settings,
    box: SecretBox,
    clock: Clock,
    receiver: Receiver,
) -> None:
    add_destination(factory, box, settings, "busy", receiver.url + "/busy", event_types=["order.*"])
    add_destination(
        factory, box, settings, "quiet", receiver.url + "/quiet", event_types=["invoice.*"]
    )
    for n in range(10):
        ingest_one(factory, settings, box, clock, msg_id=f"msg_{n}")
    ingest_one(factory, settings, box, clock, event_type="invoice.sent", msg_id="msg_x")
    worker = Worker(factory, settings, box, worker_id="w", clock=clock, destination_concurrency=3)
    jobs = worker.claim(10)
    by_destination = {name: sum(j.destination == name for j in jobs) for name in ("busy", "quiet")}
    assert by_destination == {"busy": 3, "quiet": 1}
    busy = next(j.destination_id for j in jobs if j.destination == "busy")
    assert worker.claim(10, inflight={busy: 3}) == []  # at its cap; the rest wait


@pytest.mark.usefixtures("setup")
def test_a_backlog_does_not_hold_up_other_destinations(
    factory: sessionmaker[Session],
    settings: Settings,
    box: SecretBox,
    clock: Clock,
    receiver: Receiver,
) -> None:
    add_destination(factory, box, settings, "busy", receiver.url + "/busy", event_types=["order.*"])
    add_destination(
        factory, box, settings, "quiet", receiver.url + "/quiet", event_types=["invoice.*"]
    )
    for n in range(300):  # far more than one claim looks at
        ingest_one(factory, settings, box, clock, msg_id=f"msg_{n}")
    clock.advance(1)
    ingest_one(factory, settings, box, clock, event_type="invoice.sent", msg_id="msg_late")
    jobs = Worker(factory, settings, box, worker_id="w", clock=clock).claim(32)
    by_destination = {name: sum(j.destination == name for j in jobs) for name in ("busy", "quiet")}
    assert by_destination == {"busy": settings.destination_concurrency, "quiet": 1}


@pytest.mark.usefixtures("setup")
def test_claims_take_destinations_in_turn(
    factory: sessionmaker[Session],
    settings: Settings,
    box: SecretBox,
    clock: Clock,
    receiver: Receiver,
) -> None:
    add_destination(factory, box, settings, "a", receiver.url + "/a")
    add_destination(factory, box, settings, "b", receiver.url + "/b")
    for n in range(10):
        ingest_one(factory, settings, box, clock, msg_id=f"msg_{n}")
    worker = Worker(factory, settings, box, worker_id="w", clock=clock, destination_concurrency=10)
    first, second = worker.claim(3), worker.claim(3)
    # The odd slot goes to a different destination each time.
    shares = sorted(sorted(j.destination for j in jobs) for jobs in (first, second))
    assert shares == [["a", "a", "b"], ["a", "b", "b"]]


@pytest.mark.usefixtures("setup")
def test_secret_rotation_signs_with_both_secrets_for_a_while(
    factory: sessionmaker[Session],
    settings: Settings,
    box: SecretBox,
    clock: Clock,
    receiver: Receiver,
) -> None:
    from hookgate.admin import rotate_secret

    target, old = add_destination(factory, box, settings, "crm-in", receiver.url + "/hook")
    with session_scope(factory, write=True) as session:
        new = rotate_secret(
            session.get_one(Destination, target.id), box, clock.now, timedelta(hours=1)
        )
    ingest_one(factory, settings, box, clock)
    [job] = worker_for(factory, settings, box, clock).claim(10)
    assert job.secrets == (new, old)
    clock.advance(3601)
    ingest_one(factory, settings, box, clock, msg_id="msg_2")
    jobs = worker_for(factory, settings, box, clock, "w2").claim(10)
    assert all(j.secrets == (new,) for j in jobs)


@pytest.mark.usefixtures("setup")
def test_paused_destination_queues_and_resumes(
    factory: sessionmaker[Session],
    settings: Settings,
    box: SecretBox,
    clock: Clock,
    receiver: Receiver,
) -> None:
    from hookgate.admin import update_destination

    target, _ = add_destination(factory, box, settings, "crm-in", receiver.url + "/hook")
    with session_scope(factory, write=True) as session:
        update_destination(session.get_one(Destination, target.id), settings, state="paused")
    ingest_one(factory, settings, box, clock)
    worker = worker_for(factory, settings, box, clock)
    assert worker.claim(10) == [] and worker.pending() == 0
    with session_scope(factory, write=True) as session:
        update_destination(session.get_one(Destination, target.id), settings, state="active")
    assert step(worker, settings) == ["delivered"]


@pytest.mark.usefixtures("setup")
def test_run_stops_gracefully(
    factory: sessionmaker[Session], settings: Settings, box: SecretBox, receiver: Receiver
) -> None:
    add_destination(factory, box, settings, "crm-in", receiver.url + "/hook")
    receiver.delay_s["/hook"] = 0.3
    real = Clock()
    real.now = datetime.now(UTC)
    ingest_one(factory, settings, box, real)
    worker = Worker(factory, settings, box, worker_id="w")

    async def main() -> None:
        stop = asyncio.Event()
        task = asyncio.create_task(worker.run(stop))
        await asyncio.sleep(0.15)  # the request is in flight
        stop.set()
        await asyncio.wait_for(task, 5)

    asyncio.run(main())
    assert delivery(factory).status == DeliveryStatus.DELIVERED  # finished, not abandoned


@pytest.mark.usefixtures("setup")
def test_switching_a_destination_on_again_resets_the_breaker_at_once(
    factory: sessionmaker[Session],
    settings: Settings,
    box: SecretBox,
    clock: Clock,
    receiver: Receiver,
) -> None:
    from hookgate.admin import update_destination

    failures = settings.circuit_threshold
    receiver.answer("/hook", *([500] * failures), 200)
    target, _ = add_destination(factory, box, settings, "crm-in", receiver.url + "/hook")
    for n in range(failures):
        ingest_one(factory, settings, box, clock, msg_id=f"msg_{n}")
    worker = Worker(factory, settings, box, worker_id="w", clock=clock, destination_concurrency=10)
    assert step(worker, settings) == ["failed"] * failures
    assert destination(factory).circuit_open_until is not None
    ingest_one(factory, settings, box, clock, msg_id="msg_after")
    assert worker.claim(10) == []  # paused by the breaker
    with session_scope(factory, write=True) as session:  # "Спробувати зараз" in the dashboard
        update_destination(session.get_one(Destination, target.id), settings, state="active")
    assert step(worker, settings) == ["delivered"]  # the new one; the failed ones wait 1 s
