from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta

import pytest
from pydantic import ValidationError
from sqlalchemy import func, select
from sqlalchemy.orm import Session, sessionmaker

from hookgate.config import Settings
from hookgate.db import session_scope
from hookgate.ids import new_id, new_webhook_secret
from hookgate.inbound import decode_whsec
from hookgate.models import (
    Attempt,
    Delivery,
    DeliveryStatus,
    Destination,
    DestinationState,
    Event,
    Rejection,
    Source,
    utcnow,
)
from hookgate.netguard import check_url, is_public
from hookgate.outbound import Sender, parse_retry_after
from hookgate.retention import purge
from hookgate.secretbox import SecretBox, SecretKeyError, generate_key

from .conftest import Receiver, add_destination, add_source


@pytest.mark.parametrize(
    ("address", "public"),
    [
        ("8.8.8.8", True),
        ("2001:4860:4860::8888", True),
        ("127.0.0.1", False),
        ("10.1.2.3", False),
        ("172.16.0.1", False),
        ("192.168.1.1", False),
        ("169.254.169.254", False),  # cloud metadata
        ("100.64.0.1", False),  # carrier-grade NAT
        ("0.0.0.0", False),  # noqa: S104 - an address to classify, not to bind
        ("::1", False),
        ("fc00::1", False),
        ("fe80::1", False),
        ("::ffff:127.0.0.1", False),  # IPv4-mapped loopback
        ("224.0.0.1", False),
    ],
)
def test_public_addresses(address: str, public: bool) -> None:
    assert is_public(address) is public


def test_urls_allowed_in_development() -> None:
    assert check_url("http://localhost:9000/x", allow_http=True, allow_private=True)
    assert check_url(" https://crm.example.com/x ", allow_http=False, allow_private=False) == (
        "https://crm.example.com/x"
    )
    with pytest.raises(ValueError, match="фрагмент"):
        check_url("https://crm.example.com/x#y", allow_http=False, allow_private=False)
    with pytest.raises(ValueError, match="порт"):
        check_url("https://crm.example.com:99999/", allow_http=False, allow_private=False)


def test_guard_refuses_private_addresses_at_connect_time(
    settings: Settings, receiver: Receiver
) -> None:
    """A name or address that turns out to be internal is refused when connecting, even if
    it slipped past the URL check (DNS rebinding)."""
    strict = settings.model_copy(update={"allow_private_destinations": False})

    async def send(url: str) -> str | None:
        sender = Sender(strict)
        result = await sender.send(url, b"{}", {}, 2)
        await sender.aclose()
        return result.error

    for url in (receiver.url + "/hook", receiver.url.replace("127.0.0.1", "localhost") + "/hook"):
        error = asyncio.run(send(url))
        assert error is not None and error.startswith("заблоковано: ")
        assert "внутрішню адресу (127.0.0.1)" in error
    assert receiver.requests == []


def test_retry_after_formats() -> None:
    now = datetime(2026, 12, 3, 10, 0, tzinfo=UTC)
    assert parse_retry_after("120", now) == 120
    assert parse_retry_after("Thu, 03 Dec 2026 10:02:00 GMT", now) == 120
    assert parse_retry_after("Thu, 03 Dec 2026 09:00:00 GMT", now) == 0
    assert parse_retry_after("soon", now) is None
    assert parse_retry_after(None, now) is None


def test_secret_box_rotation_and_errors() -> None:
    old, new = generate_key(), generate_key()
    token = SecretBox([old]).encrypt("whsec_secret")
    both = SecretBox([new, old])
    assert both.decrypt(token) == "whsec_secret"
    rotated = both.rotate(token)
    assert SecretBox([new]).decrypt(rotated) == "whsec_secret"
    with pytest.raises(SecretKeyError, match="розшифрувати"):
        SecretBox([new]).decrypt(token)
    with pytest.raises(SecretKeyError, match="не задано"):
        SecretBox([])
    with pytest.raises(SecretKeyError, match="32 байти"):
        SecretBox(["not-a-key"])
    assert both.derive("session") != both.derive("other") != SecretBox([old]).derive("session")


def test_ids_sort_by_time_and_have_no_dots() -> None:
    first, second = new_id("evt", 1_000), new_id("evt", 2_000)
    assert first < second and len(first) == 30 and "." not in first
    assert len({new_id("evt", 5) for _ in range(1000)}) == 1000
    assert len(decode_whsec(new_webhook_secret())) == 32


def test_settings_validation() -> None:
    parsed = Settings(_env_file=None, retry_schedule="5, 60 ,600")  # type: ignore[call-arg, arg-type]
    assert parsed.retry_schedule == [5, 60, 600] and parsed.max_attempts == 4
    with pytest.raises(ValidationError, match="цілі секунди"):
        Settings(_env_file=None, retry_schedule="5,soon")  # type: ignore[call-arg, arg-type]
    with pytest.raises(ValidationError, match="від'ємною"):
        Settings(_env_file=None, retry_schedule=[5, -1])  # type: ignore[call-arg]
    with pytest.raises(ValidationError, match="http"):
        Settings(_env_file=None, public_base_url="hooks.example.com")  # type: ignore[call-arg]


def test_schedule_from_the_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HOOKGATE_RETRY_SCHEDULE", "1,2,3")
    assert Settings(_env_file=None).retry_schedule == [1, 2, 3]  # type: ignore[call-arg]


def test_purge_keeps_what_is_still_pending(
    factory: sessionmaker[Session], box: object, settings: Settings
) -> None:
    assert isinstance(box, SecretBox)
    source, _ = add_source(factory, box, "crm", "token")
    target, _ = add_destination(factory, box, settings, "crm-in", "https://crm.example.com/x")
    old = utcnow() - timedelta(days=40)
    with session_scope(factory, write=True) as session:
        for n, status in enumerate(
            [DeliveryStatus.DELIVERED, DeliveryStatus.DEAD, DeliveryStatus.PENDING]
        ):
            event = Event(
                id=new_id("evt"),
                source_id=source.id,
                external_id=str(n),
                event_type="x",
                received_at=old,
                body=b"{}",
                body_sha256="0",
                envelope=b"{}",
            )
            session.add(event)
            session.flush()
            delivery = Delivery(event_id=event.id, destination_id=target.id, status=status)
            session.add(delivery)
            session.flush()
            session.add(
                Attempt(
                    delivery_id=delivery.id, number=1, started_at=old, duration_ms=1, worker="w"
                )
            )
        session.add(
            Event(
                id=new_id("evt"),
                source_id=source.id,
                external_id="fresh",
                event_type="x",
                body=b"{}",
                body_sha256="0",
                envelope=b"{}",
            )
        )
        session.add(Rejection(source_slug="crm", reason="r", received_at=old))
    gone, _ = add_destination(factory, box, settings, "gone", "https://gone.example.com/x")
    with session_scope(factory, write=True) as session:
        session.get_one(Destination, gone.id).state = DestinationState.DISABLED
        stuck = Event(
            id=new_id("evt"),
            source_id=source.id,
            external_id="stuck",
            event_type="x",
            received_at=old,
            body=b"{}",
            body_sha256="0",
            envelope=b"{}",
        )
        session.add(stuck)
        session.flush()
        session.add(Delivery(event_id=stuck.id, destination_id=gone.id))  # pending, never sent
    assert purge(factory, utcnow(), days=30, batch=1) == (3, 1)
    with factory() as session:
        left = {e.external_id for e in session.scalars(select(Event))}
        attempts = session.scalar(select(func.count()).select_from(Attempt))
        assert session.scalars(select(Source)).one().slug == "crm"
    assert left == {"2", "fresh"} and attempts == 1
