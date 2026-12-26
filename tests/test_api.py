from __future__ import annotations

import base64
import json
import threading
import time
from pathlib import Path
from urllib.parse import urlencode

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select
from sqlalchemy.orm import Session, sessionmaker

from hookgate.config import Settings
from hookgate.db import session_scope
from hookgate.inbound import decode_whsec, liqpay_signature, standard_signature
from hookgate.ingest import Ingestor
from hookgate.models import (
    ApiKey,
    Delivery,
    DeliveryStatus,
    Event,
    Rejection,
    Source,
    utcnow,
)
from hookgate.secretbox import SecretBox

from .conftest import Receiver, add_destination, add_source

WHSEC = "whsec_" + base64.b64encode(b"0123456789abcdef0123456789abcdef").decode()
LIQPAY_KEY = "sandbox_private_key_for_tests_01"


def signed(body: bytes, msg_id: str = "msg_1") -> dict[str, str]:
    ts = int(time.time())
    signature = standard_signature(decode_whsec(WHSEC), msg_id, ts, body)
    return {
        "webhook-id": msg_id,
        "webhook-timestamp": str(ts),
        "webhook-signature": f"v1,{signature}",
    }


def liqpay(payment: dict[str, object]) -> bytes:
    data = base64.b64encode(json.dumps(payment).encode()).decode()
    return urlencode({"data": data, "signature": liqpay_signature(LIQPAY_KEY, data)}).encode()


@pytest.fixture
def sources(factory: sessionmaker[Session], box: SecretBox) -> str:
    add_source(factory, box, "crm", "standard", secret=WHSEC)
    add_source(factory, box, "shop", "liqpay", secret=LIQPAY_KEY)
    return add_source(factory, box, "bank", "mono_statement")[1]


def count(factory: sessionmaker[Session], model: type) -> int:
    with factory() as session:
        return session.scalar(select(func.count()).select_from(model)) or 0


# --- inbound ------------------------------------------------------------------------------


@pytest.mark.usefixtures("sources")
def test_fan_out_follows_source_and_type_filters(
    app_client: TestClient, factory: sessionmaker[Session], box: SecretBox, settings: Settings
) -> None:
    add_destination(factory, box, settings, "all", "https://a.example.com/hook")
    add_destination(
        factory,
        box,
        settings,
        "liqpay-success",
        "https://b.example.com/hook",
        event_types=["liqpay.success"],
    )
    add_destination(
        factory, box, settings, "crm-only", "https://c.example.com/hook", sources=["crm"]
    )
    add_destination(
        factory, box, settings, "orders", "https://d.example.com/hook", event_types=["order.*"]
    )
    response = app_client.post("/in/shop", content=liqpay({"status": "success", "payment_id": 1}))
    assert response.status_code == 200 and response.json()["duplicate"] is False
    body = b'{"type": "order.paid"}'
    assert app_client.post("/in/crm", content=body, headers=signed(body)).status_code == 200
    with factory() as session:
        targets = {
            (e.source.slug, d.destination.name)
            for e in session.scalars(select(Event))
            for d in e.deliveries
        }
    assert targets == {
        ("shop", "all"),
        ("shop", "liqpay-success"),
        ("crm", "all"),
        ("crm", "crm-only"),
        ("crm", "orders"),
    }


@pytest.mark.usefixtures("sources")
def test_a_resent_webhook_is_stored_once(
    app_client: TestClient, factory: sessionmaker[Session], box: SecretBox, settings: Settings
) -> None:
    add_destination(factory, box, settings, "all", "https://a.example.com/hook")
    body = liqpay({"status": "success", "payment_id": 5})
    first = app_client.post("/in/shop", content=body).json()
    again = app_client.post("/in/shop", content=body).json()
    assert again == {"id": first["id"], "duplicate": True}
    # A new status of the same payment is a new event.
    assert (
        app_client.post("/in/shop", content=liqpay({"status": "reversed", "payment_id": 5})).json()[
            "duplicate"
        ]
        is False
    )
    assert (count(factory, Event), count(factory, Delivery)) == (2, 2)


@pytest.mark.usefixtures("sources")
def test_simultaneous_copies_of_one_webhook_make_one_event(
    factory: sessionmaker[Session], box: SecretBox, settings: Settings
) -> None:
    ingestor = Ingestor(factory, settings, box, cache_ttl_s=0)
    body = b'{"type": "order.paid"}'
    headers = signed(body, "msg_race")
    results: list[bool] = []
    barrier = threading.Barrier(8)

    def send() -> None:
        barrier.wait()
        results.append(ingestor.handle("crm", headers, body).duplicate)

    threads = [threading.Thread(target=send) for _ in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert sorted(results) == [False] + [True] * 7
    assert count(factory, Event) == 1


@pytest.mark.usefixtures("sources")
def test_refusals_and_their_status_codes(
    app_client: TestClient, factory: sessionmaker[Session], settings: Settings
) -> None:
    body = b'{"type": "x"}'
    bad = signed(body) | {"webhook-signature": "v1,AAAA"}
    assert app_client.post("/in/crm", content=body, headers=bad).status_code == 401
    assert app_client.post("/in/nobody", content=body).status_code == 404
    huge = b"x" * (settings.max_body_bytes + 1)
    assert app_client.post("/in/crm", content=huge).status_code == 413
    assert app_client.post("/in/shop", content=b"data=e30%3D&signature=x").status_code == 401
    with factory() as session:
        reasons = [r.reason for r in session.scalars(select(Rejection))]
    assert "signature mismatch" in reasons
    assert count(factory, Event) == 0


@pytest.mark.usefixtures("sources")
def test_disabled_source_answers_404(
    app_client: TestClient, factory: sessionmaker[Session]
) -> None:
    with session_scope(factory, write=True) as session:
        session.scalars(select(Source).where(Source.slug == "crm")).one().enabled = False
    body = b"{}"
    assert app_client.post("/in/crm", content=body, headers=signed(body)).status_code == 404


def test_url_token_and_monobank_url_check(app_client: TestClient, sources: str) -> None:
    item = {"type": "StatementItem", "data": {"statementItem": {"id": "tx-1", "time": 1796291200}}}
    assert app_client.get(f"/in/bank/{sources}").status_code == 200  # the GET check
    assert app_client.get("/in/bank/wrong-token-000000000000").status_code == 404
    assert app_client.get(f"/in/crm/{sources}").status_code == 404  # not a token scheme
    assert app_client.post(f"/in/bank/{sources}", json=item).status_code == 200
    assert app_client.post("/in/bank/wrong-token-000000000000", json=item).status_code == 401
    assert app_client.post("/in/bank", json=item).status_code == 401


def test_monobank_key_is_fetched_again_after_a_rotation(
    factory: sessionmaker[Session], box: SecretBox, settings: Settings
) -> None:
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    def public(key: ec.EllipticCurvePrivateKey) -> str:
        pem = key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        return base64.b64encode(pem).decode()

    old, new = ec.generate_private_key(ec.SECP256R1()), ec.generate_private_key(ec.SECP256R1())
    add_source(
        factory, box, "mono", "monobank", secret=public(old), monobank_token="merchant-token"
    )
    fetched: list[str] = []

    def fetch(_api: str, token: str) -> str:
        fetched.append(token)
        return public(new)

    ingestor = Ingestor(factory, settings, box, cache_ttl_s=0, fetch_key=fetch)
    body = b'{"invoiceId": "p2_1", "status": "success", "modifiedDate": "2026-12-03T09:00:00Z"}'
    sign = base64.b64encode(new.sign(body, ec.ECDSA(hashes.SHA256()))).decode()
    assert ingestor.handle("mono", {"x-sign": sign}, body).duplicate is False
    assert fetched == ["merchant-token"]
    with factory() as session:
        stored = box.decrypt(session.scalars(select(Source)).one().secret_enc)
    assert stored == public(new)
    # A forged request does not make it fetch the key over and over.
    from hookgate.inbound import VerificationError

    with pytest.raises(VerificationError):
        ingestor.handle("mono", {"x-sign": sign}, body + b" ")
    assert fetched == ["merchant-token"]


# --- management API -------------------------------------------------------------------------


def auth(key: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {key}"}


def test_api_keys_and_scopes(
    app_client: TestClient, factory: sessionmaker[Session], admin_key: str, read_key: str
) -> None:
    assert app_client.get("/api/stats").status_code == 401
    assert app_client.get("/api/stats", headers=auth("hg_wrong")).status_code == 401
    assert app_client.get("/api/stats", headers=auth(read_key)).status_code == 200
    payload = {"name": "x", "url": "https://x.example.com/hook"}
    assert (
        app_client.post("/api/destinations", json=payload, headers=auth(read_key)).status_code
        == 403
    )
    assert (
        app_client.post("/api/destinations", json=payload, headers=auth(admin_key)).status_code
        == 201
    )
    with session_scope(factory, write=True) as session:
        for key in session.scalars(select(ApiKey)):
            key.revoked_at = utcnow()
    assert app_client.get("/api/stats", headers=auth(admin_key)).status_code == 401


def test_sources_and_destinations_through_the_api(app_client: TestClient, admin_key: str) -> None:
    created = app_client.post(
        "/api/sources",
        json={"slug": "statement", "scheme": "mono_statement"},
        headers=auth(admin_key),
    )
    assert created.status_code == 201
    url = created.json()["inbound_url"]
    assert (
        url.startswith("https://hooks.example.com/in/statement/")
        and len(url.rsplit("/", 1)[1]) >= 24
    )
    listed = app_client.get("/api/sources", headers=auth(admin_key)).json()
    assert listed[0]["inbound_url"].endswith(
        "/in/statement/<token>"
    )  # the token is not shown again
    assert (
        app_client.post(
            "/api/sources", json={"slug": "statement", "scheme": "token"}, headers=auth(admin_key)
        ).status_code
        == 409
    )
    assert (
        app_client.post(
            "/api/sources", json={"slug": "Bad Slug", "scheme": "token"}, headers=auth(admin_key)
        ).status_code
        == 422
    )
    off = app_client.patch("/api/sources/statement", json={"enabled": False, "name": "Виписка"},
                           headers=auth(admin_key))  # fmt: skip
    assert (off.json()["enabled"], off.json()["name"]) == (False, "Виписка")
    short = app_client.patch(
        "/api/sources/statement", json={"secret": "short"}, headers=auth(admin_key)
    )
    assert short.status_code == 422
    destination = app_client.post(
        "/api/destinations",
        json={"name": "crm", "url": "https://crm.example.com/hook", "event_types": ["order.*"]},
        headers=auth(admin_key),
    ).json()
    assert destination["secret"].startswith("whsec_")
    assert "secret" not in app_client.get("/api/destinations", headers=auth(admin_key)).json()[0]
    changed = app_client.patch(
        f"/api/destinations/{destination['id']}", json={"state": "paused"}, headers=auth(admin_key)
    ).json()
    assert changed["state"] == "paused"
    rotated = app_client.post(
        f"/api/destinations/{destination['id']}/rotate-secret",
        json={"grace_hours": 2},
        headers=auth(admin_key),
    ).json()
    assert rotated["secret"] != destination["secret"] and rotated["previous_valid_until"]
    bad = app_client.patch(
        f"/api/destinations/{destination['id']}", json={"state": "broken"}, headers=auth(admin_key)
    )
    assert bad.status_code == 422


def test_destination_urls_are_checked(
    factory: sessionmaker[Session], box: SecretBox, settings: Settings
) -> None:
    from hookgate.admin import create_destination

    strict = settings.model_copy(
        update={"allow_http_destinations": False, "allow_private_destinations": False}
    )
    with session_scope(factory, write=True) as session:
        for url, reason in [
            ("http://crm.example.com/hook", "https"),
            ("https://127.0.0.1/hook", "внутрішню"),
            ("https://169.254.169.254/latest/meta-data", "внутрішню"),
            ("https://localhost:8080/", "внутрішню"),
            ("https://db.internal/", "внутрішню"),
            ("https://user:pass@crm.example.com/", "пароль"),
            ("ftp://crm.example.com/", "https"),
        ]:
            with pytest.raises(ValueError, match=reason):
                create_destination(session, box, strict, name=url, url=url, now=utcnow())


@pytest.mark.usefixtures("sources")
def test_events_replay_and_dead_letters_through_the_api(
    app_client: TestClient,
    factory: sessionmaker[Session],
    box: SecretBox,
    settings: Settings,
    admin_key: str,
    receiver: Receiver,
) -> None:
    target, _ = add_destination(factory, box, settings, "crm-in", receiver.url + "/hook")
    ids = []
    for n in range(3):
        body = json.dumps({"type": "order.paid", "n": n}).encode()
        ids.append(
            app_client.post("/in/crm", content=body, headers=signed(body, f"msg_{n}")).json()["id"]
        )
    page = app_client.get("/api/events?limit=2", headers=auth(admin_key)).json()
    assert [e["id"] for e in page["items"]] == [ids[2], ids[1]]
    rest = app_client.get(
        f"/api/events?limit=2&before={page['next_before']}", headers=auth(admin_key)
    )
    assert [e["id"] for e in rest.json()["items"]] == [ids[0]]
    by_type = app_client.get("/api/events?source=crm&type=order.paid", headers=auth(admin_key))
    assert len(by_type.json()["items"]) == 3
    assert app_client.get("/api/events?source=shop", headers=auth(admin_key)).json()["items"] == []
    with session_scope(factory, write=True) as session:
        for delivery in session.scalars(select(Delivery)):
            delivery.status = DeliveryStatus.DEAD
    detail = app_client.get(f"/api/events/{ids[0]}", headers=auth(admin_key)).json()
    assert detail["envelope"]["id"] == ids[0] and detail["deliveries"][0]["status"] == "dead"
    retried = app_client.post(f"/api/destinations/{target.id}/retry-dead", headers=auth(admin_key))
    assert retried.json() == {"requeued": 3}
    later, _ = add_destination(factory, box, settings, "added-later", receiver.url + "/later")
    replayed = app_client.post(f"/api/events/{ids[0]}/replay", headers=auth(admin_key))
    assert replayed.json() == {"queued": 2}  # the old destination and the new one
    with factory() as session:
        statuses = {
            d.destination.name: d.status
            for d in session.scalars(select(Delivery).where(Delivery.event_id == ids[0]))
        }
    assert statuses == {"crm-in": "pending", "added-later": "pending"}
    one = app_client.get("/api/deliveries?status=pending&limit=1", headers=auth(admin_key)).json()
    retry = app_client.post(
        f"/api/deliveries/{one['items'][0]['id']}/retry", headers=auth(admin_key)
    )
    assert retry.status_code == 200
    assert (
        app_client.post("/api/events/evt_nope/replay", json={}, headers=auth(admin_key)).status_code
        == 404
    )
    del later


def test_health_ready_and_metrics(
    app_client: TestClient,
    settings: Settings,
    admin_key: str,
    factory: sessionmaker[Session],
    box: SecretBox,
) -> None:
    add_destination(factory, box, settings, "crm-in", "https://crm.example.com/hook")
    assert app_client.get("/health").json()["status"] == "ok"
    assert app_client.get("/ready").status_code == 200
    assert app_client.get("/metrics").status_code == 401
    text = app_client.get("/metrics", headers=auth(admin_key)).text
    assert "hookgate_inbound_requests_total" in text or "hookgate_inbound_requests" in text
    assert 'hookgate_destination_state{destination="crm-in",state="active"} 1.0' in text


def test_ready_fails_without_schema(settings: Settings, tmp_path: Path) -> None:
    from hookgate.api import create_app
    from hookgate.db import make_engine, make_session_factory

    engine = make_engine(f"sqlite:///{tmp_path}/empty.db")
    public = settings.model_copy(update={"metrics_public": True})
    client = TestClient(create_app(public, make_session_factory(engine)))
    assert client.get("/ready").status_code == 503
    assert "hookgate_database_up 0.0" in client.get("/metrics").text  # still answers
    engine.dispose()


def test_openapi_lists_the_management_api(app_client: TestClient) -> None:
    paths = app_client.get("/api/openapi.json").json()["paths"]
    assert {"/api/events", "/api/destinations", "/in/{slug}"} <= set(paths)
    assert "/login" not in paths
