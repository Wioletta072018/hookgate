from __future__ import annotations

import json
import time

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from hookgate.config import Settings
from hookgate.db import session_scope
from hookgate.inbound import decode_whsec, standard_signature
from hookgate.models import ApiKey, Delivery, DeliveryStatus, utcnow
from hookgate.secretbox import SecretBox

from .conftest import add_destination, add_source

WHSEC = "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw"
SAME_SITE = {"origin": "http://testserver", "sec-fetch-site": "same-origin"}


def login(client: TestClient, key: str) -> None:
    response = client.post("/login", data={"key": key}, follow_redirects=False)
    assert response.status_code == 303
    cookie = response.headers["set-cookie"]
    assert "HttpOnly" in cookie and "SameSite=strict" in cookie.replace("Strict", "strict")


@pytest.fixture
def event_id(
    app_client: TestClient, factory: sessionmaker[Session], box: SecretBox, settings: Settings
) -> str:
    add_source(factory, box, "crm", "standard", secret=WHSEC)
    add_destination(factory, box, settings, "crm-in", "https://crm.example.com/hook")
    body = json.dumps({"type": "order.paid", "note": "<script>alert(1)</script>"}).encode()
    ts = int(time.time())
    headers = {
        "webhook-id": "msg_1",
        "webhook-timestamp": str(ts),
        "webhook-signature": "v1," + standard_signature(decode_whsec(WHSEC), "msg_1", ts, body),
    }
    return str(app_client.post("/in/crm", content=body, headers=headers).json()["id"])


def test_pages_need_a_session(app_client: TestClient) -> None:
    for path in ("/", "/events", "/dead"):
        response = app_client.get(path, follow_redirects=False)
        assert (response.status_code, response.headers["location"]) == (303, "/login")
    wrong = app_client.post("/login", data={"key": "hg_not_a_key"})
    assert wrong.status_code == 401 and "не підходить" in wrong.text


def test_pages_render_and_escape_what_providers_send(
    app_client: TestClient, admin_key: str, event_id: str
) -> None:
    login(app_client, admin_key)
    overview = app_client.get("/")
    assert overview.status_code == 200 and "crm-in" in overview.text
    assert "https://hooks.example.com/in/crm" in overview.text
    assert overview.headers["content-security-policy"].startswith("default-src 'none'")
    assert overview.headers["x-frame-options"] == "DENY"
    # With "no-referrer" browsers would send Origin: null on our own forms (Fetch standard).
    assert overview.headers["referrer-policy"] == "same-origin"
    assert event_id in app_client.get("/events").text
    detail = app_client.get(f"/events/{event_id}").text
    assert "<script>alert(1)</script>" not in detail and "&lt;script&gt;" in detail
    assert app_client.get("/dead").status_code == 200
    assert app_client.get("/events/evt_missing").status_code == 404
    assert app_client.get("/assets/app.css").headers["content-type"].startswith("text/css")


def test_actions_need_an_admin_key_and_this_site(
    app_client: TestClient,
    admin_key: str,
    read_key: str,
    event_id: str,
    factory: sessionmaker[Session],
) -> None:
    with session_scope(factory, write=True) as session:
        delivery = session.scalars(select(Delivery)).one()
        delivery.status = DeliveryStatus.DEAD
        delivery_id = delivery.id
    login(app_client, read_key)
    forbidden = app_client.post(f"/deliveries/{delivery_id}/retry", headers=SAME_SITE)
    assert forbidden.status_code == 403
    login(app_client, admin_key)
    assert app_client.post(f"/deliveries/{delivery_id}/retry").status_code == 403  # no Origin
    cross = {"origin": "https://evil.example", "sec-fetch-site": "cross-site"}
    assert app_client.post(f"/deliveries/{delivery_id}/retry", headers=cross).status_code == 403
    opaque = {"origin": "null", "sec-fetch-site": "same-origin"}
    assert app_client.post(f"/deliveries/{delivery_id}/retry", headers=opaque).status_code == 403
    done = app_client.post(
        f"/deliveries/{delivery_id}/retry", headers=SAME_SITE, follow_redirects=False
    )
    assert done.status_code == 303
    with factory() as session:
        assert session.get(Delivery, delivery_id).status == DeliveryStatus.PENDING  # type: ignore[union-attr]
    paused = app_client.post(
        "/destinations/1/state", data={"state": "paused"}, headers=SAME_SITE, follow_redirects=False
    )
    assert paused.status_code == 303
    assert "на паузі" in app_client.get("/").text
    assert (
        app_client.post(
            f"/events/{event_id}/replay", headers=SAME_SITE, follow_redirects=False
        ).status_code
        == 303
    )
    assert (
        app_client.post(
            "/destinations/1/retry-dead", headers=SAME_SITE, follow_redirects=False
        ).status_code
        == 303
    )


def test_revoking_the_key_ends_its_sessions(
    app_client: TestClient, admin_key: str, factory: sessionmaker[Session]
) -> None:
    login(app_client, admin_key)
    assert app_client.get("/").status_code == 200
    with session_scope(factory, write=True) as session:
        session.scalars(select(ApiKey)).one().revoked_at = utcnow()
    assert app_client.get("/", follow_redirects=False).status_code == 303
    app_client.post("/logout")


def test_tampered_or_expired_session_cookie(
    app_client: TestClient, admin_key: str, box: SecretBox
) -> None:
    from hookgate.auth import read_session, sign_session

    secret = box.derive("session")
    good = sign_session(secret, 1, 60)
    assert read_session(secret, good) == 1
    payload, _, mac = good.partition(".")
    assert read_session(secret, f"{payload}x.{mac}") is None
    assert read_session(box.derive("other"), good) is None
    assert read_session(secret, sign_session(secret, 1, -1)) is None
    assert read_session(secret, "garbage") is None
    app_client.cookies.set("hookgate_session", f"{payload}x.{mac}")
    assert app_client.get("/", follow_redirects=False).status_code == 303
