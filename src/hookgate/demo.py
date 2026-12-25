from __future__ import annotations

import asyncio
import base64
import json
import socket
import threading
import time
from collections import Counter
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlencode

import httpx
import uvicorn
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from sqlalchemy import func, select

from .admin import create_destination, create_source
from .api import create_app
from .auth import create_key
from .config import get_settings
from .db import ensure_schema, make_engine, make_session_factory, session_scope
from .delivery import Worker
from .ids import new_id, new_webhook_secret
from .inbound import decode_whsec, liqpay_signature, standard_signature
from .models import ApiScope, Delivery, Destination, DestinationState, utcnow
from .secretbox import SecretBox

LIQPAY_KEY = "sandbox_demo_private_key_0123456789"


class Receiver:
    """A local HTTP server with one behaviour per path; it also checks our signatures, as a
    real receiver should."""

    def __init__(self) -> None:
        self.secrets: dict[str, str] = {}
        self.seen: Counter[str] = Counter()
        self.verified = 0
        self.lock = threading.Lock()
        receiver = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:
                body = self.rfile.read(int(self.headers.get("content-length", 0)))
                path = self.path.rstrip("/")
                msg_id = self.headers.get("webhook-id", "")
                with receiver.lock:
                    receiver.seen[f"{path} {msg_id}"] += 1
                    tries = receiver.seen[f"{path} {msg_id}"]
                    secret = receiver.secrets.get(path)
                    if secret and self._signed(secret, msg_id, body):
                        receiver.verified += 1
                if path == "/erp" and tries <= 2:
                    self._answer(503, b'{"error": "overloaded"}', {"Retry-After": "1"})
                elif path == "/legacy":
                    self._answer(400, b'{"error": "unknown field data.source"}')
                elif path == "/old":
                    self._answer(410, b"")
                else:
                    self._answer(200, b'{"ok": true}')

            def _signed(self, secret: str, msg_id: str, body: bytes) -> bool:
                timestamp = int(self.headers.get("webhook-timestamp", "0"))
                expected = standard_signature(decode_whsec(secret), msg_id, timestamp, body)
                given = [
                    s.partition(",")[2] for s in self.headers.get("webhook-signature", "").split()
                ]
                return expected in given

            def _answer(
                self, status: int, body: bytes, headers: dict[str, str] | None = None
            ) -> None:
                self.send_response(status)
                for name, value in (headers or {}).items():
                    self.send_header(name, value)
                self.send_header("content-type", "application/json")
                self.send_header("content-length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, format: str, *args: Any) -> None:
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def __enter__(self) -> Receiver:
        self.thread.start()
        return self

    def __exit__(self, *_exc: object) -> None:
        self.server.shutdown()
        self.server.server_close()


class Gateway:
    """The gateway itself on a free local port: the demo talks to it over real HTTP."""

    def __init__(self, app: Any) -> None:
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
        self.url = f"http://127.0.0.1:{port}"
        self.server = uvicorn.Server(
            uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning")
        )
        self.thread = threading.Thread(target=self.server.run, daemon=True)

    def __enter__(self) -> Gateway:
        self.thread.start()
        deadline = time.monotonic() + 15
        while not self.server.started:
            if time.monotonic() > deadline or not self.thread.is_alive():
                raise RuntimeError("демо-сервер не запустився")
            time.sleep(0.05)
        return self

    def __exit__(self, *_exc: object) -> None:
        self.server.should_exit = True
        self.thread.join(timeout=10)


STATUS_NAMES = {"delivered": "доставлено", "pending": "чекають", "dead": "мертві листи"}


def _liqpay(payment: dict[str, Any], key: str = LIQPAY_KEY) -> tuple[bytes, dict[str, str]]:
    data = base64.b64encode(json.dumps(payment).encode()).decode()
    body = urlencode({"data": data, "signature": liqpay_signature(key, data)}).encode()
    return body, {"content-type": "application/x-www-form-urlencoded"}


def _standard(secret: str, event: dict[str, Any], age_s: int = 0) -> tuple[bytes, dict[str, str]]:
    body = json.dumps(event).encode()
    msg_id, timestamp = new_id("msg"), int(time.time()) - age_s
    signature = standard_signature(decode_whsec(secret), msg_id, timestamp, body)
    return body, {
        "content-type": "application/json",
        "webhook-id": msg_id,
        "webhook-timestamp": str(timestamp),
        "webhook-signature": f"v1,{signature}",
    }


def run_demo(folder: Path) -> None:
    settings = get_settings()
    engine = make_engine(settings.database_url)
    ensure_schema(engine)
    factory = make_session_factory(engine)
    box = SecretBox.from_settings(settings)
    mono_private = ec.generate_private_key(ec.SECP256R1())
    mono_public = base64.b64encode(
        mono_private.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
    ).decode()
    crm_secret = new_webhook_secret()
    now = utcnow()

    with Receiver() as receiver:
        with session_scope(factory, write=True) as session:
            create_source(
                session,
                box,
                slug="shop",
                scheme="liqpay",
                name="Магазин (LiqPay)",
                secret=LIQPAY_KEY,
                now=now,
            )
            create_source(
                session,
                box,
                slug="mono",
                scheme="monobank",
                name="Еквайринг monobank",
                secret=mono_public,
                now=now,
            )
            create_source(
                session,
                box,
                slug="crm-events",
                scheme="standard",
                name="Події CRM (Standard Webhooks)",
                secret=crm_secret,
                now=now,
            )
            _, statement_token = create_source(
                session,
                box,
                slug="bank-statement",
                scheme="mono_statement",
                name="Виписка monobank",
                now=now,
            )
            plan = [
                ("Облік оплат", "/crm", [], ["liqpay.*", "monobank.invoice.*"]),
                ("ERP", "/erp", ["shop"], ["liqpay.success"]),
                ("Старий сервіс", "/legacy", ["crm-events"], []),
                ("Закритий сервіс", "/old", ["crm-events"], ["order.*"]),
                ("Аналітика", "/analytics", [], []),
            ]
            for name, path, sources, types in plan:
                _, secret = create_destination(
                    session,
                    box,
                    settings,
                    name=name,
                    url=receiver.url + path,
                    sources=sources,
                    event_types=types,
                    now=now,
                )
                receiver.secrets[path] = secret
            admin_key = create_key(session, "демо", ApiScope.ADMIN, now)[1]

        gateway = Gateway(create_app(settings, factory, box=box))
        gateway.__enter__()
        client = httpx.Client(base_url=gateway.url, timeout=10)
        results: Counter[str] = Counter()

        def post(path: str, body: bytes, headers: dict[str, str]) -> None:
            response = client.post(path, content=body, headers=headers)
            if response.status_code == 200:
                results["дублі" if response.json()["duplicate"] else "прийнято"] += 1
            else:
                results[f"відхилено ({response.status_code})"] += 1

        paid = {
            "action": "pay",
            "status": "success",
            "payment_id": 1001,
            "order_id": "A-17",
            "amount": 1500,
            "currency": "UAH",
        }
        post("/in/shop", *_liqpay(paid))
        post("/in/shop", *_liqpay(paid))  # LiqPay sends the callback again
        post(
            "/in/shop",
            *_liqpay({**paid, "payment_id": 1002, "order_id": "A-18", "status": "failure"}),
        )
        post("/in/shop", *_liqpay(paid, key="sandbox_not_the_right_key_0000"))  # forged

        for status in ("processing", "success"):
            invoice = json.dumps(
                {
                    "invoiceId": "p2_9ZgpZVsl3",
                    "status": status,
                    "amount": 4200,
                    "ccy": 980,
                    "modifiedDate": f"2026-12-03T10:0{1 if status == 'success' else 0}:00Z",
                    "reference": "A-19",
                }
            ).encode()
            sign = base64.b64encode(mono_private.sign(invoice, ec.ECDSA(hashes.SHA256()))).decode()
            post("/in/mono", invoice, {"content-type": "application/json", "x-sign": sign})
        post("/in/mono", b'{"invoiceId": "x", "status": "success"}', {"x-sign": "MEUCIQ=="})

        post(
            "/in/crm-events",
            *_standard(crm_secret, {"type": "order.created", "data": {"order": "A-20"}}),
        )
        post(
            "/in/crm-events",
            *_standard(crm_secret, {"type": "order.paid", "data": {"order": "A-20"}}),
        )
        post(
            "/in/crm-events", *_standard(crm_secret, {"type": "order.paid"}, age_s=3600)
        )  # replayed

        check = client.get(f"/in/bank-statement/{statement_token}")
        item = {
            "type": "StatementItem",
            "data": {
                "account": "demo",
                "statementItem": {
                    "id": "ZuHWzqkKGVo=",
                    "time": int(time.time()),
                    "description": "Оплата A-21",
                    "amount": 250000,
                    "currencyCode": 980,
                },
            },
        }
        post(
            f"/in/bank-statement/{statement_token}",
            json.dumps(item).encode(),
            {"content-type": "application/json"},
        )
        post("/in/nobody", b"{}", {"content-type": "application/json"})

        client.close()
        gateway.__exit__()
        worker = Worker(factory, settings, box)
        asyncio.run(worker.drain(timeout_s=60))

        with session_scope(factory, write=True) as session:
            outcome = dict(
                session.execute(
                    select(Delivery.status, func.count()).group_by(Delivery.status)
                ).all()
            )
            for destination in session.scalars(select(Destination)):
                if destination.state == DestinationState.ACTIVE:
                    # The demo receiver stops with the demo: pause, so nothing piles up.
                    destination.state = DestinationState.PAUSED
    engine.dispose()

    folder.mkdir(parents=True, exist_ok=True)
    key_file = folder / "admin-key.txt"
    key_file.write_text(admin_key + "\n", encoding="utf-8")
    key_file.chmod(0o600)
    print(
        json.dumps(
            {
                "вхідні": dict(results),
                "перевірка URL monobank (GET)": check.status_code,
                "доставки": {STATUS_NAMES.get(k, k): v for k, v in outcome.items()},
                "підписів перевірив отримувач": receiver.verified,
            },
            ensure_ascii=False,
            indent=2,
        )
    )
