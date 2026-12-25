from __future__ import annotations

import argparse
import asyncio
import base64
import hashlib
import hmac
import json
import math
import os
import platform
import random
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlencode

import httpx
import uvicorn
from alembic import command
from alembic.config import Config
from pydantic_settings import BaseSettings, PydanticBaseSettingsSource
from sqlalchemy import func, inspect, select
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session, sessionmaker

from . import __version__
from .admin import create_destination, create_source
from .config import Settings
from .db import make_engine, make_session_factory, prepare_sqlite_folder, session_scope
from .ids import new_webhook_secret
from .inbound import decode_whsec, liqpay_signature, standard_signature
from .models import Attempt, Delivery, DeliveryStatus, Destination, Event, Source, utcnow
from .secretbox import SecretBox, generate_key

LIQPAY_KEY = "load_test_private_key_0123456789"

# name, receiver path, sources, event types, what the receiver does
DESTINATIONS = [
    ("CRM", "/crm", [], [], "відповідає одразу"),
    ("Облік", "/books", ["crm"], ["order.*"], "кожну 5-ту доставку спершу 500, 500-ту — 429"),
    ("Аналітика", "/analytics", ["shop"], [], "відповідає за 50–150 мс"),
    ("Старий сервіс", "/legacy", ["crm"], ["order.cancelled"], "лежить: завжди 500"),
]
WORKING = ("CRM", "Облік", "Аналітика")
# Event types of the Standard Webhooks source, with weights.
ORDER_TYPES = {"order.created": 40, "order.paid": 40, "order.updated": 19, "order.cancelled": 1}
PROCESS_SETTINGS = {
    "HOOKGATE_LOG_LEVEL": "WARNING",
    "HOOKGATE_ALLOW_PRIVATE_DESTINATIONS": "true",  # the receiver is on this machine
    "HOOKGATE_ALLOW_HTTP_DESTINATIONS": "true",
    "HOOKGATE_RETRY_SCHEDULE": "1,2,4",
    "HOOKGATE_CIRCUIT_BASE_S": "2",
    "HOOKGATE_CIRCUIT_MAX_S": "8",
}


def expected_destinations(slug: str, event_type: str) -> set[str]:
    """Where an event must go, written out independently of the routing code."""
    names = {"CRM"}
    if slug == "crm":
        names.add("Облік")
    if event_type == "order.cancelled":
        names.add("Старий сервіс")
    if slug == "shop":
        names.add("Аналітика")
    return names


class DefaultSettings(Settings):
    """Defaults only: a .env or HOOKGATE_* variables of this machine must not change what
    is measured."""

    @classmethod
    def settings_customise_sources(
        cls,
        settings_cls: type[BaseSettings],
        init_settings: PydanticBaseSettingsSource,
        env_settings: PydanticBaseSettingsSource,
        dotenv_settings: PydanticBaseSettingsSource,
        file_secret_settings: PydanticBaseSettingsSource,
    ) -> tuple[PydanticBaseSettingsSource, ...]:
        return (init_settings,)


# --- results -------------------------------------------------------------------------------


@dataclass
class Summary:
    requests: int
    per_second: float
    errors: int
    p50_ms: float
    p95_ms: float
    p99_ms: float
    max_ms: float


@dataclass
class Profile:
    name: str
    senders: int
    target_rate: float | None
    seconds: float
    total: Summary
    sent: dict[str, int]


@dataclass
class DestinationResult:
    name: str
    behaviour: str
    expected: int
    delivered: int
    dead: int
    pending: int
    attempts: int
    received: int
    bad_signatures: int
    repeated: int
    latency_ms: dict[str, list[float]]  # phase -> [p50, p95, p99]


@dataclass
class Report:
    version: str
    machine: str
    database: str
    workers: int
    concurrency: int
    profiles: list[Profile] = field(default_factory=list)
    destinations: list[DestinationResult] = field(default_factory=list)
    drain_s: float = 0.0
    delivered_per_s: float = 0.0
    integrity: dict[str, int] = field(default_factory=dict)
    verdicts: list[str] = field(default_factory=list)
    failed: bool = False


def percentile(sorted_values: list[float], q: float) -> float:
    """Nearest-rank percentile of sorted values; 0 for an empty list."""
    if not sorted_values:
        return 0.0
    rank = max(1, math.ceil(q / 100 * len(sorted_values)))
    return sorted_values[rank - 1]


def summarize(latencies_s: list[float], errors: int, seconds: float) -> Summary:
    values = sorted(value * 1000 for value in latencies_s)
    return Summary(
        requests=len(values),
        per_second=len(values) / seconds if seconds > 0 else 0.0,
        errors=errors,
        p50_ms=percentile(values, 50),
        p95_ms=percentile(values, 95),
        p99_ms=percentile(values, 99),
        max_ms=values[-1] if values else 0.0,
    )


# --- the receiver (a process of its own) --------------------------------------------------


class ReceiverApp:
    """A bare ASGI app: checks every signature, answers by path, measures delivery time."""

    def __init__(self, secrets: dict[str, str]) -> None:
        self.keys = {path: decode_whsec(secret) for path, secret in secrets.items()}
        self.received: Counter[str] = Counter()
        self.bad: Counter[str] = Counter()
        self.repeated: Counter[str] = Counter()
        self.ok: dict[str, set[str]] = defaultdict(set)
        self.latency: dict[str, list[float]] = defaultdict(list)

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] == "lifespan":
            while True:
                message = await receive()
                if message["type"] == "lifespan.startup":
                    await send({"type": "lifespan.startup.complete"})
                elif message["type"] == "lifespan.shutdown":
                    await send({"type": "lifespan.shutdown.complete"})
                    return
        if scope["type"] != "http":
            return
        path = scope["path"]
        if scope["method"] == "GET":
            await self._reply(send, 200, json.dumps(self.snapshot()).encode())
            return
        arrived = time.time()
        body = b""
        while True:
            message = await receive()
            body += message.get("body", b"")
            if not message.get("more_body"):
                break
        headers = {k.decode("latin-1"): v.decode("latin-1") for k, v in scope["headers"]}
        msg_id = headers.get("webhook-id", "")
        self.received[path] += 1
        if not self._signed(path, msg_id, headers, body):
            self.bad[path] += 1
            await self._reply(send, 401, b"")
            return
        attempt = int(headers.get("hookgate-attempt", "1"))
        digest = int(hashlib.sha256(msg_id.encode()).hexdigest()[:8], 16)
        status, extra = 200, []
        if path == "/books" and attempt == 1 and digest % 500 == 1:
            status, extra = 429, [(b"retry-after", b"1")]
        elif path == "/books" and attempt == 1 and digest % 5 == 0:
            status = 500
        elif path == "/analytics":
            await asyncio.sleep(0.05 + (digest % 100) / 1000)
        elif path == "/legacy":
            status = 500
        if status == 200:
            if msg_id in self.ok[path]:
                self.repeated[path] += 1
            else:
                self.ok[path].add(msg_id)
                data = json.loads(body)["data"]
                key = f"{path} {data.get('phase')}"
                self.latency[key].append((arrived - float(data["sent_at"])) * 1000)
        await self._reply(send, status, b'{"ok":true}' if status == 200 else b"{}", extra)

    def _signed(self, path: str, msg_id: str, headers: dict[str, str], body: bytes) -> bool:
        key = self.keys.get(path)
        try:
            timestamp = int(headers.get("webhook-timestamp", ""))
        except ValueError:
            return False
        if key is None:
            return False
        expected = standard_signature(key, msg_id, timestamp, body)
        given = [part.partition(",")[2] for part in headers.get("webhook-signature", "").split()]
        return any(hmac.compare_digest(signature, expected) for signature in given)

    @staticmethod
    async def _reply(
        send: Any, status: int, body: bytes, extra: list[tuple[bytes, bytes]] | None = None
    ) -> None:
        headers = [(b"content-type", b"application/json"), *(extra or [])]
        await send({"type": "http.response.start", "status": status, "headers": headers})
        await send({"type": "http.response.body", "body": body})

    def snapshot(self) -> dict[str, Any]:
        return {
            "received": self.received,
            "bad": self.bad,
            "repeated": self.repeated,
            "ok": {path: len(ids) for path, ids in self.ok.items()},
            "latency": self.latency,
        }


def serve_receiver(port: int, secrets_file: Path) -> None:
    secrets = json.loads(secrets_file.read_text(encoding="utf-8"))
    uvicorn.run(
        ReceiverApp(secrets), host="127.0.0.1", port=port, log_level="warning", access_log=False
    )


# --- processes ------------------------------------------------------------------------------


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _log_tail(path: Path, lines: int = 20) -> str:
    try:
        return "\n".join(path.read_text(errors="replace").splitlines()[-lines:])
    except OSError:
        return ""


class Processes:
    """The gateway's processes and the receiver: started together, stopped together, and
    any of them dying ends the test with its log."""

    def __init__(self, workdir: Path, env: dict[str, str]) -> None:
        self.workdir = workdir
        self.env = env
        self.running: dict[str, subprocess.Popen[bytes]] = {}

    def start(self, name: str, *args: str) -> None:
        log_path = self.workdir / f"{name}.log"
        with log_path.open("wb") as log:
            self.running[name] = subprocess.Popen(  # noqa: S603 - our interpreter, fixed args
                [sys.executable, *args],
                env=self.env,
                cwd=self.workdir,  # no .env of the project is read
                stdout=log,
                stderr=subprocess.STDOUT,
            )

    def check(self) -> None:
        for name, process in self.running.items():
            if process.poll() is not None:
                raise RuntimeError(
                    f"процес «{name}» завершився (код {process.returncode}):\n"
                    + _log_tail(self.workdir / f"{name}.log")
                )

    def wait_http(self, name: str, url: str, timeout_s: float = 60) -> None:
        deadline = time.monotonic() + timeout_s
        while True:
            self.check()
            try:
                if httpx.get(url, timeout=2, trust_env=False).status_code == 200:
                    return
            except httpx.HTTPError:
                pass
            if time.monotonic() > deadline:
                raise RuntimeError(f"«{name}» не відповів за {timeout_s:.0f} с")
            time.sleep(0.2)

    def stop(self) -> None:
        for process in self.running.values():
            if process.poll() is None:
                process.terminate()
        for process in self.running.values():
            try:
                process.wait(timeout=20)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()


# --- traffic --------------------------------------------------------------------------------


@dataclass
class Tally:
    """What was sent and what the gateway answered."""

    latencies: dict[str, list[float]] = field(default_factory=lambda: defaultdict(list))
    errors: Counter[str] = field(default_factory=Counter)
    sent: dict[str, Counter[str]] = field(default_factory=lambda: defaultdict(Counter))
    accepted: Counter[tuple[str, str]] = field(default_factory=Counter)
    anomalies: Counter[str] = field(default_factory=Counter)
    error_examples: list[str] = field(default_factory=list)


class Traffic:
    """Builds requests the way the providers sign them, and re-sends some as duplicates."""

    def __init__(self, crm_secret: str, seed: int) -> None:
        self.crm_key = decode_whsec(crm_secret)
        self.rng = random.Random(seed)  # noqa: S311 - simulated traffic, not secrets
        self.counter = 0
        self.recent: list[tuple[str, bytes, dict[str, str]]] = []  # accepted, for re-sending

    def next(self, phase: str) -> tuple[str, str, str, bytes, dict[str, str]]:
        """(kind, slug, event type, body, headers); kind is new, duplicate or forged."""
        roll = self.rng.random()
        if roll < 0.1 and self.recent:
            path, body, headers = self.rng.choice(self.recent)
            return "duplicate", path, "", body, headers
        self.counter += 1
        sent_at = time.time()
        if roll < 0.11:
            body = json.dumps({"type": "order.paid", "sent_at": sent_at}).encode()
            headers = self._standard(f"msg_forged_{self.counter}", body)
            headers["webhook-signature"] = "v1," + base64.b64encode(b"x" * 32).decode()
            return "forged", "crm", "order.paid", body, headers
        if self.rng.random() < 0.7:
            event_type = self.rng.choices(list(ORDER_TYPES), list(ORDER_TYPES.values()))[0]
            event = {
                "type": event_type,
                "sent_at": sent_at,
                "phase": phase,
                "data": {"order": f"L-{self.counter}", "amount": self.rng.randint(100, 99999)},
            }
            body = json.dumps(event).encode()
            return "new", "crm", event_type, body, self._standard(f"msg_{self.counter}", body)
        payment = {
            "action": "pay",
            "status": "success",
            "payment_id": 10_000_000 + self.counter,
            "order_id": f"S-{self.counter}",
            "amount": self.rng.randint(100, 99999),
            "currency": "UAH",
            "sent_at": sent_at,
            "phase": phase,
        }
        data = base64.b64encode(json.dumps(payment).encode()).decode()
        body = urlencode({"data": data, "signature": liqpay_signature(LIQPAY_KEY, data)}).encode()
        headers = {"content-type": "application/x-www-form-urlencoded"}
        return "new", "shop", "liqpay.success", body, headers

    def _standard(self, msg_id: str, body: bytes) -> dict[str, str]:
        timestamp = int(time.time())
        signature = standard_signature(self.crm_key, msg_id, timestamp, body)
        return {
            "content-type": "application/json",
            "webhook-id": msg_id,
            "webhook-timestamp": str(timestamp),
            "webhook-signature": f"v1,{signature}",
        }

    def remember(self, slug: str, body: bytes, headers: dict[str, str]) -> None:
        self.recent.append((slug, body, headers))
        if len(self.recent) > 2000:  # stay well inside the timestamp tolerance
            del self.recent[:1000]


async def _send_one(client: Any, traffic: Traffic, phase: str, tally: Tally) -> None:
    kind, slug, event_type, body, headers = traffic.next(phase)
    tally.sent[phase][kind] += 1
    started = time.perf_counter()
    try:
        response = await client.post(f"/in/{slug}", content=body, headers=headers)
    except httpx.HTTPError as exc:
        tally.latencies[phase].append(time.perf_counter() - started)
        tally.errors[phase] += 1
        if len(tally.error_examples) < 5:
            tally.error_examples.append(f"{type(exc).__name__}: {exc}")
        return
    tally.latencies[phase].append(time.perf_counter() - started)
    expected = 401 if kind == "forged" else 200
    if response.status_code != expected:
        tally.errors[phase] += 1
        if kind == "forged" and response.status_code == 200:
            tally.anomalies["підробку прийнято"] += 1
        if len(tally.error_examples) < 5:
            tally.error_examples.append(f"{kind}: HTTP {response.status_code} {response.text}")
        return
    if kind == "forged":
        return
    duplicate = response.json().get("duplicate")
    if kind == "new" and duplicate:
        tally.anomalies["нову подію визнано дублем"] += 1
    elif kind == "new":
        tally.accepted[(slug, event_type)] += 1
        traffic.remember(slug, body, headers)
    elif not duplicate:
        tally.anomalies["повтор збережено як нову подію"] += 1


async def _profile(
    base_url: str,
    traffic: Traffic,
    tally: Tally,
    phase: str,
    senders: int,
    duration_s: float,
    rate: float | None,
) -> float:
    """Senders at an even pace (``rate`` per second in all), or back to back."""
    limits = httpx.Limits(max_connections=senders, max_keepalive_connections=senders)
    async with httpx.AsyncClient(
        base_url=base_url, timeout=30, limits=limits, trust_env=False
    ) as client:
        started = time.perf_counter()
        deadline = started + duration_s
        interval = senders / rate if rate else 0.0

        async def sender(index: int) -> None:
            next_at = started + index * interval / senders
            while next_at < deadline:
                delay = next_at - time.perf_counter()
                if delay > 0:
                    await asyncio.sleep(delay)
                await _send_one(client, traffic, phase, tally)
                next_at = next_at + interval if interval else time.perf_counter()

        await asyncio.gather(*(sender(index) for index in range(senders)))
        return time.perf_counter() - started


# --- database ------------------------------------------------------------------------------


def _project_file(name: str) -> Path:
    for folder in (Path.cwd(), Path(__file__).resolve().parents[2]):
        if (folder / name).is_file():
            return folder / name
    raise SystemExit(f"помилка: не знайдено {name}; запускайте з теки проєкту (make load)")


def refuse_non_empty(engine: Engine) -> None:
    """The test writes tens of thousands of rows: only into a database with no data."""
    inspector = inspect(engine)
    with Session(engine) as session:
        for model in (Source, Event):
            table = model.__tablename__
            if inspector.has_table(table) and session.scalar(
                select(func.count()).select_from(model)
            ):
                raise SystemExit(
                    f"помилка: у базі вже є дані (таблиця {table}). Навантажувальний тест "
                    "пише десятки тисяч рядків, тому працює лише з порожньою базою."
                )


def migrate(database_url: str) -> None:
    config = Config(str(_project_file("alembic.ini")))
    config.set_main_option("sqlalchemy.url", database_url.replace("%", "%%"))
    config.attributes["configure_logger"] = False
    command.upgrade(config, "head")


def configure(factory: sessionmaker[Session], box: SecretBox, receiver_url: str) -> dict[str, Any]:
    """Sources and destinations; returns the secrets the senders and the receiver need."""
    settings = DefaultSettings(allow_private_destinations=True, allow_http_destinations=True)
    crm_secret = new_webhook_secret()
    receiver_secrets: dict[str, str] = {}
    now = utcnow()
    with session_scope(factory, write=True) as session:
        create_source(session, box, slug="crm", scheme="standard", secret=crm_secret, now=now)
        create_source(session, box, slug="shop", scheme="liqpay", secret=LIQPAY_KEY, now=now)
        for name, path, sources, types, _ in DESTINATIONS:
            _, secret = create_destination(
                session,
                box,
                settings,
                name=name,
                url=receiver_url + path,
                sources=sources,
                event_types=types,
                now=now,
            )
            receiver_secrets[path] = secret
    return {"crm": crm_secret, "receiver": receiver_secrets}


def pending_to_working(factory: sessionmaker[Session]) -> int:
    with factory() as session:
        return (
            session.scalar(
                select(func.count())
                .select_from(Delivery)
                .join(Destination, Destination.id == Delivery.destination_id)
                .where(
                    Delivery.status == DeliveryStatus.PENDING,
                    Destination.name.in_(WORKING),
                )
            )
            or 0
        )


def drain(factory: sessionmaker[Session], processes: Processes, timeout_s: float) -> float:
    """Seconds until nothing is left for the working receivers; inf when the time ran out."""
    started = time.perf_counter()
    last_report = started
    while True:
        processes.check()
        left = pending_to_working(factory)
        if not left:
            return time.perf_counter() - started
        now = time.perf_counter()
        if now - started > timeout_s:
            return math.inf
        if now - last_report >= 5:
            print(f"  ще в черзі: {left}", flush=True)
            last_report = now
        time.sleep(0.25)


def database_counts(factory: sessionmaker[Session]) -> dict[str, Any]:
    with factory() as session:
        per_status = session.execute(
            select(Destination.name, Delivery.status, func.count())
            .join(Destination, Destination.id == Delivery.destination_id)
            .group_by(Destination.name, Delivery.status)
        ).all()
        attempts = session.execute(
            select(Destination.name, func.count())
            .select_from(Attempt)
            .join(Delivery, Delivery.id == Attempt.delivery_id)
            .join(Destination, Destination.id == Delivery.destination_id)
            .group_by(Destination.name)
        ).all()
        events = session.execute(
            select(Source.slug, Event.event_type, func.count())
            .join(Source, Source.id == Event.source_id)
            .group_by(Source.slug, Event.event_type)
        ).all()
    statuses: dict[str, Counter[str]] = defaultdict(Counter)
    for name, status, count in per_status:
        statuses[name][status] = count
    return {
        "statuses": statuses,
        "attempts": dict(attempts),
        "events": {(slug, event_type): count for slug, event_type, count in events},
    }


# --- the run --------------------------------------------------------------------------------


def run(args: argparse.Namespace, database_url: str, workdir: Path) -> Report:
    engine = make_engine(database_url)
    try:
        prepare_sqlite_folder(engine)
        refuse_non_empty(engine)
        migrate(database_url)
        factory = make_session_factory(engine)
        secret_key = generate_key()
        box = SecretBox([secret_key])
        receiver_port, gateway_port = _free_port(), _free_port()
        receiver_url = f"http://127.0.0.1:{receiver_port}"
        gateway_url = f"http://127.0.0.1:{gateway_port}"
        secrets = configure(factory, box, receiver_url)
        secrets_file = workdir / "receiver-secrets.json"
        secrets_file.write_text(json.dumps(secrets["receiver"]), encoding="utf-8")
        secrets_file.chmod(0o600)

        env = {k: v for k, v in os.environ.items() if not k.startswith("HOOKGATE_")}
        env |= PROCESS_SETTINGS | {
            "HOOKGATE_DATABASE_URL": database_url,
            "HOOKGATE_SECRET_KEY": secret_key,
            "HOOKGATE_PUBLIC_BASE_URL": gateway_url,
        }
        processes = Processes(workdir, env)
        report = Report(
            version=__version__,
            machine=f"{platform.system()} {platform.machine()}, {os.cpu_count()} CPU, "
            f"Python {platform.python_version()}",
            database="SQLite (тимчасовий файл)"
            if engine.url.get_backend_name() == "sqlite"
            else f"PostgreSQL ({engine.url.host}:{engine.url.port}/{engine.url.database})",
            workers=args.workers,
            concurrency=args.concurrency,
        )
        try:
            cli = ["-m", "hookgate.cli"]
            processes.start(
                "receiver", "-m", "hookgate.loadtest", "--serve-receiver", str(receiver_port),
                "--secrets-file", str(secrets_file),
            )  # fmt: skip
            processes.start("web", *cli, "serve", "--port", str(gateway_port))
            for n in range(args.workers):
                processes.start(f"worker-{n + 1}", *cli, "worker",
                                "--concurrency", str(args.concurrency))  # fmt: skip
            processes.wait_http("receiver", receiver_url + "/stats")
            processes.wait_http("web", gateway_url + "/health")
            time.sleep(1)
            processes.check()

            traffic, tally = Traffic(secrets["crm"], args.seed), Tally()
            load_started = time.perf_counter()
            steady_name = f"рівний потік ({args.rate:g}/с)"
            print(f"{steady_name}: {args.duration:g} с…", flush=True)
            steady_s = asyncio.run(
                _profile(gateway_url, traffic, tally, "steady", args.senders, args.duration,
                         args.rate)
            )  # fmt: skip
            processes.check()
            burst_name = f"сплеск ({args.burst_senders} паралельно, без пауз)"
            print(f"{burst_name}: {args.burst_duration:g} с…", flush=True)
            burst_s = asyncio.run(
                _profile(gateway_url, traffic, tally, "burst", args.burst_senders,
                         args.burst_duration, None)
            )  # fmt: skip
            load_ended = time.perf_counter()
            print("Доставка решти черги…", flush=True)
            report.drain_s = drain(factory, processes, args.drain_timeout)
            delivered_until = time.perf_counter()
            stats = httpx.get(receiver_url + "/stats", timeout=30, trust_env=False).json()
        finally:
            processes.stop()

        for name, phase, seconds, rate, senders in (
            (steady_name, "steady", steady_s, args.rate, args.senders),
            (burst_name, "burst", burst_s, None, args.burst_senders),
        ):
            total = summarize(tally.latencies[phase], tally.errors[phase], seconds)
            report.profiles.append(
                Profile(name, senders, rate, seconds, total, dict(tally.sent[phase]))
            )
        counts = database_counts(factory)
        expected: Counter[str] = Counter()
        for (slug, event_type), count in tally.accepted.items():
            for name in expected_destinations(slug, event_type):
                expected[name] += count
        for name, path, _, _, behaviour in DESTINATIONS:
            statuses = counts["statuses"][name]
            latency = {}
            for phase in ("steady", "burst"):
                values = sorted(stats["latency"].get(f"{path} {phase}", []))
                if values:
                    latency[phase] = [percentile(values, q) for q in (50, 95, 99)]
            report.destinations.append(
                DestinationResult(
                    name=name,
                    behaviour=behaviour,
                    expected=expected[name],
                    delivered=statuses[DeliveryStatus.DELIVERED],
                    dead=statuses[DeliveryStatus.DEAD],
                    pending=statuses[DeliveryStatus.PENDING],
                    attempts=counts["attempts"].get(name, 0),
                    received=stats["received"].get(path, 0),
                    bad_signatures=stats["bad"].get(path, 0),
                    repeated=stats["repeated"].get(path, 0),
                    latency_ms=latency,
                )
            )
        delivered = sum(d.delivered for d in report.destinations)
        if math.isfinite(report.drain_s):
            report.delivered_per_s = delivered / max(delivered_until - load_started, 1e-9)
        stored = counts["events"]
        report.integrity = {
            "accepted": sum(tally.accepted.values()),
            "stored": sum(stored.values()),
            "mismatched_types": sum(
                1
                for key in set(stored) | set(tally.accepted)
                if stored.get(key, 0) != tally.accepted.get(key, 0)
            ),
            "sent_duplicates": sum(s.get("duplicate", 0) for s in tally.sent.values()),
            "sent_forged": sum(s.get("forged", 0) for s in tally.sent.values()),
            **{f"anomaly: {k}": v for k, v in tally.anomalies.items()},
        }
        _verdicts(report, args, load_ended)
        if tally.error_examples:
            report.verdicts.append("Приклади помилок: " + "; ".join(tally.error_examples))
        return report
    finally:
        engine.dispose()


def _verdicts(report: Report, args: argparse.Namespace, load_ended: float) -> None:
    def verdict(good: bool, text: str, warning: str = "УВАГА") -> None:
        report.failed |= not good
        report.verdicts.append(f"{'OK' if good else warning}: {text}")

    steady, burst = report.profiles
    verdict(
        steady.total.errors == 0 and steady.total.p95_ms <= args.p95_ms,
        f"прийом у рівному потоці — p95 {steady.total.p95_ms:.0f} мс (межа {args.p95_ms:g}), "
        f"помилок {steady.total.errors}; темп {steady.total.per_second:.0f}/с "
        f"із заданих {args.rate:g}/с",
    )
    verdict(
        burst.total.errors == 0,
        f"сплеск — {burst.total.per_second:.0f} запитів/с, помилок {burst.total.errors}",
    )
    integrity = report.integrity
    anomalies = sum(v for k, v in integrity.items() if k.startswith("anomaly"))
    fanout = [d for d in report.destinations if d.delivered + d.dead + d.pending != d.expected]
    verdict(
        integrity["stored"] == integrity["accepted"]
        and not integrity["mismatched_types"]
        and not anomalies
        and not fanout,
        f"жодна подія не загубилася й не задвоїлася: прийнято {integrity['accepted']}, у базі "
        f"{integrity['stored']}; повтори ({integrity['sent_duplicates']}) розпізнано, підробки "
        f"({integrity['sent_forged']}) відхилено; доставки за фільтрами — як очікувано",
        "ПОМИЛКА",
    )
    working = [d for d in report.destinations if d.name in WORKING]
    not_done = sum(d.expected - d.delivered for d in working)
    if math.isfinite(report.drain_s):
        verdict(
            not_done == 0,
            f"усі доставки працюючим отримувачам виконано; черга розібрана за "
            f"{report.drain_s:.1f} с після кінця навантаження",
            "ПОМИЛКА",
        )
    else:
        verdict(False, f"за {args.drain_timeout:g} с не доставлено {not_done}", "ПОМИЛКА")
    bad = sum(d.bad_signatures for d in report.destinations)
    verdict(bad == 0, f"отримувач перевірив підписи всіх доставок: невірних {bad}", "ПОМИЛКА")
    repeated = sum(d.repeated for d in report.destinations)
    verdict(
        repeated == 0,
        f"повторних доставок уже отриманого: {repeated} (гарантія — щонайменше один раз; "
        "повтори можливі лише після збою воркера)",
    )
    crm = next(d for d in report.destinations if d.name == "CRM")
    p95 = crm.latency_ms.get("steady", [0.0, 0.0, 0.0])[1]
    verdict(
        p95 <= args.e2e_ms,
        f"збій «Старого сервісу» не затримав інших: у рівному потоці p95 від надсилання "
        f"вебхука до отримання в CRM — {p95:.0f} мс (межа {args.e2e_ms:g})",
    )
    del load_ended


# --- report ---------------------------------------------------------------------------------


def _n(value: float) -> str:
    return f"{value:,.0f}".replace(",", " ")


def render(report: Report) -> str:
    lines = [
        f"hookgate {report.version}: навантажувальний тест",
        f"Машина: {report.machine}; база: {report.database}",
        f"Процеси: прийом — 1 (hookgate serve), доставка — {report.workers} × hookgate worker "
        f"по {report.concurrency} одночасних запитів; повтори через 1, 2, 4 с",
        "",
        "Прийом вебхуків                          запитів  за секунду  p50, мс  p95, мс  "
        "p99, мс  помилки",
    ]
    for profile in report.profiles:
        s = profile.total
        lines.append(
            f"  {profile.name:<38} {s.requests:>7} {s.per_second:>11.0f} {s.p50_ms:>8.0f} "
            f"{s.p95_ms:>8.0f} {s.p99_ms:>8.0f} {s.errors:>8}"
        )
        sent = profile.sent
        lines.append(
            f"    нових {sent.get('new', 0)}, повторів {sent.get('duplicate', 0)}, "
            f"підробних {sent.get('forged', 0)}"
        )
    lines += [
        "",
        "Доставка             очікувано  доставлено  мертві  чекають   спроб   "
        "від надсилання до отримання, мс",
        f"{'':>79}рівний потік p50/p95   сплеск p50/p95",
    ]
    for d in report.destinations:
        steady = d.latency_ms.get("steady")
        burst = d.latency_ms.get("burst")
        steady_text = f"{steady[0]:.0f} / {steady[1]:.0f}" if steady else "—"
        burst_text = f"{burst[0]:.0f} / {burst[1]:.0f}" if burst else "—"
        lines.append(
            f"  {d.name:<18} {d.expected:>9} {d.delivered:>11} {d.dead:>7} {d.pending:>8} "
            f"{d.attempts:>7}   {steady_text:>20}   {burst_text:>15}"
        )
        lines.append(f"    отримувач {d.behaviour}")
    if report.delivered_per_s:
        delivered = sum(d.delivered for d in report.destinations)
        lines += [
            "",
            f"Доставлено {delivered} запитів, у середньому {report.delivered_per_s:.0f}/с від "
            "початку навантаження до розбору черги.",
        ]
    lines += ["", *report.verdicts]
    return "\n".join(lines)


# --- entry point ----------------------------------------------------------------------------


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m hookgate.loadtest",
        description="Навантажувальний тест шлюзу: справжні процеси, власна база, свій отримувач.",
    )
    parser.add_argument("--rate", type=float, default=100, help="вебхуків за секунду (100)")
    parser.add_argument("--duration", type=float, default=30, help="рівний потік, с (30)")
    parser.add_argument("--senders", type=int, default=20, help="з'єднань у рівному потоці (20)")
    parser.add_argument("--burst-senders", type=int, default=50, help="паралельних (50)")
    parser.add_argument("--burst-duration", type=float, default=10, help="сплеск, с (10)")
    parser.add_argument("--workers", type=int, default=2, help="процесів доставки (2)")
    parser.add_argument("--concurrency", type=int, default=32, help="запитів на процес (32)")
    parser.add_argument("--drain-timeout", type=float, default=180, help="очікування черги, с")
    parser.add_argument("--p95-ms", type=float, default=250, help="межа p95 прийому, мс (250)")
    parser.add_argument("--e2e-ms", type=float, default=3000, help="межа p95 доставки, мс")
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--database-url", help="порожня база PostgreSQL замість SQLite")
    parser.add_argument("--json", type=Path, help="зберегти результат у JSON")
    parser.add_argument("--keep", action="store_true", help="не видаляти тимчасову теку")
    parser.add_argument(
        "--quick", action="store_true", help="швидка перевірка: 50/с 10 с, сплеск 5 с"
    )
    parser.add_argument("--serve-receiver", type=int, help=argparse.SUPPRESS)
    parser.add_argument("--secrets-file", type=Path, help=argparse.SUPPRESS)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    if args.serve_receiver:
        serve_receiver(args.serve_receiver, args.secrets_file)
        return 0
    if args.quick:
        args.rate, args.duration = min(args.rate, 50), min(args.duration, 10)
        args.burst_senders = min(args.burst_senders, 20)
        args.burst_duration = min(args.burst_duration, 5)
        args.drain_timeout = min(args.drain_timeout, 90)
    if args.rate <= 0 or args.senders < 1 or args.burst_senders < 1 or args.workers < 1:
        print("помилка: --rate, --senders, --burst-senders і --workers — додатні", file=sys.stderr)
        return 2
    workdir = Path(tempfile.mkdtemp(prefix="hookgate-load-"))
    database_url = args.database_url or f"sqlite:///{workdir / 'load.db'}"
    try:
        report = run(args, database_url, workdir)
    except RuntimeError as exc:
        print(f"помилка: {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("\nПерервано (Ctrl+C): процеси тесту зупинено.", file=sys.stderr)
        return 130
    finally:
        if not args.keep:
            shutil.rmtree(workdir, ignore_errors=True)
    print()
    print(render(report))
    if args.keep:
        print(f"\nТимчасова тека: {workdir} (база load.db, журнали процесів *.log)")
    if args.json:
        args.json.write_text(json.dumps(asdict(report), ensure_ascii=False, indent=2))
    if args.database_url:
        print("\nДані тесту лишилися в базі --database-url; видаліть її, коли вона не потрібна.")
    return 1 if report.failed else 0


if __name__ == "__main__":
    sys.exit(main())
