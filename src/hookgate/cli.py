from __future__ import annotations

import asyncio
import base64
import contextlib
import hashlib
import hmac
import json
import logging
import os
import re
import signal
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated, Any
from urllib.parse import urlencode

import httpx
import typer
from prometheus_client import start_http_server
from pydantic import ValidationError
from pydantic_settings import SettingsError
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from . import __version__
from .admin import (
    Conflict,
    create_destination,
    create_source,
    inbound_path,
    update_destination,
    update_source,
)
from .auth import create_key as make_key
from .config import Settings, get_settings
from .db import (
    DatabaseNotReady,
    ensure_schema,
    explain,
    make_engine,
    make_session_factory,
    prepare_sqlite_folder,
    session_scope,
)
from .delivery import Worker
from .ids import new_id
from .inbound import decode_whsec, liqpay_signature, standard_signature
from .ingest import fetch_monobank_key
from .metrics import REGISTRY
from .models import (
    TOKEN_SCHEMES,
    ApiKey,
    ApiScope,
    Base,
    Destination,
    Event,
    Scheme,
    Source,
    utcnow,
)
from .retention import purge as purge_events
from .routing import replay_event, retry_dead
from .secretbox import SecretBox, generate_key
from .stats import summary

log = logging.getLogger(__name__)
app = typer.Typer(
    help="hookgate: шлюз вебхуків — перевірка підписів, прийом без дублів, доставка з повторами.",
    no_args_is_help=True,
    add_completion=False,
    pretty_exceptions_show_locals=False,  # locals can hold secrets
)


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        data: dict[str, Any] = {
            "ts": datetime.fromtimestamp(record.created, UTC).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "msg": record.getMessage(),
        }
        if record.exc_info:
            data["exc"] = self.formatException(record.exc_info)
        return json.dumps(data, ensure_ascii=False)


def _settings() -> Settings:
    settings = get_settings()
    handler = logging.StreamHandler()
    if settings.log_format == "json":
        handler.setFormatter(JsonFormatter())
    else:
        handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s"))
    logging.basicConfig(level=settings.log_level, handlers=[handler], force=True)
    # A line per outgoing request is noise in commands; failures are reported anyway.
    logging.getLogger("httpx").setLevel(max(logging.WARNING, logging.getLogger().level))
    return settings


@contextmanager
def _database(settings: Settings) -> Iterator[sessionmaker[Session]]:
    """The command's database: schema checked up front, connections closed at the end."""
    engine = make_engine(settings.database_url)
    try:
        try:
            ensure_schema(engine)
        except DatabaseNotReady as exc:
            typer.echo(explain(exc), err=True)
            raise typer.Exit(1) from exc
        yield make_session_factory(engine)
    finally:
        engine.dispose()


def _box(settings: Settings) -> SecretBox:
    return SecretBox.from_settings(settings)


def _echo_json(data: Any) -> None:
    typer.echo(json.dumps(data, ensure_ascii=False, indent=2, default=str))


# --- setup ----------------------------------------------------------------------------------


@app.command("init-db")
def init_db() -> None:
    """Створити таблиці для розробки (у продакшені — alembic upgrade head)."""
    settings = _settings()
    engine = make_engine(settings.database_url)
    prepare_sqlite_folder(engine)
    Base.metadata.create_all(engine)
    engine.dispose()
    typer.echo("таблиці створено")


@app.command("gen-secret-key")
def gen_secret_key() -> None:
    """Новий ключ шифрування для HOOKGATE_SECRET_KEY."""
    typer.echo(generate_key())


@app.command("rotate-secrets")
def rotate_secrets() -> None:
    """Перешифрувати всі секрети першим ключем з HOOKGATE_SECRET_KEY (після заміни ключа)."""
    settings = _settings()
    box = _box(settings)
    count = 0
    with _database(settings) as factory, session_scope(factory, write=True) as session:
        for source in session.scalars(select(Source)):
            source.secret_enc = box.rotate(source.secret_enc)
            if source.token_enc:
                source.token_enc = box.rotate(source.token_enc)
            count += 1
        for destination in session.scalars(select(Destination)):
            destination.secret_enc = box.rotate(destination.secret_enc)
            if destination.previous_secret_enc:
                destination.previous_secret_enc = box.rotate(destination.previous_secret_enc)
            count += 1
    typer.echo(f"перешифровано записів: {count}; старий ключ можна прибрати з HOOKGATE_SECRET_KEY")


# --- API keys -------------------------------------------------------------------------------


@app.command("create-key")
def create_key(
    name: Annotated[str, typer.Option(help="Для кого ключ, наприклад «oncall» або «grafana»")],
    scope: Annotated[str, typer.Option(help="admin (усе) або read (лише читання)")] = "admin",
) -> None:
    """Новий ключ API і входу в панель. Показується один раз."""
    if scope not in ("admin", "read"):
        raise typer.BadParameter("scope — admin або read")
    settings = _settings()
    with _database(settings) as factory, session_scope(factory, write=True) as session:
        row, plain = make_key(session, name, ApiScope(scope), utcnow())
        typer.echo(f"ключ {row.prefix}… ({scope}) для {name}:\n{plain}")


@app.command("list-keys")
def list_keys() -> None:
    """Ключі API: префікс, призначення, останнє використання."""
    settings = _settings()
    with _database(settings) as factory, factory() as session:
        for key in session.scalars(select(ApiKey).order_by(ApiKey.id)):
            state = f"відкликано {key.revoked_at:%Y-%m-%d}" if key.revoked_at else "діє"
            used = f"{key.last_used_at:%Y-%m-%d %H:%M}" if key.last_used_at else "—"
            typer.echo(f"{key.id}\t{key.prefix}…\t{key.scope}\t{key.name}\t{state}\t{used}")


@app.command("revoke-key")
def revoke_key(key_id: Annotated[int, typer.Argument(help="Номер з list-keys")]) -> None:
    """Відкликати ключ: API і сесії панелі з ним перестають працювати одразу."""
    settings = _settings()
    with _database(settings) as factory, session_scope(factory, write=True) as session:
        key = session.get(ApiKey, key_id)
        if key is None:
            raise typer.BadParameter(f"немає ключа {key_id}")
        key.revoked_at = utcnow()
    typer.echo("відкликано")


# --- sources and destinations ----------------------------------------------------------------


@app.command("add-source")
def add_source(
    slug: Annotated[str, typer.Argument(help="Частина адреси: /in/<slug>")],
    scheme: Annotated[
        str, typer.Option(help="standard, hmac_sha256, liqpay, monobank, mono_statement, token")
    ],
    name: Annotated[str | None, typer.Option(help="Назва для людей")] = None,
    secret: Annotated[
        str | None, typer.Option(help="Секрет або ключ провайдера (краще --secret-file)")
    ] = None,
    secret_file: Annotated[Path | None, typer.Option(help="Файл із секретом або ключем")] = None,
    header: Annotated[str | None, typer.Option(help="hmac_sha256: заголовок підпису")] = None,
    id_pointer: Annotated[str | None, typer.Option(help="JSON-вказівник на id події")] = None,
    type_pointer: Annotated[str | None, typer.Option(help="JSON-вказівник на тип")] = None,
    id_header: Annotated[str | None, typer.Option(help="hmac_sha256: заголовок з id події")] = None,
    type_header: Annotated[
        str | None, typer.Option(help="hmac_sha256: заголовок з типом події")
    ] = None,
    monobank_token: Annotated[
        str | None, typer.Option(help="monobank: X-Token (краще --monobank-token-file)")
    ] = None,
    monobank_token_file: Annotated[
        Path | None, typer.Option(help="monobank: файл із X-Token еквайрингу")
    ] = None,
) -> None:
    """Нове джерело вебхуків. Для monobank досить токена: ключ підпису шлюз візьме сам."""
    settings = _settings()
    value = secret_file.read_text(encoding="utf-8").strip() if secret_file else secret
    token = (
        monobank_token_file.read_text(encoding="utf-8").strip()
        if monobank_token_file
        else monobank_token
    )
    if scheme == Scheme.MONOBANK and value is None and token:
        value = fetch_monobank_key(settings.monobank_api_url, token)
    options = {
        key: val
        for key, val in (
            ("header", header),
            ("id_pointer", id_pointer),
            ("type_pointer", type_pointer),
            ("id_header", id_header),
            ("type_header", type_header),
        )
        if val
    }
    with _database(settings) as factory, session_scope(factory, write=True) as session:
        try:
            source, plain = create_source(
                session,
                _box(settings),
                slug=slug,
                scheme=scheme,
                name=name,
                secret=value,
                options=options,
                monobank_token=token,
                now=utcnow(),
            )
        except Conflict as exc:
            raise typer.BadParameter(str(exc)) from None
        url = settings.public_base_url + inbound_path(source, plain)
    typer.echo(f"джерело {slug} ({scheme}); адреса для провайдера:\n{url}")
    if Scheme(scheme) in TOKEN_SCHEMES:
        typer.echo("У адресі секретний токен: збережіть її, вдруге вона не показується.")


@app.command("update-source")
def update_source_command(
    slug: Annotated[str, typer.Argument(help="Джерело")],
    name: Annotated[str | None, typer.Option(help="Нова назва")] = None,
    enabled: Annotated[
        bool | None, typer.Option("--enable/--disable", help="Приймати вебхуки чи ні")
    ] = None,
    secret_file: Annotated[
        Path | None, typer.Option(help="Новий секрет або ключ провайдера з файлу")
    ] = None,
    monobank_token_file: Annotated[
        Path | None, typer.Option(help="monobank: X-Token, щоб ключ оновлювався сам")
    ] = None,
    refresh_key: Annotated[
        bool, typer.Option("--refresh-key", help="monobank: узяти поточний ключ зараз")
    ] = False,
) -> None:
    """Змінити джерело: назву, увімкнення, секрет (після зміни в провайдера), токен monobank."""
    settings = _settings()
    box = _box(settings)
    secret = secret_file.read_text(encoding="utf-8").strip() if secret_file else None
    token = monobank_token_file.read_text(encoding="utf-8").strip() if monobank_token_file else None
    with _database(settings) as factory, session_scope(factory, write=True) as session:
        source = session.scalar(select(Source).where(Source.slug == slug))
        if source is None:
            raise typer.BadParameter(f"немає джерела {slug}")
        if refresh_key:
            if source.scheme != Scheme.MONOBANK:
                raise typer.BadParameter("--refresh-key — лише для джерел monobank")
            stored = box.decrypt(source.token_enc) if source.token_enc else None
            if not (token or stored):
                raise typer.BadParameter("потрібен токен мерчанта: --monobank-token-file")
            secret = fetch_monobank_key(settings.monobank_api_url, token or stored or "")
        update_source(source, box, name=name, enabled=enabled, secret=secret, monobank_token=token)
    typer.echo(f"джерело {slug} змінено; усі процеси побачать зміну за 5 с")


@app.command("list-sources")
def list_sources() -> None:
    """Джерела й адреси для провайдерів."""
    settings = _settings()
    with _database(settings) as factory, factory() as session:
        for source in session.scalars(select(Source).order_by(Source.slug)):
            state = "увімкнено" if source.enabled else "вимкнено"
            url = settings.public_base_url + inbound_path(source)
            typer.echo(f"{source.slug}\t{source.scheme}\t{state}\t{url}")


@app.command("add-destination")
def add_destination(
    name: Annotated[str, typer.Argument(help="Назва отримувача")],
    url: Annotated[str, typer.Option(help="Куди надсилати (https://…)")],
    source: Annotated[
        list[str] | None, typer.Option(help="Лише з цього джерела; можна кілька")
    ] = None,
    event_type: Annotated[
        list[str] | None, typer.Option(help="Лише ці типи, можна з *: liqpay.*")
    ] = None,
    timeout: Annotated[float | None, typer.Option(help="Тайм-аут, с (типово 15)")] = None,
) -> None:
    """Новий отримувач. Секрет підпису показується один раз."""
    settings = _settings()
    with _database(settings) as factory, session_scope(factory, write=True) as session:
        try:
            destination, secret = create_destination(
                session,
                _box(settings),
                settings,
                name=name,
                url=url,
                sources=source,
                event_types=event_type,
                timeout_s=timeout,
                now=utcnow(),
            )
        except Conflict as exc:
            raise typer.BadParameter(str(exc)) from None
        number = destination.id
    typer.echo(f"отримувач {number}: {name} → {url}")
    typer.echo(f"секрет для перевірки підпису (Standard Webhooks):\n{secret}")


@app.command("list-destinations")
def list_destinations() -> None:
    """Отримувачі: стан, фільтри, помилки."""
    settings = _settings()
    with _database(settings) as factory, factory() as session:
        for d in session.scalars(select(Destination).order_by(Destination.name)):
            filters = f"{','.join(d.source_filter) or '*'} / {','.join(d.event_types) or '*'}"
            error = f"\tостання помилка: {d.last_error}" if d.last_error else ""
            typer.echo(f"{d.id}\t{d.name}\t{d.state}\t{d.url}\t{filters}{error}")


@app.command("destination-state")
def destination_state(
    name: Annotated[str, typer.Argument(help="Назва отримувача")],
    state: Annotated[str, typer.Argument(help="active, paused або disabled")],
) -> None:
    """Пауза (черга накопичується), увімкнення або вимкнення отримувача."""
    settings = _settings()
    with _database(settings) as factory, session_scope(factory, write=True) as session:
        destination = session.scalar(select(Destination).where(Destination.name == name))
        if destination is None:
            raise typer.BadParameter(f"немає отримувача {name}")
        update_destination(destination, settings, state=state)
    typer.echo(f"{name}: {state}")


# --- running ----------------------------------------------------------------------------------


@app.command()
def worker(
    concurrency: Annotated[int | None, typer.Option(help="Одночасних запитів")] = None,
    metrics_port: Annotated[
        int | None, typer.Option(help="Порт для /metrics цього процесу")
    ] = None,
) -> None:
    """Доставка: беруть чергу скільки завгодно процесів (на PostgreSQL)."""
    settings = _settings()
    if concurrency:
        settings = settings.model_copy(update={"worker_concurrency": concurrency})
    if metrics_port:
        start_http_server(metrics_port, registry=REGISTRY)
    with _database(settings) as factory:
        delivery = Worker(factory, settings, _box(settings))

        async def main_loop() -> None:
            stop = asyncio.Event()
            loop = asyncio.get_running_loop()
            runner = asyncio.current_task()

            def on_signal() -> None:
                if not stop.is_set():
                    log.info("stopping: finishing requests in flight (signal again to stop now)")
                    stop.set()
                elif runner is not None:
                    # Unfinished deliveries stay leased and are retried once the lease ends.
                    log.warning("stopping now, without waiting for requests in flight")
                    runner.cancel()

            for sig in (signal.SIGTERM, signal.SIGINT):
                loop.add_signal_handler(sig, on_signal)
            log.info("worker %s started", delivery.worker_id)
            with contextlib.suppress(asyncio.CancelledError):
                await delivery.run(stop)
            log.info("worker %s stopped", delivery.worker_id)

        asyncio.run(main_loop())


def _exit_cleanly(*_: object) -> None:
    raise SystemExit(0)


class _BackgroundWorker:
    """Delivery in a thread of the serve process, for development and small installs."""

    def __init__(self, worker: Worker) -> None:
        self._worker = worker
        self._ready = threading.Event()
        self._loop: asyncio.AbstractEventLoop | None = None
        self._stop: asyncio.Event | None = None
        self._thread = threading.Thread(target=self._run, name="delivery", daemon=True)

    def _run(self) -> None:
        async def run() -> None:
            self._loop, self._stop = asyncio.get_running_loop(), asyncio.Event()
            self._ready.set()
            await self._worker.run(self._stop)

        asyncio.run(run())

    def start(self) -> None:
        self._thread.start()
        self._ready.wait(timeout=10)

    def stop(self, timeout_s: float = 30.0) -> None:
        """Let the requests in flight finish; whatever is left is retried after its lease."""
        if not self._thread.is_alive() or self._loop is None or self._stop is None:
            return
        with contextlib.suppress(RuntimeError):  # the loop has just finished
            self._loop.call_soon_threadsafe(self._stop.set)
        self._thread.join(timeout=timeout_s)


@app.command()
def serve(
    host: Annotated[str, typer.Option(help="Адреса")] = "127.0.0.1",
    port: Annotated[int, typer.Option(help="Порт")] = 8000,
    with_worker: Annotated[
        bool, typer.Option("--worker", help="Ще й доставляти в цьому ж процесі (для розробки)")
    ] = False,
) -> None:
    """Прийом вебхуків, API, панель і метрики."""
    # The web stack loads only for the commands that serve, so the others start faster.
    import uvicorn

    from .api import create_app

    settings = _settings()
    with _database(settings) as factory:
        app_ = create_app(settings, factory)
        background = _BackgroundWorker(Worker(factory, settings, _box(settings)))
        if with_worker:
            background.start()
        # uvicorn shuts down gracefully on SIGTERM and then raises the signal again: end with
        # SystemExit(0) instead of dying by the signal, so the delivery thread is stopped too.
        signal.signal(signal.SIGTERM, _exit_cleanly)
        try:
            uvicorn.run(
                app_,
                host=host,
                port=port,
                proxy_headers=True,
                log_level=settings.log_level.lower(),
                # A line per request costs more than the request itself at a few hundred a
                # second; the reverse proxy keeps access logs. HOOKGATE_LOG_LEVEL=DEBUG shows them.
                access_log=settings.log_level == "DEBUG",
            )
        finally:
            background.stop()


# --- operations -------------------------------------------------------------------------------


@app.command()
def replay(
    event_id: Annotated[str, typer.Argument(help="Номер події, evt_…")],
    destination: Annotated[str | None, typer.Option(help="Лише цьому отримувачу")] = None,
) -> None:
    """Надіслати подію ще раз (усім, кому вона підходить зараз, або одному)."""
    settings = _settings()
    with _database(settings) as factory, session_scope(factory, write=True) as session:
        event = session.get(Event, event_id)
        if event is None:
            raise typer.BadParameter(f"немає події {event_id}")
        target = None
        if destination:
            target = session.scalar(select(Destination).where(Destination.name == destination))
            if target is None:
                raise typer.BadParameter(f"немає отримувача {destination}")
        queued = replay_event(session, event, utcnow(), target)
    typer.echo(f"у черзі: {queued}")


@app.command("retry-dead")
def retry_dead_command(
    destination: Annotated[str | None, typer.Option(help="Лише цього отримувача")] = None,
) -> None:
    """Надіслати знову все з черги мертвих листів."""
    settings = _settings()
    with _database(settings) as factory, session_scope(factory, write=True) as session:
        destination_id = None
        if destination:
            destination_id = session.scalar(
                select(Destination.id).where(Destination.name == destination)
            )
            if destination_id is None:
                raise typer.BadParameter(f"немає отримувача {destination}")
        count = retry_dead(session, utcnow(), destination_id)
    typer.echo(f"знову в черзі: {count}")


@app.command()
def purge(
    days: Annotated[
        int | None, typer.Option(help="Старші за стільки днів (HOOKGATE_RETENTION_DAYS)")
    ] = None,
) -> None:
    """Видалити старі події й відхилені запити (персональні дані не зберігаються вічно)."""
    settings = _settings()
    with _database(settings) as factory:
        events, rejections = purge_events(factory, utcnow(), days or settings.retention_days)
    typer.echo(f"видалено подій: {events}, відхилених запитів: {rejections}")


@app.command()
def stats() -> None:
    """Скільки прийнято, доставлено, чекає й у черзі мертвих листів."""
    settings = _settings()
    with _database(settings) as factory, factory() as session:
        _echo_json(summary(session, utcnow()))


@app.command("send-test")
def send_test(
    slug: Annotated[str, typer.Argument(help="Джерело")],
    data: Annotated[str, typer.Option(help="JSON події")] = '{"type": "test.ping", "id": "1"}',
    url: Annotated[
        str | None, typer.Option(help="Адреса шлюзу (типово HOOKGATE_PUBLIC_BASE_URL)")
    ] = None,
) -> None:
    """Надіслати підписаний тестовий вебхук від імені джерела, як це робить провайдер."""
    settings = _settings()
    body = data.encode()
    json.loads(body)  # a readable error for a typo in --data
    with _database(settings) as factory, factory() as session:
        source = session.scalar(select(Source).where(Source.slug == slug))
        if source is None:
            raise typer.BadParameter(f"немає джерела {slug}")
        secret = _box(settings).decrypt(source.secret_enc)
        scheme, header = Scheme(source.scheme), (source.options or {}).get("header")
    headers = {"content-type": "application/json"}
    target = (url or settings.public_base_url).rstrip("/") + f"/in/{slug}"
    if scheme is Scheme.STANDARD:
        msg_id, ts = new_id("msg"), int(time.time())
        signature = standard_signature(decode_whsec(secret), msg_id, ts, body)
        headers |= {
            "webhook-id": msg_id,
            "webhook-timestamp": str(ts),
            "webhook-signature": f"v1,{signature}",
        }
    elif scheme is Scheme.HMAC_SHA256:
        digest = hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
        headers[(header or "x-signature-256")] = f"sha256={digest}"
    elif scheme is Scheme.LIQPAY:
        encoded = base64.b64encode(body).decode()
        body = urlencode({"data": encoded, "signature": liqpay_signature(secret, encoded)}).encode()
        headers["content-type"] = "application/x-www-form-urlencoded"
    elif scheme in TOKEN_SCHEMES:
        target += f"/{secret}"
    else:
        raise typer.BadParameter(
            "monobank підписує своїм закритим ключем: тест можливий лише від monobank"
        )
    response = httpx.post(target, content=body, headers=headers, timeout=10)
    typer.echo(f"HTTP {response.status_code}: {response.text}")


@app.command()
def demo(
    folder: Annotated[Path, typer.Option(help="Тека демо")] = Path("demo"),
) -> None:
    """Демо: джерела LiqPay, monobank і Standard Webhooks, отримувачі з успіхом, повторами,
    відмовою й 410, справжні HTTP-запити."""
    from .demo import run_demo

    # The summary at the end tells what was refused and what gave up; log lines would repeat it.
    logging.basicConfig(level=logging.ERROR, force=True)
    run_demo(folder)


@app.command()
def version() -> None:
    """Версія."""
    typer.echo(__version__)


# --- entry point ------------------------------------------------------------------------------


def _settings_problems(exc: ValidationError | SettingsError) -> list[str]:
    if isinstance(exc, SettingsError):
        field = re.search(r'field "(\w+)"', str(exc))
        name = f"HOOKGATE_{field.group(1).upper()}" if field else "налаштування"
        return [f"{name}: не вдалося прочитати значення (списки й словники пишуться як JSON)"]
    return [
        (f"HOOKGATE_{str(error['loc'][0]).upper()}" if error["loc"] else "налаштування")
        + f": {error['msg'].removeprefix('Value error, ')}"
        for error in exc.errors()
    ]


def _describe(exc: Exception) -> str:
    if isinstance(exc, OSError) and exc.filename:
        if isinstance(exc, FileNotFoundError):
            return f"немає файлу або теки {exc.filename}"
        if isinstance(exc, PermissionError):
            return f"немає доступу до {exc.filename}"
        if isinstance(exc, IsADirectoryError):
            return f"{exc.filename} — це тека, а потрібен файл"
    if isinstance(exc, httpx.HTTPError):
        return f"запит не вдався: {exc}"
    return str(exc)


def main() -> None:
    """Entry point. A mistake a user can fix (a wrong path or setting, a bad value) is one
    line, not a traceback; HOOKGATE_DEBUG=1 shows the traceback."""
    try:
        app()
    except (ValidationError, SettingsError) as exc:
        if os.environ.get("HOOKGATE_DEBUG"):
            raise
        lines = "\n".join(f"  {problem}" for problem in _settings_problems(exc))
        typer.echo(f"помилка в налаштуваннях (.env або змінні середовища):\n{lines}", err=True)
        raise SystemExit(1) from None
    except (OSError, ValueError, httpx.HTTPError) as exc:
        if os.environ.get("HOOKGATE_DEBUG"):
            raise
        typer.echo(f"помилка: {_describe(exc)}", err=True)
        raise SystemExit(1) from None


if __name__ == "__main__":
    main()
