from __future__ import annotations

import hmac
import json
import logging
from collections.abc import Callable, Iterator
from datetime import datetime, timedelta
from functools import partial
from typing import Annotated, Any

import anyio
import httpx
from fastapi import APIRouter, Depends, FastAPI, HTTPException, Query, Request
from fastapi.responses import JSONResponse, Response
from prometheus_client import CONTENT_TYPE_LATEST, CollectorRegistry
from pydantic import BaseModel, Field
from sqlalchemy import select, text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session, selectinload, sessionmaker

from . import __version__
from .admin import (
    Conflict,
    create_destination,
    create_source,
    inbound_path,
    rotate_secret,
    update_destination,
    update_source,
)
from .auth import allows, authenticate, needs_touch
from .config import Settings
from .dashboard import mount
from .db import session_scope
from .inbound import VerificationError
from .ingest import Ingestor, SourceNotFound, fetch_monobank_key
from .metrics import INBOUND, QueueCollector, render
from .models import (
    TOKEN_SCHEMES,
    ApiKey,
    ApiScope,
    Delivery,
    DeliveryStatus,
    Destination,
    Event,
    Scheme,
    Source,
    utcnow,
)
from .routing import replay_event, requeue, retry_dead
from .secretbox import SecretBox
from .stats import summary

log = logging.getLogger(__name__)


# --- request and response bodies ----------------------------------------------------------


class SourceIn(BaseModel):
    slug: str
    scheme: str
    name: str | None = None
    secret: str | None = None
    options: dict[str, str] = Field(default_factory=dict)
    monobank_token: str | None = None


class SourcePatch(BaseModel):
    name: str | None = None
    enabled: bool | None = None
    secret: str | None = None
    monobank_token: str | None = None


class DestinationIn(BaseModel):
    name: str
    url: str
    sources: list[str] = Field(default_factory=list)
    event_types: list[str] = Field(default_factory=list)
    timeout_s: float | None = None


class DestinationPatch(BaseModel):
    url: str | None = None
    sources: list[str] | None = None
    event_types: list[str] | None = None
    state: str | None = None
    timeout_s: float | None = None


class RotateIn(BaseModel):
    grace_hours: float = Field(default=24, ge=0, le=24 * 30)


class ReplayIn(BaseModel):
    destination_id: int | None = None


# --- serialisation ----------------------------------------------------------------------


def _iso(value: datetime | None) -> str | None:
    return value.isoformat() if value else None


def source_json(source: Source, base_url: str) -> dict[str, Any]:
    return {
        "slug": source.slug,
        "name": source.name,
        "scheme": source.scheme,
        "enabled": source.enabled,
        "inbound_url": base_url + inbound_path(source),
        "options": source.options,
        "created_at": _iso(source.created_at),
    }


def destination_json(destination: Destination, now: datetime) -> dict[str, Any]:
    open_until = destination.circuit_open_until
    return {
        "id": destination.id,
        "name": destination.name,
        "url": destination.url,
        "sources": destination.source_filter,
        "event_types": destination.event_types,
        "state": destination.state,
        "disabled_reason": destination.disabled_reason,
        "timeout_s": destination.timeout_s,
        "consecutive_failures": destination.consecutive_failures,
        "circuit_open_until": _iso(open_until) if open_until and open_until > now else None,
        "last_success_at": _iso(destination.last_success_at),
        "last_failure_at": _iso(destination.last_failure_at),
        "last_error": destination.last_error,
    }


def delivery_json(delivery: Delivery, attempts: bool = False) -> dict[str, Any]:
    data: dict[str, Any] = {
        "id": delivery.id,
        "event_id": delivery.event_id,
        "destination_id": delivery.destination_id,
        "destination": delivery.destination.name,
        "status": delivery.status,
        "attempts": delivery.attempts,
        "next_attempt_at": _iso(delivery.next_attempt_at)
        if delivery.status == DeliveryStatus.PENDING
        else None,
        "last_status_code": delivery.last_status_code,
        "last_error": delivery.last_error,
        "delivered_at": _iso(delivery.delivered_at),
        "dead_at": _iso(delivery.dead_at),
    }
    if attempts:
        data["attempt_log"] = [
            {
                "number": a.number,
                "started_at": _iso(a.started_at),
                "duration_ms": a.duration_ms,
                "status_code": a.status_code,
                "error": a.error,
                "response": a.response_excerpt,
                "worker": a.worker,
            }
            for a in delivery.attempt_log
        ]
    return data


def event_json(event: Event) -> dict[str, Any]:
    return {
        "id": event.id,
        "source": event.source.slug,
        "external_id": event.external_id,
        "type": event.event_type,
        "received_at": _iso(event.received_at),
        "occurred_at": _iso(event.occurred_at),
        "size": len(event.body),
    }


# --- dependencies (module level: FastAPI resolves annotations by name) ---------------------


def db(request: Request) -> Iterator[Session]:
    """A read session; the API key's ``last_used_at`` is written separately."""
    session = request.app.state.factory()
    try:
        yield session
        session.commit()
    except BaseException:
        session.rollback()
        raise
    finally:
        session.close()


def write_db(request: Request) -> Iterator[Session]:
    """A write transaction (takes the SQLite write lock at BEGIN)."""
    with session_scope(request.app.state.factory, write=True) as session:
        yield session


ReadDB = Annotated[Session, Depends(db)]
WriteDB = Annotated[Session, Depends(write_db)]


# --- the application -------------------------------------------------------------------


async def read_body(request: Request, limit: int) -> bytes:
    declared = request.headers.get("content-length", "")
    if declared.isdigit() and int(declared) > limit:
        raise HTTPException(413, f"тіло більше за {limit} байтів")
    body = bytearray()
    async for chunk in request.stream():
        body += chunk
        if len(body) > limit:
            raise HTTPException(413, f"тіло більше за {limit} байтів")
    return bytes(body)


def create_app(
    settings: Settings,
    factory: sessionmaker[Session],
    *,
    box: SecretBox | None = None,
    ingestor: Ingestor | None = None,
    clock: Callable[[], datetime] = utcnow,
) -> FastAPI:
    box = box or SecretBox.from_settings(settings)
    ingestor = ingestor or Ingestor(factory, settings, box, clock=clock)
    queue_metrics = CollectorRegistry(auto_describe=False)  # read the database only when scraped
    queue_metrics.register(QueueCollector(factory))
    app = FastAPI(
        title="hookgate",
        version=__version__,
        docs_url="/api/docs",
        redoc_url=None,
        openapi_url="/api/openapi.json",
    )
    app.state.settings = settings
    app.state.factory = factory
    app.state.box = box
    app.state.ingestor = ingestor
    app.state.clock = clock

    # --- inbound ------------------------------------------------------------------------

    # Verifying and storing run in threads. More of them at once than the database can write
    # only adds lock and GIL contention (SQLite has a single writer): the rest wait here.
    sqlite = factory.kw["bind"].dialect.name == "sqlite"
    ingest_slots = anyio.CapacityLimiter(settings.ingest_concurrency or (4 if sqlite else 16))

    async def receive(slug: str, request: Request, token: str | None) -> JSONResponse:
        try:
            body = await read_body(request, settings.max_body_bytes)
        except HTTPException as exc:
            INBOUND.labels("unknown", "too_large").inc()
            return JSONResponse({"error": exc.detail}, exc.status_code)
        remote = request.client.host if request.client else None
        handle = partial(
            ingestor.handle, slug, dict(request.headers), body, path_token=token, remote_addr=remote
        )
        try:
            result = await anyio.to_thread.run_sync(handle, limiter=ingest_slots)
        except SourceNotFound:
            return JSONResponse({"error": "unknown source"}, 404)
        except VerificationError as exc:
            return JSONResponse({"error": exc.reason}, exc.status)
        except SQLAlchemyError:
            log.exception("storing a webhook for %s failed", slug)
            return JSONResponse(
                {"error": "temporarily unavailable"}, 503, headers={"Retry-After": "5"}
            )
        return JSONResponse({"id": result.event_id, "duplicate": result.duplicate})

    @app.post("/in/{slug}", tags=["inbound"])
    async def inbound(slug: str, request: Request) -> JSONResponse:
        """A webhook from a provider; the source's scheme says how it is verified."""
        return await receive(slug, request, None)

    @app.post("/in/{slug}/{token}", tags=["inbound"])
    async def inbound_token(slug: str, token: str, request: Request) -> JSONResponse:
        """A webhook from a provider that cannot sign: the URL carries a secret token."""
        return await receive(slug, request, token)

    @app.get("/in/{slug}/{token}", tags=["inbound"])
    def inbound_check(slug: str, token: str) -> JSONResponse:
        """monobank checks a webhook URL with a GET that must get exactly 200."""
        try:
            source = ingestor.source(slug)
        except SourceNotFound:
            return JSONResponse({"error": "unknown source"}, 404)
        if source.config.scheme in TOKEN_SCHEMES and hmac.compare_digest(
            token.encode(), source.config.secret.encode()
        ):
            return JSONResponse({"status": "ok"})
        return JSONResponse({"error": "unknown source"}, 404)

    # --- health and metrics -------------------------------------------------------------

    @app.get("/health", tags=["ops"])
    def health() -> dict[str, str]:
        """Liveness: the process answers."""
        return {"status": "ok", "version": __version__}

    @app.get("/ready", tags=["ops"])
    def ready() -> JSONResponse:
        """Readiness: the database answers and has the schema."""
        try:
            with factory() as session:
                session.execute(text("SELECT 1 FROM events WHERE 1 = 0"))
        except SQLAlchemyError as exc:
            return JSONResponse({"status": "unavailable", "error": type(exc).__name__}, 503)
        return JSONResponse({"status": "ok"})

    # --- management API -----------------------------------------------------------------

    def bearer(request: Request) -> ApiKey:
        scheme, _, token = request.headers.get("authorization", "").partition(" ")
        if scheme.lower() != "bearer" or not token:
            raise HTTPException(401, "потрібен заголовок Authorization: Bearer <ключ API>")
        with factory() as session:
            key = authenticate(session, token.strip())
            if key is None:
                raise HTTPException(401, "ключ API не підходить або відкликаний")
            session.expunge(key)
        now = clock()
        if needs_touch(key, now):
            with session_scope(factory, write=True) as session:
                row = session.get(ApiKey, key.id)
                if row is not None:
                    row.last_used_at = now
        return key

    def require(scope: ApiScope) -> Callable[[Request], ApiKey]:
        def dependency(request: Request) -> ApiKey:
            key = bearer(request)
            if not allows(key, scope):
                raise HTTPException(403, "цей ключ лише для читання")
            return key

        return dependency

    reader = Depends(require(ApiScope.READ))
    writer = Depends(require(ApiScope.ADMIN))
    api = APIRouter(prefix="/api", tags=["api"])

    @app.get("/metrics", tags=["ops"])
    def metrics(request: Request) -> Response:
        """Prometheus metrics (a read API key unless HOOKGATE_METRICS_PUBLIC=true)."""
        if not settings.metrics_public:
            require(ApiScope.READ)(request)
        return Response(render(queue_metrics), media_type=CONTENT_TYPE_LATEST)

    @api.get("/sources", dependencies=[reader])
    def list_sources(session: ReadDB) -> list[dict[str, Any]]:
        rows = session.scalars(select(Source).order_by(Source.slug))
        return [source_json(s, settings.public_base_url) for s in rows]

    @api.post("/sources", dependencies=[writer], status_code=201)
    def add_source(body: SourceIn, session: WriteDB) -> dict[str, Any]:
        """For monobank a merchant token is enough: the signing key is fetched with it."""
        secret = body.secret
        try:
            if body.scheme == Scheme.MONOBANK and secret is None and body.monobank_token:
                secret = fetch_monobank_key(settings.monobank_api_url, body.monobank_token)
            source, secret = create_source(
                session,
                box,
                slug=body.slug,
                scheme=body.scheme,
                name=body.name,
                secret=secret,
                options=body.options,
                monobank_token=body.monobank_token,
                now=clock(),
            )
        except Conflict as exc:
            raise HTTPException(409, str(exc)) from None
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from None
        except httpx.HTTPError as exc:
            raise HTTPException(502, f"monobank не віддав ключ: {exc}") from None
        data = source_json(source, settings.public_base_url)
        if Scheme(source.scheme) in TOKEN_SCHEMES:
            # The token is part of the URL: shown once, like any other secret.
            data["inbound_url"] = settings.public_base_url + inbound_path(source, secret)
        return data

    @api.patch("/sources/{slug}", dependencies=[writer])
    def change_source(slug: str, body: SourcePatch, session: WriteDB) -> dict[str, Any]:
        source = session.scalar(select(Source).where(Source.slug == slug))
        if source is None:
            raise HTTPException(404, "немає такого джерела")
        try:
            update_source(
                source,
                box,
                name=body.name,
                enabled=body.enabled,
                secret=body.secret,
                monobank_token=body.monobank_token,
            )
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from None
        ingestor.forget(slug)
        return source_json(source, settings.public_base_url)

    @api.get("/destinations", dependencies=[reader])
    def list_destinations(session: ReadDB) -> list[dict[str, Any]]:
        now = clock()
        rows = session.scalars(select(Destination).order_by(Destination.name))
        return [destination_json(d, now) for d in rows]

    @api.post("/destinations", dependencies=[writer], status_code=201)
    def add_destination(body: DestinationIn, session: WriteDB) -> dict[str, Any]:
        try:
            destination, secret = create_destination(
                session,
                box,
                settings,
                name=body.name,
                url=body.url,
                sources=body.sources,
                event_types=body.event_types,
                timeout_s=body.timeout_s,
                now=clock(),
            )
        except Conflict as exc:
            raise HTTPException(409, str(exc)) from None
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from None
        return destination_json(destination, clock()) | {"secret": secret}

    def destination_or_404(session: Session, destination_id: int) -> Destination:
        destination = session.get(Destination, destination_id)
        if destination is None:
            raise HTTPException(404, "немає такого отримувача")
        return destination

    @api.patch("/destinations/{destination_id}", dependencies=[writer])
    def change_destination(
        destination_id: int, body: DestinationPatch, session: WriteDB
    ) -> dict[str, Any]:
        destination = destination_or_404(session, destination_id)
        try:
            update_destination(
                destination,
                settings,
                url=body.url,
                sources=body.sources,
                event_types=body.event_types,
                state=body.state,
                timeout_s=body.timeout_s,
            )
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from None
        return destination_json(destination, clock())

    @api.post("/destinations/{destination_id}/rotate-secret", dependencies=[writer])
    def rotate(destination_id: int, body: RotateIn, session: WriteDB) -> dict[str, Any]:
        destination = destination_or_404(session, destination_id)
        now = clock()
        secret = rotate_secret(destination, box, now, timedelta(hours=body.grace_hours))
        return {"secret": secret, "previous_valid_until": _iso(destination.previous_secret_until)}

    @api.post("/destinations/{destination_id}/retry-dead", dependencies=[writer])
    def retry_destination(destination_id: int, session: WriteDB) -> dict[str, int]:
        destination_or_404(session, destination_id)
        return {"requeued": retry_dead(session, clock(), destination_id)}

    @api.get("/events", dependencies=[reader])
    def list_events(
        session: ReadDB,
        source: str | None = None,
        event_type: Annotated[str | None, Query(alias="type")] = None,
        before: str | None = None,
        limit: Annotated[int, Query(ge=1, le=200)] = 50,
    ) -> dict[str, Any]:
        """Newest first; ``before`` is ``next_before`` of the previous page."""
        stmt = select(Event).order_by(Event.id.desc()).limit(limit)
        if source:
            source_id = select(Source.id).where(Source.slug == source).scalar_subquery()
            stmt = stmt.where(Event.source_id == source_id)
        if event_type:
            stmt = stmt.where(Event.event_type == event_type)
        if before:
            stmt = stmt.where(Event.id < before)
        rows = list(session.scalars(stmt))
        return {
            "items": [event_json(e) for e in rows],
            "next_before": rows[-1].id if len(rows) == limit else None,
        }

    def event_or_404(session: Session, event_id: str) -> Event:
        event = session.scalar(
            select(Event)
            .where(Event.id == event_id)
            .options(selectinload(Event.deliveries).selectinload(Delivery.attempt_log))
        )
        if event is None:
            raise HTTPException(404, "немає такої події")
        return event

    @api.get("/events/{event_id}", dependencies=[reader])
    def get_event(event_id: str, session: ReadDB) -> dict[str, Any]:
        event = event_or_404(session, event_id)
        return event_json(event) | {
            "envelope": json.loads(event.envelope),
            "deliveries": [delivery_json(d, attempts=True) for d in event.deliveries],
        }

    @api.post("/events/{event_id}/replay", dependencies=[writer])
    def replay(event_id: str, session: WriteDB, body: ReplayIn | None = None) -> dict[str, int]:
        """To one destination, or to every destination its filters select now."""
        event = event_or_404(session, event_id)
        destination_id = body.destination_id if body else None
        target = destination_or_404(session, destination_id) if destination_id else None
        return {"queued": replay_event(session, event, clock(), target)}

    @api.get("/deliveries", dependencies=[reader])
    def list_deliveries(
        session: ReadDB,
        status: str | None = None,
        destination_id: int | None = None,
        before: int | None = None,
        limit: Annotated[int, Query(ge=1, le=200)] = 50,
    ) -> dict[str, Any]:
        stmt = select(Delivery).order_by(Delivery.id.desc()).limit(limit)
        if status:
            stmt = stmt.where(Delivery.status == status)
        if destination_id:
            stmt = stmt.where(Delivery.destination_id == destination_id)
        if before:
            stmt = stmt.where(Delivery.id < before)
        rows = list(session.scalars(stmt))
        return {
            "items": [delivery_json(d) for d in rows],
            "next_before": rows[-1].id if len(rows) == limit else None,
        }

    @api.post("/deliveries/{delivery_id}/retry", dependencies=[writer])
    def retry_delivery(delivery_id: int, session: WriteDB) -> dict[str, Any]:
        delivery = session.get(Delivery, delivery_id)
        if delivery is None:
            raise HTTPException(404, "немає такої доставки")
        requeue(delivery, clock())
        return delivery_json(delivery)

    @api.get("/stats", dependencies=[reader])
    def stats(session: ReadDB) -> dict[str, Any]:
        return summary(session, clock())

    app.include_router(api)

    mount(app)
    return app
