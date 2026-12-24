from __future__ import annotations

import json
import re
from datetime import datetime, timedelta
from pathlib import Path
from typing import Annotated, Any
from urllib.parse import urlsplit

from fastapi import FastAPI, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from fastapi.templating import Jinja2Templates
from sqlalchemy import func, select
from sqlalchemy.orm import Session, selectinload, sessionmaker

from .admin import inbound_path, update_destination
from .auth import allows, authenticate, read_session, sign_session
from .db import session_scope
from .models import (
    ApiKey,
    ApiScope,
    Delivery,
    DeliveryStatus,
    Destination,
    Event,
    Rejection,
    Source,
)
from .routing import replay_event, requeue, retry_dead
from .stats import summary

COOKIE = "hookgate_session"
HERE = Path(__file__).parent
SECURITY_HEADERS = {
    "Content-Security-Policy": (
        "default-src 'none'; style-src 'self'; img-src 'self'; form-action 'self'; "
        "frame-ancestors 'none'; base-uri 'none'"
    ),
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    # Not no-referrer: with it browsers send "Origin: null" on our own forms, and the Origin
    # check of admin actions would refuse them.
    "Referrer-Policy": "same-origin",
    "Cache-Control": "no-store",
}


# Why requests were refused: short English codes go back to the provider and into the log;
# the dashboard shows them in Ukrainian.
REASONS = {
    "signature mismatch": "підпис не збігається",
    "webhook-timestamp is outside the allowed window": "час підпису поза дозволеним вікном "
    "(запізнілий або повторений запит)",
    "webhook-timestamp is not a Unix time": "webhook-timestamp — не Unix-час",
    "missing webhook-id, webhook-timestamp or webhook-signature": "немає заголовків "
    "webhook-id, webhook-timestamp чи webhook-signature",
    "webhook-id must not contain a dot": "у webhook-id не може бути крапки",
    "body is not JSON": "тіло — не JSON",
    "event id is empty or longer than 255 characters": "id події порожній або довший за 255 "
    "символів",
    "body is not a form": "тіло — не форма",
    "missing data or signature": "немає data чи signature",
    "data is not base64 JSON": "data — не JSON у base64",
    "data is not a JSON object": "data — не JSON-об'єкт",
    "no payment_id or order_id in data": "у data немає payment_id чи order_id",
    "X-Sign is not base64": "X-Sign — не base64",
    "no invoiceId or status": "немає invoiceId чи status",
    "wrong or missing URL token": "неправильний або відсутній токен в адресі",
    "no data.statementItem.id": "немає data.statementItem.id",
}
MISSING_HEADER = re.compile(r"missing (\S+) header")


def _reason(code: str) -> str:
    if code in REASONS:
        return REASONS[code]
    missing = MISSING_HEADER.fullmatch(code)
    return f"немає заголовка {missing.group(1)}" if missing else code


class LoginRequired(Exception):
    pass


def _dt(value: datetime | None) -> str:
    return value.strftime("%Y-%m-%d %H:%M:%S UTC") if value else "—"


def _ago(value: datetime | None, now: datetime) -> str:
    if value is None:
        return "—"
    seconds = int((now - value).total_seconds())
    future = seconds < 0
    seconds = abs(seconds)
    if seconds < 60:
        text = f"{seconds} с"
    elif seconds < 3600:
        text = f"{seconds // 60} хв"
    elif seconds < 86400:
        text = f"{seconds // 3600} год"
    else:
        text = f"{seconds // 86400} дн"
    return f"через {text}" if future else f"{text} тому"


def _pretty(raw: bytes) -> str:
    try:
        return json.dumps(json.loads(raw), ensure_ascii=False, indent=2)
    except (UnicodeDecodeError, ValueError):
        try:
            return raw.decode("utf-8")
        except UnicodeDecodeError:
            return f"(не текст, {len(raw)} байтів)"


def mount(app: FastAPI) -> None:
    settings = app.state.settings
    factory: sessionmaker[Session] = app.state.factory
    clock = app.state.clock
    secret = app.state.box.derive("session")
    templates = Jinja2Templates(directory=str(HERE / "templates"))
    templates.env.filters["dt"] = _dt
    templates.env.filters["pretty"] = _pretty
    templates.env.filters["reason"] = _reason
    stylesheet = (HERE / "templates" / "app.css").read_text(encoding="utf-8")

    def page(request: Request, name: str, status: int = 200, **context: Any) -> HTMLResponse:
        context.setdefault("now", clock())
        context["ago"] = lambda value: _ago(value, context["now"])
        response = templates.TemplateResponse(request, name, context, status_code=status)
        response.headers.update(SECURITY_HEADERS)
        return response

    def signed_in(request: Request) -> ApiKey:
        key_id = read_session(secret, request.cookies.get(COOKIE, ""))
        if key_id is None:
            raise LoginRequired
        with factory() as session:
            key = session.get(ApiKey, key_id)
            if key is None or key.revoked_at is not None:
                raise LoginRequired
            session.expunge(key)
        return key

    def admin_action(request: Request) -> ApiKey:
        """An action from this site by an admin key."""
        key = signed_in(request)
        if not allows(key, ApiScope.ADMIN):
            raise HTTPException(403, "ваш ключ лише для читання")
        if request.headers.get("sec-fetch-site", "same-origin") not in ("same-origin", "none"):
            raise HTTPException(403, "запит не з цього сайту")
        origin = request.headers.get("origin") or request.headers.get("referer")
        if origin is None or urlsplit(origin).netloc != request.headers.get("host"):
            raise HTTPException(403, "запит не з цього сайту")
        return key

    @app.exception_handler(LoginRequired)
    async def to_login(_request: Request, _exc: LoginRequired) -> Response:
        return RedirectResponse("/login", 303)

    @app.get("/assets/app.css", include_in_schema=False)
    def css() -> Response:
        return Response(
            stylesheet,
            media_type="text/css",
            headers={"Cache-Control": "max-age=3600"},
        )

    @app.get("/favicon.ico", include_in_schema=False)
    def favicon() -> Response:
        return Response(status_code=204)  # browsers ask for it; nothing to show

    @app.get("/login", include_in_schema=False)
    def login_form(request: Request) -> HTMLResponse:
        return page(request, "login.html")

    @app.post("/login", include_in_schema=False)
    def login(request: Request, key: Annotated[str, Form()]) -> Response:
        with factory() as session:
            row = authenticate(session, key.strip())
        if row is None:
            return page(request, "login.html", 401, error="Ключ не підходить або відкликаний.")
        response = RedirectResponse("/", 303)
        response.set_cookie(
            COOKIE,
            sign_session(secret, row.id, settings.session_ttl_s),
            max_age=settings.session_ttl_s,
            httponly=True,
            # Secure whenever the browser came over HTTPS, directly or through the proxy (a
            # forged header can only make the cookie stricter).
            secure=request.url.scheme == "https"
            or request.headers.get("x-forwarded-proto") == "https",
            samesite="strict",
        )
        return response

    @app.post("/logout", include_in_schema=False)
    def logout() -> Response:
        response = RedirectResponse("/login", 303)
        response.delete_cookie(COOKIE)
        return response

    @app.get("/", include_in_schema=False)
    def overview(request: Request) -> HTMLResponse:
        key = signed_in(request)
        now = clock()
        with factory() as session:
            counts = summary(session, now)
            destinations = list(session.scalars(select(Destination).order_by(Destination.name)))
            queue = {
                (row[0], row[1]): row[2]
                for row in session.execute(
                    select(Delivery.destination_id, Delivery.status, func.count())
                    .where(Delivery.status.in_([DeliveryStatus.PENDING, DeliveryStatus.DEAD]))
                    .group_by(Delivery.destination_id, Delivery.status)
                )
            }
            sources = list(session.scalars(select(Source).order_by(Source.slug)))
            rejections = list(
                session.scalars(
                    select(Rejection)
                    .where(Rejection.received_at >= now - timedelta(days=1))
                    .order_by(Rejection.id.desc())
                    .limit(10)
                )
            )
        return page(
            request,
            "overview.html",
            key=key,
            counts=counts,
            destinations=destinations,
            queue=queue,
            sources=sources,
            rejections=rejections,
            base_url=settings.public_base_url,
            inbound_path=inbound_path,
        )

    @app.get("/events", include_in_schema=False)
    def events(request: Request, source: str = "", before: str = "") -> HTMLResponse:
        key = signed_in(request)
        with factory() as session:
            stmt = (
                select(Event)
                .options(selectinload(Event.deliveries))
                .order_by(Event.id.desc())
                .limit(50)
            )
            if source:
                stmt = stmt.where(
                    Event.source_id
                    == select(Source.id).where(Source.slug == source).scalar_subquery()
                )
            if before:
                stmt = stmt.where(Event.id < before)
            rows = list(session.scalars(stmt))
            slugs = list(session.scalars(select(Source.slug).order_by(Source.slug)))
        return page(
            request,
            "events.html",
            key=key,
            events=rows,
            source=source,
            slugs=slugs,
            next_before=rows[-1].id if len(rows) == 50 else None,
        )

    @app.get("/events/{event_id}", include_in_schema=False)
    def event_detail(request: Request, event_id: str) -> HTMLResponse:
        key = signed_in(request)
        with factory() as session:
            event = session.scalar(
                select(Event)
                .where(Event.id == event_id)
                .options(selectinload(Event.deliveries).selectinload(Delivery.attempt_log))
            )
            if event is None:
                return page(request, "missing.html", 404, key=key)
            destinations = list(session.scalars(select(Destination).order_by(Destination.name)))
        return page(request, "event.html", key=key, event=event, destinations=destinations)

    @app.get("/dead", include_in_schema=False)
    def dead(request: Request) -> HTMLResponse:
        key = signed_in(request)
        with factory() as session:
            rows = list(
                session.scalars(
                    select(Delivery)
                    .where(Delivery.status == DeliveryStatus.DEAD)
                    .options(selectinload(Delivery.event))
                    .order_by(Delivery.dead_at.desc())
                    .limit(200)
                )
            )
        return page(request, "dead.html", key=key, deliveries=rows)

    @app.post("/deliveries/{delivery_id}/retry", include_in_schema=False)
    def retry_one(request: Request, delivery_id: int) -> Response:
        admin_action(request)
        with session_scope(factory, write=True) as session:
            delivery = session.get(Delivery, delivery_id)
            if delivery is None:
                raise HTTPException(404, "немає такої доставки")
            requeue(delivery, clock())
            back = f"/events/{delivery.event_id}"
        return RedirectResponse(back, 303)

    @app.post("/events/{event_id}/replay", include_in_schema=False)
    def replay(request: Request, event_id: str) -> Response:
        admin_action(request)
        with session_scope(factory, write=True) as session:
            event = session.get(Event, event_id)
            if event is None:
                raise HTTPException(404, "немає такої події")
            replay_event(session, event, clock())
        return RedirectResponse(f"/events/{event_id}", 303)

    @app.post("/destinations/{destination_id}/retry-dead", include_in_schema=False)
    def retry_all(request: Request, destination_id: int) -> Response:
        admin_action(request)
        with session_scope(factory, write=True) as session:
            retry_dead(session, clock(), destination_id)
        return RedirectResponse("/", 303)

    @app.post("/destinations/{destination_id}/state", include_in_schema=False)
    def set_state(request: Request, destination_id: int, state: Annotated[str, Form()]) -> Response:
        admin_action(request)
        with session_scope(factory, write=True) as session:
            destination = session.get(Destination, destination_id)
            if destination is None:
                raise HTTPException(404, "немає такого отримувача")
            try:
                update_destination(destination, settings, state=state)
            except ValueError as exc:
                raise HTTPException(422, str(exc)) from None
        return RedirectResponse("/", 303)
