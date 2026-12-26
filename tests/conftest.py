from __future__ import annotations

import json
import os
import threading
from collections.abc import Iterator
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session, sessionmaker

from hookgate.admin import create_destination, create_source
from hookgate.api import create_app
from hookgate.auth import create_key
from hookgate.config import Settings
from hookgate.db import make_engine, make_session_factory, session_scope
from hookgate.models import ApiScope, Base, Destination, Source, utcnow
from hookgate.secretbox import SecretBox, generate_key

SECRET_KEY = generate_key()


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Developer environment variables, and a .env in the project, must not leak into tests."""
    for name in list(os.environ):
        if name.startswith("HOOKGATE_") and not name.startswith("HOOKGATE_TEST_"):
            monkeypatch.delenv(name)
    monkeypatch.chdir(tmp_path)


@pytest.fixture
def db_url(tmp_path: Path) -> str:
    """SQLite by default; HOOKGATE_TEST_DATABASE_URL runs the same tests on PostgreSQL."""
    return os.environ.get("HOOKGATE_TEST_DATABASE_URL") or f"sqlite:///{tmp_path / 'test.db'}"


@pytest.fixture
def engine(db_url: str) -> Iterator[Engine]:
    engine = make_engine(db_url)
    Base.metadata.drop_all(engine)
    Base.metadata.create_all(engine)
    yield engine
    Base.metadata.drop_all(engine)
    engine.dispose()


@pytest.fixture
def factory(engine: Engine) -> sessionmaker[Session]:
    return make_session_factory(engine)


@pytest.fixture
def settings(db_url: str) -> Settings:
    return Settings(
        _env_file=None,  # type: ignore[call-arg]
        database_url=db_url,
        secret_key=SECRET_KEY,  # type: ignore[arg-type]
        allow_private_destinations=True,
        allow_http_destinations=True,
        retry_schedule=[1, 1, 1],
        retry_jitter=0,
        delivery_timeout_s=5,
        worker_poll_s=0.05,
        public_base_url="https://hooks.example.com",
    )


@pytest.fixture
def box(settings: Settings) -> SecretBox:
    return SecretBox.from_settings(settings)


@pytest.fixture
def app_client(settings: Settings, factory: sessionmaker[Session], box: SecretBox) -> TestClient:
    from hookgate.ingest import Ingestor

    ingestor = Ingestor(factory, settings, box, cache_ttl_s=0)
    return TestClient(create_app(settings, factory, box=box, ingestor=ingestor))


@pytest.fixture
def admin_key(factory: sessionmaker[Session]) -> str:
    with session_scope(factory, write=True) as session:
        return create_key(session, "tests", ApiScope.ADMIN, utcnow())[1]


@pytest.fixture
def read_key(factory: sessionmaker[Session]) -> str:
    with session_scope(factory, write=True) as session:
        return create_key(session, "viewer", ApiScope.READ, utcnow())[1]


def add_source(
    factory: sessionmaker[Session], box: SecretBox, slug: str, scheme: str, **kwargs: Any
) -> tuple[Source, str]:
    with session_scope(factory, write=True) as session:
        return create_source(session, box, slug=slug, scheme=scheme, now=utcnow(), **kwargs)


def add_destination(
    factory: sessionmaker[Session],
    box: SecretBox,
    settings: Settings,
    name: str,
    url: str,
    **kwargs: Any,
) -> tuple[Destination, str]:
    with session_scope(factory, write=True) as session:
        return create_destination(
            session, box, settings, name=name, url=url, now=utcnow(), **kwargs
        )


@dataclass
class Received:
    path: str
    headers: dict[str, str]
    body: bytes

    def json(self) -> Any:
        return json.loads(self.body)


@dataclass
class Receiver:
    """A local webhook receiver: answers from a per-path script of status codes (the last one
    repeats), records every request."""

    url: str = ""
    requests: list[Received] = field(default_factory=list)
    script: dict[str, list[tuple[int, dict[str, str]]]] = field(default_factory=dict)
    delay_s: dict[str, float] = field(default_factory=dict)

    def answer(self, path: str, *statuses: int | tuple[int, dict[str, str]]) -> None:
        self.script[path] = [s if isinstance(s, tuple) else (s, {}) for s in statuses]

    def on(self, path: str) -> list[Received]:
        return [r for r in self.requests if r.path == path]


@pytest.fixture
def receiver() -> Iterator[Receiver]:
    state = Receiver()
    lock = threading.Lock()

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            body = self.rfile.read(int(self.headers.get("content-length", 0)))
            path = self.path
            with lock:
                state.requests.append(
                    Received(path, {k.lower(): v for k, v in self.headers.items()}, body)
                )
                script = state.script.get(path, [(200, {})])
                status, headers = script.pop(0) if len(script) > 1 else script[0]
            delay = state.delay_s.get(path)
            if delay:
                import time

                time.sleep(delay)
            self.send_response(status)
            for name, value in headers.items():
                self.send_header(name, value)
            self.send_header("content-length", "2")
            self.end_headers()
            self.wfile.write(b"ok")

        def log_message(self, format: str, *args: Any) -> None:
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    state.url = f"http://127.0.0.1:{server.server_address[1]}"
    thread = threading.Thread(
        target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True
    )
    thread.start()
    yield state
    server.shutdown()
    server.server_close()
