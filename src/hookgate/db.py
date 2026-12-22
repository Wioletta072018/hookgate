from __future__ import annotations

import contextlib
import threading
import weakref
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from sqlalchemy import Connection, create_engine, event, inspect
from sqlalchemy.engine import Engine
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session, sessionmaker

# Execution option for transactions that are going to write: on SQLite they take the write
# lock at BEGIN, so concurrent writers wait their turn (busy timeout) instead of failing.
WRITE = "hookgate_write"


class DatabaseNotReady(RuntimeError):
    """The database cannot be reached or has no schema yet.

    ``reason`` is "folder" (the folder of a SQLite file does not exist), "missing" (the
    SQLite file does not exist), "unreachable" or "schema"; ``path`` is the SQLite file, if any.
    """

    def __init__(self, message: str, reason: str, path: Path | None = None) -> None:
        super().__init__(message)
        self.reason = reason
        self.path = path


def make_engine(url: str, **kwargs: Any) -> Engine:
    sqlite = url.startswith("sqlite")
    if sqlite:
        kwargs.setdefault("connect_args", {"check_same_thread": False, "timeout": 30})
    elif url.startswith("postgresql"):
        kwargs.setdefault("connect_args", {"connect_timeout": 10})
        kwargs.setdefault("pool_size", 10)
        kwargs.setdefault("max_overflow", 10)
    engine = create_engine(url, pool_pre_ping=True, **kwargs)
    if sqlite:
        _configure_sqlite(engine)
    return engine


def is_sqlite(engine: Engine) -> bool:
    return engine.url.get_backend_name() == "sqlite"


def sqlite_file(engine: Engine) -> Path | None:
    """The absolute path of a file-based SQLite database; None for anything else.

    A relative path in the URL counts from the current folder, which is the usual reason a
    command "cannot open the database file" when started from another folder.
    """
    url = engine.url
    if url.get_backend_name() != "sqlite" or url.database in (None, "", ":memory:"):
        return None
    return Path(url.database).expanduser().resolve()


def ensure_schema(engine: Engine, table: str = "events") -> None:
    """Fail early with a clear message instead of a stack trace from the first query.

    A missing SQLite file is reported, not created: connecting would leave an empty file
    behind, which later looks like a database that only lacks tables.
    """
    path = sqlite_file(engine)
    if path is not None and not path.parent.is_dir():
        raise DatabaseNotReady(
            f"folder {path.parent} of the SQLite file does not exist", "folder", path
        )
    if path is not None and not path.exists():
        raise DatabaseNotReady(f"SQLite file {path} does not exist", "missing", path)
    try:
        present = inspect(engine).has_table(table)
    except OperationalError as exc:
        raise DatabaseNotReady(str(exc.orig), "unreachable", path) from exc
    if not present:
        raise DatabaseNotReady("database has no tables yet", "schema", path)


def explain(exc: DatabaseNotReady) -> str:
    """What went wrong and what to run, for the command line."""
    if exc.reason in ("folder", "missing") and exc.path is not None:
        if exc.reason == "folder":
            problem = f"немає теки {exc.path.parent} для файлу бази {exc.path.name}"
        else:
            problem = f"немає файлу бази {exc.path}"
        return (
            f"помилка: {problem}.\n"
            f"Відносний шлях у HOOKGATE_DATABASE_URL рахується від поточної теки {Path.cwd()}.\n"
            "Запустіть команду з теки проєкту після `make demo` або створіть порожню базу: "
            "hookgate init-db"
        )
    if exc.reason == "schema":
        return (
            "помилка: у базі ще немає таблиць.\n"
            "Застосуйте міграції (alembic upgrade head) або для розробки: hookgate init-db"
        )
    return (
        f"помилка: база недоступна ({exc}).\n"
        "Перевірте HOOKGATE_DATABASE_URL і чи запущено сервер бази."
    )


def prepare_sqlite_folder(engine: Engine) -> None:
    """Create the folder of a SQLite file, so a new database can be made anywhere."""
    path = sqlite_file(engine)
    if path is not None:
        path.parent.mkdir(parents=True, exist_ok=True)


def _configure_sqlite(engine: Engine) -> None:
    # pysqlite starts transactions on its own, which breaks SAVEPOINT. Disable that and
    # emit BEGIN ourselves (the recipe from the SQLAlchemy SQLite dialect docs).
    @event.listens_for(engine, "connect")
    def _on_connect(dbapi_conn: Any, _record: Any) -> None:
        dbapi_conn.isolation_level = None
        cursor = dbapi_conn.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.execute("PRAGMA journal_mode=WAL")
        cursor.execute("PRAGMA synchronous=NORMAL")
        cursor.close()

    @event.listens_for(engine, "begin")
    def _on_begin(conn: Any) -> None:
        # A plain BEGIN that writes later fails at once with "database is locked" when another
        # connection has committed in between (WAL keeps the old snapshot), whatever the busy
        # timeout. Transactions known to write therefore take the write lock up front.
        write = conn.get_execution_options().get(WRITE, False)
        conn.exec_driver_sql("BEGIN IMMEDIATE" if write else "BEGIN")


def make_session_factory(engine: Engine) -> sessionmaker[Session]:
    return sessionmaker(bind=engine, expire_on_commit=False)


_TURNS: weakref.WeakKeyDictionary[Engine, threading.RLock] = weakref.WeakKeyDictionary()
_TURNS_GUARD = threading.Lock()


@contextmanager
def write_turn(engine: Engine) -> Iterator[None]:
    """SQLite has one writer at a time. Threads of one process wait for their turn on a lock
    that wakes the next one at once, rather than in SQLite's busy handler, which sleeps in
    steps of up to 100 ms; other processes still wait in the busy handler. No-op elsewhere."""
    if engine.dialect.name != "sqlite":
        yield
        return
    with _TURNS_GUARD:
        turn = _TURNS.setdefault(engine, threading.RLock())
    with turn:
        yield


@contextmanager
def write_connection(engine: Engine) -> Iterator[Connection]:
    """A write transaction on a bare connection, for statements without the ORM."""
    with write_turn(engine), engine.connect() as conn:
        conn.execution_options(**{WRITE: True})
        with conn.begin():
            yield conn


@contextmanager
def session_scope(factory: sessionmaker[Session], *, write: bool = False) -> Iterator[Session]:
    """A transaction: committed at the end, rolled back on any error. ``write`` takes the
    SQLite write lock at BEGIN (no effect elsewhere)."""
    with write_turn(factory.kw["bind"]) if write else contextlib.nullcontext():
        session = factory()
        try:
            if write:
                session.connection(execution_options={WRITE: True})
            yield session
            session.commit()
        except BaseException:
            session.rollback()
            raise
        finally:
            session.close()
