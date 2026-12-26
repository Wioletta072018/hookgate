from __future__ import annotations

from pathlib import Path

from alembic import command
from alembic.autogenerate import compare_metadata
from alembic.config import Config
from alembic.migration import MigrationContext
from sqlalchemy import inspect, text

from hookgate.db import make_engine
from hookgate.models import Base

ROOT = Path(__file__).resolve().parents[1]


def alembic(connection: object) -> Config:
    config = Config(str(ROOT / "alembic.ini"))
    config.attributes["configure_logger"] = False
    config.attributes["connection"] = connection
    return config


def test_upgrade_matches_models_and_downgrade_undoes_it(db_url: str) -> None:
    engine = make_engine(db_url)
    Base.metadata.drop_all(engine)
    with engine.begin() as connection:
        connection.execute(text("DROP TABLE IF EXISTS alembic_version"))
    try:
        with engine.begin() as connection:
            command.upgrade(alembic(connection), "head")
        with engine.connect() as connection:
            context = MigrationContext.configure(connection, opts={"compare_type": True})
            assert compare_metadata(context, Base.metadata) == []
        with engine.begin() as connection:
            command.downgrade(alembic(connection), "base")
        assert inspect(engine).get_table_names() == ["alembic_version"]
    finally:
        with engine.begin() as connection:
            connection.execute(text("DROP TABLE IF EXISTS alembic_version"))
        engine.dispose()
