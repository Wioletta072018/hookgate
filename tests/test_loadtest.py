from __future__ import annotations

import json
from pathlib import Path

import pytest
from sqlalchemy.orm import Session, sessionmaker

from hookgate.db import make_engine
from hookgate.loadtest import main, percentile, refuse_non_empty
from hookgate.models import Base
from hookgate.secretbox import SecretBox

from .conftest import add_source


def test_short_run_passes_every_check(tmp_path: Path) -> None:
    out = tmp_path / "load.json"
    code = main(
        [
            "--rate", "20", "--duration", "2", "--senders", "4",
            "--burst-senders", "4", "--burst-duration", "1",
            "--workers", "1", "--drain-timeout", "60", "--json", str(out),
        ]
    )  # fmt: skip
    report = json.loads(out.read_text(encoding="utf-8"))
    assert code == 0, report["verdicts"]
    assert not report["failed"] and all(v.startswith("OK") for v in report["verdicts"])
    crm = next(d for d in report["destinations"] if d["name"] == "CRM")
    assert crm["delivered"] == crm["expected"] == report["integrity"]["accepted"] > 0


def test_refuses_a_database_with_data(
    tmp_path: Path, factory: sessionmaker[Session], box: SecretBox
) -> None:
    add_source(factory, box, "crm", "token")
    with pytest.raises(SystemExit, match="вже є дані"):
        refuse_non_empty(factory.kw["bind"])
    empty = make_engine(f"sqlite:///{tmp_path / 'empty.db'}")
    Base.metadata.create_all(empty)
    refuse_non_empty(empty)  # an empty database is fine
    empty.dispose()


def test_percentile() -> None:
    assert percentile([], 95) == 0.0
    assert percentile([1.0, 2.0, 3.0, 4.0], 50) == 2.0
    assert percentile([float(n) for n in range(1, 101)], 95) == 95.0
