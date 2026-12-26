from __future__ import annotations

import json
import stat
from pathlib import Path

import pytest

from hookgate.config import get_settings
from hookgate.db import make_engine
from hookgate.demo import run_demo
from hookgate.models import Base

from .conftest import SECRET_KEY


def test_demo(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    url = f"sqlite:///{tmp_path / 'hookgate.db'}"
    for name, value in {
        "DATABASE_URL": url,
        "SECRET_KEY": SECRET_KEY,
        "ALLOW_PRIVATE_DESTINATIONS": "true",
        "ALLOW_HTTP_DESTINATIONS": "true",
        "RETRY_SCHEDULE": "1,1,1",
        "CIRCUIT_THRESHOLD": "20",
    }.items():
        monkeypatch.setenv(f"HOOKGATE_{name}", value)
    engine = make_engine(url)
    Base.metadata.create_all(engine)
    engine.dispose()
    get_settings.cache_clear()
    try:
        run_demo(tmp_path / "demo")
    finally:
        get_settings.cache_clear()
    summary = json.loads(capsys.readouterr().out)
    assert summary["вхідні"] == {
        "прийнято": 7,
        "дублі": 1,
        "відхилено (401)": 3,
        "відхилено (404)": 1,
    }
    assert summary["перевірка URL monobank (GET)"] == 200
    assert summary["доставки"] == {"доставлено": 12, "мертві листи": 4}
    assert summary["підписів перевірив отримувач"] == 24  # every request, retries included
    key = tmp_path / "demo" / "admin-key.txt"
    assert key.read_text(encoding="utf-8").startswith("hg_")
    assert stat.S_IMODE(key.stat().st_mode) == 0o600
