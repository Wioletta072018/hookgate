from __future__ import annotations

import base64
import json
import logging
import sys
from collections.abc import Callable, Iterator
from pathlib import Path

import pytest
from sqlalchemy import select
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session, sessionmaker
from typer.testing import CliRunner, Result

from hookgate.cli import app, main
from hookgate.config import Settings, get_settings
from hookgate.db import session_scope
from hookgate.ingest import Ingestor
from hookgate.models import Delivery, DeliveryStatus, Destination, Event, Source
from hookgate.secretbox import SecretBox, generate_key

from .conftest import SECRET_KEY, add_destination, add_source

WHSEC = "whsec_" + base64.b64encode(b"cli-tests-secret-0123456789abcd").decode()
Run = Callable[..., Result]


@pytest.fixture(autouse=True)
def _restore_logging() -> Iterator[None]:
    """Commands configure the root logger; give the next test the logging it had."""
    root = logging.getLogger()
    handlers, level = root.handlers[:], root.level
    yield
    root.handlers[:] = handlers
    root.setLevel(level)


@pytest.fixture
def env(monkeypatch: pytest.MonkeyPatch, db_url: str, engine: Engine) -> Iterator[None]:
    monkeypatch.setenv("HOOKGATE_DATABASE_URL", db_url)
    monkeypatch.setenv("HOOKGATE_SECRET_KEY", SECRET_KEY)
    monkeypatch.setenv("HOOKGATE_PUBLIC_BASE_URL", "https://hooks.example.com")
    monkeypatch.setenv("HOOKGATE_ALLOW_PRIVATE_DESTINATIONS", "true")
    monkeypatch.setenv("HOOKGATE_ALLOW_HTTP_DESTINATIONS", "true")
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


@pytest.fixture
def cli(env: None) -> Run:
    runner = CliRunner()

    def run(*args: str, code: int = 0) -> Result:
        get_settings.cache_clear()
        result = runner.invoke(app, list(args))
        assert result.exit_code == code, result.output + repr(result.exception)
        return result

    return run


def test_keys(cli: Run) -> None:
    created = cli("create-key", "--name", "oncall").stdout.splitlines()
    assert created[0].startswith("ключ hg_") and created[1].startswith("hg_")
    cli("create-key", "--name", "grafana", "--scope", "read")
    assert "admin або read" in cli("create-key", "--name", "x", "--scope", "root", code=2).output
    listed = cli("list-keys").stdout.splitlines()
    assert len(listed) == 2 and all("\tдіє\t" in line for line in listed)
    cli("revoke-key", "1")
    assert "відкликано" in cli("list-keys").stdout.splitlines()[0]
    assert "немає ключа 99" in cli("revoke-key", "99", code=2).output


def test_sources_and_destinations(cli: Run, tmp_path: Path) -> None:
    secret_file = tmp_path / "crm.secret"
    secret_file.write_text(WHSEC + "\n", encoding="utf-8")
    added = cli("add-source", "crm", "--scheme", "standard", "--secret-file", str(secret_file))
    assert added.stdout.splitlines()[1] == "https://hooks.example.com/in/crm"
    bank = cli("add-source", "bank", "--scheme", "mono_statement").stdout
    assert "https://hooks.example.com/in/bank/" in bank and "вдруге вона не показується" in bank
    assert "джерело crm вже є" in cli("add-source", "crm", "--scheme", "token", code=2).output
    sources = cli("list-sources").stdout.splitlines()
    assert sources == [
        "bank\tmono_statement\tувімкнено\thttps://hooks.example.com/in/bank/<token>",
        "crm\tstandard\tувімкнено\thttps://hooks.example.com/in/crm",
    ]
    destination = cli(
        "add-destination",
        "CRM",
        "--url",
        "http://127.0.0.1:9/hook",
        "--source",
        "crm",
        "--event-type",
        "order.*",
    ).stdout.splitlines()
    assert destination[0] == "отримувач 1: CRM → http://127.0.0.1:9/hook"
    assert destination[2].startswith("whsec_")
    assert "crm / order.*" in cli("list-destinations").stdout
    assert cli("destination-state", "CRM", "paused").stdout.strip() == "CRM: paused"
    assert "\tpaused\t" in cli("list-destinations").stdout
    assert "немає отримувача Nobody" in cli("destination-state", "Nobody", "paused", code=2).output


def test_operations(
    cli: Run,
    factory: sessionmaker[Session],
    box: SecretBox,
    settings: Settings,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    add_source(factory, box, "crm", "token")
    add_destination(factory, box, settings, "CRM", "https://crm.example.com/hook")
    ingestor = Ingestor(factory, settings, box, cache_ttl_s=0)
    token = box.decrypt(next(iter(_sources(factory))).secret_enc)
    event_id = ingestor.handle("crm", {}, b'{"id": "1", "type": "x"}', path_token=token).event_id
    with session_scope(factory, write=True) as session:
        session.scalars(select(Delivery)).one().status = DeliveryStatus.DEAD
    assert json.loads(cli("stats").stdout)["dead"] == 1
    assert cli("retry-dead", "--destination", "CRM").stdout.strip() == "знову в черзі: 1"
    assert cli("replay", event_id).stdout.strip() == "у черзі: 1"
    assert "немає події evt_nope" in cli("replay", "evt_nope", code=2).output
    assert "немає отримувача X" in cli("replay", event_id, "--destination", "X", code=2).output
    assert cli("purge").stdout.strip() == "видалено подій: 0, відхилених запитів: 0"

    new_key = generate_key()
    monkeypatch.setenv("HOOKGATE_SECRET_KEY", f"{new_key},{SECRET_KEY}")
    assert cli("rotate-secrets").stdout.startswith("перешифровано записів: 2")
    only_new = SecretBox([new_key])
    with factory() as session:
        assert only_new.decrypt(session.scalars(select(Source)).one().secret_enc) == token
        assert only_new.decrypt(session.scalars(select(Destination)).one().secret_enc)
        assert session.scalars(select(Event)).one().id == event_id


def _sources(factory: sessionmaker[Session]) -> list[Source]:
    with factory() as session:
        return list(session.scalars(select(Source)))


def test_send_test_signs_like_the_provider(
    cli: Run,
    factory: sessionmaker[Session],
    box: SecretBox,
    settings: Settings,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from hookgate.api import create_app
    from hookgate.demo import Gateway

    add_source(factory, box, "crm", "standard", secret=WHSEC)
    add_source(
        factory,
        box,
        "github",
        "hmac_sha256",
        secret="github-secret-0123456789",
        options={"header": "x-hub-signature-256", "id_pointer": "/id"},
    )
    add_source(factory, box, "shop", "liqpay", secret="sandbox_private_key_for_tests_01")
    add_source(factory, box, "plain", "token")
    with Gateway(create_app(settings, factory, box=box)) as gateway:
        for slug in ("crm", "github", "shop", "plain"):
            data = json.dumps(
                {"id": f"{slug}-1", "type": "test.ping", "status": "success", "order_id": "1"}
            )
            sent = cli("send-test", slug, "--url", gateway.url, "--data", data).stdout
            assert sent.startswith("HTTP 200"), (slug, sent)
    with factory() as session:
        assert len(list(session.scalars(select(Event)))) == 4
    assert "немає джерела nope" in cli("send-test", "nope", code=2).output


def test_init_db_and_small_commands(
    cli: Run, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "new" / "folder" / "hookgate.db"
    monkeypatch.setenv("HOOKGATE_DATABASE_URL", f"sqlite:///{target}")
    assert cli("init-db").stdout.strip() == "таблиці створено" and target.exists()
    assert len(SecretBox([cli("gen-secret-key").stdout.strip()]).encrypt("x")) > 0
    from hookgate import __version__

    assert cli("version").stdout.strip() == __version__


def run_main(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], *args: str
) -> tuple[int, str]:
    monkeypatch.setattr(sys, "argv", ["hookgate", *args])
    get_settings.cache_clear()
    with pytest.raises(SystemExit) as exit_info:
        main()
    get_settings.cache_clear()
    code = exit_info.value.code
    return (code if isinstance(code, int) else 1), capsys.readouterr().err


def test_mistakes_are_one_line(
    env: None,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    tmp_path: Path,
) -> None:
    code, err = run_main(
        monkeypatch,
        capsys,
        "add-source",
        "x",
        "--scheme",
        "standard",
        "--secret-file",
        str(tmp_path / "missing.secret"),
    )
    assert (code, err.strip()) == (
        1,
        f"помилка: немає файлу або теки {tmp_path / 'missing.secret'}",
    )

    code, err = run_main(
        monkeypatch, capsys, "add-source", "x", "--scheme", "standard", "--secret", "too-short"
    )
    assert code == 1 and err.startswith("помилка: ") and "Traceback" not in err

    monkeypatch.setenv("HOOKGATE_SECRET_KEY", "")
    code, err = run_main(monkeypatch, capsys, "add-source", "x", "--scheme", "token")
    assert code == 1 and "HOOKGATE_SECRET_KEY не задано" in err and "gen-secret-key" in err

    monkeypatch.setenv("HOOKGATE_RETRY_SCHEDULE", "5,soon")
    code, err = run_main(monkeypatch, capsys, "stats")
    assert code == 1 and err.startswith("помилка в налаштуваннях")
    assert "HOOKGATE_RETRY_SCHEDULE" in err
    monkeypatch.delenv("HOOKGATE_RETRY_SCHEDULE")

    monkeypatch.setenv("HOOKGATE_DATABASE_URL", f"sqlite:///{tmp_path / 'nothing-here.db'}")
    code, err = run_main(monkeypatch, capsys, "stats")
    assert code == 1 and "немає файлу бази" in err and "hookgate init-db" in err

    empty = tmp_path / "empty.db"
    empty.touch()
    monkeypatch.setenv("HOOKGATE_DATABASE_URL", f"sqlite:///{empty}")
    code, err = run_main(monkeypatch, capsys, "stats")
    assert code == 1 and "ще немає таблиць" in err

    code, err = run_main(monkeypatch, capsys, "version")
    assert code == 0


def test_monobank_source_from_the_merchant_token_alone(
    cli: Run,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    factory: sessionmaker[Session],
    box: SecretBox,
) -> None:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    pem = (
        ec.generate_private_key(ec.SECP256R1())
        .public_key()
        .public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    )
    key = base64.b64encode(pem).decode()
    asked: list[str] = []

    def fake(api_url: str, token: str) -> str:
        asked.append(token)
        return key

    monkeypatch.setattr("hookgate.cli.fetch_monobank_key", fake)
    token_file = tmp_path / "mono.token"
    token_file.write_text("merchant-token\n", encoding="utf-8")
    cli("add-source", "mono", "--scheme", "monobank", "--monobank-token-file", str(token_file))
    assert asked == ["merchant-token"]
    with factory() as session:
        source = session.scalars(select(Source)).one()
        assert box.decrypt(source.secret_enc) == key
        assert source.token_enc is not None and box.decrypt(source.token_enc) == "merchant-token"


def test_update_source(
    cli: Run, tmp_path: Path, factory: sessionmaker[Session], box: SecretBox
) -> None:
    secret_file = tmp_path / "crm.secret"
    secret_file.write_text(WHSEC, encoding="utf-8")
    cli("add-source", "crm", "--scheme", "standard", "--secret-file", str(secret_file))
    new_secret = "whsec_" + base64.b64encode(b"the-new-secret-of-the-provider!").decode()
    secret_file.write_text(new_secret, encoding="utf-8")
    cli("update-source", "crm", "--secret-file", str(secret_file), "--name", "CRM", "--disable")
    with factory() as session:
        source = session.scalars(select(Source)).one()
        assert (source.name, source.enabled) == ("CRM", False)
        assert box.decrypt(source.secret_enc) == new_secret
    secret_file.write_text("whsec_c2hvcnQ=", encoding="utf-8")  # 5 bytes: refused
    result = cli("update-source", "crm", "--secret-file", str(secret_file), code=1)
    assert "16 байтів" in str(result.exception)
    assert "лише для джерел monobank" in cli("update-source", "crm", "--refresh-key", code=2).output
    assert "немає джерела nope" in cli("update-source", "nope", "--enable", code=2).output
