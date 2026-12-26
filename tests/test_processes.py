from __future__ import annotations

import os
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path

import httpx
import pytest

from hookgate.db import make_engine
from hookgate.models import Base

from .conftest import SECRET_KEY

pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="POSIX signals")


def environment(tmp_path: Path) -> dict[str, str]:
    url = f"sqlite:///{tmp_path / 'hookgate.db'}"
    engine = make_engine(url)
    Base.metadata.create_all(engine)
    engine.dispose()
    env = {k: v for k, v in os.environ.items() if not k.startswith("HOOKGATE_")}
    return env | {"HOOKGATE_DATABASE_URL": url, "HOOKGATE_SECRET_KEY": SECRET_KEY}


def start(tmp_path: Path, *args: str) -> subprocess.Popen[str]:
    return subprocess.Popen(
        [sys.executable, "-m", "hookgate.cli", *args],
        env=environment(tmp_path),
        cwd=tmp_path,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def test_serve_with_delivery_stops_on_ctrl_c(tmp_path: Path) -> None:
    port = free_port()
    process = start(tmp_path, "serve", "--port", str(port), "--worker")
    deadline = time.monotonic() + 30
    while True:
        try:
            if httpx.get(f"http://127.0.0.1:{port}/health", trust_env=False).status_code == 200:
                break
        except httpx.HTTPError:
            pass
        assert process.poll() is None and time.monotonic() < deadline, process.stdout
        time.sleep(0.2)
    assert httpx.get(f"http://127.0.0.1:{port}/ready", trust_env=False).status_code == 200
    process.send_signal(signal.SIGINT)
    output, _ = process.communicate(timeout=60)
    assert process.returncode in (0, 130), output
    assert "Traceback" not in output


def test_worker_finishes_on_sigterm(tmp_path: Path) -> None:
    process = start(tmp_path, "worker")
    time.sleep(2)
    assert process.poll() is None
    process.send_signal(signal.SIGTERM)
    output, _ = process.communicate(timeout=60)
    assert process.returncode == 0, output
    assert "started" in output and "stopped" in output and "Traceback" not in output
