from __future__ import annotations

import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime

import httpx

from . import __version__
from .config import Settings
from .inbound import decode_whsec, standard_signature
from .netguard import DestinationRefused, GuardedTransport

EXCERPT_BYTES = 1024


@dataclass(frozen=True)
class SendResult:
    status_code: int | None
    error: str | None
    duration_ms: int
    retry_after_s: float | None = None
    excerpt: str | None = None

    @property
    def ok(self) -> bool:
        return self.status_code is not None and 200 <= self.status_code < 300


def sign_headers(msg_id: str, body: bytes, secrets: Sequence[str], now: datetime) -> dict[str, str]:
    """Standard Webhooks headers; during a secret rotation one signature per secret."""
    timestamp = int(now.timestamp())
    signatures = " ".join(
        f"v1,{standard_signature(decode_whsec(secret), msg_id, timestamp, body)}"
        for secret in secrets
    )
    return {
        "webhook-id": msg_id,
        "webhook-timestamp": str(timestamp),
        "webhook-signature": signatures,
    }


def parse_retry_after(value: str | None, now: datetime) -> float | None:
    """Retry-After in seconds or as an HTTP date; None when absent or unreadable."""
    if not value:
        return None
    value = value.strip()
    if value.isdigit():
        return float(value)
    try:
        when = parsedate_to_datetime(value)
    except (TypeError, ValueError):
        return None
    if when.tzinfo is None:
        when = when.replace(tzinfo=UTC)
    return max(0.0, (when - now).total_seconds())


# What went wrong, in words, for the dashboard; the technical detail follows the colon.
ERRORS = {
    "ConnectError": "не вдалося з'єднатися",
    "ReadError": "з'єднання обірвалося",
    "WriteError": "з'єднання обірвалося",
    "RemoteProtocolError": "отримувач закрив з'єднання або відповів не за протоколом HTTP",
    "LocalProtocolError": "запит не відповідає протоколу HTTP",
    "ProxyError": "помилка проксі",
    "UnsupportedProtocol": "непідтримуваний протокол",
}


class Sender:
    def __init__(
        self, settings: Settings, transport: httpx.AsyncBaseTransport | None = None
    ) -> None:
        proxy = None
        if transport is None:
            if settings.egress_proxy:
                proxy = settings.egress_proxy  # the proxy filters addresses (Smokescreen etc.)
            elif settings.allow_private_destinations:
                transport = httpx.AsyncHTTPTransport()
            else:
                transport = GuardedTransport(
                    max_connections=settings.worker_concurrency,
                    keepalive=min(settings.worker_concurrency, 50),
                )
        self._client = httpx.AsyncClient(
            transport=transport,
            proxy=proxy,
            timeout=settings.delivery_timeout_s,
            follow_redirects=False,  # 3xx is a failure: the destination URL needs updating
            trust_env=False,  # never through proxies from the environment by accident
            headers={"user-agent": f"hookgate/{__version__}"},
        )

    async def send(
        self, url: str, body: bytes, headers: Mapping[str, str], timeout_s: float
    ) -> SendResult:
        started = time.perf_counter()

        def elapsed() -> int:
            return int((time.perf_counter() - started) * 1000)

        try:
            async with self._client.stream(
                "POST", url, content=body, headers=dict(headers), timeout=timeout_s
            ) as response:
                excerpt = bytearray()
                async for chunk in response.aiter_bytes():
                    excerpt += chunk
                    if len(excerpt) >= EXCERPT_BYTES:
                        break
                status = response.status_code
                retry_after = parse_retry_after(
                    response.headers.get("retry-after"), datetime.now(UTC)
                )
        except DestinationRefused as exc:
            return SendResult(None, f"заблоковано: {exc}", elapsed())
        except httpx.TimeoutException:
            return SendResult(None, f"тайм-аут: немає відповіді за {timeout_s:g} с", elapsed())
        except httpx.HTTPError as exc:
            what = ERRORS.get(type(exc).__name__, type(exc).__name__)
            return SendResult(None, f"{what}: {exc}"[:300], elapsed())
        text = bytes(excerpt[:EXCERPT_BYTES]).decode("utf-8", errors="replace") or None
        error = None if 200 <= status < 300 else f"HTTP {status}"
        return SendResult(status, error, elapsed(), retry_after, text)

    async def aclose(self) -> None:
        await self._client.aclose()
